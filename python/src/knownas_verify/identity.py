"""``verify_identity``: read one identity's public record and report each check.

What is read, and from where (ADR 0049 section 2 of the reference
implementation's design record):

- the Agent Identity Document at ``/.well-known/agent-identity.json`` on the
  subject host, over HTTPS, no redirects;
- the document against the specification's JSON Schema, at the tag this
  package bundles;
- the owner block: each itemised, dated check and the account's standing;
- the Web Bot Auth key directory at
  ``/.well-known/http-message-signatures-directory``;
- the provider's signed statement about the document, once providers serve
  one.

What is never read: a status file or badge that summarises the document
(a rendering, not a source), the A2A agent card, or the agent's endpoints,
which are reported as listed and never probed.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from importlib import resources
from typing import Any

import jsonschema

from .fetch import (
    MAX_DIRECTORY_BYTES,
    MAX_DOCUMENT_BYTES,
    TIMEOUT_SECONDS,
    CachingFetcher,
    Fetcher,
    FetchError,
    Response,
    UrllibFetcher,
    check_subject,
)
from .result import UNKNOWN, UNREACHABLE, Check, Outcome, Verification

DOCUMENT_PATH = "/.well-known/agent-identity.json"
DIRECTORY_PATH = "/.well-known/http-message-signatures-directory"
STATEMENT_PATH = "/.well-known/agent-identity-statement.jws"

#: The specification tag whose schema this package bundles.
SCHEMA_TAG = "v1.1.0-draft"

DOCUMENT_MEDIA_TYPE = "application/json"
DIRECTORY_MEDIA_TYPE = "application/http-message-signatures-directory+json"

#: Cache lifetimes the reference implementation serves; a cap, never a floor.
CACHE_CAPS: Mapping[str, int] = {DOCUMENT_PATH: 60, DIRECTORY_PATH: 300}

#: At most this many keys are read from a directory (draft section 6.7).
MAX_DIRECTORY_KEYS = 16

#: What a registered ``kty`` or ``crv`` value looks like.
_TYPE_NAME = re.compile(r"[A-Za-z0-9-]{1,32}", re.ASCII)

_SCHEMA: dict[str, Any] | None = None


def _schema() -> dict[str, Any]:
    global _SCHEMA
    if _SCHEMA is None:
        text = resources.files(__package__).joinpath("schema/agent-identity-document.schema.json")
        _SCHEMA = json.loads(text.read_text(encoding="utf-8"))
    return _SCHEMA


def default_fetcher() -> Fetcher:
    """The fetcher used when a caller passes none: bounded, no redirects,
    public addresses only, caching within the platform's own lifetimes."""
    return CachingFetcher(UrllibFetcher(), CACHE_CAPS)


def provider_of(hostname: str) -> str:
    """The provider behind a subject: the last two labels of a name with three
    or more (``alice.knownas.dev`` is provided by ``knownas.dev``), else the
    name itself. A heuristic, stated as one: it does not consult the Public
    Suffix List, and a caller who needs that can pass ``providers``."""
    labels = hostname.split(".")
    return ".".join(labels[-2:]) if len(labels) >= 3 else hostname


def verify_identity(
    subject: str,
    *,
    fetcher: Fetcher | None = None,
    now: datetime | None = None,
    providers: tuple[str, ...] | None = None,
    timeout: float = TIMEOUT_SECONDS,
) -> Verification:
    """Read the public record of ``subject`` and report each check.

    ``providers`` restricts subjects to names under the listed suffixes; the
    default accepts any host that serves the document, because the format is
    an open specification. ``now`` is the verifier's clock (UTC), used only to
    decide whether a published check has expired; it is stated in the result.
    """
    return read_identity(subject, fetcher=fetcher, now=now, providers=providers, timeout=timeout)


def read_identity(
    subject: str,
    *,
    fetcher: Fetcher | None,
    now: datetime | None,
    providers: tuple[str, ...] | None,
    timeout: float,
    directory: Check | None = None,
) -> Verification:
    """:func:`verify_identity`, for a caller that has already read the key
    directory. ``directory`` is that check, reported as it is, so a result
    describes the key set its signature was checked against."""
    clock = now or datetime.now(UTC)
    observed_at = clock.isoformat(timespec="seconds").replace("+00:00", "Z")
    fetch = fetcher or default_fetcher()
    timeout = min(timeout, TIMEOUT_SECONDS)

    try:
        host = check_subject(subject)
    except FetchError as error:
        return Verification(
            subject=subject.strip().lower(),
            provider="",
            status=UNREACHABLE,
            status_source="none",
            observed_at=observed_at,
            checks=(Check("document.fetched", "unverified", error.detail),),
        )

    provider = provider_of(host)
    checks: list[Check] = []

    if providers is not None and not any(
        host == p or host.endswith("." + p) for p in (q.lower() for q in providers)
    ):
        return Verification(
            subject=host,
            provider=provider,
            status=UNREACHABLE,
            status_source="none",
            observed_at=observed_at,
            checks=(
                Check(
                    "document.fetched",
                    "unverified",
                    f"{provider} is not among the providers this verifier accepts",
                ),
            ),
        )

    document_url = f"https://{host}{DOCUMENT_PATH}"
    status = UNREACHABLE
    status_source = "none"
    document: dict[str, Any] | None = None

    try:
        response = fetch.get(
            document_url, accept=DOCUMENT_MEDIA_TYPE, max_bytes=MAX_DOCUMENT_BYTES, timeout=timeout
        )
    except FetchError as error:
        checks.append(Check("document.fetched", "unverified", error.detail, source=document_url))
    else:
        if response.status == 404:
            status = UNKNOWN
            status_source = "document"
            checks.append(
                Check(
                    "document.fetched",
                    "verified",
                    "404: no identity is published at this name" + _header_note(response),
                    source=document_url,
                )
            )
        elif response.status != 200:
            checks.append(
                Check(
                    "document.fetched",
                    "unverified",
                    f"HTTP {response.status}; only 200 and 404 are answers",
                    source=document_url,
                )
            )
        else:
            document, parse_error = _parse_json(response)
            if document is None:
                checks.append(
                    Check(
                        "document.fetched",
                        "invalid",
                        parse_error or "not JSON",
                        source=document_url,
                    )
                )
            else:
                checks.append(
                    Check(
                        "document.fetched",
                        "verified",
                        f"HTTPS, 200, {_content_type(response)}, {_size(response)}",
                        source=document_url,
                    )
                )
                checks.append(_schema_check(document))
                checks.append(_host_check(document, host))
                published = document.get("status")
                if isinstance(published, str) and published:
                    status = published
                    status_source = "document"
                checks.extend(_owner_checks(document, clock))

    directory_url = f"https://{host}{DIRECTORY_PATH}"
    checks.append(directory or read_directory(fetch, directory_url, timeout)[0])

    statement_url = f"https://{host}{STATEMENT_PATH}"
    checks.append(_statement_check(fetch, statement_url, timeout))

    return Verification(
        subject=host,
        provider=provider,
        status=status,
        status_source=status_source,
        observed_at=observed_at,
        checks=tuple(checks),
        document=document,
        unrecognised_members=_unrecognised_members(document),
    )


def _header_note(response: Response) -> str:
    """The specification asks for three headers on a 404 so a relying party can
    tell "no such identity" from a network failure; say whether they came."""
    wanted = ("x-content-type-options", "access-control-allow-origin")
    missing = [name for name in wanted if response.header(name) is None]
    return "" if not missing else f" (without {', '.join(missing)})"


def _content_type(response: Response) -> str:
    return (response.header("content-type") or "no content-type").split(";")[0].strip()


def _size(response: Response) -> str:
    n = len(response.body)
    return f"{n} B" if n < 1024 else f"{n / 1024:.1f} kB"


def _parse_json(response: Response) -> tuple[dict[str, Any] | None, str | None]:
    if not _content_type(response).endswith("json"):
        return None, f"served as {_content_type(response)}, not JSON"
    try:
        parsed = json.loads(response.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        return None, f"not JSON: {error}"
    if not isinstance(parsed, dict):
        return None, "not a JSON object"
    return parsed, None


def _schema_check(document: Mapping[str, Any]) -> Check:
    validator = jsonschema.Draft202012Validator(_schema())
    errors = sorted(validator.iter_errors(document), key=lambda e: list(e.path))
    if not errors:
        return Check(
            "document.schema", "verified", f"agent-identity-document.schema.json {SCHEMA_TAG}"
        )
    # The detail names the schema, not the validator's message: the two
    # implementations must produce the same result, and validators word their
    # messages differently.
    return Check(
        "document.schema",
        "invalid",
        f"does not match agent-identity-document.schema.json {SCHEMA_TAG}",
    )


def _unrecognised_members(document: Mapping[str, Any] | None) -> tuple[str, ...]:
    """The top-level members this schema revision does not define, sorted by
    code point so that both implementations list them alike. Informative: a
    relying party ignores what it does not understand."""
    if document is None:
        return ()
    forms = _schema()["$defs"]
    known = {*forms["published"]["properties"], *forms["suspended"]["properties"]}
    return tuple(sorted(name for name in document if name not in known))


def _host_check(document: Mapping[str, Any], host: str) -> Check:
    fqdn = document.get("fqdn")
    if fqdn == host:
        return Check("document.host", "verified", f"fqdn is {host}")
    return Check("document.host", "invalid", f"fqdn is {fqdn!r}, fetched from {host}")


def _owner_checks(document: Mapping[str, Any], clock: datetime) -> list[Check]:
    owner = document.get("owner")
    if not isinstance(owner, dict):
        why = (
            "a suspended identity publishes no owner block"
            if document.get("status") == "suspended"
            else "the document carries no owner block"
        )
        return [Check("owner.standing", "absent", why)]

    checks: list[Check] = []
    for entry in owner.get("verifications", []):
        if not isinstance(entry, dict) or not isinstance(entry.get("type"), str):
            checks.append(Check("owner.unknown", "invalid", "a check without a type"))
            continue
        name = f"owner.{entry['type']}"
        verified_at = entry.get("verified_at")
        expires_at = entry.get("expires_at")
        detail_parts: list[str] = []
        if entry.get("value"):
            detail_parts.append(f"controls {entry['value']}")
        if entry.get("method"):
            detail_parts.append(str(entry["method"]))
        if entry.get("verifier"):
            detail_parts.append(f"by {entry['verifier']}")
        detail = ", ".join(detail_parts)
        outcome = "verified"
        if not isinstance(verified_at, str) or _parse_time(verified_at) is None:
            outcome, detail = "invalid", "no readable verified_at"
        elif isinstance(expires_at, str):
            expiry = _parse_time(expires_at)
            if expiry is None:
                outcome, detail = "invalid", "unreadable expires_at"
            elif expiry <= clock:
                outcome = "invalid"
                detail = (detail + "; " if detail else "") + f"expired {expires_at}"
        checks.append(
            Check(
                name,
                outcome,  # type: ignore[arg-type]
                detail,
                verified_at=verified_at if isinstance(verified_at, str) else None,
                expires_at=expires_at if isinstance(expires_at, str) else None,
            )
        )

    standing = owner.get("standing")
    if isinstance(standing, dict) and standing.get("status") == "active":
        checks.append(
            Check(
                "owner.standing",
                "verified",
                f"account since {standing.get('account_since', '?')}, active",
            )
        )
    else:
        checks.append(Check("owner.standing", "invalid", "standing is not active"))
    return checks


def _parse_time(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def read_directory(
    fetch: Fetcher, url: str, timeout: float
) -> tuple[Check, list[dict[str, Any]], dict[str, str]]:
    """Fetch and validate a key directory: the check, the Ed25519 keys, and the
    ``kid`` and type of each key that was skipped.

    A key of a type this library does not read is skipped, not an error (RFC
    7517 section 5), so a signer can publish a newer key beside an Ed25519 one.
    A key that claims to be Ed25519 and is malformed still makes the directory
    ``invalid``. Keys are returned only when the check is ``verified``. A 404
    or a failed fetch is a discovery failure, ``unverified``: it is not
    evidence about any key a verifier already holds (draft section 6.10)."""
    try:
        response = fetch.get(
            url, accept=DIRECTORY_MEDIA_TYPE, max_bytes=MAX_DIRECTORY_BYTES, timeout=timeout
        )
    except FetchError as error:
        detail = f"discovery failed: {error.detail}"
        return Check("keys.directory", "unverified", detail, source=url), [], {}

    def result(outcome: Outcome, detail: str) -> Check:
        return Check("keys.directory", outcome, detail, source=url, fetched_at=response.fetched_at)

    if response.status != 200:
        return result("unverified", f"discovery failed: HTTP {response.status}"), [], {}
    if _content_type(response) != DIRECTORY_MEDIA_TYPE:
        served = _content_type(response)
        return result("invalid", f"served as {served}, not {DIRECTORY_MEDIA_TYPE}"), [], {}
    try:
        parsed = json.loads(response.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        return result("invalid", f"not JSON: {error}"), [], {}
    entries = parsed.get("keys") if isinstance(parsed, dict) else None
    if not isinstance(entries, list):
        return result("invalid", "no keys array"), [], {}
    if len(entries) > MAX_DIRECTORY_KEYS:
        detail = f"{len(entries)} keys; at most {MAX_DIRECTORY_KEYS} are read"
        return result("invalid", detail), [], {}

    keys: list[dict[str, Any]] = []
    skipped_types: list[str] = []
    skipped: dict[str, str] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            return result("invalid", "a key that is not an object"), [], {}
        if not isinstance(entry.get("kty"), str):
            return result("invalid", "a key without kty"), [], {}
        if entry["kty"] != "OKP" or entry.get("crv") != "Ed25519":
            kind = _key_type(entry)
            skipped_types.append(kind)
            if isinstance(entry.get("kid"), str):
                skipped[entry["kid"]] = kind
            continue
        if not isinstance(entry.get("x"), str) or not isinstance(entry.get("kid"), str):
            return result("invalid", "a key without x or kid"), [], {}
        keys.append(entry)

    count = len(keys)
    detail = "no active keys" if count == 0 else f"{count} active key{'s' if count != 1 else ''}"
    if skipped_types:
        kinds = ", ".join(sorted(set(skipped_types)))
        detail += f" ({len(skipped_types)} skipped: unsupported type {kinds})"
    return result("verified", detail), keys, skipped


def _key_type(key: Mapping[str, Any]) -> str:
    """A key's type for a message: ``AKP``, ``EC/P-256``. The values are the
    signer's, so anything that does not look like a registered name is not
    repeated."""
    names = [key["kty"]] + ([key["crv"]] if "crv" in key else [])
    return "/".join(
        n if isinstance(n, str) and _TYPE_NAME.fullmatch(n) else "unnamed" for n in names
    )


def _statement_check(fetch: Fetcher, url: str, timeout: float) -> Check:
    try:
        response = fetch.get(
            url, accept="application/jose", max_bytes=MAX_DOCUMENT_BYTES, timeout=timeout
        )
    except FetchError as error:
        return Check("platform.statement", "unverified", f"not fetched: {error.detail}", source=url)
    if response.status == 404:
        return Check(
            "platform.statement",
            "absent",
            "no signed statement is served for this document yet",
            source=url,
        )
    if response.status != 200:
        return Check("platform.statement", "unverified", f"HTTP {response.status}", source=url)
    return Check(
        "platform.statement",
        "unverified",
        "a statement is served, but this version does not verify statements yet",
        source=url,
    )
