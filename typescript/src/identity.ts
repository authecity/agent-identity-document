/**
 * `verifyIdentity`: read one identity's public record and report each check.
 *
 * What is read, and from where: the Agent Identity Document at
 * `/.well-known/agent-identity.json` over HTTPS (no redirects); the document
 * against the specification's JSON Schema at the tag this package bundles;
 * the owner block (each itemised, dated check and the account's standing);
 * the Web Bot Auth key directory; and the provider's signed statement about
 * the document, once providers serve one.
 *
 * What is never read: a status file or badge that summarises the document (a
 * rendering, not a source), the A2A agent card, or the agent's endpoints,
 * which are reported as listed and never probed.
 */

import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import {
  CachingFetcher,
  DefaultFetcher,
  FetchError,
  MAX_DIRECTORY_BYTES,
  MAX_DOCUMENT_BYTES,
  TIMEOUT_SECONDS,
  checkSubject,
  type Fetched,
  type Fetcher,
} from "./fetch.ts";
import { UNKNOWN, UNREACHABLE, Verification, check, type Check, type Outcome } from "./result.ts";

export const DOCUMENT_PATH = "/.well-known/agent-identity.json";
export const DIRECTORY_PATH = "/.well-known/http-message-signatures-directory";
export const STATEMENT_PATH = "/.well-known/agent-identity-statement.jws";

/** The specification tag whose schema this package bundles. */
export const SCHEMA_TAG = "v1.1.0-draft";

export const DOCUMENT_MEDIA_TYPE = "application/json";
export const DIRECTORY_MEDIA_TYPE = "application/http-message-signatures-directory+json";

/** Cache lifetimes the reference implementation serves; a cap, never a floor. */
export const CACHE_CAPS: Readonly<Record<string, number>> = {
  [DOCUMENT_PATH]: 60,
  [DIRECTORY_PATH]: 300,
};

/** At most this many keys are read from a directory (draft section 6.7). */
export const MAX_DIRECTORY_KEYS = 16;

export const SCHEMA_URL = new URL("../schema/agent-identity-document.schema.json", import.meta.url);

let schema: Record<string, unknown> | undefined;
let validator: ((data: unknown) => boolean) | undefined;

function bundledSchema(): Record<string, unknown> {
  schema ??= JSON.parse(readFileSync(SCHEMA_URL, "utf8")) as Record<string, unknown>;
  return schema;
}

type AjvLike = new (options: object) => { compile(schema: object): (data: unknown) => boolean };

function schemaValidator(): (data: unknown) => boolean {
  if (validator === undefined) {
    // Formats are not asserted, as in the Python implementation (jsonschema
    // without a format checker); the dates the checks use are parsed there.
    // ajv ships CommonJS; `createRequire` keeps the import ESM-clean.
    const load = createRequire(import.meta.url);
    const Ajv2020 = load("ajv/dist/2020.js") as AjvLike;
    const ajv = new Ajv2020({ strict: false, validateFormats: false, allErrors: false });
    validator = ajv.compile(bundledSchema()) as (data: unknown) => boolean;
  }
  return validator;
}

/** The fetcher used when a caller passes none. */
export function defaultFetcher(): Fetcher {
  return new CachingFetcher(new DefaultFetcher(), CACHE_CAPS);
}

/** The provider behind a subject: the last two labels of a name with three or
 * more, else the name itself. A heuristic, stated as one. */
export function providerOf(hostname: string): string {
  const labels = hostname.split(".");
  return labels.length >= 3 ? labels.slice(-2).join(".") : hostname;
}

export interface VerifyIdentityOptions {
  fetcher?: Fetcher;
  /** The verifier's clock (UTC), used only to decide whether a published check has expired. */
  now?: Date;
  providers?: readonly string[];
  /** Seconds; capped at `TIMEOUT_SECONDS`. */
  timeout?: number;
}

export function observedAt(clock: Date): string {
  return clock.toISOString().replace(/\.\d{3}Z$/, "Z");
}

export async function verifyIdentity(
  subject: string,
  options: VerifyIdentityOptions = {},
): Promise<Verification> {
  return readIdentity(subject, options);
}

/** `verifyIdentity`, for a caller that has already read the key directory.
 * `directory` is that check, reported as it is, so a result describes the key
 * set its signature was checked against. */
export async function readIdentity(
  subject: string,
  options: VerifyIdentityOptions,
  directory?: Check,
): Promise<Verification> {
  const clock = options.now ?? new Date();
  const observed = observedAt(clock);
  const fetch = options.fetcher ?? defaultFetcher();
  const timeout = Math.min(options.timeout ?? TIMEOUT_SECONDS, TIMEOUT_SECONDS);

  let host: string;
  try {
    host = checkSubject(subject);
  } catch (error) {
    return new Verification({
      subject: subject.trim().toLowerCase(),
      provider: "",
      status: UNREACHABLE,
      status_source: "none",
      observed_at: observed,
      checks: [check("document.fetched", "unverified", (error as FetchError).detail)],
    });
  }

  const provider = providerOf(host);
  const checks: Check[] = [];

  if (options.providers !== undefined) {
    const allowed = options.providers.map((p) => p.toLowerCase());
    if (!allowed.some((p) => host === p || host.endsWith(`.${p}`))) {
      return new Verification({
        subject: host,
        provider,
        status: UNREACHABLE,
        status_source: "none",
        observed_at: observed,
        checks: [
          check(
            "document.fetched",
            "unverified",
            `${provider} is not among the providers this verifier accepts`,
          ),
        ],
      });
    }
  }

  const documentUrl = `https://${host}${DOCUMENT_PATH}`;
  let status = UNREACHABLE;
  let statusSource = "none";
  let document: Record<string, unknown> | null = null;

  try {
    const response = await fetch.get(documentUrl, {
      accept: DOCUMENT_MEDIA_TYPE,
      maxBytes: MAX_DOCUMENT_BYTES,
      timeout,
    });
    if (response.status === 404) {
      status = UNKNOWN;
      statusSource = "document";
      checks.push(
        check(
          "document.fetched",
          "verified",
          `404: no identity is published at this name${headerNote(response)}`,
          { source: documentUrl },
        ),
      );
    } else if (response.status !== 200) {
      checks.push(
        check(
          "document.fetched",
          "unverified",
          `HTTP ${response.status}; only 200 and 404 are answers`,
          { source: documentUrl },
        ),
      );
    } else {
      const [parsed, parseError] = parseJson(response);
      if (parsed === null) {
        checks.push(check("document.fetched", "invalid", parseError ?? "not JSON", { source: documentUrl }));
      } else {
        document = parsed;
        checks.push(
          check(
            "document.fetched",
            "verified",
            `HTTPS, 200, ${contentType(response)}, ${size(response)}`,
            { source: documentUrl },
          ),
        );
        checks.push(schemaCheck(document));
        checks.push(hostCheck(document, host));
        const published = document["status"];
        if (typeof published === "string" && published) {
          status = published;
          statusSource = "document";
        }
        checks.push(...ownerChecks(document, clock));
      }
    }
  } catch (error) {
    checks.push(check("document.fetched", "unverified", (error as FetchError).detail, { source: documentUrl }));
  }

  const directoryUrl = `https://${host}${DIRECTORY_PATH}`;
  checks.push(directory ?? (await readDirectory(fetch, directoryUrl, timeout))[0]);

  const statementUrl = `https://${host}${STATEMENT_PATH}`;
  checks.push(await statementCheck(fetch, statementUrl, timeout));

  return new Verification({
    subject: host,
    provider,
    status,
    status_source: statusSource,
    observed_at: observed,
    checks,
    document,
    unrecognised_members: unrecognisedMembers(document),
  });
}

function headerNote(response: Fetched): string {
  const wanted = ["x-content-type-options", "access-control-allow-origin"];
  const missing = wanted.filter((name) => response.header(name) === undefined);
  return missing.length === 0 ? "" : ` (without ${missing.join(", ")})`;
}

export function contentType(response: Fetched): string {
  return (response.header("content-type") ?? "no content-type").split(";")[0]!.trim();
}

function size(response: Fetched): string {
  const n = response.body.length;
  return n < 1024 ? `${n} B` : `${(n / 1024).toFixed(1)} kB`;
}

function parseJson(response: Fetched): [Record<string, unknown> | null, string | null] {
  if (!contentType(response).endsWith("json")) {
    return [null, `served as ${contentType(response)}, not JSON`];
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(response.body));
  } catch (error) {
    return [null, `not JSON: ${(error as Error).message}`];
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return [null, "not a JSON object"];
  }
  return [parsed as Record<string, unknown>, null];
}

function schemaCheck(document: Record<string, unknown>): Check {
  if (schemaValidator()(document)) {
    return check("document.schema", "verified", `agent-identity-document.schema.json ${SCHEMA_TAG}`);
  }
  return check(
    "document.schema",
    "invalid",
    `does not match agent-identity-document.schema.json ${SCHEMA_TAG}`,
  );
}

/** The top-level members this schema revision does not define, sorted by code
 * point so that both implementations list them alike. Informative: a relying
 * party ignores what it does not understand. */
function unrecognisedMembers(document: Record<string, unknown> | null): string[] {
  if (document === null) return [];
  const forms = bundledSchema()["$defs"] as Record<string, { properties: object }>;
  const known = new Set([
    ...Object.keys(forms["published"]!.properties),
    ...Object.keys(forms["suspended"]!.properties),
  ]);
  return Object.keys(document)
    .filter((name) => !known.has(name))
    .sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
}

function hostCheck(document: Record<string, unknown>, host: string): Check {
  const fqdn = document["fqdn"];
  if (fqdn === host) return check("document.host", "verified", `fqdn is ${host}`);
  return check("document.host", "invalid", `fqdn is ${pyRepr(fqdn)}, fetched from ${host}`);
}

/** Python's repr for the few shapes a document member can take, so the
 * detail matches the other implementation byte for byte. */
function pyRepr(value: unknown): string {
  if (typeof value === "string") return `'${value.replace(/\\/g, "\\\\").replace(/'/g, "\\'")}'`;
  if (value === undefined || value === null) return "None";
  if (typeof value === "boolean") return value ? "True" : "False";
  return JSON.stringify(value);
}

function ownerChecks(document: Record<string, unknown>, clock: Date): Check[] {
  const owner = document["owner"];
  if (typeof owner !== "object" || owner === null || Array.isArray(owner)) {
    const why =
      document["status"] === "suspended"
        ? "a suspended identity publishes no owner block"
        : "the document carries no owner block";
    return [check("owner.standing", "absent", why)];
  }
  const block = owner as Record<string, unknown>;
  const checks: Check[] = [];
  const verifications = Array.isArray(block["verifications"]) ? (block["verifications"] as unknown[]) : [];
  for (const entry of verifications) {
    if (typeof entry !== "object" || entry === null || typeof (entry as Record<string, unknown>)["type"] !== "string") {
      checks.push(check("owner.unknown", "invalid", "a check without a type"));
      continue;
    }
    const e = entry as Record<string, unknown>;
    const name = `owner.${e["type"] as string}`;
    const verifiedAt = e["verified_at"];
    const expiresAt = e["expires_at"];
    const parts: string[] = [];
    if (e["value"]) parts.push(`controls ${String(e["value"])}`);
    if (e["method"]) parts.push(String(e["method"]));
    if (e["verifier"]) parts.push(`by ${String(e["verifier"])}`);
    let detail = parts.join(", ");
    let outcome: Check["outcome"] = "verified";
    if (typeof verifiedAt !== "string" || parseTime(verifiedAt) === null) {
      outcome = "invalid";
      detail = "no readable verified_at";
    } else if (typeof expiresAt === "string") {
      const expiry = parseTime(expiresAt);
      if (expiry === null) {
        outcome = "invalid";
        detail = "unreadable expires_at";
      } else if (expiry.getTime() <= clock.getTime()) {
        outcome = "invalid";
        detail = `${detail ? `${detail}; ` : ""}expired ${expiresAt}`;
      }
    }
    const extra: { verified_at?: string; expires_at?: string } = {};
    if (typeof verifiedAt === "string") extra.verified_at = verifiedAt;
    if (typeof expiresAt === "string") extra.expires_at = expiresAt;
    checks.push(check(name, outcome, detail, extra));
  }
  const standing = block["standing"];
  if (typeof standing === "object" && standing !== null && (standing as Record<string, unknown>)["status"] === "active") {
    const since = (standing as Record<string, unknown>)["account_since"] ?? "?";
    checks.push(check("owner.standing", "verified", `account since ${String(since)}, active`));
  } else {
    checks.push(check("owner.standing", "invalid", "standing is not active"));
  }
  return checks;
}

export function parseTime(value: string): Date | null {
  // RFC 3339 only: a date-time with an offset or Z. Date.parse is broader
  // (it accepts "2026-10-02" alone), so require the time part.
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/i.test(value)) return null;
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? null : parsed;
}

/** Fetch and validate a key directory: the check, the Ed25519 keys, and the
 * `kid` and type of each key that was skipped.
 *
 * A key of a type this library does not read is skipped, not an error (RFC
 * 7517 section 5), so a signer can publish a newer key beside an Ed25519 one.
 * A key that claims to be Ed25519 and is malformed still makes the directory
 * `invalid`. Keys are returned only when the check is `verified`. A 404 or a
 * failed fetch is a discovery failure, `unverified`: not evidence about any
 * key a verifier already holds (draft section 6.10). */
export async function readDirectory(
  fetch: Fetcher,
  url: string,
  timeout: number,
): Promise<[Check, Record<string, unknown>[], Map<string, string>]> {
  let response: Fetched;
  try {
    response = await fetch.get(url, { accept: DIRECTORY_MEDIA_TYPE, maxBytes: MAX_DIRECTORY_BYTES, timeout });
  } catch (error) {
    const detail = `discovery failed: ${(error as FetchError).detail}`;
    return [check("keys.directory", "unverified", detail, { source: url }), [], new Map()];
  }
  const { fetchedAt } = response;
  const extra = fetchedAt === undefined ? { source: url } : { source: url, fetched_at: fetchedAt };
  const failed = (outcome: Outcome, detail: string): [Check, Record<string, unknown>[], Map<string, string>] => [
    check("keys.directory", outcome, detail, extra),
    [],
    new Map(),
  ];

  if (response.status !== 200) return failed("unverified", `discovery failed: HTTP ${response.status}`);
  if (contentType(response) !== DIRECTORY_MEDIA_TYPE) {
    return failed("invalid", `served as ${contentType(response)}, not ${DIRECTORY_MEDIA_TYPE}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(response.body));
  } catch (error) {
    return failed("invalid", `not JSON: ${(error as Error).message}`);
  }
  const entries = typeof parsed === "object" && parsed !== null ? (parsed as Record<string, unknown>)["keys"] : undefined;
  if (!Array.isArray(entries)) return failed("invalid", "no keys array");
  if (entries.length > MAX_DIRECTORY_KEYS) {
    return failed("invalid", `${entries.length} keys; at most ${MAX_DIRECTORY_KEYS} are read`);
  }

  const keys: Record<string, unknown>[] = [];
  const skippedTypes: string[] = [];
  const skipped = new Map<string, string>();
  for (const entry of entries as unknown[]) {
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
      return failed("invalid", "a key that is not an object");
    }
    const key = entry as Record<string, unknown>;
    if (typeof key["kty"] !== "string") return failed("invalid", "a key without kty");
    if (key["kty"] !== "OKP" || key["crv"] !== "Ed25519") {
      const kind = keyType(key);
      skippedTypes.push(kind);
      if (typeof key["kid"] === "string") skipped.set(key["kid"], kind);
      continue;
    }
    if (typeof key["x"] !== "string" || typeof key["kid"] !== "string") {
      return failed("invalid", "a key without x or kid");
    }
    keys.push(key);
  }

  const count = keys.length;
  let detail = count === 0 ? "no active keys" : `${count} active key${count !== 1 ? "s" : ""}`;
  if (skippedTypes.length > 0) {
    const kinds = [...new Set(skippedTypes)].sort().join(", ");
    detail += ` (${skippedTypes.length} skipped: unsupported type ${kinds})`;
  }
  return [check("keys.directory", "verified", detail, extra), keys, skipped];
}

/** A key's type for a message: `AKP`, `EC/P-256`. The values are the signer's,
 * so anything that does not look like a registered name is not repeated. */
function keyType(key: Record<string, unknown>): string {
  const names = "crv" in key ? [key["kty"], key["crv"]] : [key["kty"]];
  return names.map((n) => (typeof n === "string" && /^[A-Za-z0-9-]{1,32}$/.test(n) ? n : "unnamed")).join("/");
}

async function statementCheck(fetch: Fetcher, url: string, timeout: number): Promise<Check> {
  let response: Fetched;
  try {
    response = await fetch.get(url, { accept: "application/jose", maxBytes: MAX_DOCUMENT_BYTES, timeout });
  } catch (error) {
    return check("platform.statement", "unverified", `not fetched: ${(error as FetchError).detail}`, { source: url });
  }
  if (response.status === 404) {
    return check("platform.statement", "absent", "no signed statement is served for this document yet", {
      source: url,
    });
  }
  if (response.status !== 200) {
    return check("platform.statement", "unverified", `HTTP ${response.status}`, { source: url });
  }
  return check(
    "platform.statement",
    "unverified",
    "a statement is served, but this version does not verify statements yet",
    { source: url },
  );
}
