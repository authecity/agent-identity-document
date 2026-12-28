# Changelog

## 2026-12-28 (keys of other types, dropped queries, the key set's fetch time)

Both packages, still 0.2.0 and unpublished:

- A key of a type the library does not read is skipped, not an error. Until
  now one ML-DSA key beside an Ed25519 key made the whole directory
  `invalid`. `keys.directory` counts what it skipped. A key that claims to be
  Ed25519 and is malformed is still `invalid`.
- A signature by a key or `alg` the library does not support is `unverified`,
  with the reason; an unsupported `alg` was `invalid`. When a request carries
  several signatures, the first that can be checked is chosen.
- A query on the key directory's URL is dropped before the fetch, as the
  working group's text after -01 requires (its pull request 170).
- `keys.directory` gains `fetched_at`, when the key set was fetched. For a
  cached one that is earlier than the verification. `verify_request` reads
  the directory once, so the check describes the key set it used.
- `tests/`: the working group's dual-key vector (Ed25519 and ML-DSA-44), and
  a fixture with keys of two other types.

## 2026-12-28 (readers ignore members they do not understand; schema 1.1)

- `spec/`: a relying party MUST ignore any member it does not understand, at
  any depth. Until now the text said this only of unknown check *types*. A
  provider MUST NOT give an existing member a new meaning without a new
  `version`, and MUST NOT add members to `endpoints`, `contact` or the
  suspended document.
- `schema/`: `$id` is now `.../agent-identity-document/1.1.json`. The
  published document, `owner`, `standing` and each check are open
  (`additionalProperties: false` removed). `endpoints`, `contact` and the
  suspended form stay closed. Every defined member is validated as strictly
  as before, `version` stays `"1"`, and every document valid under the
  earlier schema is valid under this one.
- **If you copied the earlier schema and validate against it strictly,**
  update it: a document that carries a later member would fail there.
- `python/`, `typescript/`: 0.2.0, bundling this schema. The result gains
  `unrecognised_members`, the names of the top-level members this revision
  does not define. It is informative, never a failure, and never in
  `summarise`. Neither package had been published before this, so no strict
  reader was ever released.
- `tests/`: a fixture with unknown members at four depths. The
  `wrong-host-and-schema` fixture now breaks the schema with an `http`
  homepage, because the unknown member it used before is allowed.
- `typescript/`: the npm package is renamed from `@knownas/verify` to
  **`knownas-verify`**, the same name as on PyPI, before its first release.
  Nothing has been published under the old name, and this project will not
  publish there: do not install from the `@knownas` scope.
- Not changed here: the Internet-Draft source. The same paragraphs are
  queued for `-03`.

## 2026-11-15 (the verifier follows protocol draft -01)

- `python/`, `typescript/`: `verify_request` / `verifyRequest` follow
  `draft-ietf-webbotauth-httpsig-protocol-01` (29 October 2026) for the
  `Signature-Agent` value. It is now the URL of the signer's key directory,
  `https://<host>/.well-known/http-message-signatures-directory`, fetched as
  sent; before, only a bare origin was accepted and that URL came back
  `unverified`. A bare origin is still read as the directory on that host
  (the -00 form, which the draft's own vector and deployed signers still
  send) and `request.agent` says which form it saw. A member that carries
  parameters is ignored, as -01 requires: `;type=directory` no longer
  verifies. A key set at any other path, a port, credentials or a fragment
  is `unverified`. The detail text of `request.agent` changed.
- `python/`: `knownas_verify.testing.sign_request` takes `agent_url` (sent
  as given) beside `agent_origin`, exactly one of them; `directory_url(host)`
  builds the -01 value.
- `tests/vectors/web-bot-auth-httpsig-01.json`: Appendix E.2.1 of -01 (the
  member is keyed to the signature label, with a new signature), and one
  case of our own that sends the directory URL. Both packages run both.
- `interop/`: both directions also exchange the directory-URL form with
  Cloudflare's library, and `cloudflare.mjs` no longer sends `type`.
- Not changed here: the spec's "Signed requests" paragraph still calls the
  bare origin the natural value. It is queued for the next draft.

## 2026-10-31 (draft -02 posted; expires 2027-05-04)

- `draft-alla-agent-identity-document-02` posted at the IETF Datatracker
  (submission 171536, confirmed by the author): https://datatracker.ietf.org/doc/draft-alla-agent-identity-document/02/

- `draft/`: the source is renamed `-02` and carries the changes queued since
  `-01` (see its "Changes since -01"): no `submissiontype`; ANS described per
  ANS-0, cited at a pinned commit, with the lifecycle difference named; new
  "Hosted key directories", "Signature Agent Cards" and "Client
  classification" subsections; an empty key set on suspension; deprecation
  headers on the old path; the `github` check type; the correlation
  paragraph in the privacy considerations. The `-01` renders are removed:
  the IETF archive is the record.
- `spec/`: the same text, with the new references listed.
- `README.md`: points at the `-02` source.

## 2026-10-23 (wording)

- `python/`, `typescript/`: `summarise` words a domain check as "Owner
  controls the domain name acme.example, …", parallel to the GitHub line,
  so a reader new to DNS is not left to guess what `acme.example` is.
  The spec's example sentence says the same. Expected results regenerated.

## 2026-10-23 (the `github` check type)

- `spec/`: the owner block defines a third check type, `github` (the
  account holder authorized the provider as that GitHub account; `value`
  is the login as last read, `method` is `oauth`), and the privacy
  considerations say what it publishes. No schema change: `type` was
  already an open string, and unknown types were already ignored.
- `tests/`: a fixture with a `github` check, and its expected result.
- `python/`, `typescript/`: `summarise` words a `github` check as "Owner
  controls the GitHub account @login, checked …". The check itself was
  already reported as `owner.github`.

## 2026-10-21 (release workflow)

- `.github/workflows/release.yml`: a `packages-v<version>` tag publishes
  `knownas-verify` to PyPI and to npm through trusted publishing, after checking the tag against both versions, the bundled
  schemas against `schema/`, and both test suites. Nothing is released yet;
  CONTRIBUTING.md has the steps for the first one.

## 2026-10-14 (integrations)

- `integrations/`: three worked examples that refuse unverified agents and
  name the check that failed: a FastAPI dependency
  (`knownas_identity("owner.domain")`), an Express middleware
  (`knownasVerify({ require: ["owner.domain"] })`), and a stateless
  Streamable HTTP MCP server behind that middleware, so an unverified agent
  never reaches a tool. Each has offline tests; a workflow runs them.
- `python/`: `knownas_verify.testing` (`sign_request`, `recorded_provider`,
  `minimal_document`, `TEST_KEY`) for testing code that verifies agents;
  the interop run uses it. The test-only signer file is gone.

## 2026-10-14 (verifier library, TypeScript)

- `typescript/`: `@knownas/verify` 0.1.0, the TypeScript and Node twin of
  `knownas-verify`: `verifyIdentity`, `verifyRequest`, `require`,
  `assertVerified`, `summarise`, the same fetch limits, the same Structured
  Fields subset, Ed25519 through WebCrypto, the schema bundled at
  `v1.0.1-draft`. Its suite reproduces every file in `tests/expected` byte
  for byte and verifies the draft's E.2 vectors with byte-identical
  signature bases. One dependency, `ajv`.
- `python/`: the `document.schema` detail no longer quotes the validator's
  message (validators word them differently); it names the schema and tag.
  `tests/expected` regenerated for that one line.
- A workflow runs the TypeScript package on Node 22 and 24.

## 2026-10-14 (verifier library, signed requests)

- `python/`: `verify_request(request)` verifies one Web Bot Auth signature
  (RFC 9421 under `draft-ietf-webbotauth-httpsig-protocol-00`, the revision
  the reference implementation pins) and then reads the signer's identity.
  Key lookup by the (URL, key) pair from the directory of the covered
  `Signature-Agent` member; required `created`, `expires`, `keyid` and
  `tag`; `kid` recomputed as the JWK thumbprint; discovery failure is
  `unverified`; published test keys refused unless testing; Ed25519 only.
  A strict Structured Fields subset (`sf.py`) replaces a dependency;
  `cryptography` is added for Ed25519.
- `tests/vectors/web-bot-auth-httpsig-00.json`: the draft's Appendix E.2
  vectors as shared test data (signature bases match byte for byte).

## 2026-10-14 (verifier library, lookup)

- `python/`: `knownas-verify` 0.1.0, the verifier library's lookup half.
  `verify_identity(hostname)` reads the document, validates it against the
  schema at `v1.0.1-draft`, reports each owner check with its dates, reads
  the Web Bot Auth key directory, and reports the provider's signed statement
  as absent until providers serve one. Four outcomes per check (`verified`,
  `invalid`, `unverified`, `absent`); `status` is the document's own, or
  `unknown` (a 404) or `unreachable`. No trust flag. `require()` and
  `summarise()` as the reference implementation's ADR 0049 describes.
  Fetches are HTTPS only, bounded, follow no redirects and refuse non-public
  addresses. `verify_request` (signed requests) follows in the next release.
- `tests/fixtures` and `tests/expected`: eight recorded cases every
  implementation must reproduce.
- A GitHub Actions workflow runs the package's lint, type check and tests on
  Python 3.11 to 3.13.

## 2026-10-09 (draft -01)

- `endpoints` lists a service only while the provider routes it to a live
  origin; a reserved but unrouted service hostname is not listed. Follows the
  reference implementation's ADR 0041 (live since 2026-10-07). The `-00`
  text says "one member per service hostname the identity owns".
- The draft source is renamed `-01` and gains a "Changes since -00"
  appendix. The README names the `web-bot-auth@ietf.org` list and the IANA
  registry's GitHub issues.

## 2026-10-03

- First public text of version 1, derived from the knownAs.dev reference
  implementation: the document's members, the suspended form, the `owner`
  block with itemised checks, lifecycle status, provider practices, and the
  relationship to A2A agent cards, Web Bot Auth and ANS.
- JSON Schema (2020-12) and two examples.
- Internet-Draft source, `draft-alla-agent-identity-document-00`, not yet
  submitted.
- Proposes the well-known suffix `agent-identity.json`; the reference
  implementation still serves `agent.json` and will serve both during a
  transition.
