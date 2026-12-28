// Every recorded fixture produces exactly the expected result the Python
// implementation produced; the two are one contract.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { FORBIDDEN_WORDS, summarise, verifyIdentity } from "../src/index.ts";
import { SCHEMA_URL } from "../src/identity.ts";
import { REPO, fixtureClock, fixtureNames, loadExpected, loadFixture, recorded } from "./helpers.ts";

for (const name of fixtureNames()) {
  test(`fixture ${name} matches tests/expected/${name}.json`, async () => {
    const fixture = loadFixture(name);
    const fetcher = recorded(fixture);
    const v = await verifyIdentity(fixture.subject, { fetcher, now: fixtureClock(fixture) });
    const actual = JSON.parse(JSON.stringify({ verification: v, summary: summarise(v) }));
    assert.deepEqual(actual, loadExpected(name));
    const host = fixture.subject;
    for (const url of fetcher.calls) {
      assert.ok(
        [
          `https://${host}/.well-known/agent-identity.json`,
          `https://${host}/.well-known/http-message-signatures-directory`,
          `https://${host}/.well-known/agent-identity-statement.jws`,
        ].includes(url),
        `unexpected fetch ${url}`,
      );
    }
  });

  test(`fixture ${name}: no forbidden word, no trust field`, async () => {
    const fixture = loadFixture(name);
    const v = await verifyIdentity(fixture.subject, { fetcher: recorded(fixture), now: fixtureClock(fixture) });
    const text = summarise(v).join(" ").toLowerCase();
    for (const word of FORBIDDEN_WORDS) assert.ok(!text.includes(word), `${word} in ${text}`);
    const flat = JSON.stringify(v).toLowerCase();
    for (const field of ['"trusted"', '"score"', '"level"', '"ok"']) assert.ok(!flat.includes(field));
    for (const c of v.checks) assert.ok(["verified", "invalid", "unverified", "absent"].includes(c.outcome));
  });
}

test("the bundled schema is the repository's schema", () => {
  const bundled = JSON.parse(readFileSync(SCHEMA_URL, "utf8"));
  const root = JSON.parse(readFileSync(`${REPO}schema/agent-identity-document.schema.json`, "utf8"));
  assert.deepEqual(bundled, root);
});

const read = (name: string, change: (body: any) => void = () => {}) => {
  const fixture = structuredClone(loadFixture(name)) as any;
  change(fixture.responses[`https://${fixture.subject}/.well-known/agent-identity.json`].body);
  return verifyIdentity(fixture.subject, { fetcher: recorded(fixture), now: fixtureClock(fixture) });
};

test("unknown members change no check and no summary", async () => {
  const [plain, grown] = [await read("active"), await read("unknown-members")];
  assert.deepEqual(grown.unrecognised_members, ["another_future_member", "x_future_member"]);
  assert.deepEqual(plain.unrecognised_members, []);
  // The first check states the document's size, which does differ.
  assert.deepEqual(grown.checks.slice(1), plain.checks.slice(1));
  assert.deepEqual(summarise(grown), summarise(plain));
});

for (const [name, place] of [["active", "endpoints"], ["active", "contact"], ["suspended", null]] as const) {
  test(`the closed objects stay closed: ${place ?? "the suspended document"}`, async () => {
    const plain = await read(name);
    const v = await read(name, (body) => {
      (place === null ? body : body[place]).x_future_member = "https://x.example";
    });
    assert.equal(v.check("document.schema")?.outcome, "invalid");
    assert.equal(v.status, plain.status);
    assert.deepEqual(v.outcomes("owner."), plain.outcomes("owner."));
    assert.deepEqual(v.unrecognised_members, place === null ? ["x_future_member"] : []);
  });
}
