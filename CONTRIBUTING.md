# Contributing

- Open an issue before a pull request that changes the meaning of a member.
- Prose changes go to `spec/` and `draft/` together; they are the same text
  in two forms.
- Schema changes need an example that exercises them.
- A change that alters what a value means is a new `version`. Adding an
  optional member is not.
- By contributing prose you license it under CC BY 4.0; schemas, examples
  and code under Apache-2.0. Contributions to `draft/` are subject to the
  IETF Trust's provisions (BCP 78 and 79) once the draft is submitted.
- Be concrete. Every statement about another specification names the
  document and revision it was checked against.

## Releasing the verifier packages

`knownas-verify` is one name on two registries: the Python package on PyPI
and the TypeScript package on npm. `.github/workflows/release.yml` publishes
both when a tag `packages-v<version>` is pushed. No registry token is stored:
both registries trust that workflow through GitHub's OIDC identity.

1. Set the same version in `python/pyproject.toml`,
   `python/src/knownas_verify/__init__.py`, `typescript/package.json` (then
   `npm install` there, for the lock file) and `typescript/src/fetch.ts`, add
   a CHANGELOG entry, merge.
2. `git tag packages-v<version>` on that commit and push the tag.

The workflow refuses the release unless the tag matches both versions, the
bundled schemas equal `schema/`, and both test suites pass. A version that is
already on npm is left alone, so a failed run can be run again.

### The first release

The registries differ. **PyPI** accepts a publisher for a project that does
not exist yet; **npm** does not, so its first version is published by hand.
Until then neither name is reserved.

1. On PyPI, add a pending publisher: project `knownas-verify`, owner
   `authecity`, repository `agent-identity-document`, workflow `release.yml`,
   environment `pypi`.
2. In this repository's settings, create the environments `pypi` and `npm`.
   A required reviewer on each adds a click before anything is published.
3. Publish npm's first version from a clean checkout of the commit to be
   tagged: in `typescript/`, `npm ci`, `npm run build`, `npm test`,
   `npm login`, `npm publish --access public`.
4. Tag that same commit and push the tag. PyPI is published by the workflow;
   npm is found already published and skipped.
5. Shortly before the **second** release, add the trusted publisher on npm
   (the package's settings: this repository, `release.yml`, environment
   `npm`). npm drops a new one that is not used within two days.
