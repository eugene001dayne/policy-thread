# 0015: Releasing

Date: 2026-12-31
Status: Accepted

## Context
1.3.0 was published by hand. Users cannot tell which source a
package was built from.

## Decision
Pushing a tag vX.Y.Z runs .github/workflows/release.yml:
1. The tag must match the version of both packages and be on
   main.
2. All tests run.
3. The packages are built once, with no right to publish.
4. PyPI: published after a maintainer approves the pypi
   environment, with trusted publishing and attestations.
5. npm: only staged (npm stage publish). A maintainer approves
   it on npmjs.com with two-factor authentication.

No registry token is stored anywhere.

## Intent
Every published file can be traced to a commit, and no single
push puts a package in front of users.

## Alternatives rejected
- Long-lived tokens in repository secrets.
- Publishing to npm directly from the workflow.

## Consequences
- The trusted publishers and the environments are set up by
  hand on PyPI, npm and GitHub.
- An npm trusted publisher that does not publish within 2 days
  of being made expires.
- A published version can never be replaced. A mistake needs a
  new version.
