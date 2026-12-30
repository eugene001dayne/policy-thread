# 0003: Python version, project layout and dependencies

Date: 2026-12-17
Status: Accepted

## Context
Version 2.0 is a new Python package that users install with
pip. We need to fix the supported Python versions, where the
code lives and which libraries we depend on, because every
dependency is something we must trust and keep updated.

## Decision
- Supported Python: 3.11 and newer. Python 3.10 is end-of-life.
  We develop on the newest release and will test all supported
  versions in CI.
- Layout: code in src/policythread/, tests in tests/, and a
  pyproject.toml for packaging. The old files (main.py and the
  sdk folders) stay on this branch until the new package
  replaces them. The pre-2.0 tag keeps the old state.
- Runtime dependencies for the signed record:
  - cryptography: Ed25519 signing. Python's standard library
    has none. Widely used and actively maintained.
  - rfc8785: canonical JSON (RFC 8785) from Trail of Bits.
    Plain json.dumps is not valid canonical JSON.
- Storage uses sqlite3 from the standard library.
- pytest is for development only and is not shipped.
- Choices not made yet, each to get its own record: the HTTP
  server framework, the packaging tool and the license text.

## Intent
Keep the dependency list short and every entry justified.
Adding a runtime dependency needs a line in a decision record.

## Consequences
- rfc8785 accepts decimal numbers, but decision 0002 allows
  integers only. We enforce that ourselves and test it.
- rfc8785 was last released in September 2024. If it stops
  being maintained, the integers-only form we need is small
  enough to replace, and the RFC 8785 test vectors would guard
  the replacement.
- Users on Python 3.10 or older cannot install version 2.0.

## Amendments
- 2026-12-29: added the runtime dependency regex, for a time
  limit on rule patterns (decision 0009).
- 2026-12-29: added the runtime dependency waitress, to serve
  HTTP (decision 0011).
