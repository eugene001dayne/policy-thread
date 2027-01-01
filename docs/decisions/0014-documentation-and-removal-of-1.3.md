# 0014: Documentation for 2.0, and removing 1.3.0

Date: 2026-12-31
Status: Accepted

## Context
The README still describes the hosted 1.3.0 service, and its
server files sit beside the 2.0 code.

## Decision
- README.md describes 2.0 only, including what a record does
  not prove. It says tamper-evident, never tamper-proof.
- The same README is the package description on PyPI.
- SECURITY.md asks for private reports. CHANGELOG.md lists what
  breaks.
- main.py, render.yaml, requirements.txt and .env.example are
  removed. The tags v1.3.0 and pre-2.0 keep them.
- Tests check the README against the code: its rules, commands,
  settings and routes.

## Intent
A newcomer can trust every line, and a change that makes the
README wrong fails a test.

## Alternatives rejected
- Keeping the old server until the release: it has no
  authentication and nobody should deploy it from here.

## Consequences
- Until 2.0.0 is published, the README says to install from the
  repository. The release removes that note.

## Amendments
- 2027-01-01: the examples in both READMEs are run by tests,
  including their output.
