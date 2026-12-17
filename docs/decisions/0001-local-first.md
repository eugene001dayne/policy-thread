# 0001: Run locally, with no hosted service

Date: 2026-12-17
Status: Accepted

## Context
Version 1.3.0 depends on a hosted API and database that we
can no longer keep running.

## Decision
Version 2.0 runs on the user's machine: one install, a local
SQLite file, no outside database or hosted service.

## Intent
Users own their tool and their data.

## Alternative rejected
Rebuilding the hosted setup: ongoing cost and upkeep.

## Consequences
- This is a breaking change, so it ships as 2.0.0.
- Users hold their own signing key. To show they have not
  rewritten history, they must share the latest hash earlier.
- JavaScript users also need the Python package.
- A cloud AI judge still receives the text. A local model
  avoids this.
