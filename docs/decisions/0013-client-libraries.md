# 0013: Client libraries

Date: 2026-12-31
Status: Accepted

## Context
The 1.3.0 libraries call a hosted service that 2.0 does not
have, with no authentication.

## Decision
Python: policythread.client.Client, part of the package, using
the standard library only. It replaces sdk-python.

JavaScript and TypeScript: the npm package policythread, in
sdk-js, for Node 22 or newer, with type definitions and no
dependencies.

Both offer health, check, verify, records and rules.
- The address is http://127.0.0.1:8787 unless given. http is
  only allowed to this computer, and redirects are not followed.
- The token is the one given, else POLICYTHREAD_TOKEN, else the
  api-token file of the data folder.
- Every failure raises an error. A check answer without a known
  action is a failure, so it can never be read as allow.

CI tests the JavaScript library on Node 22, 24 and 26.

## Intent
Calling it takes three lines, and a problem stops the caller
instead of letting an answer through.

## Alternatives rejected
- Returning allow when the server cannot be reached.
- A browser library: the server refuses web pages.
- A separate PyPI package for the client: one install is
  simpler.

## Consequences
- The caller decides what to do with an error. The safe choice
  is to block.
- The find-the-data-folder rules exist in two languages.
