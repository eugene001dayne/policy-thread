# 0011: The local server

Date: 2026-12-29
Status: Accepted

## Context
Only Python code and the command line can use the checks. Other
programs need them over HTTP, with the records queryable and the
chain verifiable while it runs. 1.3.0 had no authentication and
allowed any web page to call it.

## Decision
policythread serve [--port 8787] [--data DIR] serves on
127.0.0.1 only, with waitress.

- GET /health: status and version, no token
- POST /v1/check {"input", "output"}: the result of
  check_exchange
- GET /v1/verify?head=&key_id=: the report of decision 0008
- GET /v1/records?after=&limit=&exchange_id=: signed records,
  oldest first, at most 1000 at a time
- GET /v1/rules: the saved rules

Everything except /health needs "Authorization: Bearer TOKEN".
The token is made on first start and kept in the api-token file
of the data folder. It is never printed.

Requests are refused when the Host is not this computer, so a
web page cannot reach the server through its own name. No CORS
headers are sent. A POST must be application/json and at most
1,000,000 bytes, with exactly the fields listed.

Answers: 200 for a finished check even when it says block; 400,
401, 403, 404, 405, 409 (no active rules), 413, 415 for a
refused request; 503 when the database cannot be used; 500
otherwise, without details.

A setup mistake, such as a half set judge, stops the start.

## Intent
Any program on this computer can use PolicyThread, and nothing
else can.

## Alternatives rejected
- A web framework: five routes do not need one.
- Python's http.server: its documentation advises against
  using it to serve.
- A --host option: serving other machines needs encryption and
  its own decision.
- Printing the token: terminal output gets shared.

## Consequences
- Another program of the same user can read the token file, as
  it can read the signing key.
- Rules are still changed with the command line.
- A request with a slow judge holds one of 8 threads.
