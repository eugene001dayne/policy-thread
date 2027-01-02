# Changes

## Unreleased

- LiteLLM proxy guardrail (`docs/litellm.md`).
- `serve --allow-host` to accept another Host name.

## 2.0.0

A rewrite. Nothing from 1.x carries over, including its data.

### Breaking
- No hosted service. PolicyThread runs on your machine.
- "Policies" are now rules, saved as numbered versions.
- The HTTP routes, both client libraries and the database are new.
- `log_only` is now `log`. A rule that cannot be checked is
  `not_evaluated`, never passed.
- Webhooks, batch and session evaluation, violation tracking, simulation,
  statistics and the ChainThread bridge are not in 2.0.0.

### Added
- Signed, hash-chained record of every check, with `verify`.
- Your choice of judge model, including local ones.
- A local server with a token, and Python and JavaScript clients.
