# 0007: Recording the evaluation of one exchange

Date: 2026-12-28
Status: Accepted

## Context
append_record saves one record and expects the caller to prepare
salts and hashes. An exchange checked by several rules needs one
record per rule. Saving them one at a time can leave only some of
them, and storing the same input twice fails.

## Decision
One function records one exchange. It takes the input, the
output, any earlier turns, and one verdict per rule. Judging
finishes before it is called.

Each verdict holds:
- the rule: rule_id, rule_version, name, description,
  condition, severity (critical, high, medium or low) and
  on_violation (block, alert or log)
- result: passed, failed or not_evaluated
- reason: optional text
- judge: nothing, or model_id, judge_provider and
  judge_prompt_version

The recorder does the rest:
- All records, texts and rule wording are saved in one
  transaction, or nothing is. It returns the signed records, in
  the order given, only after the commit.
- exchange_id is a new UUIDv4.
- Input, output and context are each salted once and shared by
  the exchange's records. Each reason has its own salt. An empty
  reason counts as none.
- action: passed gives allow. failed and not_evaluated give the
  rule's on_violation. The caller cannot set it.
- context_hash covers the RFC 8785 form of the earlier turns, a
  list of {"role", "content"} text pairs in order, exactly as the
  judge saw them. No turns means null.
- rule_hash is the SHA-256 of the RFC 8785 form of name,
  description, condition, severity and on_violation. That exact
  wording is saved under its hash.
- engine_version is the package version.

It refuses, writing nothing: no verdicts, the same rule_id
twice, or any value outside what is listed here.

## Intent
A caller cannot leave an exchange half recorded or mislabel the
action, and every record points to wording an auditor can read.

## Alternatives rejected
- One transaction per rule: a crash could keep the passes and
  lose the failure.
- Saving rule wording later: records made meanwhile would point
  to rules nobody can read.
- Caller-supplied exchange_id: it could carry personal data into
  records that are never deleted, or be reused.

## Consequences
- Rule wording is never deleted, so it must hold no personal
  data.
- Conditions use whole numbers only (decision 0002).
- Keeping one rule_id and rule_version tied to one wording is
  left to the rules decision.
- The layout stays at version 1 because nothing is released.
  Databases made during development must be deleted.
