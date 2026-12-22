# 0002: Signed, hash-chained record for every check

Date: 2026-12-17
Status: Accepted

## Context
PolicyThread must be able to show that a rule was checked
against an exchange, with what result, and that the records
were not changed or removed afterwards. Version 1.x links
records by hash but does not sign them.

## Decision
One record per rule per exchange, in one chain per install.
Every field is always present, and is null when not applicable.

Fields:
- format_version: 1
- record_id: UUIDv4
- chain_id: UUIDv4, created at first use of an install
- sequence_number: integer from 0, with no gaps
- prev_hash: record_hash of the previous record, null at start
- timestamp: RFC 3339, UTC, milliseconds
- exchange_id: groups records from the same exchange
- input_hash, output_hash, context_hash: see "Text hashes"
- rule_id, rule_version, rule_hash
- result: passed | failed | not_evaluated
- action: allow | log | alert | block
- model_id, judge_provider, judge_prompt_version: null when
  no AI judge was used
- reason_hash: salted, like the text hashes
- engine_version
- sig_alg: "Ed25519"
- signer_kid: RFC 7638 thumbprint of the public key
- signature: added last

Action: passed gives allow. failed or not_evaluated follows
the rule's setting (block, alert or log).

## Sealing
1. Serialize every field except signature with RFC 8785 (JCS),
   using a conformant library, not plain json.dumps.
2. Take the SHA-256 of those bytes and sign it with Ed25519.
   Encode as base64url without padding.
3. record_hash is the SHA-256 of the JCS form of the complete
   record, including the signature. The next record stores it
   as prev_hash.
Numbers in records are integers only.

## Text hashes
Each hash is the SHA-256 of a random 32-byte salt followed by
the text. The text and its salt are stored in a separate table.
Deleting both leaves every record verifiable, and the hash
cannot be guessed.

## Writing
A record is written in one short transaction after the judge
has answered. No verdict is returned unless its record is saved.

## Verification
Recompute every hash, check every signature, and check that
sequence numbers have no gaps. The report says "intact through
record N". It says "complete" only when compared with a head
hash saved somewhere else.

## Keys
The private key is created on first run in the user's data
directory. It is never stored in the database or in Git. Old
public keys are kept so older records still verify.

## Naming
Names follow the IETF Agent Audit Trail draft where the meaning
is the same. We do not claim conformance with it.

## What this does not prove
- That every exchange was sent for checking.
- That the judge was right.
- That the time is accurate. It comes from the user's clock.
- That the key holder did not rewrite or trim their own
  history, unless a head hash was saved elsewhere earlier.

## Alternatives rejected
- One chain per rule: a rule's whole history could vanish.
- Unsalted hashes of short text: they can be guessed.
- Replacing deleted records with tombstones: it breaks links.

## Amendments
- 2026-12-19: whole numbers are limited to -(2^53 - 1) through
  2^53 - 1. Larger numbers cannot be written identically on
  every system. Enforced by tests/test_canonical.py.
- 2026-12-20: hashes stored in records (prev_hash, input_hash,
  output_hash, context_hash, rule_hash, reason_hash) are 64
  lowercase hexadecimal characters. Signatures and key
  identifiers stay base64url without padding.
- 2026-12-22: the content of format_version 1 is checked strictly
  before a record is made. Every field is present and no other
  field exists. Hashes are 64 lowercase hex characters.
  rule_version is a whole number of at least 1. result and
  action use the listed values. A passed result goes with
  allow; failed and not_evaluated go with log, alert or block.
  model_id, judge_provider and judge_prompt_version are all null
  or all set.
