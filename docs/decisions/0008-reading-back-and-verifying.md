# 0008: Reading the chain back and verifying it

Date: 2026-12-29
Status: Accepted

## Context
The chain, the keys, the texts and the rule wording are stored,
but nothing reads them back. Someone who can write to the
database can also replace the public keys inside it, so the
database alone cannot say who signed it.

## Decision
verify_database(connection, saved_head=None, trusted_kids=())
reads one consistent snapshot and returns the report of
decision 0004, plus:
- signers: the key identifiers of the intact records
- key_pinned: whether trusted_kids were given

Keys come from the public_keys table. Each identifier is worked
out again from the key itself. With trusted_kids, only those
keys are accepted.

After the checks of decision 0004, for each record:
- altered_row: the stored text is not exactly the record's
  RFC 8785 form, or a stored column disagrees with it
- wording_missing, wording_altered: the rule wording behind
  rule_hash
- text_altered: a kept text no longer matches its hash
A row that cannot be read as a record is malformed. A text that
was removed is not a problem: people may delete personal data.

Commands:
- policythread verify [--data DIR] [--head HASH]
  [--key-id ID] [--json]
- policythread head [--data DIR]: prints the head hash and key
  identifier to save somewhere else

Exit codes: 0 no problem found, 1 a problem or a saved head
that is missing, 2 it could not run. Both commands only read:
they never create a database or a key.

## Intent
Anyone can check the history with one command, and is told what
that check cannot show without a head and a key identifier that
were saved elsewhere.

## Alternatives rejected
- Trusting whatever key the database holds, without saying so.
- Opening the database for writing: a mistyped folder would
  make a new, empty chain that reports no problem.

## Consequences
- The whole chain is loaded into memory. Very large chains
  will need a streaming check.
- The shape of each record's fields is not checked again.
