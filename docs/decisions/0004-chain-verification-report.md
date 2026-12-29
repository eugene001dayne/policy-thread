# 0004: Chain verification and its report

Date: 2026-12-20
Status: Accepted

## Context
Decision 0002 says what a verifier must check. This decision
fixes what it returns, because the report is what users,
auditors and the verification endpoint will see.

## Decision
verify_chain(records, public_keys, saved_head=None) returns a
plain dictionary, so it converts directly to JSON:
- ok: true when no problem was found
- records_total: how many records were given
- intact_through: sequence number of the last intact record,
  or null if none
- problem: null, or {position, reason}
- head: {sequence_number, record_hash} of the last intact
  record, or null
- anchor: not_given | matched | not_found

Checks run in this order for each record, and the first failure
is the reason: malformed, wrong_chain, bad_sequence, bad_link,
unknown_key, bad_signature. Position is the zero-based place in
the list, not the number the record claims for itself.

Checking stops at the first problem. After a break nothing
later can be trusted.

public_keys maps key identifiers to public keys, so records
signed by retired keys still verify.

saved_head is a record hash that someone saved earlier, outside
the database. anchor is "matched" when an intact record has
that hash, and "not_found" when none does, meaning history
before it was changed or cut.

## Intent
Say where and why a chain breaks, not only yes or no. The word
ok never means complete.

## Consequences
- An empty chain reports ok with records_total 0. Callers show
  it as "nothing to verify".
- A chain cut short, or rewritten from some point by the key
  holder, passes every internal check. Only a saved head
  exposes it, and tests show both cases.
- The report is public interface. Changing it needs an
  amendment here.

## Amendments
- 2026-12-29: verify_database (decision 0008) adds signers,
  key_pinned and the reasons altered_row, wording_missing,
  wording_altered and text_altered. verify_chain is unchanged.
