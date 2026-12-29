# 0006: Storing the chain in SQLite

Date: 2026-12-20
Status: Accepted

## Context
Records need a home that survives restarts, copes with requests
arriving at the same moment, can be searched, and needs no
separate database server (decision 0001).

## Decision
One SQLite file, policythread.db, in the data folder from
decision 0005, using Python's built-in sqlite3. It needs SQLite
3.31 or newer for generated columns. The program checks this at
start and says so if the version is too old.

Tables:
- meta: the chain_id and creation time. PRAGMA user_version
  marks the layout version, and a newer layout is refused.
- records: one row per record. record_json is the exact signed
  record and the only authoritative copy. sequence_number is the
  primary key. record_hash and prev_hash are unique. Searchable
  columns (exchange_id, rule_id, result, action, timestamp) are
  generated from record_json by the database, so they can never
  disagree with it.
- texts: the original input, output, context and explanation
  text, each with its salt, keyed by its hash. Kept apart from
  records so text can be deleted without touching the chain
  (decision 0002).
- public_keys: every public key that has signed a record, so old
  records still verify after a key is replaced.

Adding a record:
1. Anything slow, such as calling the AI judge, finishes first.
2. The content is checked (decision 0002).
3. BEGIN IMMEDIATE takes the single write lock.
4. The last record is read, the new one is linked and signed,
   and the record, texts and key are inserted and committed.
   The lock is held for milliseconds.
5. The caller gets a verdict only after the commit. On any
   failure nothing is written and the caller gets an error,
   never a verdict without a record.

A fork in the chain is blocked three ways: only one writer at a
time, sequence_number is the primary key, and prev_hash is unique.

Settings: WAL journal, so readers never block the writer;
synchronous FULL, so committed means on disk; foreign keys on;
a busy timeout of five seconds.

Triggers refuse UPDATE and DELETE on records. This protects
against our own mistakes and casual edits. It is not a defence
against someone with access to the file, who can remove the
triggers. The defence is the signatures, the chain and a saved
head hash.

Deleting text removes rows from texts only. Records stay.
Backups use SQLite's online backup, together with the key file.

## Intent
Everything in one file the user can see and back up. Two
requests can never share a position in the chain. Text can go
while the proof stays.

## Alternatives rejected
- A separate database server: breaks local-first.
- Plain files: concurrent writes and searching are hard.
- Searchable columns written by our code: they could disagree
  with the signed record.

## Consequences
- Writes happen one at a time. We will measure speed before
  claiming any figure.
- The first verifier loads the whole chain. Later it must read
  in batches.
- exchange_id and rule_id are stored in plain text inside
  records, so callers must not put personal data in them.
- Records are kept forever. Only texts can be deleted.

## Amendments
- 2026-12-22: the database file is created readable only by its
  owner on Linux and macOS, because it holds the texts. The
  database itself also enforces that only the first record has
  no previous hash, that hashes are 64 characters and that a
  record is valid JSON.
- 2026-12-28: one exchange is written in one transaction
  (decision 0007): all its records, texts and rule wording, or
  nothing. A new table, rule_texts, holds each rule's wording,
  keyed by rule_hash.
