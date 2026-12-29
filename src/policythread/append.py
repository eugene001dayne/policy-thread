"""Adding a record to the stored chain (decision 0006)."""

import json
import sqlite3

from policythread.canonical import canonical_bytes
from policythread.chain import make_record, record_hash
from policythread.rules import seal_rule
from policythread.schema import validate_content
from policythread.signing import key_id, public_jwk
from policythread.store import StoreError
from policythread.texts import text_hash

# The kind of text and the record field that holds its hash.
_TEXT_FIELDS = {
    "input": "input_hash",
    "output": "output_hash",
    "context": "context_hash",
    "reason": "reason_hash",
}

# Fields that every record of one exchange has in common.
_SHARED_FIELDS = ("exchange_id", "input_hash", "output_hash", "context_hash")


def _text_rows(contents, texts):
    """Check the texts against the records and return rows to store."""
    rows = []
    seen = set()
    for text in texts:
        if not isinstance(text, dict) or set(text) != {"kind", "salt", "body"}:
            raise ValueError("a text needs exactly: kind, salt, body")
        kind = text["kind"]
        if kind not in _TEXT_FIELDS:
            raise ValueError(f"text kind must be one of {sorted(_TEXT_FIELDS)}")
        field = _TEXT_FIELDS[kind]
        expected = {c[field] for c in contents if c[field] is not None}
        if not expected:
            raise ValueError(f"the record has no {kind} hash for this text")
        digest = text_hash(text["salt"], text["body"])
        if digest not in expected:
            raise ValueError(f"the {kind} text does not match its hash")
        if digest in seen:
            raise ValueError(f"more than one {kind} text")
        seen.add(digest)
        rows.append((digest, kind, text["salt"], text["body"]))
    return rows


def _wording_rows(contents, wording):
    """Check each rule wording against the records and return rows to store."""
    expected = {c["rule_hash"] for c in contents}
    rows = {}
    for rule in wording:
        digest, body = seal_rule(rule)
        if digest not in expected:
            raise ValueError("no record points to this rule wording")
        rows[digest] = body
    return list(rows.items())


def _last_record(connection):
    """The last stored record, or None. Refuses one that was altered."""
    row = connection.execute(
        "SELECT sequence_number, record_json, record_hash FROM records"
        " ORDER BY sequence_number DESC LIMIT 1"
    ).fetchone()
    if row is None:
        return None
    sequence_number, text, stored_hash = row
    record = json.loads(text)
    if record_hash(record) != stored_hash or record["sequence_number"] != sequence_number:
        raise StoreError("the last record has been altered; nothing was added")
    return record


def _insert(connection, private_key, contents, rows, wording_rows, now):
    chain_id = connection.execute(
        "SELECT value FROM meta WHERE key = 'chain_id'"
    ).fetchone()
    if chain_id is None:
        raise StoreError("the database has no chain_id")
    previous = _last_record(connection)
    records = []
    for content in contents:
        record = make_record(content, previous, chain_id[0], private_key, now=now)
        connection.execute(
            "INSERT INTO records (sequence_number, record_json, record_hash, prev_hash)"
            " VALUES (?, ?, ?, ?)",
            (
                record["sequence_number"],
                canonical_bytes(record).decode("utf-8"),
                record_hash(record),
                record["prev_hash"],
            ),
        )
        records.append(record)
        previous = record
    connection.execute(
        "INSERT OR IGNORE INTO public_keys (kid, jwk, first_used_at) VALUES (?, ?, ?)",
        (
            key_id(private_key.public_key()),
            canonical_bytes(public_jwk(private_key.public_key())).decode("utf-8"),
            records[0]["timestamp"],
        ),
    )
    for row in rows:
        connection.execute(
            "INSERT INTO texts (hash, kind, salt, body) VALUES (?, ?, ?, ?)", row
        )
    for row in wording_rows:
        # Not "OR IGNORE": that would also skip a row that fails a CHECK.
        connection.execute(
            "INSERT INTO rule_texts (hash, body) VALUES (?, ?)"
            " ON CONFLICT (hash) DO NOTHING",
            row,
        )
    return records


def append_records(connection, private_key, contents, texts=(), now=None, wording=()):
    """Add the records of one exchange to the chain, all or nothing.

    contents: each record's own fields (decision 0002), in order; they
    must share the exchange and its texts. texts: the original texts to
    keep, each {"kind", "salt", "body"}, matching a hash in contents.
    wording: the rule wording behind the rule_hash values (see rules).
    Returns the signed records, only after they are committed.
    """
    contents = list(contents)
    if not contents:
        raise ValueError("there is no record to add")
    for content in contents:
        validate_content(content)
    for field in _SHARED_FIELDS:
        if any(c[field] != contents[0][field] for c in contents):
            raise ValueError(f"records must belong to one exchange: {field} differs")
    rows = _text_rows(contents, texts)
    wording_rows = _wording_rows(contents, wording)
    try:
        connection.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError as error:
        raise StoreError("the database is busy; nothing was written") from error
    try:
        records = _insert(
            connection, private_key, contents, rows, wording_rows, now
        )
        connection.execute("COMMIT")
    except BaseException:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        raise
    return records


def append_record(connection, private_key, content, texts=(), now=None):
    """Add one record to the chain. See append_records."""
    return append_records(connection, private_key, [content], texts, now)[0]
