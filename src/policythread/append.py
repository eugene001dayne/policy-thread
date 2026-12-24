"""Adding a record to the stored chain (decision 0006)."""

import json
import sqlite3

from policythread.canonical import canonical_bytes
from policythread.chain import make_record, record_hash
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


def _text_rows(content, texts):
    """Check the texts against the content and return rows to store."""
    rows = []
    seen = set()
    for text in texts:
        if not isinstance(text, dict) or set(text) != {"kind", "salt", "body"}:
            raise ValueError("a text needs exactly: kind, salt, body")
        kind = text["kind"]
        if kind not in _TEXT_FIELDS:
            raise ValueError(f"text kind must be one of {sorted(_TEXT_FIELDS)}")
        if kind in seen:
            raise ValueError(f"more than one {kind} text")
        seen.add(kind)
        expected = content[_TEXT_FIELDS[kind]]
        if expected is None:
            raise ValueError(f"the record has no {kind} hash for this text")
        digest = text_hash(text["salt"], text["body"])
        if digest != expected:
            raise ValueError(f"the {kind} text does not match its hash")
        rows.append((digest, kind, text["salt"], text["body"]))
    return rows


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


def _insert(connection, private_key, content, rows, now):
    chain_id = connection.execute(
        "SELECT value FROM meta WHERE key = 'chain_id'"
    ).fetchone()
    if chain_id is None:
        raise StoreError("the database has no chain_id")
    previous = _last_record(connection)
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
    connection.execute(
        "INSERT OR IGNORE INTO public_keys (kid, jwk, first_used_at) VALUES (?, ?, ?)",
        (
            key_id(private_key.public_key()),
            canonical_bytes(public_jwk(private_key.public_key())).decode("utf-8"),
            record["timestamp"],
        ),
    )
    for row in rows:
        connection.execute(
            "INSERT INTO texts (hash, kind, salt, body) VALUES (?, ?, ?, ?)", row
        )
    return record


def append_record(connection, private_key, content, texts=(), now=None):
    """Add one record to the end of the chain, all or nothing.

    content: the record's own fields (decision 0002). texts: the original
    texts to keep, each {"kind", "salt", "body"}, matching the hashes in
    content. Returns the signed record, only after it is committed.
    """
    validate_content(content)
    rows = _text_rows(content, texts)
    try:
        connection.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError as error:
        raise StoreError("the database is busy; nothing was written") from error
    try:
        record = _insert(connection, private_key, content, rows, now)
        connection.execute("COMMIT")
    except BaseException:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        raise
    return record
