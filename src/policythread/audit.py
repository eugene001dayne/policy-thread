"""Read the stored chain back and check it (decision 0008)."""

import hashlib
import json

from policythread.canonical import canonical_bytes
from policythread.chain import record_hash
from policythread.signing import key_id, public_key_from_jwk
from policythread.texts import text_hash
from policythread.verify import verify_chain

_TEXT_FIELDS = {
    "input_hash": "input",
    "output_hash": "output",
    "context_hash": "context",
    "reason_hash": "reason",
}


def _public_keys(connection, trusted_kids):
    """Key identifier -> public key, worked out from each stored key."""
    keys = {}
    for (stored,) in connection.execute("SELECT jwk FROM public_keys"):
        try:
            key = public_key_from_jwk(json.loads(stored))
        except (TypeError, ValueError):
            continue  # its records will report unknown_key
        keys[key_id(key)] = key
    if trusted_kids:
        keys = {kid: key for kid, key in keys.items() if kid in trusted_kids}
    return keys


def _read_record(text):
    """The record held in a row, or None if the row is not one."""
    try:
        record = json.loads(text)
        canonical_bytes(record)
    except (TypeError, ValueError):
        return None
    return record if isinstance(record, dict) else None


def _stored_problem(connection, record, row):
    """What is wrong with a row or with what it points to, or None."""
    sequence_number, text, stored_hash, stored_prev = row
    if (
        canonical_bytes(record).decode("utf-8") != text
        or record_hash(record) != stored_hash
        or record.get("prev_hash") != stored_prev
        or record.get("sequence_number") != sequence_number
    ):
        return "altered_row"

    rule_hash = record.get("rule_hash")
    wording = connection.execute(
        "SELECT body FROM rule_texts WHERE hash = ?", (str(rule_hash),)
    ).fetchone()
    if wording is None:
        return "wording_missing"
    if (
        not isinstance(wording[0], str)
        or hashlib.sha256(wording[0].encode("utf-8")).hexdigest() != rule_hash
    ):
        return "wording_altered"

    for field, kind in _TEXT_FIELDS.items():
        digest = record.get(field)
        if digest is None:
            continue
        kept = connection.execute(
            "SELECT kind, salt, body FROM texts WHERE hash = ?", (str(digest),)
        ).fetchone()
        if kept is None:
            continue  # deleted texts are allowed
        try:
            matches = kept[0] == kind and text_hash(kept[1], kept[2]) == digest
        except ValueError:
            matches = False
        if not matches:
            return "text_altered"
    return None


def _check(connection, saved_head, trusted_kids):
    keys = _public_keys(connection, trusted_kids)
    rows = connection.execute(
        "SELECT sequence_number, record_json, record_hash, prev_hash"
        " FROM records ORDER BY sequence_number"
    ).fetchall()

    records = []
    found = None  # the first problem with what is stored
    for position, row in enumerate(rows):
        record = _read_record(row[1])
        if record is None:
            found = {"position": position, "reason": "malformed"}
            break
        records.append(record)
        reason = _stored_problem(connection, record, row)
        if reason:
            found = {"position": position, "reason": reason}
            break

    report = verify_chain(records, keys, saved_head)
    if report["problem"] is None and found is not None:
        # The chain checks passed up to here, so report the stored problem.
        report = verify_chain(records[: found["position"]], keys, saved_head)
        report.update(ok=False, problem=found)

    intact = 0 if report["intact_through"] is None else report["intact_through"] + 1
    report["records_total"] = len(rows)
    report["signers"] = sorted({r["signer_kid"] for r in records[:intact]})
    report["key_pinned"] = bool(trusted_kids)
    return report


def verify_database(connection, saved_head=None, trusted_kids=()):
    """Check everything stored and report where it breaks.

    saved_head: a record hash saved earlier somewhere else.
    trusted_kids: the key identifiers you expect, saved somewhere else.
    """
    connection.execute("BEGIN")  # one consistent view while others write
    try:
        return _check(connection, saved_head, frozenset(trusted_kids))
    finally:
        connection.execute("ROLLBACK")
