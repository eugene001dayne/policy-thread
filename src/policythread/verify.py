"""Checking a whole chain of records (decision 0004)."""

from policythread.chain import record_hash
from policythread.signing import verify_record

_REQUIRED = ("chain_id", "sequence_number", "prev_hash", "signer_kid")


def _problem(record, position, previous, public_keys):
    """Return the reason this record is not intact, or None."""
    if not isinstance(record, dict) or any(f not in record for f in _REQUIRED):
        return "malformed"
    if previous is not None and record["chain_id"] != previous["chain_id"]:
        return "wrong_chain"
    sequence = record["sequence_number"]
    if type(sequence) is not int or sequence != position:
        return "bad_sequence"
    expected = None if previous is None else record_hash(previous)
    if record["prev_hash"] != expected:
        return "bad_link"
    try:
        key = public_keys.get(record["signer_kid"])
    except TypeError:
        return "malformed"
    if key is None:
        return "unknown_key"
    if not verify_record(record, key):
        return "bad_signature"
    return None


def verify_chain(records, public_keys, saved_head=None):
    """Check every record of a chain and report where it breaks.

    records: in order, as stored. public_keys: key identifier ->
    public key. saved_head: a record hash saved earlier somewhere
    else, if there is one.
    """
    previous = None
    head = None
    problem = None
    anchor = "not_given" if saved_head is None else "not_found"
    for position, record in enumerate(records):
        reason = _problem(record, position, previous, public_keys)
        if reason:
            problem = {"position": position, "reason": reason}
            break
        previous = record
        head = {
            "sequence_number": position,
            "record_hash": record_hash(record),
        }
        if head["record_hash"] == saved_head:
            anchor = "matched"
    return {
        "ok": problem is None,
        "records_total": len(records),
        "intact_through": None if head is None else head["sequence_number"],
        "problem": problem,
        "head": head,
        "anchor": anchor,
    }
