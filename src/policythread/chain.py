"""Linking records into a hash chain (decision 0002)."""

import hashlib
import uuid
from datetime import datetime, timezone

from policythread.canonical import canonical_bytes
from policythread.signing import sign_record

FORMAT_VERSION = 1

# Fields the chain fills in itself. Callers may not set them.
_RESERVED = frozenset(
    {
        "format_version",
        "record_id",
        "chain_id",
        "sequence_number",
        "prev_hash",
        "timestamp",
        "sig_alg",
        "signer_kid",
        "signature",
    }
)


def record_hash(record):
    """Return the record's hash: SHA-256 of its canonical form,
    including the signature, as 64 lowercase hexadecimal characters.

    The next record stores this value as its prev_hash.
    """
    return hashlib.sha256(canonical_bytes(record)).hexdigest()


def format_timestamp(moment):
    """RFC 3339 in UTC with milliseconds, for example
    2026-12-20T10:15:30.123Z. Milliseconds are cut, not rounded."""
    if moment.tzinfo is None:
        raise ValueError("timestamp must include a time zone")
    utc = moment.astimezone(timezone.utc)
    return utc.strftime("%Y-%m-%dT%H:%M:%S.") + f"{utc.microsecond // 1000:03d}Z"


def make_record(content, previous, chain_id, private_key, *, now=None):
    """Build, link and sign the next record of a chain.

    content: the caller's fields. previous: the last record of the
    chain, or None to start a new chain.
    """
    clash = _RESERVED & content.keys()
    if clash:
        raise ValueError(f"fields set by the chain: {sorted(clash)}")
    if previous is None:
        sequence_number, prev_hash = 0, None
    else:
        if previous["chain_id"] != chain_id:
            raise ValueError("previous record belongs to a different chain")
        sequence_number = previous["sequence_number"] + 1
        prev_hash = record_hash(previous)
    if now is None:
        now = datetime.now(timezone.utc)
    record = {
        **content,
        "format_version": FORMAT_VERSION,
        "record_id": str(uuid.uuid4()),
        "chain_id": chain_id,
        "sequence_number": sequence_number,
        "prev_hash": prev_hash,
        "timestamp": format_timestamp(now),
    }
    return sign_record(record, private_key)
