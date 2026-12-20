"""Linking records into a hash chain (decision 0002)."""

import hashlib

from policythread.canonical import canonical_bytes


def record_hash(record):
    """Return the record's hash: SHA-256 of its canonical form,
    including the signature, as 64 lowercase hexadecimal characters.

    The next record stores this value as its prev_hash.
    """
    return hashlib.sha256(canonical_bytes(record)).hexdigest()
