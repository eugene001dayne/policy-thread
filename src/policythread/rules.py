"""The wording of a rule and the hash that stands for it (decision 0007)."""

import hashlib

from policythread.canonical import canonical_bytes

WORDING_FIELDS = ("name", "description", "condition", "severity", "on_violation")


def seal_rule(wording):
    """Return (rule_hash, body) for a rule's wording.

    body is the RFC 8785 form of exactly the WORDING_FIELDS, and
    rule_hash is its SHA-256. There is no salt: anyone holding the
    wording can recompute the hash.
    """
    if not isinstance(wording, dict) or set(wording) != set(WORDING_FIELDS):
        raise ValueError(f"rule wording needs exactly: {', '.join(WORDING_FIELDS)}")
    body = canonical_bytes(wording)
    return hashlib.sha256(body).hexdigest(), body.decode("utf-8")
