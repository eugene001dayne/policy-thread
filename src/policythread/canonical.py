"""Canonical JSON for signed records (RFC 8785)."""

import rfc8785


def _reject_decimals(value):
    if isinstance(value, float):
        raise ValueError("records may contain whole numbers only, not decimals")
    if isinstance(value, dict):
        for item in value.values():
            _reject_decimals(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _reject_decimals(item)


def canonical_bytes(value):
    """Return the RFC 8785 canonical bytes of a JSON value.

    Decision 0002 allows whole numbers only, so any decimal
    number is refused before the library sees it.
    """
    _reject_decimals(value)
    return rfc8785.dumps(value)
