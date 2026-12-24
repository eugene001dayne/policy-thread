"""Salted hashes of the texts behind a record (decision 0002)."""

import hashlib
import re
import secrets

_SALT = re.compile(r"[0-9a-f]{64}")


def new_salt():
    """A random 32-byte salt as 64 lowercase hexadecimal characters."""
    return secrets.token_hex(32)


def text_hash(salt, text):
    """SHA-256 of the salt's 32 bytes followed by the text as UTF-8,
    as 64 lowercase hexadecimal characters.

    The text is hashed exactly as given: no trimming, no Unicode
    normalisation.
    """
    if not isinstance(salt, str) or _SALT.fullmatch(salt) is None:
        raise ValueError("salt must be 64 lowercase hex characters")
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    return hashlib.sha256(bytes.fromhex(salt) + text.encode("utf-8")).hexdigest()


def seal_text(text, salt=None):
    """Return (salt, hash) for a text, using a fresh salt unless given."""
    salt = new_salt() if salt is None else salt
    return salt, text_hash(salt, text)
