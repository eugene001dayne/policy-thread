"""Signing keys, key identifiers, and record signatures (decision 0002)."""

import base64
import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from policythread.canonical import canonical_bytes


def _b64url(data):
    """Base64url without padding, as used in JOSE and RFC 7638."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text):
    """Decode base64url text, refusing anything that is not canonical."""
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if _b64url(raw) != text:
        raise ValueError("not canonical base64url")
    return raw


def public_jwk(public_key):
    """The public key as a JWK (RFC 8037)."""
    raw = public_key.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return {"crv": "Ed25519", "kty": "OKP", "x": _b64url(raw)}


def public_key_from_jwk(jwk):
    """The public key inside an Ed25519 JWK. ValueError otherwise."""
    if (
        not isinstance(jwk, dict)
        or set(jwk) != {"crv", "kty", "x"}
        or jwk["crv"] != "Ed25519"
        or jwk["kty"] != "OKP"
        or not isinstance(jwk["x"], str)
    ):
        raise ValueError("not an Ed25519 public key")
    return Ed25519PublicKey.from_public_bytes(_b64url_decode(jwk["x"]))


def key_id(public_key):
    """Return the RFC 7638 thumbprint of an Ed25519 public key.

    The key is written as a JWK (RFC 8037) with its members in
    canonical order, hashed with SHA-256 and base64url encoded.
    """
    return _b64url(hashlib.sha256(canonical_bytes(public_jwk(public_key))).digest())


def _message(record):
    """The 32 bytes that are signed: the SHA-256 of the canonical
    record without its signature field."""
    body = {k: v for k, v in record.items() if k != "signature"}
    return hashlib.sha256(canonical_bytes(body)).digest()


def sign_record(record, private_key):
    """Return a copy of the record with its signature added.

    The algorithm and key identifier are set here, before signing,
    so the signature covers them.
    """
    body = {k: v for k, v in record.items() if k != "signature"}
    body["sig_alg"] = "Ed25519"
    body["signer_kid"] = key_id(private_key.public_key())
    signature = private_key.sign(_message(body))
    return {**body, "signature": _b64url(signature)}


def verify_record(record, public_key):
    """Return True only if the record carries a valid signature.

    Any problem, including a malformed record, gives False.
    """
    try:
        if record["sig_alg"] != "Ed25519":
            return False
        if record["signer_kid"] != key_id(public_key):
            return False
        public_key.verify(_b64url_decode(record["signature"]), _message(record))
        return True
    except (KeyError, TypeError, ValueError, AttributeError, InvalidSignature):
        return False
