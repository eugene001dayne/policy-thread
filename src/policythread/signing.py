"""Signing keys and key identifiers for records."""

import base64
import hashlib

from cryptography.hazmat.primitives import serialization

from policythread.canonical import canonical_bytes


def _b64url(data):
    """Base64url without padding, as used in JOSE and RFC 7638."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def key_id(public_key):
    """Return the RFC 7638 thumbprint of an Ed25519 public key.

    The key is written as a JWK (RFC 8037) with its members in
    canonical order, hashed with SHA-256 and base64url encoded.
    """
    raw = public_key.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    jwk = {"crv": "Ed25519", "kty": "OKP", "x": _b64url(raw)}
    return _b64url(hashlib.sha256(canonical_bytes(jwk)).digest())
