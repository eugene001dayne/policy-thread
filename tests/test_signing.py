import base64

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from policythread.signing import key_id

# Ed25519 example from RFC 8037: a public key and its RFC 7638
# thumbprint.
RFC8037_PUBLIC_KEY = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
RFC8037_THUMBPRINT = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"


def test_key_id_matches_the_rfc_8037_example():
    raw = base64.urlsafe_b64decode(RFC8037_PUBLIC_KEY + "==")
    public_key = Ed25519PublicKey.from_public_bytes(raw)
    assert key_id(public_key) == RFC8037_THUMBPRINT
