import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from policythread.signing import key_id, sign_record, verify_record


def make_record():
    return {
        "format_version": 1,
        "sequence_number": 0,
        "result": "passed",
        "action": "allow",
    }


def test_a_signed_record_verifies():
    key = Ed25519PrivateKey.generate()
    signed = sign_record(make_record(), key)
    assert verify_record(signed, key.public_key())


def test_signing_adds_the_algorithm_and_key_id_and_leaves_the_input_alone():
    key = Ed25519PrivateKey.generate()
    record = make_record()
    signed = sign_record(record, key)
    assert signed["sig_alg"] == "Ed25519"
    assert signed["signer_kid"] == key_id(key.public_key())
    assert record == make_record()


@pytest.mark.parametrize(
    "field, new_value",
    [
        ("result", "failed"),
        ("action", "block"),
        ("sequence_number", 1),
        ("signer_kid", "another-key"),
        ("sig_alg", "ES256"),
    ],
)
def test_changing_any_field_breaks_verification(field, new_value):
    key = Ed25519PrivateKey.generate()
    signed = sign_record(make_record(), key)
    tampered = {**signed, field: new_value}
    assert not verify_record(tampered, key.public_key())


def test_adding_a_field_breaks_verification():
    key = Ed25519PrivateKey.generate()
    signed = sign_record(make_record(), key)
    tampered = {**signed, "extra": "x"}
    assert not verify_record(tampered, key.public_key())


def test_a_different_key_does_not_verify():
    signed = sign_record(make_record(), Ed25519PrivateKey.generate())
    other = Ed25519PrivateKey.generate().public_key()
    assert not verify_record(signed, other)


def test_a_record_without_a_signature_does_not_verify():
    key = Ed25519PrivateKey.generate()
    signed = sign_record(make_record(), key)
    del signed["signature"]
    assert not verify_record(signed, key.public_key())


@pytest.mark.parametrize("bad", ["", "not base64!!", None, 42])
def test_a_malformed_signature_returns_false_instead_of_raising(bad):
    key = Ed25519PrivateKey.generate()
    signed = sign_record(make_record(), key)
    assert not verify_record({**signed, "signature": bad}, key.public_key())


def test_only_the_exact_unpadded_signature_text_verifies():
    # "=" padding decodes to the same bytes, but it is a different
    # string, and the signature text is part of the chained record.
    key = Ed25519PrivateKey.generate()
    signed = sign_record(make_record(), key)
    padded = {**signed, "signature": signed["signature"] + "=="}
    assert not verify_record(padded, key.public_key())
