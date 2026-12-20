import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from policythread.chain import make_record, record_hash
from policythread.signing import key_id, sign_record
from policythread.verify import verify_chain

CHAIN = "6f1d3c0e-8d7a-4a53-9a0e-2f4b7a1c9e10"


def build(key, count, chain_id=CHAIN, result="passed"):
    records = []
    previous = None
    for number in range(count):
        content = {"exchange_id": f"ex-{number}", "result": result}
        previous = make_record(content, previous, chain_id, key)
        records.append(previous)
    return records


@pytest.fixture
def key():
    return Ed25519PrivateKey.generate()


def keys_for(key):
    return {key_id(key.public_key()): key.public_key()}


def test_an_untouched_chain_is_intact(key):
    records = build(key, 3)
    report = verify_chain(records, keys_for(key))
    assert report == {
        "ok": True,
        "records_total": 3,
        "intact_through": 2,
        "problem": None,
        "head": {"sequence_number": 2, "record_hash": record_hash(records[2])},
        "anchor": "not_given",
    }


def test_an_empty_chain_has_nothing_to_verify(key):
    report = verify_chain([], keys_for(key))
    assert report["ok"] is True
    assert report["records_total"] == 0
    assert report["intact_through"] is None
    assert report["head"] is None


def test_a_changed_field_is_a_bad_signature(key):
    records = build(key, 3)
    records[1] = {**records[1], "result": "failed"}
    report = verify_chain(records, keys_for(key))
    assert report["ok"] is False
    assert report["problem"] == {"position": 1, "reason": "bad_signature"}
    assert report["intact_through"] == 0
    assert report["head"]["sequence_number"] == 0


def test_a_removed_record_is_a_bad_sequence(key):
    records = build(key, 3)
    del records[1]
    report = verify_chain(records, keys_for(key))
    assert report["problem"] == {"position": 1, "reason": "bad_sequence"}


def test_removing_the_oldest_record_is_detected(key):
    records = build(key, 3)
    report = verify_chain(records[1:], keys_for(key))
    assert report["problem"] == {"position": 0, "reason": "bad_sequence"}
    assert report["intact_through"] is None


def test_reordered_records_are_a_bad_sequence(key):
    records = build(key, 3)
    records[1], records[2] = records[2], records[1]
    report = verify_chain(records, keys_for(key))
    assert report["problem"] == {"position": 1, "reason": "bad_sequence"}


def test_a_repeated_record_is_a_bad_sequence(key):
    records = build(key, 2)
    report = verify_chain(records + [records[1]], keys_for(key))
    assert report["problem"] == {"position": 2, "reason": "bad_sequence"}


def test_a_validly_signed_record_with_the_wrong_link_is_a_bad_link(key):
    records = build(key, 3)
    body = {k: v for k, v in records[1].items() if k != "signature"}
    records[1] = sign_record({**body, "prev_hash": "0" * 64}, key)
    report = verify_chain(records, keys_for(key))
    assert report["problem"] == {"position": 1, "reason": "bad_link"}


def test_a_record_from_another_chain_is_wrong_chain(key):
    records = build(key, 2)
    stranger = build(key, 2, chain_id="another-chain")
    report = verify_chain([records[0], stranger[1]], keys_for(key))
    assert report["problem"] == {"position": 1, "reason": "wrong_chain"}


def test_a_key_we_do_not_know_is_reported(key):
    records = build(key, 2)
    report = verify_chain(records, {})
    assert report["problem"] == {"position": 0, "reason": "unknown_key"}


def test_a_key_listed_under_the_wrong_identifier_is_a_bad_signature(key):
    records = build(key, 2)
    other = Ed25519PrivateKey.generate().public_key()
    report = verify_chain(records, {key_id(key.public_key()): other})
    assert report["problem"] == {"position": 0, "reason": "bad_signature"}


@pytest.mark.parametrize(
    "bad",
    [
        "garbage",
        None,
        {},
        {"chain_id": CHAIN, "sequence_number": 1},
    ],
)
def test_malformed_entries_are_reported_instead_of_crashing(key, bad):
    records = build(key, 1)
    report = verify_chain(records + [bad], keys_for(key))
    assert report["problem"] == {"position": 1, "reason": "malformed"}
    assert report["intact_through"] == 0


def test_an_unhashable_key_identifier_is_malformed(key):
    records = build(key, 1)
    odd = {
        "chain_id": CHAIN,
        "sequence_number": 1,
        "prev_hash": record_hash(records[0]),
        "signer_kid": [],
    }
    report = verify_chain(records + [odd], keys_for(key))
    assert report["problem"] == {"position": 1, "reason": "malformed"}


def test_a_saved_head_is_matched_even_after_the_chain_has_grown(key):
    records = build(key, 3)
    saved = record_hash(records[1])
    report = verify_chain(records, keys_for(key), saved_head=saved)
    assert report["ok"] is True
    assert report["anchor"] == "matched"


def test_a_chain_cut_short_is_exposed_by_a_saved_head(key):
    records = build(key, 3)
    saved = record_hash(records[2])
    report = verify_chain(records[:2], keys_for(key), saved_head=saved)
    assert report["ok"] is True
    assert report["anchor"] == "not_found"


def test_a_history_rewritten_by_the_key_holder_passes_every_check_but_not_the_saved_head(key):
    original = build(key, 3)
    saved = record_hash(original[2])
    rewritten = build(key, 3, result="failed")
    report = verify_chain(rewritten, keys_for(key), saved_head=saved)
    assert report["ok"] is True
    assert report["anchor"] == "not_found"
