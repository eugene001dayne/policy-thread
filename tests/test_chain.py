import re

from policythread.chain import record_hash

# Known answers, computed outside our code with:
#   printf '{"a":1}' | sha256sum
#   printf '{"a":1,"signature":"abc"}' | sha256sum
HASH_OF_A1 = "015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862"
HASH_OF_A1_WITH_SIGNATURE = (
    "27af5fbb0619d177feef90312fd39a189dbaf11f749fc90c50f2c6b53d6821be"
)


def test_record_hash_matches_a_known_answer():
    assert record_hash({"a": 1}) == HASH_OF_A1


def test_the_signature_is_part_of_the_hash():
    assert record_hash({"a": 1, "signature": "abc"}) == HASH_OF_A1_WITH_SIGNATURE


def test_key_order_does_not_change_the_hash():
    assert record_hash({"b": 2, "a": 1}) == record_hash({"a": 1, "b": 2})


def test_a_hash_is_64_lowercase_hex_characters():
    assert re.fullmatch(r"[0-9a-f]{64}", record_hash({"a": 1}))


def test_any_change_gives_a_different_hash():
    assert record_hash({"a": 1}) != record_hash({"a": 2})
    assert record_hash({"a": 1}) != record_hash({"a": 1, "b": None})
