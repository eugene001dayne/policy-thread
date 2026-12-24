import re

import pytest

from policythread.texts import new_salt, seal_text, text_hash

ZERO_SALT = "00" * 32
FF_SALT = "ff" * 32

# Known answers, computed outside our code with sha256sum, for example:
#   (head -c 32 /dev/zero; printf 'hello') | sha256sum
ZERO_HELLO = "a41de667c15557cbd8acdd71ef0fef5dc73561374baed8330f8adb0e1424cd62"
ZERO_UNICODE = "ae135354b890d1600b289117ad51fa344e149b96694cc0c47019a5db74e45557"
ZERO_EMPTY = "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925"
FF_HELLO = "b0724fd4c01aa57025ad5bd7e76ccab577d211cf44466768c83ae03a80289132"


def test_a_hash_matches_known_answers():
    assert text_hash(ZERO_SALT, "hello") == ZERO_HELLO
    assert text_hash(FF_SALT, "hello") == FF_HELLO


def test_text_is_hashed_as_utf_8():
    assert text_hash(ZERO_SALT, "héllo ✓") == ZERO_UNICODE


def test_empty_text_is_allowed():
    assert text_hash(ZERO_SALT, "") == ZERO_EMPTY


def test_the_same_salt_and_text_always_give_the_same_hash():
    assert text_hash(FF_SALT, "x") == text_hash(FF_SALT, "x")


def test_a_different_salt_hides_that_two_texts_are_the_same():
    assert text_hash(ZERO_SALT, "hello") != text_hash(FF_SALT, "hello")


def test_a_different_text_gives_a_different_hash():
    assert text_hash(ZERO_SALT, "hello") != text_hash(ZERO_SALT, "hello ")


def test_a_new_salt_is_64_lowercase_hex_characters_and_never_repeats():
    first, second = new_salt(), new_salt()
    assert re.fullmatch(r"[0-9a-f]{64}", first)
    assert first != second


@pytest.mark.parametrize(
    "bad", ["", "00" * 31, "00" * 33, "GG" * 32, "FF" * 32, "00" * 32 + "\n", None, 5]
)
def test_a_bad_salt_is_refused(bad):
    with pytest.raises(ValueError):
        text_hash(bad, "hello")


@pytest.mark.parametrize("bad", [None, b"hello", 5, ["hello"]])
def test_text_must_be_a_string(bad):
    with pytest.raises(ValueError):
        text_hash(ZERO_SALT, bad)


def test_text_that_cannot_be_encoded_is_refused():
    with pytest.raises(ValueError):
        text_hash(ZERO_SALT, "broken \ud800 text")


def test_sealing_makes_a_salt_and_the_matching_hash():
    salt, digest = seal_text("hello")
    assert re.fullmatch(r"[0-9a-f]{64}", salt)
    assert digest == text_hash(salt, "hello")


def test_sealing_with_a_given_salt_uses_it():
    assert seal_text("hello", ZERO_SALT) == (ZERO_SALT, ZERO_HELLO)


def test_sealing_the_same_text_twice_gives_different_hashes():
    assert seal_text("hello")[1] != seal_text("hello")[1]
