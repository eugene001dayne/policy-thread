import pytest

from policythread.canonical import canonical_bytes


def test_keys_are_sorted_and_output_is_compact():
    assert canonical_bytes({"b": 1, "a": 2}) == b'{"a":2,"b":1}'


def test_accepts_the_largest_safe_integer():
    assert canonical_bytes(2**53 - 1) == b"9007199254740991"


@pytest.mark.parametrize(
    "bad",
    [1.5, 1.0, {"x": [2.5]}, 2**53, -(2**53)],
)
def test_rejects_numbers_outside_the_record_profile(bad):
    with pytest.raises(ValueError):
        canonical_bytes(bad)
