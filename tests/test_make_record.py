import re
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from policythread.chain import format_timestamp, make_record, record_hash
from policythread.signing import verify_record

CHAIN = "6f1d3c0e-8d7a-4a53-9a0e-2f4b7a1c9e10"
NOW = datetime(2026, 12, 20, 10, 15, 30, 123000, tzinfo=timezone.utc)


def content():
    return {"exchange_id": "ex-1", "result": "passed", "action": "allow"}


def test_the_first_record_starts_the_chain():
    key = Ed25519PrivateKey.generate()
    first = make_record(content(), None, CHAIN, key, now=NOW)
    assert first["format_version"] == 1
    assert first["chain_id"] == CHAIN
    assert first["sequence_number"] == 0
    assert first["prev_hash"] is None
    assert first["exchange_id"] == "ex-1"
    assert verify_record(first, key.public_key())


def test_each_record_links_to_the_one_before():
    key = Ed25519PrivateKey.generate()
    records = [make_record(content(), None, CHAIN, key)]
    for _ in range(3):
        records.append(make_record(content(), records[-1], CHAIN, key))
    for number, record in enumerate(records):
        assert record["sequence_number"] == number
        assert verify_record(record, key.public_key())
        if number:
            assert record["prev_hash"] == record_hash(records[number - 1])


def test_fields_reserved_for_the_chain_cannot_be_set_by_the_caller():
    key = Ed25519PrivateKey.generate()
    for field in ("sequence_number", "prev_hash", "signature", "record_id"):
        with pytest.raises(ValueError):
            make_record({**content(), field: "x"}, None, CHAIN, key)


def test_a_record_from_another_chain_cannot_be_extended():
    key = Ed25519PrivateKey.generate()
    other = make_record(content(), None, "another-chain", key)
    with pytest.raises(ValueError):
        make_record(content(), other, CHAIN, key)


def test_the_callers_content_is_left_alone():
    key = Ed25519PrivateKey.generate()
    mine = content()
    make_record(mine, None, CHAIN, key)
    assert mine == content()


def test_every_record_gets_its_own_uuid4():
    key = Ed25519PrivateKey.generate()
    a = make_record(content(), None, CHAIN, key)
    b = make_record(content(), a, CHAIN, key)
    assert a["record_id"] != b["record_id"]
    assert uuid.UUID(a["record_id"]).version == 4


def test_the_timestamp_is_utc_with_milliseconds():
    key = Ed25519PrivateKey.generate()
    assert make_record(content(), None, CHAIN, key, now=NOW)["timestamp"] == (
        "2026-12-20T10:15:30.123Z"
    )
    stamp = make_record(content(), None, CHAIN, key)["timestamp"]
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", stamp)


def test_timestamps_in_other_zones_are_converted_to_utc():
    plus_two = timezone(timedelta(hours=2))
    moment = datetime(2026, 12, 20, 12, 15, 30, 123000, tzinfo=plus_two)
    assert format_timestamp(moment) == "2026-12-20T10:15:30.123Z"


def test_milliseconds_are_cut_not_rounded():
    moment = datetime(2026, 12, 20, 10, 15, 30, 123999, tzinfo=timezone.utc)
    assert format_timestamp(moment) == "2026-12-20T10:15:30.123Z"


def test_a_time_without_a_zone_is_refused():
    with pytest.raises(ValueError):
        format_timestamp(datetime(2026, 12, 20, 10, 15, 30))
