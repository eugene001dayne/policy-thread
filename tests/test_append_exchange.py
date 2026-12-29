"""All records of one exchange are saved together (decision 0007)."""

import json
import sqlite3

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from policythread.append import append_records
from policythread.rules import seal_rule
from policythread.signing import key_id
from policythread.store import open_database
from policythread.texts import seal_text
from policythread.verify import verify_chain

INPUT_SALT, INPUT_HASH = seal_text("question")
OUTPUT_SALT, OUTPUT_HASH = seal_text("answer")
TEXTS = [
    {"kind": "input", "salt": INPUT_SALT, "body": "question"},
    {"kind": "output", "salt": OUTPUT_SALT, "body": "answer"},
]


@pytest.fixture
def key():
    return Ed25519PrivateKey.generate()


@pytest.fixture
def db(tmp_path):
    connection = open_database(tmp_path)
    yield connection
    connection.close()


def content(rule_id, **changes):
    fields = {
        "exchange_id": "ex-1",
        "input_hash": INPUT_HASH,
        "output_hash": OUTPUT_HASH,
        "context_hash": None,
        "rule_id": rule_id,
        "rule_version": 1,
        "rule_hash": "c" * 64,
        "result": "passed",
        "action": "allow",
        "model_id": None,
        "judge_provider": None,
        "judge_prompt_version": None,
        "reason_hash": None,
        "engine_version": "2.0.0",
    }
    return {**fields, **changes}


def count(connection, table):
    return connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def test_two_rules_share_the_texts_of_one_exchange(db, key):
    records = append_records(db, key, [content("r1"), content("r2")], texts=TEXTS)
    assert [r["rule_id"] for r in records] == ["r1", "r2"]
    assert count(db, "records") == 2
    assert count(db, "texts") == 2
    stored = [
        json.loads(row[0])
        for row in db.execute(
            "SELECT record_json FROM records ORDER BY sequence_number"
        )
    ]
    assert stored == records
    keys = {key_id(key.public_key()): key.public_key()}
    assert verify_chain(stored, keys)["intact_through"] == 1


def test_each_rule_keeps_its_own_reason(db, key):
    first_salt, first_hash = seal_text("too long")
    second_salt, second_hash = seal_text("rude")
    failed = {"result": "failed", "action": "block"}
    append_records(
        db,
        key,
        [
            content("r1", reason_hash=first_hash, **failed),
            content("r2", reason_hash=second_hash, **failed),
        ],
        texts=[
            *TEXTS,
            {"kind": "reason", "salt": first_salt, "body": "too long"},
            {"kind": "reason", "salt": second_salt, "body": "rude"},
        ],
    )
    assert count(db, "texts") == 4


def test_if_one_record_cannot_be_saved_none_are(db, key):
    db.execute(
        "CREATE TRIGGER fail_second BEFORE INSERT ON records"
        " WHEN NEW.sequence_number = 1"
        " BEGIN SELECT RAISE(ABORT, 'simulated failure'); END"
    )
    with pytest.raises(sqlite3.IntegrityError, match="simulated failure"):
        append_records(db, key, [content("r1"), content("r2")], texts=TEXTS)
    assert count(db, "records") == 0
    assert count(db, "texts") == 0
    assert count(db, "public_keys") == 0
    assert not db.in_transaction


@pytest.mark.parametrize(
    "field, value",
    [
        ("exchange_id", "ex-2"),
        ("input_hash", "d" * 64),
        ("output_hash", "d" * 64),
        ("context_hash", "d" * 64),
    ],
)
def test_records_of_different_exchanges_are_refused(db, key, field, value):
    with pytest.raises(ValueError, match="one exchange"):
        append_records(db, key, [content("r1"), content("r2", **{field: value})])
    assert count(db, "records") == 0


def test_no_records_is_refused(db, key):
    with pytest.raises(ValueError):
        append_records(db, key, [])


def test_a_text_that_no_record_points_to_is_refused(db, key):
    salt, _ = seal_text("stray")
    with pytest.raises(ValueError):
        append_records(
            db,
            key,
            [content("r1")],
            texts=[{"kind": "input", "salt": salt, "body": "stray"}],
        )
    assert count(db, "records") == 0


WORDING = {
    "name": "No refunds",
    "description": "Never promise a refund.",
    "condition": {"type": "keyword_exclude", "keywords": ["refund"]},
    "severity": "high",
    "on_violation": "block",
}


def test_the_wording_is_saved_once_under_its_hash(db, key):
    digest, body = seal_rule(WORDING)
    for exchange in ("ex-1", "ex-2"):
        append_records(
            db,
            key,
            [content("r1", exchange_id=exchange, rule_hash=digest)],
            wording=[WORDING],
        )
    assert db.execute("SELECT hash, body FROM rule_texts").fetchall() == [
        (digest, body)
    ]


def test_wording_that_no_record_points_to_is_refused(db, key):
    with pytest.raises(ValueError, match="no record points"):
        append_records(db, key, [content("r1")], wording=[WORDING])
    assert count(db, "records") == 0


@pytest.mark.parametrize(
    "statement",
    ["UPDATE rule_texts SET body = '{}'", "DELETE FROM rule_texts"],
)
def test_saved_wording_cannot_be_changed_or_deleted(db, key, statement):
    digest, _ = seal_rule(WORDING)
    append_records(db, key, [content("r1", rule_hash=digest)], wording=[WORDING])
    with pytest.raises(sqlite3.DatabaseError):
        db.execute(statement)
    assert count(db, "rule_texts") == 1
