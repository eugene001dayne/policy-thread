"""Reading the stored chain back and checking it (decision 0008)."""

import json
import sqlite3

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from policythread.audit import verify_database
from policythread.canonical import canonical_bytes
from policythread.chain import record_hash
from policythread.recorder import record_exchange
from policythread.signing import key_id, public_jwk, public_key_from_jwk, sign_record
from policythread.store import DATABASE_FILE, StoreError, open_database, open_for_reading

RULE = {
    "rule_id": "r1",
    "rule_version": 1,
    "name": "No refunds",
    "description": "",
    "condition": {"type": "keyword_exclude", "keywords": ["refund"]},
    "severity": "high",
    "on_violation": "block",
}


@pytest.fixture
def key():
    return Ed25519PrivateKey.generate()


@pytest.fixture
def db(tmp_path):
    connection = open_database(tmp_path)
    yield connection
    connection.close()


def add(db, key, number=1):
    return [
        record_exchange(
            db,
            key,
            input_text=f"question {i}",
            output_text=f"answer {i}",
            verdicts=[{"rule": RULE, "result": "failed", "reason": f"reason {i}"}],
        )[0]
        for i in range(number)
    ]


def unlock(db, table="records"):
    db.execute(f"DROP TRIGGER {table}_no_update")
    db.execute(f"DROP TRIGGER {table}_no_delete")


def problem(db, **options):
    report = verify_database(db, **options)
    assert report["ok"] is False
    return report["problem"]["position"], report["problem"]["reason"]


def test_an_untouched_chain_is_reported_ok(db, key):
    records = add(db, key, 3)
    report = verify_database(db)
    assert report["ok"] is True
    assert report["records_total"] == 3
    assert report["head"]["record_hash"] == record_hash(records[-1])
    assert report["signers"] == [key_id(key.public_key())]
    assert report["key_pinned"] is False
    assert not db.in_transaction


def test_an_empty_chain_has_nothing_to_report(db):
    report = verify_database(db)
    assert (report["ok"], report["records_total"], report["signers"]) == (True, 0, [])


def test_an_edited_record_is_found(db, key):
    add(db, key, 3)
    unlock(db)
    db.execute(
        "UPDATE records SET record_json = replace(record_json, 'failed', 'passed')"
        " WHERE sequence_number = 1"
    )
    assert problem(db) == (1, "bad_signature")


def test_a_removed_record_is_found(db, key):
    add(db, key, 3)
    unlock(db)
    db.execute("DELETE FROM records WHERE sequence_number = 1")
    assert problem(db) == (1, "bad_sequence")


def test_a_cut_end_shows_only_against_a_saved_head(db, key):
    records = add(db, key, 3)
    unlock(db)
    db.execute("DELETE FROM records WHERE sequence_number = 2")
    assert verify_database(db)["ok"] is True
    saved = record_hash(records[-1])
    assert verify_database(db, saved_head=saved)["anchor"] == "not_found"


def test_a_rewrite_with_another_key_shows_only_against_a_known_key(db, key):
    [record] = add(db, key)
    other = Ed25519PrivateKey.generate()
    forged = sign_record({**record, "result": "passed", "action": "allow"}, other)
    unlock(db)
    db.execute(
        "UPDATE records SET record_json = ?, record_hash = ?",
        (canonical_bytes(forged).decode("utf-8"), record_hash(forged)),
    )
    db.execute(
        "INSERT INTO public_keys VALUES (?, ?, 'x')",
        (
            key_id(other.public_key()),
            json.dumps(public_jwk(other.public_key())),
        ),
    )
    assert verify_database(db)["ok"] is True
    assert problem(db, trusted_kids=[key_id(key.public_key())]) == (0, "unknown_key")


def test_the_stored_key_identifier_is_not_trusted(db, key):
    add(db, key)
    db.execute("UPDATE public_keys SET kid = 'something else'")
    assert verify_database(db)["ok"] is True


@pytest.mark.parametrize("jwk", ["[]", "{}", '{"crv":"Ed25519","kty":"OKP","x":"a"}'])
def test_a_damaged_key_gives_unknown_key(db, key, jwk):
    add(db, key)
    db.execute("UPDATE public_keys SET jwk = ?", (jwk,))
    assert problem(db) == (0, "unknown_key")


def test_the_jwk_loader_gives_back_the_same_key(key):
    jwk = public_jwk(key.public_key())
    assert public_jwk(public_key_from_jwk(jwk)) == jwk


@pytest.mark.parametrize("member, value", [("crv", "X25519"), ("kty", "EC")])
def test_a_key_of_another_type_is_refused(key, member, value):
    with pytest.raises(ValueError):
        public_key_from_jwk({**public_jwk(key.public_key()), member: value})


def test_a_hidden_second_value_in_a_row_is_found(db, key):
    add(db, key)
    unlock(db)
    # SQLite reads the first "result", Python the last one.
    db.execute(
        "UPDATE records SET record_json ="
        " '{\"result\":\"passed\",' || substr(record_json, 2)"
    )
    assert problem(db) == (0, "altered_row")


def test_a_column_that_disagrees_with_the_record_is_found(db, key):
    add(db, key)
    unlock(db)
    db.execute("UPDATE records SET record_hash = ?", ("d" * 64,))
    assert problem(db) == (0, "altered_row")


@pytest.mark.parametrize("text", ["[1]", "1.5", '{"a":1.5}'])
def test_a_row_that_is_not_a_record_is_malformed(db, key, text):
    add(db, key, 3)
    unlock(db)
    db.execute("UPDATE records SET record_json = ? WHERE sequence_number = 1", (text,))
    assert problem(db) == (1, "malformed")
    assert verify_database(db)["intact_through"] == 0


def test_altered_rule_wording_is_found(db, key):
    add(db, key)
    unlock(db, "rule_texts")
    db.execute("UPDATE rule_texts SET body = replace(body, 'refund', 'thanks')")
    assert problem(db) == (0, "wording_altered")


def test_missing_rule_wording_is_found(db, key):
    add(db, key)
    unlock(db, "rule_texts")
    db.execute("DELETE FROM rule_texts")
    assert problem(db) == (0, "wording_missing")


@pytest.mark.parametrize("kind", ["input", "output", "reason"])
def test_an_altered_text_is_found(db, key, kind):
    add(db, key, 2)
    db.execute(
        "UPDATE texts SET body = 'changed' WHERE kind = ? AND body LIKE '% 1'", (kind,)
    )
    assert problem(db) == (1, "text_altered")
    report = verify_database(db)
    assert (report["intact_through"], report["records_total"]) == (0, 2)


def test_a_deleted_text_is_not_a_problem(db, key):
    add(db, key)
    db.execute("DELETE FROM texts")
    assert verify_database(db)["ok"] is True


def test_reading_never_creates_anything(tmp_path):
    with pytest.raises(StoreError):
        open_for_reading(tmp_path / "nowhere")
    assert not (tmp_path / "nowhere").exists()


def test_a_read_only_connection_cannot_write(db, key, tmp_path):
    add(db, key)
    reader = open_for_reading(tmp_path)
    assert verify_database(reader)["ok"] is True
    with pytest.raises(sqlite3.OperationalError):
        reader.execute("DELETE FROM texts")
    reader.close()


@pytest.mark.parametrize("contents", [b"", b"not a database" * 50])
def test_an_unusable_file_is_refused_and_left_alone(tmp_path, contents):
    (tmp_path / DATABASE_FILE).write_bytes(contents)
    with pytest.raises(StoreError):
        open_for_reading(tmp_path)
    assert (tmp_path / DATABASE_FILE).read_bytes() == contents
