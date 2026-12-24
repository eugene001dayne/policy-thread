import json
import sqlite3
import threading

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from policythread.append import append_record
from policythread.canonical import canonical_bytes
from policythread.chain import record_hash
from policythread.signing import key_id, public_jwk, verify_record
from policythread.store import StoreError, open_database
from policythread.texts import text_hash
from policythread.verify import verify_chain

SALT = "ab" * 32


@pytest.fixture
def key():
    return Ed25519PrivateKey.generate()


@pytest.fixture
def db(tmp_path):
    connection = open_database(tmp_path)
    yield connection
    connection.close()


def content(**changes):
    fields = {
        "exchange_id": "ex-1",
        "input_hash": "a" * 64,
        "output_hash": "b" * 64,
        "context_hash": None,
        "rule_id": "rule-1",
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


def stored(connection):
    rows = connection.execute(
        "SELECT record_json FROM records ORDER BY sequence_number"
    ).fetchall()
    return [json.loads(row[0]) for row in rows]


def count(connection, table):
    return connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def test_the_first_record_starts_the_chain(db, key):
    record = append_record(db, key, content())
    chain_id = db.execute("SELECT value FROM meta WHERE key='chain_id'").fetchone()[0]
    assert record["sequence_number"] == 0
    assert record["prev_hash"] is None
    assert record["chain_id"] == chain_id
    assert verify_record(record, key.public_key())
    assert count(db, "records") == 1


def test_what_is_stored_is_exactly_what_is_returned_and_hashed(db, key):
    record = append_record(db, key, content())
    row = db.execute("SELECT record_json, record_hash FROM records").fetchone()
    assert row[0].encode("utf-8") == canonical_bytes(record)
    assert row[1] == record_hash(record)
    assert json.loads(row[0]) == record


def test_each_record_links_to_the_one_before(db, key):
    first = append_record(db, key, content())
    second = append_record(db, key, content(exchange_id="ex-2"))
    assert second["sequence_number"] == 1
    assert second["prev_hash"] == record_hash(first)


def test_a_stored_chain_passes_the_verifier(db, key):
    for number in range(5):
        append_record(db, key, content(exchange_id=f"ex-{number}"))
    keys = {key_id(key.public_key()): key.public_key()}
    report = verify_chain(stored(db), keys)
    assert report["ok"] is True
    assert report["intact_through"] == 4


def test_searchable_columns_are_filled_from_the_signed_record(db, key):
    append_record(db, key, content(result="failed", action="block"))
    row = db.execute(
        "SELECT exchange_id, rule_id, result, action FROM records"
    ).fetchone()
    assert row == ("ex-1", "rule-1", "failed", "block")


def test_the_public_key_is_stored_once(db, key):
    for _ in range(3):
        append_record(db, key, content())
    rows = db.execute("SELECT kid, jwk, first_used_at FROM public_keys").fetchall()
    assert len(rows) == 1
    assert rows[0][0] == key_id(key.public_key())
    assert json.loads(rows[0][1]) == public_jwk(key.public_key())
    assert rows[0][2] == stored(db)[0]["timestamp"]


def test_the_stored_key_matches_the_rfc_8037_example():
    import base64

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    x = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
    public = Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(x + "=="))
    assert public_jwk(public) == {"crv": "Ed25519", "kty": "OKP", "x": x}


def test_texts_are_stored_with_their_salt(db, key):
    digest = text_hash(SALT, "what the user asked")
    append_record(
        db,
        key,
        content(input_hash=digest),
        texts=[{"kind": "input", "salt": SALT, "body": "what the user asked"}],
    )
    assert db.execute("SELECT hash, kind, salt, body FROM texts").fetchall() == [
        (digest, "input", SALT, "what the user asked")
    ]


def test_a_text_that_does_not_match_its_hash_is_refused_and_nothing_is_written(db, key):
    with pytest.raises(ValueError):
        append_record(
            db,
            key,
            content(),
            texts=[{"kind": "input", "salt": SALT, "body": "something else"}],
        )
    assert count(db, "records") == 0
    assert count(db, "texts") == 0


def test_a_text_for_an_empty_field_is_refused(db, key):
    with pytest.raises(ValueError):
        append_record(
            db,
            key,
            content(),
            texts=[{"kind": "context", "salt": SALT, "body": "x"}],
        )
    assert count(db, "records") == 0


@pytest.mark.parametrize(
    "bad",
    [
        {"kind": "other", "salt": SALT, "body": "x"},
        {"kind": "input", "salt": SALT},
        {"kind": "input", "salt": SALT, "body": "x", "extra": 1},
    ],
)
def test_a_malformed_text_is_refused(db, key, bad):
    with pytest.raises(ValueError):
        append_record(db, key, content(), texts=[bad])
    assert count(db, "records") == 0


def test_two_texts_of_the_same_kind_are_refused(db, key):
    digest = text_hash(SALT, "x")
    with pytest.raises(ValueError):
        append_record(
            db,
            key,
            content(input_hash=digest),
            texts=[{"kind": "input", "salt": SALT, "body": "x"}] * 2,
        )
    assert count(db, "records") == 0


def test_invalid_content_is_refused_and_nothing_is_written(db, key):
    with pytest.raises(ValueError):
        append_record(db, key, content(result="passed", action="block"))
    assert count(db, "records") == 0


def test_a_failure_part_way_leaves_nothing_behind(db, key):
    digest = text_hash(SALT, "x")
    db.execute(
        "INSERT INTO texts (hash, kind, salt, body) VALUES (?, 'input', ?, 'old')",
        (digest, "cd" * 32),
    )
    with pytest.raises(sqlite3.IntegrityError):
        append_record(
            db,
            key,
            content(input_hash=digest),
            texts=[{"kind": "input", "salt": SALT, "body": "x"}],
        )
    assert count(db, "records") == 0
    assert count(db, "public_keys") == 0
    assert not db.in_transaction


def test_the_connection_is_left_outside_a_transaction(db, key):
    append_record(db, key, content())
    assert not db.in_transaction


def test_a_given_time_is_used(db, key):
    from datetime import datetime, timezone

    moment = datetime(2026, 12, 20, 10, 15, 30, 123000, tzinfo=timezone.utc)
    record = append_record(db, key, content(), now=moment)
    assert record["timestamp"] == "2026-12-20T10:15:30.123Z"


def test_a_tampered_last_record_is_never_built_upon(db, key):
    append_record(db, key, content())
    db.execute("DROP TRIGGER records_no_update")
    db.execute("UPDATE records SET record_json = replace(record_json, 'passed', 'failed')")
    with pytest.raises(StoreError):
        append_record(db, key, content())
    assert count(db, "records") == 1


def test_a_busy_database_gives_an_error_and_writes_nothing(tmp_path, key):
    mine = open_database(tmp_path)
    other = open_database(tmp_path)
    mine.execute("PRAGMA busy_timeout = 0")
    other.execute("BEGIN IMMEDIATE")
    try:
        with pytest.raises(StoreError):
            append_record(mine, key, content())
    finally:
        other.execute("ROLLBACK")
    assert count(mine, "records") == 0
    mine.close()
    other.close()


def test_connections_taking_turns_continue_one_chain(tmp_path, key):
    first = open_database(tmp_path)
    second = open_database(tmp_path)
    for number, connection in enumerate([first, second, first, second]):
        record = append_record(connection, key, content(exchange_id=f"ex-{number}"))
        assert record["sequence_number"] == number
    keys = {key_id(key.public_key()): key.public_key()}
    assert verify_chain(stored(first), keys)["ok"] is True
    first.close()
    second.close()


def test_writers_at_the_same_time_never_fork_the_chain(tmp_path, key):
    open_database(tmp_path).close()
    problems = []

    def writer(name):
        connection = open_database(tmp_path)
        try:
            for number in range(10):
                append_record(connection, key, content(exchange_id=f"{name}-{number}"))
        except BaseException as error:
            problems.append(error)
        finally:
            connection.close()

    threads = [threading.Thread(target=writer, args=(f"w{i}",)) for i in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert problems == []
    connection = open_database(tmp_path)
    records = stored(connection)
    assert [r["sequence_number"] for r in records] == list(range(40))
    keys = {key_id(key.public_key()): key.public_key()}
    report = verify_chain(records, keys)
    assert report["ok"] is True
    assert report["intact_through"] == 39
    connection.close()
