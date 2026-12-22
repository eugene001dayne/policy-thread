import json
import re
import sqlite3
import stat
import sys
import uuid

import pytest

from policythread.store import DATABASE_FILE, StoreError, open_database

posix_only = pytest.mark.skipif(
    sys.platform == "win32", reason="file permissions work differently on Windows"
)

A, B, C = "a" * 64, "b" * 64, "c" * 64


def record_json(**changes):
    fields = {
        "exchange_id": "ex-1",
        "rule_id": "rule-1",
        "result": "passed",
        "action": "allow",
        "timestamp": "2026-12-20T10:15:30.123Z",
    }
    return json.dumps({**fields, **changes})


def add(connection, sequence, record_hash, prev_hash, text=None):
    connection.execute(
        "INSERT INTO records (sequence_number, record_json, record_hash, prev_hash)"
        " VALUES (?, ?, ?, ?)",
        (sequence, text or record_json(), record_hash, prev_hash),
    )


def count(connection, table):
    return connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def test_the_database_and_its_tables_are_created(tmp_path):
    connection = open_database(tmp_path / "data")
    assert (tmp_path / "data" / DATABASE_FILE).is_file()
    names = {
        row[0]
        for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    assert {"meta", "records", "texts", "public_keys"} <= names


def test_the_safety_settings_are_on(tmp_path):
    connection = open_database(tmp_path)
    assert connection.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert connection.execute("PRAGMA synchronous").fetchone()[0] == 2
    assert connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    assert connection.execute("PRAGMA busy_timeout").fetchone()[0] == 5000
    assert connection.isolation_level is None


def test_the_settings_apply_to_every_new_connection(tmp_path):
    open_database(tmp_path).close()
    again = open_database(tmp_path)
    assert again.execute("PRAGMA synchronous").fetchone()[0] == 2
    assert again.execute("PRAGMA busy_timeout").fetchone()[0] == 5000


def test_the_chain_id_and_creation_time_are_stored_once(tmp_path):
    first = open_database(tmp_path)
    meta = dict(first.execute("SELECT key, value FROM meta"))
    assert uuid.UUID(meta["chain_id"]).version == 4
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", meta["created_at"])
    first.close()
    second = open_database(tmp_path)
    assert dict(second.execute("SELECT key, value FROM meta")) == meta


def test_the_layout_version_is_recorded(tmp_path):
    assert open_database(tmp_path).execute("PRAGMA user_version").fetchone()[0] == 1


def test_a_newer_layout_is_refused_and_left_alone(tmp_path):
    open_database(tmp_path).close()
    raw = sqlite3.connect(tmp_path / DATABASE_FILE)
    raw.execute("PRAGMA user_version = 2")
    raw.commit()
    raw.close()
    with pytest.raises(StoreError):
        open_database(tmp_path)
    raw = sqlite3.connect(tmp_path / DATABASE_FILE)
    assert raw.execute("PRAGMA user_version").fetchone()[0] == 2


def test_an_old_sqlite_is_refused_before_anything_is_created(tmp_path):
    with pytest.raises(StoreError):
        open_database(tmp_path / "data", sqlite_version=(3, 30, 1))
    assert not (tmp_path / "data" / DATABASE_FILE).exists()


def test_the_minimum_sqlite_version_is_accepted(tmp_path):
    assert open_database(tmp_path, sqlite_version=(3, 31, 0)) is not None


def test_a_file_that_is_not_a_database_is_refused_and_left_alone(tmp_path):
    (tmp_path / DATABASE_FILE).write_bytes(b"this is not a database" * 50)
    with pytest.raises(StoreError):
        open_database(tmp_path)
    assert (tmp_path / DATABASE_FILE).read_bytes() == b"this is not a database" * 50


def test_records_survive_closing_and_reopening(tmp_path):
    connection = open_database(tmp_path)
    add(connection, 0, A, None)
    connection.close()
    assert count(open_database(tmp_path), "records") == 1


def test_a_record_cannot_be_changed(tmp_path):
    connection = open_database(tmp_path)
    add(connection, 0, A, None)
    with pytest.raises(sqlite3.DatabaseError):
        connection.execute("UPDATE records SET record_json = '{}'")


def test_a_record_cannot_be_deleted(tmp_path):
    connection = open_database(tmp_path)
    add(connection, 0, A, None)
    with pytest.raises(sqlite3.DatabaseError):
        connection.execute("DELETE FROM records")
    assert count(connection, "records") == 1


def test_two_records_cannot_share_a_position(tmp_path):
    connection = open_database(tmp_path)
    add(connection, 0, A, None)
    with pytest.raises(sqlite3.IntegrityError):
        add(connection, 0, B, None)


def test_two_records_cannot_follow_the_same_record(tmp_path):
    connection = open_database(tmp_path)
    add(connection, 0, A, None)
    add(connection, 1, B, A)
    with pytest.raises(sqlite3.IntegrityError):
        add(connection, 2, C, A)


def test_two_records_cannot_share_a_hash(tmp_path):
    connection = open_database(tmp_path)
    add(connection, 0, A, None)
    with pytest.raises(sqlite3.IntegrityError):
        add(connection, 1, A, A)


def test_only_the_first_record_has_no_previous_hash(tmp_path):
    connection = open_database(tmp_path)
    with pytest.raises(sqlite3.IntegrityError):
        add(connection, 0, A, B)
    with pytest.raises(sqlite3.IntegrityError):
        add(connection, 1, A, None)


def test_a_negative_position_is_refused(tmp_path):
    with pytest.raises(sqlite3.IntegrityError):
        add(open_database(tmp_path), -1, A, B)


@pytest.mark.parametrize("bad", ["short", "A" * 65, ""])
def test_a_hash_must_be_64_characters(tmp_path, bad):
    connection = open_database(tmp_path)
    with pytest.raises(sqlite3.IntegrityError):
        add(connection, 0, bad, None)


def test_a_record_must_be_valid_json(tmp_path):
    connection = open_database(tmp_path)
    with pytest.raises(sqlite3.DatabaseError):
        add(connection, 0, A, None, text="{not json")
    assert count(connection, "records") == 0


def test_searchable_columns_come_from_the_signed_record(tmp_path):
    connection = open_database(tmp_path)
    add(connection, 0, A, None, text=record_json(result="failed", action="block"))
    row = connection.execute(
        "SELECT exchange_id, rule_id, result, action, timestamp FROM records"
        " WHERE result = 'failed' AND action = 'block'"
    ).fetchone()
    assert row == ("ex-1", "rule-1", "failed", "block", "2026-12-20T10:15:30.123Z")


def test_a_searchable_column_cannot_be_written_directly(tmp_path):
    connection = open_database(tmp_path)
    with pytest.raises(sqlite3.DatabaseError):
        connection.execute(
            "INSERT INTO records (sequence_number, record_json, record_hash,"
            " prev_hash, result) VALUES (0, ?, ?, NULL, 'passed')",
            (record_json(), A),
        )


def test_texts_can_be_stored_and_deleted_without_touching_records(tmp_path):
    connection = open_database(tmp_path)
    add(connection, 0, A, None)
    connection.execute(
        "INSERT INTO texts (hash, kind, salt, body) VALUES (?, 'input', ?, 'hello')",
        (B, "f" * 64),
    )
    connection.execute("DELETE FROM texts")
    assert count(connection, "texts") == 0
    assert count(connection, "records") == 1


def test_a_text_needs_a_known_kind_and_a_unique_hash(tmp_path):
    connection = open_database(tmp_path)
    with pytest.raises(sqlite3.IntegrityError):
        connection.execute(
            "INSERT INTO texts (hash, kind, salt, body) VALUES (?, 'other', ?, 'x')",
            (A, "f" * 64),
        )
    connection.execute(
        "INSERT INTO texts (hash, kind, salt, body) VALUES (?, 'output', ?, 'x')",
        (A, "f" * 64),
    )
    with pytest.raises(sqlite3.IntegrityError):
        connection.execute(
            "INSERT INTO texts (hash, kind, salt, body) VALUES (?, 'input', ?, 'y')",
            (A, "e" * 64),
        )


def test_a_public_key_is_stored_once(tmp_path):
    connection = open_database(tmp_path)
    sql = "INSERT INTO public_keys (kid, jwk, first_used_at) VALUES (?, ?, ?)"
    connection.execute(sql, ("kid-1", "{}", "2026-12-20T10:15:30.123Z"))
    with pytest.raises(sqlite3.IntegrityError):
        connection.execute(sql, ("kid-1", "{}", "2026-12-20T10:15:31.000Z"))


@posix_only
def test_the_database_and_a_new_folder_are_private_to_the_user(tmp_path):
    folder = tmp_path / "data"
    connection = open_database(folder)
    add(connection, 0, A, None)
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert stat.S_IMODE((folder / DATABASE_FILE).stat().st_mode) == 0o600
    wal = folder / (DATABASE_FILE + "-wal")
    if wal.exists():
        assert stat.S_IMODE(wal.stat().st_mode) == 0o600
