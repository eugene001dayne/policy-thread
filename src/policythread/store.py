"""The SQLite database that holds the chain (decision 0006)."""

import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path

from policythread.chain import format_timestamp

DATABASE_FILE = "policythread.db"
LAYOUT_VERSION = 1
MINIMUM_SQLITE = (3, 31, 0)

_SEARCHABLE = ("exchange_id", "rule_id", "result", "action", "timestamp")


class StoreError(Exception):
    """The database cannot be used. It is never replaced automatically."""


def _searchable(name):
    return (
        f"{name} TEXT GENERATED ALWAYS AS "
        f"(json_extract(record_json, '$.{name}')) VIRTUAL"
    )


_LAYOUT = [
    "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    "CREATE TABLE records ("
    " sequence_number INTEGER PRIMARY KEY CHECK (sequence_number >= 0),"
    " record_json TEXT NOT NULL CHECK (json_valid(record_json)),"
    " record_hash TEXT NOT NULL UNIQUE CHECK (length(record_hash) = 64),"
    " prev_hash TEXT UNIQUE CHECK (prev_hash IS NULL OR length(prev_hash) = 64),"
    + " ".join(_searchable(name) + "," for name in _SEARCHABLE)
    + " CHECK ((sequence_number = 0) = (prev_hash IS NULL)))",
    *[
        f"CREATE INDEX records_{name} ON records ({name})"
        for name in _SEARCHABLE
    ],
    "CREATE TABLE texts ("
    " hash TEXT PRIMARY KEY,"
    " kind TEXT NOT NULL CHECK (kind IN ('input', 'output', 'context', 'reason')),"
    " salt TEXT NOT NULL,"
    " body TEXT NOT NULL)",
    "CREATE TABLE rule_texts ("
    " hash TEXT PRIMARY KEY CHECK (length(hash) = 64),"
    " body TEXT NOT NULL CHECK (json_valid(body)))",
    "CREATE TABLE rule_versions ("
    " rule_id TEXT NOT NULL CHECK (rule_id != ''),"
    " rule_version INTEGER NOT NULL CHECK (rule_version >= 1),"
    " rule_hash TEXT NOT NULL REFERENCES rule_texts (hash),"
    " active INTEGER NOT NULL CHECK (active IN (0, 1)),"
    " created_at TEXT NOT NULL,"
    " PRIMARY KEY (rule_id, rule_version))",
    "CREATE TABLE public_keys ("
    " kid TEXT PRIMARY KEY, jwk TEXT NOT NULL, first_used_at TEXT NOT NULL)",
    "CREATE TRIGGER records_no_update BEFORE UPDATE ON records"
    " BEGIN SELECT RAISE(ABORT, 'records are append-only'); END",
    "CREATE TRIGGER records_no_delete BEFORE DELETE ON records"
    " BEGIN SELECT RAISE(ABORT, 'records are append-only'); END",
    "CREATE TRIGGER rule_texts_no_update BEFORE UPDATE ON rule_texts"
    " BEGIN SELECT RAISE(ABORT, 'rule wording is never changed'); END",
    "CREATE TRIGGER rule_texts_no_delete BEFORE DELETE ON rule_texts"
    " BEGIN SELECT RAISE(ABORT, 'rule wording is never deleted'); END",
    "CREATE TRIGGER rule_versions_no_update BEFORE UPDATE ON rule_versions"
    " BEGIN SELECT RAISE(ABORT, 'rule versions are never changed'); END",
    "CREATE TRIGGER rule_versions_no_delete BEFORE DELETE ON rule_versions"
    " BEGIN SELECT RAISE(ABORT, 'rule versions are never deleted'); END",
]


def _configure(connection):
    """Settings that belong to a connection, so every one gets them."""
    connection.execute("PRAGMA journal_mode = WAL")
    connection.execute("PRAGMA synchronous = FULL")
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 5000")


def _ensure_layout(connection):
    """Create the tables on first use. Refuse a layout from the future."""
    connection.execute("BEGIN IMMEDIATE")
    try:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version > LAYOUT_VERSION:
            raise StoreError(
                f"the database uses layout {version}, newer than this "
                f"program understands ({LAYOUT_VERSION})"
            )
        if version == 0:
            for statement in _LAYOUT:
                connection.execute(statement)
            now = format_timestamp(datetime.now(timezone.utc))
            connection.execute(
                "INSERT INTO meta (key, value) VALUES ('chain_id', ?)",
                (str(uuid.uuid4()),),
            )
            connection.execute(
                "INSERT INTO meta (key, value) VALUES ('created_at', ?)", (now,)
            )
            connection.execute(f"PRAGMA user_version = {LAYOUT_VERSION}")
    except BaseException:
        connection.execute("ROLLBACK")
        raise
    connection.execute("COMMIT")


def open_database(directory, sqlite_version=None):
    """Open the chain database in this folder, creating it on first use.

    Returns a connection in autocommit mode: callers begin and end their
    own transactions. The database file is created readable only by its
    owner. The sqlite_version argument exists for testing.
    """
    version = (
        sqlite3.sqlite_version_info if sqlite_version is None else tuple(sqlite_version)
    )
    if version < MINIMUM_SQLITE:
        needed = ".".join(map(str, MINIMUM_SQLITE))
        raise StoreError(f"SQLite {needed} or newer is needed")
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = directory / DATABASE_FILE
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        os.close(os.open(path, flags, 0o600))
    except FileExistsError:
        pass
    connection = sqlite3.connect(path, isolation_level=None)
    try:
        _configure(connection)
        _ensure_layout(connection)
    except sqlite3.DatabaseError as error:
        connection.close()
        raise StoreError(f"cannot use the database {path}: {error}") from error
    except BaseException:
        connection.close()
        raise
    return connection


_TABLES = {"meta", "records", "texts", "rule_texts", "public_keys"}


def open_for_reading(directory):
    """Open an existing database read-only. Nothing is ever created."""
    path = Path(directory) / DATABASE_FILE
    if not path.is_file():
        raise StoreError(f"there is no database at {path}")
    connection = sqlite3.connect(
        path.resolve().as_uri() + "?mode=ro", uri=True, isolation_level=None
    )
    try:
        connection.execute("PRAGMA busy_timeout = 5000")
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        names = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        if version != LAYOUT_VERSION or not _TABLES <= names:
            raise StoreError(f"{path} does not have the layout this program reads")
    except sqlite3.DatabaseError as error:
        connection.close()
        raise StoreError(f"cannot read the database {path}: {error}") from error
    except BaseException:
        connection.close()
        raise
    return connection
