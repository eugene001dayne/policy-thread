"""Saved rules and their versions (decision 0009)."""

import sqlite3

import pytest

from policythread.rulebook import (
    active_rules,
    add_rule,
    list_rules,
    restore_rule,
    retire_rule,
    update_rule,
)
from policythread.store import StoreError, open_database

RULE = {
    "rule_id": "r1",
    "name": "No refunds",
    "condition": {"type": "keyword_exclude", "keywords": ["refund"]},
    "severity": "high",
    "on_violation": "block",
}


@pytest.fixture
def db(tmp_path):
    connection = open_database(tmp_path)
    yield connection
    connection.close()


def versions(db):
    return db.execute("SELECT COUNT(*) FROM rule_versions").fetchone()[0]


def test_a_new_rule_is_version_one_and_active(db):
    assert add_rule(db, RULE) == 1
    assert active_rules(db) == [{**RULE, "description": "", "rule_version": 1}]
    assert not db.in_transaction


def test_rules_are_listed_by_id(db):
    for rule_id in ("b", "a"):
        add_rule(db, {**RULE, "rule_id": rule_id})
    assert [r["rule_id"] for r in active_rules(db)] == ["a", "b"]


def test_an_update_adds_a_version_and_keeps_the_old_one(db):
    add_rule(db, RULE)
    assert update_rule(db, {**RULE, "severity": "low"}) == 2
    [rule] = active_rules(db)
    assert (rule["rule_version"], rule["severity"]) == (2, "low")
    assert versions(db) == 2


def test_retiring_and_restoring_add_versions(db):
    add_rule(db, RULE)
    assert retire_rule(db, "r1") == 2
    assert active_rules(db) == []
    assert list_rules(db)[0]["active"] is False
    assert update_rule(db, {**RULE, "severity": "low"}) == 3
    assert active_rules(db) == []
    assert restore_rule(db, "r1") == 4
    assert active_rules(db)[0]["severity"] == "low"


@pytest.mark.parametrize(
    "change",
    [
        lambda db: add_rule(db, RULE),
        lambda db: update_rule(db, RULE),
        lambda db: update_rule(db, {**RULE, "rule_id": "other"}),
        lambda db: retire_rule(db, "other"),
        lambda db: restore_rule(db, "r1"),
        lambda db: add_rule(db, {**RULE, "rule_id": "r2", "rule_version": 7}),
        lambda db: add_rule(db, {**RULE, "rule_id": "r2", "severity": "urgent"}),
        lambda db: add_rule(db, {**RULE, "rule_id": "r2", "condition": {}}),
        lambda db: add_rule(db, ["r2"]),
    ],
)
def test_a_refused_change_writes_nothing(db, change):
    add_rule(db, RULE)
    with pytest.raises(ValueError):
        change(db)
    assert versions(db) == 1
    assert not db.in_transaction


@pytest.mark.parametrize(
    "statement",
    ["UPDATE rule_versions SET active = 0", "DELETE FROM rule_versions"],
)
def test_a_version_cannot_be_changed_or_deleted(db, statement):
    add_rule(db, RULE)
    with pytest.raises(sqlite3.DatabaseError):
        db.execute(statement)


def test_altered_wording_is_not_used(db):
    add_rule(db, RULE)
    db.execute("DROP TRIGGER rule_texts_no_update")
    db.execute("UPDATE rule_texts SET body = replace(body, 'refund', 'xx')")
    with pytest.raises(StoreError):
        active_rules(db)
