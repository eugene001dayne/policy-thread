"""Saved rules, kept as numbered versions (decision 0009)."""

import hashlib
import json
from contextlib import contextmanager
from datetime import datetime, timezone

from policythread.chain import format_timestamp
from policythread.checks import check_condition
from policythread.recorder import check_rule
from policythread.rules import WORDING_FIELDS, seal_rule
from policythread.store import StoreError


@contextmanager
def _writing(connection):
    connection.execute("BEGIN IMMEDIATE")
    try:
        yield
        connection.execute("COMMIT")
    except BaseException:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        raise


def _checked(rule):
    """A complete rule without its version number, or ValueError."""
    if not isinstance(rule, dict) or "rule_version" in rule:
        raise ValueError("give a rule as an object, without rule_version")
    full = {"description": "", **rule}
    check_rule({**full, "rule_version": 1})
    check_condition(full["condition"])
    return full


def _latest(connection, rule_id):
    return connection.execute(
        "SELECT rule_version, rule_hash, active FROM rule_versions"
        " WHERE rule_id = ? ORDER BY rule_version DESC LIMIT 1",
        (rule_id,),
    ).fetchone()


def _existing(connection, rule_id):
    latest = _latest(connection, rule_id)
    if latest is None:
        raise ValueError(f"there is no rule called {rule_id}")
    return latest


def _wording(connection, digest):
    row = connection.execute(
        "SELECT body FROM rule_texts WHERE hash = ?", (digest,)
    ).fetchone()
    if row is None or hashlib.sha256(row[0].encode("utf-8")).hexdigest() != digest:
        raise StoreError("saved rule wording is missing or has been altered")
    return json.loads(row[0])


def _save(connection, rule_id, version, wording, active):
    digest, body = seal_rule(wording)
    connection.execute(
        "INSERT INTO rule_texts (hash, body) VALUES (?, ?)"
        " ON CONFLICT (hash) DO NOTHING",
        (digest, body),
    )
    connection.execute(
        "INSERT INTO rule_versions VALUES (?, ?, ?, ?, ?)",
        (
            rule_id,
            version,
            digest,
            int(active),
            format_timestamp(datetime.now(timezone.utc)),
        ),
    )


def add_rule(connection, rule):
    """Save a new rule as version 1. Returns its version number."""
    full = _checked(rule)
    with _writing(connection):
        if _latest(connection, full["rule_id"]):
            raise ValueError(f"there is already a rule called {full['rule_id']}")
        words = {field: full[field] for field in WORDING_FIELDS}
        _save(connection, full["rule_id"], 1, words, True)
    return 1


def update_rule(connection, rule):
    """Save new wording for a rule. Returns the new version number."""
    full = _checked(rule)
    words = {field: full[field] for field in WORDING_FIELDS}
    with _writing(connection):
        version, digest, active = _existing(connection, full["rule_id"])
        if seal_rule(words)[0] == digest:
            raise ValueError("nothing has changed")
        _save(connection, full["rule_id"], version + 1, words, active)
    return version + 1


def _set_active(connection, rule_id, active):
    with _writing(connection):
        version, digest, current = _existing(connection, rule_id)
        if bool(current) == active:
            state = "active" if active else "retired"
            raise ValueError(f"rule {rule_id} is already {state}")
        _save(
            connection, rule_id, version + 1, _wording(connection, digest), active
        )
    return version + 1


def retire_rule(connection, rule_id):
    """Stop checking a rule. Its history stays."""
    return _set_active(connection, rule_id, False)


def restore_rule(connection, rule_id):
    """Check a retired rule again."""
    return _set_active(connection, rule_id, True)


def list_rules(connection):
    """The latest version of every rule, by rule_id, with "active"."""
    ids = connection.execute(
        "SELECT DISTINCT rule_id FROM rule_versions ORDER BY rule_id"
    ).fetchall()
    rules = []
    for (rule_id,) in ids:
        version, digest, active = _latest(connection, rule_id)
        rules.append(
            {
                "rule_id": rule_id,
                "rule_version": version,
                **_wording(connection, digest),
                "active": bool(active),
            }
        )
    return rules


def active_rules(connection):
    """The rules to check now, in the form record_exchange takes."""
    return [
        {name: value for name, value in rule.items() if name != "active"}
        for rule in list_rules(connection)
        if rule["active"]
    ]
