"""Checking an exchange against the saved rules (decision 0009)."""

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from policythread import checks
from policythread.audit import verify_database
from policythread.engine import check_exchange
from policythread.recorder import record_exchange
from policythread.rulebook import active_rules, add_rule, retire_rule
from policythread.store import open_database


@pytest.fixture
def key():
    return Ed25519PrivateKey.generate()


@pytest.fixture
def db(tmp_path):
    connection = open_database(tmp_path)
    yield connection
    connection.close()


def rule(rule_id, on_violation, condition=None):
    return {
        "rule_id": rule_id,
        "name": rule_id,
        "condition": condition or {"type": "max_length", "max_length": 3},
        "severity": "low",
        "on_violation": on_violation,
    }


def check(db, key, output="long answer"):
    return check_exchange(db, key, input_text="q", output_text=output)


def records(db):
    return db.execute("SELECT COUNT(*) FROM records").fetchone()[0]


@pytest.mark.parametrize(
    "actions, overall",
    [
        (["log"], "log"),
        (["alert", "log"], "alert"),
        (["log", "block", "alert"], "block"),
    ],
)
def test_the_overall_action_is_the_strictest(db, key, actions, overall):
    for number, action in enumerate(actions):
        add_rule(db, rule(f"r{number}", action))
    outcome = check(db, key)
    assert outcome["action"] == overall
    assert [r["action"] for r in outcome["results"]] == actions


def test_a_pass_allows_and_is_recorded(db, key):
    add_rule(db, rule("r1", "block"))
    outcome = check(db, key, output="ok")
    assert outcome["action"] == "allow"
    assert outcome["results"] == [
        {"rule_id": "r1", "result": "passed", "action": "allow", "reason": None}
    ]
    assert records(db) == 1
    assert verify_database(db)["ok"] is True


def test_retired_rules_are_not_checked(db, key):
    add_rule(db, rule("r1", "block"))
    add_rule(db, rule("r2", "log"))
    retire_rule(db, "r1")
    assert [r["rule_id"] for r in check(db, key)["results"]] == ["r2"]


def test_a_rule_that_cannot_finish_blocks(db, key, monkeypatch):
    monkeypatch.setattr(checks, "PATTERN_TIMEOUT_SECONDS", 0.05)
    slow = {"type": "regex_exclude", "pattern": "(a|a)*$"}
    add_rule(db, rule("r1", "block", slow))
    outcome = check(db, key, output="a" * 40 + "b")
    assert outcome["action"] == "block"
    assert outcome["results"][0]["result"] == "not_evaluated"


def test_no_active_rules_is_refused(db, key):
    with pytest.raises(ValueError, match="no active rules"):
        check(db, key)
    assert records(db) == 0


def test_text_that_is_not_a_string_is_refused(db, key):
    add_rule(db, rule("r1", "block"))
    with pytest.raises(ValueError):
        check_exchange(db, key, input_text="q", output_text=None)
    assert records(db) == 0


def test_a_saved_version_cannot_be_recorded_with_other_wording(db, key):
    add_rule(db, rule("r1", "block"))
    [saved] = active_rules(db)
    with pytest.raises(ValueError, match="different wording"):
        record_exchange(
            db,
            key,
            input_text="q",
            output_text="a",
            verdicts=[{"rule": {**saved, "name": "other"}, "result": "passed"}],
        )
    assert records(db) == 0
