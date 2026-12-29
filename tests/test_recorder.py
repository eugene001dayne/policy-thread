"""Recording the evaluation of one exchange (decision 0007)."""

import hashlib
import json
import uuid

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import policythread
from policythread.canonical import canonical_bytes
from policythread.recorder import record_exchange
from policythread.signing import key_id
from policythread.store import open_database
from policythread.texts import text_hash
from policythread.verify import verify_chain

JUDGE = {
    "model_id": "model-x",
    "judge_provider": "provider-x",
    "judge_prompt_version": "1",
}


@pytest.fixture
def key():
    return Ed25519PrivateKey.generate()


@pytest.fixture
def db(tmp_path):
    connection = open_database(tmp_path)
    yield connection
    connection.close()


def rule(rule_id="r1", **changes):
    fields = {
        "rule_id": rule_id,
        "rule_version": 1,
        "name": "No refunds",
        "description": "Never promise a refund.",
        "condition": {"type": "keyword_exclude", "keywords": ["refund"]},
        "severity": "high",
        "on_violation": "block",
    }
    return {**fields, **changes}


def verdict(rule_id="r1", result="passed", rule_changes=None, **extra):
    changed = {**rule(rule_id), **(rule_changes or {})}
    return {"rule": changed, "result": result, **extra}


def record(db, key, verdicts=None, **changes):
    arguments = {"input_text": "question", "output_text": "answer", **changes}
    verdicts = [verdict()] if verdicts is None else verdicts
    return record_exchange(db, key, verdicts=verdicts, **arguments)


def count(connection, table):
    return connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def texts(connection, kind):
    return connection.execute(
        "SELECT hash, salt, body FROM texts WHERE kind = ?", (kind,)
    ).fetchall()


def nothing_written(connection):
    return all(
        count(connection, table) == 0
        for table in ("records", "texts", "rule_texts", "public_keys")
    )


def test_one_signed_record_per_rule_in_the_order_given(db, key):
    records = record(db, key, [verdict("b"), verdict("a")])
    assert [r["rule_id"] for r in records] == ["b", "a"]
    stored = [
        json.loads(row[0])
        for row in db.execute(
            "SELECT record_json FROM records ORDER BY sequence_number"
        )
    ]
    assert stored == records
    keys = {key_id(key.public_key()): key.public_key()}
    assert verify_chain(stored, keys)["ok"] is True


@pytest.mark.parametrize(
    "result, on_violation, action",
    [
        ("passed", "block", "allow"),
        ("failed", "block", "block"),
        ("failed", "log", "log"),
        ("not_evaluated", "alert", "alert"),
        ("not_evaluated", "block", "block"),
    ],
)
def test_the_action_follows_the_result_and_the_rule(
    db, key, result, on_violation, action
):
    [saved] = record(
        db, key, [verdict(result=result, rule_changes={"on_violation": on_violation})]
    )
    assert (saved["result"], saved["action"]) == (result, action)


def test_each_exchange_gets_its_own_id(db, key):
    first = record(db, key, [verdict("a"), verdict("b")])
    [second] = record(db, key)
    assert first[0]["exchange_id"] == first[1]["exchange_id"]
    assert first[0]["exchange_id"] != second["exchange_id"]
    assert uuid.UUID(second["exchange_id"]).version == 4


def test_the_texts_are_saved_once_and_match_their_hashes(db, key):
    records = record(db, key, [verdict("a"), verdict("b")])
    for kind, field, body in (
        ("input", "input_hash", "question"),
        ("output", "output_hash", "answer"),
    ):
        [(digest, salt, saved)] = texts(db, kind)
        assert saved == body
        assert digest == text_hash(salt, body)
        assert {r[field] for r in records} == {digest}


def test_each_reason_has_its_own_salt(db, key):
    records = record(
        db,
        key,
        [verdict("a", "failed", reason="no"), verdict("b", "failed", reason="no")],
    )
    assert records[0]["reason_hash"] != records[1]["reason_hash"]
    assert len(texts(db, "reason")) == 2


@pytest.mark.parametrize("extra", [{}, {"reason": None}, {"reason": ""}])
def test_a_missing_or_empty_reason_is_null(db, key, extra):
    [saved] = record(db, key, [verdict(**extra)])
    assert saved["reason_hash"] is None
    assert texts(db, "reason") == []


def test_the_context_is_hashed_in_its_canonical_form(db, key):
    turns = [
        {"role": "user", "content": "hi"},
        {"role": "assistant", "content": "hello"},
    ]
    [saved] = record(db, key, context=turns)
    [(digest, salt, body)] = texts(db, "context")
    assert body == canonical_bytes(turns).decode("utf-8")
    assert saved["context_hash"] == digest == text_hash(salt, body)


@pytest.mark.parametrize("context", [None, []])
def test_no_earlier_turns_means_a_null_context(db, key, context):
    [saved] = record(db, key, context=context)
    assert saved["context_hash"] is None
    assert texts(db, "context") == []


def test_the_rule_hash_covers_the_wording_and_the_wording_is_saved(db, key):
    [saved] = record(db, key)
    wording = {
        name: value
        for name, value in rule().items()
        if name not in ("rule_id", "rule_version")
    }
    body = canonical_bytes(wording)
    assert saved["rule_hash"] == hashlib.sha256(body).hexdigest()
    assert db.execute("SELECT hash, body FROM rule_texts").fetchall() == [
        (saved["rule_hash"], body.decode("utf-8"))
    ]


@pytest.mark.parametrize(
    "changes",
    [
        {"name": "Other"},
        {"description": "Other"},
        {"condition": {"type": "max_length", "value": 5}},
        {"severity": "low"},
        {"on_violation": "log"},
    ],
)
def test_changing_any_wording_changes_the_rule_hash(db, key, changes):
    [before] = record(db, key)
    [after] = record(db, key, [verdict(rule_changes=changes)])
    assert before["rule_hash"] != after["rule_hash"]


def test_the_judge_and_engine_version_are_recorded(db, key):
    judged, plain = record(db, key, [verdict("a", judge=JUDGE), verdict("b")])
    assert {name: judged[name] for name in JUDGE} == JUDGE
    assert [plain[name] for name in JUDGE] == [None, None, None]
    assert judged["engine_version"] == policythread.__version__ == "2.0.0.dev0"


@pytest.mark.parametrize(
    "bad",
    [
        verdict("b", "skipped"),
        verdict("b", action="allow"),
        verdict("b", reason=5),
        verdict("b", judge={"model_id": "m"}),
        verdict("b", judge=dict.fromkeys(JUDGE)),
        verdict("b", rule_changes={"rule_id": ""}),
        verdict("b", rule_changes={"rule_version": 0}),
        verdict("b", rule_changes={"name": ""}),
        verdict("b", rule_changes={"description": None}),
        verdict("b", rule_changes={"condition": "refund"}),
        verdict("b", rule_changes={"condition": {"score": 0.5}}),
        verdict("b", rule_changes={"severity": "urgent"}),
        verdict("b", rule_changes={"on_violation": "log_only"}),
        verdict("b", rule_changes={"extra": 1}),
        {"rule": rule("b")},
    ],
)
def test_one_bad_verdict_means_nothing_is_written(db, key, bad):
    with pytest.raises(ValueError):
        record(db, key, [verdict("a"), bad])
    assert nothing_written(db)


@pytest.mark.parametrize(
    "changes",
    [
        {"verdicts": []},
        {"verdicts": [verdict("a"), verdict("a")]},
        {"input_text": None},
        {"output_text": b"answer"},
        {"context": "hi"},
        {"context": [{"role": "user"}]},
        {"context": [{"role": "", "content": "hi"}]},
        {"context": [{"role": "user", "content": "hi", "name": "x"}]},
    ],
)
def test_a_bad_exchange_means_nothing_is_written(db, key, changes):
    with pytest.raises(ValueError):
        record(db, key, **changes)
    assert nothing_written(db)
