"""Record the evaluation of one exchange (decision 0007).

Judging happens before this is called. The caller says what was asked,
what was answered and how each rule came out. The salts, hashes, action
and identifiers are worked out here.
"""

import uuid

from policythread import __version__
from policythread.append import append_records
from policythread.canonical import canonical_bytes
from policythread.rules import WORDING_FIELDS, seal_rule
from policythread.schema import RESULTS
from policythread.texts import seal_text

SEVERITIES = ("critical", "high", "medium", "low")
ON_VIOLATION = ("block", "alert", "log")

_RULE_FIELDS = frozenset({"rule_id", "rule_version", *WORDING_FIELDS})
_JUDGE_FIELDS = ("model_id", "judge_provider", "judge_prompt_version")


def _is_text(value):
    return isinstance(value, str) and value != ""


def check_rule(rule):
    if not isinstance(rule, dict) or set(rule) != _RULE_FIELDS:
        raise ValueError(f"a rule needs exactly: {sorted(_RULE_FIELDS)}")
    for field in ("rule_id", "name"):
        if not _is_text(rule[field]):
            raise ValueError(f"{field} must be a non-empty string")
    if not isinstance(rule["description"], str):
        raise ValueError("description must be a string")
    if not isinstance(rule["condition"], dict):
        raise ValueError("condition must be an object")
    if rule["severity"] not in SEVERITIES:
        raise ValueError(f"severity must be one of {SEVERITIES}")
    if rule["on_violation"] not in ON_VIOLATION:
        raise ValueError(f"on_violation must be one of {ON_VIOLATION}")


def _check_verdict(verdict):
    if not isinstance(verdict, dict) or not (
        {"rule", "result"} <= set(verdict) <= {"rule", "result", "reason", "judge"}
    ):
        raise ValueError("a verdict needs rule and result, plus reason and judge")
    check_rule(verdict["rule"])
    if verdict["result"] not in RESULTS:
        raise ValueError(f"result must be one of {RESULTS}")
    reason = verdict.get("reason")
    if reason is not None and not isinstance(reason, str):
        raise ValueError("reason must be a string")
    judge = verdict.get("judge")
    if judge is not None and not (
        isinstance(judge, dict)
        and set(judge) == set(_JUDGE_FIELDS)
        and all(_is_text(value) for value in judge.values())
    ):
        raise ValueError(f"judge needs non-empty text for: {_JUDGE_FIELDS}")


def _context_text(context):
    """The earlier turns in their hashed form, or None if there are none."""
    if context is None:
        return None
    if not isinstance(context, list):
        raise ValueError("context must be a list of turns")
    for turn in context:
        if not (
            isinstance(turn, dict)
            and set(turn) == {"role", "content"}
            and _is_text(turn["role"])
            and isinstance(turn["content"], str)
        ):
            raise ValueError("each turn needs exactly a role and a content string")
    return canonical_bytes(context).decode("utf-8") if context else None


def _refuse_changed_wording(connection, contents):
    """A saved rule version keeps its wording (decision 0009)."""
    for content in contents:
        saved = connection.execute(
            "SELECT rule_hash FROM rule_versions"
            " WHERE rule_id = ? AND rule_version = ?",
            (content["rule_id"], content["rule_version"]),
        ).fetchone()
        if saved and saved[0] != content["rule_hash"]:
            raise ValueError(
                f"rule {content['rule_id']} version {content['rule_version']}"
                " is saved with different wording"
            )


def record_exchange(
    connection, private_key, *, input_text, output_text, verdicts, context=None
):
    """Save one signed record per rule, all or nothing.

    verdicts: one {"rule", "result", "reason", "judge"} per rule; reason
    and judge may be left out. context: the earlier turns the judge saw,
    as {"role", "content"} in order. Returns the signed records in the
    order of the verdicts, only after they are committed.
    """
    verdicts = list(verdicts)
    if not verdicts:
        raise ValueError("there is no verdict to record")
    for verdict in verdicts:
        _check_verdict(verdict)
    rule_ids = [verdict["rule"]["rule_id"] for verdict in verdicts]
    if len(set(rule_ids)) != len(rule_ids):
        raise ValueError("each rule_id may appear only once in an exchange")

    texts = []

    def keep(kind, body):
        if body is None:
            return None
        salt, digest = seal_text(body)
        texts.append({"kind": kind, "salt": salt, "body": body})
        return digest

    for name, value in (("input_text", input_text), ("output_text", output_text)):
        if not isinstance(value, str):
            raise ValueError(f"{name} must be a string")
    shared = {
        "exchange_id": str(uuid.uuid4()),
        "input_hash": keep("input", input_text),
        "output_hash": keep("output", output_text),
        "context_hash": keep("context", _context_text(context)),
        "engine_version": __version__,
    }

    contents = []
    wording = []
    for verdict in verdicts:
        rule = verdict["rule"]
        words = {field: rule[field] for field in WORDING_FIELDS}
        wording.append(words)
        result = verdict["result"]
        judge = verdict.get("judge") or dict.fromkeys(_JUDGE_FIELDS)
        contents.append(
            {
                **shared,
                **judge,
                "rule_id": rule["rule_id"],
                "rule_version": rule["rule_version"],
                "rule_hash": seal_rule(words)[0],
                "result": result,
                "action": "allow" if result == "passed" else rule["on_violation"],
                "reason_hash": keep("reason", verdict.get("reason") or None),
            }
        )

    _refuse_changed_wording(connection, contents)

    return append_records(
        connection, private_key, contents, texts=texts, wording=wording
    )
