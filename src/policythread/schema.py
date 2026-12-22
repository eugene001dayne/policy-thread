"""What the caller's part of a record may contain (decision 0002)."""

import re

RESULTS = ("passed", "failed", "not_evaluated")
ACTIONS = ("allow", "log", "alert", "block")

_HASH = re.compile(r"[0-9a-f]{64}")

_FIELDS = frozenset(
    {
        "exchange_id",
        "input_hash",
        "output_hash",
        "context_hash",
        "rule_id",
        "rule_version",
        "rule_hash",
        "result",
        "action",
        "model_id",
        "judge_provider",
        "judge_prompt_version",
        "reason_hash",
        "engine_version",
    }
)


def _is_text(value):
    return isinstance(value, str) and value != ""


def _is_hash(value):
    return isinstance(value, str) and _HASH.fullmatch(value) is not None


def validate_content(content):
    """Raise ValueError unless the content is exactly what format
    version 1 allows. Returns None when it is fine."""
    if not isinstance(content, dict):
        raise ValueError("content must be an object")
    missing = _FIELDS - content.keys()
    if missing:
        raise ValueError(f"missing fields: {sorted(missing)}")
    unknown = content.keys() - _FIELDS
    if unknown:
        raise ValueError(f"unknown fields: {sorted(unknown)}")

    for field in ("exchange_id", "rule_id", "engine_version"):
        if not _is_text(content[field]):
            raise ValueError(f"{field} must be a non-empty string")
    for field in ("input_hash", "output_hash", "rule_hash"):
        if not _is_hash(content[field]):
            raise ValueError(f"{field} must be 64 lowercase hex characters")
    for field in ("context_hash", "reason_hash"):
        if content[field] is not None and not _is_hash(content[field]):
            raise ValueError(f"{field} must be null or 64 lowercase hex characters")
    version = content["rule_version"]
    if type(version) is not int or version < 1:
        raise ValueError("rule_version must be a whole number of at least 1")
    if content["result"] not in RESULTS:
        raise ValueError(f"result must be one of {RESULTS}")
    if content["action"] not in ACTIONS:
        raise ValueError(f"action must be one of {ACTIONS}")

    judge = [content[f] for f in ("model_id", "judge_provider", "judge_prompt_version")]
    if any(v is not None for v in judge):
        if not all(_is_text(v) for v in judge):
            raise ValueError("the judge fields must be all null or all non-empty text")

    if content["result"] == "passed":
        if content["action"] != "allow":
            raise ValueError("a passed result goes with the action allow")
    elif content["action"] == "allow":
        raise ValueError("a failed or not_evaluated result needs log, alert or block")
    return None
