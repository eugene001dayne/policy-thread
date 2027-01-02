"""Check one exchange against the saved rules (decisions 0009, 0010)."""

from policythread.checks import check_condition, evaluate
from policythread.judge import PROMPT_VERSION
from policythread.recorder import record_exchange
from policythread.rulebook import active_rules

_MILDEST_FIRST = ("allow", "log", "alert", "block")


def _verdict(rule, input_text, output_text, judge):
    condition = rule["condition"]
    if condition.get("type") != "semantic":
        result, reason = evaluate(condition, input_text, output_text)
        return {"rule": rule, "result": result, "reason": reason}

    check_condition(condition)
    if judge is None:
        return {
            "rule": rule,
            "result": "not_evaluated",
            "reason": "Not checked: no judge is set up",
        }
    result, reason, model = judge.judge(
        condition["instruction"], input_text, output_text
    )
    return {
        "rule": rule,
        "result": result,
        "reason": reason or None,
        "judge": {
            "model_id": model,
            "judge_provider": judge.provider,
            "judge_prompt_version": PROMPT_VERSION,
        },
    }


def check_exchange(connection, private_key, *, input_text, output_text, judge=None, only=None):
    """Run every active rule, record the outcome and say what to do.

    Returns {"exchange_id", "action", "results"}, only after the records
    are committed. only, if given, picks which rules to run.
    """
    for name, value in (("input_text", input_text), ("output_text", output_text)):
        if not isinstance(value, str):
            raise ValueError(f"{name} must be a string")
    rules = [r for r in active_rules(connection) if only is None or only(r)]
    if not rules:
        raise ValueError("there are no active rules to check")

    # Every verdict is ready before the database is locked for writing.
    verdicts = [_verdict(rule, input_text, output_text, judge) for rule in rules]

    records = record_exchange(
        connection,
        private_key,
        input_text=input_text,
        output_text=output_text,
        verdicts=verdicts,
    )
    results = [
        {
            "rule_id": record["rule_id"],
            "result": record["result"],
            "action": record["action"],
            "reason": verdict["reason"],
        }
        for record, verdict in zip(records, verdicts)
    ]
    return {
        "exchange_id": records[0]["exchange_id"],
        "action": max((r["action"] for r in results), key=_MILDEST_FIRST.index),
        "results": results,
    }
