"""Check one exchange against the saved rules (decision 0009)."""

from policythread.checks import evaluate
from policythread.recorder import record_exchange
from policythread.rulebook import active_rules

_MILDEST_FIRST = ("allow", "log", "alert", "block")


def check_exchange(connection, private_key, *, input_text, output_text):
    """Run every active rule, record the outcome and say what to do.

    Returns {"exchange_id", "action", "results"}, only after the records
    are committed.
    """
    for name, value in (("input_text", input_text), ("output_text", output_text)):
        if not isinstance(value, str):
            raise ValueError(f"{name} must be a string")
    rules = active_rules(connection)
    if not rules:
        raise ValueError("there are no active rules to check")

    verdicts = []
    for rule in rules:
        result, reason = evaluate(rule["condition"], input_text, output_text)
        verdicts.append({"rule": rule, "result": result, "reason": reason})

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
