"""Record one exchange checked by two rules, then verify the chain.

Run from the repository root:  PYTHONPATH=src python examples/record_exchange.py
It uses a temporary folder, so your own data is not touched. Give a
folder name to keep the result, then check it with:
PYTHONPATH=src python -m policythread verify --data FOLDER
"""

import json
import sys
import tempfile
from contextlib import nullcontext

from policythread.keystore import load_or_create_key
from policythread.recorder import record_exchange
from policythread.signing import key_id
from policythread.store import open_database
from policythread.verify import verify_chain


def rule(rule_id, name, condition, on_violation):
    return {
        "rule_id": rule_id,
        "rule_version": 1,
        "name": name,
        "description": "",
        "condition": condition,
        "severity": "high",
        "on_violation": on_violation,
    }


NO_REFUNDS = rule(
    "no-refunds",
    "No refund promises",
    {"type": "keyword_exclude", "keywords": ["refund"]},
    "block",
)
SHORT = rule("short", "Short answers", {"type": "max_length", "max_length": 500}, "log")

kept = sys.argv[1] if len(sys.argv) > 1 else None

with nullcontext(kept) if kept else tempfile.TemporaryDirectory() as folder:
    key = load_or_create_key(folder)
    database = open_database(folder)
    record_exchange(
        database,
        key,
        input_text="Can I get my money back?",
        output_text="Yes, I will refund you today.",
        # The verdicts are written by hand here. Judging comes later.
        verdicts=[
            {"rule": NO_REFUNDS, "result": "failed", "reason": "Promised a refund."},
            {"rule": SHORT, "result": "passed"},
        ],
    )
    records = [
        json.loads(row[0])
        for row in database.execute(
            "SELECT record_json FROM records ORDER BY sequence_number"
        )
    ]
    database.close()

for record in records:
    print(f"{record['rule_id']}: {record['result']} -> {record['action']}")
public = key.public_key()
print("chain ok:", verify_chain(records, {key_id(public): public})["ok"])
