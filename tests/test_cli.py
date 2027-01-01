"""The verify and head commands (decision 0008)."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from policythread.cli import main
from policythread.recorder import record_exchange
from policythread.signing import key_id
from policythread.store import open_database

RULE = {
    "rule_id": "r1",
    "rule_version": 1,
    "name": "Short",
    "description": "",
    "condition": {"type": "max_length", "value": 100},
    "severity": "low",
    "on_violation": "log",
}


@pytest.fixture
def chain(tmp_path):
    """A folder holding two records: (folder, head hash, key id)."""
    key = Ed25519PrivateKey.generate()
    db = open_database(tmp_path)
    for text in ("one", "two"):
        record_exchange(
            db,
            key,
            input_text=text,
            output_text=text,
            verdicts=[{"rule": RULE, "result": "passed"}],
        )
    head = db.execute(
        "SELECT record_hash FROM records ORDER BY sequence_number DESC"
    ).fetchone()[0]
    db.close()
    return str(tmp_path), head, key_id(key.public_key())


def run(capsys, *arguments):
    code = main(list(arguments))
    output = capsys.readouterr()
    return code, output.out + output.err


def test_verify_says_what_it_could_not_check(chain, capsys):
    folder, head, kid = chain
    code, text = run(capsys, "verify", "--data", folder)
    assert code == 0
    assert "OK: 2 records intact" in text and head in text and kid in text
    assert "--head" in text and "--key-id" in text


def test_verify_with_a_saved_head_and_key(chain, capsys):
    folder, head, kid = chain
    code, text = run(
        capsys, "verify", "--data", folder, "--head", head.upper(), "--key-id", kid
    )
    assert code == 0
    assert "Not checked" not in text


@pytest.mark.parametrize(
    "option, value", [("--head", "0" * 64), ("--key-id", "someone-else")]
)
def test_verify_fails_when_an_expectation_is_not_met(chain, capsys, option, value):
    code, text = run(capsys, "verify", "--data", chain[0], option, value)
    assert code == 1
    assert "PROBLEM" in text


def test_verify_can_print_the_full_report(chain, capsys):
    code, text = run(capsys, "verify", "--data", chain[0], "--json")
    assert code == 0
    assert json.loads(text)["records_total"] == 2


def test_head_prints_what_to_save(chain, capsys):
    folder, head, kid = chain
    code, text = run(capsys, "head", "--data", folder)
    assert code == 0
    assert f"head: {head}" in text and f"key id: {kid}" in text


def test_head_is_not_printed_for_a_broken_chain(chain, capsys):
    folder, head, _ = chain
    db = open_database(folder)
    db.execute("DROP TRIGGER records_no_update")
    db.execute(
        "UPDATE records SET record_json = replace(record_json, 'passed', 'failed')"
        " WHERE sequence_number = 1"
    )
    db.close()
    code, text = run(capsys, "head", "--data", folder)
    assert code == 1
    assert "No head to save" in text and head not in text


@pytest.mark.parametrize("command", ["verify", "head"])
def test_a_missing_database_is_not_created(tmp_path, capsys, command):
    code, text = run(capsys, command, "--data", str(tmp_path / "typo"))
    assert code == 2
    assert "could not run" in text
    assert not (tmp_path / "typo").exists()


def test_an_empty_chain_says_nothing_to_verify(tmp_path, capsys):
    open_database(tmp_path).close()
    code, text = run(capsys, "verify", "--data", str(tmp_path))
    assert code == 0
    assert "Nothing to verify" in text
    assert run(capsys, "head", "--data", str(tmp_path))[0] == 1


def test_the_default_folder_is_the_users_own(chain, capsys, monkeypatch):
    monkeypatch.setenv("POLICYTHREAD_HOME", chain[0])
    assert run(capsys, "verify")[0] == 0


def test_a_head_that_is_not_a_hash_is_a_usage_error(chain):
    with pytest.raises(SystemExit) as stopped:
        main(["verify", "--data", chain[0], "--head", "abc"])
    assert stopped.value.code == 2


def test_it_runs_as_a_module(chain):
    source = Path(__file__).resolve().parents[1] / "src"
    done = subprocess.run(
        [sys.executable, "-m", "policythread", "verify", "--data", chain[0]],
        env={**os.environ, "PYTHONPATH": str(source)},
        capture_output=True,
        text=True,
    )
    assert done.returncode == 0
    assert "OK: 2 records intact" in done.stdout


def test_a_key_identifier_may_start_with_a_dash(chain, capsys):
    # Key identifiers are base64url, so about 1 in 64 starts with "-".
    code, text = run(capsys, "verify", "--data", chain[0], "--key-id", "-abc_123")
    assert code == 1
    assert "unknown_key" in text


def test_texts_may_start_with_a_dash(tmp_path, capsys):
    rule = tmp_path / "rule.json"
    rule.write_text(
        json.dumps(
            {
                "rule_id": "short",
                "name": "Short",
                "condition": {"type": "max_length", "max_length": 100},
                "severity": "low",
                "on_violation": "log",
            }
        ),
        encoding="utf-8",
    )
    data = str(tmp_path / "data")
    assert run(capsys, "rules", "add", str(rule), "--data", data)[0] == 0
    code, text = run(
        capsys, "check", "--data", data, "--input", "-why", "--output", "-ok"
    )
    assert code == 0
    assert "overall: allow" in text


@pytest.mark.parametrize("option", ["--key-id", "--head", "--data"])
def test_an_option_without_a_value_is_still_a_usage_error(option):
    with pytest.raises(SystemExit) as stopped:
        main(["verify", option])
    assert stopped.value.code == 2


def test_one_record_is_not_called_records(tmp_path, capsys):
    rule = tmp_path / "rule.json"
    rule.write_text(
        '{"rule_id": "r", "name": "R", "severity": "low", "on_violation": "log",'
        ' "condition": {"type": "max_length", "max_length": 100}}',
        encoding="utf-8",
    )
    data = str(tmp_path / "data")
    assert run(capsys, "rules", "add", str(rule), "--data", data)[0] == 0
    assert run(capsys, "check", "--input", "a", "--output", "b", "--data", data)[0] == 0
    assert "OK: 1 record intact\n" in run(capsys, "verify", "--data", data)[1]
