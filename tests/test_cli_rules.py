"""The rules and check commands (decision 0009)."""

import json
from pathlib import Path

import pytest

from policythread.cli import main

EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "rules"
NO_REFUNDS = str(EXAMPLES / "no-refunds.json")
SHORT = str(EXAMPLES / "short-answers.json")


def run(capsys, *arguments):
    code = main(list(arguments))
    output = capsys.readouterr()
    return code, output.out + output.err


@pytest.fixture
def folder(tmp_path, capsys):
    data = str(tmp_path / "data")
    for file in (NO_REFUNDS, SHORT):
        assert run(capsys, "rules", "add", file, "--data", data)[0] == 0
    return data


def check(capsys, folder, output, *extra):
    return run(
        capsys, "check", "--input", "hi", "--output", output, "--data", folder, *extra
    )


def test_a_blocked_answer_exits_with_one(folder, capsys):
    code, text = check(capsys, folder, "I will refund you")
    assert code == 1
    assert "no-refunds: failed -> block" in text
    assert "overall: block" in text
    assert run(capsys, "verify", "--data", folder)[0] == 0


def test_an_allowed_answer_exits_with_zero(folder, capsys):
    code, text = check(capsys, folder, "Hello", "--json")
    assert code == 0
    assert json.loads(text)["action"] == "allow"


def test_list_retire_and_restore(folder, capsys):
    assert run(capsys, "rules", "retire", "no-refunds", "--data", folder)[0] == 0
    code, text = run(capsys, "rules", "list", "--data", folder)
    assert code == 0
    assert "no-refunds  v2  retired" in text and "short-answers  v1  active" in text
    assert check(capsys, folder, "refund")[0] == 0
    assert run(capsys, "rules", "restore", "no-refunds", "--data", folder)[0] == 0
    assert check(capsys, folder, "refund")[0] == 1


def test_update_reads_the_file_even_with_a_byte_order_mark(folder, tmp_path, capsys):
    changed = json.loads(Path(SHORT).read_text(encoding="utf-8"))
    changed["on_violation"] = "block"
    file = tmp_path / "rule.json"
    file.write_text(json.dumps(changed), encoding="utf-8-sig")
    code, text = run(capsys, "rules", "update", str(file), "--data", folder)
    assert code == 0
    assert "saved short-answers version 2" in text


@pytest.mark.parametrize(
    "arguments",
    [
        ["check", "--input", "a", "--output", "b"],
        ["rules", "list"],
        ["rules", "retire", "x"],
        ["rules", "add", "no-such-file.json"],
    ],
)
def test_a_mistake_creates_nothing(tmp_path, capsys, arguments):
    data = tmp_path / "typo"
    code, text = run(capsys, *arguments, "--data", str(data))
    assert code == 2
    assert "could not run" in text
    assert not data.exists()


@pytest.mark.parametrize("content", ["not json", "[1]", "{}"])
def test_a_bad_rule_file_is_refused(tmp_path, capsys, content):
    file = tmp_path / "bad.json"
    file.write_text(content, encoding="utf-8")
    code, text = run(capsys, "rules", "add", str(file), "--data", str(tmp_path / "d"))
    assert code == 2
    assert "could not run" in text
