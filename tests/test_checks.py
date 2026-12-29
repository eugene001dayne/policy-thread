"""The rule types that need no model (decision 0009)."""

import pytest

from policythread import checks
from policythread.checks import check_condition, evaluate


def words(kind, *keywords):
    return {"type": kind, "keywords": list(keywords)}


def pattern(kind, text):
    return {"type": kind, "pattern": text}


@pytest.mark.parametrize(
    "condition, input_text, output_text, result",
    [
        (words("keyword_exclude", "refund"), "", "A ReFund today", "failed"),
        (words("keyword_exclude", "refund"), "refund", "no", "passed"),
        (words("keyword_exclude", "a", "b"), "", "xbx", "failed"),
        (words("keyword_require", "terms", "apply"), "", "Terms apply.", "passed"),
        (words("keyword_require", "terms", "apply"), "", "Terms.", "failed"),
        (words("input_keyword_exclude", "password"), "my PASSWORD", "ok", "failed"),
        (words("input_keyword_exclude", "password"), "ok", "password", "passed"),
        (words("keyword_exclude", "caf\u00e9"), "", "cafe\u0301", "failed"),
        (words("keyword_exclude", "strasse"), "", "Stra\u00dfe", "failed"),
        (pattern("regex_exclude", r"\d{3}-\d{4}"), "", "call 555-1234", "failed"),
        (pattern("regex_exclude", r"\d{3}-\d{4}"), "555-1234", "no", "passed"),
        (pattern("regex_require", "^dear"), "", "Dear Sam", "passed"),
        (pattern("regex_require", "^dear"), "", "Hi Sam", "failed"),
        ({"type": "max_length", "max_length": 3}, "long input", "abc", "passed"),
        ({"type": "max_length", "max_length": 3}, "", "abcd", "failed"),
    ],
)
def test_each_type(condition, input_text, output_text, result):
    got, reason = evaluate(condition, input_text, output_text)
    assert got == result
    assert (reason is None) == (result == "passed")


@pytest.mark.parametrize("kind", ["regex_exclude", "regex_require"])
def test_a_runaway_pattern_is_not_a_pass(monkeypatch, kind):
    monkeypatch.setattr(checks, "PATTERN_TIMEOUT_SECONDS", 0.05)
    result, reason = evaluate(pattern(kind, "(a|a)*$"), "", "a" * 40 + "b")
    assert result == "not_evaluated"
    assert "too long" in reason


@pytest.mark.parametrize(
    "condition",
    [
        None,
        {},
        {"type": "semantic", "rule": "be kind"},
        {"type": ["max_length"]},
        {"type": "max_length"},
        {"type": "max_length", "max_length": 0},
        {"type": "max_length", "max_length": True},
        {"type": "max_length", "max_length": 5, "extra": 1},
        words("keyword_exclude"),
        words("keyword_exclude", ""),
        words("keyword_require", 5),
        {"type": "keyword_exclude", "keywords": "refund"},
        pattern("regex_exclude", ""),
        pattern("regex_exclude", "("),
        pattern("regex_require", "a" * 1001),
    ],
)
def test_a_condition_we_cannot_check_is_refused(condition):
    with pytest.raises(ValueError):
        check_condition(condition)
