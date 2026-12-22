import pytest

from policythread.schema import validate_content

FIELDS = [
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
]


def valid():
    return {
        "exchange_id": "ex-1",
        "input_hash": "a" * 64,
        "output_hash": "b" * 64,
        "context_hash": None,
        "rule_id": "rule-1",
        "rule_version": 1,
        "rule_hash": "c" * 64,
        "result": "passed",
        "action": "allow",
        "model_id": None,
        "judge_provider": None,
        "judge_prompt_version": None,
        "reason_hash": None,
        "engine_version": "2.0.0",
    }


def with_changes(**changes):
    return {**valid(), **changes}


def test_a_complete_record_without_an_ai_judge_is_accepted():
    assert validate_content(valid()) is None


def test_a_complete_record_with_an_ai_judge_is_accepted():
    content = with_changes(
        context_hash="d" * 64,
        result="failed",
        action="block",
        model_id="some-model",
        judge_provider="some-provider",
        judge_prompt_version="1",
        reason_hash="e" * 64,
    )
    assert validate_content(content) is None


def test_the_test_list_covers_every_field():
    assert sorted(FIELDS) == sorted(valid())


@pytest.mark.parametrize("field", FIELDS)
def test_a_missing_field_is_refused(field):
    content = valid()
    del content[field]
    with pytest.raises(ValueError):
        validate_content(content)


@pytest.mark.parametrize("extra", ["signature", "sequence_number", "typo_field"])
def test_an_unknown_field_is_refused(extra):
    with pytest.raises(ValueError):
        validate_content(with_changes(**{extra: "x"}))


@pytest.mark.parametrize("bad", [None, "text", [], 5])
def test_content_must_be_an_object(bad):
    with pytest.raises(ValueError):
        validate_content(bad)


@pytest.mark.parametrize("field", ["input_hash", "output_hash", "rule_hash"])
@pytest.mark.parametrize(
    "bad", [None, "", "abc", "A" * 64, "g" * 64, "a" * 63, "a" * 65, "a" * 64 + "\n", 5]
)
def test_required_hashes_must_be_64_lowercase_hex(field, bad):
    with pytest.raises(ValueError):
        validate_content(with_changes(**{field: bad}))


@pytest.mark.parametrize("field", ["context_hash", "reason_hash"])
@pytest.mark.parametrize("bad", ["", "abc", "A" * 64, 5])
def test_optional_hashes_are_null_or_valid(field, bad):
    with pytest.raises(ValueError):
        validate_content(with_changes(**{field: bad}))


@pytest.mark.parametrize("field", ["exchange_id", "rule_id", "engine_version"])
@pytest.mark.parametrize("bad", [None, "", 5])
def test_identifying_text_must_not_be_empty(field, bad):
    with pytest.raises(ValueError):
        validate_content(with_changes(**{field: bad}))


@pytest.mark.parametrize("bad", [0, -1, "1", True, 1.5, None])
def test_the_rule_version_is_a_whole_number_of_at_least_one(bad):
    with pytest.raises(ValueError):
        validate_content(with_changes(rule_version=bad))


@pytest.mark.parametrize("bad", ["ok", "", None, ["passed"]])
def test_the_result_must_be_a_known_value(bad):
    with pytest.raises(ValueError):
        validate_content(with_changes(result=bad))


@pytest.mark.parametrize("bad", ["deny", "", None, ["allow"]])
def test_the_action_must_be_a_known_value(bad):
    with pytest.raises(ValueError):
        validate_content(with_changes(action=bad))


@pytest.mark.parametrize(
    "result, action",
    [
        ("passed", "log"),
        ("passed", "alert"),
        ("passed", "block"),
        ("failed", "allow"),
        ("not_evaluated", "allow"),
    ],
)
def test_the_action_must_fit_the_result(result, action):
    with pytest.raises(ValueError):
        validate_content(with_changes(result=result, action=action))


@pytest.mark.parametrize("result", ["failed", "not_evaluated"])
@pytest.mark.parametrize("action", ["log", "alert", "block"])
def test_every_allowed_pairing_is_accepted(result, action):
    assert validate_content(with_changes(result=result, action=action)) is None


@pytest.mark.parametrize(
    "partial",
    [
        {"model_id": "m"},
        {"judge_provider": "p"},
        {"judge_prompt_version": "1"},
        {"model_id": "m", "judge_provider": "p"},
    ],
)
def test_the_judge_fields_are_all_null_or_all_set(partial):
    with pytest.raises(ValueError):
        validate_content(with_changes(**partial))


def test_judge_fields_that_are_set_must_not_be_empty():
    content = with_changes(model_id="", judge_provider="p", judge_prompt_version="1")
    with pytest.raises(ValueError):
        validate_content(content)
