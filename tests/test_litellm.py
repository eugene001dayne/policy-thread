import pytest
from test_server import TOKEN, call, change, records

from policythread.litellm_guardrail import Held
from policythread.rulebook import add_rule
from policythread.server import create_app

PATH = "/beta/litellm_basic_guardrail_api"


def rule(rule_id, condition, on_violation="block"):
    return {
        "rule_id": rule_id,
        "name": rule_id,
        "condition": condition,
        "severity": "low",
        "on_violation": on_violation,
    }


@pytest.fixture
def app(tmp_path):
    banned = {"type": "input_keyword_exclude", "keywords": ["forbidden"]}
    change(tmp_path, add_rule, rule("no-forbidden", banned))
    secret = {"type": "keyword_exclude", "keywords": ["secret"]}
    change(tmp_path, add_rule, rule("no-secret", secret))
    return create_app(tmp_path, TOKEN)


def ask(app, *texts, call_id="c1", key="k1", messages=None, **more):
    if messages is None:
        messages = [{"role": "user", "content": text} for text in texts]
    body = {
        "input_type": "request",
        "litellm_call_id": call_id,
        "texts": list(texts),
        "structured_messages": messages,
        "request_data": {"user_api_key_hash": key},
        "model": "ignored",
    }
    return call(app, PATH, body, **more)


def answer(app, *texts, call_id="c1", key="k1", tool_calls=None):
    body = {
        "input_type": "response",
        "litellm_call_id": call_id,
        "texts": list(texts),
        "tool_calls": tool_calls,
        "request_data": {"user_api_key_hash": key},
    }
    return call(app, PATH, body)


def test_a_clean_exchange_is_recorded_once(app):
    assert ask(app, "hi") == (200, {"action": "NONE"})
    assert records(app)["records"] == []
    assert answer(app, "hello") == (200, {"action": "NONE"})
    assert len(records(app)["records"]) == 2


def test_a_blocked_request_is_recorded(app):
    status, body = ask(app, "the forbidden thing")
    assert (status, body["action"]) == (200, "BLOCKED")
    assert "no-forbidden" in body["blocked_reason"]
    assert "the forbidden" not in body["blocked_reason"]
    assert [r["rule_id"] for r in records(app)["records"]] == ["no-forbidden"]


def test_a_blocked_reply(app):
    ask(app, "hi")
    body = answer(app, "the secret")[1]
    assert body["action"] == "BLOCKED" and "no-secret" in body["blocked_reason"]
    assert "keyword" not in body["blocked_reason"]


@pytest.mark.parametrize("change_one", [{"call_id": "c2"}, {"key": "k2"}])
def test_a_reply_without_its_request_is_blocked(app, change_one):
    ask(app, "hi")
    assert answer(app, "hello", **change_one)[1]["action"] == "BLOCKED"
    assert records(app)["records"] == []


def test_a_held_request_is_used_once(app):
    ask(app, "hi")
    answer(app, "hello")
    assert answer(app, "hello")[1]["action"] == "BLOCKED"


def test_a_second_input_under_one_id_is_blocked(app):
    assert ask(app, "one")[1]["action"] == "NONE"
    assert ask(app, "one")[1]["action"] == "NONE"
    assert ask(app, "two")[1]["action"] == "BLOCKED"


def test_only_the_new_turn_is_the_input(app):
    messages = [
        {"role": "system", "content": "forbidden"},
        {"role": "user", "content": "forbidden"},
        {"role": "assistant", "content": "no"},
        {"role": "user", "content": [{"type": "text", "text": "fine"}]},
    ]
    assert ask(app, "x", messages=messages)[1]["action"] == "NONE"
    messages.append({"role": "tool", "content": "forbidden"})
    messages.append({"role": "assistant", "content": "prefill"})
    assert ask(app, "x", call_id="c2", messages=messages)[1]["action"] == "BLOCKED"


def test_texts_are_used_without_messages(app):
    assert ask(app, "a", "forbidden", messages=[])[1]["action"] == "BLOCKED"


def test_tool_calls_are_checked(app):
    ask(app, "hi")
    used = [{"function": {"name": "send", "arguments": '{"x": "secret"}'}}]
    assert answer(app, tool_calls=used)[1]["action"] == "BLOCKED"


def test_the_token(app):
    assert ask(app, "hi", token=None)[0] == 401
    assert ask(app, "hi", token="wrong")[0] == 401
    assert ask(app, "hi", token=None, HTTP_X_API_KEY=TOKEN)[0] == 200
    assert call(app, "/v1/rules", token=None, HTTP_X_API_KEY=TOKEN)[0] == 401


@pytest.mark.parametrize(
    "body",
    [
        [],
        {},
        {"input_type": "other", "litellm_call_id": "c", "texts": []},
        {"input_type": "request", "litellm_call_id": "", "texts": []},
        {"input_type": "request", "litellm_call_id": "c", "texts": [1]},
        {"input_type": "request", "litellm_call_id": "c", "texts": ["\ud800"]},
    ],
)
def test_a_bad_body_is_refused(app, body):
    assert call(app, PATH, body)[0] == 400


def test_a_long_conversation_fits(app):
    assert ask(app, "x" * 2_000_000)[0] == 200


def test_another_host_only_when_allowed(tmp_path, app):
    docker = {"HTTP_HOST": "host.docker.internal:8787"}
    assert ask(app, "hi", **docker)[0] == 403
    allowed = create_app(tmp_path, TOKEN, allowed_hosts=["Host.Docker.Internal"])
    assert ask(allowed, "hi", **docker)[0] == 200


def test_held_inputs_are_bounded_and_expire():
    now = [0.0]
    held = Held(entries=2, characters=10, seconds=60, clock=lambda: now[0])
    for name in "abc":
        held.put(name, "123")
    assert [held.take(n) for n in "abc"] == [None, "123", "123"]
    held.put("d", "123456")
    held.put("e", "123456")
    assert (held.take("d"), held.take("e")) == (None, "123456")
    held.put("f", "1")
    now[0] = 61
    assert held.take("f") is None
