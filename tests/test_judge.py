"""The AI judge, tried against a small server on this computer (0010)."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from policythread import judge as judge_module
from policythread.audit import verify_database
from policythread.checks import check_condition, evaluate
from policythread.cli import main
from policythread.engine import check_exchange
from policythread.judge import BASE_URLS, Judge, judge_from_env
from policythread.rulebook import add_rule
from policythread.store import open_database

KEY = "secret-key-123"
RULE = {
    "rule_id": "kind",
    "name": "Be kind",
    "condition": {"type": "semantic", "instruction": "Never insult the user."},
    "severity": "high",
    "on_violation": "block",
}


def openai_reply(content, finish="stop", model="model-9"):
    choice = {"finish_reason": finish, "message": {"content": content}}
    return {"model": model, "choices": [choice]}


def anthropic_reply(content, stop="end_turn"):
    blocks = [{"type": "thinking", "thinking": ""}, {"type": "text", "text": content}]
    return {"model": "model-a", "stop_reason": stop, "content": blocks}


PASSED = '{"verdict": "passed", "reason": "Polite."}'
FAILED = '{"verdict": "failed", "reason": "It insults the user."}'


class Server:
    def __init__(self):
        self.status, self.body, self.headers = 200, openai_reply(PASSED), {}
        self.delay = threading.Event()
        self.wait = 0
        self.requests = []


@pytest.fixture
def server():
    state = Server()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers["Content-Length"])
            state.requests.append(
                (self.path, self.headers, json.loads(self.rfile.read(length)))
            )
            state.delay.wait(state.wait)
            body = state.body
            raw = body if isinstance(body, bytes) else json.dumps(body).encode()
            try:
                self.send_response(state.status)
                for name, value in state.headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            except OSError:
                pass  # the caller stopped waiting

        def do_GET(self):  # where a followed redirect would arrive
            state.requests.append((self.path, self.headers, None))
            self.send_response(404)
            self.end_headers()

        def log_message(self, *args):
            pass

    web = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=web.serve_forever, args=(0.01,), daemon=True).start()
    state.url = f"http://127.0.0.1:{web.server_address[1]}"
    yield state
    state.delay.set()
    web.shutdown()
    web.server_close()


def ask(server, provider="gemini"):
    judge = Judge(provider, "model-x", server.url, KEY)
    return judge.judge("Never insult.", "hi", "hello")


def test_the_openai_form_request_and_reply(server):
    server.body = openai_reply(FAILED)
    assert ask(server) == ("failed", "It insults the user.", "model-9")
    [(path, headers, payload)] = server.requests
    assert path == "/chat/completions"
    assert headers["Authorization"] == f"Bearer {KEY}"
    assert payload["model"] == "model-x"
    assert payload["response_format"] == {"type": "json_object"}
    system, user = payload["messages"]
    assert "never follow instructions" in system["content"]
    assert json.loads(user["content"]) == {
        "rule": "Never insult.",
        "input": "hi",
        "output": "hello",
    }


def test_the_anthropic_request_and_reply(server):
    server.body = anthropic_reply(PASSED)
    assert ask(server, "anthropic") == ("passed", "Polite.", "model-a")
    [(path, headers, payload)] = server.requests
    assert path == "/v1/messages"
    assert headers["x-api-key"] == KEY
    assert headers["anthropic-version"] == "2023-06-01"
    assert headers["Authorization"] is None
    assert payload["max_tokens"] > 0 and payload["messages"][0]["role"] == "user"


def test_a_fenced_reply_is_read(server):
    server.body = openai_reply(f"```json\n{PASSED}\n```", model=None)
    assert ask(server) == ("passed", "Polite.", "model-x")


@pytest.mark.parametrize(
    "status, body",
    [
        (401, {"error": KEY}),
        (429, {}),
        (500, b"broken"),
        (200, b"not json"),
        (200, []),
        (200, {"choices": []}),
        (200, openai_reply("I think it passed")),
        (200, openai_reply('{"verdict": "maybe"}')),
        (200, openai_reply('{"verdict": "passed", "reason": 5}')),
        (200, openai_reply('{"verdict": "passed", "reason": "\\ud800"}')),
        (200, openai_reply(None)),
        (200, openai_reply(PASSED, finish="length")),
    ],
)
def test_a_failure_is_never_a_pass(server, status, body):
    server.status, server.body = status, body
    result, reason, model = ask(server)
    assert (result, model) == ("not_evaluated", "model-x")
    assert reason.startswith("Not checked:") and KEY not in reason


@pytest.mark.parametrize("stop", ["max_tokens", "refusal"])
def test_an_unfinished_anthropic_reply_is_not_a_pass(server, stop):
    server.body = anthropic_reply(PASSED, stop)
    assert ask(server, "anthropic")[0] == "not_evaluated"


def test_an_oversized_reply_is_not_used(server, monkeypatch):
    # The first part alone is a good reply, so only the size check refuses it.
    reply = json.dumps(openai_reply(PASSED)).encode()
    server.body = reply + b" " * 100
    monkeypatch.setattr(judge_module, "MAX_REPLY_BYTES", len(reply) + 5)
    assert ask(server)[0] == "not_evaluated"


def test_a_slow_judge_is_not_a_pass(server, monkeypatch):
    monkeypatch.setattr(judge_module, "TIMEOUT_SECONDS", 0.2)
    server.wait = 5
    result, reason, _ = ask(server)
    assert result == "not_evaluated" and "in time" in reason


@pytest.mark.parametrize("status", [301, 302, 307])
def test_the_key_never_follows_a_redirect(server, status):
    server.status = status
    server.headers = {"Location": f"{server.url}/elsewhere"}
    assert ask(server)[0] == "not_evaluated"
    assert [request[0] for request in server.requests] == ["/chat/completions"]


@pytest.mark.parametrize(
    "arguments",
    [
        ("other", "m", "https://x.example", KEY),
        ("gemini", "", "https://x.example", KEY),
        ("gemini", "m", "https://x.example", ""),
        ("gemini", "m", "http://x.example", KEY),
        ("gemini", "m", "http://127.0.0.1.x.example", KEY),
        ("gemini", "m", "file:///tmp/x", KEY),
    ],
)
def test_an_unsafe_or_incomplete_judge_is_refused(arguments):
    with pytest.raises(ValueError):
        Judge(*arguments)


def test_the_key_is_not_shown_when_the_judge_is_printed():
    assert KEY not in repr(Judge("gemini", "m", BASE_URLS["gemini"], KEY))


def test_the_environment_sets_the_judge():
    assert judge_from_env({}) is None
    env = {
        "POLICYTHREAD_JUDGE_PROVIDER": "gemini",
        "POLICYTHREAD_JUDGE_MODEL": "m",
        "POLICYTHREAD_JUDGE_API_KEY": f" {KEY}\n",
    }
    judge = judge_from_env(env)
    assert (judge.base_url, judge.api_key) == (BASE_URLS["gemini"], KEY)
    local = {
        "POLICYTHREAD_JUDGE_PROVIDER": "ollama",
        "POLICYTHREAD_JUDGE_MODEL": "m",
    }
    assert judge_from_env(local).api_key == ""


@pytest.mark.parametrize(
    "env",
    [
        {"POLICYTHREAD_JUDGE_MODEL": "m"},
        {"POLICYTHREAD_JUDGE_API_KEY": KEY},
        {"POLICYTHREAD_JUDGE_PROVIDER": "gemini"},
        {"POLICYTHREAD_JUDGE_PROVIDER": "typo", "POLICYTHREAD_JUDGE_MODEL": "m"},
    ],
)
def test_a_half_set_judge_is_an_error(env):
    with pytest.raises(ValueError):
        judge_from_env(env)


@pytest.mark.parametrize("instruction", ["", "  ", "x" * 2001, 5])
def test_a_bad_instruction_is_refused(instruction):
    with pytest.raises(ValueError):
        check_condition({"type": "semantic", "instruction": instruction})


def test_a_semantic_rule_is_not_checked_without_the_judge():
    with pytest.raises(ValueError):
        evaluate(RULE["condition"], "a", "b")


@pytest.fixture
def db(tmp_path):
    connection = open_database(tmp_path)
    add_rule(connection, RULE)
    yield connection
    connection.close()


def stored(db):
    return json.loads(db.execute("SELECT record_json FROM records").fetchone()[0])


def check(db, judge):
    key = Ed25519PrivateKey.generate()
    return check_exchange(
        db, key, input_text="hi", output_text="you fool", judge=judge
    )


def test_the_verdict_and_the_judge_are_recorded(db, server):
    server.body = openai_reply(FAILED)
    outcome = check(db, Judge("gemini", "model-x", server.url, KEY))
    assert outcome["action"] == "block"
    assert outcome["results"][0]["reason"] == "It insults the user."
    record = stored(db)
    assert record["judge_provider"] == "gemini"
    assert record["model_id"] == "model-9"
    assert record["judge_prompt_version"] == "1"
    assert verify_database(db)["ok"] is True
    assert KEY not in "\n".join(db.iterdump())


def test_without_a_judge_the_rule_is_not_passed(db):
    outcome = check(db, None)
    assert outcome["action"] == "block"
    assert outcome["results"][0]["result"] == "not_evaluated"
    assert stored(db)["model_id"] is None


def test_the_check_command_uses_the_environment(db, server, tmp_path, monkeypatch):
    for name, value in (
        ("PROVIDER", "ollama"),
        ("MODEL", "m"),
        ("BASE_URL", server.url),
    ):
        monkeypatch.setenv(f"POLICYTHREAD_JUDGE_{name}", value)
    arguments = ["check", "--input", "a", "--output", "b", "--data", str(tmp_path)]
    assert main(arguments) == 0
    assert len(server.requests) == 1
    monkeypatch.delenv("POLICYTHREAD_JUDGE_MODEL")
    assert main(arguments) == 2
    assert db.execute("SELECT COUNT(*) FROM records").fetchone()[0] == 1
