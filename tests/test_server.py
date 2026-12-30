"""The local HTTP server (decision 0011)."""

import io
import json
import threading
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from wsgiref.util import setup_testing_defaults

import pytest
import waitress

from policythread import cli, server
from policythread.rulebook import add_rule, retire_rule
from policythread.server import create_app, load_or_create_token
from policythread.store import open_database

TOKEN = "t" * 43
RULE = {
    "rule_id": "short",
    "name": "Short",
    "condition": {"type": "max_length", "max_length": 5},
    "severity": "low",
    "on_violation": "block",
}


def change(folder, work, *arguments):
    database = open_database(folder)
    work(database, *arguments)
    database.close()


@pytest.fixture
def folder(tmp_path):
    change(tmp_path, add_rule, RULE)
    return tmp_path


@pytest.fixture
def app(folder):
    return create_app(folder, TOKEN)


def call(app, path, body=None, *, method=None, token=TOKEN, **changes):
    path, _, query = path.partition("?")
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    environ = {
        "PATH_INFO": path,
        "QUERY_STRING": query,
        "REQUEST_METHOD": method or ("GET" if body is None else "POST"),
        "HTTP_HOST": "127.0.0.1:8787",
    }
    if token is not None:
        environ["HTTP_AUTHORIZATION"] = f"Bearer {token}"
    if body is not None:
        environ["CONTENT_TYPE"] = "application/json; charset=utf-8"
        environ["CONTENT_LENGTH"] = str(len(raw))
        environ["wsgi.input"] = io.BytesIO(raw)
    environ.update(changes)
    setup_testing_defaults(environ)
    seen = {}

    def start(status, headers):
        seen.update(status=int(status.split()[0]), headers=dict(headers))

    reply = b"".join(app(environ, start))
    assert not any(name.startswith("Access-Control") for name in seen["headers"])
    return seen["status"], json.loads(reply)


def exchange(output="long answer"):
    return {"input": "hi", "output": output}


def records(app, query=""):
    return call(app, f"/v1/records{query}")[1]


def test_health_needs_no_token(app):
    status, body = call(app, "/health", token=None)
    assert (status, body["status"]) == (200, "ok")


@pytest.mark.parametrize("path", ["/v1/check", "/v1/verify", "/v1/x", "/health/x"])
@pytest.mark.parametrize("token", [None, "", "wrong", TOKEN + "x", "caf\u00e9"])
def test_everything_else_needs_the_token(app, path, token):
    assert call(app, path, token=token)[0] == 401


@pytest.mark.parametrize("host", ["evil.example", "127.0.0.1.evil.example:8787", ""])
def test_another_host_name_is_refused(app, host):
    assert call(app, "/health", HTTP_HOST=host)[0] == 403
    assert call(app, "/v1/rules", HTTP_HOST=host)[0] == 403


def test_a_check_is_answered_and_recorded(app):
    status, outcome = call(app, "/v1/check", exchange())
    assert (status, outcome["action"]) == (200, "block")
    found = records(app, f"?exchange_id={outcome['exchange_id']}")
    assert [r["rule_id"] for r in found["records"]] == ["short"]
    status, report = call(app, "/v1/verify")
    assert (status, report["ok"], report["records_total"]) == (200, True, 1)


def test_records_come_in_pages(app):
    for _ in range(3):
        call(app, "/v1/check", exchange("ok"))
    first = records(app, "?limit=2")
    assert [r["sequence_number"] for r in first["records"]] == [0, 1]
    assert first["next_after"] == 1
    rest = records(app, "?limit=2&after=1")
    assert [r["sequence_number"] for r in rest["records"]] == [2]
    assert rest["next_after"] is None
    assert records(app, "?limit=3")["next_after"] is None  # exactly one page
    assert records(app, "?exchange_id=none")["records"] == []


def test_verify_takes_a_saved_head_and_key(app):
    call(app, "/v1/check", exchange())
    report = call(app, "/v1/verify?head=" + "0" * 64)[1]
    assert report["anchor"] == "not_found"
    report = call(app, "/v1/verify?key_id=a&key_id=b")[1]
    assert (report["key_pinned"], report["ok"]) == (True, False)


def test_the_rules_can_be_read(app):
    [rule] = call(app, "/v1/rules")[1]["rules"]
    assert (rule["rule_id"], rule["active"]) == ("short", True)


@pytest.mark.parametrize(
    "path",
    [
        "/v1/records?limit=0",
        "/v1/records?limit=1001",
        "/v1/records?after=x",
        "/v1/records?limit=1&limit=2",
        "/v1/records?sort=1",
        "/v1/verify?head=abc",
        "/v1/rules?all=1",
    ],
)
def test_a_bad_parameter_is_refused(app, path):
    assert call(app, path)[0] == 400


@pytest.mark.parametrize(
    "body, status",
    [
        (b"not json", 400),
        (b"[" * 100_000, 400),
        ([], 400),
        ({"input": "a"}, 400),
        ({"input": "a", "output": 5}, 400),
        ({"input": "a", "output": "b", "extra": "c"}, 400),
        ({"input": "a", "output": "\ud800"}, 400),
        (b" " * 1_000_001, 413),
    ],
)
def test_a_bad_body_records_nothing(app, body, status):
    assert call(app, "/v1/check", body)[0] == status
    assert records(app)["records"] == []


def test_a_post_must_say_it_is_json(app):
    status, _ = call(app, "/v1/check", exchange(), CONTENT_TYPE="text/plain")
    assert status == 415


def test_wrong_path_and_method(app):
    assert call(app, "/nowhere")[0] == 404
    assert call(app, "/v1/check")[0] == 405
    assert call(app, "/v1/rules", method="DELETE")[0] == 405


def test_no_active_rules_is_a_conflict(folder, app):
    change(folder, retire_rule, "short")
    assert call(app, "/v1/check", exchange())[0] == 409


def test_an_unexpected_error_gives_no_details(app, monkeypatch, capsys):
    def broken(*args, **kwargs):
        raise RuntimeError("private detail")

    monkeypatch.setattr(server, "check_exchange", broken)
    status, body = call(app, "/v1/check", exchange())
    assert (status, body) == (500, {"error": "something went wrong"})
    assert "private detail" in capsys.readouterr().err


def test_the_token_is_made_once(tmp_path):
    token = load_or_create_token(tmp_path)
    assert len(token) >= 32
    assert load_or_create_token(tmp_path) == token
    assert load_or_create_token(tmp_path / "other") != token


def test_a_damaged_token_file_is_left_alone(tmp_path):
    (tmp_path / "api-token").write_text("short", encoding="ascii")
    with pytest.raises(ValueError):
        load_or_create_token(tmp_path)
    assert (tmp_path / "api-token").read_text(encoding="ascii") == "short"


def test_parallel_requests_over_http_keep_one_chain(app):
    web = waitress.create_server(app, host="127.0.0.1", port=0, threads=8)
    threading.Thread(target=web.run, daemon=True).start()
    url = f"http://127.0.0.1:{web.effective_port}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def send(path, body=None):
        request = urllib.request.Request(
            url + path,
            data=json.dumps(body).encode() if body else None,
            headers={
                "Authorization": f"Bearer {TOKEN}",
                "Content-Type": "application/json",
            },
        )
        with opener.open(request, timeout=30) as response:
            return json.loads(response.read())

    try:
        with ThreadPoolExecutor(8) as pool:
            list(pool.map(lambda _: send("/v1/check", exchange()), range(20)))
        report = send("/v1/verify")
    finally:
        web.close()
    assert (report["ok"], report["records_total"]) == (True, 20)


def test_serve_listens_on_this_computer_only(tmp_path, capsys, monkeypatch):
    seen = {}
    monkeypatch.setattr(cli.waitress, "serve", lambda app, **kw: seen.update(kw))
    assert cli.main(["serve", "--data", str(tmp_path), "--port", "9999"]) == 0
    assert (seen["host"], seen["port"]) == ("127.0.0.1", 9999)
    text = capsys.readouterr().out
    assert "api-token" in text
    assert load_or_create_token(tmp_path) not in text


def test_serve_stops_on_a_half_set_judge(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("POLICYTHREAD_JUDGE_PROVIDER", "gemini")
    monkeypatch.setattr(cli.waitress, "serve", lambda app, **kw: None)
    assert cli.main(["serve", "--data", str(tmp_path / "d")]) == 2
    assert "could not run" in capsys.readouterr().err
    assert not (tmp_path / "d").exists()
