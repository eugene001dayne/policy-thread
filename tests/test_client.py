"""The Python client (decision 0013)."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from helpers_server import running_server

from policythread.client import Client, PolicyThreadError


@pytest.fixture(autouse=True)
def no_token_in_environment(monkeypatch):
    monkeypatch.delenv("POLICYTHREAD_TOKEN", raising=False)


def test_against_a_real_server(tmp_path):
    with running_server(tmp_path) as url:
        client = Client(url, data=tmp_path)
        assert client.health()["status"] == "ok"
        answer = client.check("hi", "long answer")
        assert answer["action"] == "block"
        found = client.records(exchange_id=answer["exchange_id"], limit=5)
        assert [r["rule_id"] for r in found["records"]] == ["short"]
        report = client.verify()
        assert (report["ok"], report["records_total"]) == (True, 1)
        assert client.verify(head="0" * 64)["anchor"] == "not_found"
        assert client.verify(key_ids=["a", "b"])["key_pinned"] is True
        assert client.rules()[0]["rule_id"] == "short"
        with pytest.raises(PolicyThreadError) as refused:
            Client(url, token="wrong").check("a", "b")
        assert refused.value.status == 401


def test_the_default_data_folder_and_the_variable(tmp_path, monkeypatch):
    monkeypatch.setenv("POLICYTHREAD_HOME", str(tmp_path))
    with running_server(tmp_path) as url:
        assert Client(url).rules()
        monkeypatch.setenv("POLICYTHREAD_TOKEN", "wrong")
        with pytest.raises(PolicyThreadError):
            Client(url).rules()


@pytest.fixture
def fake():
    state = {"status": 200, "body": {}, "headers": {}, "paths": []}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"] or 0))
            self.answer()

        def do_GET(self):
            self.answer()

        def answer(self):
            state["paths"].append(self.path)
            body = state["body"]
            raw = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(state["status"])
            for name, value in state["headers"].items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *args):
            pass

    web = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=web.serve_forever, args=(0.01,), daemon=True).start()
    state["url"] = f"http://127.0.0.1:{web.server_address[1]}"
    yield state
    web.shutdown()
    web.server_close()


@pytest.mark.parametrize(
    "status, body",
    [
        (500, b"broken"),
        (200, b"<html>"),
        (200, []),
        (200, {}),
        (200, {"action": "maybe"}),
    ],
)
def test_anything_unexpected_is_an_error(fake, status, body):
    fake.update(status=status, body=body)
    with pytest.raises(PolicyThreadError):
        Client(fake["url"], token="abc").check("q", "a")


@pytest.mark.parametrize("status", [301, 302, 307])
def test_a_redirect_is_not_followed(fake, status):
    fake.update(status=status, headers={"Location": "/elsewhere"})
    with pytest.raises(PolicyThreadError):
        Client(fake["url"], token="abc").check("q", "a")
    assert fake["paths"] == ["/v1/check"]


def test_no_server_and_no_token_are_errors(tmp_path):
    with pytest.raises(PolicyThreadError, match="could not reach"):
        Client("http://127.0.0.1:1", token="abc").health()
    with pytest.raises(PolicyThreadError, match="no token"):
        Client(data=tmp_path).rules()
    with pytest.raises(PolicyThreadError, match="unexpected characters"):
        Client(token="a\nb").rules()


@pytest.mark.parametrize(
    "url", ["http://example.com", "file:///x", "http://127.0.0.1.example.com"]
)
def test_plain_http_to_another_machine_is_refused(url):
    with pytest.raises(ValueError):
        Client(url)
