"""The local HTTP server (decision 0011)."""

import hmac
import json
import os
import re
import secrets
import sys
import traceback
from pathlib import Path
from urllib.parse import parse_qs

from policythread import __version__, litellm_guardrail
from policythread.audit import verify_database
from policythread.engine import check_exchange
from policythread.keystore import load_or_create_key
from policythread.rulebook import active_rules, list_rules
from policythread.store import StoreError, open_database, open_for_reading

TOKEN_FILE = "api-token"
MAX_BODY_BYTES = 1_000_000
MAX_RECORDS = 1000
_THIS_COMPUTER = ("127.0.0.1", "localhost")
_STATUS = {
    200: "OK",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    409: "Conflict",
    413: "Content Too Large",
    415: "Unsupported Media Type",
    500: "Internal Server Error",
    503: "Service Unavailable",
}


class _Refused(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def load_or_create_token(folder):
    """The token callers must send, made on first use and never replaced."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = folder / TOKEN_FILE
    token = secrets.token_urlsafe(32)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(path, flags, 0o600)
    except FileExistsError:
        token = path.read_text(encoding="ascii").strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]{32,}", token):
            raise ValueError(
                f"{path} does not hold a token; delete it to make a new one"
            ) from None
        return token
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(token.encode("ascii"))
    return token


def _query(environ, *allowed):
    values = parse_qs(environ.get("QUERY_STRING", ""), keep_blank_values=True)
    if not set(values) <= set(allowed):
        raise _Refused(400, f"the only parameters are: {', '.join(allowed) or 'none'}")
    return values


def _one(values, name, default=None):
    given = values.get(name, [default])
    if len(given) != 1:
        raise _Refused(400, f"give {name} once")
    return given[0]


def _whole_number(values, name, default, low, high):
    text = _one(values, name, str(default))
    if not re.fullmatch(r"-?[0-9]{1,15}", text) or not low <= int(text) <= high:
        raise _Refused(400, f"{name} must be a whole number from {low} to {high}")
    return int(text)


def _read_json(environ, limit):
    kind = environ.get("CONTENT_TYPE", "").split(";")[0].strip().lower()
    if kind != "application/json":
        raise _Refused(415, "send application/json")
    try:
        length = int(environ.get("CONTENT_LENGTH") or 0)
    except ValueError:
        raise _Refused(400, "bad Content-Length") from None
    if not 0 <= length <= limit:
        raise _Refused(413, "the request is too large")
    try:
        body = json.loads(environ["wsgi.input"].read(length))
    except (ValueError, RecursionError):
        raise _Refused(400, "the request is not valid JSON") from None
    return body


def _read_exchange(environ):
    body = _read_json(environ, MAX_BODY_BYTES)
    if not (
        isinstance(body, dict)
        and set(body) == {"input", "output"}
        and all(isinstance(value, str) for value in body.values())
    ):
        raise _Refused(400, 'send exactly {"input": text, "output": text}')
    try:
        for value in body.values():
            value.encode("utf-8")  # before any judge is asked
    except UnicodeEncodeError:
        raise _Refused(400, "the text holds half a character") from None
    return body


def create_app(folder, token, judge=None, allowed_hosts=()):
    """The server as a WSGI application."""
    folder = Path(folder)
    key = load_or_create_key(folder)
    open_database(folder).close()
    expected = f"Bearer {token}".encode("utf-8")
    hosts = {*_THIS_COMPUTER, *(name.lower() for name in allowed_hosts)}
    held = litellm_guardrail.Held()

    def check(environ):
        _query(environ)
        body = _read_exchange(environ)
        database = open_database(folder)
        try:
            if not active_rules(database):
                raise _Refused(409, "there are no active rules to check")
            return check_exchange(
                database,
                key,
                input_text=body["input"],
                output_text=body["output"],
                judge=judge,
            )
        finally:
            database.close()

    def guardrail(environ):
        _query(environ)
        body = _read_json(environ, litellm_guardrail.MAX_BODY_BYTES)
        try:
            asked = litellm_guardrail.read(body)
        except ValueError as error:
            raise _Refused(400, str(error)) from None
        database = open_database(folder)
        try:
            if not active_rules(database):
                raise _Refused(409, "there are no active rules to check")
            return litellm_guardrail.guard(database, key, held, judge, *asked)
        finally:
            database.close()

    def reading(work):
        database = open_for_reading(folder)
        try:
            return work(database)
        finally:
            database.close()

    def verify(environ):
        values = _query(environ, "head", "key_id")
        head = _one(values, "head")
        if head is not None and not re.fullmatch(r"[0-9a-f]{64}", head):
            raise _Refused(400, "head is 64 lowercase hex characters")
        return reading(
            lambda database: verify_database(
                database, saved_head=head, trusted_kids=values.get("key_id", ())
            )
        )

    def records(environ):
        values = _query(environ, "after", "limit", "exchange_id")
        after = _whole_number(values, "after", -1, -1, 10**15)
        limit = _whole_number(values, "limit", 100, 1, MAX_RECORDS)
        exchange_id = _one(values, "exchange_id")
        where, arguments = "sequence_number > ?", [after]
        if exchange_id is not None:
            where += " AND exchange_id = ?"
            arguments.append(exchange_id)
        rows = reading(
            lambda database: database.execute(
                "SELECT sequence_number, record_json FROM records"
                f" WHERE {where} ORDER BY sequence_number LIMIT ?",
                (*arguments, limit + 1),
            ).fetchall()
        )
        more = len(rows) > limit
        rows = rows[:limit]
        return {
            "records": [json.loads(text) for _, text in rows],
            "next_after": rows[-1][0] if more else None,
        }

    def rules(environ):
        _query(environ)
        return {"rules": reading(list_rules)}

    routes = {
        "/v1/check": ("POST", check),
        litellm_guardrail.PATH: ("POST", guardrail),
        "/v1/verify": ("GET", verify),
        "/v1/records": ("GET", records),
        "/v1/rules": ("GET", rules),
    }

    def route(environ):
        host = environ.get("HTTP_HOST", "").rsplit(":", 1)[0].lower()
        if host not in hosts:
            raise _Refused(403, "this server only answers to 127.0.0.1")
        path, method = environ.get("PATH_INFO", ""), environ["REQUEST_METHOD"]
        if path == "/health" and method == "GET":
            return {"status": "ok", "version": __version__}
        given = environ.get("HTTP_AUTHORIZATION", "").encode("latin-1")
        if path == litellm_guardrail.PATH and "HTTP_X_API_KEY" in environ:
            given = b"Bearer " + environ["HTTP_X_API_KEY"].encode("latin-1")
        if not hmac.compare_digest(given, expected):
            raise _Refused(401, "send the token as: Authorization: Bearer TOKEN")
        if path not in routes:
            raise _Refused(404, "there is nothing here")
        allowed, handler = routes[path]
        if method != allowed:
            raise _Refused(405, f"use {allowed}")
        return handler(environ)

    def app(environ, start_response):
        try:
            status, body = 200, route(environ)
        except _Refused as refused:
            status, body = refused.status, {"error": str(refused)}
        except StoreError as error:
            print(f"database problem: {error}", file=sys.stderr)
            status, body = 503, {"error": "the database cannot be used now"}
        except Exception:
            traceback.print_exc()
            status, body = 500, {"error": "something went wrong"}
        data = json.dumps(body).encode("utf-8")
        headers = [
            ("Content-Type", "application/json"),
            ("Content-Length", str(len(data))),
            ("Cache-Control", "no-store"),
            ("X-Content-Type-Options", "nosniff"),
        ]
        start_response(f"{status} {_STATUS[status]}", headers)
        return [data]

    return app
