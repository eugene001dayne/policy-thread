"""A real server with one rule, for the client tests."""

import threading
from contextlib import contextmanager

import waitress

from policythread.rulebook import add_rule
from policythread.server import create_app, load_or_create_token
from policythread.store import open_database

RULE = {
    "rule_id": "short",
    "name": "Short",
    "condition": {"type": "max_length", "max_length": 5},
    "severity": "low",
    "on_violation": "block",
}


@contextmanager
def running_server(folder):
    database = open_database(folder)
    add_rule(database, RULE)
    database.close()
    app = create_app(folder, load_or_create_token(folder))
    web = waitress.create_server(app, host="127.0.0.1", port=0)

    def run():
        try:
            web.run()
        except OSError:  # raised inside waitress when the test closes it
            pass

    threading.Thread(target=run, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{web.effective_port}"
    finally:
        web.close()
