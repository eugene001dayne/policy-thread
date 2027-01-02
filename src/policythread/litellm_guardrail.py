"""LiteLLM's Generic Guardrail API (decision 0016)."""

import threading
import time

from policythread.checks import evaluate
from policythread.engine import check_exchange
from policythread.rulebook import active_rules

PATH = "/beta/litellm_basic_guardrail_api"
MAX_BODY_BYTES = 10_000_000


def _input_only(rule):
    return rule["condition"].get("type") == "input_keyword_exclude"


class Held:
    """Inputs waiting for their reply, with limits on number, size and age."""

    def __init__(
        self, entries=1000, characters=50_000_000, seconds=3600, clock=time.monotonic
    ):
        self._entries, self._characters = entries, characters
        self._seconds, self._clock = seconds, clock
        self._waiting = {}  # oldest first: key -> (expires, text)
        self._size = 0
        self._lock = threading.Lock()

    def _drop(self, key):
        found = self._waiting.pop(key, None)
        if found is None:
            return None
        self._size -= len(found[1])
        return found[1]

    def _expire(self):
        now = self._clock()
        while self._waiting:
            oldest = next(iter(self._waiting))
            if self._waiting[oldest][0] > now:
                return
            self._drop(oldest)

    def put(self, key, text):
        """Hold text. False if the key already holds a different one."""
        with self._lock:
            self._expire()
            if key in self._waiting:
                return self._waiting[key][1] == text
            self._waiting[key] = (self._clock() + self._seconds, text)
            self._size += len(text)
            while len(self._waiting) > self._entries or self._size > self._characters:
                self._drop(next(iter(self._waiting)))
            return True

    def take(self, key):
        with self._lock:
            self._expire()
            return self._drop(key)


def _content_texts(content):
    if isinstance(content, str):
        return [content]
    if not isinstance(content, list):
        return []
    return [
        part["text"]
        for part in content
        if isinstance(part, dict) and isinstance(part.get("text"), str)
    ]


def _new_input(messages, texts):
    """What is new in this request: all that follows the last earlier reply."""
    turns = [m for m in messages or [] if isinstance(m, dict)]
    while turns and turns[-1].get("role") == "assistant":
        turns.pop()
    new = []
    for turn in reversed(turns):
        if turn.get("role") == "assistant":
            break
        if turn.get("role") not in ("system", "developer"):
            new[:0] = _content_texts(turn.get("content"))
    return "\n".join(new or texts)


def _tool_lines(calls):
    lines = []
    for call in calls or []:
        function = call.get("function") if isinstance(call, dict) else None
        if not isinstance(function, dict):
            raise ValueError("a tool call needs a function")
        name, arguments = function.get("name"), function.get("arguments")
        lines.append(f"tool call {name} {arguments}")
    return lines


def read(body):
    """Return (input_type, key, text) or raise ValueError."""
    if not isinstance(body, dict):
        raise ValueError("send a JSON object")
    kind, call_id = body.get("input_type"), body.get("litellm_call_id")
    texts = body.get("texts") or []
    if kind not in ("request", "response"):
        raise ValueError("input_type must be request or response")
    if not isinstance(call_id, str) or not call_id:
        raise ValueError("litellm_call_id is missing")
    if not isinstance(texts, list) or not all(isinstance(t, str) for t in texts):
        raise ValueError("texts must be a list of text")
    messages, calls = body.get("structured_messages"), body.get("tool_calls")
    if not all(value is None or isinstance(value, list) for value in (messages, calls)):
        raise ValueError("structured_messages and tool_calls must be lists")
    if kind == "request":
        text = _new_input(messages, texts)
    else:
        text = "\n".join([*texts, *_tool_lines(calls)])
    text.encode("utf-8")  # half a character raises before any judge is asked
    data = body.get("request_data")
    caller = data.get("user_api_key_hash") if isinstance(data, dict) else None
    return kind, (str(caller), call_id), text


def _blocked(reason):
    return {"action": "BLOCKED", "blocked_reason": f"PolicyThread: {reason}"}


def _outcome(checked):
    if checked["action"] != "block":
        return {"action": "NONE"}
    rules = [r["rule_id"] for r in checked["results"] if r["action"] == "block"]
    return _blocked(
        f"blocked by {', '.join(rules)} (exchange {checked['exchange_id']})"
    )


def guard(database, private_key, held, judge, kind, key, text):
    """Answer one call from LiteLLM. Needs at least one active rule."""
    if kind == "request":
        early = [rule for rule in active_rules(database) if _input_only(rule)]
        if early:
            stops = any(
                rule["on_violation"] == "block"
                and evaluate(rule["condition"], text, "")[0] != "passed"
                for rule in early
            )
            if stops:
                return _outcome(
                    check_exchange(
                        database,
                        private_key,
                        input_text=text,
                        output_text="",
                        only=_input_only,
                    )
                )
        if not held.put(key, text):
            return _blocked("this call id is already in use")
        return {"action": "NONE"}

    asked = held.take(key)
    if asked is None:
        return _blocked("no request was seen for this reply")
    return _outcome(
        check_exchange(
            database,
            private_key,
            input_text=asked,
            output_text=text,
            judge=judge,
        )
    )
