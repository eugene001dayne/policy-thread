"""Call a PolicyThread server (decision 0013).

    from policythread.client import Client

    answer = Client().check("question", "what the AI said")
    if answer["action"] == "block":
        ...

Every failure raises PolicyThreadError. Treat that as a block.
"""

import http.client
import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from policythread import __version__
from policythread.paths import data_dir

DEFAULT_URL = "http://127.0.0.1:8787"
_ACTIONS = ("allow", "log", "alert", "block")
_THIS_COMPUTER = ("localhost", "127.0.0.1", "::1")


class PolicyThreadError(Exception):
    """The request did not succeed. status is the HTTP status, if any."""

    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect could send the token somewhere else."""

    def redirect_request(self, *args, **kwargs):
        return None


class Client:
    def __init__(self, url=DEFAULT_URL, *, token=None, data=None, timeout=120):
        parts = urlsplit(url)
        local = parts.hostname in _THIS_COMPUTER
        if not (
            parts.hostname
            and (parts.scheme == "https" or (parts.scheme == "http" and local))
        ):
            raise ValueError("use https, or http to this computer")
        self.url = url.rstrip("/")
        self.timeout = timeout
        self._token = token
        self._data = data
        handlers = [_NoRedirect]
        if local:
            handlers.append(urllib.request.ProxyHandler({}))
        self._opener = urllib.request.build_opener(*handlers)

    def health(self):
        return self._call("/health", authenticate=False)

    def check(self, input_text, output_text):
        """Check one exchange. Returns exchange_id, action and results."""
        reply = self._call(
            "/v1/check", body={"input": input_text, "output": output_text}
        )
        if reply.get("action") not in _ACTIONS:
            raise PolicyThreadError("the server's answer has no known action")
        return reply

    def verify(self, head=None, key_ids=()):
        query = [("head", head)] if head else []
        query += [("key_id", key_id) for key_id in key_ids]
        return self._call("/v1/verify", query=query)

    def records(self, *, exchange_id=None, after=-1, limit=100):
        query = [("after", after), ("limit", limit)]
        if exchange_id is not None:
            query.append(("exchange_id", exchange_id))
        return self._call("/v1/records", query=query)

    def rules(self):
        return self._call("/v1/rules")["rules"]

    def _find_token(self):
        token = self._token or os.environ.get("POLICYTHREAD_TOKEN")
        if not token:
            try:
                folder = Path(self._data) if self._data else data_dir()
                token = (folder / "api-token").read_text(encoding="ascii")
            except (OSError, ValueError) as error:
                raise PolicyThreadError(
                    "no token: start the server once, or pass token="
                ) from error
        token = token.strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]+", token):
            raise PolicyThreadError("the token holds unexpected characters")
        return token

    def _call(self, path, *, body=None, query=(), authenticate=True):
        url = self.url + path + (f"?{urlencode(query)}" if query else "")
        headers = {"User-Agent": f"policythread-python/{__version__}"}
        if authenticate:
            headers["Authorization"] = f"Bearer {self._find_token()}"
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=data, headers=headers)
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                reply = json.loads(response.read())
        except urllib.error.HTTPError as error:
            raise PolicyThreadError(_message(error), error.code) from error
        except (OSError, http.client.HTTPException) as error:
            raise PolicyThreadError(f"could not reach {self.url}") from error
        except ValueError as error:
            raise PolicyThreadError("the server's answer is not JSON") from error
        if not isinstance(reply, dict):
            raise PolicyThreadError("the server's answer was not expected")
        return reply


def _message(error):
    try:
        with error:
            return str(json.loads(error.read())["error"])
    except (OSError, ValueError, KeyError, TypeError):
        return f"the server answered with HTTP {error.code}"
