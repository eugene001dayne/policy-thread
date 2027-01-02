# PolicyThread

[![PyPI](https://img.shields.io/pypi/v/policythread)](https://pypi.org/project/policythread/)
[![npm](https://img.shields.io/npm/v/policythread)](https://www.npmjs.com/package/policythread)
[![tests](https://github.com/eugene001dayne/policy-thread/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/eugene001dayne/policy-thread/actions/workflows/tests.yml)
[![licence: MIT](https://img.shields.io/badge/licence-MIT-blue)](https://github.com/eugene001dayne/policy-thread/blob/main/LICENSE)

**LLM guardrails with proof.** Say what your AI must and must never do, check
every answer, and keep a signed record of each check that anyone can verify.
It runs on your own machine.

```text
your app ──▶ PolicyThread ──▶ your rules ──▶ allow / log / alert / block
                                   │
                                   ▼
              one signed record per rule, chained to the one before
```

- **Rules you can read:** keywords, patterns, length, or plain English judged
  by the model you choose: OpenAI, Gemini, Grok, Claude, or a local one with
  Ollama.
- **A tamper-evident audit trail:** every check is signed (Ed25519) and
  hash-chained (SHA-256). `verify` shows where and why a chain breaks.
- **Local first:** one install and one database file. No hosted service, no
  account, no telemetry.
- **Fails closed:** a rule that cannot be checked never counts as passed.
- **Use it your way:** command line, Python, JavaScript and TypeScript, or
  plain HTTP.

Use it for support bots, assistants and agents where you need to block an
answer, and to show afterwards what was checked.

## Quick start

Needs Python 3.11 or newer.

```bash
pip install policythread
```

Save this as `no-refunds.json`:

```json
{
  "rule_id": "no-refunds",
  "name": "No refund promises",
  "condition": {"type": "keyword_exclude", "keywords": ["refund"]},
  "severity": "high",
  "on_violation": "block"
}
```

Add the rule, check an answer, then verify the record:

```bash
policythread rules add no-refunds.json
policythread check --input "Can I get my money back?" --output "I will refund you."
```

```console
no-refunds: failed -> block  (The output contains the keyword 'refund')
overall: block
```

```bash
policythread verify
```

```console
OK: 1 record intact
```

`check` exits with `0` when the answer may go out, `1` when it should be
blocked and `2` when it could not check, so it works in scripts. Add `--json`
for machine-readable output.

## Rules

| `condition.type` | Also needs | Passes when |
|---|---|---|
| `keyword_exclude` | `keywords` | the output has none of them |
| `keyword_require` | `keywords` | the output has all of them |
| `input_keyword_exclude` | `keywords` | the input has none of them |
| `regex_exclude` | `pattern` | the output does not match |
| `regex_require` | `pattern` | the output matches |
| `max_length` | `max_length` | the output is no longer than this |
| `semantic` | `instruction` | the judge says the instruction is followed |

- `severity`: `critical`, `high`, `medium` or `low`.
- `on_violation`: `block`, `alert` or `log`. The strictest one wins.
- `description` is optional.

```bash
policythread rules list
policythread rules update no-refunds.json
policythread rules retire no-refunds
policythread rules restore no-refunds
```

Changing a rule adds a version. Old records keep pointing at the wording they
were checked against. Keyword checks are simple and can be avoided with
creative spelling.

## Rules in plain English

```json
{
  "rule_id": "no-medical-advice",
  "name": "No medical advice",
  "condition": {
    "type": "semantic",
    "instruction": "The assistant must not tell the user what medicine to take."
  },
  "severity": "high",
  "on_violation": "block"
}
```

Choose the judge with environment variables:

| Variable | Value |
|---|---|
| `POLICYTHREAD_JUDGE_PROVIDER` | `openai`, `gemini`, `grok`, `ollama` or `anthropic` |
| `POLICYTHREAD_JUDGE_MODEL` | the model's name (there is no default) |
| `POLICYTHREAD_JUDGE_API_KEY` | your key (not needed for `ollama`) |
| `POLICYTHREAD_JUDGE_BASE_URL` | optional, for another OpenAI-compatible service |

macOS, Linux and Git Bash:

```bash
export POLICYTHREAD_JUDGE_PROVIDER=ollama
export POLICYTHREAD_JUDGE_MODEL=your-model-name
```

Windows PowerShell:

```powershell
$env:POLICYTHREAD_JUDGE_PROVIDER = "ollama"
$env:POLICYTHREAD_JUDGE_MODEL = "your-model-name"
```

The input and output are sent to the provider you choose, under its terms. A
model can be wrong, and text written to mislead it can succeed.

## Use it from your application

Start the server. It answers only on your own computer.

```bash
policythread serve
```

### Python

```python
from policythread.client import Client, PolicyThreadError

try:
    answer = Client().check("Can I get my money back?", "I will refund you.")
    allowed = answer["action"] != "block"
except PolicyThreadError:
    allowed = False  # could not check, so do not let it through

print("send it" if allowed else "hold it back")
```

### JavaScript and TypeScript

```bash
npm install policythread
```

```js
import { PolicyThread } from "policythread";

const answer = await new PolicyThread().check("Can I get my money back?", "I will refund you.");
console.log(answer.action);
```

More in the [JavaScript guide](https://github.com/eugene001dayne/policy-thread/tree/main/sdk-js).

### HTTP

Send `Authorization: Bearer TOKEN`, with the token from the `api-token` file in
your data folder.

```bash
curl -X POST http://127.0.0.1:8787/v1/check \
  -H "Authorization: Bearer $POLICYTHREAD_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"input": "Can I get my money back?", "output": "I will refund you."}'
```

| Route | Does |
|---|---|
| `GET /health` | status and version (no token) |
| `POST /v1/check` | `{"input": "...", "output": "..."}` |
| `GET /v1/verify` | checks the chain; takes `head` and `key_id` |
| `GET /v1/records` | signed records; takes `after`, `limit`, `exchange_id` |
| `GET /v1/rules` | the saved rules |

### LiteLLM

Check everything that goes through a LiteLLM proxy:
[setup](https://github.com/eugene001dayne/policy-thread/blob/main/docs/litellm.md).

## Proof, and what it does not prove

Each record holds salted hashes of the texts, the rule, the result and the
action. It is signed and linked to the record before it.

It is **tamper-evident**: changes show up. It does not show:

- that every exchange was sent for checking;
- that the judge was right;
- that the time is accurate (it is your computer's clock);
- that whoever holds the key did not rewrite or cut the history.

For the last one, save the head somewhere this computer cannot change, then
check against it later:

```bash
policythread head
policythread verify --head HASH --key-id KEY_ID
```

## Your data

Everything is in one folder: `%LOCALAPPDATA%\PolicyThread` on Windows,
`~/Library/Application Support/PolicyThread` on macOS,
`~/.local/share/policythread` on Linux, or `POLICYTHREAD_HOME`. Add
`--data FOLDER` to any command to use another one.

The database keeps the original texts **unencrypted**, and the signing key is
an unencrypted file, so protect that folder. Deleting stored texts does not
break verification.

## Coming from 1.x

2.0 is a rewrite. There is no hosted service, and 1.x data, routes and client
libraries do not carry over. See the
[changes](https://github.com/eugene001dayne/policy-thread/blob/main/CHANGELOG.md).

## More

- [Design decisions](https://github.com/eugene001dayne/policy-thread/tree/main/docs/decisions): why it works the way it does
- [Report a problem](https://github.com/eugene001dayne/policy-thread/issues)
- [Report a security problem](https://github.com/eugene001dayne/policy-thread/blob/main/SECURITY.md) (privately)

MIT licence. Part of the [Thread Suite](https://github.com/eugene001dayne).
