# PolicyThread

**Check what your AI says against your rules, and keep signed, verifiable
proof of every check.** LLM guardrails with a tamper-evident audit trail,
running entirely on your machine.

> 2.0.0 is not published yet. `pip install policythread` still installs the
> old 1.x. For 2.0 use
> `pip install git+https://github.com/eugene001dayne/policy-thread`

- **Your rules:** keywords, patterns, length, or plain English judged by the
  model you choose (OpenAI, Gemini, Grok, Claude, or a local one with Ollama).
- **Proof:** every check is signed (Ed25519) and hash-chained (SHA-256), and
  can be verified at any time.
- **Local first:** one install and one database file. No hosted service and no
  account.
- **Fails closed:** if a rule cannot be checked, it never counts as passed.

## Quick start

Needs Python 3.11 or newer. Save this as `no-refunds.json`:

```json
{
  "rule_id": "no-refunds",
  "name": "No refund promises",
  "condition": {"type": "keyword_exclude", "keywords": ["refund"]},
  "severity": "high",
  "on_violation": "block"
}
```

```bash
pip install policythread
policythread rules add no-refunds.json
policythread check --input "Can I get my money back?" --output "I will refund you."
policythread verify
```

`check` prints what each rule found and exits with 1 when the answer should be
blocked, 2 when it could not check.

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

`severity` is `critical`, `high`, `medium` or `low`. `on_violation` is `block`,
`alert` or `log`. Keyword checks can be avoided with creative spelling.

```bash
policythread rules list
policythread rules update no-refunds.json
policythread rules retire no-refunds
policythread rules restore no-refunds
```

Changing a rule adds a version. Old records keep pointing at the old wording.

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

Set the judge with environment variables:

| Variable | Value |
|---|---|
| `POLICYTHREAD_JUDGE_PROVIDER` | `openai`, `gemini`, `grok`, `ollama` or `anthropic` |
| `POLICYTHREAD_JUDGE_MODEL` | the model name (there is no default) |
| `POLICYTHREAD_JUDGE_API_KEY` | your key (not needed for `ollama`) |
| `POLICYTHREAD_JUDGE_BASE_URL` | optional, for another compatible service |

The input and output are sent to that provider, under its terms. A model can be
wrong, and text written to mislead it can succeed.

## Use it from your application

Start the server. It answers only on your own computer.

```bash
policythread serve
```

Python:

```python
from policythread.client import Client

answer = Client().check("Can I get my money back?", "I will refund you.")
if answer["action"] == "block":
    print("blocked")
```

JavaScript and TypeScript (`npm install policythread`, Node 22 or newer):

```js
const { PolicyThread } = require("policythread");

const answer = await new PolicyThread().check(userInput, aiOutput);
```

Both raise an error when anything goes wrong. Treat an error as a block.

Over plain HTTP, send `Authorization: Bearer TOKEN` with the token from the
`api-token` file in the data folder:

| Route | Does |
|---|---|
| `GET /health` | status and version (no token) |
| `POST /v1/check` | `{"input": "...", "output": "..."}` |
| `GET /v1/verify` | checks the chain; takes `head` and `key_id` |
| `GET /v1/records` | signed records; takes `after`, `limit`, `exchange_id` |
| `GET /v1/rules` | the saved rules |

## Proof, and what it does not prove

Each record holds salted hashes of the texts, the rule, the result and the
action, signed and linked to the record before it. `verify` reports where and
why a chain breaks.

It is **tamper-evident**, and it does not show:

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
`~/.local/share/policythread` on Linux, or `POLICYTHREAD_HOME`.

The database keeps the original texts **unencrypted**, and the signing key is
an unencrypted file, so protect that folder. Deleting stored texts does not
break verification. Add `--data FOLDER` to any command to use another folder.

## More

- [Design decisions](https://github.com/eugene001dayne/policy-thread/tree/main/docs/decisions)
- [Changes](https://github.com/eugene001dayne/policy-thread/blob/main/CHANGELOG.md)
- [Reporting a security problem](https://github.com/eugene001dayne/policy-thread/blob/main/SECURITY.md)

MIT licence. Part of the [Thread Suite](https://github.com/eugene001dayne).
