# policythread for JavaScript and TypeScript

[![npm](https://img.shields.io/npm/v/policythread)](https://www.npmjs.com/package/policythread)
[![licence: MIT](https://img.shields.io/badge/licence-MIT-blue)](https://github.com/eugene001dayne/policy-thread/blob/main/LICENSE)

**LLM guardrails with proof.** Check what your AI says against your rules, and
keep a signed, tamper-evident record of every check.

This package is the Node.js client. The checking is done by the
[PolicyThread](https://github.com/eugene001dayne/policy-thread) server, which
runs on your own machine. No hosted service, no account, no dependencies.

## 1. Start the server

Needs Python 3.11 or newer.

```bash
pip install policythread
policythread rules add no-refunds.json
policythread serve
```

where `no-refunds.json` is:

```json
{
  "rule_id": "no-refunds",
  "name": "No refund promises",
  "condition": {"type": "keyword_exclude", "keywords": ["refund"]},
  "severity": "high",
  "on_violation": "block"
}
```

## 2. Check an answer

Needs Node 22 or newer.

```bash
npm install policythread
```

```js
import { PolicyThread, PolicyThreadError } from "policythread";

const policy = new PolicyThread();

let allowed = false; // stays false if the check cannot be done
try {
  const answer = await policy.check("Can I get my money back?", "I will refund you.");
  allowed = answer.action !== "block";
} catch (error) {
  if (!(error instanceof PolicyThreadError)) throw error;
  console.error(error.message);
}
console.log(allowed ? "send it" : "hold it back");
```

CommonJS works too:

```js
const { PolicyThread } = require("policythread");

async function main() {
  const answer = await new PolicyThread().check("Hello", "Hi, how can I help?");
  console.log(answer.action);
}
main();
```

## What you get back

```ts
{
  exchange_id: string;
  action: "allow" | "log" | "alert" | "block"; // the strictest of all rules
  results: { rule_id: string; result: string; action: string; reason: string | null }[];
}
```

## API

| Method | Does |
|---|---|
| `check(input, output)` | runs every active rule and records the result |
| `verify({ head, keyIds })` | checks the signed chain |
| `records({ exchangeId, after, limit })` | reads signed records |
| `rules()` | lists the saved rules |
| `health()` | server status and version |

| Option of `new PolicyThread({ ... })` | Default |
|---|---|
| `url` | `http://127.0.0.1:8787` |
| `token` | `POLICYTHREAD_TOKEN`, else the `api-token` file in the data folder |
| `dataDir` | the server's standard data folder |
| `timeoutMs` | `120000` |

Every failure throws `PolicyThreadError`, with `status` when the server
answered. Treat it as a block.

This is for Node.js. It does not run in a browser: the server refuses web
pages, and the token must stay on your machine.

## More

Rules in plain English with your own AI model, verification, and what a record
does and does not prove:
[the main guide](https://github.com/eugene001dayne/policy-thread#readme).

MIT licence.
