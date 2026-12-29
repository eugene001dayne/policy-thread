# 0010: The AI judge

Date: 2026-12-29
Status: Accepted

## Context
Some rules are about meaning, and only a model can check them.
1.3.0 had one model written into the code. When it was retired,
every error counted as a pass.

## Decision
A new condition type, {"type": "semantic", "instruction": ...},
with an instruction of at most 2000 characters.

The judge is set by environment variables:
- POLICYTHREAD_JUDGE_PROVIDER: openai, gemini, grok, ollama
  or anthropic
- POLICYTHREAD_JUDGE_MODEL: required, there is no default
- POLICYTHREAD_JUDGE_API_KEY: required except for ollama
- POLICYTHREAD_JUDGE_BASE_URL: optional

openai, gemini, grok and ollama use the OpenAI chat completions
form. anthropic uses the Messages API. Requests use the Python
standard library.

Each semantic rule is one request. The model is told that the
input and output are data, not instructions, and to answer with
a JSON verdict and a reason.

The result is not_evaluated, never passed, when there is no
judge, the request fails, takes too long or is redirected, or
the reply is unfinished or not the expected JSON. It follows the
rule's on_violation, and the reason says what went wrong without
repeating the reply or the key.

The key is never stored. It is sent only over https, or over
http to this computer, and never follows a redirect.

Each record holds the provider, the model that answered and the
prompt version (now 1).

## Intent
A broken or retired model can never wave an exchange through.

## Alternatives rejected
- A default model: it will be retired one day.
- A provider SDK for each service: more dependencies for one
  request each.
- Keeping the key in the database or a settings file.
- Retrying: it delays the caller. A failed request is recorded.

## Consequences
- The input and output are sent to the chosen provider. What it
  does with them follows its terms.
- A model can be wrong, and text written to mislead it can
  succeed. The record shows the verdict, not that it was right.
- Earlier turns of a conversation are not sent yet.
