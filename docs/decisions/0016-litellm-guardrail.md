# 0016: LiteLLM guardrail

Date: 2027-01-02
Status: Accepted

## Context
LiteLLM's Generic Guardrail API (beta) posts to a guardrail once
before the model call and once after it. A record needs both
sides. Measured on LiteLLM 1.114.1:
- the two calls share litellm_call_id, and a client can choose it
  with the x-litellm-call-id header
- the response call carries only the reply
- api_key arrives as x-api-key
- a streamed reply reaches the client before it is blocked unless
  it is buffered, and is otherwise checked in growing pieces

## Decision
POST /beta/litellm_basic_guardrail_api on the same server, with
the token as x-api-key or Authorization: Bearer. Fields we do not
use are ignored. Bodies may be 10,000,000 bytes, because LiteLLM
sends the conversation twice and any images.

Request: the input is everything after the last earlier assistant
turn (the new user text and tool results). Without chat messages
it is all the texts. Only input_keyword_exclude rules run. If one
blocks, those rules are recorded with an empty output. Otherwise
the input is held in memory and nothing is recorded yet.

Response: all active rules run on the held input and the reply,
and the exchange is recorded once. The output is the reply texts,
then one line per tool call (name and arguments).

Held inputs are kept by caller key and call id, for one hour, at
most 1000 and 50,000,000 characters. A reply with none held is
BLOCKED. So is a second, different input under a held id, since
the client can choose ids.

block answers BLOCKED with the rule ids and exchange id, never
reasons, which can contain the keywords. allow, log and alert
answer NONE.

policythread serve --allow-host NAME accepts another Host name,
for example host.docker.internal. It still listens on 127.0.0.1.

## Intent
Nothing passes unchecked without saying so, and one exchange is
one set of records.

## Alternatives rejected
- A record per side: the other side would be empty, and rules
  such as keyword_require would fail on every request.
- The whole conversation as input: one bad word would block every
  later turn.
- Listening on 0.0.0.0: puts the token and texts on the network
  without TLS.

## Consequences
- Needs mode [pre_call, post_call]; streaming also needs the two
  streaming settings in docs/litellm.md.
- Calls with no reply (model error, disconnect, restart) leave no
  record. Held inputs are in one server's memory.
- Not checked: system prompt and earlier turns (a caller can put
  text before a made-up assistant turn), images, tool definitions.
- Several choices are checked as one text.
- A tool call alone fails keyword_require and regex_require.
- Calls with no reply check (such as embeddings) get only the
  input rules, and leave no record unless blocked.
