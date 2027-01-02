# PolicyThread as a LiteLLM guardrail

PolicyThread checks and records what goes through a LiteLLM proxy.
Tested with LiteLLM 1.114.1. Their guardrail API is in beta.

Start PolicyThread with at least one rule:

    policythread serve

Set `POLICYTHREAD_TOKEN` for LiteLLM to the contents of the
`api-token` file in the data folder, and add to its `config.yaml`:

```yaml
guardrails:
  - guardrail_name: policythread
    litellm_params:
      guardrail: generic_guardrail_api
      mode: [pre_call, post_call]
      api_base: http://127.0.0.1:8787
      api_key: os.environ/POLICYTHREAD_TOKEN
      default_on: true
      streaming_buffer_until_moderated: true
      streaming_end_of_stream_only: true
```

Keep both streaming lines. Without them a streamed reply reaches the
caller before it can be blocked. With them it arrives all at once.

Leave `fail_on_error` at its default, `true`: if PolicyThread is
down, requests are refused.

## LiteLLM in Docker

On Docker Desktop, use `api_base: http://host.docker.internal:8787`
and start `policythread serve --allow-host host.docker.internal`.
On Linux, run the LiteLLM container with `--network host` and keep
`127.0.0.1`. The Docker setups have not been tested yet.

## Limits

- Not checked: system prompt, earlier turns, images, tool
  definitions. A caller who writes their own history can hide text
  before a made-up assistant turn.
- A call with no reply (model error, disconnect) is not recorded.
- Embeddings and other calls with no reply check get only the
  `input_keyword_exclude` rules, and are not recorded unless blocked.
- LiteLLM has published serious security fixes. Run a patched
  version (1.114.1 or later on that line).

Why it works this way: [decision 0016](decisions/0016-litellm-guardrail.md).
