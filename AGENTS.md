# AGENTS.md

Guidance for AI coding agents. It covers two jobs: building an agent that calls
through the Reva AI Runtime Authorization policy, and changing this repository.

## Building an agent that calls through the policy

The AI Gateway policy `reva-ai-runtime-authorization` evaluates every model call,
MCP tool call and agent-to-agent call that passes through the gateway. An agent
you write has to send the right headers on each call. The reference is
[`documentation/index.md`](documentation/index.md#what-your-application-must-forward)
and [`plugin/README.md`](plugin/README.md).

1. **First call of a turn.** Send the end user's JWT unchanged, in the header
   `jwt_header` names (default `Authorization: Bearer <JWT>`). Also send a
   `traceparent` and the thread id.
2. **Every call after that.** Send the `Txn-Token` that arrived on the request you
   are handling. Send that same token on every call you make while handling the
   request: a model call, a tool call, a call to another agent, in any order and
   in any number. Those calls need no JWT.
3. **Never use a token from a response.** The policy also returns `Txn-Token` and
   `X-REVA-TOKEN` on the response of an allowed call. That token is issued for the
   service you called (the model, the tool), not for you. Reva takes the calling
   agent from the token, so sending it on your next call records the model as the
   caller of the tool. Don't read it, don't store it, don't replace your token
   with it.
4. **Never put a token in a message body or create one.** When you call another
   agent, the gateway gives that agent its own token on the request it receives.
   That agent sends its own token on its own calls.
5. **`traceparent`.** Keep the turn's trace id on every call and use a new span id
   for each call.
6. **Keep it short.** The token is short-lived, and one token serves all your
   calls for a request, so the lifetime covers the whole time you spend on it.

In code, the token is read once, from the inbound request, and never reassigned:

```python
class Turn:
    def __init__(self, txn_token: str) -> None:
        self.txn_token = txn_token  # from the inbound request's Txn-Token header

    def post(self, url: str, **kwargs):
        headers = {"Txn-Token": self.txn_token, **kwargs.pop("headers", {})}
        return httpx.post(url, headers=headers, **kwargs)
        # Do not assign self.txn_token from the response.
```

## Changing this repository

- **Wording.** Call it the "AI Gateway policy", not a "Kong Gateway plugin". Use
  American English. Describe current behavior only; leave history to
  `CHANGELOG.md`.
- **The packed rock embeds `plugin/README.md`, `handler.lua`, `schema.lua` and the
  rockspec.** After editing any of them, run `python3 tools/build-rock.py`.
- **After editing `schema.lua` or `tools/tooltips.json`,** run
  `python3 tools/gen-schema-json.py` to regenerate `documentation/schema.json`.
- **Before publishing,** run `python3 tools/check-package.py`. It must pass.
- **Handler tests.** `tools/test-handler.lua` runs under the LuaJIT of the Kong AI
  Gateway image. The command is in the file's header.
