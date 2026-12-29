# Changelog

## 2.4.1

- Sends `X-Principal-Claim` to Reva with the user's JWT, naming the claim
  `jwt_user_claim` selects (`sub` by default, sent too). Reva reads the user
  from the JWT by that claim and stores that user in the transaction token that
  later hops carry, so with a claim such as `oid` the nested hops see the same
  user as the first call. Before, Reva read `sub` whatever `jwt_user_claim` was
  set to, because the body's principal is not used. Reva is strict: a token that
  lacks the claim, or holds it as something other than a plain string, is
  refused as `principal_claim_missing`. A dotted path is not supported by Reva.
  A call with no user JWT sends no header.
- Installs from the packed rock, `kong-plugin-reva-ai-runtime-authorization-2.4.1-1.all.rock`.

## 2.4.0

- Names the agent acting for the user on the first call of a turn. When the
  user's JWT has a value at `actor_claim` (default `act.sub`, the current actor
  of an OAuth token exchange token; with nested `act` it is the outermost), the
  policy sends that agent as the subject (type `Agent`) and the user as the
  principal, and records the call as the agent's (`transmission.role` `agent`)
  rather than the user's, so a Reva policy can treat a user and the user's agent
  differently. A token that names no agent is evaluated as before: the user is
  both subject and principal. A later hop is unchanged.
- Adds `actor_client_claim` (unset by default). When set, for example to `azp` or
  `client_id`, its value names the agent when the token has no `act`, unless it
  equals the user. Set it only on a route whose callers are all agents.
- The agent is read from the verified token only, never from the request body.
- Installs from the packed rock, `kong-plugin-reva-ai-runtime-authorization-2.4.0-1.all.rock`.

## 2.3.3

- Adds `jwt_header` (default `Authorization`) so the user's JWT can be read
  from a different request header, matching LiteLLM's `REVA_USER_JWT_HEADER`.
  The value may omit the `Bearer` prefix. `jwt_user_claim` was already
  configurable for the claim name (default `sub`).
- Installs from the packed rock, `kong-plugin-reva-ai-runtime-authorization-2.3.3-1.all.rock`.

## 2.3.2

- Restores legacy transaction-token aliases to match the AWS AgentCore
  interceptor and LiteLLM guardrail. Inbound fallback order is `Txn-Token`,
  then `X-Transaction-Token`, then `X-REVA-TOKEN` / `X-Reva-Token`. On allow,
  the minted token is set as both `Txn-Token` and `X-REVA-TOKEN` on the
  upstream request and the HTTP response.
- Installs from the packed rock, `kong-plugin-reva-ai-runtime-authorization-2.3.2-1.all.rock`.

## 2.3.1

- Wait-mode HITL responses also set `X-Reva-Approval-Message` to the
  obligation ask reason (`ask_details`, string or `{ reason }`), alongside
  `X-Reva-Approval-Token` and body `ask_reason`.
- Installs from the packed rock, `kong-plugin-reva-ai-runtime-authorization-2.3.1-1.all.rock`.

## 2.3.0

- Wait-mode HITL: when Reva returns `decision: false` with an `approvable`
  obligation that carries `hitl.approval_token`, the denial includes
  `approval_required`, `approval_token`, `token_id`, `expires_at`, `action`,
  and `resource` in the body and sets the response header
  `X-Reva-Approval-Token` so the caller can approve and retry with that
  header. An obligation without a token stays a plain deny.
- Forwards inbound `X-Reva-Approval-Token` to Reva Trust Guardian on the
  evaluation request, then clears it so the approval token is not sent
  upstream. A wait-mode token is reusable until it expires.
- Uses draft `Txn-Token` as the canonical transaction token (inbound, to Reva,
  on the upstream request, and on the HTTP response). Legacy aliases were
  dropped here; restored in 2.3.2 for AgentCore / older-agent compatibility.
- Installs from the packed rock, `kong-plugin-reva-ai-runtime-authorization-2.3.0-1.all.rock`.

## 2.2.0

- A later hop no longer needs the user's JWT. The first call of a turn names the
  user with the JWT, and every later call carries the transaction token that
  Reva issued. A call needs one or the other, and a call with neither is still
  refused with `401`.
- Logs the request sent to Reva, which carries the prompt text and the context
  pairs, only when `debug` is on. Earlier releases logged it at `notice` level
  on every call, so it reached the data plane log by default.
- Corrects the `monitor_mode` description: a call that policy denies is not
  blocked, but a call with no decision from Reva is still refused unless
  `fail_open` is on.
- Installs from the packed rock, `kong-plugin-reva-ai-runtime-authorization-2.2.0-1.all.rock`.

## 2.1.0

- Sends name/value pairs from the request body to Reva as context: the
  `metadata` of an A2A request, message and message parts, the `arguments` and
  `_meta` of an MCP `tools/call`, and the `metadata` and call settings of a model
  call. Pairs Reva does not accept are left out rather than sent. See
  [Context variables](plugin/README.md#context-variables).
- Installs from the packed rock, `kong-plugin-reva-ai-runtime-authorization-2.1.0-1.all.rock`.

## 2.0.0

Reva AI Runtime Authorization is a policy for Kong AI Gateway 2.2 and later. It
runs as a streaming or an installed AI Custom Policy.

- Authorizes OpenAI-style model calls, MCP `tools/call` requests and A2A
  send-message requests against a Reva policy store before they reach an
  upstream. A2A is supported in both protocol versions and both bindings,
  including streamed responses.
- Joins the hops of one agent turn on the `traceparent` trace id and the
  `X-Transaction-Token` that Reva Trust Guardian issues on an allow.
- Reads the chat's thread id from the header or body field named by
  `session_key`, with dots for a nested body field such as
  `params.message.contextId`, on the first call of a turn.
- Takes the user from the JWT named by `jwt_user_claim`. A call without a
  bearer token is refused with `401`.
- Enforces with `deny_status` and `deny_message`, or only logs with
  `monitor_mode`. `fail_open` decides what happens when no decision can be
  obtained.
- Installs from the packed rock, `kong-plugin-reva-ai-runtime-authorization-2.0.0-1.all.rock`.

See [`plugin/README.md`](plugin/README.md) for the configuration reference and
[`plugin/INSTALL.txt`](plugin/INSTALL.txt) for installation.
