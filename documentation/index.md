---
title: 'Reva AI Runtime Authorization'
name: 'Reva AI Runtime Authorization'

content_type: plugin

publisher: reva
description: "Authorize every model, tool and agent call passing through your {{site.ai_gateway_name}} against a Reva policy store"

products:
  - ai-gateway

works_on:
  - on-prem
  - konnect

third_party: true

support_url: https://reva.ai
source_code_url: https://github.com/reva-ai/kong-plugin-reva-ai-runtime-authorization

icon: reva-ai-runtime-authorization.svg

search_aliases:
  - reva-ai-runtime-authorization
  - reva-pdp
  - reva
  - reva ai runtime authorization
  - runtime authorization
  - reva authorization
  - agentic authorization
  - agent authorization
  - mcp authorization
  - a2a authorization
  - Reva Trust Guardian
  - Reva Trust Guardian Authorization

tags:
  - ai
  - security

related_resources:
  - text: Reva documentation (access code required)
    url: https://docs.reva.ai/
  - text: Reva
    url: https://reva.ai

min_version:
  ai-gateway: '2.2'
---

**Reva AI Runtime Authorization** authorizes agentic traffic at the gateway. Every
model call, tool call and agent-to-agent hop passing through your
{{site.ai_gateway_name}} is evaluated against a Reva policy store before it
reaches an upstream, and denied calls never leave {{site.ai_gateway}}.

It is an AI Custom Policy: you register it once, then attach it like any other
AI Policy.

Unlike request-level filtering, `reva-ai-runtime-authorization` evaluates the **delegation chain**. It
correlates the hops of one agent turn on a shared `traceparent` and the turns of
one chat on a session id, so a policy can be written against what an agent is
actually doing across a conversation rather than a single request in isolation.

Adding Reva AI Runtime Authorization to your {{site.ai_gateway}} allows you to:
* **Authorize three kinds of agentic call**: model invocations (`invokeModel`),
  MCP tool calls (`invokeTool`) and A2A agent invocations (`invokeAgent`).
* **Keep credentials off the application**: the application holds no model key
  and no policy credentials. It can only reach a model, a tool or another agent
  through the gateway, so authorization cannot be bypassed by the caller.

## How it works

The policy sits in the request path of {{site.ai_gateway}}. A chat starts with the
user's message to an agent. That agent then calls other agents, MCP tools and
models, and each of those calls passes through the gateway too. For each call the
policy asks the Reva Trust Guardian for a decision, and the gateway acts on the
answer.

<!--vale off-->
{% mermaid %}
sequenceDiagram
    participant U as User
    participant A as Agent
    participant G as AI Gateway with the policy
    participant R as Reva Trust Guardian
    participant T as Another agent, MCP server or model

    U->>G: Message with the user's JWT
    G->>G: Classify the call
    G->>R: Evaluate the call
    R-->>G: Allow, with a transaction token
    G->>A: Forward the message and the transaction token
    A->>G: Call another agent, an MCP tool or a model, with the token A received (the same token on every call)
    G->>R: Evaluate the call
    alt Allowed
        R-->>G: Allow, with a new transaction token
        G->>T: Forward the call and the new transaction token
        T-->>G: Response
        G-->>A: Response
        A-->>G: Reply to the user
        G->>R: Report the finished turn (first call of a turn only)
        G-->>U: Reply
    else Denied
        R-->>G: Deny, with the reason
        G-->>A: deny_status (default 403) and the reason
    end
{% endmermaid %}
<!--vale on-->

The user's JWT starts the turn. After that, each service uses the transaction
token it received on every call it makes, and those calls need no JWT. See
[What your application must forward](#what-your-application-must-forward).

1. **Classify.** The policy reads the request body and decides whether the call
   is a model call (an OpenAI `messages` array), an MCP tool call (`tools/call`)
   or an A2A agent call (a send-message request). A payload that matches none of
   those is proxied untouched. A model's resource id is its `model`, an agent's is
   its Service URL, and a tool's is `<mcp server>/<tool>`, so register each MCP
   server in Reva with the same base URL as its Service.
1. **Identify the user.** The first call of a turn names the user with a JWT. A
   later hop carries the transaction token instead. See [Identity](#identity).
1. **Evaluate.** The policy sends the call to the Reva Trust Guardian and waits
   for a decision.
1. **Enforce.** On an allow, the policy forwards the request upstream with a new
   transaction token, issued for the service it calls, and the `traceparent`. On a
   denial it returns `deny_status`
   and the reason, and the upstream is never contacted. See
   [Monitoring vs enforcing](#monitoring-vs-enforcing).
1. **Report.** When the first call of a turn completes, the policy reports the
   turn to Reva, on a best-effort basis.

## Add the Reva AI Runtime Authorization policy

Adding the policy takes four steps:

1. [Prepare the data plane nodes](#step-1-prepare-the-data-plane-nodes).
1. [Register the policy in {{site.konnect_short_name}}](#step-2-register-the-policy-in-konnect)
   as an AI Custom Policy.
1. [Attach the policy](#step-3-attach-the-policy) as an AI Policy.
1. [Verify it](#step-4-verify-the-policy) in monitor mode, then enforce.

{{site.ai_gateway}} runs a custom policy from two Lua files: `schema.lua`, which
defines its configuration, and `handler.lua`, which does the work. It runs them
in one of two modes, and Reva AI Runtime Authorization works with either.

### Choose how to run the policy

The mode is set when you register the policy and can't be changed afterwards, so
decide first.

| | Streaming | Installed |
|---|---|---|
| Who puts the code on the data plane nodes | {{site.konnect_short_name}} sends `handler.lua` to every node | You put the code on every node |
| What you send to {{site.konnect_short_name}} | `schema.lua` and `handler.lua` | `schema.lua` only |
| Data plane image | Unchanged | Rebuilt, or the rock installed on each node |
| Node settings | `KONG_CUSTOM_PLUGIN_STREAMING_ENABLED=on` and `KONG_UNTRUSTED_LUA=lax` | `KONG_PLUGINS` includes the policy |
| To update | Send the new files to {{site.konnect_short_name}} | Redeploy the code and restart each node, then send the new schema |
| Choose it when | You don't want to change the data plane image | You ship your own image, or don't want to relax the Lua sandbox on your nodes |

"Streaming" describes how the policy code reaches the data plane. It has nothing
to do with streamed responses. Kong limits a streaming policy to one `handler`
and one `schema`, written in Lua, with no timers and no `init_worker` phase.
Reva AI Runtime Authorization is built within those limits.

### Prerequisites

You need the following from Reva:

* The Lua sources (`schema.lua` and `handler.lua`), or the `.rock` file that
  packs them. They are in the `plugin` folder of the
  [Reva repository on GitHub](https://github.com/reva-ai/kong-plugin-reva-ai-runtime-authorization),
  or you can contact [info@reva.ai](mailto:info@reva.ai) to obtain them. For
  support, open an issue in the repository or write to the same address.
* A static **authorization token**. You connect {{site.ai_gateway}} to Reva by
  creating a policy store in Reva and supplying its token, which is in the Reva
  console under **Settings → Connect to Reva Trust Guardian**. The token decides
  which policy store every call is evaluated against, so use the token of the
  store you want. Keep it separate from the {{site.konnect_short_name}} access
  token that you use for administration. If your tenant isn't on `api.reva.ai`,
  you also need its host.

You need the following on the Kong side:

* {{site.ai_gateway}} 2.2 or later, in {{site.konnect_short_name}}, with data
  plane nodes connected. Run the same version on the control plane and on every
  data plane, including the patch version, or configuration sync is rejected.
* The AI Gateway ID and its region, and a {{site.konnect_short_name}} access
  token that can manage that gateway.
* `curl` and `jq`, if you follow the API commands below. You can use the
  {{site.konnect_short_name}} UI or kongctl instead.
* Callers authenticated before their requests reach the policy, so that the
  first call of every turn presents a user JWT. The policy decodes the JWT but
  doesn't verify its signature. See [Identity](#identity).
* Outbound HTTPS from every data plane node to the Reva host, and trust in the
  certificate authority that signed Reva's certificate. See
  [Connectivity](#connectivity).

Store the authorization token in your secret manager or in a supported
[Kong Vault](/gateway/entities/vault/) backend, and make the environment
variable available to the Kong workers on every data plane node. The examples
below refer to it as `{vault://env/REVA_AUTH_TOKEN}`.

### Step 1: Prepare the data plane nodes

{% navtabs 'deployment' %}
{% navtab "Streaming" %}

A streaming policy needs no change to your data plane image.
{{site.konnect_short_name}} sends the handler to every node, so each node only
needs to be allowed to receive and run it.

1. On every data plane node, set:

   ```sh
   KONG_CUSTOM_PLUGIN_STREAMING_ENABLED=on
   KONG_UNTRUSTED_LUA=lax
   ```

   The first setting lets the node accept code that {{site.konnect_short_name}}
   sends. The second lets that code make the outbound HTTPS call to the Reva
   Trust Guardian, which the default `strict` Lua sandbox blocks. Both are
   per-node settings that {{site.konnect_short_name}} can't set for you.
1. Restart every data plane node so the settings take effect.
1. Continue with [Step 2](#step-2-register-the-policy-in-konnect).

Set both before you register the policy.

{:.warning}
> **Important**: With the default `KONG_UNTRUSTED_LUA=strict`, the handler fails
> to load, and the data plane rejects the **whole** synced configuration at the
> `custom_plugins` entry. It never becomes ready and serves no routes at all, not
> only the routes this policy is attached to.
>
> `KONG_UNTRUSTED_LUA=lax` is the mode that allows the policy's outbound call. It
> adds network I/O, vault access, cache access and read-only access to
> configuration for every untrusted Lua on the data plane, including other
> streamed policies and `pre-function`/`post-function`. Don't use `on`, which
> turns the sandbox off, or the deprecated `sandbox` value. Choose deliberately
> for production. If you don't want to relax the sandbox on your nodes, run the
> policy as an installed policy instead.

{% endnavtab %}
{% navtab "Installed (Docker)" %}

An installed policy runs code that you put on each data plane. It doesn't need
the streaming settings. {{site.konnect_short_name}} receives only the schema.

1. Put `handler.lua` and `schema.lua` in a folder named
   `kong/plugins/reva-ai-runtime-authorization` in your build context.
1. Build a data plane image that contains the policy:

   ```docker
   FROM kong/kong-ai-gateway:2.3.0-distroless

   COPY kong/plugins/reva-ai-runtime-authorization /usr/local/share/lua/5.1/kong/plugins/reva-ai-runtime-authorization

   ENV KONG_PLUGINS=bundled,reva-ai-runtime-authorization
   ```

1. Run every data plane node from this image, using your usual container or
   Kubernetes rollout. Keep the {{site.konnect_short_name}} connection settings,
   certificates, secrets and runtime identity that your nodes already use.
1. Continue with [Step 2](#step-2-register-the-policy-in-konnect).

{% endnavtab %}
{% navtab "Installed (kong.conf)" %}

An installed policy runs code that you put on each data plane. It doesn't need
the streaming settings. {{site.konnect_short_name}} receives only the schema.

1. On every data plane node, install the policy. LuaRocks needs `unzip` to
   unpack the rock, and the official Ubuntu-based {{site.ai_gateway}} image
   doesn't include it, so install it first if your node doesn't have it (on
   Debian and Ubuntu, `apt-get install -y unzip`):

   ```sh
   luarocks install kong-plugin-reva-ai-runtime-authorization-2.4.0-1.all.rock
   ```

1. Append `reva-ai-runtime-authorization` to the `plugins` field in
   [`kong.conf`](/gateway/configuration/). Keep the entries that are already in
   the list, and make sure the field isn't commented out.

   ```yaml
   plugins = bundled,reva-ai-runtime-authorization
   ```

1. Restart the data plane:

   ```sh
   kong restart
   ```

1. Continue with [Step 2](#step-2-register-the-policy-in-konnect).

A code change requires a restart, not only a config reload, because
{{site.ai_gateway}} loads Lua when a worker starts.

{% endnavtab %}
{% endnavtabs %}

### Step 2: Register the policy in Konnect

{{site.konnect_short_name}} learns about the policy when you create an **AI
Custom Policy**. You do this once for each {{site.ai_gateway}}. You can use the
{{site.konnect_short_name}} UI, the AI Gateway API or kongctl (version 1.20.0 or
later, resource `ai_gateway_custom_policies`). The commands below use the API.

Set these variables first:

```sh
export KONNECT_TOKEN=<your Konnect access token>
export REGION=<your region, for example us>
export AI_GATEWAY_ID=<your AI Gateway ID>
```

The AI Custom Policy has these fields:

| Field | Streaming | Installed |
|---|---|---|
| `name` | `reva-ai-runtime-authorization` | `reva-ai-runtime-authorization` |
| `type` | `streaming` | `installed` |
| `display_name` | A label of your choice | A label of your choice |
| `schema` | The contents of `schema.lua` | The contents of `schema.lua` |
| `handler` | The contents of `handler.lua` | Don't send it |

{% navtabs 'register' %}
{% navtab "Streaming" %}

Run this in the folder that holds `schema.lua` and `handler.lua`:

```sh
jq -n --rawfile schema schema.lua --rawfile handler handler.lua \
  '{name: "reva-ai-runtime-authorization", type: "streaming",
    display_name: "Reva AI Runtime Authorization",
    schema: $schema, handler: $handler}' |
curl -X POST "https://$REGION.api.konghq.com/v1/ai-gateways/$AI_GATEWAY_ID/custom-policies" \
  -H "Authorization: Bearer $KONNECT_TOKEN" \
  -H "Content-Type: application/json" \
  --data @-
```

{% endnavtab %}
{% navtab "Installed" %}

Run this in the folder that holds `schema.lua`:

```sh
jq -n --rawfile schema schema.lua \
  '{name: "reva-ai-runtime-authorization", type: "installed",
    display_name: "Reva AI Runtime Authorization",
    schema: $schema}' |
curl -X POST "https://$REGION.api.konghq.com/v1/ai-gateways/$AI_GATEWAY_ID/custom-policies" \
  -H "Authorization: Bearer $KONNECT_TOKEN" \
  -H "Content-Type: application/json" \
  --data @-
```

{% endnavtab %}
{% endnavtabs %}

{{site.konnect_short_name}} enforces these rules, and returns `400` when one is
broken:

* The `name` must match the name declared in the schema.
* A streaming policy must have a `handler`, and an installed policy must not.
* The `name` and the `type` can't be changed afterwards. To change either,
  create a new custom policy, move the AI Policies to it, then delete the old
  one.

{{site.konnect_short_name}} doesn't check an AI Policy's `config` against this
schema when you create it. Check your configuration against the
[reference](./reference/) before you attach the policy.

### Step 3: Attach the policy

The AI Custom Policy only registers the policy type. To use it, create an **AI
Policy** whose `type` is `reva-ai-runtime-authorization`.

Before you attach it:

1. [Set up {{site.ai_gateway}}](/ai-gateway/get-started/) with an entity for each
   upstream you want governed: a model, an MCP server or an agent.
1. The policy reads the request body, so request buffering must stay enabled on
   the routes it covers (`request_buffering`, which is on by default). MCP
   endpoints stream over SSE and additionally need `response_buffering`
   disabled.

Then create the AI Policy. This one is global and starts in monitor mode:

```sh
curl -X POST "https://$REGION.api.konghq.com/v1/ai-gateways/$AI_GATEWAY_ID/policies" \
  -H "Authorization: Bearer $KONNECT_TOKEN" \
  -H "Content-Type: application/json" \
  --data '{
    "name": "reva-ai-runtime-authorization",
    "display_name": "Reva AI Runtime Authorization",
    "type": "reva-ai-runtime-authorization",
    "enabled": true,
    "global": true,
    "config": {
      "auth_token": "{vault://env/REVA_AUTH_TOKEN}",
      "reva_host": "api.reva.ai",
      "monitor_mode": true
    }
  }'
```

| Setting | What to set |
|---|---|
| [`auth_token`](./reference/#schema--auth-token) | Required. A [vault reference](/gateway/entities/vault/) to your authorization token. |
| [`reva_host`](./reference/#schema--reva-host) | Your Reva host. Leave it out if your tenant is on `api.reva.ai`. |
| [`monitor_mode`](./reference/#schema--monitor-mode) | `true` while you verify. Every call is evaluated and logged, and a denial doesn't block the call. If Reva can't give a decision, the call is still refused unless [`fail_open`](./reference/#schema--fail-open) is on. |
| [`session_key`](./reference/#schema--session-key) | Only if the chat's thread id isn't in the `X-Reva-Session-Id` header. |

The policy has no scope restriction. With `"global": true` it governs every
model, tool and agent call through the gateway. To govern part of your traffic,
set `global` to `false` and attach the policy to an AI Model, AI Consumer or AI
Consumer Group instead. Attach at most one AI Policy of this type to an entity.
See [AI Policies](/ai-gateway/entities/ai-policy/) for scopes and priority.

Leave the policy's **Condition** empty unless you mean to limit it.
{{site.konnect_short_name}} rejects a condition it can't parse, or that names a
variable it doesn't know, when you save the policy. A condition that evaluates to
false skips the policy, and the calls it matches then go through without being
evaluated by Reva.

The same call for the {{site.konnect_short_name}} API, kongctl and Terraform is
on the [Attach Reva AI Runtime Authorization](/plugins/reva-ai-runtime-authorization/examples/enable-reva-ai-runtime-authorization/)
page.

### Step 4: Verify the policy

Verify with monitor mode on, then enforce.

1. Run the data plane at log level `info` or lower, for example
   `KONG_LOG_LEVEL=info`.
1. Send a call that the policy covers through the gateway, with the user's JWT:
   a model call, an MCP `tools/call` or an A2A send-message request.
1. Check the data plane log. The policy writes one line for each call:

   ```
   [reva-ai-runtime-authorization] invokeModel gpt-4o allowed=true status=200 latency_ms=42.3
   ```

1. Check the Reva decision log. The call appears there with the verdict and the
   policies that were evaluated.
1. A call that Reva would deny is logged and still proxied while monitor mode is
   on:

   ```
   [reva-ai-runtime-authorization] MONITOR would deny invokeTool get_refunds for support-agent:
              authorization denied by policy (proxying anyway)
   ```

1. When the verdicts are what you expect, update the AI Policy in
   {{site.konnect_short_name}} and set `monitor_mode` to `false`. Denied calls
   are then refused.

If nothing is logged, or a node fails to start, see
[Troubleshooting](#troubleshooting).

### Update or remove the policy

**Update.** Send the new definition to {{site.konnect_short_name}} with a `PUT`.
It replaces the whole definition, so send every field again, and keep the `name`
and the `type` the same. Run the Step 2 command for your mode again, with `-X PUT`
and this URL:

```
https://$REGION.api.konghq.com/v1/ai-gateways/$AI_GATEWAY_ID/custom-policies/reva-ai-runtime-authorization
```

For an installed policy, also update the code on every data plane node and
restart each one. The schema and the code must come from the same release.

**Remove.** Delete the AI Policies that use the policy first.
{{site.konnect_short_name}} refuses to delete a custom policy while an AI Policy
still uses it.

## What your application must forward

The policy can join the hops of one turn only if every service in the chain
sends what it received. Each agent sends these headers, spelled as shown, on
every call it makes through the gateway: to a model, to an MCP server and to
another agent. The **Send it** column says which calls each one belongs on.

| Header | Send it | What it does |
|---|---|---|
| the user's JWT, in the header [`config.jwt_header`](./reference/#schema--jwt-header) names (default `Authorization: Bearer <JWT>`) | on the first call of a turn | Names the user. The policy decodes it and reads the user from [`config.jwt_user_claim`](./reference/#schema--jwt-user-claim). Send the end user's token unchanged; a service token in its place attributes the call to the service. A first call without it is refused with `401`. Later hops need only the transaction token. If the token also names an agent acting for the user, the call is evaluated as that agent's (see [Identity](#identity)). |
| `traceparent` | on every call | The W3C trace context. Its 32-character trace id is what makes separate calls one turn. The first service starts one for each user message, and every later call forwards it unchanged. If it is missing, the policy creates one, and Reva cannot link the call to its turn. |
| `Txn-Token` | on every call after the first | Reva issues it when it allows a call, and the policy adds it (as `Txn-Token` and legacy `X-REVA-TOKEN`) to the request it sends upstream (draft OAUTH transaction-tokens), so each service receives a token issued for it. Send the token you received on the request you are handling, exactly as received, on every call you make while handling it, however many calls that is (see [Which token to send](#which-token-to-send)). Its presence marks a later hop, and a later hop needs no JWT. Inbound also accepts legacy `X-Transaction-Token` and `X-REVA-TOKEN` / `X-Reva-Token`. A call that carries none is treated as the first call of a turn, so an agent that drops it starts a new turn, and the call is refused with `401` if it carries no JWT either. |
| the thread id, at the place [`config.session_key`](./reference/#schema--session-key) names (default: the header `X-Reva-Session-Id`) | on the first call of a turn | Groups the turns of one chat. Later hops do not need it. Without it the turn has no thread id, and Reva cannot join it to earlier turns of the chat. |

For one turn, in which agent A calls a model, a tool and agent B, and agent B
calls a model, the calls carry:

```
user  ->  agent A     Authorization: Bearer <JWT>
                      traceparent: 00-<trace id>-<span id>-01
                      X-Reva-Session-Id: <chat id>         (named by session_key)

agent A  ->  model    traceparent: 00-<trace id>-<span id>-01   (the same trace id)
                      Txn-Token: <token A>                 (from the request A received)

agent A  ->  tool     traceparent: 00-<trace id>-<span id>-01
                      Txn-Token: <token A>                 (the same token again)

agent A  ->  agent B  traceparent: 00-<trace id>-<span id>-01
                      Txn-Token: <token A>                 (the same token again)

agent B  ->  model    traceparent: 00-<trace id>-<span id>-01
                      Txn-Token: <token B>                 (from the request B received)
```

Agent A never sends token B. The policy issues it for agent B and adds it to the
request that carries A's call to B.

### Which token to send

A service sends the transaction token that arrived on the request it is
handling, and it sends that same token on every call it makes while handling
that request: a model call, then a tool call, then a call to another agent, in
any order and in any number.

The policy also returns a token to the caller, as the `Txn-Token` and
`X-REVA-TOKEN` response headers of an allowed call. That token is not for the
caller. It is issued for the service the call went to, such as the model or the
tool. Don't read it from a response, and don't send it on the next call. Reva
takes the calling agent from the token, so a token issued for the model makes
the next call look as if the model made it: the decision log records the model
as the caller, and the trace shows the hops as unconnected.

The thread id is read from whatever
[`config.session_key`](./reference/#schema--session-key) names: a header of
another name, or a field in the JSON body such as `params.message.contextId`.

Send the user's message to the first agent through the gateway too. Reva treats
the first call of a turn as the task the user delegated, so it has to be
evaluated before the agent acts. Reva keeps the history of the chat, so your
application doesn't send earlier turns. It only forwards the headers.

### Token lifetime

A transaction token is short-lived, and Reva sets the lifetime for your
deployment. A service sends the same token on every call it makes while handling
a request, so the lifetime has to cover that whole time, not each call. A service
that takes too long between receiving a request and making a call, for example
behind a slow model or a cold start, finds the token expired. Reva then refuses
the call: the response carries `authorization service unavailable`, and the data
plane log shows a transaction token validation failure. Keep the time a service
spends on a request short. Sending the expired token again doesn't help.

## Identity

On the first call of a turn, the human principal is taken from the inbound
user JWT in [`config.jwt_header`](./reference/#schema--jwt-header) (default
`Authorization`, with or without a `Bearer` prefix). The policy decodes the
payload (it does not verify the signature, so authenticate callers before their
requests reach it) and reads
[`config.jwt_user_claim`](./reference/#schema--jwt-user-claim) (default `sub`).
Nested claims use a dotted path (`user.id`); Cognito-style keys such as
`cognito:username` are a single claim name.

[`config.jwt_groups_claim`](./reference/#schema--jwt-groups-claim) (default
`groups`) is read from the same token and sent as the user's group memberships.
A Reva policy can then be written against a group rather than a person — *anyone
in `Finance` may invoke this agent* — which is what makes a policy store scale
past naming individuals. Cognito-style arrays such as `cognito:groups` work
as-is; a token without the claim simply sends no groups.

When an agent calls for the user, the same token names both: the user in `sub`
and the agent in `act` (OAuth token exchange, RFC 8693). If
[`config.actor_claim`](./reference/#schema--actor-claim) (default `act.sub`) has
a value, the policy sends that agent as the subject of the first call and the
user as its principal, and records the call as the agent's rather than the
user's. A token with `"sub": "cust-1001"` and `"act": { "sub": "billing-agent" }`
is evaluated as the agent `billing-agent` acting for the user `cust-1001`, so a
Reva policy can treat a customer and that customer's agent differently. When
`act` is nested, the outermost one is used: it is the current actor, and the
ones inside it are prior actors. A token that names no agent is unchanged: the
user is both subject and principal.

If your sign-in names the agent only by its OAuth client, set
[`config.actor_client_claim`](./reference/#schema--actor-client-claim) to `azp`
or `client_id`. Its value then names the agent when the token has no `act`,
unless it equals the user. Set it only on a route whose callers are all agents:
a person's own app has an OAuth client too, and every call from it would be
taken for an agent's.

The policy reads the agent from the token and nowhere else, so nothing in the
request body can name one. It does not verify who the agent is: your sign-in does
when it issues the token, before the request reaches the policy. Register the
agent in Reva under the id the token carries, so a Reva policy can match it.
Only a first call is read this way; on a later hop Reva takes the agent from the
transaction token.

A later hop carries the transaction token that Reva issued, and Reva takes the
calling agent and the user from it, so a later hop needs no JWT. The calling
agent is the service the token was issued for, so a service has to send the
token it received, not one issued for another service. A call needs one
or the other. A first call with no usable JWT (missing, unreadable, or an empty
claim) and no transaction token is refused with `401` before the Reva Trust
Guardian is called.

## What the policy sends to Reva

The policy keeps no conversation state. The Reva Trust Guardian keeps the history
of each chat, so the policy only tells it which conversation a call belongs to
and what is being asked.

* **Trace and thread.** The trace id from `traceparent` joins the hops of one
  turn. The thread id joins the turns of one chat. It is read from
  [`config.session_key`](./reference/#schema--session-key), as a request header
  first and then in the JSON body, where a key with dots is a path from the root
  (`params.message.contextId` for an A2A `contextId`), and it is sent on the first
  call of a turn only.
* **The prompt**, at [`config.prompt_key`](./reference/#schema--prompt-key)
  (default `content`). For a model call it is the last user message; for a tool
  call, the tool name and arguments; for an agent call, the text parts of the
  message and each data part as JSON text (up to 8192 bytes). Image, audio and
  file parts are not sent.
* **Context.** Name/value pairs from the request body go to Reva as context, so a
  Reva policy can match on them, for example *refuse this tool when `priority` is
  `high`*: an A2A request's `metadata`, an MCP call's `arguments` and `_meta`, and
  a model call's `metadata` and settings such as `max_tokens`. Only text,
  booleans, whole numbers and lists of those are sent, names and values that look
  like credentials are left out, and a call carries at most 64 pairs and 512
  bytes. Everything in those fields goes to Reva, so keep out of them anything
  you do not want evaluated. See
  [Context variables](https://github.com/reva-ai/kong-plugin-reva-ai-runtime-authorization/blob/main/plugin/README.md#context-variables)
  for the full rules.
* **The finished turn.** When the first call of a turn completes, the policy
  reports it to Reva on a best-effort basis, so later turns can be evaluated
  against it. A streamed A2A response is not reported.

## Monitoring vs enforcing

[`config.monitor_mode`](./reference/#schema--monitor-mode) decides whether a
denial is acted on:

| Value | Behavior |
|---|---|
| `false` (default) | Enforce. A denied call is refused and the upstream is never contacted. |
| `true` | Monitor only. Every call is still evaluated and every verdict still logged, but a denial doesn't block the call. |

Monitor mode is the natural first step of a rollout: attach the policy to real
traffic, see what *would* have been refused, then turn it off to enforce. A
would-be denial is logged at `warn`:

```
[reva-ai-runtime-authorization] MONITOR would deny invokeTool get_refunds for support-agent:
           authorization denied by policy (proxying anyway)
```

[`config.fail_open`](./reference/#schema--fail-open) is separate. It decides what
happens when Reva cannot give a decision, for example because it can't be
reached or the `auth_token` is wrong or has expired, and not what happens to a
decision it gave. It defaults to `false`: the call is refused with
`authorization service unavailable`, even in monitor mode. Setting it to `true`
proxies the call unevaluated and should be a deliberate choice.

## What happens on a denial

A denied call is terminated with
[`config.deny_status`](./reference/#schema--deny-status) (default `403`) and
[`config.deny_message`](./reference/#schema--deny-message) (default
`Blocked by Reva`). The upstream is never contacted. The body carries a `reason`
naming the specific case:

| Status | `reason` | Meaning |
|---|---|---|
| `deny_status` | `authorization denied by policy`, or the reason Reva returned | Reva evaluated the call and refused it |
| `deny_status` | `authorization service unavailable` | Reva Trust Guardian could not be reached, or gave no decision |
| `deny_status` | `could not build authorization request` | The policy could not encode the evaluation request |
| `401` | `missing <jwt_header> bearer token` | No bearer token was presented in [`config.jwt_header`](./reference/#schema--jwt-header) (default `Authorization`), and the call carried no transaction token |
| `401` | `<jwt_header> bearer token is not a JWT` | A bearer was presented but could not be decoded as a JWT, and the call carried no transaction token |
| `401` | `jwt claim '<claim>' is empty` | The JWT decoded, but [`config.jwt_user_claim`](./reference/#schema--jwt-user-claim) held no value, and the call carried no transaction token |
| `401` | `missing user identity` | No user could be resolved for any other reason |

A policy denial has a corresponding row in the Reva decision log; the others have
none, so surface them differently in your application. The `401` refusals are
raised by the policy **before** Reva is called, so `monitor_mode`, `fail_open` and
`deny_status` do not affect them. Only `deny_message` applies.

## Guardrails

A Reva policy store can also carry **guardrails**, content-level evaluators that
run on the same request and are configured in the Reva console rather than in
this policy: an intent-drift check, a jailbreak and prompt-injection detector,
and PII detection. Reva also scores behavior for each user and agent, so a policy
can let routine reads continue and stop a high-impact action such as a bulk
export when the score is low.

Nothing in this policy configures them, and nothing needs to. Their verdict is
folded into the single decision the policy receives, so a guardrail denial looks
like a policy denial from the gateway: same status, same `reason`. The Reva
decision log records `Evaluated Policies` and `Evaluated Guardrails` separately.
If a call is being blocked and no policy explains it, look at the guardrails
first.

## Troubleshooting

Decisions are logged at `info` level, one line per call (see
[Step 4](#step-4-verify-the-policy)). Set `KONG_LOG_LEVEL=info` or lower. At
`notice` the decision trail is hidden.

### Every request is denied, including ones that should be allowed

**Symptoms:** calls that a Reva policy permits are refused, and the Reva
decision log has no matching rows. The absent rows are the tell — a genuine
policy denial always produces one.

**Possible solutions:**
* Verify [`config.auth_token`](./reference/#schema--auth-token) is still
  accepted. A rejected token returns `401 Unauthorized` from the Reva Trust
  Guardian, and that 401 is indistinguishable from an expired credential.
* Check the `reason` in the response body. `authorization service unavailable`
  means no decision was made at all — not a policy problem. Monitor mode doesn't
  prevent this: with no decision, the call is refused unless
  [`config.fail_open`](./reference/#schema--fail-open) is on.

### A call late in a turn is refused

**Symptoms:** the first calls of a turn are allowed, a later one is refused with
`authorization service unavailable`, and the data plane log shows
`no decision (RTG returned HTTP 401: ... transaction token validation failed)`.

**Possible solutions:**
* The transaction token the service sent has expired. Reduce the time the service
  spends on a request, for example by keeping slow services warm; see
  [Token lifetime](#token-lifetime).
* Confirm the service sends the token it was handed on this request, not one it
  kept from an earlier request or read from a response.

### A call is recorded under the wrong agent

**Symptoms:** in the Reva decision log, a call shows the wrong caller, for
example a model as the caller of a tool, or the hops of a turn show as
unconnected nodes in the trace.

**Possible solutions:**
* Confirm the service sends the transaction token it received on its own
  request on every call it makes, and nothing else. A token read from a response
  is issued for the service that was called, not for the caller; see
  [Which token to send](#which-token-to-send).

### A node serves no routes or keeps an old configuration

**Symptoms:** after you register or attach the policy, a node doesn't become
ready, keeps an older configuration, or answers every request with `404` and
`no Route matched with those values`. The data plane log shows either
`handler load failure … require("resty.http") not allowed within sandbox` or
`plugin 'reva-ai-runtime-authorization' not enabled; add it to the 'plugins'
configuration property`. The node rejected the whole configuration, so it serves
no routes at all, not only the ones the policy covers.

**Possible solutions:**
* Streaming policy: start every data plane with
  `KONG_CUSTOM_PLUGIN_STREAMING_ENABLED=on` and `KONG_UNTRUSTED_LUA=lax`, then
  restart it. On the default `strict` setting a node can't load the handler, and
  without the first setting it doesn't enable the policy.
* Installed policy: install `handler.lua` and `schema.lua` on **every** data
  plane node, and make sure `KONG_PLUGINS` includes
  `reva-ai-runtime-authorization`. {{site.konnect_short_name}} only holds the
  schema.
* Run the same {{site.ai_gateway}} version, including the patch version, on the
  control plane and on every data plane.
* If you don't want to relax the Lua sandbox on your nodes, register the policy
  as an installed policy instead. See
  [Choose how to run the policy](#choose-how-to-run-the-policy).

### Calls go through without being evaluated

**Symptoms:** calls pass, and the Reva decision log has no rows for them. The data
plane log has no line from the policy.

**Possible solutions:**
* Check the AI Policy's **Condition**. A condition that evaluates to false skips
  the policy, so the calls it matches are not evaluated. Leave the condition
  empty unless you mean to limit the policy.
* Check where the policy is attached. With `global` set to `false`, it governs
  only the AI Models, AI Consumers and AI Consumer Groups it is attached to.
* Check that the payload is one the policy evaluates: an OpenAI `messages` model
  call, an MCP `tools/call` or an A2A send-message request. Anything else is
  proxied untouched.

### Turns are not joined into one conversation

**Symptoms:** the hops of a turn, or the turns of a chat, appear separately in
the Reva decision log.

**Possible solutions:**
* Confirm every service sends `traceparent` and the `Txn-Token` it received,
  unchanged, on every call; see
  [What your application must forward](#what-your-application-must-forward).
* Confirm the first call of every turn carries the chat's thread id, at the
  header or body field that [`config.session_key`](./reference/#schema--session-key)
  names. Later hops do not need it.

### MCP calls fail with "Session terminated"

**Symptoms:** MCP tool calls fail intermittently, more often under load.

**Possible solutions:**
* Keep `request_buffering` enabled on the route: the policy reads the request
  body.
* Disable `response_buffering`: MCP streams over SSE.

### Connectivity

**Symptoms:** requests are slow, or the Reva console shows no decisions.

**Possible solutions:**
* Ensure the data plane has outbound HTTPS access to
  [`config.reva_host`](./reference/#schema--reva-host).
