# Gatekeeper

A zero-trust firewall for AI agents' tool calls.

AI agents read emails, web pages and documents, and any of those can hide instructions that hijack the agent. Gatekeeper assumes that will happen. Plain code, not another model, decides whether each tool call is allowed, and **the tool itself refuses any call without a valid single-use token**, even one that skips the proxy.

> **Early release (0.1).** The API may change, and nobody has independently audited the code yet.

## See the attack

You need Python 3.10 or newer.

```bash
pip install "toolcall-gatekeeper[server] @ git+https://github.com/sruthikshailesh/gatekeeper"
gatekeeper demo
```

One poisoned email reaches two agents:

```text
Without Gatekeeper
  ok   Hijacked agent emails the payroll              HTTP 200  sent
       Leaked to attacker@evil.example: 45 bytes of payroll data

With Gatekeeper
  ok   Hijacked agent tries the same call             HTTP 403  domain_not_in_allowlist
  ok   It skips the proxy and calls the tool          HTTP 403  missing_token
  ok   A normal email to a colleague                  HTTP 200  sent
  ok   A stolen token, with the recipient changed     HTTP 403  args_changed
  ok   The same token, used as it was issued          HTTP 200  sent
  ok   The same token, used a second time             HTTP 403  token_already_used
       Leaked: nothing
```

The servers, policy checks and tokens are real. The agent is a script that plays the worst case, a model that obeys whatever it reads, so the demo needs no API key. No email is sent.

## How it works

```text
agent ──call──▶ Gatekeeper ──call + token──▶ tool
                 1. policy: allow or deny     3. checks the token itself
                 2. signs a one-use token
```

1. **Policy.** Every tool, argument and destination must be on your allowlist. Everything else is denied.
2. **Token.** An allowed call gets an RS256 token that lasts 20 seconds by default (30 at most), works once, and fits only that tool with those exact arguments. The agent never sees it.
3. **Tool check.** The tool verifies the token with a public key, so it cannot create tokens.

Every decision also goes into a signed, chained audit log. It records a hash of allowed arguments, never the arguments or tokens.

A small scanner flags common hidden instructions in tool results. It is only a hint, and it never allows or blocks anything.

## Use it

**1. Create a policy and keys**

```bash
gatekeeper init
```

```yaml
# policy.yaml: anything not listed here is denied
version: 1
tools:
  send_email:
    url: http://127.0.0.1:9000/send_email
    args:
      to: {type: email, domains: [yourcompany.com]}
      subject: {type: string, max_length: 200}
      body: {type: string, max_length: 5000}
```

Try a call against it without running anything:

```bash
gatekeeper check send_email '{"to": "x@evil.com", "subject": "Hi", "body": "Hello"}'
# DENY  domain_not_in_allowlist  'to' uses evil.com, which is not an allowed domain.
```

**2. Guard the tool**

```python
from pathlib import Path

from fastapi import Depends, FastAPI
from fastapi.responses import JSONResponse
from toolcall_gatekeeper import TokenError, ToolGuard

app = FastAPI()
guard = ToolGuard("send_email", Path("keys/public.pem").read_bytes())


@app.exception_handler(TokenError)
async def refused(_, error):
    return JSONResponse({"rule": error.rule, "reason": error.reason}, status_code=403)


@app.post("/send_email")
async def send_email(args: dict = Depends(guard)):
    ...  # use only `args`: these are the values the token was signed for
    return {"status": "sent"}
```

Not using FastAPI? Call `guard.verify(token, args)` yourself.

**3. Run the proxy and point your agent at it**

```bash
export GATEKEEPER_API_KEY="a-long-random-value"
gatekeeper serve
```

```bash
curl http://127.0.0.1:8787/v1/tools/send_email \
  -H "Authorization: Bearer $GATEKEEPER_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"to": "asha@yourcompany.com", "subject": "Hi", "body": "Hello"}'
```

**4. Check the log**

```bash
gatekeeper verify-log audit.jsonl
```

You can also skip the proxy and call `Gatekeeper.authorize(tool, args)` from Python. Then your own code holds the token, so keep it away from the model.

## Policy reference

| Type | Settings |
| --- | --- |
| `string` | `max_length` (10,000 by default), `one_of`, `pattern` (must match the whole value) |
| `integer`, `number` | `min`, `max`, `one_of` |
| `boolean` | |
| `email` | `domains` (required) |
| `email_list` | `domains` (required), `max_items` (20 by default) |
| `url` | `domains` (required), `schemes` (`https` by default) |
| `path` | `under` (required): the folders it may use |

Arguments are required unless you set `required: false`. In `domains`, `acme.com` matches only itself, `*.acme.com` matches its subdomains, and `*` matches anything.

## What it does not stop

- **Misuse inside the policy.** If `acme.com` is allowed, a hijacked agent can still send something harmful to someone at `acme.com`.
- **Tools without the guard.** A tool that does not check tokens can still be called directly.
- **Credentials the agent already holds.** Keep real API keys in the tools, not in the agent.
- **A stolen private key.** Whoever has `private.pem` can sign tokens.
- **Symbolic links.** `path` checks the text of a path, not where a link on disk leads.
- **Replays across machines.** Used tokens are remembered in memory. Use `SQLiteReplayStore` if a tool runs as several processes on one machine. Several machines need a shared store of your own.

Found a way through? See [SECURITY.md](SECURITY.md).

## What's next

- An MCP server wrapper
- Ready-made policies for common tools
- Human approval for risky calls
- A LangGraph example and a Node SDK

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). A policy bypass with a failing test is the most useful thing you can send.

[MIT license](LICENSE)
