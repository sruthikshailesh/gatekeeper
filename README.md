# Gatekeeper

A zero-trust firewall for AI agents' tool calls.

AI agents read emails, web pages and documents, and any of those can hide instructions that hijack the agent. Gatekeeper assumes that will happen. Plain code, not another model, decides whether each tool call is allowed. For tools you write yourself, it goes further: **the tool refuses any call without a valid single-use token**, even one that skips Gatekeeper.

| You have | Use | Your code changes |
| --- | --- | --- |
| An MCP server, local or remote, in Codex, Claude Code or another client | [`gatekeeper mcp`](#protect-an-mcp-server) | None |
| Codex or Claude Code, and want to limit its own shell and file tools | [`gatekeeper hook`](#limit-an-agents-own-shell) | None |
| Python tools in LangChain, the OpenAI Agents SDK or your own agent | [`@gate.protect`](#protect-python-functions) | One line per tool |
| Tools behind an HTTP API | [`gatekeeper serve`](#protect-an-http-tool-with-tokens) and a tool guard | A few lines per tool |

> **Early release (0.4).** The API may change, and nobody has independently audited the code yet.

## See the attack

You need Python 3.11 or newer.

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

## Protect an MCP server

Gatekeeper sits between your AI client and an MCP server. The model only sees the tools you allow, and every call is checked before it reaches the server.

**1. Draft a policy from the server's own tools**

```bash
gatekeeper draft --tools read_text_file,list_directory -- \
  npx -y @modelcontextprotocol/server-filesystem /Users/you/project > policy.yaml
```

Open `policy.yaml` and replace every `EDIT-ME`. The tools you did not name are there too, commented out. Until you edit it, the draft allows no folders or domains. There is a finished one in [`examples/`](examples/filesystem-read-only.yaml).

**2. Check the policy**

```bash
gatekeeper lint --policy policy.yaml
```

It points out rules that allow more than they should, such as a whole disk, any domain or unchecked text, and tries [known tricks](src/toolcall_gatekeeper/attacks.json) against your allowlists.

**3. Put `gatekeeper mcp --policy ... --` in front of the server's command**

Codex:

```bash
codex mcp add files -- gatekeeper mcp --policy /full/path/policy.yaml -- \
  npx -y @modelcontextprotocol/server-filesystem /Users/you/project
```

Claude Code:

```bash
claude mcp add files -- gatekeeper mcp --policy /full/path/policy.yaml -- \
  npx -y @modelcontextprotocol/server-filesystem /Users/you/project
```

If you installed Gatekeeper in a virtual environment, use its full path (`which gatekeeper`), because the client may not see it otherwise. Remove the old, unprotected entry for that server, or the agent can still use it.

**Servers with a URL** need the `remote` extra (`toolcall-gatekeeper[remote]`). Use `--url` in place of the command, and keep the secret in an environment variable:

```bash
gatekeeper mcp --policy policy.yaml --url https://mcp.example.com/mcp \
  --header-env Authorization=MY_MCP_TOKEN    # holds "Bearer ..."
```

Browser sign-in (OAuth) is not supported yet.

When a call is blocked, the model gets a clear reason:

```text
Blocked by Gatekeeper (path_not_in_allowlist): 'path' is outside the allowed folders.
```

Good to know:

- It works with the 2026-07-28 version of MCP and with the older handshake versions.
- Resources, prompts and requests from the server to the client are off. Turn on what you need, for example `mcp_methods: ["resources/*"]`.
- Results that look like they hold hidden instructions reach the model with a warning attached.
- `gatekeeper draft` records a fingerprint of each tool. If the server later changes what a tool says or takes, that tool is switched off until you review it.
- Add `--keys` and `--audit` for a signed log. MCP servers you write yourself can then demand the token with `ToolGuard.verify_mcp(meta, args)`.
- On every change, [an automatic test](tests/codex_check.py) runs the real Codex app and the official filesystem server with a scripted stand-in for the model. The stand-in reads a poisoned file and obeys it, first with an MCP tool and then with Codex's own shell. The secret stays out of reach.

## Limit an agent's own shell

Coding agents have a shell and file tools of their own, which never go through an MCP server. Codex and Claude Code can run a hook before each of those calls, and `gatekeeper hook` checks the call against your policy.

```yaml
version: 1
working_folders: [/Users/you/project]
tools:
  Bash:
    args:
      command: {type: command, allow: [git status, git diff, npm test]}
```

`git status` allows exactly that, and `git log *` allows any words after it. Pipes, variables, wildcards, redirects and second commands are always refused. `working_folders` matters too: without it, the agent could run an allowed `npm test` in a folder it filled itself.

**Codex:** put this in `~/.codex/hooks.json`, then open `/hooks` in Codex and trust it. **Codex skips a hook you have not trusted, without blocking anything.**

```json
{"hooks": {"PreToolUse": [{"matcher": "^Bash$", "hooks": [
  {"type": "command", "command": "/full/path/gatekeeper hook --policy /full/path/policy.yaml"}
]}]}}
```

**Claude Code:** put this in `~/.claude/settings.json`. It follows the official documentation, but we have not yet tested it in Claude Code itself.

```json
{"hooks": {"PreToolUse": [{"matcher": "Bash|Read|Write|WebFetch", "hooks": [
  {"type": "command", "command": "/full/path/gatekeeper hook --can-ask --policy /full/path/policy.yaml", "onFailure": "block"}
]}]}}
```

Then check that it works: ask the agent to run a command that is not on your list, and make sure it is blocked. There are full policies for [Codex](examples/codex.yaml) and [Claude Code](examples/claude-code.yaml).

- The hook only makes things stricter. The agent's own permission rules still apply to what it allows.
- Gatekeeper blocks the call if it has any problem of its own. If the agent cannot start it at all, for example because the path is wrong, Codex lets the call through.
- Only tools that match `matcher` are checked, and every matched tool must be in the policy.
- An allowed command can still do a lot. `npm test` runs whatever is in `package.json`, which the agent may be able to edit. Keep the agent's sandbox on.

## Protect Python functions

```python
from toolcall_gatekeeper import Gatekeeper, load_policy

gate = Gatekeeper(load_policy("policy.yaml"))


@gate.protect
def send_email(to: str, subject: str, body: str) -> str:
    """Send an email."""
    ...
```

Mark a tool with `ask: true` to have a person approve each call, and say how to reach them:

```python
gate = Gatekeeper(load_policy("policy.yaml"), approve=lambda tool, args: ask_on_slack(tool, args))
```

Only `True` lets the call through. Without `approve`, the call is denied. In Claude Code, `gatekeeper hook --can-ask` shows its normal permission question instead. Other uses deny these calls for now.

The policy finds the function by its name. A call outside the policy raises `ToolDenied` and the function never runs. Names, types and docs are kept, so you can still pass it to LangChain's `tool()` or the OpenAI Agents SDK's `function_tool()`. This guards calls made through the function, not other code in the same program.

## Protect an HTTP tool with tokens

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

## Policy reference

| Type | Settings |
| --- | --- |
| `string` | `max_length` (10,000 by default), `one_of`, `pattern` (must match the whole value) |
| `string_list` | the same, for each item, plus `max_items` (20 by default) |
| `integer`, `number` | `min`, `max`, `one_of` |
| `boolean` | |
| `email` | `domains` (required) |
| `email_list` | `domains` (required), `max_items` (20 by default) |
| `url` | `domains` (required), `schemes` (`https` by default) |
| `path`, `path_list` | `under` (required): the folders it may use. Full paths, like `/home/you/x` or `C:/Users/you/x` |
| `command` | `allow` (required): exact shell commands, or a start followed by ` *` |
| `any` | None. The value is not checked at all |

Add `max_per_minute` to a tool to limit how often it can be called. The count is per running Gatekeeper.

Arguments are required unless you set `required: false`. In `domains`, `acme.com` matches only itself, `*.acme.com` matches its subdomains, and `*` matches anything.

## What it does not stop

- **Misuse inside the policy.** If `acme.com` is allowed, a hijacked agent can still send something harmful to someone at `acme.com`.
- **Tools without the guard.** A tool that does not check tokens can still be called directly.
- **An agent's own shell, unless you add the hook.** See [Limit an agent's own shell](#limit-an-agents-own-shell), and keep the agent's sandbox on as well.
- **Credentials the agent already holds.** Keep real API keys in the tools, not in the agent.
- **A stolen private key.** Whoever has `private.pem` can sign tokens.
- **Symbolic links, in the HTTP proxy and with `--url`.** There, `path` checks only the text of a path. `gatekeeper mcp` with a local server and `gatekeeper hook` do follow links, but a link that changes between the check and the call can still slip through. In Python, pass `resolve_links=True`.
- **Replays across machines.** Used tokens are remembered in memory. Use `SQLiteReplayStore` if a tool runs as several processes on one machine. Several machines need a shared store of your own.

Found a way through? See [SECURITY.md](SECURITY.md).

## What's next

- Browser sign-in for remote MCP servers
- Human approval inside MCP clients
- Tested policies for more MCP servers
- A Node SDK

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). A policy bypass with a failing test is the most useful thing you can send.

[MIT license](LICENSE)
