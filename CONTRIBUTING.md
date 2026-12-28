# Contributing

```bash
git clone https://github.com/sruthikshailesh/gatekeeper.git
cd gatekeeper
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
ruff check . && ruff format --check . && mypy
python tests/codex_check.py   # optional: attacks the real Codex app, needs Node.js and Codex
```

For anything bigger than a small fix, open an issue first.

## Ground rules

- **Deny by default.** When something is unclear or malformed, refuse the call.
- **No model decides.** Allow or deny always comes from plain code. The scanner only adds hints.
- **Test the attack.** A change to the policy, tokens or guard needs a test that tries to get around it.
- **Never log arguments or tokens.**

## Where things are

| File | Job |
| --- | --- |
| `policy.py` | Reads the policy and decides |
| `tokens.py` | Signs and verifies tokens |
| `gate.py` | Policy, then log, then token |
| `guard.py` | The check inside a tool |
| `mcp.py` | The filter in front of MCP servers |
| `remote.py` | Reaches MCP servers by URL |
| `lint.py`, `attacks.json` | Finds wide rules, and the list of known tricks |
| `hook.py`, `command.py` | Checks an agent's own tools, and reads shell commands |
| `draft.py` | Writes a starter policy from a server's tools |
| `proxy.py` | The HTTP proxy |
| `audit.py`, `scanner.py`, `demo.py`, `cli.py` | As named |
