# Changelog

## 0.4.0

**Added**
- `gatekeeper hook` checks the shell and file tools built into Codex and Claude Code
- The `command` type allows exact shell commands. Its parser is compared with bash, dash and zsh on random input
- `working_folders` limits where an agent may run its own tools
- `ask: true` makes a call wait for a person
- Local paths are checked again after following symbolic links

**Fixed**
- Error messages, resources and prompts are now checked for hidden instructions too
- The HTTP proxy reuses its connections, and no longer fails when a tool replies with something that is not real JSON
- `lint` no longer mistakes arguments like `description` for code

## 0.3.0

**Added**
- Remote MCP servers: `gatekeeper mcp --url` and `gatekeeper draft --url`
- `gatekeeper lint`, with a list of known allowlist tricks in `attacks.json`
- Tool fingerprints: a tool that changes after you reviewed it is switched off
- `max_per_minute` for each tool
- Windows paths in policies
- Type hints for users of the library

**Changed**
- Python 3.11 is now the oldest supported version. 3.10 has reached its end of life

**Fixed**
- Warnings about hidden instructions now also cover structured results, embedded files, tool descriptions and server instructions. Codex showed the model only the structured part, so it missed them before
- Values that are not plain JSON are denied instead of raising an error
- Small clock differences between machines no longer reject valid tokens
- A signed and logged decision takes under 1 ms, down from about 30 ms

## 0.2.0

- `gatekeeper mcp`, `gatekeeper draft` and `@gate.protect`

## 0.1.0

- Policy engine, single-use tokens, tool guard, HTTP proxy, audit log and demo
