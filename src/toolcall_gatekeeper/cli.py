"""The `gatekeeper` command."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path

from . import __version__
from .audit import AuditLog, verify_audit_log
from .gate import Gatekeeper
from .policy import PolicyError, load_policy
from .tokens import DEFAULT_TTL_SECONDS, TokenIssuer, write_keys

SAMPLE_POLICY = """\
# Anything not listed here is denied.
version: 1
tools:
  send_email:
    url: http://127.0.0.1:9000/send_email   # where the real tool lives
    args:
      to: {type: email, domains: [yourcompany.com]}
      subject: {type: string, max_length: 200}
      body: {type: string, max_length: 5000}
"""


def _init(options: argparse.Namespace) -> int:
    policy = Path(options.policy)
    if policy.exists():
        print(f"Kept the existing {policy}")
    else:
        policy.write_text(SAMPLE_POLICY, encoding="utf-8")
        print(f"Created {policy}")
    try:
        private, public = write_keys(options.keys)
    except FileExistsError:
        print(f"Kept the existing keys in {options.keys}")
        return 0
    print(f"Created {private} (keep it secret, and out of git)")
    print(f"Created {public} (give this to your tools)")
    return 0


def _check(options: argparse.Namespace) -> int:
    policy = load_policy(options.policy)
    try:
        args = json.loads(options.args)
    except ValueError as error:
        raise PolicyError(f"The arguments are not valid JSON: {error}") from error
    verdict = policy.evaluate(options.tool, args)
    print(f"{'ALLOW' if verdict.allowed else 'DENY'}  {verdict.rule}  {verdict.reason}")
    return 0 if verdict.allowed else 1


def _lint(options: argparse.Namespace) -> int:
    from .lint import lint

    problems = lint(load_policy(options.policy))
    for problem in problems:
        print(f"- {problem}")
    print(f"{len(problems)} to look at" if problems else "Nothing stood out")
    return 1 if problems else 0


def _serve(options: argparse.Namespace) -> int:
    import uvicorn

    from .proxy import create_app

    policy = load_policy(options.policy)
    key = (Path(options.keys) / "private.pem").read_bytes()
    gate = Gatekeeper(policy, TokenIssuer(key, options.ttl), AuditLog(options.audit, key))
    api_key = os.environ.get("GATEKEEPER_API_KEY") or None
    if api_key is None:
        if options.host not in ("127.0.0.1", "localhost", "::1"):
            raise PolicyError("Set GATEKEEPER_API_KEY before listening on a public address.")
        print("No GATEKEEPER_API_KEY set: any program on this machine can use the proxy.")
    uvicorn.run(create_app(gate, api_key), host=options.host, port=options.port)
    return 0


def _local_gate(options: argparse.Namespace, resolve_links: bool) -> Gatekeeper:
    policy = load_policy(options.policy)
    issuer = audit = None
    if options.keys:
        key = (Path(options.keys) / "private.pem").read_bytes()
        issuer = TokenIssuer(key)
        audit = AuditLog(options.audit, key) if options.audit else None
    elif options.audit:
        raise PolicyError("--audit needs --keys, because every log entry is signed.")
    return Gatekeeper(policy, issuer, audit, resolve_links=resolve_links)


def _hook(options: argparse.Namespace) -> int:
    from .hook import BLOCK, check_event

    # Only exit code 2 blocks. Any other failure would let the call through.
    try:
        gate = _local_gate(options, resolve_links=True)
        code, out, err = check_event(gate, sys.stdin.buffer.read(), options.can_ask)
    except Exception as error:  # noqa: BLE001
        code, out, err = BLOCK, "", f"Blocked by Gatekeeper, which had a problem: {error}"
    if out:
        print(out)
    if err:
        print(err, file=sys.stderr)
    return code


def _mcp(options: argparse.Namespace) -> int:
    from .mcp import run

    gate = _local_gate(options, resolve_links=not options.url)
    if options.url:
        from .mcp import McpFilter
        from .remote import read_headers, run_remote

        code = run_remote(McpFilter(gate), options.url, read_headers(options.header_env))
    else:
        code = run(gate, _command(options))
    # A normal exit can crash while another thread is still waiting on stdin.
    sys.stderr.flush()
    os._exit(code & 0xFF)


def _draft(options: argparse.Namespace) -> int:
    from .draft import draft_policy, list_tools

    allow = [name for name in options.tools.split(",") if name]
    if options.url:
        from .remote import check_url, read_headers

        read_headers(options.header_env)  # fail early, with a clear message
        module = [sys.executable, "-m", "toolcall_gatekeeper.remote"]
        command = [*module, check_url(options.url), *options.header_env]
    else:
        command = _command(options)
    print(draft_policy(list_tools(command), allow), end="")
    return 0


def _command(options: argparse.Namespace) -> list[str]:
    command = options.command[1:] if options.command[:1] == ["--"] else options.command
    if not command:
        raise PolicyError("Add the server's command after --, or use --url")
    found = shutil.which(command[0])  # finds npx.cmd on Windows too
    if not found:
        raise PolicyError(f"Could not find the command {command[0]}")
    return [found, *command[1:]]


def _audit(options: argparse.Namespace) -> int:
    count = verify_audit_log(options.log, Path(options.public_key).read_bytes())
    print(f"{count} entries, every signature valid")
    return 0


def _demo(_: argparse.Namespace) -> int:
    from .demo import run

    return 0 if run() else 1


def _add_gate(command: argparse.ArgumentParser) -> None:
    command.add_argument("--policy", default="policy.yaml")
    command.add_argument("--keys", help="folder with private.pem, to sign tokens and the log")
    command.add_argument("--audit", help="audit log file (needs --keys)")


def _add_url(command: argparse.ArgumentParser) -> None:
    command.add_argument("--url", help="reach the server at this address instead")
    command.add_argument(
        "--header-env",
        action="append",
        default=[],
        metavar="NAME=VARIABLE",
        help="with --url: send a header whose value is in an environment variable",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="gatekeeper", description="A zero-trust firewall for AI agents' tool calls."
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(required=True, metavar="command")

    def add(name: str, action, text: str) -> argparse.ArgumentParser:
        command = commands.add_parser(name, help=text, description=text)
        command.set_defaults(action=action)
        return command

    add("demo", _demo, "Run the poisoned-email attack, with and without Gatekeeper.")

    init = add("init", _init, "Create a sample policy and a key pair.")
    init.add_argument("--policy", default="policy.yaml")
    init.add_argument("--keys", default="keys", help="folder for the key pair")

    check = add("check", _check, "Test one call against a policy without running anything.")
    check.add_argument("tool")
    check.add_argument("args", help="the arguments, as JSON")
    check.add_argument("--policy", default="policy.yaml")

    lint = add("lint", _lint, "Look for rules that allow more than they should.")
    lint.add_argument("--policy", default="policy.yaml")

    serve = add("serve", _serve, "Run the proxy.")
    serve.add_argument("--policy", default="policy.yaml")
    serve.add_argument("--keys", default="keys", help="folder with private.pem")
    serve.add_argument("--audit", default="audit.jsonl", help="audit log file")
    serve.add_argument("--ttl", type=int, default=DEFAULT_TTL_SECONDS, help="token life, 1-30 s")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8787)

    mcp = add("mcp", _mcp, "Put a policy in front of an MCP server.")
    _add_gate(mcp)
    _add_url(mcp)
    mcp.add_argument("command", nargs=argparse.REMAINDER, help="-- then the server's command")

    hook = add("hook", _hook, "Check a coding agent's own tools, as a PreToolUse hook.")
    _add_gate(hook)
    hook.add_argument(
        "--can-ask",
        action="store_true",
        help="let the agent ask you about tools marked `ask` (Claude Code only)",
    )

    draft = add("draft", _draft, "Write a starter policy from an MCP server's tools.")
    draft.add_argument("--tools", default="", help="tools to switch on, separated by commas")
    _add_url(draft)
    draft.add_argument("command", nargs=argparse.REMAINDER, help="-- then the server's command")

    audit = add("verify-log", _audit, "Check that an audit log was not changed.")
    audit.add_argument("log")
    audit.add_argument("--public-key", default="keys/public.pem")

    options = parser.parse_args(argv)
    try:
        return options.action(options)
    except ModuleNotFoundError as error:
        extra = {"fastapi": "server", "httpx": "server", "uvicorn": "server"}
        extra |= {"anyio": "remote", "mcp": "remote", "mcp_types": "remote"}
        if error.name not in extra:
            raise
        print(f"This needs the [{extra[error.name]}] extra. See the README.", file=sys.stderr)
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
