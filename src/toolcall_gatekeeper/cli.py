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


def _mcp(options: argparse.Namespace) -> int:
    from .mcp import run

    policy = load_policy(options.policy)
    issuer = audit = None
    if options.keys:
        key = (Path(options.keys) / "private.pem").read_bytes()
        issuer = TokenIssuer(key)
        audit = AuditLog(options.audit, key) if options.audit else None
    elif options.audit:
        raise PolicyError("--audit needs --keys, because every log entry is signed.")
    code = run(Gatekeeper(policy, issuer, audit), _command(options))
    # A normal exit can crash while another thread is still waiting on stdin.
    sys.stderr.flush()
    os._exit(code & 0xFF)


def _draft(options: argparse.Namespace) -> int:
    from .draft import draft_policy, list_tools

    allow = [name for name in options.tools.split(",") if name]
    print(draft_policy(list_tools(_command(options)), allow), end="")
    return 0


def _command(options: argparse.Namespace) -> list[str]:
    command = options.command[1:] if options.command[:1] == ["--"] else options.command
    if not command:
        raise PolicyError("Add the server's command after --")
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

    serve = add("serve", _serve, "Run the proxy.")
    serve.add_argument("--policy", default="policy.yaml")
    serve.add_argument("--keys", default="keys", help="folder with private.pem")
    serve.add_argument("--audit", default="audit.jsonl", help="audit log file")
    serve.add_argument("--ttl", type=int, default=DEFAULT_TTL_SECONDS, help="token life, 1-30 s")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8787)

    mcp = add("mcp", _mcp, "Put a policy in front of an MCP server.")
    mcp.add_argument("--policy", default="policy.yaml")
    mcp.add_argument("--keys", help="folder with private.pem, to send tokens and sign the log")
    mcp.add_argument("--audit", help="audit log file (needs --keys)")
    mcp.add_argument("command", nargs=argparse.REMAINDER, help="-- then the server's command")

    draft = add("draft", _draft, "Write a starter policy from an MCP server's tools.")
    draft.add_argument("--tools", default="", help="tools to switch on, separated by commas")
    draft.add_argument("command", nargs=argparse.REMAINDER, help="-- then the server's command")

    audit = add("verify-log", _audit, "Check that an audit log was not changed.")
    audit.add_argument("log")
    audit.add_argument("--public-key", default="keys/public.pem")

    options = parser.parse_args(argv)
    try:
        return options.action(options)
    except ModuleNotFoundError as error:
        if error.name not in ("fastapi", "httpx", "uvicorn"):
            raise
        print("This command needs the [server] extra. See the README.", file=sys.stderr)
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
