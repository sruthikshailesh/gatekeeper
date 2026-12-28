"""Write a starter policy from the tools an MCP server offers."""

from __future__ import annotations

import json
import queue
import subprocess
import threading
from typing import Any

from .mcp import fingerprint, parse

_OLD, _NEW = "2025-11-25", "2026-07-28"
_SIMPLE = {"string": "string", "integer": "integer", "number": "number", "boolean": "boolean"}


class _Client:
    """Just enough of an MCP client to list tools."""

    def __init__(self, command: list[str], timeout: float) -> None:
        self._timeout = timeout
        self._next_id = 0
        self._lines: queue.Queue[bytes | None] = queue.Queue()
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        assert self.process.stdin and self.process.stdout
        self._stdin, self._stdout = self.process.stdin, self.process.stdout
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        for line in self._stdout:
            self._lines.put(line)
        self._lines.put(None)

    def send(self, message: dict) -> None:
        try:
            self._stdin.write(json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n")
            self._stdin.flush()
        except OSError as error:
            raise ValueError("The server stopped before it answered.") from error

    def ask(self, method: str, params: dict) -> dict:
        self._next_id += 1
        self.send({"id": self._next_id, "method": method, "params": params})
        while True:
            try:
                line = self._lines.get(timeout=self._timeout)
            except queue.Empty:
                raise ValueError(f"The server did not answer {method} in time.") from None
            if line is None:
                raise ValueError("The server stopped before it answered.")
            message = parse(line)
            if message and message.get("id") == self._next_id and "method" not in message:
                return message


def list_tools(command: list[str], timeout: float = 90) -> list[dict[str, Any]]:
    client = _Client(command, timeout)
    try:
        info = {"name": "gatekeeper", "version": "0"}
        hello = client.ask(
            "initialize", {"protocolVersion": _OLD, "capabilities": {}, "clientInfo": info}
        )
        extra: dict[str, Any] = {}
        if "result" in hello:
            client.send({"method": "notifications/initialized"})
        else:  # a server that only speaks the newer, handshake-free version
            prefix = "io.modelcontextprotocol/"
            extra["_meta"] = {
                f"{prefix}protocolVersion": _NEW,
                f"{prefix}clientCapabilities": {},
                f"{prefix}clientInfo": info,
            }
        tools: list[dict[str, Any]] = []
        cursor = None
        for _ in range(100):
            page = client.ask("tools/list", {**extra, **({"cursor": cursor} if cursor else {})})
            if "result" not in page:
                raise ValueError(f"The server refused to list its tools: {page.get('error')}")
            tools += page["result"].get("tools", [])
            cursor = page["result"].get("nextCursor")
            if not cursor:
                break
        return tools
    finally:
        client.process.kill()
        client.process.wait()


def _rule(name: str, schema: Any, required: bool) -> str:
    """Guess a rule. Places to go are left as EDIT-ME, which matches nothing real."""
    schema = schema if isinstance(schema, dict) else {}
    kind, low = schema.get("type"), name.lower()
    items = schema.get("items") if isinstance(schema.get("items"), dict) else {}
    parts = []
    is_path = any(word in low for word in ("path", "directory", "folder")) or low in (
        "file",
        "source",
        "destination",
    )
    if kind == "string" and is_path:
        parts = ["type: path", "under: [/EDIT-ME]"]
    elif kind == "array" and items.get("type") == "string" and is_path:
        parts = ["type: path_list", "under: [/EDIT-ME]"]
    elif kind == "string" and ("url" in low or schema.get("format") == "uri"):
        parts = ["type: url", "domains: [EDIT-ME.invalid]"]
    elif kind == "string" and (low in ("to", "email") or schema.get("format") == "email"):
        parts = ["type: email", "domains: [EDIT-ME.invalid]"]
    elif kind == "array" and items.get("type") == "string":
        parts = ["type: string_list"]
    elif isinstance(kind, str) and kind in _SIMPLE:
        parts = [f"type: {_SIMPLE[kind]}"]
        choices = schema.get("enum")
        if kind in ("string", "integer", "number") and isinstance(choices, list) and choices:
            parts.append(f"one_of: {json.dumps(choices)}")
    else:
        parts = ["type: any"]
    if not required:
        parts.append("required: false")
    return "{" + ", ".join(parts) + "}"


def draft_policy(tools: list[dict[str, Any]], allow: list[str]) -> str:
    """Return YAML with the chosen tools switched on and the rest commented out."""
    names = [tool.get("name") for tool in tools]
    if unknown := [name for name in allow if name not in names]:
        raise ValueError(f"The server has no tool called {', '.join(unknown)}.")
    lines = [
        "# Draft made by `gatekeeper draft`. Read every line before you rely on it.",
        "# Anything not listed is denied. Tools that start with # are off.",
        "version: 1",
        "tools:" if allow else "tools: {}  # remove the {} when you switch a tool on",
    ]
    for tool in sorted(tools, key=lambda tool: tool.get("name") not in allow):
        name = str(tool.get("name"))
        schema = tool.get("inputSchema")
        schema = schema if isinstance(schema, dict) else {}
        arguments = schema.get("properties")
        required = schema.get("required") or []
        block = [f"  {json.dumps(name)}:", f'    fingerprint: "{fingerprint(tool)}"']
        if isinstance(arguments, dict) and arguments:
            block.append("    args:")
            for key, value in arguments.items():
                block.append(f"      {json.dumps(key)}: {_rule(key, value, key in required)}")
        else:
            block.append("    args: {}")
        mark = "" if name in allow else "#"
        lines += [mark + line for line in block]
    return "\n".join(lines) + "\n"
