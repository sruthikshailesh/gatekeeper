"""Reach an MCP server by URL, over Streamable HTTP.

The official MCP SDK does the talking. This module only joins it to stdin and
stdout, with the same filter in between that local servers get.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, Protocol
from urllib.parse import urlsplit

import anyio
import anyio.to_thread
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client
from mcp.shared.inbound import (
    encode_header_value,
    find_invalid_x_mcp_header,
    mcp_param_headers,
    x_mcp_header_map,
)
from mcp.shared.message import ClientMessageMetadata, SessionMessage
from mcp_types import jsonrpc_message_adapter

from .mcp import VERSION_KEY, encode, error_reply

_NAMED_BY = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}


def check_url(url: str) -> str:
    parts = urlsplit(url)
    local = parts.hostname in ("localhost", "127.0.0.1", "::1")
    if parts.scheme != "https" and not (parts.scheme == "http" and local):
        raise ValueError("The server's address must start with https:// (or be on this machine).")
    if not parts.hostname or "@" in parts.netloc:
        raise ValueError("The server's address is not a plain URL. Pass secrets with --header-env.")
    return url


def read_headers(pairs: list[str]) -> dict[str, str]:
    """Turn NAME=VARIABLE into a header, so secrets stay out of config files and `ps`."""
    headers = {}
    for pair in pairs:
        name, _, variable = pair.partition("=")
        if not name or not variable:
            raise ValueError("Use --header-env NAME=VARIABLE")
        if variable not in os.environ:
            raise ValueError(f"The environment variable {variable} is not set.")
        headers[name] = os.environ[variable]
    return headers


class _Headers:
    """The per-message headers that the 2026-07-28 version of MCP asks for."""

    def __init__(self) -> None:
        self._maps: dict[str, dict] = {}

    def learn(self, message: dict[str, Any]) -> None:
        result = message.get("result")
        tools = result.get("tools") if isinstance(result, dict) else None
        for tool in tools if isinstance(tools, list) else []:
            schema = tool.get("inputSchema")
            if isinstance(schema, dict) and find_invalid_x_mcp_header(schema) is None:
                self._maps[tool["name"]] = x_mcp_header_map(schema)

    def build(self, message: dict[str, Any]) -> dict[str, str] | None:
        params = message.get("params")
        params = params if isinstance(params, dict) else {}
        meta = params.get("_meta")
        version = meta.get(VERSION_KEY) if isinstance(meta, dict) else None
        if not isinstance(version, str):
            return None
        method = message.get("method", "")
        headers = {
            "mcp-protocol-version": encode_header_value(version),
            "mcp-method": encode_header_value(method),
        }
        name = params.get(_NAMED_BY.get(method, ""))
        if isinstance(name, str):
            headers["mcp-name"] = encode_header_value(name)
            if method == "tools/call":
                headers |= mcp_param_headers(self._maps.get(name, {}), params["arguments"])
        return headers


class _Filter(Protocol):
    @property
    def waiting(self) -> int: ...
    def from_client(self, line: bytes) -> tuple[list[dict], list[dict]]: ...
    def from_server(self, line: bytes) -> tuple[list[dict], list[dict]]: ...


async def _relay(filter_: _Filter, url: str, headers: dict[str, str]) -> None:
    known = _Headers()
    out = anyio.Lock()

    async def to_client(messages: list[dict]) -> None:
        for message in messages:
            known.learn(message)
            async with out:
                sys.stdout.buffer.write(encode(message))
                sys.stdout.buffer.flush()

    async with (
        create_mcp_http_client(headers=headers) as http,
        streamable_http_client(url, http_client=http) as (from_server, to_server),
        anyio.create_task_group() as group,
    ):

        async def send(messages: list[dict]) -> None:
            for message in messages:
                await to_server.send(
                    SessionMessage(
                        jsonrpc_message_adapter.validate_python(message),
                        ClientMessageMetadata(headers=known.build(message)),
                    )
                )

        async def read_server() -> None:
            async for item in from_server:
                if isinstance(item, SessionMessage):
                    line = item.message.model_dump_json(by_alias=True, exclude_unset=True)
                    client, server = filter_.from_server(line.encode())
                    await to_client(client)
                    await send(server)
                else:
                    print(f"gatekeeper: the server had a problem: {item}", file=sys.stderr)

        group.start_soon(read_server)
        while line := await anyio.to_thread.run_sync(
            sys.stdin.buffer.readline, abandon_on_cancel=True
        ):
            if line.strip():
                client, server = filter_.from_client(line)
                await to_client(client)
                try:
                    await send(server)
                except ValueError:  # the SDK found the message malformed
                    ids = [message["id"] for message in server if "id" in message]
                    await to_client([error_reply(i, -32600, "Invalid message.") for i in ids])
        # stdin closed: give answers that are still on their way a moment.
        with anyio.move_on_after(30):
            while filter_.waiting:
                await anyio.sleep(0.05)
        group.cancel_scope.cancel()


def run_remote(filter_: _Filter, url: str, headers: dict[str, str]) -> int:
    check_url(url)
    try:
        anyio.run(_relay, filter_, url, headers)
    except Exception as error:  # noqa: BLE001 - say what went wrong, then stop
        cause: BaseException = error
        while inner := getattr(cause, "exceptions", None):  # an ExceptionGroup
            cause = inner[0]
        print(f"gatekeeper: stopped after an error: {cause!r}", file=sys.stderr)
        return 1
    return 0


class _Everything:
    """No policy. Only used to list a server's tools for a draft."""

    def __init__(self) -> None:
        self.waiting = 0

    def from_client(self, line: bytes) -> tuple[list[dict], list[dict]]:
        message = json.loads(line)
        self.waiting += "id" in message
        return [], [message]

    def from_server(self, line: bytes) -> tuple[list[dict], list[dict]]:
        self.waiting -= 1
        return [json.loads(line)], []


if __name__ == "__main__":
    code = run_remote(_Everything(), sys.argv[1], read_headers(sys.argv[2:]))
    sys.stderr.flush()
    os._exit(code)
