"""The HTTP proxy. The agent calls this instead of calling tools directly."""

from __future__ import annotations

import hmac
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from .gate import Gatekeeper
from .scanner import scan
from .tokens import is_plain_json

MAX_BODY_BYTES = 1_000_000


def _error(status: int, rule: str, reason: str) -> JSONResponse:
    return JSONResponse({"decision": "DENY", "rule": rule, "reason": reason}, status)


async def _read_args(request: Request) -> Any:
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY_BYTES:
            raise ValueError("The body is too large.")
    return json.loads(body)


def create_app(
    gate: Gatekeeper,
    api_key: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    timeout_seconds: float = 30,
) -> FastAPI:
    """Build the proxy. The agent never sees the tokens it sends to tools."""
    # Redirects stay off (httpx's default), so a tool cannot bounce the token to
    # another address. trust_env=False ignores proxy variables.
    client = httpx.AsyncClient(transport=transport, timeout=timeout_seconds, trust_env=False)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        await client.aclose()

    app = FastAPI(
        title="Gatekeeper", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan
    )

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/tools/{tool}")
    async def call_tool(tool: str, request: Request) -> JSONResponse:
        if api_key is not None:
            sent = request.headers.get("authorization", "")
            if not hmac.compare_digest(sent.encode(), f"Bearer {api_key}".encode()):
                return _error(401, "invalid_api_key", "Send the proxy's API key.")
        try:
            args = await _read_args(request)
        except (ValueError, RecursionError):
            return _error(400, "invalid_body", "The body must be a JSON object under 1 MB.")

        decision = await run_in_threadpool(gate.authorize, tool, args)
        if not decision.allowed:
            return _error(403, decision.rule, decision.reason)

        url = gate.policy.tools[tool].url
        if not url:
            return _error(501, "no_tool_url", "The policy has no url for this tool.")
        try:
            reply = await client.post(
                url, json=args, headers={"Authorization": f"Bearer {decision.token}"}
            )
        except httpx.HTTPError:
            return JSONResponse({"decision": "ALLOW", "error": "tool_unreachable"}, status_code=502)
        try:
            result = reply.json()
            plain = is_plain_json(result)
        except (ValueError, RecursionError):
            plain = False
        if not plain:
            result = reply.text
        flags = [finding.__dict__ for finding in await run_in_threadpool(_scan_result, result)]
        return JSONResponse(
            {
                "decision": "ALLOW",
                "tool_status": reply.status_code,
                "result": result,
                "flags": flags,
            },
            status_code=200 if reply.is_success else 502,
        )

    return app


def _scan_result(result: Any) -> list:
    return scan(result if isinstance(result, str) else json.dumps(result, ensure_ascii=False))
