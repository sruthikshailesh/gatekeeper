"""The tool's own check. This is what makes a bypassed proxy harmless."""

from __future__ import annotations

from typing import Any

from .mcp import TOKEN_KEY
from .tokens import ReplayStore, TokenError, TokenVerifier

try:  # FastAPI reads this annotation to know what to pass in.
    from starlette.requests import Request
except ImportError:  # verify() works without a web framework.
    Request = Any  # type: ignore[misc,assignment]


class ToolGuard:
    """Put this inside a tool so it refuses any call without a valid token."""

    def __init__(
        self, tool: str, public_key: bytes | str, replay_store: ReplayStore | None = None
    ) -> None:
        self.tool = tool
        self._verifier = TokenVerifier(public_key, replay_store)

    def verify(self, token: str | None, args: dict[str, Any]) -> dict[str, Any]:
        """Return the token's claims, or raise TokenError."""
        return self._verifier.verify(token, self.tool, args)

    def verify_mcp(self, meta: Any, args: dict[str, Any]) -> dict[str, Any]:
        """The same check inside an MCP server, given the call's `_meta`."""
        return self.verify(meta.get(TOKEN_KEY) if isinstance(meta, dict) else None, args)

    async def __call__(self, request: Request) -> dict[str, Any]:
        """Check a FastAPI or Starlette request. Returns the verified arguments."""
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        try:
            args = await request.json()
        except ValueError:
            args = None
        if not isinstance(args, dict):
            raise TokenError("invalid_body", "The body must be a JSON object.")
        self.verify(token.strip() if scheme.lower() == "bearer" else None, args)
        return args
