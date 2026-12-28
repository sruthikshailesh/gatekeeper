"""The gate: check a call against the policy, log it, then issue a token."""

from __future__ import annotations

import functools
import inspect
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .audit import AuditLog
from .policy import Policy
from .tokens import TokenIssuer, hash_args


class ToolDenied(PermissionError):
    """A protected function was called outside the policy."""

    def __init__(self, rule: str, reason: str) -> None:
        super().__init__(f"Blocked by Gatekeeper ({rule}): {reason}")
        self.rule = rule
        self.reason = reason


@dataclass(frozen=True)
class Decision:
    allowed: bool
    rule: str
    reason: str
    # Kept out of repr() so that logging a decision does not leak the token.
    token: str | None = field(default=None, repr=False)


class Gatekeeper:
    """Without an issuer it only decides. With one, allowed calls get a token."""

    def __init__(
        self, policy: Policy, issuer: TokenIssuer | None = None, audit: AuditLog | None = None
    ) -> None:
        self.policy = policy
        self._issuer = issuer
        self._audit = audit

    def authorize(self, tool: str, args: dict[str, Any]) -> Decision:
        """Decide on one call. An allowed call comes with a single-use token.

        The decision is logged before the token is returned. If the log cannot
        be written, this raises and no token leaves the gate.
        """
        verdict = self.policy.evaluate(tool, args)
        token = self._issuer.issue(tool, args) if self._issuer and verdict.allowed else None
        if self._audit:
            self._audit.write(
                tool=str(tool)[:200],
                decision="ALLOW" if verdict.allowed else "DENY",
                rule=verdict.rule,
                token_issued=token is not None,
                token_id=token.id if token else None,
                args_sha256=hash_args(args) if verdict.allowed else None,
            )
        return Decision(
            verdict.allowed, verdict.rule, verdict.reason, token.value if token else None
        )

    def protect(self, function: Callable) -> Callable:
        """Decorate a Python tool so it only runs when the policy allows the call.

        The policy looks it up by the function's name. The signature and docs are
        kept, so agent frameworks still read them. Calls outside the policy raise
        ToolDenied.
        """
        signature = inspect.signature(function)

        def check(args: tuple, kwargs: dict) -> None:
            bound = signature.bind(*args, **kwargs)
            bound.apply_defaults()
            values = dict(bound.arguments)
            for name, parameter in signature.parameters.items():
                if parameter.kind is parameter.VAR_KEYWORD:
                    values.update(values.pop(name, {}))
                elif parameter.kind is parameter.VAR_POSITIONAL and not values.get(name):
                    values.pop(name, None)
            # An optional argument left at None was not given.
            values = {
                name: value
                for name, value in values.items()
                if not (
                    value is None
                    and name in signature.parameters
                    and signature.parameters[name].default is None
                )
            }
            decision = self.authorize(function.__name__, values)
            if not decision.allowed:
                raise ToolDenied(decision.rule, decision.reason)

        if inspect.iscoroutinefunction(function):

            @functools.wraps(function)
            async def guarded(*args: Any, **kwargs: Any) -> Any:
                check(args, kwargs)
                return await function(*args, **kwargs)

        else:

            @functools.wraps(function)
            def guarded(*args: Any, **kwargs: Any) -> Any:
                check(args, kwargs)
                return function(*args, **kwargs)

        return guarded
