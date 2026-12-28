"""The gate: check a call against the policy, log it, then issue a token."""

from __future__ import annotations

import copy
import functools
import inspect
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .audit import AuditLog
from .policy import Policy, Verdict
from .tokens import IssuedToken, TokenIssuer, hash_args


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
    """Without an issuer it only decides. With one, allowed calls get a token.

    approve: called as approve(tool, args) for tools marked `ask: true`. Only a
        return value of True lets the call through. Without it, they are denied.
    resolve_links: also follow symbolic links when checking paths. Use it when
        the tool runs on this machine.
    """

    def __init__(
        self,
        policy: Policy,
        issuer: TokenIssuer | None = None,
        audit: AuditLog | None = None,
        approve: Callable[[str, dict[str, Any]], bool] | None = None,
        resolve_links: bool = False,
    ) -> None:
        self.policy = policy
        self._issuer = issuer
        self._audit = audit
        self._approve = approve
        self._resolve_links = resolve_links
        self._recent: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def authorize(self, tool: Any, args: Any) -> Decision:
        """Decide on one call. An allowed call comes with a single-use token.

        The decision is logged before the token is returned. If the log cannot
        be written, this raises and no token leaves the gate.
        """
        try:
            verdict = self.policy.evaluate(tool, args, self._resolve_links)
        except RecursionError:
            verdict = Verdict(False, "wrong_type", "The arguments are nested too deeply.")
        if verdict.allowed and self._over_limit(tool):
            verdict = Verdict(False, "rate_limited", "This tool was called too often. Try later.")
        if verdict.allowed and self.policy.tools[tool].ask:
            if self._approve is None:
                verdict = Verdict(False, "needs_approval", "A person must approve this call.")
            elif self._approve(tool, copy.deepcopy(args)) is not True:
                verdict = Verdict(False, "not_approved", "A person did not approve this call.")
        token = self._issuer.issue(tool, args) if self._issuer and verdict.allowed else None
        self._log(tool, verdict, token, hash_args(args) if verdict.allowed else None)
        return Decision(
            verdict.allowed, verdict.rule, verdict.reason, token.value if token else None
        )

    def _over_limit(self, tool: str) -> bool:
        limit = self.policy.tools[tool].max_per_minute
        if limit is None:
            return False
        now = time.monotonic()
        with self._lock:
            recent = self._recent[tool]
            while recent and recent[0] <= now - 60:
                recent.popleft()
            if len(recent) >= limit:
                return True
            recent.append(now)
            return False

    def deny(self, tool: str, rule: str, reason: str) -> Decision:
        """Record a refusal that was decided outside the policy."""
        self._log(tool, Verdict(False, rule, reason), None, None)
        return Decision(False, rule, reason)

    def _log(
        self, tool: Any, verdict: Verdict, token: IssuedToken | None, args_hash: str | None
    ) -> None:
        if self._audit:
            self._audit.write(
                tool=str(tool)[:200],
                decision="ALLOW" if verdict.allowed else "DENY",
                rule=verdict.rule,
                token_issued=token is not None,
                token_id=token.id if token else None,
                args_sha256=args_hash,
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
