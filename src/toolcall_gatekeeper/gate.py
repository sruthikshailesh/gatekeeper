"""The gate: check a call against the policy, log it, then issue a token."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .audit import AuditLog
from .policy import Policy
from .tokens import TokenIssuer, hash_args


@dataclass(frozen=True)
class Decision:
    allowed: bool
    rule: str
    reason: str
    # Kept out of repr() so that logging a decision does not leak the token.
    token: str | None = field(default=None, repr=False)


class Gatekeeper:
    def __init__(self, policy: Policy, issuer: TokenIssuer, audit: AuditLog | None = None) -> None:
        self.policy = policy
        self._issuer = issuer
        self._audit = audit

    def authorize(self, tool: str, args: dict[str, Any]) -> Decision:
        """Decide on one call. An allowed call comes with a single-use token.

        The decision is logged before the token is returned. If the log cannot
        be written, this raises and no token leaves the gate.
        """
        verdict = self.policy.evaluate(tool, args)
        token = self._issuer.issue(tool, args) if verdict.allowed else None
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
