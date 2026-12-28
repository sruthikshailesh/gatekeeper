"""Gatekeeper: a zero-trust firewall for AI agents' tool calls."""

from .audit import AuditLog, verify_audit_log
from .gate import Decision, Gatekeeper, ToolDenied
from .guard import ToolGuard
from .policy import Policy, PolicyError, load_policy
from .scanner import scan
from .tokens import MemoryReplayStore, SQLiteReplayStore, TokenError, TokenIssuer, TokenVerifier

__version__ = "0.3.0"

__all__ = [
    "AuditLog",
    "Decision",
    "Gatekeeper",
    "MemoryReplayStore",
    "Policy",
    "PolicyError",
    "SQLiteReplayStore",
    "TokenError",
    "TokenIssuer",
    "TokenVerifier",
    "ToolDenied",
    "ToolGuard",
    "load_policy",
    "scan",
    "verify_audit_log",
]
