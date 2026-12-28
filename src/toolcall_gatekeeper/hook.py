"""Check a coding agent's own tools, such as its shell, before they run.

Codex and Claude Code can both run a command before each tool call, with the
call as JSON on stdin. Exit code 2 blocks the call and shows stderr to the
model. No output and exit code 0 means "no objection": the agent's own
permission rules still apply, so this can only ever make things stricter.
"""

from __future__ import annotations

import json
from typing import Any

from .gate import Gatekeeper
from .mcp import parse
from .policy import PolicyError

ALLOW, BLOCK = 0, 2


def check_event(gate: Gatekeeper, text: bytes, can_ask: bool = False) -> tuple[int, str, str]:
    """Return (exit code, stdout, stderr) for one hook event."""
    if limited := [name for name, rule in gate.policy.tools.items() if rule.max_per_minute]:
        raise PolicyError(
            f"max_per_minute ({limited[0]}) cannot work in a hook, "
            "because each call starts a new process"
        )
    event: dict[str, Any] | None = parse(text)
    if event is None or event.get("hook_event_name") != "PreToolUse":
        return BLOCK, "", "Blocked by Gatekeeper: this is not a PreToolUse event."
    if refusal := gate.policy.check_folder(event.get("cwd")):
        decision = gate.deny(str(event.get("tool_name")), refusal.rule, refusal.reason)
    else:
        decision = gate.authorize(event.get("tool_name"), event.get("tool_input"))
    if decision.allowed:
        return ALLOW, "", ""
    if decision.rule == "needs_approval" and can_ask:
        answer = {
            "hookEventName": "PreToolUse",
            "permissionDecision": "ask",
            "permissionDecisionReason": "Your Gatekeeper policy wants a person to approve this.",
        }
        return ALLOW, json.dumps({"hookSpecificOutput": answer}), ""
    return BLOCK, "", f"Blocked by Gatekeeper ({decision.rule}): {decision.reason}"
