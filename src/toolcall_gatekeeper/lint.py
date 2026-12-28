"""Look for policies that are valid but allow more than they should."""

from __future__ import annotations

import json
import re
from importlib.resources import files

from .policy import ArgRule, Policy

_RISKY_TOOL = re.compile(
    r"(^|_|-)(delete|remove|drop|exec|execute|shell|run|eval|sudo|kill)", re.IGNORECASE
)
_RISKY_TEXT = {
    "path": (re.compile(r"path|file|dir|folder", re.IGNORECASE), "path"),
    "url": (re.compile(r"url|uri|href|endpoint|webhook", re.IGNORECASE), "url"),
    "email": (re.compile(r"email|recipient|^(to|cc|bcc)$", re.IGNORECASE), "email"),
}
_RUNS_ANYTHING = {
    "awk",
    "bash",
    "bun",
    "cargo",
    "curl",
    "deno",
    "docker",
    "env",
    "find",
    "gh",
    "git",
    "go",
    "make",
    "node",
    "npm",
    "npx",
    "perl",
    "php",
    "pip",
    "pnpm",
    "python",
    "python3",
    "ruby",
    "sed",
    "sh",
    "ssh",
    "sudo",
    "tar",
    "uv",
    "wget",
    "xargs",
    "yarn",
    "zsh",
}
_COMMAND = re.compile(r"(^|_)(command|cmd|script|code|sql|query|expression)(_|$)", re.IGNORECASE)


def load_attacks() -> dict[str, list[str]]:
    data = json.loads(files(__package__).joinpath("attacks.json").read_text(encoding="utf-8"))
    return {kind: values for kind, values in data.items() if isinstance(values, list)}


def lint(policy: Policy) -> list[str]:
    """Return one line per concern. An empty list means nothing stood out."""
    problems = []
    for tool, rule in policy.tools.items():
        if _RISKY_TOOL.search(tool) and rule.max_per_minute is None:
            problems.append(
                f"{tool}: sounds destructive. Do you need it? If so, set max_per_minute"
            )
        for name, arg in rule.args.items():
            problems += [f"{tool}.{name}: {text}" for text in _lint_arg(name, arg)]
        if policy.working_folders is None and any(arg.allow for arg in rule.args.values()):
            problems.append(
                f"{tool}: set working_folders, or the agent can run these commands in any folder, "
                "including one it filled itself"
            )
    for method in policy.mcp_methods:
        if method in ("*", "sampling/*", "sampling/createMessage"):
            problems.append(f"mcp_methods: {method} lets the server send prompts to your model")
    return problems


def _lint_arg(name: str, arg: ArgRule) -> list[str]:
    found = []
    places = [*(arg.domains or []), *(arg.under or [])]
    if any("EDIT-ME" in place for place in places):
        found.append("replace EDIT-ME with a real value")
    if arg.type == "any":
        found.append("type any is not checked at all")
    if "*" in (arg.domains or []):
        found.append("any domain is allowed")
    if any(re.fullmatch(r"\*\.[^.]+", domain) for domain in arg.domains or []):
        found.append("a whole top-level domain is allowed")
    if any(
        re.fullmatch(r"/|/home/?|/Users/?|/etc.*|/root/?|[A-Za-z]:[\\/]", f)
        for f in arg.under or []
    ):
        found.append("this folder is very wide")
    if "http" in arg.schemes and arg.type == "url":
        found.append("http lets others on the network read and change the traffic")
    for entry in arg.allow or []:
        words = entry.split()
        if words[-1] == "*" and (len(words) == 2 or words[0] in _RUNS_ANYTHING):
            found.append(f'"{entry}" can do a lot more than it looks. List exact commands')
    if arg.type in ("string", "string_list") and arg.one_of is None and arg.pattern is None:
        for pattern, better in _RISKY_TEXT.values():
            if pattern.search(name):
                found.append(f"looks like a {better}, so type {better} would check it properly")
                break
        else:
            if _COMMAND.search(name):
                found.append("free text that may be run as code. Limit it with one_of or pattern")
    return found + _attack(arg)


def _attack(arg: ArgRule) -> list[str]:
    """Try the attack list against this rule. This should never find anything."""
    kind = arg.type.removesuffix("_list")
    places = [place for place in (arg.domains or arg.under or arg.allow or []) if place != "*"]
    if arg.domains and "*" in arg.domains:
        return []
    found = []
    for place in places:
        good = place.removeprefix("*.").removesuffix(" *").rstrip("/")
        for template in load_attacks().get(kind, []):
            value = template.replace("{good}", good)
            if arg.check([value] if arg.type.endswith("_list") else value) is None:
                found.append(f"lets an attack through: {value!r}. Please report this")
    return found
