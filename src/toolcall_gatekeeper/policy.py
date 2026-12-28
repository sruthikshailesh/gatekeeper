"""The policy engine: decides allow or deny in plain code.

Everything is denied unless the policy allows it. A tool, an argument or a
destination that the policy does not name is refused.
"""

from __future__ import annotations

import math
import ntpath
import os
import posixpath
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from . import command
from .tokens import is_plain_json

# Deliberately stricter than the RFCs: one plain address, no display names,
# comments, quoting or non-ASCII look-alikes.
_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)")
_HOST = re.compile(r"[A-Za-z0-9.\-]+")
_DRIVE = re.compile(r"[A-Za-z]:[\\/]")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")

DEFAULT_MAX_LENGTH = 10_000

# Which settings make sense for which argument type.
_SETTINGS = {
    "any": set(),
    "string": {"max_length", "one_of", "pattern"},
    "string_list": {"max_length", "one_of", "pattern", "max_items"},
    "integer": {"min", "max", "one_of"},
    "number": {"min", "max", "one_of"},
    "boolean": set(),
    "command": {"allow"},
    "email": {"domains"},
    "email_list": {"domains", "max_items"},
    "url": {"domains", "schemes"},
    "path": {"under"},
    "path_list": {"under", "max_items"},
}


class PolicyError(ValueError):
    """The policy file is missing, malformed or contradictory."""


@dataclass(frozen=True)
class Verdict:
    allowed: bool
    rule: str
    reason: str


def _posix_path(path: str) -> str | None:
    if not path.startswith("/") or "\\" in path or ".." in path.split("/"):
        return None
    return "/" + posixpath.normpath(path).lstrip("/")


def _windows_path(path: str) -> str | None:
    """Windows ignores case and quietly drops trailing dots and spaces."""
    parts = path[3:].replace("\\", "/").split("/")
    if any(part.endswith((".", " ")) or set(part) & set(':*?"<>|') for part in parts):
        return None
    return ntpath.normpath(path).replace("\\", "/").lower()


class ArgRule(BaseModel):
    """What one argument of a tool may contain."""

    model_config = ConfigDict(extra="forbid")

    type: Literal[
        "any",
        "string",
        "string_list",
        "integer",
        "number",
        "boolean",
        "command",
        "email",
        "email_list",
        "url",
        "path",
        "path_list",
    ]
    required: bool = True
    max_length: int | None = Field(default=None, ge=0)
    one_of: list[Any] | None = None
    pattern: str | None = None
    min: float | None = None
    max: float | None = None
    domains: list[str] | None = None
    max_items: int = Field(default=20, ge=1)
    schemes: list[str] = ["https"]
    under: list[str] | None = None
    allow: list[str] | None = None

    @model_validator(mode="after")
    def _settings_fit_type(self) -> ArgRule:
        extra = self.model_fields_set - {"type", "required"} - _SETTINGS[self.type]
        if extra:
            raise ValueError(f"{', '.join(sorted(extra))} cannot be used with type {self.type}")
        if self.type in ("email", "email_list", "url") and not self.domains:
            raise ValueError(f'type {self.type} needs "domains" (use ["*"] to allow any)')
        if self.type in ("path", "path_list"):
            if not self.under:
                raise ValueError(f'type {self.type} needs "under", the folders it may use')
            if any(not root.startswith("/") and not _DRIVE.match(root) for root in self.under):
                raise ValueError(
                    'every folder in "under" must be a full path, like /data or C:/data'
                )
        if self.type == "command":
            if not self.allow:
                raise ValueError('type command needs "allow", the commands it may run')
            for entry in self.allow:
                words = command.split_plain(entry.removesuffix(" *"))
                if not words or " ".join(words) != " ".join(entry.removesuffix(" *").split()):
                    raise ValueError(f"{entry!r} must be one plain command, without quotes")
        if self.pattern is not None:
            try:
                re.compile(self.pattern)
            except re.error as error:
                raise ValueError(f"pattern is not a valid regular expression: {error}") from error
        return self

    def check(self, value: Any, resolve_links: bool = False) -> tuple[str, str] | None:
        """Return (rule, reason) if the value breaks this rule, else None."""
        problem = getattr(self, f"_check_{self.type}")(value)
        if problem is None and resolve_links and self.under:
            for path in value if isinstance(value, list) else [value]:
                if not self._really_inside(path):
                    return "link_leaves_folder", "is a link that leads outside the allowed folders"
        return problem

    def _really_inside(self, path: str) -> bool:
        """The same question, after following every link on this machine."""
        target = os.path.normcase(os.path.realpath(path))
        for folder in self.under or []:
            root = os.path.normcase(os.path.realpath(folder))
            if target == root or target.startswith(root.rstrip(os.sep) + os.sep):
                return True
        return False

    def _check_any(self, value: Any) -> None:
        """No limits. The policy author chose this on purpose."""

    def _check_list(self, value: Any, check_item: Any) -> tuple[str, str] | None:
        if not isinstance(value, list):
            return "wrong_type", "must be a list"
        if len(value) > self.max_items:
            return "too_many_items", f"has more than {self.max_items} items"
        return next((problem for item in value if (problem := check_item(item))), None)

    def _check_string_list(self, value: Any) -> tuple[str, str] | None:
        return self._check_list(value, self._check_string)

    def _check_path_list(self, value: Any) -> tuple[str, str] | None:
        return self._check_list(value, self._check_path)

    def _check_string(self, value: Any) -> tuple[str, str] | None:
        if not isinstance(value, str):
            return "wrong_type", "must be text"
        if len(value) > (DEFAULT_MAX_LENGTH if self.max_length is None else self.max_length):
            return "too_long", "is too long"
        if self.one_of is not None and value not in self.one_of:
            return "value_not_in_allowlist", "is not one of the allowed values"
        if self.pattern is not None and not re.fullmatch(self.pattern, value):
            return "pattern_mismatch", "does not match the required pattern"
        return None

    def _check_integer(self, value: Any) -> tuple[str, str] | None:
        if isinstance(value, bool) or not isinstance(value, int):
            return "wrong_type", "must be a whole number"
        return self._check_range(value)

    def _check_number(self, value: Any) -> tuple[str, str] | None:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return "wrong_type", "must be a number"
        if isinstance(value, float) and not math.isfinite(value):
            return "wrong_type", "must be a finite number"
        return self._check_range(value)

    def _check_range(self, value: float) -> tuple[str, str] | None:
        if self.min is not None and value < self.min:
            return "out_of_range", f"is below the minimum of {self.min:g}"
        if self.max is not None and value > self.max:
            return "out_of_range", f"is above the maximum of {self.max:g}"
        if self.one_of is not None and value not in self.one_of:
            return "value_not_in_allowlist", "is not one of the allowed values"
        return None

    def _check_boolean(self, value: Any) -> tuple[str, str] | None:
        return None if isinstance(value, bool) else ("wrong_type", "must be true or false")

    def _check_command(self, value: Any) -> tuple[str, str] | None:
        if not isinstance(value, str) or len(value) > DEFAULT_MAX_LENGTH:
            return "wrong_type", "must be text of a normal length"
        found = command.matches(value, self.allow or [])
        if found is None:
            return "not_a_plain_command", (
                "must be one plain command, without pipes, variables, wildcards or redirects"
            )
        return None if found else ("command_not_in_allowlist", "is not an allowed command")

    def _check_email(self, value: Any) -> tuple[str, str] | None:
        match = _EMAIL.fullmatch(value) if isinstance(value, str) else None
        if not match:
            return "invalid_email", "is not a single plain email address"
        return self._check_domain(match.group(1))

    def _check_email_list(self, value: Any) -> tuple[str, str] | None:
        return self._check_list(value, self._check_email)

    def _check_url(self, value: Any) -> tuple[str, str] | None:
        # Backslashes, spaces and control characters are read differently by
        # different URL parsers, which is a classic way around an allowlist.
        if not isinstance(value, str) or _CONTROL.search(value) or "\\" in value or " " in value:
            return "invalid_url", "is not a plain URL"
        try:
            parts = urlsplit(value)
            host, port = parts.hostname, parts.port
        except ValueError:
            return "invalid_url", "is not a plain URL"
        if not host or "@" in parts.netloc or not _HOST.fullmatch(host):
            return "invalid_url", "is not a plain URL"
        if parts.scheme not in self.schemes:
            return "scheme_not_allowed", f"must use {' or '.join(self.schemes)}"
        if port is not None and port != {"http": 80, "https": 443}.get(parts.scheme):
            return "port_not_allowed", "uses a port that is not the default"
        return self._check_domain(host)

    def _check_path(self, value: Any) -> tuple[str, str] | None:
        if not isinstance(value, str) or _CONTROL.search(value):
            return "invalid_path", "is not a plain path"
        path = _windows_path(value) if _DRIVE.match(value) else _posix_path(value)
        if path is None:
            return "invalid_path", 'must be a full path without ".." or unusual parts'
        for folder in self.under or []:
            root = _windows_path(folder) if _DRIVE.match(folder) else _posix_path(folder)
            if root and (path == root or path.startswith(root.rstrip("/") + "/")):
                return None
        return "path_not_in_allowlist", "is outside the allowed folders"

    def _check_domain(self, domain: str) -> tuple[str, str] | None:
        domain = domain.lower()
        for allowed in self.domains or []:
            allowed = allowed.lower()
            if allowed == "*" or domain == allowed:
                return None
            if allowed.startswith("*.") and domain.endswith(allowed[1:]):
                return None
        return "domain_not_in_allowlist", f"uses {domain}, which is not an allowed domain"


class ToolRule(BaseModel):
    """One tool the agent may call."""

    model_config = ConfigDict(extra="forbid")

    url: str | None = None
    # What `gatekeeper draft` saw. If an MCP server later changes the tool's
    # description or arguments, the tool is switched off until you review it.
    fingerprint: str | None = None
    max_per_minute: int | None = Field(default=None, ge=1)
    # An allowed call still waits for a person to say yes.
    ask: bool = False
    args: dict[str, ArgRule] = {}


class Policy(BaseModel):
    """Every tool the agent may call. Anything not listed is denied."""

    model_config = ConfigDict(extra="forbid")

    version: Literal[1]
    tools: dict[str, ToolRule]
    # Extra MCP methods to let through, such as "resources/read" or "prompts/*".
    mcp_methods: list[str] = []
    # For `gatekeeper hook`: the folders the agent may run its own tools in.
    working_folders: list[str] | None = None

    @field_validator("working_folders")
    @classmethod
    def _folders_are_full_paths(cls, folders: list[str] | None) -> list[str] | None:
        if folders is not None:
            ArgRule(type="path", under=folders)
        return folders

    def check_folder(self, folder: Any) -> Verdict | None:
        """Return a refusal if the agent may not work in this folder."""
        if self.working_folders is None:
            return None
        if ArgRule(type="path", under=self.working_folders).check(folder, resolve_links=True):
            return Verdict(
                False, "folder_not_in_allowlist", "The agent may not run its tools in this folder."
            )
        return None

    def evaluate(self, tool: Any, args: Any, resolve_links: bool = False) -> Verdict:
        rule = self.tools.get(tool) if isinstance(tool, str) else None
        if rule is None:
            return Verdict(False, "tool_not_in_allowlist", "This tool is not in the policy.")
        if not isinstance(args, dict):
            return Verdict(False, "wrong_type", "The arguments must be an object.")
        if not is_plain_json(args):
            return Verdict(False, "wrong_type", "The arguments must be plain JSON.")
        for name in args:
            if name not in rule.args:
                return Verdict(False, "unexpected_argument", f"{name[:80]!r} is not in the policy.")
        for name, arg_rule in rule.args.items():
            if name not in args:
                if arg_rule.required:
                    return Verdict(False, "missing_argument", f"{name!r} is required.")
                continue
            if problem := arg_rule.check(args[name], resolve_links):
                return Verdict(False, problem[0], f"{name!r} {problem[1]}.")
        return Verdict(True, "allowed_by_policy", "Every argument is within the policy.")


class _StrictLoader(yaml.SafeLoader):
    """YAML normally lets a repeated key silently replace the first one."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict:
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            if key in seen:
                raise PolicyError(f"{key!r} appears twice (line {key_node.start_mark.line + 1})")
            seen.add(key)
        return super().construct_mapping(node, deep)


def parse_policy(text: str) -> Policy:
    try:
        return Policy.model_validate(yaml.load(text, Loader=_StrictLoader))
    except yaml.YAMLError as error:
        raise PolicyError(f"The policy is not valid YAML: {error}") from error
    except ValidationError as error:
        lines = [
            f"  {'.'.join(str(part) for part in item['loc']) or 'policy'}: {item['msg']}"
            for item in error.errors()
        ]
        raise PolicyError("The policy has problems:\n" + "\n".join(lines)) from error


def load_policy(path: str | Path) -> Policy:
    try:
        return parse_policy(Path(path).read_text(encoding="utf-8"))
    except OSError as error:
        raise PolicyError(f"Could not read {path}: {error.strerror}") from error
