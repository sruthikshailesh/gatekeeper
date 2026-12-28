import json
import os
import subprocess
import sys

import pytest

from toolcall_gatekeeper import Gatekeeper, PolicyError
from toolcall_gatekeeper.hook import check_event
from toolcall_gatekeeper.lint import lint
from toolcall_gatekeeper.policy import parse_policy

POLICY = """
version: 1
tools:
  Bash: {args: {command: {type: command, allow: [git status, "git log *"]}}}
  Write: {ask: true, args: {file_path: {type: path, under: [/srv]}}}
"""


def event(tool, **arguments):
    return json.dumps(
        {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": arguments}
    ).encode()


def check(data, **options):
    return check_event(Gatekeeper(parse_policy(POLICY)), data, **options)


def test_commands():
    for command in ("git status", " git  status ", "'git' \"status\"", "git log -3 'a; b'"):
        assert check(event("Bash", command=command)) == (0, "", "")
    for command in ("git", "git status -s", "git push", "rm -rf /", "git status; id", 7, None):
        code, out, err = check(event("Bash", command=command))
        assert (code, out) == (2, "") and "Blocked by Gatekeeper" in err


def test_anything_unexpected_is_blocked():
    for data in (b"", b"{", b"[]", b"{}", event("Other"), event("Bash"), b'{"tool_name":"Bash"}'):
        assert check(data)[0] == 2
    after = event("Bash", command="git status").replace(b"PreToolUse", b"PostToolUse")
    assert check(after)[0] == 2


def test_asking_a_person():
    write = event("Write", file_path="/srv/a")
    assert check(write)[0] == 2  # blocked, unless the agent is known to support asking
    code, out, _ = check(write, can_ask=True)
    assert code == 0
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert check(event("Write", file_path="/etc/a"), can_ask=True)[0] == 2


def test_call_limits_are_refused_instead_of_ignored():
    policy = parse_policy("version: 1\ntools: {Bash: {max_per_minute: 1}}")
    with pytest.raises(PolicyError):
        check_event(Gatekeeper(policy), event("Bash"))


def run_hook(policy, data):
    command = [sys.executable, "-m", "toolcall_gatekeeper.cli", "hook", "--policy", str(policy)]
    return subprocess.run(command, input=data, capture_output=True, check=False).returncode


def test_every_failure_of_the_command_blocks(tmp_path):
    policy = tmp_path / "policy.yaml"
    status = event("Bash", command="git status")
    assert run_hook(policy, status) == 2  # no such file
    policy.write_text("tools: [")
    assert run_hook(policy, status) == 2
    policy.write_text(POLICY)
    assert run_hook(policy, status) == 0


@pytest.mark.skipif(os.name != "posix", reason="making links needs extra rights on Windows")
def test_links_cannot_lead_out_of_a_folder(tmp_path):
    (tmp_path / "work").mkdir()
    (tmp_path / "secret").write_text("x")
    (tmp_path / "work/link").symlink_to(tmp_path / "secret")
    (tmp_path / "alias").symlink_to(tmp_path / "work")
    policy = parse_policy(f"""
version: 1
tools:
  Read: {{args: {{path: {{type: path_list, under: ["{tmp_path}/work", "{tmp_path}/alias"]}}}}}}
""")
    link, new = str(tmp_path / "work/link"), str(tmp_path / "work/new")
    alias = str(tmp_path / "alias/new")
    assert Gatekeeper(policy).authorize("Read", {"path": [link]}).allowed
    strict = Gatekeeper(policy, resolve_links=True)
    assert strict.authorize("Read", {"path": [new, alias]}).allowed  # a linked root is fine
    assert strict.authorize("Read", {"path": [new, link]}).rule == "link_leaves_folder"


def test_the_agent_must_stay_in_its_folder(tmp_path):
    (tmp_path / "work").mkdir()
    folder = json.dumps(str(tmp_path / "work"))
    policy = parse_policy(f"working_folders: [{folder}]\n{POLICY}")
    status = json.loads(event("Bash", command="git status"))
    for cwd, code in ((tmp_path / "work", 0), (tmp_path, 2), (tmp_path / "work/..", 2), (None, 2)):
        status["cwd"] = str(cwd) if cwd else None
        result = check_event(Gatekeeper(policy), json.dumps(status).encode())
        assert result[0] == code, cwd
    with pytest.raises(PolicyError):
        parse_policy(f"working_folders: [relative]\n{POLICY}")


def test_command_policies_are_checked_when_loaded():
    for allow in ("[]", "['*']", "['git status; id']", "['git  \"a b\"']", "['a * b']"):
        with pytest.raises(PolicyError):
            parse_policy(
                f"version: 1\ntools: {{t: {{args: {{c: {{type: command, allow: {allow}}}}}}}}}"
            )
    wide = "version: 1\ntools: {t: {args: {c: {type: command, allow: ['git *', 'find . *']}}}}"
    assert len(lint(parse_policy(wide))) == 3
