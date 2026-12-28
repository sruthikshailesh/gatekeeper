"""Random input, checked against independent parsers instead of our own."""

import json
import ntpath
import posixpath
import shutil
import subprocess
from email.utils import parseaddr
from urllib.parse import urlsplit

import httpx
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from toolcall_gatekeeper import Gatekeeper
from toolcall_gatekeeper.command import split_plain
from toolcall_gatekeeper.lint import load_attacks
from toolcall_gatekeeper.mcp import McpFilter
from toolcall_gatekeeper.policy import ArgRule, parse_policy

GOOD = "acme.example"
EMAIL = ArgRule(type="email", domains=[GOOD])
URL = ArgRule(type="url", domains=[GOOD])
PATH = ArgRule(type="path", under=["/srv/public", "C:/data"])


COMMAND = ArgRule(type="command", allow=["git status"])


def pieces(*parts):
    """Text built from fragments that matter to parsers, mixed with anything."""
    return st.lists(st.sampled_from(parts) | st.text(max_size=3), max_size=8).map("".join)


@given(pieces("a", "@", GOOD, "evil.example", ",", "<", ">", '"', " ", "\n", "%", "."))
def test_an_accepted_email_really_goes_to_the_allowed_domain(value):
    if EMAIL.check(value) is None:
        assert parseaddr(value)[1] == value
        assert value.count("@") == 1 and value.lower().endswith("@" + GOOD)


@given(
    pieces(
        "https://",
        "http://",
        "/",
        GOOD,
        "evil.example",
        "@",
        ":",
        "443",
        "\\",
        "#",
        "?",
        "%2f",
        ".",
        "\t",
    )
)
def test_an_accepted_url_really_goes_to_the_allowed_domain(value):
    if URL.check(value) is None:
        assert urlsplit(value).hostname == GOOD
        assert httpx.URL(value).host == GOOD
        assert value.lower().startswith("https://" + GOOD)


@given(pieces("/", "..", ".", "/srv/public", "C:", "C:/data", "\\", "x", " ", "\x00", "~"))
def test_an_accepted_path_really_stays_in_its_folder(value):
    if PATH.check(value) is None:
        posix = posixpath.normpath(value)
        windows = ntpath.normcase(ntpath.normpath(value))
        assert (
            posix == "/srv/public"
            or posix.lstrip("/").startswith("srv/public/")
            or windows == "c:\\data"
            or windows.startswith("c:\\data\\")
        )


JSON = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats() | st.text(max_size=5)
    | st.sampled_from(["read", "other", "tools/call", "name", "/srv/a", "/etc/x"]),
    lambda inner: st.lists(inner, max_size=3)
    | st.dictionaries(
        st.sampled_from(["path", "name", "arguments", "_meta", "params"]) | st.text(max_size=3),
        inner,
        max_size=4,
    ),
    max_leaves=12,
)  # fmt: skip


@given(
    st.fixed_dictionaries(
        {}, optional={"id": JSON, "method": JSON | st.just("tools/call"), "params": JSON}
    )
)
def test_no_message_gets_a_forbidden_call_through(message):
    policy = parse_policy("version: 1\ntools: {read: {args: {path: {type: path, under: [/srv]}}}}")
    filter_ = McpFilter(Gatekeeper(policy))
    _, to_server = filter_.from_client(json.dumps(message).encode())
    for sent in to_server:
        if sent.get("method") == "tools/call":
            assert sent["params"]["name"] == "read"
            assert policy.evaluate("read", sent["params"]["arguments"]).allowed
        filter_.from_server(json.dumps({"id": sent.get("id"), "result": message}).encode())


def test_every_known_attack_is_refused():
    attacks = load_attacks()
    rules = {
        "email": (EMAIL, GOOD),
        "url": (URL, GOOD),
        "path": (PATH, "/srv/public"),
        "command": (COMMAND, "git status"),
    }
    assert set(attacks) == set(rules)
    for kind, (rule, good) in rules.items():
        for template in attacks[kind]:
            value = template.replace("{good}", good)
            assert rule.check(value) is not None, value
    for template in attacks["path"]:
        value = template.replace("{good}", "C:/data")
        assert PATH.check(value) is not None, value


@pytest.mark.parametrize("shell", ["bash", "dash", "zsh"])
@settings(max_examples=400, deadline=None)
@given(
    text=st.lists(
        st.sampled_from(
            [*"'\" \t\n;&|<>$`(){}*?[]!~#=:^%@-\\", "a", "echo", "$(x)", "--f=", "HEAD", "~root"]
        )
        | st.text(st.characters(exclude_categories=["Cs"], exclude_characters="\x00"), max_size=2),
        max_size=10,
    ).map("".join)
)
def test_a_real_shell_sees_the_same_words(shell, text):
    """`printf` prints the words the shell found. They must be the ones we checked."""
    path = shutil.which(shell)
    if not path:
        pytest.skip(f"{shell} is not installed")
    words = split_plain(text)
    if words:
        options = ["-f"] if shell == "zsh" else []
        run = subprocess.run(
            [path, *options, "-c", f"printf '%s\\0' {text}"], capture_output=True, check=False
        )
        assert run.stdout == b"".join(word.encode() + b"\0" for word in words), run.stderr
