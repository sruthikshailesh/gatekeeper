import pytest

from toolcall_gatekeeper.lint import lint
from toolcall_gatekeeper.policy import parse_policy


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        ("{v: {type: any}}", "not checked"),
        ("{to: {type: email, domains: ['*']}}", "any domain"),
        ("{to: {type: email, domains: ['*.com']}}", "top-level domain"),
        ("{to: {type: email, domains: [EDIT-ME.invalid]}}", "EDIT-ME"),
        ("{p: {type: path, under: [/]}}", "very wide"),
        ("{file_path: {type: string}}", "type path"),
        ("{webhook: {type: string}}", "type url"),
        ("{sql: {type: string}}", "run as code"),
        ("{u: {type: url, domains: [a.example], schemes: [http]}}", "http lets"),
    ],
)
def test_finds_wide_rules(args, expected):
    problems = lint(parse_policy(f"version: 1\ntools: {{t: {{args: {args}}}}}"))
    assert any(expected in problem for problem in problems), problems


def test_finds_risky_tools_and_methods():
    text = "version: 1\nmcp_methods: ['*']\ntools: {delete_file: {}}"
    assert len(lint(parse_policy(text))) == 2


def test_a_tight_policy_is_clean():
    text = """
version: 1
tools:
  send:
    args:
      to: {type: email_list, domains: [acme.example, "*.acme.example"]}
      link: {type: url, domains: [acme.example]}
      attachment: {type: path, under: [/srv/public]}
      body: {type: string}
"""
    assert lint(parse_policy(text)) == []
