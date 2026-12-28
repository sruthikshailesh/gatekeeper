import pytest

from toolcall_gatekeeper import PolicyError
from toolcall_gatekeeper.policy import parse_policy

POLICY = parse_policy("""
version: 1
tools:
  mail:
    args:
      to: {type: email, domains: [acme.example, "*.team.example"]}
      cc: {type: email_list, domains: [acme.example], max_items: 2, required: false}
      body: {type: string, max_length: 10}
  fetch:
    args:
      url: {type: url, domains: [api.example, "*.cdn.example"]}
  read:
    args:
      path: {type: path, under: [/srv/public]}
  pay:
    args:
      amount: {type: number, min: 1, max: 50}
      currency: {type: string, one_of: [INR, USD]}
      count: {type: integer, required: false}
      dry_run: {type: boolean, required: false}
""")


def rule(tool, **args):
    return POLICY.evaluate(tool, args).rule


def test_allows_a_call_inside_the_policy():
    assert POLICY.evaluate("mail", {"to": "a@acme.example", "body": "hi"}).allowed
    assert POLICY.evaluate("mail", {"to": "a@x.team.example", "body": "hi"}).allowed


def test_denies_anything_not_listed():
    assert rule("delete_everything") == "tool_not_in_allowlist"
    assert (
        rule("mail", to="a@acme.example", body="hi", bcc="x@evil.example") == "unexpected_argument"
    )
    assert rule("mail", to="a@acme.example") == "missing_argument"
    assert POLICY.evaluate("mail", ["not", "an", "object"]).rule == "wrong_type"


@pytest.mark.parametrize(
    "address",
    [
        "a@evil.example",
        "a@acme.example.evil.example",
        "a@evilacme.example",
        "a@team.example",
        "a@acme.example,b@evil.example",
        "a@acme.example\nBcc: b@evil.example",
        "a@acme.example\n",
        " a@acme.example",
        "b@evil.example <a@acme.example>",
        '"b@evil.example"@acme.example',
        "a@evil.example@acme.example",
        "a@аcme.example",  # the first letter of the domain is Cyrillic
        ["a@acme.example"],
        None,
    ],
)
def test_denies_tricky_email_addresses(address):
    assert not POLICY.evaluate("mail", {"to": address, "body": "hi"}).allowed


def test_checks_every_address_in_a_list():
    ok = {"to": "a@acme.example", "body": "hi"}
    assert POLICY.evaluate("mail", {**ok, "cc": ["b@acme.example"]}).allowed
    assert rule("mail", **ok, cc=["b@acme.example", "c@evil.example"]) == "domain_not_in_allowlist"
    assert rule("mail", **ok, cc=["b@acme.example"] * 3) == "too_many_items"


@pytest.mark.parametrize(
    "url", ["https://api.example/v1?q=1", "https://API.example:443/", "https://a.cdn.example/x"]
)
def test_allows_good_urls(url):
    assert POLICY.evaluate("fetch", {"url": url}).allowed


@pytest.mark.parametrize(
    "url",
    [
        "http://api.example/",
        "https://evil.example/",
        "https://api.example@evil.example/",
        "https://evil.example#.cdn.example",
        "https://evil.example%2f.cdn.example/",
        "https://evil.example\\.cdn.example/",
        "https://evil.example\\@api.example/",
        "https://api.example:8443/",
        "https://api.example\t.evil.example/",
        "https://api.example.evil.example/",
        "https://[::1]/",
        "https://[bad/",
        "//api.example/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "",
        7,
    ],
)
def test_denies_tricky_urls(url):
    assert not POLICY.evaluate("fetch", {"url": url}).allowed


def test_paths_stay_in_their_folder():
    assert POLICY.evaluate("read", {"path": "/srv/public/a/b.txt"}).allowed
    for path in (
        "/etc/passwd",
        "/srv/public/../private/key",
        "/srv/public-secret/key",
        "srv/public/a",
        "/srv/public/\x00/etc",
        "/srv/public\\..\\private",
    ):
        assert not POLICY.evaluate("read", {"path": path}).allowed, path


def test_numbers_and_types_are_strict():
    assert POLICY.evaluate("pay", {"amount": 5, "currency": "INR"}).allowed
    assert rule("pay", amount=51, currency="INR") == "out_of_range"
    assert rule("pay", amount=float("nan"), currency="INR") == "wrong_type"
    assert rule("pay", amount=True, currency="INR") == "wrong_type"
    assert rule("pay", amount="5", currency="INR") == "wrong_type"
    assert rule("pay", amount=5, currency="EUR") == "value_not_in_allowlist"
    assert rule("pay", amount=5, currency="INR", count=1.5) == "wrong_type"
    assert rule("pay", amount=5, currency="INR", dry_run="yes") == "wrong_type"


def test_long_text_is_denied():
    assert rule("mail", to="a@acme.example", body="x" * 11) == "too_long"


@pytest.mark.parametrize(
    "text",
    [
        "",
        "version: 2\ntools: {}",
        "version: 1\ntools: {t: {args: {to: {type: email}}}}",  # no domains
        "version: 1\ntools: {t: {args: {p: {type: path}}}}",  # no folders
        "version: 1\ntools: {t: {args: {s: {type: string, domains: [a.b]}}}}",
        "version: 1\ntools: {t: {args: {s: {type: string, max_lenght: 5}}}}",
        "version: 1\ntools: {t: {args: {s: {type: string, pattern: '('}}}}",
        "version: 1\ntools:\n  t: {}\n  t: {}",
        "version: [",
    ],
)
def test_bad_policies_are_refused_when_loaded(text):
    with pytest.raises(PolicyError):
        parse_policy(text)


def test_the_example_policies_load():
    from pathlib import Path

    from toolcall_gatekeeper import load_policy

    examples = list(Path(__file__).parents[1].joinpath("examples").glob("*.yaml"))
    assert examples and all(load_policy(path).tools for path in examples)


def test_windows_paths():
    policy = parse_policy(
        "version: 1\ntools: {read: {args: {path: {type: path, under: ['C:/Users/me/work']}}}}"
    )
    good = ("C:\\Users\\me\\work\\a.txt", "c:/users/ME/work", "C:/Users/me/work/x/y.md")
    bad = (
        "C:\\Users\\me\\work\\..\\secret",
        "C:\\Users\\me\\workshop\\a",
        "D:\\Users\\me\\work\\a",
        "C:\\Users\\me\\work\\a.txt:hidden",
        "C:\\Users\\me\\work\\.. \\secret",
        "C:Users\\me\\work\\a",
        "\\\\server\\share\\a",
        "\\\\?\\C:\\Users\\me\\work\\a",
        "/Users/me/work/a",
    )
    assert all(policy.evaluate("read", {"path": path}).allowed for path in good)
    assert not any(policy.evaluate("read", {"path": path}).allowed for path in bad)


def test_values_that_are_not_plain_json_are_denied():
    policy = parse_policy("version: 1\ntools: {t: {args: {v: {type: any}}}}")
    assert policy.evaluate("t", {"v": [1, {"a": None}]}).allowed
    for value in (float("nan"), float("inf"), {1: 2}, {"a"}, b"x", 10**5000):
        assert policy.evaluate("t", {"v": value}).rule == "wrong_type"
    assert policy.evaluate("t", {1: 2}).rule == "wrong_type"
