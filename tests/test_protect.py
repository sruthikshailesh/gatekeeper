import asyncio
import inspect

import pytest

from toolcall_gatekeeper import Gatekeeper, ToolDenied
from toolcall_gatekeeper.policy import parse_policy

gate = Gatekeeper(
    parse_policy("""
version: 1
tools:
  send:
    args:
      to: {type: email, domains: [acme.example]}
      cc: {type: email, domains: [acme.example], required: false}
  wait: {args: {seconds: {type: number, max: 1}}}
  loose: {args: {a: {type: integer}}}
""")
)
sent = []


@gate.protect
def send(to: str, cc: str | None = None) -> str:
    """Send an email."""
    sent.append(to)
    return "sent"


@gate.protect
async def wait(seconds: float) -> str:
    return "done"


@gate.protect
def loose(a, *rest, **extra):
    return "ran"


def test_calls_are_checked_however_they_are_written():
    assert send("a@acme.example") == send(to="a@acme.example", cc=None) == "sent"
    before = len(sent)
    for args, kwargs in (
        (("x@evil.example",), {}),
        ((), {"to": "a@acme.example", "cc": "x@evil.example"}),
    ):
        with pytest.raises(ToolDenied):
            send(*args, **kwargs)
    assert len(sent) == before


def test_async_functions_and_extra_arguments():
    assert asyncio.run(wait(0.5)) == "done"
    with pytest.raises(ToolDenied):
        asyncio.run(wait(5))
    assert loose(1) == "ran"
    for args, kwargs in (((1, 2), {}), ((1,), {"b": 2})):
        with pytest.raises(ToolDenied):
            loose(*args, **kwargs)


def test_frameworks_still_see_the_original_function():
    assert send.__doc__ == "Send an email."
    assert list(inspect.signature(send).parameters) == ["to", "cc"]
