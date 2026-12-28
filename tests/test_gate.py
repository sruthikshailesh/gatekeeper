from toolcall_gatekeeper import Gatekeeper
from toolcall_gatekeeper import gate as gate_module
from toolcall_gatekeeper.policy import parse_policy


def test_call_limits(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(gate_module.time, "monotonic", lambda: now[0])
    policy = parse_policy(
        "version: 1\ntools: {a: {max_per_minute: 2, args: {n: {type: integer}}}, b: {}}"
    )
    gate = Gatekeeper(policy)
    assert not gate.authorize("a", {}).allowed  # a denied call does not count
    assert [gate.authorize("a", {"n": 1}).allowed for _ in range(3)] == [True, True, False]
    assert gate.authorize("a", {"n": 1}).rule == "rate_limited"
    assert gate.authorize("b", {}).allowed
    now[0] += 60
    assert gate.authorize("a", {"n": 1}).allowed


def test_deeply_nested_arguments_are_denied():
    value: list = []
    for _ in range(100_000):
        value = [value]
    policy = parse_policy("version: 1\ntools: {t: {args: {v: {type: any}}}}")
    assert not Gatekeeper(policy).authorize("t", {"v": value}).allowed
