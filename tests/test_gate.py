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


def test_a_person_decides():
    policy = parse_policy(
        "version: 1\ntools: {pay: {ask: true, args: {amount: {type: number, max: 10}}}}"
    )
    assert Gatekeeper(policy).authorize("pay", {"amount": 1}).rule == "needs_approval"
    asked = []

    def approve(tool, args):
        asked.append((tool, dict(args)))
        args["amount"] = 99  # a copy, so this changes nothing
        return answer

    gate = Gatekeeper(policy, approve=approve)
    args = {"amount": 1}
    for answer in (False, None, "yes", 1):
        assert gate.authorize("pay", args).rule == "not_approved"
    answer = True
    assert gate.authorize("pay", args).allowed and args == {"amount": 1}
    asked.clear()
    assert gate.authorize("pay", {"amount": 11}).rule == "out_of_range"
    assert asked == []  # nobody is asked about a call the policy forbids
