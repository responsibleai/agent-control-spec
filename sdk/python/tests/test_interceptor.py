# Copyright (c) Microsoft. All rights reserved.

"""Wrapper contract: manifest-bound evaluation surfaces as Agent Hooks 0.8
verdicts; engine failures fail closed; boundary errors raise."""

import pathlib

import pytest
from agent_control_spec import AcsInterceptor, ActivatedPolicy, Decision, HookResponse

from ._v08_helpers import (
    v08_input,
    v08_output,
    v08_post_tool_call,
    v08_pre_tool_call,
)

MANIFEST = str(pathlib.Path(__file__).parent / "fixtures" / "manifest.yaml")


def test_allow_policy_permits_input():
    acs = AcsInterceptor(MANIFEST)
    verdict = acs.intercept(v08_input("hello"))
    assert verdict.decision is Decision.ALLOW
    assert verdict.to_response_wire() == {"verdict": {"decision": "allow"}}


def test_deny_policy_blocks_tool_call_with_reason():
    acs = AcsInterceptor(MANIFEST)
    verdict = acs.intercept(
        v08_pre_tool_call(call_id="t1", name="search", args={"q": "x"})
    )
    assert verdict.decision is Decision.DENY
    assert verdict.reason == "blocked_by_policy"
    assert verdict.approval is None


def test_approval_carrying_deny_is_liftable():
    acs = AcsInterceptor(MANIFEST)
    verdict = acs.intercept(v08_output("final answer"))
    assert verdict.decision is Decision.DENY
    assert verdict.reason == "requires_human"
    assert verdict.approval == {}


def test_engine_failure_fails_closed_as_runtime_error_deny():
    acs = AcsInterceptor(MANIFEST)
    verdict = acs.intercept(
        v08_post_tool_call(call_id="t1", name="search", args={"q": "x"}, value="r")
    )
    assert verdict.decision is Decision.DENY
    assert verdict.reason is not None and verdict.reason.startswith("runtime_error:")


def test_unreadable_manifest_is_construction_error():
    # The native manifest loader maps load failures to ValueError
    # (PyValueError in the binding).
    with pytest.raises(ValueError):
        AcsInterceptor("/nonexistent/manifest.yaml")


def test_v08_transform_projects_whole_member_and_rejects_inexact_numbers(tmp_path):
    manifest = tmp_path / "transform.yaml"
    manifest.write_text(
        """
agent_control_specification_version: "0.4.0-alpha.1"
policies:
  cap:
    type: test
    verdict:
      decision: transform
      transform:
        path: "$target.amount"
        value: 100
intervention_points:
  pre_tool_call:
    policy_target: "$.tool_call.args"
    policy:
      id: cap
""",
        encoding="utf-8",
    )
    acs = AcsInterceptor(str(manifest))
    verdict = acs.intercept(
        v08_pre_tool_call(
            call_id="c1",
            name="issue_refund",
            args={"order_id": "A-1003", "amount": 150},
        )
    )
    assert verdict.decision is Decision.TRANSFORM
    assert verdict.transform == {"args": {"order_id": "A-1003", "amount": 100}}
    response = HookResponse.from_wire(verdict.to_response_wire())
    assert response.verdict == verdict

    # Inexact 0.8 JSON numbers fail closed before dispatch.
    inexact = v08_pre_tool_call(
        call_id="c2",
        name="issue_refund",
        args={"order_id": "A-1003", "amount": 2**64},
    )
    denied = acs.intercept(inexact)
    assert denied.decision is Decision.DENY
    assert denied.reason == "runtime_error:request_invalid"


def test_trusted_agent_id_strips_untrusted_request_identity():
    seen: list[object] = []

    def inspect_policy(invocation):
        seen.append(invocation["input"]["snapshot"].get("agent"))
        return {"decision": "allow"}

    manifest = """
agent_control_specification_version: "0.4.0-alpha.1"
policies:
  gate:
    type: custom
    adapter: host
intervention_points:
  input:
    policy_target: "$.input"
    policy:
      id: gate
"""
    with pytest.raises(ValueError, match="agent_id"):
        ActivatedPolicy.from_memory(manifest, {}, agent_id="   ")

    policy = ActivatedPolicy.from_memory(
        manifest, {}, policy_dispatcher=inspect_policy, agent_id="trusted-agent"
    )
    spoofed = v08_input("hello")
    spoofed["agent"] = {"id": "spoofed", "role": "admin"}
    spoofed["envelope"] = {"agent": {"id": "spoofed-env"}}
    verdict = policy.evaluate("input", spoofed)
    assert verdict.decision is Decision.ALLOW
    assert seen == [{"id": "trusted-agent"}]

    # Without agent_id, untrusted request agent is still stripped.
    unconfigured = ActivatedPolicy.from_memory(
        manifest, {}, policy_dispatcher=inspect_policy
    )
    assert unconfigured.evaluate("input", spoofed).decision is Decision.ALLOW
    assert seen[-1] is None


def test_hook_verdict_replace_resets_raw_json_and_validates_strictly():
    import dataclasses

    from agent_control_spec import HookVerdict
    from agent_control_spec.authoring import validate_transform_path

    native_allow = HookVerdict.from_response_json('{"verdict":{"decision":"allow"}}')
    overridden = dataclasses.replace(
        native_allow, decision=Decision.DENY, reason="override"
    )
    assert overridden.to_wire_json() == '{"decision": "deny", "reason": "override"}'

    with pytest.raises(ValueError):
        HookVerdict.from_response_json('{"verdict":{"decision":"allow","a":NaN}}')
    with pytest.raises(ValueError):
        HookVerdict.from_response_json(
            '{"verdict":{"decision":"allow","decision":"deny"}}'
        )
    with pytest.raises(ValueError):
        HookVerdict(decision=Decision.DENY, reason=None)

    validate_transform_path("$target.content")
    validate_transform_path("$target[0].content")
    with pytest.raises(ValueError):
        validate_transform_path("$snapshot.messages")


def test_result_labels_roundtrip_and_invalid_spec_or_schema_fails_closed():
    from agent_control_spec import HookResponse, HookVerdict, StreamSession

    dispatched = 0

    def label_policy(_invocation):
        nonlocal dispatched
        dispatched += 1
        return {
            "decision": "allow",
            "result_labels": ["pii", "internal"],
        }

    manifest = """
agent_control_specification_version: "0.4.0-alpha.1"
policies:
  ifc:
    type: custom
    adapter: host
intervention_points:
  post_tool_call:
    policy_target: "$.tool_result"
    policy:
      id: ifc
  pre_model_call:
    policy_target: "$.messages"
    policy:
      id: ifc
"""
    policy = ActivatedPolicy.from_memory(manifest, {}, policy_dispatcher=label_policy)
    verdict = policy.evaluate(
        "post_tool_call",
        {
            "spec": "agent-hooks/0.8",
            "timestamp": "2026-01-01T00:00:00Z",
            "interception_point": "post_tool_call",
            "tool_call": {"id": "c1", "name": "read_db", "args": {}},
            "tool_result": {"value": "ssn=123", "is_error": False},
        },
    )
    assert dispatched == 1
    assert verdict.decision is Decision.ALLOW
    assert verdict.result_labels == ("pii", "internal")
    assert verdict.to_wire()["result_labels"] == ["pii", "internal"]
    assert HookVerdict.from_json(verdict.to_wire_json()).result_labels == (
        "pii",
        "internal",
    )

    # Legacy 0.1 spec and schema-invalid 0.8 requests fail closed before dispatch.
    for bad_point, bad_req in [
        (
            "post_tool_call",
            {
                "spec": "agent-hooks/0.1",
                "timestamp": "2026-01-01T00:00:00Z",
                "interception_point": "post_tool_call",
                "tool_call": {"id": "c1", "name": "read_db", "args": {}},
                "tool_result": {"value": "x", "is_error": False},
            },
        ),
        (
            "pre_model_call",
            {
                "spec": "agent-hooks/0.8",
                "timestamp": "2026-01-01T00:00:00Z",
                "interception_point": "pre_model_call",
                "model": "string-not-object",
                "messages": [{"role": "user", "content": "hi"}],
            },
        ),
    ]:
        denied = policy.evaluate(bad_point, bad_req)
        assert denied.decision is Decision.DENY
        assert denied.reason == "runtime_error:request_invalid"
    assert dispatched == 1

    # Valid extensions and unknown top-level response fields are tolerated per §4.5.
    response = HookResponse.from_json(
        '{"verdict":{"decision":"allow","result_labels":["pii"]},"extensions":{"acme":{"trace":1}},"future_field":true}'
    )
    assert response.verdict.result_labels == ("pii",)
    assert response.extensions == {"acme": {"trace": 1}}
    # 64-bit integer IDs preserved verbatim in native transforms must not raise.
    big_id = 1 << 60
    big_verdict = HookVerdict.from_response_json(
        f'{{"verdict":{{"decision":"transform","transform":{{"args":{{"customer_id":{big_id},"amount":100}}}}}}}}'
    )
    assert big_verdict.decision is Decision.TRANSFORM
    assert big_verdict.transform is not None
    assert big_verdict.transform["args"]["customer_id"] == big_id

    with pytest.raises(ValueError):
        HookVerdict.from_response_json(
            '{"verdict":{"decision":"allow"},"extensions":{"BadKey":{}}}'
        )
    with pytest.raises(ValueError):
        HookResponse.from_json(
            '{"verdict":{"decision":"transform","transform":{"args":{"x":1.0000000000000000001}}},"extensions":{"acme":{"trace":1}}}'
        )
    with pytest.raises(ValueError):
        HookResponse.from_wire(
            {"verdict": {"decision": "allow"}, "extensions": {"acme": {"n": 2**53}}}
        )
    with pytest.raises(ValueError):
        HookResponse.from_wire(
            {"verdict": {"decision": "allow"}, "extensions": {"acme": "\ud800"}}
        )

    # StreamSession.record_verdict unwraps 0.8 response envelopes with extensions
    # (including scalar §4.4 extension values and unknown outer keys per §4.5),
    # and fails closed on malformed inner fields, null/newline/NaN/oversized extensions.
    session = StreamSession(response_tasks=["guard"])
    session.observe_text("model_generated", "abcd")
    session.record_verdict(
        "guard",
        "model_generated",
        0,
        4,
        {
            "verdict": {"decision": "allow"},
            "decision": "ignored-unknown-outer-member",
            "extensions": {"acme": {"checked": True}, "vendor": "v1"},
        },
    )
    assert session.advance("response") == 4

    for bad_envelope in [
        {"verdict": {"decision": "allow", "reason": None}},
        {"verdict": {"decision": "allow"}, "extensions": None},
        {"verdict": {"decision": "allow"}, "extensions": {"acme\n": {}}},
        {"verdict": {"decision": "allow"}, "extensions": {"acme": {"x": float("nan")}}},
        {"verdict": {"decision": "allow"}, "extensions": {"acme": "x" * 70_000}},
    ]:
        bad_session = StreamSession(response_tasks=["guard"])
        bad_session.observe_text("model_generated", "abcd")
        with pytest.raises(ValueError):
            bad_session.record_verdict("guard", "model_generated", 0, 4, bad_envelope)
        assert bad_session.advance("response") is None


def test_local_pinned_async_interceptor_accepts_matching_agent_id():
    import asyncio

    from agent_control_spec import AsyncAcsInterceptor

    manifest = """
agent_control_specification_version: "0.4.0-alpha.1"
policies:
  allow_all:
    type: custom
    adapter: host
intervention_points:
  input:
    policy_target: "$.input"
    policy:
      id: allow_all
"""
    policy = ActivatedPolicy.from_memory(
        manifest,
        {},
        policy_dispatcher=lambda _inv: {"decision": "allow"},
        agent_id="pinned-agent",
    )

    async def run() -> None:
        async with AsyncAcsInterceptor(policy) as adapter:
            verdict = await adapter.intercept(
                v08_input("hello"), agent_id="pinned-agent"
            )
            assert verdict.decision is Decision.ALLOW
            with pytest.raises(ValueError, match="disagrees"):
                await adapter.intercept(v08_input("hello"), agent_id="other-agent")

    asyncio.run(run())
