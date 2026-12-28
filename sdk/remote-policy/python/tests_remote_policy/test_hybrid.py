# Copyright (c) Microsoft. All rights reserved.
"""Tests for internal hybrid local/hosted evaluation against PR #151 and Unified Moderate."""

from __future__ import annotations

import asyncio
import hashlib
import json
import sys
from collections.abc import AsyncIterator, Callable, Mapping
from dataclasses import replace
from typing import Any, Literal, cast
from unittest.mock import patch

import agent_control_spec_remote_policy as public_pkg
import httpx
import pytest
from agent_control_spec import ActivatedPolicy
from agent_control_spec_remote_policy import (
    AgentPolicy,
    PolicyPoller,
    PolicySnapshot,
    PolicyUnavailable,
    PolicyUsageError,
    PolicyValidationError,
    PollerConfig,
    RemotePolicyClient,
)
from agent_control_spec_remote_policy._hybrid import (
    UNIFIED_MODERATE_API_VERSION,
    UNIFIED_MODERATE_PATH,
    EvaluationMode,
    HostedEvaluationError,
    HostedUnifiedModerateConfig,
    HybridEvaluationError,
    HybridEvaluationResult,
    HybridPolicyEvaluator,
    InvalidEvaluationModeError,
    LocalPolicyStore,
    PinnedPolicyRef,
    PolicyRevisionMismatchError,
    StoredPolicyRevision,
    SubscriptionKeyCredential,
    compute_request_binding_digest,
)
from agent_control_spec_remote_policy.poller import JsonValue, decode_json
from agent_hooks import AgentContextBuilder, Decision, Verdict

from .test_remote_policy import FakeClock, MemorySource, document, reply

ENDPOINT = "https://example-aacs.cognitiveservices.azure.com"
ACCOUNT_ID = (
    "/subscriptions/00000000-0000-0000-0000-000000000000"
    "/resourceGroups/example-rg/providers/"
    "Microsoft.CognitiveServices/accounts/example-account"
)
PROJECT_ID = f"{ACCOUNT_ID}/projects/example-project"
POLICY_RESOURCE_ID = f"{ACCOUNT_ID}/raiPolicies/refunds"
PRODUCER_ID = (
    "/subscriptions/00000000-0000-0000-0000-000000000000"
    "/resourceGroups/example-rg/providers/"
    "Microsoft.ManagedIdentity/userAssignedIdentities/foundry-agent-host"
)
SEMANTIC_DIGEST = "sha256:" + "5" * 64
ARTIFACT_DIGEST = "sha256:" + "6" * 64
TARGET_INCARNATION = "11111111-2222-3333-4444-555555555555"
ARM_REVISION = '"release+42&v=1"'


def _stored(snapshot: PolicySnapshot) -> dict[str, StoredPolicyRevision]:
    return {
        snapshot.etag: StoredPolicyRevision(
            POLICY_RESOURCE_ID, ARM_REVISION, SEMANTIC_DIGEST
        )
    }


def _pin(snapshot: PolicySnapshot) -> PinnedPolicyRef:
    return PinnedPolicyRef.from_snapshot(snapshot, stored_revisions=_stored(snapshot))


class StaticBearerProvider:
    def __init__(self, token: str = "test-bearer-token") -> None:
        self._token = token

    async def authorization(self) -> str:
        return f"Bearer {self._token}"


class SpyLocalStore:
    """Wraps a real PR #151 store and counts local lookups to prove no fallback."""

    def __init__(self, inner: LocalPolicyStore) -> None:
        self._inner = inner
        self.get_policy_calls = 0
        self.assert_current_calls = 0

    def get_policy(self, agent_id: str) -> PolicySnapshot:
        self.get_policy_calls += 1
        return self._inner.get_policy(agent_id)

    def assert_current(self, agent_id: str, snapshot: PolicySnapshot) -> None:
        self.assert_current_calls += 1
        self._inner.assert_current(agent_id, snapshot)


def _refund_context(amount: float, *, agent_id: str = "agent0") -> dict[str, JsonValue]:
    raw = AgentContextBuilder(
        agent_id=agent_id, framework="agent-framework", session_id="hybrid-session"
    ).pre_tool_call(
        call_id="refund-call-1",
        name="issue_refund",
        args={"order_id": "ord-123", "amount": amount},
    )
    decoded = decode_json(json.dumps(raw).encode("utf-8"))
    assert isinstance(decoded, dict)
    return decoded


def _make_store_config() -> PollerConfig:
    return PollerConfig(
        agents=(AgentPolicy("agent0", "demo-tenant", "refunds"),),
        poll_interval_seconds=60.0,
        request_timeout_seconds=5.0,
    )


def _make_source(config: PollerConfig, *, revision: int = 1) -> MemorySource:
    source = MemorySource(config)
    source.responses["agent0"] = reply(document(config.agents[0], revision=revision))
    return source


def _build_hosted_envelope(
    *,
    context: Mapping[str, JsonValue],
    selectors: Mapping[str, str],
    verdict_wire: dict[str, Any],
    policy_revision: str | None,
    policy_resource_id: str = POLICY_RESOURCE_ID,
    profile: str = "namedPolicy",
    layer_kind: str = "namedPolicy",
    semantic_digest: str = SEMANTIC_DIGEST,
    evaluated_point: str = "pre_tool_call",
    binding_digest_override: str | None = None,
    extra_layers: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    binding_digest = (
        binding_digest_override
        if binding_digest_override is not None
        else compute_request_binding_digest(context, selectors)
    )
    primary_layer: dict[str, Any] = {
        "kind": layer_kind,
        "policyResourceId": policy_resource_id,
        "policySemanticDigest": semantic_digest,
        "activatedArtifactDigest": ARTIFACT_DIGEST,
        "decision": verdict_wire["decision"],
    }
    if policy_revision is not None:
        primary_layer["policyRevision"] = policy_revision
    layers = [primary_layer, *(extra_layers or [])]
    receipt: dict[str, Any] = {
        "receiptVersion": UNIFIED_MODERATE_API_VERSION,
        "profile": profile,
        "evaluationId": "eval-hybrid-1",
        "attempt": 1,
        "requestBinding": {
            "algorithm": "sha256",
            "canonicalization": "rfc8785",
            "digest": binding_digest,
        },
        "evaluatedPolicyLayers": layers,
        "evaluatedInterventionPoint": evaluated_point,
        "requiredInterventionPoints": [evaluated_point],
        "hostProfileVersion": "aacs-frontdoor/2",
        "authenticatedProducerResourceId": (
            PRODUCER_ID if profile == "foundryProject" else ACCOUNT_ID
        ),
    }
    if profile == "foundryProject":
        receipt["targetResourceId"] = PROJECT_ID
        receipt["targetIncarnation"] = TARGET_INCARNATION
    return {
        "verdict": verdict_wire,
        "extensions": {"aacs": {"receipt": receipt}},
    }


def _regorus_backed_transport(
    snapshot: PolicySnapshot,
    *,
    returned_revision: str | None,
    captured_requests: list[httpx.Request],
    policy_resource_id: str = POLICY_RESOURCE_ID,
    profile: str = "namedPolicy",
    layer_kind: str = "namedPolicy",
    semantic_digest: str = SEMANTIC_DIGEST,
) -> httpx.MockTransport:
    """Mock Unified Moderate by evaluating the exact same snapshot with Regorus."""
    native = ActivatedPolicy.from_memory(snapshot.manifest_yaml, snapshot.bundles())

    def handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        body = json.loads(request.content.decode("utf-8"))
        point = body["interception_point"]
        verdict = native.evaluate(point, body)
        selectors = {
            key: value
            for key, value in request.url.params.items()
            if key != "api-version"
        }
        payload = _build_hosted_envelope(
            context=body,
            selectors=selectors,
            verdict_wire=verdict.to_wire(),
            policy_revision=returned_revision,
            policy_resource_id=policy_resource_id,
            profile=profile,
            layer_kind=layer_kind,
            semantic_digest=semantic_digest,
            evaluated_point=point,
        )
        return httpx.Response(
            200,
            headers={"Content-Type": "application/json"},
            json=payload,
        )

    return httpx.MockTransport(handler)


def test_request_binding_digest_matches_merged_typespec_golden_examples() -> None:
    """Pin RFC 8785 digest calculation to merged Azure/azure-rest-api-specs#48236."""
    named_context: dict[str, JsonValue] = {
        "spec": "agent-hooks/0.1",
        "interception_point": "input",
        "timestamp": "2026-10-08T04:00:01Z",
        "sequence": 30,
        "agent": {"id": "support-agent", "framework": "agent-framework"},
        "session": {"id": "example-session"},
        "input": {"content": "Send the approved payment.", "role": "user"},
        "target": {"content": "Send the approved payment.", "role": "user"},
    }
    assert (
        compute_request_binding_digest(
            named_context, {"policyId": "example-named-policy"}
        )
        == "sha256:3604d4decfd1793d93b9aaa66b93020fa6ff3a94b37a9d1be16f2756de8b4d26"
    )

    project_context = dict(named_context)
    project_context["sequence"] = 1
    assert (
        compute_request_binding_digest(
            project_context,
            {
                "targetResourceId": PROJECT_ID,
                "selectedPolicyId": f"{ACCOUNT_ID}/raiPolicies/customer-guardrail",
                "selectedPolicyRevision": "customer-guardrail-etag-7",
                "selectedPolicySemanticDigest": "sha256:" + "7" * 64,
            },
        )
        == "sha256:0c7dc913b4ecf9bfc0a03a1c54b132f8f465532cb4047be2c34fd907e238e24a"
    )


def test_local_and_hosted_allow_deny_parity_for_pinned_named_policy() -> None:
    async def scenario() -> None:
        clock = FakeClock()
        config = _make_store_config()
        source = _make_source(config, revision=1)
        requests: list[httpx.Request] = []

        async with RemotePolicyClient.open(
            config,
            source_factory=lambda _cfg, _creds: source,
            poller_factory=lambda cfg, src: PolicyPoller(cfg, src, clock=clock),
        ) as store:
            snapshot = store.get_policy("agent0")
            pin = _pin(snapshot)
            transport = _regorus_backed_transport(
                snapshot,
                returned_revision=pin.expected_revision,
                captured_requests=requests,
            )
            hosted = HostedUnifiedModerateConfig(
                endpoint=ENDPOINT,
                credential=StaticBearerProvider("entra-token-123"),
                transport=transport,
            )
            async with HybridPolicyEvaluator(
                local_store=store, stored_revisions=_stored(snapshot), hosted=hosted
            ) as evaluator:
                for amount, expected_decision, expected_reason in (
                    (50, Decision.ALLOW, "within_limit"),
                    (250, Decision.DENY, "over_limit"),
                ):
                    ctx = _refund_context(amount)
                    local_result = await evaluator.evaluate(
                        mode=EvaluationMode.LOCAL,
                        policy=pin,
                        point="pre_tool_call",
                        context=ctx,
                    )
                    hosted_result = await evaluator.evaluate(
                        mode=EvaluationMode.HOSTED,
                        policy=pin,
                        point="pre_tool_call",
                        context=ctx,
                    )
                    assert local_result.mode is EvaluationMode.LOCAL
                    assert hosted_result.mode is EvaluationMode.HOSTED
                    assert local_result.decision is expected_decision
                    assert hosted_result.decision is expected_decision
                    assert local_result.allowed == hosted_result.allowed
                    assert local_result.reason == expected_reason
                    assert hosted_result.reason == expected_reason
                    assert (
                        local_result.verdict.to_wire()
                        == hosted_result.verdict.to_wire()
                    )
                    assert (
                        local_result.policy_id
                        == hosted_result.policy_id
                        == POLICY_RESOURCE_ID
                    )
                    assert (
                        local_result.policy_revision
                        == hosted_result.policy_revision
                        == pin.expected_revision
                    )
                    assert local_result.receipt is None
                    assert hosted_result.receipt is not None
                    assert hosted_result.receipt.profile == "namedPolicy"
                    assert hosted_result.policy_resource_id == POLICY_RESOURCE_ID
                    assert hosted_result.policy_semantic_digest == SEMANTIC_DIGEST

        assert len(requests) == 2
        for request in requests:
            assert request.method == "POST"
            assert request.url.path == UNIFIED_MODERATE_PATH
            assert dict(request.url.params) == {
                "api-version": UNIFIED_MODERATE_API_VERSION,
                "policyId": POLICY_RESOURCE_ID,
            }
            assert request.headers["authorization"] == "Bearer entra-token-123"
            assert request.headers["content-type"] == "application/json"

    asyncio.run(scenario())


def test_request_binding_uses_binary64_and_utf16_order_without_rewriting_strings() -> (
    None
):
    context: dict[str, JsonValue] = {
        "\ue000": [-0.0, 1e-7, 1e-6, 1e20, 1e21, 1000000000000000100.0],
        "😀": [2**53 + 1, 2**63 - 1, 10**30, "\t\u0001/ é e\u0301 "],
    }
    # Independent canonical UTF-8 bytes, including an escaped control character
    # and two distinct Unicode normalization forms.
    canonical = (
        '{"apiVersion":"2026-10-15-preview","context":'
        '{"😀":[9007199254740992,9223372036854776000,1e+30,"\\t\\u0001/ é e\u0301 "],'
        '"\ue000":[0,1e-7,0.000001,100000000000000000000,1e+21,1000000000000000100]},'
        '"selectors":{"policyId":"refunds"}}'
    )
    assert compute_request_binding_digest(context, {"policyId": "refunds"}) == (
        "sha256:" + hashlib.sha256(canonical.encode()).hexdigest()
    )
    for invalid in ("\ud800", float("inf"), 10**400):
        with pytest.raises(ValueError):
            compute_request_binding_digest({"x": invalid}, {})


def test_foundry_project_profile_and_subscription_key_auth() -> None:
    async def scenario() -> None:
        clock = FakeClock()
        config = _make_store_config()
        source = _make_source(config, revision=1)
        requests: list[httpx.Request] = []
        cred = SubscriptionKeyCredential("super-secret-sub-key")
        assert "super-secret-sub-key" not in repr(cred)

        async with RemotePolicyClient.open(
            config,
            source_factory=lambda _cfg, _creds: source,
            poller_factory=lambda cfg, src: PolicyPoller(cfg, src, clock=clock),
        ) as store:
            snapshot = store.get_policy("agent0")
            pin = PinnedPolicyRef.from_snapshot(
                snapshot,
                stored_revisions=_stored(snapshot),
                target_resource_id=PROJECT_ID,
            )
            transport = _regorus_backed_transport(
                snapshot,
                returned_revision=pin.expected_revision,
                captured_requests=requests,
                policy_resource_id=POLICY_RESOURCE_ID,
                profile="foundryProject",
                layer_kind="selected",
                semantic_digest=SEMANTIC_DIGEST,
            )
            hosted = HostedUnifiedModerateConfig(
                endpoint=ENDPOINT + "/",
                credential=cred,
                transport=transport,
            )
            async with HybridPolicyEvaluator(
                local_store=store, stored_revisions=_stored(snapshot), hosted=hosted
            ) as evaluator:
                ctx = _refund_context(75)
                local_result = await evaluator.evaluate(
                    mode="local", policy=pin, point="pre_tool_call", context=ctx
                )
                hosted_result = await evaluator.evaluate(
                    mode="hosted", policy=pin, point="pre_tool_call", context=ctx
                )
                assert local_result.decision is Decision.ALLOW
                assert hosted_result.decision is Decision.ALLOW
                assert hosted_result.receipt is not None
                assert hosted_result.receipt.profile == "foundryProject"
                assert hosted_result.receipt.target_resource_id == PROJECT_ID
                assert hosted_result.receipt.target_incarnation == TARGET_INCARNATION

        assert len(requests) == 1
        assert requests[0].url.path == UNIFIED_MODERATE_PATH
        assert dict(requests[0].url.params) == {
            "api-version": UNIFIED_MODERATE_API_VERSION,
            "targetResourceId": PROJECT_ID,
            "selectedPolicyId": POLICY_RESOURCE_ID,
            "selectedPolicyRevision": pin.expected_revision,
            "selectedPolicySemanticDigest": SEMANTIC_DIGEST,
        }
        assert (
            requests[0].headers["ocp-apim-subscription-key"] == "super-secret-sub-key"
        )

    asyncio.run(scenario())


def _mutate_different_revision(_snap: PolicySnapshot, body: dict[str, Any]) -> None:
    _set_primary(body, policyRevision="rev-B")


def _mutate_unquoted_etag(_snap: PolicySnapshot, body: dict[str, Any]) -> None:
    _set_primary(body, policyRevision=ARM_REVISION.strip('"'))


def _mutate_missing_revision(_snap: PolicySnapshot, body: dict[str, Any]) -> None:
    _pop_primary(body, "policyRevision")


def _mutate_empty_revision(_snap: PolicySnapshot, body: dict[str, Any]) -> None:
    _set_primary(body, policyRevision="")


def _mutate_empty_layers(_snap: PolicySnapshot, body: dict[str, Any]) -> None:
    _set_layers(body, [])


def _mutate_duplicate_primary_layers(
    _snap: PolicySnapshot, body: dict[str, Any]
) -> None:
    layer = dict(body["extensions"]["aacs"]["receipt"]["evaluatedPolicyLayers"][0])
    _set_layers(body, [layer, dict(layer)])


def _mutate_suffix_collision(_snap: PolicySnapshot, body: dict[str, Any]) -> None:
    _set_primary(
        body,
        policyResourceId=f"{ACCOUNT_ID}/raiPolicies/other-refunds",
        policyRevision=ARM_REVISION,
    )


def _mutate_semantic_digest(_snap: PolicySnapshot, body: dict[str, Any]) -> None:
    _set_primary(
        body,
        policyRevision=ARM_REVISION,
        policySemanticDigest="sha256:" + "9" * 64,
    )


def _make_connect_error(request: httpx.Request) -> Exception:
    return httpx.ConnectError("network down", request=request)


def _make_read_timeout(request: httpx.Request) -> Exception:
    return httpx.ReadTimeout("timed out", request=request)


def _make_provider_transport_error(request: httpx.Request) -> Exception:
    return RuntimeError(request.headers["authorization"])


def _tamper_request_binding(body: dict[str, Any]) -> None:
    body["extensions"]["aacs"]["receipt"]["requestBinding"]["digest"] = (
        "sha256:" + "0" * 64
    )


def _tamper_intervention_point(body: dict[str, Any]) -> None:
    body["extensions"]["aacs"]["receipt"]["evaluatedInterventionPoint"] = "input"


def _tamper_extra_root(body: dict[str, Any]) -> None:
    body["extra"] = True


def _tamper_missing_receipt(body: dict[str, Any]) -> None:
    body["extensions"]["aacs"].pop("receipt")


@pytest.mark.parametrize(
    ("mutate", "expected_actual_revision"),
    [
        (_mutate_different_revision, "rev-B"),
        (_mutate_unquoted_etag, None),
        (_mutate_missing_revision, None),
        (_mutate_empty_revision, None),
        (_mutate_empty_layers, None),
        (_mutate_duplicate_primary_layers, None),
        (_mutate_suffix_collision, None),
        (_mutate_semantic_digest, None),
    ],
    ids=[
        "different-revision",
        "unquoted-etag-mismatch",
        "missing-revision",
        "empty-revision",
        "empty-layers",
        "duplicate-primary-layers",
        "policy-name-suffix-collision",
        "semantic-digest-mismatch",
    ],
)
def test_hosted_revision_mismatch_and_missing_revision_fail_closed(
    mutate: Callable[[PolicySnapshot, dict[str, Any]], None],
    expected_actual_revision: str | None,
) -> None:
    async def scenario() -> None:
        clock = FakeClock()
        config = _make_store_config()
        source = _make_source(config, revision=1)

        async with RemotePolicyClient.open(
            config,
            source_factory=lambda _cfg, _creds: source,
            poller_factory=lambda cfg, src: PolicyPoller(cfg, src, clock=clock),
        ) as store:
            spy_store = SpyLocalStore(store)
            snapshot = store.get_policy("agent0")
            pin = _pin(snapshot)

            def handler(request: httpx.Request) -> httpx.Response:
                ctx = json.loads(request.content.decode("utf-8"))
                selectors = {
                    k: v for k, v in request.url.params.items() if k != "api-version"
                }
                payload = _build_hosted_envelope(
                    context=ctx,
                    selectors=selectors,
                    verdict_wire={"decision": "allow", "reason": "within_limit"},
                    policy_revision=pin.expected_revision,
                )
                mutate(snapshot, payload)
                return httpx.Response(
                    200,
                    headers={"Content-Type": "application/json"},
                    json=payload,
                )

            hosted = HostedUnifiedModerateConfig(
                endpoint=ENDPOINT,
                credential=StaticBearerProvider(),
                transport=httpx.MockTransport(handler),
            )
            async with HybridPolicyEvaluator(
                local_store=spy_store, hosted=hosted
            ) as evaluator:
                with pytest.raises(PolicyRevisionMismatchError) as exc_info:
                    await evaluator.evaluate(
                        mode=EvaluationMode.HOSTED,
                        policy=pin,
                        point="pre_tool_call",
                        context=_refund_context(25),
                    )
                assert exc_info.value.expected_revision == pin.expected_revision
                if expected_actual_revision is not None:
                    assert exc_info.value.actual_revision == expected_actual_revision
                assert spy_store.get_policy_calls == 0

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "error_code",
    ["SelectedPolicyRevisionMismatch", "SelectedPolicyRevisionUnavailable"],
)
@pytest.mark.parametrize("foundry_project", [False, True], ids=["named", "project"])
def test_hosted_409_revision_conflict_raises_mismatch_without_fallback(
    error_code: str, foundry_project: bool
) -> None:
    async def scenario() -> None:
        clock = FakeClock()
        config = _make_store_config()
        source = _make_source(config, revision=1)

        async with RemotePolicyClient.open(
            config,
            source_factory=lambda _cfg, _creds: source,
            poller_factory=lambda cfg, src: PolicyPoller(cfg, src, clock=clock),
        ) as store:
            spy_store = SpyLocalStore(store)
            snapshot = store.get_policy("agent0")
            pin = (
                replace(
                    _pin(snapshot),
                    policy_id=POLICY_RESOURCE_ID,
                    expected_semantic_digest=SEMANTIC_DIGEST,
                    target_resource_id=PROJECT_ID,
                )
                if foundry_project
                else _pin(snapshot)
            )

            def handler(_request: httpx.Request) -> httpx.Response:
                return httpx.Response(
                    409,
                    headers={
                        "Content-Type": "application/json",
                        "x-ms-error-code": error_code,
                    },
                    json={
                        "error": {
                            "code": error_code,
                            "message": _request.headers["authorization"],
                            "target": "selectedPolicyRevision",
                        }
                    },
                )

            hosted = HostedUnifiedModerateConfig(
                endpoint=ENDPOINT,
                credential=StaticBearerProvider(),
                transport=httpx.MockTransport(handler),
            )
            async with HybridPolicyEvaluator(
                local_store=spy_store, hosted=hosted
            ) as evaluator:
                with pytest.raises(PolicyRevisionMismatchError) as exc_info:
                    await evaluator.evaluate(
                        mode=EvaluationMode.HOSTED,
                        policy=pin,
                        point="pre_tool_call",
                        context=_refund_context(25),
                    )
                assert exc_info.value.error_code == error_code
                assert "test-bearer-token" not in str(exc_info.value)
                assert spy_store.get_policy_calls == 0

    asyncio.run(scenario())


@pytest.mark.parametrize(
    ("status_code", "error_code"),
    [
        (400, "InvalidRequest"),
        (401, "Unauthorized"),
        (403, "Forbidden"),
        (404, "NativeRouteDisabled"),
        (429, "TooManyRequests"),
        (500, "InternalError"),
        (503, "PolicyLayerUnavailable"),
    ],
)
def test_hosted_http_errors_never_fall_back_to_local(
    status_code: int, error_code: str
) -> None:
    async def scenario() -> None:
        clock = FakeClock()
        config = _make_store_config()
        source = _make_source(config, revision=1)

        async with RemotePolicyClient.open(
            config,
            source_factory=lambda _cfg, _creds: source,
            poller_factory=lambda cfg, src: PolicyPoller(cfg, src, clock=clock),
        ) as store:
            spy_store = SpyLocalStore(store)
            snapshot = store.get_policy("agent0")
            pin = _pin(snapshot)

            def handler(_request: httpx.Request) -> httpx.Response:
                return httpx.Response(
                    status_code,
                    headers={
                        "Content-Type": "application/json",
                        "x-ms-error-code": error_code,
                    },
                    json={
                        "error": {
                            "code": error_code,
                            "message": _request.headers["authorization"],
                        }
                    },
                )

            hosted = HostedUnifiedModerateConfig(
                endpoint=ENDPOINT,
                credential=StaticBearerProvider(),
                transport=httpx.MockTransport(handler),
            )
            async with HybridPolicyEvaluator(
                local_store=spy_store, hosted=hosted
            ) as evaluator:
                with pytest.raises(HostedEvaluationError) as exc_info:
                    await evaluator.evaluate(
                        mode=EvaluationMode.HOSTED,
                        policy=pin,
                        point="pre_tool_call",
                        context=_refund_context(25),
                    )
                assert exc_info.value.status_code == status_code
                assert exc_info.value.error_code == error_code
                assert "test-bearer-token" not in str(exc_info.value)
                assert spy_store.get_policy_calls == 0

    asyncio.run(scenario())


@pytest.mark.parametrize(
    ("exception_factory", "expected_code"),
    [
        (_make_connect_error, "transport"),
        (_make_read_timeout, "timeout"),
        (_make_provider_transport_error, "transport"),
    ],
)
def test_hosted_transport_errors_never_fall_back_to_local(
    exception_factory: Callable[[httpx.Request], Exception],
    expected_code: str,
) -> None:
    async def scenario() -> None:
        clock = FakeClock()
        config = _make_store_config()
        source = _make_source(config, revision=1)

        async with RemotePolicyClient.open(
            config,
            source_factory=lambda _cfg, _creds: source,
            poller_factory=lambda cfg, src: PolicyPoller(cfg, src, clock=clock),
        ) as store:
            spy_store = SpyLocalStore(store)
            snapshot = store.get_policy("agent0")
            pin = _pin(snapshot)

            def handler(request: httpx.Request) -> httpx.Response:
                raise exception_factory(request)

            hosted = HostedUnifiedModerateConfig(
                endpoint=ENDPOINT,
                credential=StaticBearerProvider(),
                transport=httpx.MockTransport(handler),
            )
            async with HybridPolicyEvaluator(
                local_store=spy_store, hosted=hosted
            ) as evaluator:
                with pytest.raises(HostedEvaluationError) as exc_info:
                    await evaluator.evaluate(
                        mode=EvaluationMode.HOSTED,
                        policy=pin,
                        point="pre_tool_call",
                        context=_refund_context(25),
                    )
                assert exc_info.value.error_code == expected_code
                assert "test-bearer-token" not in str(exc_info.value)
                assert spy_store.get_policy_calls == 0

    asyncio.run(scenario())


_INVALID_ENVELOPES: list[Callable[[dict[str, Any]], None]] = [
    _tamper_request_binding,
    _tamper_intervention_point,
    _tamper_extra_root,
    _tamper_missing_receipt,
    lambda b: b["verdict"].update(decision="test-bearer-token"),
    lambda b: b["verdict"].update(reason="host_error:failure"),
    lambda b: b["verdict"].update(result_labels=False),
    lambda b: _set_primary(b, decision="deny"),
    lambda b: b["extensions"]["aacs"]["receipt"].update(selectedPolicy={}),
    lambda b: b["extensions"]["aacs"]["receipt"]["evaluatedPolicyLayers"].append(
        {
            **b["extensions"]["aacs"]["receipt"]["evaluatedPolicyLayers"][0],
            "kind": "requiredPolicy",
            "policyRevision": "different",
        }
    ),
]


@pytest.mark.parametrize(
    "tamper",
    _INVALID_ENVELOPES,
    ids=[
        "tampered-request-binding",
        "mismatched-intervention-point",
        "extra-root-member",
        "missing-receipt",
        "unknown-verdict",
        "host-reserved-reason",
        "malformed-labels",
        "contradictory-allow",
        "unexpected-selected-policy",
        "same-resource-conflicting-revisions",
    ],
)
def test_hosted_invalid_envelope_fails_closed_without_fallback(
    tamper: Callable[[dict[str, Any]], None],
) -> None:
    async def scenario() -> None:
        clock = FakeClock()
        config = _make_store_config()
        source = _make_source(config, revision=1)

        async with RemotePolicyClient.open(
            config,
            source_factory=lambda _cfg, _creds: source,
            poller_factory=lambda cfg, src: PolicyPoller(cfg, src, clock=clock),
        ) as store:
            spy_store = SpyLocalStore(store)
            snapshot = store.get_policy("agent0")
            pin = _pin(snapshot)

            def handler(request: httpx.Request) -> httpx.Response:
                ctx = json.loads(request.content.decode("utf-8"))
                selectors = {
                    k: v for k, v in request.url.params.items() if k != "api-version"
                }
                payload = _build_hosted_envelope(
                    context=ctx,
                    selectors=selectors,
                    verdict_wire={"decision": "allow"},
                    policy_revision=pin.expected_revision,
                )
                tamper(payload)
                return httpx.Response(
                    200,
                    headers={"Content-Type": "application/json"},
                    json=payload,
                )

            hosted = HostedUnifiedModerateConfig(
                endpoint=ENDPOINT,
                credential=StaticBearerProvider(),
                transport=httpx.MockTransport(handler),
            )
            async with HybridPolicyEvaluator(
                local_store=spy_store, hosted=hosted
            ) as evaluator:
                with pytest.raises(HostedEvaluationError) as caught:
                    await evaluator.evaluate(
                        mode=EvaluationMode.HOSTED,
                        policy=pin,
                        point="pre_tool_call",
                        context=_refund_context(25),
                    )
                assert spy_store.get_policy_calls == 0
                assert "test-bearer-token" not in str(caught.value)

    asyncio.run(scenario())


def test_local_evaluators_keep_distinct_revisions_for_the_same_document() -> None:
    async def scenario() -> None:
        config = _make_store_config()
        source = _make_source(config)
        async with RemotePolicyClient.open(
            config,
            source_factory=lambda _cfg, _creds: source,
            poller_factory=lambda cfg, src: PolicyPoller(cfg, src, clock=FakeClock()),
        ) as store:
            snapshot = store.get_policy("agent0")
            origins = _stored(snapshot)
            original = PinnedPolicyRef.from_snapshot(snapshot, stored_revisions=origins)
            async with HybridPolicyEvaluator(
                local_store=store, stored_revisions=origins
            ) as first:
                # A new admission reuses the document, not the old resource revision.
                origins[snapshot.etag] = replace(
                    origins[snapshot.etag], revision='"release+43&v=1"'
                )
                updated = PinnedPolicyRef.from_snapshot(
                    snapshot, stored_revisions=origins
                )
                async with HybridPolicyEvaluator(
                    local_store=store, stored_revisions=origins
                ) as second:
                    for evaluator, own, other in (
                        (first, original, updated),
                        (second, updated, original),
                    ):
                        with pytest.raises(PolicyRevisionMismatchError) as error:
                            await evaluator.evaluate(
                                mode="local",
                                policy=other,
                                point="pre_tool_call",
                                context=_refund_context(25),
                            )
                        assert error.value.actual_revision == own.expected_revision
                        result = await evaluator.evaluate(
                            mode="local",
                            policy=own,
                            point="pre_tool_call",
                            context=_refund_context(25),
                        )
                        assert result.decision is Decision.ALLOW
                        assert result.policy_revision == own.expected_revision

    asyncio.run(scenario())


def test_local_failures_and_revision_drift_never_fall_back_to_hosted() -> None:
    async def scenario() -> None:
        clock = FakeClock()
        config = _make_store_config()
        source = _make_source(config, revision=1)
        hosted_calls = 0

        def handler(_request: httpx.Request) -> httpx.Response:
            nonlocal hosted_calls
            hosted_calls += 1
            return httpx.Response(500)

        async with RemotePolicyClient.open(
            config,
            source_factory=lambda _cfg, _creds: source,
            poller_factory=lambda cfg, src: PolicyPoller(cfg, src, clock=clock),
        ) as store:
            snap_v1 = store.get_policy("agent0")
            pin_v1 = _pin(snap_v1)
            with pytest.raises(PolicyValidationError):
                PinnedPolicyRef.from_snapshot(snap_v1, stored_revisions={})
            async with HybridPolicyEvaluator(
                local_store=store, stored_revisions=_stored(snap_v1)
            ) as local:
                for bad_pin in (
                    replace(pin_v1, expected_revision=snap_v1.etag),
                    replace(pin_v1, expected_revision=str(snap_v1.revision)),
                    replace(
                        pin_v1,
                        policy_id=POLICY_RESOURCE_ID.replace(
                            "example-account", "another-account"
                        ),
                    ),
                    replace(pin_v1, expected_semantic_digest="sha256:" + "a" * 64),
                ):
                    with pytest.raises(PolicyRevisionMismatchError):
                        await local.evaluate(
                            mode="local",
                            policy=bad_pin,
                            point="pre_tool_call",
                            context=_refund_context(25),
                        )
            source.responses["agent0"] = reply(document(config.agents[0], revision=2))
            await store.refresh("agent0")

            hosted = HostedUnifiedModerateConfig(
                endpoint=ENDPOINT,
                credential=StaticBearerProvider(),
                transport=httpx.MockTransport(handler),
            )
            async with HybridPolicyEvaluator(
                local_store=store, stored_revisions=_stored(snap_v1), hosted=hosted
            ) as evaluator:
                with pytest.raises(PolicyRevisionMismatchError):
                    await evaluator.evaluate(
                        mode=EvaluationMode.LOCAL,
                        policy=pin_v1,
                        point="pre_tool_call",
                        context=_refund_context(25),
                    )
                assert hosted_calls == 0

                # Advance clock past lease expiry -> local fails with PolicyUnavailable.
                clock.advance(3600)
                with pytest.raises(PolicyUnavailable):
                    await evaluator.evaluate(
                        mode=EvaluationMode.LOCAL,
                        policy=pin_v1,
                        point="pre_tool_call",
                        context=_refund_context(25),
                    )
                assert hosted_calls == 0

    asyncio.run(scenario())


def test_unconfigured_mode_raises_usage_error_without_fallback() -> None:
    async def scenario() -> None:
        clock = FakeClock()
        config = _make_store_config()
        source = _make_source(config, revision=1)
        hosted_calls = 0

        def handler(_request: httpx.Request) -> httpx.Response:
            nonlocal hosted_calls
            hosted_calls += 1
            return httpx.Response(500)

        async with RemotePolicyClient.open(
            config,
            source_factory=lambda _cfg, _creds: source,
            poller_factory=lambda cfg, src: PolicyPoller(cfg, src, clock=clock),
        ) as store:
            spy_store = SpyLocalStore(store)
            pin = _pin(store.get_policy("agent0"))

            async with HybridPolicyEvaluator(local_store=spy_store) as local_only:
                with pytest.raises(PolicyUsageError):
                    await local_only.evaluate(
                        mode=EvaluationMode.HOSTED,
                        policy=pin,
                        point="pre_tool_call",
                        context=_refund_context(25),
                    )
                assert spy_store.get_policy_calls == 0

            hosted = HostedUnifiedModerateConfig(
                endpoint=ENDPOINT,
                credential=StaticBearerProvider(),
                transport=httpx.MockTransport(handler),
            )
            async with HybridPolicyEvaluator(hosted=hosted) as hosted_only:
                with pytest.raises(PolicyUsageError):
                    await hosted_only.evaluate(
                        mode=EvaluationMode.LOCAL,
                        policy=pin,
                        point="pre_tool_call",
                        context=_refund_context(25),
                    )
                assert hosted_calls == 0

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "bad_mode",
    [None, "", "auto", "fallback", "hybrid", "LOCAL", "HOSTED", 123],
)
def test_invalid_or_missing_mode_is_rejected(bad_mode: object) -> None:
    async def scenario() -> None:
        clock = FakeClock()
        config = _make_store_config()
        source = _make_source(config, revision=1)
        hosted_calls = 0

        def handler(_request: httpx.Request) -> httpx.Response:
            nonlocal hosted_calls
            hosted_calls += 1
            return httpx.Response(500)

        async with RemotePolicyClient.open(
            config,
            source_factory=lambda _cfg, _creds: source,
            poller_factory=lambda cfg, src: PolicyPoller(cfg, src, clock=clock),
        ) as store:
            spy_store = SpyLocalStore(store)
            pin = _pin(store.get_policy("agent0"))
            hosted = HostedUnifiedModerateConfig(
                endpoint=ENDPOINT,
                credential=StaticBearerProvider(),
                transport=httpx.MockTransport(handler),
            )
            async with HybridPolicyEvaluator(
                local_store=spy_store, hosted=hosted
            ) as evaluator:
                with pytest.raises(InvalidEvaluationModeError) as exc_info:
                    await evaluator.evaluate(
                        mode=cast(Any, bad_mode),
                        policy=pin,
                        point="pre_tool_call",
                        context=_refund_context(25),
                    )
                assert isinstance(exc_info.value, HybridEvaluationError)
                assert isinstance(exc_info.value, ValueError)
                assert spy_store.get_policy_calls == 0
                assert hosted_calls == 0

                # Omitting mode entirely is also rejected by the keyword-only signature.
                with pytest.raises(TypeError):
                    await cast(Any, evaluator.evaluate)(
                        policy=pin,
                        point="pre_tool_call",
                        context=_refund_context(25),
                    )

    asyncio.run(scenario())


def test_internal_hybrid_module_is_not_exported_publicly() -> None:
    assert "HybridPolicyEvaluator" not in public_pkg.__all__
    assert not hasattr(public_pkg, "HybridPolicyEvaluator")


def test_hosted_requires_october_sdk_before_transport() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        pytest.fail("missing October SDK must fail before transport")

    async def scenario() -> None:
        hosted = HostedUnifiedModerateConfig(
            endpoint=ENDPOINT,
            credential=StaticBearerProvider(),
            transport=httpx.MockTransport(handler),
        )
        ctx = _refund_context(25)
        async with HybridPolicyEvaluator(hosted=hosted) as evaluator:
            with (
                patch.dict(sys.modules, {"agent_hooks": None}),
                pytest.raises(PolicyUsageError, match="agent-hooks-sdk"),
            ):
                await evaluator.evaluate(
                    mode="hosted",
                    policy=PinnedPolicyRef(POLICY_RESOURCE_ID, ARM_REVISION),
                    point="pre_tool_call",
                    context=ctx,
                )

    asyncio.run(scenario())


def test_local_allowed_does_not_require_legacy_permits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delattr(Decision, "permits")
    for decision, expected in (("allow", True), ("deny", False), ("transform", True)):
        wire: dict[str, Any] = {"decision": decision, "reason": "test"}
        if decision == "transform":
            wire["transform"] = {"path": "$target.amount", "value": 25}
        verdict = Verdict.from_wire(wire)
        result = HybridEvaluationResult(
            mode=EvaluationMode.LOCAL,
            decision=verdict.decision,
            verdict=verdict,
            policy_id=POLICY_RESOURCE_ID,
            policy_revision=ARM_REVISION,
        )
        assert result.allowed is expected


@pytest.mark.parametrize("status", [200, 409])
def test_hosted_rejects_encoded_stream_before_reading(status: int) -> None:
    class UnreadStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            pytest.fail("encoded body must not be read")
            yield b""

    async def scenario() -> None:
        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                status, headers={"Content-Encoding": "gzip"}, stream=UnreadStream()
            )

        hosted = HostedUnifiedModerateConfig(
            ENDPOINT, StaticBearerProvider(), transport=httpx.MockTransport(handler)
        )
        async with HybridPolicyEvaluator(hosted=hosted) as evaluator:
            with pytest.raises(HostedEvaluationError, match="Content-Encoding"):
                await evaluator.evaluate(
                    mode="hosted",
                    policy=PinnedPolicyRef("refunds", ARM_REVISION),
                    point="pre_tool_call",
                    context=_refund_context(25),
                )

    asyncio.run(scenario())


def test_hosted_rejects_selector_in_body_before_sending() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        pytest.fail("unexpected request")

    async def scenario() -> None:
        hosted = HostedUnifiedModerateConfig(
            ENDPOINT, StaticBearerProvider(), transport=httpx.MockTransport(handler)
        )
        async with HybridPolicyEvaluator(hosted=hosted) as evaluator:
            for key in (
                "policyId",
                "targetResourceId",
                "selectedPolicyRevision",
                "developerPolicyId",
            ):
                with pytest.raises(PolicyValidationError):
                    await evaluator.evaluate(
                        mode="hosted",
                        policy=PinnedPolicyRef("refunds", ARM_REVISION),
                        point="pre_tool_call",
                        context={**_refund_context(25), key: "ignored"},
                    )

    asyncio.run(scenario())


@pytest.mark.parametrize("delimiter", ["?", "#"])
def test_endpoint_rejects_empty_query_and_fragment(delimiter: str) -> None:
    with pytest.raises(PolicyValidationError):
        HostedUnifiedModerateConfig(ENDPOINT + delimiter, StaticBearerProvider())


@pytest.mark.parametrize(
    "policy_id,kind",
    [("service://aacs/policies/refunds", "builtIn"), ("refunds", "namedPolicy")],
)
def test_named_profile_pins_primary_identity_and_composes_required_deny(
    policy_id: str, kind: str
) -> None:
    async def scenario() -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            assert request.url.params["policyId"] == "refunds"
            body = _build_hosted_envelope(
                context=json.loads(request.content),
                selectors={"policyId": "refunds"},
                verdict_wire={"decision": "deny"},
                policy_revision=ARM_REVISION,
                policy_resource_id=policy_id
                if kind == "builtIn"
                else POLICY_RESOURCE_ID,
                layer_kind=kind,
            )
            layer = body["extensions"]["aacs"]["receipt"]["evaluatedPolicyLayers"][0]
            body["extensions"]["aacs"]["receipt"]["evaluatedPolicyLayers"].append(
                {
                    **layer,
                    "kind": "requiredPolicy",
                    "policyResourceId": ACCOUNT_ID + "/raiPolicies/admin",
                }
            )
            layer["decision"] = "allow"
            return httpx.Response(200, json=body)

        hosted = HostedUnifiedModerateConfig(
            ENDPOINT, StaticBearerProvider(), transport=httpx.MockTransport(handler)
        )
        async with HybridPolicyEvaluator(hosted=hosted) as evaluator:
            result = await evaluator.evaluate(
                mode="hosted",
                policy=PinnedPolicyRef(policy_id, ARM_REVISION),
                point="pre_tool_call",
                context=_refund_context(25),
            )
            assert not result.allowed

    asyncio.run(scenario())


def test_hosted_rejects_unresolvable_transform() -> None:
    async def scenario() -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json=_build_hosted_envelope(
                    context=json.loads(request.content),
                    selectors={"policyId": "refunds"},
                    policy_revision=ARM_REVISION,
                    verdict_wire={
                        "decision": "transform",
                        "transform": {"path": "$target.missing.deep", "value": 1},
                    },
                ),
            )

        hosted = HostedUnifiedModerateConfig(
            ENDPOINT, StaticBearerProvider(), transport=httpx.MockTransport(handler)
        )
        async with HybridPolicyEvaluator(hosted=hosted) as evaluator:
            with pytest.raises(HostedEvaluationError, match="transform"):
                await evaluator.evaluate(
                    mode="hosted",
                    policy=PinnedPolicyRef("refunds", ARM_REVISION),
                    point="pre_tool_call",
                    context=_refund_context(25),
                )

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "stall", [False, True], ids=["unannounced-oversize", "total-timeout"]
)
def test_hosted_bounds_identity_stream(stall: bool) -> None:
    class Stream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            if stall:
                await asyncio.Event().wait()
            for _ in range(17):
                yield bytes(65536)

    async def scenario() -> None:
        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200, headers={"Content-Type": "application/json"}, stream=Stream()
            )

        hosted = HostedUnifiedModerateConfig(
            ENDPOINT, StaticBearerProvider(), transport=httpx.MockTransport(handler)
        )
        async with HybridPolicyEvaluator(hosted=hosted) as evaluator:
            with pytest.raises(
                HostedEvaluationError, match="timed out" if stall else "1 MiB"
            ):
                await evaluator.evaluate(
                    mode="hosted",
                    policy=PinnedPolicyRef("refunds", ARM_REVISION),
                    point="pre_tool_call",
                    context=_refund_context(25),
                    timeout_seconds=0.1 if stall else 1,
                )

    asyncio.run(scenario())


@pytest.mark.parametrize(
    ("profile", "kind", "resource_id", "revision", "expected_match"),
    [
        (
            "namedPolicy",
            "subscription",
            (
                "/subscriptions/00000000-0000-0000-0000-000000000000"
                "/providers/Microsoft.CognitiveServices/raiPolicy"
            ),
            "sub-etag-1",
            "did not evaluate the pinned primary",
        ),
        (
            "namedPolicy",
            "requiredPolicy",
            f"{ACCOUNT_ID}/raiPolicies/admin-policy",
            "admin-etag-1",
            "did not evaluate the pinned primary",
        ),
        (
            "foundryProject",
            "project",
            f"{ACCOUNT_ID}/raiPolicies/admin-policy",
            "admin-etag-1",
            "did not evaluate the pinned primary",
        ),
        (
            "foundryProject",
            "requiredPolicy",
            f"{ACCOUNT_ID}/raiPolicies/admin-policy",
            "admin-etag-1",
            "did not evaluate the pinned primary",
        ),
        (
            "namedPolicy",
            "requiredPolicy",
            f"{ACCOUNT_ID}/raiPolicies/admin-policy",
            "",
            "policyRevision",
        ),
    ],
    ids=[
        "named-subscription-only",
        "named-required-only",
        "project-bound-only",
        "project-required-only",
        "malformed-non-primary-layer",
    ],
)
def test_hosted_non_primary_only_receipt_raises_hosted_error_not_revision_drift(
    profile: Literal["namedPolicy", "foundryProject"],
    kind: str,
    resource_id: str,
    revision: str,
    expected_match: str,
) -> None:
    async def scenario() -> None:
        config = _make_store_config()
        async with RemotePolicyClient.open(
            config,
            source_factory=lambda _cfg, _creds: _make_source(config),
            poller_factory=lambda cfg, src: PolicyPoller(cfg, src, clock=FakeClock()),
        ) as store:
            spy_store = SpyLocalStore(store)
            pin = _pin(store.get_policy("agent0"))
            if profile == "foundryProject":
                pin = replace(
                    pin,
                    policy_id=POLICY_RESOURCE_ID,
                    expected_semantic_digest=SEMANTIC_DIGEST,
                    target_resource_id=PROJECT_ID,
                )

            def handler(request: httpx.Request) -> httpx.Response:
                payload = _build_hosted_envelope(
                    context=json.loads(request.content.decode("utf-8")),
                    selectors={
                        k: v
                        for k, v in request.url.params.items()
                        if k != "api-version"
                    },
                    verdict_wire={"decision": "deny", "reason": "non_primary_deny"},
                    policy_revision=pin.expected_revision,
                    profile=profile,
                )
                _set_layers(
                    payload,
                    [
                        {
                            "kind": kind,
                            "policyResourceId": resource_id,
                            "policyRevision": revision,
                            "policySemanticDigest": SEMANTIC_DIGEST,
                            "activatedArtifactDigest": ARTIFACT_DIGEST,
                            "decision": "deny",
                        }
                    ],
                )
                return httpx.Response(200, json=payload)

            hosted = HostedUnifiedModerateConfig(
                ENDPOINT, StaticBearerProvider(), transport=httpx.MockTransport(handler)
            )
            async with HybridPolicyEvaluator(
                local_store=spy_store, hosted=hosted
            ) as evaluator:
                with pytest.raises(
                    HostedEvaluationError, match=expected_match
                ) as exc_info:
                    await evaluator.evaluate(
                        mode=EvaluationMode.HOSTED,
                        policy=pin,
                        point="pre_tool_call",
                        context=_refund_context(25),
                    )
                assert not isinstance(exc_info.value, PolicyRevisionMismatchError)
                assert spy_store.get_policy_calls == 0

    asyncio.run(scenario())


def _set_primary(payload: dict[str, Any], **updates: object) -> None:
    layer = payload["extensions"]["aacs"]["receipt"]["evaluatedPolicyLayers"][0]
    layer.update(updates)


def _pop_primary(payload: dict[str, Any], key: str) -> None:
    layer = payload["extensions"]["aacs"]["receipt"]["evaluatedPolicyLayers"][0]
    layer.pop(key, None)


def _set_layers(payload: dict[str, Any], layers: list[dict[str, Any]]) -> None:
    payload["extensions"]["aacs"]["receipt"]["evaluatedPolicyLayers"] = layers
