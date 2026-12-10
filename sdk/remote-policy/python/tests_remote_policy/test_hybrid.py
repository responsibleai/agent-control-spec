# Copyright (c) Microsoft. All rights reserved.
"""Tests for internal hybrid local/hosted evaluation against PR #151 and Unified Moderate."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Mapping
from typing import Any, cast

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
    HybridPolicyEvaluator,
    InvalidEvaluationModeError,
    LocalPolicyStore,
    PinnedPolicyRef,
    PolicyRevisionMismatchError,
    SubscriptionKeyCredential,
    compute_request_binding_digest,
)
from agent_control_spec_remote_policy.poller import JsonValue, decode_json
from agent_hooks import AgentContextBuilder, Decision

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


@pytest.mark.parametrize("revision_field", ["etag", "revision"])
def test_local_and_hosted_allow_deny_parity_for_pinned_named_policy(
    revision_field: str,
) -> None:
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
            pin = PinnedPolicyRef.from_snapshot(
                snapshot,
                revision_field=cast(Any, revision_field),
            )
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
                local_store=store, hosted=hosted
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
                        local_result.policy_id == hosted_result.policy_id == "refunds"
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
                "policyId": "refunds",
            }
            assert request.headers["authorization"] == "Bearer entra-token-123"
            assert request.headers["content-type"] == "application/json"

    asyncio.run(scenario())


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
                policy_id=POLICY_RESOURCE_ID,
                expected_semantic_digest=SEMANTIC_DIGEST,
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
                endpoint=ENDPOINT,
                credential=cred,
                transport=transport,
            )
            async with HybridPolicyEvaluator(
                local_store=store, hosted=hosted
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


def _mutate_unquoted_etag(snap: PolicySnapshot, body: dict[str, Any]) -> None:
    _set_primary(body, policyRevision=snap.etag.strip('"'))


def _mutate_missing_revision(_snap: PolicySnapshot, body: dict[str, Any]) -> None:
    _pop_primary(body, "policyRevision")


def _mutate_empty_revision(_snap: PolicySnapshot, body: dict[str, Any]) -> None:
    _set_primary(body, policyRevision="")


def _mutate_empty_layers(_snap: PolicySnapshot, body: dict[str, Any]) -> None:
    _set_layers(body, [])


def _mutate_missing_primary_layer(_snap: PolicySnapshot, body: dict[str, Any]) -> None:
    _set_layers(
        body,
        [
            {
                "kind": "requiredPolicy",
                "policyResourceId": f"{ACCOUNT_ID}/raiPolicies/admin-policy",
                "policyRevision": "admin-etag-1",
                "policySemanticDigest": SEMANTIC_DIGEST,
                "activatedArtifactDigest": ARTIFACT_DIGEST,
                "decision": "allow",
            }
        ],
    )


def _mutate_suffix_collision(snap: PolicySnapshot, body: dict[str, Any]) -> None:
    _set_primary(
        body,
        policyResourceId=f"{ACCOUNT_ID}/raiPolicies/other-refunds",
        policyRevision=snap.etag,
    )


def _mutate_semantic_digest(snap: PolicySnapshot, body: dict[str, Any]) -> None:
    _set_primary(
        body,
        policyRevision=snap.etag,
        policySemanticDigest="sha256:" + "9" * 64,
    )


def _make_connect_error(request: httpx.Request) -> Exception:
    return httpx.ConnectError("network down", request=request)


def _make_read_timeout(request: httpx.Request) -> Exception:
    return httpx.ReadTimeout("timed out", request=request)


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
        (_mutate_missing_primary_layer, None),
        (_mutate_suffix_collision, None),
        (_mutate_semantic_digest, None),
    ],
    ids=[
        "different-revision",
        "unquoted-etag-mismatch",
        "missing-revision",
        "empty-revision",
        "empty-layers",
        "missing-primary-layer",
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
            pin = PinnedPolicyRef.from_snapshot(
                snapshot, expected_semantic_digest=SEMANTIC_DIGEST
            )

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
def test_hosted_409_revision_conflict_raises_mismatch_without_fallback(
    error_code: str,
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
            pin = PinnedPolicyRef.from_snapshot(snapshot)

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
                            "message": "Pinned revision no longer matches.",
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
            pin = PinnedPolicyRef.from_snapshot(snapshot)

            def handler(_request: httpx.Request) -> httpx.Response:
                return httpx.Response(
                    status_code,
                    headers={
                        "Content-Type": "application/json",
                        "x-ms-error-code": error_code,
                    },
                    json={"error": {"code": error_code, "message": "failed"}},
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
                assert spy_store.get_policy_calls == 0

    asyncio.run(scenario())


@pytest.mark.parametrize(
    ("exception_factory", "expected_code"),
    [
        (_make_connect_error, "transport"),
        (_make_read_timeout, "timeout"),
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
            pin = PinnedPolicyRef.from_snapshot(snapshot)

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
                assert spy_store.get_policy_calls == 0

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "tamper",
    [
        _tamper_request_binding,
        _tamper_intervention_point,
        _tamper_extra_root,
        _tamper_missing_receipt,
    ],
    ids=[
        "tampered-request-binding",
        "mismatched-intervention-point",
        "extra-root-member",
        "missing-receipt",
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
            pin = PinnedPolicyRef.from_snapshot(snapshot)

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
                with pytest.raises(HostedEvaluationError):
                    await evaluator.evaluate(
                        mode=EvaluationMode.HOSTED,
                        policy=pin,
                        point="pre_tool_call",
                        context=_refund_context(25),
                    )
                assert spy_store.get_policy_calls == 0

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
            pin_v1 = PinnedPolicyRef.from_snapshot(snap_v1)
            source.responses["agent0"] = reply(document(config.agents[0], revision=2))
            await store.refresh("agent0")

            hosted = HostedUnifiedModerateConfig(
                endpoint=ENDPOINT,
                credential=StaticBearerProvider(),
                transport=httpx.MockTransport(handler),
            )
            async with HybridPolicyEvaluator(
                local_store=store, hosted=hosted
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
            pin = PinnedPolicyRef.from_snapshot(store.get_policy("agent0"))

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
            pin = PinnedPolicyRef.from_snapshot(store.get_policy("agent0"))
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


def _set_primary(payload: dict[str, Any], **updates: object) -> None:
    layer = payload["extensions"]["aacs"]["receipt"]["evaluatedPolicyLayers"][0]
    layer.update(updates)


def _pop_primary(payload: dict[str, Any], key: str) -> None:
    layer = payload["extensions"]["aacs"]["receipt"]["evaluatedPolicyLayers"][0]
    layer.pop(key, None)


def _set_layers(payload: dict[str, Any], layers: list[dict[str, Any]]) -> None:
    payload["extensions"]["aacs"]["receipt"]["evaluatedPolicyLayers"] = layers
