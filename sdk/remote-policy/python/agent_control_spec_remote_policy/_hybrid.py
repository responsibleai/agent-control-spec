# Copyright (c) Microsoft. All rights reserved.
"""Internal opt-in hybrid evaluator for explicit local or hosted evaluation.

This module is intentionally internal and is not re-exported from the public
``agent_control_spec_remote_policy`` namespace. Callers explicitly choose
``EvaluationMode.LOCAL`` (evaluating a pinned PR #151 cached snapshot locally
with Regorus) or ``EvaluationMode.HOSTED`` (calling Azure AI Content Safety
Unified Moderate ``2026-10-15-preview`` against the same pinned policy).

Modes never automatically fall back to each other. Local mode evaluates only a
single cached ``PolicySnapshot`` and does not require the ``agent-hooks/0.1``
context envelope. Hosted mode requires an ``agent-hooks/0.1`` context envelope
and validates responses fail-closed against the October ``2026-10-15-preview``
wire contract: strict JSON envelope, canonical ``AgentVerdict``, RFC 8785
``requestBinding`` digest, exact pinned identity, revision, and (required for
Foundry targets; checked when supplied for named policies) semantic digest
verification on the single primary layer (``selected``/``namedPolicy``/``builtIn``)
in ``extensions.aacs.receipt.evaluatedPolicyLayers``, and all-layer format,
consistency, aggregate-decision, and single-policy ``transform`` checks.
Matching the primary pin does not imply local/hosted decision parity when hosted
evaluation also applies non-primary layers such as ``requiredPolicy``.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import math
import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from http.cookiejar import Cookie, DefaultCookiePolicy
from types import MappingProxyType
from typing import (
    TYPE_CHECKING,
    Final,
    Literal,
    Protocol,
    Self,
    TypeGuard,
    cast,
    runtime_checkable,
)

import httpx

from .auth import (
    AuthenticationRequest,
    AuthorizationProvider,
    Credential,
    RequestAuthentication,
    RequestAuthenticator,
)
from .evaluation import evaluate_policy_snapshot
from .poller import (
    JsonValue,
    PolicyError,
    PolicySnapshot,
    PolicySourceError,
    PolicyUsageError,
    PolicyValidationError,
)

if TYPE_CHECKING:
    from agent_hooks import Decision, Verdict

_LOG = logging.getLogger(__name__)

UNIFIED_MODERATE_API_VERSION: Final[str] = "2026-10-15-preview"
UNIFIED_MODERATE_PATH: Final[str] = "/contentsafety/content:unifiedModerate"
AGENT_HOOKS_SPEC_VERSION: Final[str] = "agent-hooks/0.1"
MAX_UNIFIED_MODERATE_BYTES: Final[int] = 1024 * 1024
MAX_UNIFIED_MODERATE_DEPTH: Final[int] = 64
MAX_EXTENSIONS_CANONICAL_BYTES: Final[int] = 65_536
MAX_EVIDENCE_CANONICAL_BYTES: Final[int] = 10_240
MAX_LOCAL_TIMEOUT_SECONDS: Final[float] = 30.0
MAX_HOSTED_TIMEOUT_SECONDS: Final[float] = 120.0
DEFAULT_TIMEOUT_SECONDS: Final[float] = 10.0

AGENT_INTERCEPTION_POINTS: Final[frozenset[str]] = frozenset(
    {
        "agent_startup",
        "input",
        "pre_model_call",
        "post_model_call",
        "pre_tool_call",
        "post_tool_call",
        "output",
        "agent_shutdown",
    }
)

_FORBIDDEN_CONTEXT_KEYS: Final[frozenset[str]] = frozenset(
    {
        "scope",
        "moderation",
        "host_context",
        "request_context",
        "policyId",
        "targetResourceId",
        "selectedPolicyId",
        "selectedPolicyRevision",
        "selectedPolicySemanticDigest",
        "developerPolicyId",
        "developerPolicyRevision",
        "developerPolicySemanticDigest",
    }
)

_ALLOWED_VERDICT_KEYS: Final[frozenset[str]] = frozenset(
    {
        "decision",
        "reason",
        "message",
        "warnings",
        "approval",
        "transform",
        "evidence",
        "result_labels",
    }
)

_REVISION_MISMATCH_ERROR_CODES: Final[frozenset[str]] = frozenset(
    {
        "SelectedPolicyRevisionMismatch",
        "SelectedPolicyRevisionUnavailable",
    }
)

_AGENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_POLICY_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_ARM_POLICY_ID_RE = re.compile(
    r"^/subscriptions/([^/]+)/resourceGroups/([^/]+)/providers/"
    r"Microsoft\.CognitiveServices/accounts/([^/]+)/raiPolicies/([^/]+)$",
    re.IGNORECASE,
)
_ARM_PROJECT_ID_RE = re.compile(
    r"^/subscriptions/([^/]+)/resourceGroups/([^/]+)/providers/"
    r"Microsoft\.CognitiveServices/accounts/([^/]+)/projects/([^/]+)$",
    re.IGNORECASE,
)
_SERVICE_BUILTIN_POLICY_RE = re.compile(
    r"^service://aacs/policies/([A-Za-z0-9][A-Za-z0-9_.-]{0,63})$"
)
_API_KEY_RE = re.compile(r"^[\x21-\x7e]{1,16384}$")
_ARM_CASE = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_TRANSFORM_PATH_RE = re.compile(r"^\$(?:target|policy_target)(?:\.|\[|$)")


class EvaluationMode(str, Enum):
    """Explicit evaluation mode; callers must choose and no fallback occurs."""

    LOCAL = "local"
    HOSTED = "hosted"


class HybridEvaluationError(PolicyError):
    """Base error for internal hybrid local/hosted evaluation failures."""


class InvalidEvaluationModeError(HybridEvaluationError, ValueError):
    """Raised when evaluation mode is missing, None, or not 'local'/'hosted'."""

    def __init__(self, mode: object) -> None:
        self.mode = mode
        super().__init__("Invalid evaluation mode; expected 'local' or 'hosted'")


class PolicyRevisionMismatchError(HybridEvaluationError):
    """Fail-closed rejection when evaluated policy identity or revision drifts."""

    def __init__(
        self,
        message: str,
        *,
        policy_id: str,
        expected_revision: str,
        actual_revision: str | None = None,
        actual_policy_id: str | None = None,
        expected_semantic_digest: str | None = None,
        actual_semantic_digest: str | None = None,
        error_code: str | None = None,
    ) -> None:
        self.policy_id = policy_id
        self.expected_revision = expected_revision
        self.actual_revision = actual_revision
        self.actual_policy_id = actual_policy_id
        self.expected_semantic_digest = expected_semantic_digest
        self.actual_semantic_digest = actual_semantic_digest
        self.error_code = error_code
        super().__init__(message)


class HostedEvaluationError(HybridEvaluationError):
    """Raised when hosted Unified Moderate transport, HTTP, or receipt checks fail."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        error_code: str | None = None,
        target: str | None = None,
    ) -> None:
        self.status_code = status_code
        self.error_code = error_code
        self.target = target
        super().__init__(message)


class _NoCookies(DefaultCookiePolicy):
    def set_ok(self, cookie: Cookie, request: object) -> bool:
        return False

    def return_ok(self, cookie: Cookie, request: object) -> bool:
        return False


class SubscriptionKeyCredential:
    """API-key authenticator sending ``Ocp-Apim-Subscription-Key``."""

    __slots__ = ("_api_key",)

    def __init__(self, api_key: str) -> None:
        raw: object = api_key
        if not isinstance(raw, str) or _API_KEY_RE.fullmatch(raw) is None:
            raise PolicyValidationError("config")
        self._api_key = raw

    async def authenticate(self, request: AuthenticationRequest) -> Mapping[str, str]:
        _ = request
        return {"Ocp-Apim-Subscription-Key": self._api_key}

    def __repr__(self) -> str:
        return "SubscriptionKeyCredential(<redacted>)"


@runtime_checkable
class LocalPolicyStore(Protocol):
    """PR #151 cached policy store interface (RemotePolicyClient or PolicyPoller)."""

    def get_policy(self, agent_id: str) -> PolicySnapshot: ...

    def assert_current(self, agent_id: str, snapshot: PolicySnapshot) -> None: ...


def _is_dict(value: object) -> TypeGuard[dict[object, object]]:
    return isinstance(value, dict)


def _is_list(value: object) -> TypeGuard[list[object]]:
    return isinstance(value, list)


def _has_control_or_edge_space(value: str) -> bool:
    if not value or value != value.strip():
        return True
    return any(
        ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F or 0xD800 <= ord(ch) <= 0xDFFF
        for ch in value
    )


def _canonical_arm_path(value: str) -> bool:
    parts = value.split("/")
    return (
        len(value) <= 1024
        and len(parts) >= 3
        and parts[0] == ""
        and parts[1].translate(_ARM_CASE) == "subscriptions"
        and _UUID_RE.fullmatch(parts[2].translate(_ARM_CASE)) is not None
        and not any(part in {"", ".", ".."} for part in parts[1:])
        and not _has_control_or_edge_space(value)
        and not any(ch.isspace() or ch in "%?#\\" for ch in value)
    )


def _extract_policy_name(policy_id: str) -> str | None:
    arm = _ARM_POLICY_ID_RE.fullmatch(policy_id)
    if arm is not None:
        name = arm.group(4)
        return (
            name
            if _canonical_arm_path(policy_id) and _POLICY_NAME_RE.fullmatch(name)
            else None
        )
    builtin = _SERVICE_BUILTIN_POLICY_RE.fullmatch(policy_id)
    if builtin is not None:
        return builtin.group(1)
    if _POLICY_NAME_RE.fullmatch(policy_id) is not None:
        return policy_id
    return None


def _policy_resource_matches(expected_policy_id: str, actual_resource_id: str) -> bool:
    if not actual_resource_id or _has_control_or_edge_space(actual_resource_id):
        return False
    if expected_policy_id.startswith("/"):
        return actual_resource_id.translate(_ARM_CASE) == expected_policy_id.translate(
            _ARM_CASE
        )
    if expected_policy_id.startswith("service://"):
        return actual_resource_id == expected_policy_id
    return (
        actual_resource_id.startswith(("/", "service://"))
        and _extract_policy_name(actual_resource_id) == expected_policy_id
    )


def _validate_timeout(value: object, *, maximum: float) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not 0 < value <= maximum
    ):
        raise PolicyValidationError("config")
    return float(value)


def _parse_mode(mode: object) -> EvaluationMode:
    if isinstance(mode, EvaluationMode):
        return mode
    if isinstance(mode, str):
        if mode == EvaluationMode.LOCAL.value:
            return EvaluationMode.LOCAL
        if mode == EvaluationMode.HOSTED.value:
            return EvaluationMode.HOSTED
    raise InvalidEvaluationModeError(mode)


def _json_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON object member")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"Non-standard JSON constant: {value}")


def _validate_json_value(value: object, *, max_depth: int, depth: int = 0) -> JsonValue:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("Invalid UTF-8 string") from None
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float")
        return value
    if _is_list(value):
        next_depth = depth + 1
        if next_depth > max_depth:
            raise ValueError("JSON nesting depth exceeded")
        return [
            _validate_json_value(item, max_depth=max_depth, depth=next_depth)
            for item in value
        ]
    if _is_dict(value):
        next_depth = depth + 1
        if next_depth > max_depth:
            raise ValueError("JSON nesting depth exceeded")
        result: dict[str, JsonValue] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("JSON object keys must be strings")
            try:
                key.encode("utf-8")
            except UnicodeEncodeError:
                raise ValueError("Invalid UTF-8 key") from None
            result[key] = _validate_json_value(
                item, max_depth=max_depth, depth=next_depth
            )
        return result
    raise TypeError("Unsupported JSON value type")


def _decode_strict_json(
    body: bytes,
    *,
    max_bytes: int = MAX_UNIFIED_MODERATE_BYTES,
    max_depth: int = MAX_UNIFIED_MODERATE_DEPTH,
) -> JsonValue:
    if len(body) > max_bytes:
        raise ValueError("JSON payload exceeds byte limit")
    depth = 0
    quoted = False
    escaped = False
    for byte in body:
        if quoted:
            if escaped:
                escaped = False
            elif byte == 92:
                escaped = True
            elif byte == 34:
                quoted = False
        elif byte == 34:
            quoted = True
        elif byte in (91, 123):
            depth += 1
            if depth > max_depth:
                raise ValueError("JSON nesting depth exceeded")
        elif byte in (93, 125):
            depth -= 1
            if depth < 0:
                raise ValueError("Unbalanced JSON container")
    raw: object = json.loads(
        body.decode("utf-8"),
        object_pairs_hook=_json_pairs,
        parse_constant=_reject_constant,
    )
    return _validate_json_value(raw, max_depth=max_depth)


def _freeze_context(
    context: Mapping[str, JsonValue],
    point: str,
    *,
    require_agent_hooks_envelope: bool,
) -> tuple[dict[str, JsonValue], bytes]:
    raw_context: object = context
    if not isinstance(raw_context, Mapping):
        raise PolicyValidationError("json")
    try:
        decoded = _validate_json_value(
            dict(context), max_depth=MAX_UNIFIED_MODERATE_DEPTH
        )
        serialized = json.dumps(
            decoded,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        ).encode("utf-8")
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise PolicyValidationError("json") from None
    if not isinstance(decoded, dict) or len(serialized) > MAX_UNIFIED_MODERATE_BYTES:
        raise PolicyValidationError("json")
    context_point = decoded.get("interception_point")
    if context_point is not None and context_point != point:
        raise PolicyValidationError("schema")
    if require_agent_hooks_envelope:
        if decoded.get("spec") != AGENT_HOOKS_SPEC_VERSION:
            raise PolicyValidationError("schema")
        if context_point != point:
            raise PolicyValidationError("schema")
        if _FORBIDDEN_CONTEXT_KEYS & decoded.keys():
            raise PolicyValidationError("schema")
    return decoded, serialized


def compute_request_binding_digest(
    context: Mapping[str, JsonValue],
    selectors: Mapping[str, str],
    *,
    api_version: str = UNIFIED_MODERATE_API_VERSION,
) -> str:
    """Compute the October Unified Moderate RFC 8785 requestBinding digest."""
    envelope = {
        "apiVersion": api_version,
        "context": dict(context),
        "selectors": dict(selectors),
    }
    canonical = _request_jcs(envelope).encode("utf-8")
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


def _request_jcs(value: object) -> str:
    # The receipt binds binary64 numbers, including integer tokens beyond the
    # narrower safe-integer range used by the Agent Hooks identity projection.
    if _is_dict(value):
        members: list[tuple[str, object]] = []
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("Invalid JSON member name")
            members.append((key, item))
        members.sort(key=lambda pair: pair[0].encode("utf-16-be"))
        return (
            "{"
            + ",".join(_request_jcs(k) + ":" + _request_jcs(v) for k, v in members)
            + "}"
        )
    if _is_list(value):
        return "[" + ",".join(_request_jcs(item) for item in value) + "]"
    if value is None or isinstance(value, (str, bool)):
        return json.dumps(value, ensure_ascii=False)
    if not isinstance(value, (int, float)):
        raise TypeError("Invalid JSON value")
    try:
        number = float(value)
    except OverflowError:
        raise ValueError("Number outside binary64 range") from None
    if not math.isfinite(number):
        raise ValueError("Non-finite number")
    if number == 0:
        return "0"
    # repr supplies the shortest round-tripping significand. ECMAScript uses
    # fixed notation for [1e-6, 1e21) and omits leading exponent zeroes.
    mantissa, _, exponent = repr(abs(number)).partition("e")
    integer, _, fraction = mantissa.partition(".")
    digits = (integer + fraction).rstrip("0")
    point = len(integer) + int(exponent or "0")
    if exponent and not -6 <= int(exponent) < 21:
        body = digits[0] + ("." + digits[1:] if len(digits) > 1 else "")
        body += f"e{int(exponent):+d}"
    elif point <= 0:
        body = "0." + "0" * -point + digits
    elif point < len(digits):
        body = digits[:point] + "." + digits[point:]
    else:
        body = digits.ljust(point, "0")
    return ("-" if number < 0 else "") + body


@dataclass(frozen=True, slots=True)
class StoredPolicyRevision:
    """Trusted publisher's origin of one exact, content-addressed cache document."""

    policy_resource_id: str
    revision: str
    semantic_digest: str

    def __post_init__(self) -> None:
        if not (
            isinstance(self.policy_resource_id, str)
            and self.policy_resource_id.startswith(("/", "service://"))
            and _extract_policy_name(self.policy_resource_id) is not None
            and not _has_control_or_edge_space(self.policy_resource_id)
            and isinstance(self.revision, str)
            and not _has_control_or_edge_space(self.revision)
            and isinstance(self.semantic_digest, str)
            and _SHA256_RE.fullmatch(self.semantic_digest)
        ):
            raise PolicyValidationError("config")


@dataclass(frozen=True, slots=True)
class PinnedPolicyRef:
    """Pinned primary policy identity and exact revision shared across local and hosted modes.

    Pins only the single primary policy layer (``selected``, ``namedPolicy``, or
    ``builtIn``); it does not pin non-primary hosted layers such as ``requiredPolicy``.
    """

    policy_id: str
    expected_revision: str
    agent_id: str | None = None
    expected_semantic_digest: str | None = None
    target_resource_id: str | None = None

    def __post_init__(self) -> None:
        raw_policy_id: object = self.policy_id
        raw_revision: object = self.expected_revision
        raw_agent_id: object = self.agent_id
        raw_digest: object = self.expected_semantic_digest
        raw_target: object = self.target_resource_id

        if not isinstance(raw_policy_id, str) or _has_control_or_edge_space(
            raw_policy_id
        ):
            raise PolicyValidationError("config")
        if not isinstance(raw_revision, str) or _has_control_or_edge_space(
            raw_revision
        ):
            raise PolicyValidationError("config")
        if raw_agent_id is not None and (
            not isinstance(raw_agent_id, str)
            or _AGENT_ID_RE.fullmatch(raw_agent_id) is None
        ):
            raise PolicyValidationError("config")
        if raw_digest is not None and (
            not isinstance(raw_digest, str) or _SHA256_RE.fullmatch(raw_digest) is None
        ):
            raise PolicyValidationError("config")
        if raw_target is not None:
            if (
                not isinstance(raw_target, str)
                or not _canonical_arm_path(raw_target)
                or _ARM_PROJECT_ID_RE.fullmatch(raw_target) is None
            ):
                raise PolicyValidationError("config")
            if (
                not raw_policy_id.startswith("/")
                or _extract_policy_name(raw_policy_id) is None
            ):
                raise PolicyValidationError("config")
            if raw_digest is None:
                raise PolicyValidationError("config")
            if raw_target.rsplit("/", 2)[0].translate(
                _ARM_CASE
            ) != raw_policy_id.rsplit("/", 2)[0].translate(_ARM_CASE):
                raise PolicyValidationError("config")
        elif _extract_policy_name(raw_policy_id) is None:
            raise PolicyValidationError("config")

    @classmethod
    def from_snapshot(
        cls,
        snapshot: PolicySnapshot,
        *,
        stored_revisions: Mapping[str, StoredPolicyRevision],
        target_resource_id: str | None = None,
    ) -> PinnedPolicyRef:
        """Resolve the publisher's stored origin by the snapshot's content ETag."""
        if not isinstance(snapshot, PolicySnapshot):
            raise PolicyValidationError("config")
        origin = stored_revisions.get(snapshot.etag)
        if origin is None or not _policy_resource_matches(
            snapshot.selection.policy_id, origin.policy_resource_id
        ):
            raise PolicyValidationError("scope")
        return cls(
            policy_id=origin.policy_resource_id,
            expected_revision=origin.revision,
            agent_id=snapshot.selection.agent_id,
            expected_semantic_digest=origin.semantic_digest,
            target_resource_id=target_resource_id,
        )

    @property
    def hosted_profile(self) -> Literal["namedPolicy", "foundryProject"]:
        return (
            "foundryProject" if self.target_resource_id is not None else "namedPolicy"
        )

    def hosted_selectors(self) -> dict[str, str]:
        if self.target_resource_id is not None:
            assert self.expected_semantic_digest is not None
            return {
                "targetResourceId": self.target_resource_id,
                "selectedPolicyId": self.policy_id,
                "selectedPolicyRevision": self.expected_revision,
                "selectedPolicySemanticDigest": self.expected_semantic_digest,
            }
        builtin = _SERVICE_BUILTIN_POLICY_RE.fullmatch(self.policy_id)
        return {"policyId": builtin.group(1) if builtin else self.policy_id}


@dataclass(frozen=True, slots=True)
class HostedUnifiedModerateConfig:
    """Configuration for hosted Unified Moderate (``2026-10-15-preview``)."""

    endpoint: str
    credential: Credential | None = None
    request_timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    allow_insecure_localhost: bool = False
    transport: httpx.AsyncBaseTransport | None = None
    credential_ref: str | None = None
    provider: str | None = None

    def __post_init__(self) -> None:
        raw_endpoint: object = self.endpoint
        if not isinstance(raw_endpoint, str):
            raise PolicyValidationError("config")
        try:
            url = httpx.URL(raw_endpoint)
        except httpx.InvalidURL:
            raise PolicyValidationError("config") from None
        if (
            not url.host
            or url.username
            or url.password
            or url != url.copy_with(query=None, fragment=None)
            or url.scheme not in ("https", "http")
        ):
            raise PolicyValidationError("config")
        raw_insecure: object = self.allow_insecure_localhost
        if not isinstance(raw_insecure, bool):
            raise PolicyValidationError("config")
        if url.scheme == "http":
            try:
                loopback = ipaddress.ip_address(url.host).is_loopback
            except ValueError:
                loopback = False
            if not raw_insecure or not loopback or self.credential is not None:
                raise PolicyValidationError("config")
        elif self.credential is None:
            raise PolicyValidationError("config")
        if self.credential is not None and isinstance(
            self.credential, AuthorizationProvider
        ) == isinstance(self.credential, RequestAuthenticator):
            raise PolicyValidationError("config")
        _validate_timeout(
            self.request_timeout_seconds, maximum=MAX_HOSTED_TIMEOUT_SECONDS
        )
        object.__setattr__(self, "endpoint", str(url).rstrip("/"))


@dataclass(frozen=True, slots=True)
class EvaluatedPolicyLayer:
    """One policy layer recorded in ``extensions.aacs.receipt.evaluatedPolicyLayers``."""

    kind: str
    policy_resource_id: str
    policy_revision: str
    policy_semantic_digest: str
    activated_artifact_digest: str
    decision: Decision


@dataclass(frozen=True, slots=True)
class HostedEvaluationReceipt:
    """Validated ``extensions.aacs.receipt`` from Unified Moderate ``2026-10-15-preview``.

    ``evaluated_policy_layers`` preserves every layer returned by the service
    (the single pinned primary layer plus any non-primary layers such as
    ``requiredPolicy``).
    """

    receipt_version: str
    profile: Literal["namedPolicy", "foundryProject"]
    evaluation_id: str
    attempt: int
    request_binding_digest: str
    evaluated_policy_layers: tuple[EvaluatedPolicyLayer, ...]
    evaluated_intervention_point: str
    required_intervention_points: tuple[str, ...]
    host_profile_version: str
    authenticated_producer_resource_id: str
    target_resource_id: str | None = None
    target_incarnation: str | None = None
    harm_results: Mapping[str, JsonValue] | None = None
    raw: Mapping[str, JsonValue] = field(
        default_factory=lambda: MappingProxyType({}), repr=False
    )


@dataclass(frozen=True, slots=True)
class HybridEvaluationResult:
    """Normalized decision returned by both local and hosted evaluation modes.

    Top-level ``policy_resource_id``, ``policy_revision``, and
    ``policy_semantic_digest`` identify the pinned primary policy layer; in
    hosted mode, inspect ``receipt.evaluated_policy_layers`` for all layers.
    """

    mode: EvaluationMode
    decision: Decision
    verdict: Verdict
    policy_id: str
    policy_revision: str
    policy_resource_id: str | None = None
    policy_semantic_digest: str | None = None
    receipt: HostedEvaluationReceipt | None = None

    @property
    def allowed(self) -> bool:
        """True only when the verdict decision permits proceeding."""
        return self.decision.value in ("allow", "transform")

    @property
    def reason(self) -> str | None:
        return self.verdict.reason

    @property
    def message(self) -> str | None:
        return self.verdict.message


def _parse_verdict(raw: object) -> Verdict:
    from agent_hooks import Verdict, canonical_json
    from agent_hooks import _core as _hooks_core

    if not isinstance(raw, dict):
        raise HostedEvaluationError("Hosted response verdict must be a JSON object")
    raw_dict = cast(dict[str, JsonValue], raw)
    if raw_dict.keys() - _ALLOWED_VERDICT_KEYS:
        raise HostedEvaluationError("Hosted response verdict contains unknown members")
    raw_warnings = raw_dict.get("warnings")
    if raw_warnings is not None:
        if not isinstance(raw_warnings, list):
            raise HostedEvaluationError("Hosted response warnings must be a list")
        for item in raw_warnings:
            if not isinstance(item, dict) or item.keys() - {"reason", "message"}:
                raise HostedEvaluationError(
                    "Hosted response warning contains unsupported members"
                )
            warning_reason = item.get("reason")
            if isinstance(warning_reason, str) and warning_reason.startswith(
                "host_error:"
            ):
                raise HostedEvaluationError(
                    "Hosted response warning carries reserved host_error reason"
                )
    raw_evidence = raw_dict.get("evidence")
    if raw_evidence is not None:
        if not isinstance(raw_evidence, dict) or raw_evidence.keys() - {
            "artefact",
            "verification_pointers",
        }:
            raise HostedEvaluationError(
                "Hosted response evidence contains unsupported members"
            )
        artefact = raw_evidence.get("artefact")
        if artefact is not None and not isinstance(artefact, str):
            raise HostedEvaluationError(
                "Hosted response evidence.artefact must be a string or null"
            )
        pointers = raw_evidence.get("verification_pointers")
        if pointers is not None and (
            not isinstance(pointers, dict)
            or not all(isinstance(v, str) for v in pointers.values())
        ):
            raise HostedEvaluationError(
                "Hosted response evidence.verification_pointers must be a string map"
            )
        try:
            evidence_bytes = len(canonical_json(raw_evidence).encode("utf-8"))
        except (ValueError, TypeError):
            raise HostedEvaluationError("Hosted response evidence is invalid") from None
        if evidence_bytes > MAX_EVIDENCE_CANONICAL_BYTES:
            raise HostedEvaluationError(
                "Hosted response evidence exceeds canonical size limit"
            )
    normalized: dict[str, JsonValue] = dict(raw_dict)
    raw_transform = raw_dict.get("transform")
    if raw_transform is not None:
        if not isinstance(raw_transform, dict) or raw_transform.keys() - {
            "path",
            "value",
        }:
            raise HostedEvaluationError(
                "Hosted response transform contains unsupported members"
            )
        transform_path = raw_transform.get("path")
        if (
            not isinstance(transform_path, str)
            or _TRANSFORM_PATH_RE.match(transform_path) is None
        ):
            raise HostedEvaluationError(
                "Hosted response transform.path must be rooted at $target"
            )
        if "value" not in raw_transform:
            normalized["transform"] = {"path": transform_path, "value": None}
    try:
        _hooks_core.validate_verdict(json.dumps(normalized, allow_nan=False))
        return Verdict.from_wire(normalized)
    except (ValueError, TypeError, KeyError):
        raise HostedEvaluationError("Hosted response verdict is invalid") from None


def _require_nonempty_str(value: object, field_name: str) -> str:
    if not isinstance(value, str) or not value:
        raise HostedEvaluationError(f"Hosted receipt field {field_name!r} is invalid")
    return value


def _validate_harm_results(raw: object) -> Mapping[str, JsonValue]:
    if not isinstance(raw, dict):
        raise HostedEvaluationError("Hosted receipt harmResults must be a JSON object")
    validated: dict[str, JsonValue] = {}
    for category, entry in cast(dict[str, JsonValue], raw).items():
        if not category or not isinstance(entry, dict):
            raise HostedEvaluationError(
                "Hosted receipt harmResults entries must be objects"
            )
        if not isinstance(entry.get("blocked"), bool) or not isinstance(
            entry.get("detected"), bool
        ):
            raise HostedEvaluationError(
                "Hosted receipt harmResults entry missing boolean blocked/detected"
            )
        severity = entry.get("severity")
        if severity is not None and not isinstance(severity, str):
            raise HostedEvaluationError(
                "Hosted receipt harmResults severity must be a string"
            )
        numeric_severity = entry.get("numericSeverity")
        if numeric_severity is not None and (
            isinstance(numeric_severity, bool)
            or not isinstance(numeric_severity, int)
            or not 0 <= numeric_severity <= 7
        ):
            raise HostedEvaluationError(
                "Hosted receipt harmResults numericSeverity must be an integer in 0..7"
            )
        details = entry.get("details")
        if details is not None and (
            not isinstance(details, list)
            or not all(
                isinstance(detail, dict)
                and isinstance(detail.get("detected"), bool)
                and isinstance(detail.get("id"), str)
                and bool(detail.get("id"))
                for detail in details
            )
        ):
            raise HostedEvaluationError(
                "Hosted receipt harmResults details must contain {detected, id}"
            )
        for text_field in ("url", "license"):
            text_value = entry.get(text_field)
            if text_value is not None and not isinstance(text_value, str):
                raise HostedEvaluationError(
                    f"Hosted receipt harmResults {text_field} must be a string"
                )
        validated[category] = entry
    return MappingProxyType(validated)


def _parse_layer(raw: object) -> EvaluatedPolicyLayer:
    from agent_hooks import Decision

    if not isinstance(raw, dict):
        raise HostedEvaluationError(
            "Hosted receipt evaluatedPolicyLayers items must be objects"
        )
    layer = cast(dict[str, JsonValue], raw)
    if layer.keys() - {
        "kind",
        "policyResourceId",
        "policyRevision",
        "policySemanticDigest",
        "activatedArtifactDigest",
        "decision",
    }:
        raise HostedEvaluationError("Hosted receipt layer contains unexpected members")
    kind = _require_nonempty_str(layer.get("kind"), "evaluatedPolicyLayers[].kind")
    resource_id = _require_nonempty_str(
        layer.get("policyResourceId"), "evaluatedPolicyLayers[].policyResourceId"
    )
    revision = _require_nonempty_str(
        layer.get("policyRevision"), "evaluatedPolicyLayers[].policyRevision"
    )
    if (
        not _canonical_arm_path(resource_id)
        and _SERVICE_BUILTIN_POLICY_RE.fullmatch(resource_id) is None
    ) or _has_control_or_edge_space(revision):
        raise HostedEvaluationError(
            "Hosted receipt layer identity or revision is invalid"
        )
    semantic_digest = _require_nonempty_str(
        layer.get("policySemanticDigest"),
        "evaluatedPolicyLayers[].policySemanticDigest",
    )
    if _SHA256_RE.fullmatch(semantic_digest) is None:
        raise HostedEvaluationError(
            "Hosted receipt evaluatedPolicyLayers[].policySemanticDigest is invalid"
        )
    artifact_digest = _require_nonempty_str(
        layer.get("activatedArtifactDigest"),
        "evaluatedPolicyLayers[].activatedArtifactDigest",
    )
    if _SHA256_RE.fullmatch(artifact_digest) is None:
        raise HostedEvaluationError(
            "Hosted receipt evaluatedPolicyLayers[].activatedArtifactDigest is invalid"
        )
    decision_raw = layer.get("decision")
    if not isinstance(decision_raw, str):
        raise HostedEvaluationError(
            "Hosted receipt evaluatedPolicyLayers[].decision is invalid"
        )
    try:
        decision = Decision(decision_raw)
    except ValueError:
        raise HostedEvaluationError(
            "Hosted receipt evaluatedPolicyLayers[].decision is invalid"
        ) from None
    return EvaluatedPolicyLayer(
        kind=kind,
        policy_resource_id=resource_id,
        policy_revision=revision,
        policy_semantic_digest=semantic_digest,
        activated_artifact_digest=artifact_digest,
        decision=decision,
    )


def _verify_hosted_envelope(
    decoded: JsonValue,
    *,
    policy: PinnedPolicyRef,
    point: str,
    expected_binding_digest: str,
) -> tuple[Verdict, EvaluatedPolicyLayer, HostedEvaluationReceipt]:
    from agent_hooks import Decision, canonical_json

    if not isinstance(decoded, dict) or decoded.keys() != {"verdict", "extensions"}:
        raise HostedEvaluationError(
            "Hosted response must contain only 'verdict' and 'extensions'"
        )
    verdict = _parse_verdict(decoded["verdict"])

    extensions = decoded["extensions"]
    if not isinstance(extensions, dict):
        raise HostedEvaluationError("Hosted response extensions must be a JSON object")
    try:
        extensions_bytes = len(canonical_json(extensions).encode("utf-8"))
    except (ValueError, TypeError):
        raise HostedEvaluationError("Hosted response extensions are invalid") from None
    if extensions_bytes > MAX_EXTENSIONS_CANONICAL_BYTES:
        raise HostedEvaluationError(
            "Hosted response extensions exceed canonical byte limit"
        )

    aacs = extensions.get("aacs")
    if not isinstance(aacs, dict) or aacs.keys() != {"receipt"}:
        raise HostedEvaluationError("Hosted response missing extensions.aacs")
    receipt_raw = aacs.get("receipt")
    if not isinstance(receipt_raw, dict):
        raise HostedEvaluationError("Hosted response missing extensions.aacs.receipt")

    receipt_version = receipt_raw.get("receiptVersion")
    if receipt_version != UNIFIED_MODERATE_API_VERSION:
        raise HostedEvaluationError("Unsupported hosted receiptVersion")

    expected_profile = policy.hosted_profile
    profile = receipt_raw.get("profile")
    if profile != expected_profile:
        raise HostedEvaluationError("Hosted receipt profile does not match the request")
    receipt_fields = {
        "receiptVersion",
        "profile",
        "evaluationId",
        "attempt",
        "requestBinding",
        "evaluatedPolicyLayers",
        "evaluatedInterventionPoint",
        "requiredInterventionPoints",
        "hostProfileVersion",
        "authenticatedProducerResourceId",
        "harmResults",
    }
    if expected_profile == "foundryProject":
        receipt_fields.update(("targetResourceId", "targetIncarnation"))
    if receipt_raw.keys() - receipt_fields:
        raise HostedEvaluationError("Hosted receipt contains unexpected members")

    evaluation_id = _require_nonempty_str(
        receipt_raw.get("evaluationId"), "evaluationId"
    )
    attempt = receipt_raw.get("attempt")
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1:
        raise HostedEvaluationError("Hosted receipt attempt must be a positive integer")

    request_binding = receipt_raw.get("requestBinding")
    if not isinstance(request_binding, dict):
        raise HostedEvaluationError("Hosted receipt missing requestBinding")
    if (
        request_binding.keys() != {"algorithm", "canonicalization", "digest"}
        or request_binding.get("algorithm") != "sha256"
        or request_binding.get("canonicalization") != "rfc8785"
        or request_binding.get("digest") != expected_binding_digest
    ):
        raise HostedEvaluationError(
            "Hosted receipt requestBinding does not match the submitted request"
        )

    evaluated_point = receipt_raw.get("evaluatedInterventionPoint")
    if evaluated_point != point:
        raise HostedEvaluationError(
            "Hosted receipt evaluatedInterventionPoint does not match the request"
        )

    required_points_raw = receipt_raw.get("requiredInterventionPoints")
    if not isinstance(required_points_raw, list) or not all(
        isinstance(item, str) and item in AGENT_INTERCEPTION_POINTS
        for item in required_points_raw
    ):
        raise HostedEvaluationError(
            "Hosted receipt requiredInterventionPoints is invalid"
        )
    required_points = tuple(cast(list[str], required_points_raw))

    host_profile_version = _require_nonempty_str(
        receipt_raw.get("hostProfileVersion"), "hostProfileVersion"
    )
    authenticated_producer = _require_nonempty_str(
        receipt_raw.get("authenticatedProducerResourceId"),
        "authenticatedProducerResourceId",
    )

    target_resource_id: str | None = None
    target_incarnation: str | None = None
    if expected_profile == "foundryProject":
        target_resource_id = _require_nonempty_str(
            receipt_raw.get("targetResourceId"), "targetResourceId"
        )
        assert policy.target_resource_id is not None
        if target_resource_id.translate(
            _ARM_CASE
        ) != policy.target_resource_id.translate(_ARM_CASE):
            raise HostedEvaluationError(
                "Hosted receipt targetResourceId does not match requested project"
            )
        target_incarnation = _require_nonempty_str(
            receipt_raw.get("targetIncarnation"), "targetIncarnation"
        )
        if _UUID_RE.fullmatch(target_incarnation) is None:
            raise HostedEvaluationError(
                "Hosted receipt targetIncarnation must be a lowercase UUID"
            )

    raw_layers = receipt_raw.get("evaluatedPolicyLayers")
    if not isinstance(raw_layers, list) or not raw_layers:
        raise PolicyRevisionMismatchError(
            "Hosted receipt missing evaluatedPolicyLayers for pinned policy",
            policy_id=policy.policy_id,
            expected_revision=policy.expected_revision,
            actual_revision=None,
            expected_semantic_digest=policy.expected_semantic_digest,
        )

    primary_kinds = {"selected", "builtIn", "namedPolicy"}
    raw_primary_layers = [
        item
        for item in raw_layers
        if isinstance(item, dict)
        and isinstance(item.get("kind"), str)
        and item.get("kind") in primary_kinds
    ]
    if not raw_primary_layers:
        tuple(_parse_layer(item) for item in raw_layers)
        raise HostedEvaluationError(
            "Hosted receipt did not evaluate the pinned primary policy layer "
            "for this interception point"
        )
    if len(raw_primary_layers) > 1:
        raise PolicyRevisionMismatchError(
            "Hosted receipt must contain exactly one primary policy layer",
            policy_id=policy.policy_id,
            expected_revision=policy.expected_revision,
            actual_revision=None,
            expected_semantic_digest=policy.expected_semantic_digest,
        )

    raw_primary = raw_primary_layers[0]
    actual_resource_id = raw_primary.get("policyResourceId")
    actual_revision = raw_primary.get("policyRevision")
    actual_digest = raw_primary.get("policySemanticDigest")
    is_builtin = policy.policy_id.startswith("service://")
    expected_layer_kind = (
        "selected"
        if expected_profile == "foundryProject"
        else ("builtIn" if is_builtin else "namedPolicy")
    )
    if (
        raw_primary.get("kind") != expected_layer_kind
        or not isinstance(actual_resource_id, str)
        or not _policy_resource_matches(policy.policy_id, actual_resource_id)
        or (
            expected_profile == "namedPolicy"
            and not is_builtin
            and (
                not actual_resource_id.startswith("/")
                or (
                    not policy.policy_id.startswith("/")
                    and actual_resource_id.rsplit("/", 2)[0].translate(_ARM_CASE)
                    != authenticated_producer.translate(_ARM_CASE)
                )
            )
        )
    ):
        raise PolicyRevisionMismatchError(
            "Hosted receipt evaluated a different policy than pinned",
            policy_id=policy.policy_id,
            expected_revision=policy.expected_revision,
            actual_revision=(
                actual_revision if isinstance(actual_revision, str) else None
            ),
            actual_policy_id=(
                actual_resource_id if isinstance(actual_resource_id, str) else None
            ),
            expected_semantic_digest=policy.expected_semantic_digest,
            actual_semantic_digest=(
                actual_digest if isinstance(actual_digest, str) else None
            ),
        )

    if not isinstance(actual_revision, str) or not actual_revision:
        raise PolicyRevisionMismatchError(
            "Hosted receipt omitted policyRevision for pinned policy",
            policy_id=policy.policy_id,
            expected_revision=policy.expected_revision,
            actual_revision=None,
            actual_policy_id=actual_resource_id,
            expected_semantic_digest=policy.expected_semantic_digest,
            actual_semantic_digest=(
                actual_digest if isinstance(actual_digest, str) else None
            ),
        )

    if actual_revision != policy.expected_revision:
        raise PolicyRevisionMismatchError(
            "Hosted policyRevision does not match the pinned revision",
            policy_id=policy.policy_id,
            expected_revision=policy.expected_revision,
            actual_revision=actual_revision,
            actual_policy_id=actual_resource_id,
            expected_semantic_digest=policy.expected_semantic_digest,
            actual_semantic_digest=(
                actual_digest if isinstance(actual_digest, str) else None
            ),
        )

    if policy.expected_semantic_digest is not None and (
        not isinstance(actual_digest, str)
        or actual_digest != policy.expected_semantic_digest
    ):
        raise PolicyRevisionMismatchError(
            "Hosted policySemanticDigest does not match pinned semantic digest",
            policy_id=policy.policy_id,
            expected_revision=policy.expected_revision,
            actual_revision=actual_revision,
            actual_policy_id=actual_resource_id,
            expected_semantic_digest=policy.expected_semantic_digest,
            actual_semantic_digest=(
                actual_digest if isinstance(actual_digest, str) else None
            ),
        )

    layers = tuple(_parse_layer(item) for item in raw_layers)
    primary = next(layer for layer in layers if layer.kind == expected_layer_kind)
    identities: dict[str, tuple[str, str, str, Decision]] = {}
    for layer in layers:
        identity = layer.policy_resource_id
        if identity.startswith("/"):
            identity = identity.translate(_ARM_CASE)
        evaluated = (
            layer.policy_revision,
            layer.policy_semantic_digest,
            layer.activated_artifact_digest,
            layer.decision,
        )
        if identities.setdefault(identity, evaluated) != evaluated:
            raise HostedEvaluationError(
                "Hosted receipt contains conflicting evaluations of the same policy"
            )
    decisions = {layer.decision for layer in layers}
    aggregate = (
        Decision.DENY
        if Decision.DENY in decisions
        else Decision.TRANSFORM
        if Decision.TRANSFORM in decisions
        else Decision.ALLOW
    )
    if verdict.decision != aggregate or (
        aggregate is Decision.TRANSFORM
        and (len(identities) != 1 or point in {"agent_startup", "agent_shutdown"})
    ):
        raise HostedEvaluationError(
            "Hosted verdict conflicts with the evaluated policy layers or point"
        )

    harm_results_raw = receipt_raw.get("harmResults")
    harm_results = (
        _validate_harm_results(harm_results_raw)
        if harm_results_raw is not None
        else None
    )

    receipt = HostedEvaluationReceipt(
        receipt_version=UNIFIED_MODERATE_API_VERSION,
        profile=expected_profile,
        evaluation_id=evaluation_id,
        attempt=attempt,
        request_binding_digest=expected_binding_digest,
        evaluated_policy_layers=layers,
        evaluated_intervention_point=point,
        required_intervention_points=required_points,
        host_profile_version=host_profile_version,
        authenticated_producer_resource_id=authenticated_producer,
        target_resource_id=target_resource_id,
        target_incarnation=target_incarnation,
        harm_results=harm_results,
        raw=MappingProxyType(dict(receipt_raw)),
    )
    return verdict, primary, receipt


def _extract_error_code(response: httpx.Response, body: bytes) -> str | None:
    header_code = response.headers.get("x-ms-error-code")
    body_code: str | None = None
    if body:
        try:
            decoded = _decode_strict_json(body)
        except (ValueError, TypeError, UnicodeError):
            decoded = None
        if isinstance(decoded, dict):
            error = decoded.get("error")
            if isinstance(error, dict):
                raw_code = error.get("code")
                if isinstance(raw_code, str) and 0 < len(raw_code) <= 128:
                    body_code = raw_code
    code = body_code or header_code
    if code in _REVISION_MISMATCH_ERROR_CODES or code in (
        "InvalidRequest",
        "Unauthorized",
        "Forbidden",
        "NativeRouteDisabled",
        "TooManyRequests",
        "InternalError",
        "PolicyLayerUnavailable",
        "PolicyFenceChanged",
        "UnsupportedCapability",
        "SelectedPolicyRevisionRequired",
    ):
        return code
    return None


class HybridPolicyEvaluator:
    """Explicit local/hosted evaluator sharing PR #151 storage and pinned revisions.

    Callers select ``EvaluationMode.LOCAL`` or ``EvaluationMode.HOSTED`` per call.
    There is no implicit or automatic fallback between modes.
    """

    def __init__(
        self,
        *,
        local_store: LocalPolicyStore | None = None,
        stored_revisions: Mapping[str, StoredPolicyRevision] | None = None,
        hosted: HostedUnifiedModerateConfig | None = None,
    ) -> None:
        if local_store is None and hosted is None:
            raise PolicyValidationError("config")
        if local_store is not None and not isinstance(local_store, LocalPolicyStore):
            raise PolicyValidationError("config")
        if hosted is not None and not isinstance(hosted, HostedUnifiedModerateConfig):
            raise PolicyValidationError("config")
        self._local_store = local_store
        self._stored_revisions = dict(stored_revisions or {})
        self._hosted_config = hosted
        self._closed = False
        self._hosted_client: httpx.AsyncClient | None = None
        if hosted is not None:
            client = httpx.AsyncClient(
                auth=(
                    RequestAuthentication(
                        hosted.credential,
                        credential_ref=hosted.credential_ref,
                        provider=hosted.provider,
                    )
                    if hosted.credential is not None
                    else None
                ),
                timeout=hosted.request_timeout_seconds,
                trust_env=False,
                follow_redirects=False,
                limits=httpx.Limits(max_connections=4, max_keepalive_connections=4),
                transport=hosted.transport,
            )
            client.cookies.jar.set_policy(_NoCookies())
            self._hosted_client = client

    async def __aenter__(self) -> Self:
        if self._closed:
            raise PolicyUsageError("Hybrid policy evaluator is closed")
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close the owned hosted HTTP client; local_store remains caller-owned."""
        self._closed = True
        if self._hosted_client is not None:
            await self._hosted_client.aclose()

    async def evaluate(
        self,
        *,
        mode: EvaluationMode | Literal["local", "hosted"],
        policy: PinnedPolicyRef,
        point: str,
        context: Mapping[str, JsonValue],
        timeout_seconds: float | None = None,
    ) -> HybridEvaluationResult:
        """Evaluate ``context`` at ``point`` in the explicitly requested mode."""
        if self._closed:
            raise PolicyUsageError("Hybrid policy evaluator is closed")
        resolved_mode = _parse_mode(mode)
        if not isinstance(policy, PinnedPolicyRef):
            raise PolicyValidationError("config")
        raw_point: object = point
        if not isinstance(raw_point, str) or raw_point not in AGENT_INTERCEPTION_POINTS:
            raise PolicyValidationError("schema")

        if resolved_mode is EvaluationMode.LOCAL:
            return await self._evaluate_local(
                policy=policy,
                point=raw_point,
                context=context,
                timeout_seconds=timeout_seconds,
            )
        return await self._evaluate_hosted(
            policy=policy,
            point=raw_point,
            context=context,
            timeout_seconds=timeout_seconds,
        )

    async def _evaluate_local(
        self,
        *,
        policy: PinnedPolicyRef,
        point: str,
        context: Mapping[str, JsonValue],
        timeout_seconds: float | None,
    ) -> HybridEvaluationResult:
        if self._local_store is None:
            raise PolicyUsageError("Local evaluation mode is not configured")
        effective_timeout = (
            DEFAULT_TIMEOUT_SECONDS
            if timeout_seconds is None
            else _validate_timeout(timeout_seconds, maximum=MAX_LOCAL_TIMEOUT_SECONDS)
        )
        captured, _ = _freeze_context(
            context, point, require_agent_hooks_envelope=False
        )
        lookup_agent_id = (
            policy.agent_id if policy.agent_id is not None else policy.policy_id
        )
        snapshot = self._local_store.get_policy(lookup_agent_id)
        origin = self._stored_revisions.get(snapshot.etag)
        if (
            origin is None
            or snapshot.selection.agent_id != lookup_agent_id
            or not _policy_resource_matches(
                snapshot.selection.policy_id, origin.policy_resource_id
            )
            or not _policy_resource_matches(policy.policy_id, origin.policy_resource_id)
            or origin.revision != policy.expected_revision
            or (
                policy.expected_semantic_digest is not None
                and origin.semantic_digest != policy.expected_semantic_digest
            )
        ):
            raise PolicyRevisionMismatchError(
                "Local cached policy origin is missing or does not match the pinned policy",
                policy_id=policy.policy_id,
                expected_revision=policy.expected_revision,
                actual_revision=origin.revision if origin else None,
                actual_policy_id=origin.policy_resource_id if origin else None,
                expected_semantic_digest=policy.expected_semantic_digest,
                actual_semantic_digest=origin.semantic_digest if origin else None,
            )

        verdict = await evaluate_policy_snapshot(
            snapshot,
            point,
            captured,
            timeout_seconds=effective_timeout,
        )
        self._local_store.assert_current(lookup_agent_id, snapshot)
        _LOG.info(
            "hybrid_policy_evaluated",
            extra={
                "mode": EvaluationMode.LOCAL.value,
                "policy_id": policy.policy_id,
                "policy_revision": origin.revision,
                "decision": verdict.decision.value,
            },
        )
        return HybridEvaluationResult(
            mode=EvaluationMode.LOCAL,
            decision=verdict.decision,
            verdict=verdict,
            policy_id=policy.policy_id,
            policy_revision=origin.revision,
            policy_resource_id=origin.policy_resource_id,
            policy_semantic_digest=origin.semantic_digest,
            receipt=None,
        )

    async def _evaluate_hosted(
        self,
        *,
        policy: PinnedPolicyRef,
        point: str,
        context: Mapping[str, JsonValue],
        timeout_seconds: float | None,
    ) -> HybridEvaluationResult:
        if self._hosted_client is None or self._hosted_config is None:
            raise PolicyUsageError("Hosted evaluation mode is not configured")
        effective_timeout = (
            self._hosted_config.request_timeout_seconds
            if timeout_seconds is None
            else _validate_timeout(timeout_seconds, maximum=MAX_HOSTED_TIMEOUT_SECONDS)
        )
        captured, body_bytes = _freeze_context(
            context, point, require_agent_hooks_envelope=True
        )
        try:
            from agent_hooks import _core as _hooks_core
        except ImportError as exc:
            raise PolicyUsageError(
                "October hosted evaluation requires agent-hooks-sdk==0.1.0b3"
            ) from exc
        selectors = policy.hosted_selectors()
        try:
            expected_binding_digest = compute_request_binding_digest(
                captured, selectors, api_version=UNIFIED_MODERATE_API_VERSION
            )
        except (ValueError, TypeError):
            raise PolicyValidationError("json") from None

        params: dict[str, str] = {"api-version": UNIFIED_MODERATE_API_VERSION}
        params.update(selectors)
        headers = {
            "Accept": "application/json",
            "Accept-Encoding": "identity",
            "Content-Type": "application/json",
            "X-Request-ID": uuid.uuid4().hex,
        }
        url = f"{self._hosted_config.endpoint}{UNIFIED_MODERATE_PATH}"

        try:
            async with asyncio.timeout(effective_timeout):
                async with self._hosted_client.stream(
                    "POST",
                    url,
                    params=params,
                    headers=headers,
                    content=body_bytes,
                    timeout=effective_timeout,
                ) as response:
                    status = response.status_code
                    content_encoding = (
                        response.headers.get("Content-Encoding", "").strip().lower()
                    )
                    if content_encoding not in ("", "identity"):
                        raise HostedEvaluationError(
                            "Hosted response must not use non-identity Content-Encoding",
                            status_code=status,
                        )
                    content_length = response.headers.get("Content-Length")
                    if content_length is not None:
                        if re.fullmatch(r"[0-9]{1,10}", content_length) is None:
                            raise HostedEvaluationError(
                                "Hosted response has invalid Content-Length header",
                                status_code=status,
                            )
                        if int(content_length) > MAX_UNIFIED_MODERATE_BYTES:
                            raise HostedEvaluationError(
                                "Hosted response exceeds 1 MiB transport limit",
                                status_code=status,
                            )
                    response_body = bytearray()
                    async for chunk in response.aiter_bytes(chunk_size=65536):
                        response_body.extend(chunk)
                        if len(response_body) > MAX_UNIFIED_MODERATE_BYTES:
                            raise HostedEvaluationError(
                                "Hosted response exceeds 1 MiB transport limit",
                                status_code=status,
                            )
                    raw_bytes = bytes(response_body)

                    if status != 200:
                        error_code = _extract_error_code(response, raw_bytes)
                        if (
                            status == 409
                            and error_code in _REVISION_MISMATCH_ERROR_CODES
                        ):
                            raise PolicyRevisionMismatchError(
                                "Hosted evaluation rejected the pinned revision",
                                policy_id=policy.policy_id,
                                expected_revision=policy.expected_revision,
                                actual_revision=None,
                                expected_semantic_digest=policy.expected_semantic_digest,
                                error_code=error_code,
                            )
                        raise HostedEvaluationError(
                            f"Hosted Unified Moderate failed with HTTP {status}",
                            status_code=status,
                            error_code=error_code,
                        )

                    content_type = response.headers.get("Content-Type", "").lower()
                    parts = [part.strip() for part in content_type.split(";")]
                    if parts not in (
                        ["application/json"],
                        ["application/json", "charset=utf-8"],
                    ):
                        raise HostedEvaluationError(
                            "Hosted response Content-Type must be application/json",
                            status_code=status,
                        )
        except (HostedEvaluationError, PolicyRevisionMismatchError):
            raise
        except PolicySourceError as error:
            raise HostedEvaluationError(
                f"Hosted authentication failed: {error.code}",
                error_code=error.code,
            ) from None
        except (TimeoutError, httpx.TimeoutException):
            raise HostedEvaluationError(
                "Hosted Unified Moderate request timed out",
                error_code="timeout",
            ) from None
        except Exception:  # noqa: BLE001 - custom transport errors can contain credentials.
            raise HostedEvaluationError(
                "Hosted Unified Moderate transport failed",
                error_code="transport",
            ) from None

        try:
            decoded = _decode_strict_json(
                raw_bytes,
                max_bytes=MAX_UNIFIED_MODERATE_BYTES,
                max_depth=MAX_UNIFIED_MODERATE_DEPTH,
            )
        except (ValueError, TypeError, UnicodeError):
            raise HostedEvaluationError(
                "Hosted Unified Moderate returned malformed JSON",
                status_code=200,
            ) from None

        verdict, primary, receipt = _verify_hosted_envelope(
            decoded,
            policy=policy,
            point=point,
            expected_binding_digest=expected_binding_digest,
        )
        if verdict.transform is not None:
            try:
                _hooks_core.validate_transform_ctx(
                    body_bytes.decode("utf-8"),
                    verdict.transform.path,
                    json.dumps(verdict.transform.value, allow_nan=False),
                )
            except ValueError:
                raise HostedEvaluationError(
                    "Hosted transform is invalid for the submitted context"
                ) from None
        _LOG.info(
            "hybrid_policy_evaluated",
            extra={
                "mode": EvaluationMode.HOSTED.value,
                "policy_id": policy.policy_id,
                "policy_revision": primary.policy_revision,
                "decision": verdict.decision.value,
            },
        )
        return HybridEvaluationResult(
            mode=EvaluationMode.HOSTED,
            decision=verdict.decision,
            verdict=verdict,
            policy_id=policy.policy_id,
            policy_revision=primary.policy_revision,
            policy_resource_id=primary.policy_resource_id,
            policy_semantic_digest=primary.policy_semantic_digest,
            receipt=receipt,
        )
