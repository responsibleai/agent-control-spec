# Copyright (c) Microsoft. All rights reserved.

"""Agent Hooks 0.8 wire types for the Python ACS SDK.

Every ACS evaluation boundary emits and validates Agent Hooks 0.8
(``spec: "agent-hooks/0.8"``) payloads through the native Rust
``agent_hooks::v08`` schema layer. Transforms carry whole-member
replacements (for example ``{"args": ...}`` at ``pre_tool_call`` or
``{"input": ...}`` at ``input``), never 0.1 ``{path, value}`` edits.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from decimal import Decimal
from enum import Enum
from types import MappingProxyType
from typing import Any, Final

from agent_control_spec import _native

AGENT_HOOKS_SPEC: Final[str] = "agent-hooks/0.8"
_EXTENSION_KEY_RE: Final[re.Pattern[str]] = re.compile(r"\A[a-z][a-z0-9_]*\Z")
_MAX_EXTENSIONS_BYTES: Final[int] = 65_536
_MAX_SAFE_INT: Final[int] = (1 << 53) - 1


class InterceptionPoint(str, Enum):
    """Closed Agent Hooks 0.8 interception points."""

    AGENT_STARTUP = "agent_startup"
    INPUT = "input"
    PRE_MODEL_CALL = "pre_model_call"
    POST_MODEL_CALL = "post_model_call"
    PRE_TOOL_CALL = "pre_tool_call"
    POST_TOOL_CALL = "post_tool_call"
    OUTPUT = "output"
    AGENT_SHUTDOWN = "agent_shutdown"


class Decision(str, Enum):
    """Agent Hooks 0.8 verdict decisions."""

    ALLOW = "allow"
    DENY = "deny"
    TRANSFORM = "transform"


def validate_agent_id(agent_id: str | None) -> str | None:
    """Validate an optional host-configured trusted agent identifier."""
    if agent_id is None:
        return None
    if not isinstance(agent_id, str):
        raise TypeError("agent_id must be a string or None")
    if not agent_id.strip():
        raise ValueError("agent_id must not be empty or whitespace when provided")
    return agent_id


def _reject_non_finite_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant is forbidden: {token}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def _parse_ijson_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(f"non-finite JSON number: {token}")
    if Decimal(token) != Decimal(str(value)):
        raise ValueError(f"inexact JSON number: {token}")
    return value


def _loads_strict_json(raw: str) -> Any:
    return json.loads(
        raw,
        parse_float=_parse_ijson_float,
        parse_constant=_reject_non_finite_constant,
        object_pairs_hook=_reject_duplicate_keys,
    )


def _check_ijson_value(value: Any) -> None:
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if value < -_MAX_SAFE_INT or value > _MAX_SAFE_INT:
            raise ValueError("integer outside I-JSON safe range")
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("non-finite float in JSON value")
        return
    if isinstance(value, str):
        # Reject lone UTF-16 surrogates per RFC 7493 / Agent Hooks 0.8 §5.5.
        value.encode("utf-8")
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("JSON object keys must be strings")
            key.encode("utf-8")
            _check_ijson_value(item)
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _check_ijson_value(item)
        return
    raise TypeError(f"value of type {type(value).__name__} is not valid JSON")


def _freeze_json_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        frozen_map: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("JSON object keys must be strings")
            frozen_map[key] = _freeze_json_value(item)
        return MappingProxyType(frozen_map)
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_json_value(item) for item in value)
    return value


def _thaw_json_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        thawed: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("JSON object keys must be strings")
            thawed[key] = _thaw_json_value(item)
        return thawed
    if isinstance(value, tuple):
        return [_thaw_json_value(item) for item in value]
    if isinstance(value, list):
        return [_thaw_json_value(item) for item in value]
    return value


def _optional_str(data: Mapping[str, Any], key: str) -> str | None:
    if key not in data:
        return None
    value = data[key]
    if not isinstance(value, str):
        raise TypeError(f"{key} must be a string")
    return value


def _optional_mapping(data: Mapping[str, Any], key: str) -> Mapping[str, Any] | None:
    if key not in data:
        return None
    value = data[key]
    if not isinstance(value, Mapping):
        raise TypeError(f"{key} must be a JSON object")
    frozen = _freeze_json_value(value)
    assert isinstance(frozen, Mapping)
    return frozen


@dataclass(frozen=True, slots=True)
class HookWarning:
    """One non-blocking warning attached to an Agent Hooks 0.8 verdict."""

    reason: str | None = None
    message: str | None = None

    def __post_init__(self) -> None:
        if self.reason is not None and not isinstance(self.reason, str):
            raise TypeError("warning reason must be a string or None")
        if self.message is not None and not isinstance(self.message, str):
            raise TypeError("warning message must be a string or None")

    def to_wire(self) -> dict[str, Any]:
        wire: dict[str, Any] = {}
        if self.reason is not None:
            wire["reason"] = self.reason
        if self.message is not None:
            wire["message"] = self.message
        return wire

    @classmethod
    def from_wire(cls, data: Mapping[str, Any]) -> HookWarning:
        if not isinstance(data, Mapping):
            raise TypeError("warning must be a mapping")
        return cls(
            reason=_optional_str(data, "reason"),
            message=_optional_str(data, "message"),
        )


def _optional_str_tuple(data: Mapping[str, Any], key: str) -> tuple[str, ...]:
    if key not in data:
        return ()
    value = data[key]
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        raise TypeError(f"{key} must be a sequence of strings")
    items: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise TypeError(f"{key} entries must be strings")
        items.append(item)
    return tuple(items)


def _validate_extensions(data: Mapping[str, Any]) -> Mapping[str, Any] | None:
    if "extensions" not in data:
        return None
    raw_ext = data["extensions"]
    if not isinstance(raw_ext, Mapping):
        raise TypeError("hook response 'extensions' must be a JSON object")
    for key in raw_ext:
        if not isinstance(key, str) or _EXTENSION_KEY_RE.fullmatch(key) is None:
            raise ValueError(
                f"hook response extension key {key!r} must match ^[a-z][a-z0-9_]*$"
            )
    thawed = _thaw_json_value(raw_ext)
    _check_ijson_value(thawed)
    serialized = json.dumps(
        thawed, allow_nan=False, ensure_ascii=False, separators=(",", ":")
    )
    if _native.canonical_json_len(serialized) > _MAX_EXTENSIONS_BYTES:
        raise ValueError(
            f"hook response 'extensions' exceeds {_MAX_EXTENSIONS_BYTES} canonical bytes"
        )
    frozen = _freeze_json_value(raw_ext)
    assert isinstance(frozen, Mapping)
    return frozen


@dataclass(frozen=True, slots=True)
class HookVerdict:
    """Final Agent Hooks 0.8 verdict object (the ``verdict`` member of a hook response)."""

    decision: Decision
    reason: str | None = None
    message: str | None = None
    transform: Mapping[str, Any] | None = None
    warnings: tuple[HookWarning, ...] = ()
    evidence: Mapping[str, Any] | None = None
    approval: Mapping[str, Any] | None = None
    result_labels: tuple[str, ...] = ()
    _raw_json: str | None = field(default=None, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not isinstance(self.decision, Decision):
            object.__setattr__(self, "decision", Decision(self.decision))
        if self.reason is not None and not isinstance(self.reason, str):
            raise TypeError("reason must be a string or None")
        if self.message is not None and not isinstance(self.message, str):
            raise TypeError("message must be a string or None")
        if self.transform is not None:
            if not isinstance(self.transform, Mapping) or len(self.transform) == 0:
                raise ValueError("transform must be a non-empty whole-member mapping")
            object.__setattr__(self, "transform", _freeze_json_value(self.transform))
        if self.decision is Decision.TRANSFORM and self.transform is None:
            raise ValueError("transform decision requires a transform payload")
        if self.decision is not Decision.TRANSFORM and self.transform is not None:
            raise ValueError("only a transform decision may carry a transform payload")
        if not isinstance(self.warnings, Sequence) or isinstance(
            self.warnings, (str, bytes, bytearray)
        ):
            raise TypeError("warnings must be a sequence of HookWarning")
        normalized_warnings: list[HookWarning] = []
        for warning in self.warnings:
            if not isinstance(warning, HookWarning):
                raise TypeError("warnings entries must be HookWarning instances")
            normalized_warnings.append(warning)
        object.__setattr__(self, "warnings", tuple(normalized_warnings))
        if self.approval is not None:
            if self.decision is not Decision.DENY:
                raise ValueError("only a deny decision may carry an approval offer")
            if not isinstance(self.approval, Mapping):
                raise ValueError("approval must be a mapping")
            object.__setattr__(self, "approval", _freeze_json_value(self.approval))
        if self.evidence is not None:
            if not isinstance(self.evidence, Mapping):
                raise ValueError("evidence must be a mapping")
            object.__setattr__(self, "evidence", _freeze_json_value(self.evidence))
        if not isinstance(self.result_labels, Sequence) or isinstance(
            self.result_labels, (str, bytes, bytearray)
        ):
            raise TypeError("result_labels must be a sequence of strings")
        normalized_labels: list[str] = []
        for label in self.result_labels:
            if not isinstance(label, str):
                raise TypeError("result_labels entries must be strings")
            normalized_labels.append(label)
        object.__setattr__(self, "result_labels", tuple(normalized_labels))

    @classmethod
    def allow(
        cls,
        *,
        reason: str | None = None,
        message: str | None = None,
        warnings: tuple[HookWarning, ...] = (),
        evidence: Mapping[str, Any] | None = None,
        result_labels: tuple[str, ...] = (),
    ) -> HookVerdict:
        return cls(
            decision=Decision.ALLOW,
            reason=reason,
            message=message,
            warnings=warnings,
            evidence=evidence,
            result_labels=result_labels,
        )

    @classmethod
    def deny(
        cls,
        reason: str,
        *,
        message: str | None = None,
        warnings: tuple[HookWarning, ...] = (),
        evidence: Mapping[str, Any] | None = None,
        approval: Mapping[str, Any] | None = None,
        result_labels: tuple[str, ...] = (),
    ) -> HookVerdict:
        if not isinstance(reason, str) or not reason:
            raise ValueError("deny verdict requires a non-empty reason")
        return cls(
            decision=Decision.DENY,
            reason=reason,
            message=message,
            warnings=warnings,
            evidence=evidence,
            approval=approval,
            result_labels=result_labels,
        )

    def to_wire(self) -> dict[str, Any]:
        """Serialize this verdict to its Agent Hooks 0.8 JSON dict."""
        wire: dict[str, Any] = {"decision": self.decision.value}
        if self.reason is not None:
            wire["reason"] = self.reason
        if self.message is not None:
            wire["message"] = self.message
        if self.transform is not None:
            wire["transform"] = _thaw_json_value(self.transform)
        if self.warnings:
            wire["warnings"] = [warning.to_wire() for warning in self.warnings]
        if self.evidence is not None:
            wire["evidence"] = _thaw_json_value(self.evidence)
        if self.approval is not None:
            wire["approval"] = _thaw_json_value(self.approval)
        if self.result_labels:
            wire["result_labels"] = list(self.result_labels)
        return wire

    def to_wire_json(self) -> str:
        """Serialize this verdict as JSON, preserving exact raw native JSON when available."""
        if self._raw_json is not None:
            return self._raw_json
        return json.dumps(self.to_wire(), allow_nan=False)

    def to_response_wire(self) -> dict[str, Any]:
        """Wrap this verdict in the Agent Hooks 0.8 ``{"verdict": ...}`` response envelope."""
        return {"verdict": self.to_wire()}

    @classmethod
    def _with_verified_raw(cls, verdict: HookVerdict, raw: str) -> HookVerdict:
        try:
            if _loads_strict_json(raw) == verdict.to_wire():
                object.__setattr__(verdict, "_raw_json", raw)
        except ValueError:
            pass
        return verdict

    @classmethod
    def from_wire(cls, data: Mapping[str, Any]) -> HookVerdict:
        """Parse an Agent Hooks 0.8 verdict object (not the outer response envelope)."""
        if not isinstance(data, Mapping):
            raise TypeError("verdict must be a JSON object")
        raw_decision = data.get("decision")
        if not isinstance(raw_decision, str):
            raise TypeError("verdict.decision must be a string")
        decision = Decision(raw_decision)
        if "warnings" not in data:
            warnings = ()
        elif isinstance(data["warnings"], list):
            warnings = tuple(HookWarning.from_wire(item) for item in data["warnings"])
        else:
            raise TypeError("verdict.warnings must be a list")
        return cls(
            decision=decision,
            reason=_optional_str(data, "reason"),
            message=_optional_str(data, "message"),
            transform=_optional_mapping(data, "transform"),
            warnings=warnings,
            evidence=_optional_mapping(data, "evidence"),
            approval=_optional_mapping(data, "approval"),
            result_labels=_optional_str_tuple(data, "result_labels"),
        )

    @classmethod
    def from_json(cls, raw: str) -> HookVerdict:
        """Parse an Agent Hooks 0.8 verdict JSON string strictly, preserving raw JSON."""
        parsed = _loads_strict_json(raw)
        if not isinstance(parsed, dict):
            raise TypeError("verdict JSON must be an object")
        verdict = cls.from_wire(parsed)
        return cls._with_verified_raw(verdict, raw)

    @classmethod
    def from_response_wire(cls, data: Mapping[str, Any]) -> HookVerdict:
        """Parse an Agent Hooks 0.8 ``{"verdict": ...}`` response dict.

        Optional ``extensions`` are validated against Agent Hooks 0.8 namespace
        rules; unknown top-level response fields are ignored per §4.5.
        """
        if not isinstance(data, Mapping) or "verdict" not in data:
            raise ValueError("hook response must contain a 'verdict' object")
        _validate_extensions(data)
        verdict = data["verdict"]
        if not isinstance(verdict, Mapping):
            raise TypeError("hook response 'verdict' must be a JSON object")
        return cls.from_wire(verdict)

    @classmethod
    def from_response_json(cls, raw: str) -> HookVerdict:
        """Parse a native Agent Hooks 0.8 ``{"verdict": ...}`` wire JSON string."""
        parsed = _loads_strict_json(raw)
        if not isinstance(parsed, dict) or "verdict" not in parsed:
            raise ValueError("hook response JSON must contain a 'verdict' object")
        _validate_extensions(parsed)
        verdict_obj = parsed["verdict"]
        if not isinstance(verdict_obj, dict):
            raise TypeError("hook response 'verdict' must be a JSON object")
        verdict = cls.from_wire(verdict_obj)
        prefix = '{"verdict":'
        if (
            set(parsed.keys()) == {"verdict"}
            and raw.startswith(prefix)
            and raw.endswith("}")
        ):
            return cls._with_verified_raw(verdict, raw[len(prefix) : -1])
        return verdict


@dataclass(frozen=True, slots=True)
class HookResponse:
    """Agent Hooks 0.8 hook response envelope (``{"verdict": ...}``)."""

    verdict: HookVerdict
    extensions: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        if self.extensions is not None:
            validated = _validate_extensions({"extensions": self.extensions})
            object.__setattr__(self, "extensions", validated)

    def to_wire(self) -> dict[str, Any]:
        wire = self.verdict.to_response_wire()
        if self.extensions is not None:
            wire["extensions"] = _thaw_json_value(self.extensions)
        return wire

    @classmethod
    def from_wire(cls, data: Mapping[str, Any]) -> HookResponse:
        if not isinstance(data, Mapping) or "verdict" not in data:
            raise ValueError("hook response must contain a 'verdict' object")
        extensions = _validate_extensions(data)
        verdict = data["verdict"]
        if not isinstance(verdict, Mapping):
            raise TypeError("hook response 'verdict' must be a JSON object")
        return cls(verdict=HookVerdict.from_wire(verdict), extensions=extensions)

    @classmethod
    def from_json(cls, raw: str) -> HookResponse:
        parsed = _loads_strict_json(raw)
        if not isinstance(parsed, dict) or "verdict" not in parsed:
            raise ValueError("hook response JSON must contain a 'verdict' object")
        extensions = _validate_extensions(parsed)
        return cls(verdict=HookVerdict.from_response_json(raw), extensions=extensions)
