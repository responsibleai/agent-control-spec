// Copyright (c) Microsoft. All rights reserved.

use crate::{EvaluationResult, PathSegment};
use agent_hooks::v08::{self, ValidateWire};
use serde_json::value::{to_raw_value, RawValue};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt;

/// How the shared 0.8 hook boundary handles request-carried agent identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookIdentity<'a> {
    /// Strip untrusted `agent` and `envelope.agent` members, then inject only
    /// the host-configured `agent_id` when present (Agent Hooks 0.8 §4.1, §4.5).
    StripAndInject(Option<&'a str>),
    /// Preserve the caller-prepared snapshot as-is (used by the C ABI where
    /// the caller owns identity: the typed .NET paths strip and inject, while
    /// the string overload passes a host-prepared snapshot through unchanged
    /// when `agentId` is omitted and strips/injects when configured).
    PreserveCallerPrepared,
}

/// How `evaluate_hook_request` handles a missing or unknown `interception_point`
/// when no explicit point parameter was provided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissingPointBehavior {
    BoundaryError,
    FailClosedDeny,
}

/// Boundary-level error before or after Agent Hooks 0.8 evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookBoundaryError {
    InvalidAgentId,
    UnknownPoint(String),
    InvalidJson(String),
    NotObject,
    MissingPoint,
    Serialization(String),
}

impl fmt::Display for HookBoundaryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAgentId => {
                f.write_str("agent_id must not be empty or whitespace when provided")
            }
            Self::UnknownPoint(point) => write!(f, "unknown intervention point '{point}'"),
            Self::InvalidJson(detail) => write!(f, "invalid context_json: {detail}"),
            Self::NotObject => f.write_str("context_json must be a JSON object"),
            Self::MissingPoint => f.write_str("expected an Agent Hooks 0.8 interception point"),
            Self::Serialization(detail) => write!(f, "verdict serialization failed: {detail}"),
        }
    }
}

impl std::error::Error for HookBoundaryError {}

/// Validates an optional host-configured trusted `agent_id`.
pub fn validate_agent_id(agent_id: Option<&str>) -> Result<(), HookBoundaryError> {
    if agent_id.is_some_and(|id| id.trim().is_empty()) {
        return Err(HookBoundaryError::InvalidAgentId);
    }
    Ok(())
}

/// Strips untrusted request-supplied `agent` and `envelope.agent` members
/// and injects only the host-configured `agent_id` when present.
pub(crate) fn apply_trusted_identity(
    obj: &mut serde_json::Map<String, Value>,
    agent_id: Option<&str>,
) {
    obj.remove("agent");
    if let Some(Value::Object(envelope)) = obj.get_mut("envelope") {
        envelope.remove("agent");
    }
    if let Some(id) = agent_id {
        obj.insert("agent".to_string(), json!({ "id": id }));
    }
}

/// Validates a policy-internal `$target` transform path with the authoritative
/// Agent Hooks parser.
pub fn validate_transform_path(path: &str) -> Result<(), String> {
    agent_hooks::parse_transform_path(path)
        .map(|_| ())
        .map_err(|err| err.to_string())
}

/// Returns the UTF-8 byte length of `raw` after RFC 8785 (JCS) canonicalization.
pub fn canonical_json_len(raw: &str) -> Result<usize, String> {
    let parsed = v08::Json::from_raw_str(raw).map_err(|err| err.to_string())?;
    let canonical = v08::JsonCanonicalizer::canonicalize(&parsed).map_err(|err| err.to_string())?;
    Ok(canonical.len())
}

/// A raw Agent Hooks 0.8 JSON object parsed at the caller boundary before any
/// worker-thread handoff.
#[derive(Debug, Clone)]
pub struct PreparedHookRequest {
    raw: v08::Json,
    explicit_point: Option<v08::InterceptionPoint>,
}

/// Synchronously validates raw JSON syntax, duplicate keys, object root, and an
/// optional explicit Agent Hooks 0.8 point name.
pub fn parse_hook_request(
    raw_context: &str,
    explicit_point: Option<&str>,
) -> Result<PreparedHookRequest, HookBoundaryError> {
    let explicit_point = match explicit_point {
        Some(raw) => Some(
            v08::InterceptionPoint::from_wire(raw)
                .ok_or_else(|| HookBoundaryError::UnknownPoint(raw.to_string()))?,
        ),
        None => None,
    };
    let raw = v08::Json::from_raw_str(raw_context)
        .map_err(|err| HookBoundaryError::InvalidJson(err.to_string()))?;
    if !raw.as_raw_str().starts_with('{') {
        return Err(HookBoundaryError::NotObject);
    }
    Ok(PreparedHookRequest {
        raw,
        explicit_point,
    })
}

/// Evaluates a prepared Agent Hooks 0.8 request and returns the schema-validated
/// `{ "verdict": ... }` wire response JSON.
///
/// Mathematically integral JSON numbers in any spelling (including scientific
/// notation such as `1e20` or `-1e19`) outside `i64::MIN..=u64::MAX`,
/// non-integral numbers that cannot round-trip losslessly in `f64`, non-0.8
/// `spec` values, and point mismatches fail closed with
/// `runtime_error:request_invalid` without invoking `evaluate`.
/// Under [`HookIdentity::StripAndInject`], requests must carry
/// `"spec": "agent-hooks/0.8"` and are validated against the point's Agent
/// Hooks 0.8 schema after stripping untrusted request-supplied identity, and
/// only host-configured `agent_id` is injected.
/// [`HookIdentity::PreserveCallerPrepared`] (C ABI) skips full wire-request
/// schema validation for host-prepared snapshots while still enforcing strict
/// point matching and response projection.
pub fn evaluate_hook_request<F>(
    prepared: PreparedHookRequest,
    identity: HookIdentity<'_>,
    missing_point: MissingPointBehavior,
    evaluate: F,
) -> Result<String, HookBoundaryError>
where
    F: FnOnce(v08::InterceptionPoint, Value) -> EvaluationResult,
{
    if let HookIdentity::StripAndInject(agent_id) = identity {
        validate_agent_id(agent_id)?;
    }

    let mut obj = match prepared.raw.to_value() {
        Ok(Value::Object(obj)) => obj,
        Ok(_) => return Err(HookBoundaryError::NotObject),
        Err(err) => {
            return serialize_invalid_hook_request(err.message())
                .map_err(|e| HookBoundaryError::Serialization(e.to_string()));
        }
    };

    let has_spec = obj.contains_key("spec");
    if let Some(spec) = obj.get("spec") {
        if spec.as_str() != Some(v08::SPEC_VERSION) {
            return serialize_invalid_hook_request("request spec must be agent-hooks/0.8")
                .map_err(|e| HookBoundaryError::Serialization(e.to_string()));
        }
    }

    let point = match prepared.explicit_point {
        Some(expected) => {
            if let Some(existing) = obj.get("interception_point") {
                if existing.as_str() != Some(expected.as_str()) {
                    return serialize_invalid_hook_request(
                        "interception_point does not match the evaluated point",
                    )
                    .map_err(|e| HookBoundaryError::Serialization(e.to_string()));
                }
            } else if has_spec {
                // Agent Hooks 0.8 §4.1 requires `interception_point` on wire requests;
                // only bare snapshots without `spec` synthesize it from explicit_point.
                return serialize_invalid_hook_request("request is missing interception_point")
                    .map_err(|e| HookBoundaryError::Serialization(e.to_string()));
            } else {
                obj.insert(
                    "interception_point".to_string(),
                    Value::String(expected.as_str().to_string()),
                );
            }
            expected
        }
        None => match obj
            .get("interception_point")
            .and_then(Value::as_str)
            .and_then(v08::InterceptionPoint::from_wire)
        {
            Some(point) => point,
            None => match missing_point {
                MissingPointBehavior::BoundaryError => {
                    return Err(HookBoundaryError::MissingPoint);
                }
                MissingPointBehavior::FailClosedDeny => {
                    return deny_hook_response(
                        "runtime_error:intervention_point_unknown",
                        "request is missing a valid Agent Hooks 0.8 interception_point",
                    )
                    .map_err(|e| HookBoundaryError::Serialization(e.to_string()));
                }
            },
        },
    };

    if let HookIdentity::StripAndInject(agent_id) = identity {
        // Strip untrusted request-supplied identity in place before validating
        // and before injecting trusted host identity.
        apply_trusted_identity(&mut obj, None);
        if !has_spec {
            return serialize_invalid_hook_request("request is missing spec")
                .map_err(|e| HookBoundaryError::Serialization(e.to_string()));
        }
        let serialized = serde_json::to_string(&obj)
            .map_err(|e| HookBoundaryError::Serialization(e.to_string()))?;
        if v08::validate_wire_json(point.metadata().schema_root, &serialized).is_err() {
            return serialize_invalid_hook_request(
                "request does not match the point's Agent Hooks 0.8 schema",
            )
            .map_err(|e| HookBoundaryError::Serialization(e.to_string()));
        }
        apply_trusted_identity(&mut obj, agent_id);
    }

    let result = evaluate(point, Value::Object(obj));
    serialize_hook_response(point, result, prepared.raw.as_raw_str())
        .map_err(|e| HookBoundaryError::Serialization(e.to_string()))
}

/// Encodes an engine evaluation as a point-specific Agent Hooks 0.8 response.
/// Transforms replace the whole writable member; invalid projections deny.
pub fn serialize_hook_response(
    point: v08::InterceptionPoint,
    result: EvaluationResult,
    context: &str,
) -> Result<String, v08::WireJsonError> {
    match project_response(point, result, context) {
        Ok(response) => Ok(response),
        Err(detail) => deny_hook_response("runtime_error:policy_output_invalid", detail),
    }
}

/// Encodes an Agent Hooks 0.8 deny for a request rejected before policy evaluation.
pub fn serialize_invalid_hook_request(detail: &'static str) -> Result<String, v08::WireJsonError> {
    deny_hook_response("runtime_error:request_invalid", detail)
}

pub(crate) fn deny_hook_response(
    reason: &'static str,
    detail: &'static str,
) -> Result<String, v08::WireJsonError> {
    // All 0.8 points share the same final-deny shape.
    v08::AgentStartupHookResponse::deny(reason)
        .with_message(detail)
        .to_wire_json()
}

#[cfg(feature = "streaming")]
pub(crate) fn stream_verdict_decision(
    point: v08::InterceptionPoint,
    verdict: &str,
) -> Option<v08::Decision> {
    let raw = v08::Json::from_raw_str(verdict).ok()?;
    // Enforce exact 0.8 numeric admission across the verdict without rejecting
    // unknown members or transform payloads that carry 64-bit integers (> 2^53-1).
    raw.to_value().ok()?;
    let mut fields: BTreeMap<String, &RawValue> = serde_json::from_str(raw.as_raw_str()).ok()?;
    let decision: v08::Decision = serde_json::from_str(fields.get("decision")?.get()).ok()?;
    if fields.contains_key("transform") != (decision == v08::Decision::Transform)
        || (fields.contains_key("approval") && decision != v08::Decision::Deny)
    {
        return None;
    }

    // The stream profile admits a host-authored deny only with one of the
    // closed Agent Hooks 0.8 §11 `host_error:` reasons, not a made-up reason
    // or host-authored allow, transform, or warning.
    let placeholder_reason = to_raw_value("host_error_validated").ok()?;
    if decision == v08::Decision::Deny {
        if let Some(reason) = fields
            .get("reason")
            .and_then(|value| serde_json::from_str::<String>(value.get()).ok())
        {
            if reason.starts_with("host_error:") {
                v08::HostErrorReason::from_wire(&reason)?;
                fields.insert("reason".to_string(), placeholder_reason.as_ref());
            }
        }
    }
    let response = serde_json::to_string(&BTreeMap::from([("verdict", &fields)])).ok()?;
    v08::validate_wire_json(point.metadata().response_schema_root, &response).ok()?;
    if let Some(raw) = fields.get("warnings") {
        let warnings: Vec<v08::Warning> = serde_json::from_str(raw.get()).ok()?;
        if warnings.iter().any(|warning| {
            warning
                .reason
                .as_deref()
                .is_some_and(|reason| reason.starts_with("runtime_error:"))
        }) {
            return None;
        }
    }
    if let Some(approval) = fields.get("approval") {
        let approval_json = v08::Json::from_raw_str(approval.get()).ok()?;
        v08::JsonCanonicalizer::canonicalize(&approval_json).ok()?;
    }
    if let Some(evidence) = fields.get("evidence") {
        validate_evidence(evidence).ok()?;
    }
    Some(decision)
}

fn validate_evidence(evidence: &RawValue) -> Result<(), &'static str> {
    let evidence = v08::Json::from_raw_str(evidence.get()).map_err(|err| err.message())?;
    let canonical = v08::JsonCanonicalizer::canonicalize(&evidence).map_err(|err| err.message())?;
    if canonical.len() > agent_hooks::EVIDENCE_MAX_BYTES {
        return Err("evidence exceeds the canonical byte limit");
    }
    Ok(())
}

fn project_response(
    point: v08::InterceptionPoint,
    EvaluationResult {
        mut verdict,
        policy_input,
    }: EvaluationResult,
    context: &str,
) -> Result<String, &'static str> {
    let metadata = point.metadata();
    let edit = verdict.transform.take();
    let encoded = to_raw_value(&verdict).map_err(|_| "could not encode verdict metadata")?;
    let raw = v08::Json::from_raw_str(encoded.get()).map_err(|err| err.message())?;
    v08::JsonCanonicalizer::canonicalize(&raw).map_err(|err| err.message())?;

    let mut fields: BTreeMap<&str, &RawValue> =
        serde_json::from_str(encoded.get()).map_err(|_| "invalid verdict metadata")?;
    if let Some(evidence) = fields.get("evidence") {
        validate_evidence(evidence)?;
    }

    let replacement;
    if let Some(edit) = edit {
        let target = metadata
            .transform_target
            .ok_or("transforms are forbidden at this point")?;
        let selector = policy_input
            .as_ref()
            .and_then(super::snapshot_target)
            .ok_or("missing snapshot policy target")?;
        let target_path: Vec<_> = target
            .path
            .iter()
            .map(|&name| PathSegment::Field(name.to_owned()))
            .collect();
        let selected = selector
            .segments()
            .strip_prefix(target_path.as_slice())
            .ok_or("policy target is outside the writable member")?;
        let mut path = selected.to_vec();
        path.extend(
            agent_hooks::parse_transform_path(&edit.path)
                .map_err(|_| "invalid policy transform path")?
                .into_iter()
                .map(|part| match part {
                    agent_hooks::Segment::Member(name) => PathSegment::Field(name),
                    agent_hooks::Segment::Index(index) => PathSegment::Index(index),
                }),
        );
        let mut current: &RawValue =
            serde_json::from_str(context).map_err(|_| "invalid transform context")?;
        for field in target.path {
            current = raw_member(current, field)?;
        }
        let value = to_raw_value(&edit.value).map_err(|_| "could not encode transform value")?;
        let value = replace_at_path(current, &path, &value)?;
        replacement = to_raw_value(&BTreeMap::from([(target.member, value)]))
            .map_err(|_| "could not encode whole-target transform")?;
        fields.insert("transform", &replacement);
    }

    let response = serde_json::to_string(&BTreeMap::from([("verdict", fields)]))
        .map_err(|_| "could not encode 0.8 response")?;
    v08::validate_wire_json(metadata.response_schema_root, &response)
        .map_err(|_| "verdict does not match the point's Agent Hooks 0.8 response schema")?;
    Ok(response)
}

fn raw_member<'a>(value: &'a RawValue, name: &str) -> Result<&'a RawValue, &'static str> {
    let object: BTreeMap<String, &RawValue> =
        serde_json::from_str(value.get()).map_err(|_| "transform target is not an object")?;
    object.get(name).copied().ok_or("missing transform target")
}

// Keep untouched payload tokens verbatim, even when their spelling would
// change on a round trip through the engine's JSON value representation.
fn replace_at_path(
    current: &RawValue,
    path: &[PathSegment],
    value: &RawValue,
) -> Result<Box<RawValue>, &'static str> {
    let Some((head, tail)) = path.split_first() else {
        return Ok(value.to_owned());
    };
    match head {
        PathSegment::Field(name) => {
            let mut object: BTreeMap<String, &RawValue> = serde_json::from_str(current.get())
                .map_err(|_| "transform path expected an object")?;
            let slot = object
                .get_mut(name)
                .ok_or("transform path member does not exist")?;
            let replacement = replace_at_path(slot, tail, value)?;
            *slot = &replacement;
            to_raw_value(&object).map_err(|_| "could not encode replaced object")
        }
        PathSegment::Index(index) => {
            let mut array: Vec<&RawValue> = serde_json::from_str(current.get())
                .map_err(|_| "transform path expected an array")?;
            let slot = array
                .get_mut(*index)
                .ok_or("transform path index is out of bounds")?;
            let replacement = replace_at_path(slot, tail, value)?;
            *slot = &replacement;
            to_raw_value(&array).map_err(|_| "could not encode replaced array")
        }
    }
}
