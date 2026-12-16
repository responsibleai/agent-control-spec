// Copyright (c) Microsoft. All rights reserved.

use agent_control_spec::{EvaluationResult, PathSegment};
use agent_hooks::v08::{self, ValidateWire};
use serde_json::value::{to_raw_value, RawValue};
use std::collections::BTreeMap;

pub(super) fn serialize_response(
    point: v08::InterceptionPoint,
    result: EvaluationResult,
    context: &str,
) -> Result<String, v08::WireJsonError> {
    match project_response(point, result, context) {
        Ok(response) => Ok(response),
        // All 0.8 points share the same final-deny shape.
        Err(detail) => v08::AgentStartupHookResponse::deny("runtime_error:policy_output_invalid")
            .with_message(detail)
            .to_wire_json(),
    }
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
        let evidence = v08::Json::from_raw_str(evidence.get()).map_err(|err| err.message())?;
        if v08::JsonCanonicalizer::canonicalize(&evidence)
            .map_err(|err| err.message())?
            .len()
            > agent_hooks::EVIDENCE_MAX_BYTES
        {
            return Err("evidence exceeds the canonical byte limit");
        }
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

// Keep untouched payload tokens verbatim, including numbers outside the
// engine's lossless serde_json::Value domain.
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
