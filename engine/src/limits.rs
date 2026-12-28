// Copyright (c) Microsoft. All rights reserved.

use crate::{policy_input::canonical_json, JsonValue, RuntimeError};
#[cfg(any(feature = "default-dispatchers", feature = "rego"))]
use std::time::{Duration, Instant};

#[cfg(any(feature = "default-dispatchers", feature = "rego"))]
pub(crate) fn remaining_timeout(configured: Duration, deadline: Option<Instant>) -> Duration {
    match deadline {
        Some(end) => configured.min(end.saturating_duration_since(Instant::now())),
        None => configured,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_snapshot_bytes: usize,
    pub max_policy_input_depth: usize,
    pub max_annotators_per_point: usize,
    pub max_annotator_output_bytes: usize,
    pub max_policy_output_bytes: usize,
    pub max_extends_depth: usize,
    pub max_merged_manifest_bytes: usize,
    /// Manifest collection nesting; independent of policy input/output depth.
    pub max_manifest_depth: usize,
    /// Expanded YAML nodes, including mapping keys.
    pub max_manifest_nodes: usize,
    /// YAML scan events and alias replay events (each budget is separate).
    pub max_manifest_events: usize,
    pub max_manifest_aliases: usize,
    pub max_manifest_anchors: usize,
    /// Cumulative retained anchor event copies, including nested anchors.
    pub max_manifest_anchor_events: usize,
    pub max_manifest_url_bytes: usize,
    pub manifest_url_timeout_ms: u64,
    pub max_manifest_url_redirects: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_snapshot_bytes: 1_048_576,
            max_policy_input_depth: 64,
            max_annotators_per_point: 16,
            max_annotator_output_bytes: 262_144,
            max_policy_output_bytes: 262_144,
            max_extends_depth: 16,
            max_merged_manifest_bytes: 1_048_576,
            max_manifest_depth: 64,
            max_manifest_nodes: 100_000,
            max_manifest_events: 300_000,
            max_manifest_aliases: 50_000,
            max_manifest_anchors: 50_000,
            max_manifest_anchor_events: 10_000,
            max_manifest_url_bytes: 1_048_576,
            manifest_url_timeout_ms: 30_000,
            max_manifest_url_redirects: 5,
        }
    }
}

impl Limits {
    #[cfg(feature = "default-dispatchers")]
    pub(crate) fn with_url_deadline(mut self, deadline: Option<Instant>) -> Self {
        self.manifest_url_timeout_ms = remaining_timeout(
            Duration::from_millis(self.manifest_url_timeout_ms),
            deadline,
        )
        .as_millis() as u64;
        self
    }

    pub fn validate_json_depth(self, value: &JsonValue, context: &str) -> Result<(), RuntimeError> {
        validate_json_depth(value, 0, self.max_policy_input_depth, context)
    }

    pub fn validate_snapshot(self, snapshot: &JsonValue) -> Result<(), RuntimeError> {
        self.validate_json_depth(snapshot, "snapshot")?;
        let bytes = canonical_json(snapshot).map_err(|err| {
            RuntimeError::ResourceLimitExceeded(format!(
                "failed to serialize snapshot for resource limit check: {err}"
            ))
        })?;
        if bytes.len() > self.max_snapshot_bytes {
            return Err(RuntimeError::ResourceLimitExceeded(format!(
                "snapshot serialized size {} exceeds limit {}",
                bytes.len(),
                self.max_snapshot_bytes
            )));
        }
        Ok(())
    }

    pub fn validate_policy_input(self, policy_input: &JsonValue) -> Result<(), RuntimeError> {
        self.validate_json_depth(policy_input, "policy input")
    }

    /// Validate a replacement annotations member after the other policy-input
    /// members have passed validation. The root object contributes one level.
    pub(crate) fn validate_policy_annotations(
        self,
        annotations: &JsonValue,
    ) -> Result<(), RuntimeError> {
        validate_json_depth(annotations, 1, self.max_policy_input_depth, "policy input")
    }

    pub fn validate_policy_output(self, policy_output: &JsonValue) -> Result<(), RuntimeError> {
        self.validate_json_depth(policy_output, "policy output")?;
        let bytes = canonical_json(policy_output).map_err(|err| {
            RuntimeError::ResourceLimitExceeded(format!(
                "failed to serialize policy output for resource limit check: {err}"
            ))
        })?;
        if bytes.len() > self.max_policy_output_bytes {
            return Err(RuntimeError::ResourceLimitExceeded(format!(
                "policy output serialized size {} exceeds limit {}",
                bytes.len(),
                self.max_policy_output_bytes
            )));
        }
        Ok(())
    }

    pub fn validate_annotator_output(
        self,
        annotator_name: &str,
        output: &JsonValue,
    ) -> Result<(), RuntimeError> {
        self.validate_json_depth(output, "annotator output")
            .map_err(|err| RuntimeError::AnnotationFailed(format!("{annotator_name}: {err}")))?;
        reject_reserved_reason(output)
            .map_err(|err| RuntimeError::AnnotationFailed(format!("{annotator_name}: {err}")))?;
        let bytes = canonical_json(output).map_err(|err| {
            RuntimeError::AnnotationFailed(format!(
                "{annotator_name}: failed to serialize annotator output: {err}"
            ))
        })?;
        if bytes.len() > self.max_annotator_output_bytes {
            return Err(RuntimeError::AnnotationFailed(format!(
                "{annotator_name}: annotator output serialized size {} exceeds limit {}",
                bytes.len(),
                self.max_annotator_output_bytes
            )));
        }
        Ok(())
    }
}

fn validate_json_depth(
    value: &JsonValue,
    depth: usize,
    max_depth: usize,
    context: &str,
) -> Result<(), RuntimeError> {
    match value {
        JsonValue::Array(items) => {
            let next_depth = depth + 1;
            if next_depth > max_depth {
                return Err(RuntimeError::ResourceLimitExceeded(format!(
                    "{context} JSON nesting depth exceeds limit {max_depth}"
                )));
            }
            for item in items {
                validate_json_depth(item, next_depth, max_depth, context)?;
            }
        }
        JsonValue::Object(map) => {
            let next_depth = depth + 1;
            if next_depth > max_depth {
                return Err(RuntimeError::ResourceLimitExceeded(format!(
                    "{context} JSON nesting depth exceeds limit {max_depth}"
                )));
            }
            for item in map.values() {
                validate_json_depth(item, next_depth, max_depth, context)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn reject_reserved_reason(value: &JsonValue) -> Result<(), String> {
    match value {
        JsonValue::Array(items) => {
            for item in items {
                reject_reserved_reason(item)?;
            }
        }
        JsonValue::Object(map) => {
            if let Some(JsonValue::String(reason)) = map.get("reason") {
                if reason.starts_with("runtime_error:") {
                    return Err(
                        "annotator output reason must not use reserved runtime_error prefix"
                            .to_string(),
                    );
                }
            }
            for item in map.values() {
                reject_reserved_reason(item)?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod dependency_depth_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn replacement_annotations_have_the_same_depth_result_as_the_full_input() {
        for limit in 1..9 {
            let limits = Limits {
                max_policy_input_depth: limit,
                ..Default::default()
            };
            let preliminary = json!({"snapshot":null, "annotations":{}});
            if limits.validate_policy_input(&preliminary).is_err() {
                continue;
            }
            for depth in 0..9 {
                let mut output = json!(null);
                for index in 0..depth {
                    output = if index % 2 == 0 {
                        json!([output])
                    } else {
                        json!({"value":output})
                    };
                }
                let annotations = json!({"source":output});
                let staged = json!({"snapshot":null,"annotations":annotations});
                assert_eq!(
                    limits.validate_policy_annotations(&annotations),
                    limits.validate_policy_input(&staged),
                    "limit={limit}, output depth={depth}",
                );
            }
        }
    }
}
