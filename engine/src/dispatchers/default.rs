// Copyright (c) Microsoft. All rights reserved.

use super::constants::{ANNOTATOR_TYPE, TYPE_CLASSIFIER, TYPE_ENDPOINT, TYPE_LLM};
use super::{resolve, ClassifierAnnotator, EndpointAnnotator, LlmAnnotator};
use crate::{AnnotatorDispatcher, AnnotatorInvocation, JsonValue, Limits, RuntimeError};
use std::time::Instant;

/// Zero-config annotator dispatcher that routes an annotator invocation to the
/// matching bundled reference dispatcher based on its declared `type`. Backs the
/// FFI builder default so a host can run a manifest whose annotators carry their
/// own endpoint configuration without wiring a dispatcher by hand.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultAnnotatorDispatcher;

#[derive(Debug)]
pub(super) struct ConfiguredAnnotatorDispatcher {
    pub(super) limits: Limits,
}

impl DefaultAnnotatorDispatcher {
    pub fn new() -> Self {
        Self
    }
}

impl AnnotatorDispatcher for DefaultAnnotatorDispatcher {
    fn dispatch(
        &self,
        annotator_name: &str,
        annotator: &AnnotatorInvocation,
        preliminary_policy_input: &JsonValue,
    ) -> Result<JsonValue, RuntimeError> {
        self.dispatch_with_deadline(annotator_name, annotator, preliminary_policy_input, None)
    }

    fn dispatch_with_deadline(
        &self,
        annotator_name: &str,
        annotator: &AnnotatorInvocation,
        preliminary_policy_input: &JsonValue,
        deadline: Option<Instant>,
    ) -> Result<JsonValue, RuntimeError> {
        ConfiguredAnnotatorDispatcher {
            limits: Limits::default(),
        }
        .dispatch_with_deadline(
            annotator_name,
            annotator,
            preliminary_policy_input,
            deadline,
        )
    }
}

impl AnnotatorDispatcher for ConfiguredAnnotatorDispatcher {
    fn dispatch(
        &self,
        annotator_name: &str,
        annotator: &AnnotatorInvocation,
        preliminary_policy_input: &JsonValue,
    ) -> Result<JsonValue, RuntimeError> {
        self.dispatch_with_deadline(annotator_name, annotator, preliminary_policy_input, None)
    }

    fn dispatch_with_deadline(
        &self,
        annotator_name: &str,
        annotator: &AnnotatorInvocation,
        preliminary_policy_input: &JsonValue,
        deadline: Option<Instant>,
    ) -> Result<JsonValue, RuntimeError> {
        match annotator.field(ANNOTATOR_TYPE).and_then(JsonValue::as_str) {
            Some(TYPE_CLASSIFIER) => ClassifierAnnotator.dispatch_with_deadline(
                annotator_name,
                annotator,
                preliminary_policy_input,
                deadline,
            ),
            Some(TYPE_LLM) => LlmAnnotator
                .with_limits(self.limits)
                .dispatch_with_deadline(
                    annotator_name,
                    annotator,
                    preliminary_policy_input,
                    deadline,
                ),
            Some(TYPE_ENDPOINT) => EndpointAnnotator.dispatch_with_deadline(
                annotator_name,
                annotator,
                preliminary_policy_input,
                deadline,
            ),
            Some(other) => Err(resolve::failed(
                annotator_name,
                format!("default annotator dispatcher does not support type '{other}'"),
            )),
            None => Err(resolve::failed(
                annotator_name,
                "annotator is missing a 'type' field",
            )),
        }
    }
}
