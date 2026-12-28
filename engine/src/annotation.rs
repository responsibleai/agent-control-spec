// Copyright (c) Microsoft. All rights reserved.

use crate::{constants::annotation as annotation_key, manifest::Manifest, JsonValue, RuntimeError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnnotatorType {
    Classifier,
    Llm,
    Endpoint,
}

impl AnnotatorType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Classifier => "classifier",
            Self::Llm => "llm",
            Self::Endpoint => "endpoint",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnnotatorConfig {
    #[serde(rename = "type")]
    pub annotator_type: AnnotatorType,
    #[serde(default, flatten, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, JsonValue>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
/// Per-point binding. `needs` stays in `fields` to preserve the public
/// `{ from, fields }` shape and legacy host-defined values.
pub struct AnnotationConfig {
    pub from: String,
    #[serde(default, flatten, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, JsonValue>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AnnotatorInvocation {
    /// Whether the manifest this invocation came from is URL sourced.
    /// Set by the runtime from the manifest, never by the grammar or the
    /// wire. A bundled dispatcher refuses every host environment read
    /// when it is true.
    #[serde(skip)]
    pub url_sourced: bool,
    #[serde(flatten)]
    pub fields: BTreeMap<String, JsonValue>,
}

pub(crate) fn system_prompt_source(
    fields: &BTreeMap<String, JsonValue>,
) -> Result<Option<crate::manifest::PinnedHttpsSource>, RuntimeError> {
    let Some(value) = fields.get("system_prompt_url") else {
        return Ok(None);
    };
    if fields.contains_key("system_prompt") || fields.contains_key("prompt") {
        return Err(RuntimeError::ManifestInvalid(
            "system_prompt_url must not be combined with system_prompt or prompt".to_string(),
        ));
    }
    crate::manifest::PinnedHttpsSource::from_value(value).map(Some)
}

impl AnnotatorInvocation {
    /// Lays the binding's fields over the declaration's. `url_sourced`
    /// starts false: this constructor sees no manifest. The runtime
    /// builds its invocations with `from_annotation_in`, which copies the
    /// manifest's provenance, and a host that dispatches invocations it
    /// built itself does the same or sets the field.
    pub fn from_annotation(annotator: &AnnotatorConfig, annotation: &AnnotationConfig) -> Self {
        let mut fields = BTreeMap::new();
        fields.insert(
            annotation_key::TYPE.to_string(),
            JsonValue::String(annotator.annotator_type.as_str().to_string()),
        );
        for (key, value) in &annotator.fields {
            fields.insert(key.clone(), value.clone());
        }
        fields.insert(
            annotation_key::FROM.to_string(),
            JsonValue::String(annotation.from.clone()),
        );
        for (key, value) in &annotation.fields {
            fields.insert(key.clone(), value.clone());
        }
        Self {
            url_sourced: false,
            fields,
        }
    }

    /// Applies manifest provenance and version-specific engine fields.
    /// Use this constructor when dispatching a manifest binding.
    /// Dependency-aware contracts consume `needs` instead of forwarding it.
    /// `from_annotation` retains the versionless, host-extension behavior.
    pub fn from_annotation_in(
        manifest: &Manifest,
        annotator: &AnnotatorConfig,
        annotation: &AnnotationConfig,
    ) -> Self {
        let mut invocation = Self {
            url_sourced: manifest.url_sourced(),
            ..Self::from_annotation(annotator, annotation)
        };
        if manifest.annotation_chaining_enabled() {
            invocation.fields.remove("needs");
        }
        invocation
    }

    pub fn input_from(&self) -> Option<&str> {
        self.fields
            .get(annotation_key::FROM)
            .or_else(|| self.fields.get(annotation_key::INPUT_FROM))
            .and_then(JsonValue::as_str)
    }

    pub fn field(&self, name: &str) -> Option<&JsonValue> {
        self.fields.get(name)
    }
}

pub trait AnnotatorDispatcher: Send + Sync {
    fn dispatch(
        &self,
        annotator_name: &str,
        annotator: &AnnotatorInvocation,
        preliminary_policy_input: &JsonValue,
    ) -> Result<JsonValue, RuntimeError>;

    /// A timed evaluation supplies an absolute deadline. Implementations that
    /// can bound their I/O should take the smaller of their own limit and the
    /// time remaining; the default is compatible with synchronous dispatchers.
    fn dispatch_with_deadline(
        &self,
        annotator_name: &str,
        annotator: &AnnotatorInvocation,
        preliminary_policy_input: &JsonValue,
        _deadline: Option<Instant>,
    ) -> Result<JsonValue, RuntimeError> {
        self.dispatch(annotator_name, annotator, preliminary_policy_input)
    }
}
