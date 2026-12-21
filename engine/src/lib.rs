// Copyright (c) Microsoft. All rights reserved.

//! Agent Control Specification: a stateless policy decision runtime
//! for Agent Hooks 0.8 hosts.
//!
//! [Agent Hooks](https://github.com/responsibleai/agent-hooks) owns the
//! host's request and response contract, including composition and
//! enforcement. This crate owns manifest binding, policy dispatchers
//! (Cedar, Rego, custom), annotators, and policy output normalization.
//! Rust hosts register a policy with an Agent Hooks 0.8 emitter through
//! [`ActivatedPolicy::register_hooks`]. That is the only hook host API:
//! this crate no longer ships an Agent Hooks 0.1 interceptor, and there is
//! no wire-version selector or 0.1 fallback.
//!
//! With the `tokio` feature and a Tokio runtime on the calling thread,
//! the binding offloads evaluations so the emitter can time out while a
//! synchronous dispatcher is still running.

pub type JsonValue = serde_json::Value;

pub mod activation;
pub mod annotation;
pub mod cedar;
mod constants;
pub use constants::reserved_reason;
#[cfg(feature = "default-dispatchers")]
pub mod dispatchers;
pub mod error;
mod hex;
mod interceptor;
pub mod limits;
pub mod manifest;
mod manifest_deserializer;
#[cfg(feature = "opa")]
pub mod opa;
pub mod paths;
pub mod perf_telemetry;
pub mod point_ext;
pub mod policy;
pub mod policy_input;
pub mod policy_output;
#[cfg(feature = "rego")]
pub mod rego;
pub mod runtime;
#[cfg(feature = "streaming")]
pub mod stream_session;
pub mod telemetry;
pub mod tool_projection;
pub mod wire;

// The engine's evaluation result types, re-exported for consumers that
// want a single dependency. These describe `Runtime` and
// `ActivatedPolicy::evaluate` results; they are not a hook host API.
pub use agent_hooks::{
    Decision, EnforcementMode, Evidence, InterceptionPoint, Transform, Verdict, Warning,
};

pub use activation::ActivatedPolicy;
pub use annotation::{
    AnnotationConfig, AnnotatorConfig, AnnotatorDispatcher, AnnotatorInvocation, AnnotatorType,
};
#[cfg(feature = "cedar")]
pub use cedar::CedarBuiltinDispatcher;
pub use cedar::{
    build_cedar_request, most_restrictive_advice, translate_advice, CedarEntity,
    CedarPolicyDispatcher, CedarRequest, CedarTestDispatcher,
};
#[cfg(feature = "default-dispatchers")]
pub use dispatchers::{
    ClassifierAnnotator, DefaultAnnotatorDispatcher, EndpointAnnotator, LlmAnnotator,
};
pub use error::RuntimeError;
pub use limits::Limits;
pub use manifest::{InterventionPointConfig, Manifest, ToolConfig, SUPPORTED_VERSIONS};
#[cfg(feature = "opa")]
pub use opa::{OpaPolicyDispatcher, OpaRegoRunner};
pub use paths::{JsonPath, PathEnv, PathParseError, PathRoot, PathSegment};
pub use perf_telemetry::PerfTelemetry;
pub use point_ext::InterceptionPointExt;
pub use policy::{
    CedarPolicyConfig, CedarPolicyInvocation, CustomPolicyConfig, CustomPolicyInvocation,
    InMemoryRegoBundle, MountedRegoData, PolicyBinding, PolicyConfig, PreparedPolicyInvocation,
    RegoPolicyConfig, RegoPolicyInvocation, TestPolicyConfig, TestPolicyInvocation,
};
pub use policy_input::{build_policy_input, canonical_json};
pub use policy_output::{normalize_policy_output, runtime_error_verdict};
#[cfg(feature = "rego")]
pub use rego::{RegorusPolicyDispatcher, RegorusRegoRunner};
pub use runtime::{EvaluationRequest, EvaluationResult, PolicyDispatcher, Runtime};
#[cfg(feature = "streaming")]
pub use stream_session::{
    RuneRange, SafetyLevel, SegmentOutcome, StreamCompletion, StreamEndReason, StreamError,
    StreamSession, StreamSessionConfig, StreamSourceType, StreamSpan, StreamTrack, StreamWatermark,
    MAX_RUNE_OFFSET, STREAMING_FAIL_CLOSED_REASON, VERDICT_INVALID_REASON,
};
pub use telemetry::{NoopTelemetrySink, TelemetryEvent, TelemetryEventType, TelemetrySink};
#[cfg(test)]
mod artifact_tests;
