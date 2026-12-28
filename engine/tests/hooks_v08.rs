// Copyright (c) Microsoft. All rights reserved.

use agent_control_spec::{
    ActivatedPolicy, AnnotatorDispatcher, AnnotatorInvocation, JsonValue, Manifest,
    PolicyDispatcher, PreparedPolicyInvocation, RuntimeError,
};
use agent_hooks::v08::{
    Decision, HookEmitter, HookEmitterBuilder, PreToolCallRequest, ValidateWire,
};
use serde_json::json;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

const MANIFEST: &str = r#"
agent_control_specification_version: 0.4.0-alpha.1
policies:
  guard: {type: custom, adapter: fixture}
intervention_points:
  pre_tool_call:
    policy: {id: guard}
    policy_target: $snap.tool_call.args
  pre_model_call:
    policy: {id: guard}
    policy_target: $snap.messages[0]
  agent_startup:
    policy: {id: guard}
    policy_target: $snap.agent_init
"#;

const TOOL_CALL: &str = r#"{
    "spec":"agent-hooks/0.8","interception_point":"pre_tool_call","timestamp":"2026-01-01T00:00:00Z",
    "tool_call":{"id":"tc-1","name":"read","args":{"name":"demo"}},
    "agent":{"id":"request-agent","unexpected":true},
    "envelope":{"agent":{"id":"nested-agent"},"unrelated":true}
}"#;

struct NoAnnotations;

impl AnnotatorDispatcher for NoAnnotations {
    fn dispatch(
        &self,
        _: &str,
        _: &AnnotatorInvocation,
        _: &JsonValue,
    ) -> Result<JsonValue, RuntimeError> {
        unreachable!("fixture has no annotators")
    }
}

struct TestPolicy<F>(F);

impl<F> PolicyDispatcher for TestPolicy<F>
where
    F: Fn(&JsonValue) -> Result<JsonValue, RuntimeError> + Send + Sync,
{
    fn evaluate(&self, invocation: &PreparedPolicyInvocation) -> Result<JsonValue, RuntimeError> {
        let PreparedPolicyInvocation::Custom(invocation) = invocation else {
            unreachable!("fixture dispatches a custom policy")
        };
        (self.0)(&invocation.input)
    }
}

fn activate(
    dispatch: impl Fn(&JsonValue) -> Result<JsonValue, RuntimeError> + Send + Sync + 'static,
) -> ActivatedPolicy {
    ActivatedPolicy::activate_with(
        Manifest::from_yaml_str(MANIFEST).unwrap(),
        Arc::new(NoAnnotations),
        Arc::new(TestPolicy(dispatch)),
    )
    .unwrap()
}

fn untimed_builder() -> HookEmitterBuilder {
    HookEmitter::builder().with_default_timeout_ms(None)
}

#[tokio::test]
async fn composed_policies_keep_distinct_audit_names() {
    let normalize = activate(|_| {
        Ok(json!({
            "decision": "transform",
            "transform": {"path": "$target.name", "value": "normalized"}
        }))
    });
    let catalog = activate(|input| {
        assert_eq!(input["policy_target"]["value"]["name"], "normalized");
        Ok(json!({"decision": "deny", "reason": "not_in_catalog"}))
    });
    let builder = normalize
        .register_named_hooks(untimed_builder(), None, "normalize")
        .unwrap();
    let emitter = catalog
        .register_named_hooks(builder, None, "catalog")
        .unwrap()
        .build()
        .unwrap();
    let request = PreToolCallRequest::from_wire_json(TOOL_CALL).unwrap();

    let outcome = emitter.emit(request).await;

    assert!(!outcome.proceeds);
    assert_eq!(outcome.verdict.reason.as_deref(), Some("not_in_catalog"));
    assert_eq!(outcome.record.decided_by, Some(Some(1)));
    let slots = outcome.record.verdicts.as_ref().unwrap();
    assert_eq!(slots.len(), 2);
    assert_eq!(slots[0].name.as_deref(), Some("normalize"));
    assert_eq!(slots[1].name.as_deref(), Some("catalog"));
}

#[test]
fn an_empty_audit_label_cannot_build_an_emitter() {
    let policy = activate(|_| unreachable!("emitter must not be built"));
    let builder = policy
        .register_named_hooks(untimed_builder(), None, "")
        .unwrap();
    assert!(builder.build().is_err());
}

#[tokio::test]
async fn typed_requests_use_only_host_identity_for_policy_decisions() {
    let policy = activate(|input| {
        let snapshot = &input["snapshot"];
        assert!(snapshot["envelope"].get("agent").is_none());
        assert_eq!(snapshot["envelope"]["unrelated"], true);
        Ok(if snapshot["agent"] == json!({"id": "host-agent"}) {
            json!({"decision": "allow"})
        } else {
            assert!(snapshot.get("agent").is_none());
            json!({"decision": "deny", "reason": "identity_required"})
        })
    });
    for (agent_id, decision, reason) in [
        (Some("host-agent"), Decision::Allow, None),
        (None, Decision::Deny, Some("identity_required")),
    ] {
        let emitter = policy
            .register_hooks(untimed_builder(), agent_id)
            .unwrap()
            .build()
            .unwrap();
        let request = PreToolCallRequest::from_wire_json(TOOL_CALL).unwrap();
        let outcome = emitter.emit(request).await;
        assert_eq!(outcome.proceeds, decision == Decision::Allow);
        assert_eq!(outcome.verdict.decision, decision);
        assert_eq!(outcome.verdict.reason.as_deref(), reason);
    }
    assert!(matches!(
        policy.register_hooks(HookEmitter::builder(), Some(" ")),
        Err(RuntimeError::ManifestInvalid(_))
    ));
}

#[tokio::test]
async fn pre_model_replaces_the_whole_messages_member_without_rounding_siblings() {
    let policy = activate(|input| {
        assert_eq!(input["snapshot"]["messages"][1]["precision"], 1.25);
        Ok(json!({
            "decision": "transform",
            "transform": {"path": "$target.content", "value": "redacted"}
        }))
    });
    let emitter = policy
        .register_hooks(untimed_builder(), None)
        .unwrap()
        .build()
        .unwrap();
    let request = r#"{
        "spec":"agent-hooks/0.8","interception_point":"pre_model_call","timestamp":"2026-01-01T00:00:00Z",
        "model":{"id":"demo"},"messages":[
            {"role":"user","content":"original"},
            {"role":"assistant","content":"kept","precision":1.2500}
        ]
    }"#;
    let outcome = emitter.emit_raw(request).await;
    assert!(outcome.proceeds, "{:?}", outcome.verdict);
    assert_eq!(outcome.verdict.decision, Decision::Transform);
    let effective = outcome.request.as_raw_str();
    assert!(effective.contains("1.2500"));
    let effective: JsonValue = serde_json::from_str(effective).unwrap();
    assert_eq!(
        effective["messages"],
        json!([
            {"role": "user", "content": "redacted"},
            {"role": "assistant", "content": "kept", "precision": 1.25}
        ])
    );
    assert_eq!(effective["model"], json!({"id": "demo"}));
}

#[tokio::test]
async fn inexact_numbers_deny_before_policy_dispatch() {
    let dispatches = Arc::new(AtomicUsize::new(0));
    let policy = activate({
        let dispatches = Arc::clone(&dispatches);
        move |_| {
            dispatches.fetch_add(1, Ordering::Relaxed);
            Ok(json!({"decision": "allow"}))
        }
    });
    let emitter = policy
        .register_hooks(untimed_builder(), None)
        .unwrap()
        .build()
        .unwrap();
    for (number, reason) in [
        ("1.0000000000000000001", "runtime_error:request_invalid"),
        ("18446744073709551616", "host_error:context_invalid"),
    ] {
        let request = TOOL_CALL.replace(r#""name":"demo""#, &format!(r#""values":[{number}]"#));
        let outcome = emitter.emit_raw(&request).await;
        assert!(!outcome.proceeds, "{number}");
        assert_eq!(outcome.verdict.decision, Decision::Deny);
        assert_eq!(outcome.verdict.reason.as_deref(), Some(reason), "{number}");
    }
    assert_eq!(dispatches.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn malformed_and_unsupported_evaluations_deny_without_a_transform() {
    let policy = activate(|input| {
        if input["snapshot"].get("agent_init").is_some() {
            return Ok(json!({
                "decision": "transform",
                "transform": {"path": "$target.tools_registered", "value": []}
            }));
        }

        Err(RuntimeError::PolicyInvocationFailed(
            "fixture failure".into(),
        ))
    });
    let emitter = policy
        .register_hooks(untimed_builder(), None)
        .unwrap()
        .build()
        .unwrap();
    let startup = r#"{
        "spec":"agent-hooks/0.8","interception_point":"agent_startup","timestamp":"2026-01-01T00:00:00Z",
        "agent_init":{"tools_registered":[]}
    }"#;
    let unconfigured = r#"{
        "spec":"agent-hooks/0.8","interception_point":"input","timestamp":"2026-01-01T00:00:00Z",
        "input":{"role":"user","content":"hi"}
    }"#;
    let legacy = TOOL_CALL.replace("agent-hooks/0.8", "agent-hooks/0.1");
    for (request, reason) in [
        (startup, "runtime_error:policy_output_invalid"),
        (TOOL_CALL, "runtime_error:policy_invocation_failed"),
        (unconfigured, "runtime_error:intervention_point_unknown"),
        (legacy.as_str(), "host_error:context_invalid"),
    ] {
        let outcome = emitter.emit_raw(request).await;
        assert!(!outcome.proceeds, "{reason}");
        assert_eq!(outcome.verdict.decision, Decision::Deny);
        assert_eq!(outcome.verdict.reason.as_deref(), Some(reason));
        let verdict: JsonValue = serde_json::from_str(outcome.verdict.raw.as_raw_str()).unwrap();
        assert!(verdict.get("transform").is_none());
    }
}

#[test]
fn a_timed_binding_without_an_executor_denies_before_dispatch() {
    use std::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };

    let dispatches = Arc::new(AtomicUsize::new(0));
    let policy = activate({
        let dispatches = Arc::clone(&dispatches);
        move |_| {
            dispatches.fetch_add(1, Ordering::Relaxed);
            Ok(json!({"decision": "allow"}))
        }
    });
    let builder = HookEmitter::builder()
        .with_default_timeout_ms(1000)
        .with_timeout_timer(|_| std::future::pending());
    let emitter = policy
        .register_hooks(builder, None)
        .unwrap()
        .build()
        .unwrap();

    let mut call = pin!(emitter.emit_raw(TOOL_CALL));
    let Poll::Ready(outcome) = call.as_mut().poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("without an executor the hook must deny without waiting");
    };
    assert!(!outcome.proceeds);
    assert_eq!(
        outcome.verdict.reason.as_deref(),
        Some("runtime_error:acs_async_executor_unavailable"),
    );
    assert_eq!(dispatches.load(Ordering::Relaxed), 0);
}

#[test]
fn shared_wire_helper_enforces_identity_mismatch_and_precision() {
    use agent_control_spec::wire::{
        canonical_json_len, evaluate_hook_request, parse_hook_request, HookBoundaryError,
        HookIdentity, MissingPointBehavior,
    };
    use std::sync::Mutex;

    let seen_agents = Arc::new(Mutex::new(Vec::<Option<JsonValue>>::new()));
    let policy = activate({
        let seen_agents = Arc::clone(&seen_agents);
        move |input| {
            seen_agents
                .lock()
                .unwrap()
                .push(input["snapshot"].get("agent").cloned());
            Ok(json!({"decision": "allow"}))
        }
    });

    // Duplicate keys and non-object JSON fail at parse_hook_request.
    assert!(matches!(
        parse_hook_request(r#"{"a":1,"a":2}"#, None),
        Err(HookBoundaryError::InvalidJson(_))
    ));
    assert!(matches!(
        parse_hook_request("[1, 2]", None),
        Err(HookBoundaryError::NotObject)
    ));
    assert!(matches!(
        parse_hook_request("{}", Some("typo")),
        Err(HookBoundaryError::UnknownPoint(_))
    ));

    // StripAndInject strips untrusted request agent + envelope.agent and injects trusted agent_id.
    let spoofed = r#"{
        "spec":"agent-hooks/0.8","interception_point":"pre_tool_call","timestamp":"2026-01-01T00:00:00Z",
        "agent":{"id":"spoofed","role":"admin"},
        "envelope":{"agent":{"id":"spoofed-env"}},
        "tool_call":{"id":"c1","name":"demo","args":{"amount":10}}
    }"#;
    let prepared = parse_hook_request(spoofed, Some("pre_tool_call")).unwrap();
    let response = evaluate_hook_request(
        prepared,
        HookIdentity::StripAndInject(Some("trusted-agent")),
        MissingPointBehavior::FailClosedDeny,
        |point, snapshot| {
            let p = point.as_str().parse().unwrap();
            policy.evaluate(p, snapshot)
        },
    )
    .unwrap();
    let parsed: JsonValue = serde_json::from_str(&response).unwrap();
    assert_eq!(parsed["verdict"]["decision"], "allow");
    assert_eq!(
        seen_agents.lock().unwrap().as_slice(),
        &[Some(json!({"id": "trusted-agent"}))]
    );

    // Point mismatch fails closed without invoking the policy.
    let prepared = parse_hook_request(spoofed, Some("input")).unwrap();
    let mismatch = evaluate_hook_request(
        prepared,
        HookIdentity::StripAndInject(None),
        MissingPointBehavior::FailClosedDeny,
        |_, _| panic!("dispatcher must not run on point mismatch"),
    )
    .unwrap();
    let parsed: JsonValue = serde_json::from_str(&mismatch).unwrap();
    assert_eq!(parsed["verdict"]["decision"], "deny");
    assert_eq!(parsed["verdict"]["reason"], "runtime_error:request_invalid");

    // Missing/unknown point denies under FailClosedDeny and errors under BoundaryError.
    let missing = parse_hook_request(r#"{"input":"hi"}"#, None).unwrap();
    let denied = evaluate_hook_request(
        missing.clone(),
        HookIdentity::StripAndInject(None),
        MissingPointBehavior::FailClosedDeny,
        |_, _| panic!("dispatcher must not run on missing point"),
    )
    .unwrap();
    let parsed: JsonValue = serde_json::from_str(&denied).unwrap();
    assert_eq!(
        parsed["verdict"]["reason"],
        "runtime_error:intervention_point_unknown"
    );
    assert!(matches!(
        evaluate_hook_request(
            missing,
            HookIdentity::PreserveCallerPrepared,
            MissingPointBehavior::BoundaryError,
            |_, _| panic!("dispatcher must not run on missing point"),
        ),
        Err(HookBoundaryError::MissingPoint)
    ));

    // Legacy 0.1 spec, missing spec under StripAndInject, unknown spec,
    // schema-invalid 0.8 wire requests, and out-of-range/inexact numbers
    // all fail closed with runtime_error:request_invalid before dispatching.
    for invalid_wire in [
        r#"{"interception_point":"pre_tool_call","tool_call":{"id":"c1","name":"demo","args":{"amount":10}}}"#,
        r#"{"spec":"agent-hooks/0.1","interception_point":"pre_tool_call","timestamp":"2026-01-01T00:00:00Z","tool_call":{"id":"c1","name":"demo","args":{"amount":10}}}"#,
        r#"{"spec":"agent-hooks/9.9","interception_point":"pre_tool_call","timestamp":"2026-01-01T00:00:00Z","tool_call":{"id":"c1","name":"demo","args":{"amount":10}}}"#,
        r#"{"spec":"agent-hooks/0.8","interception_point":"pre_tool_call","tool_call":{"id":"c1","name":"demo","args":{"amount":10}}}"#,
        r#"{"spec":"agent-hooks/0.8","interception_point":"pre_model_call","timestamp":"2026-01-01T00:00:00Z","model":"string-not-object","messages":[]}"#,
        r#"{"spec":"agent-hooks/0.8","interception_point":"pre_tool_call","timestamp":"2026-01-01T00:00:00Z","tool_call":{"id":"c1","name":"demo","args":{"amount":1.0000000000000000001}}}"#,
        r#"{"spec":"agent-hooks/0.8","interception_point":"pre_tool_call","timestamp":"2026-01-01T00:00:00Z","tool_call":{"id":"c1","name":"demo","args":{"amount":1e20}}}"#,
        r#"{"spec":"agent-hooks/0.8","interception_point":"pre_tool_call","timestamp":"2026-01-01T00:00:00Z","tool_call":{"id":"c1","name":"demo","args":{"amount":-1e19}}}"#,
        r#"{"spec":"agent-hooks/0.8","interception_point":"pre_tool_call","timestamp":"2026-01-01T00:00:00Z","tool_call":{"id":"c1","name":"demo","args":{"amount":18446744073709551616}}}"#,
    ] {
        let prepared = parse_hook_request(invalid_wire, None).unwrap();
        let response = evaluate_hook_request(
            prepared,
            HookIdentity::StripAndInject(None),
            MissingPointBehavior::FailClosedDeny,
            |_, _| panic!("dispatcher must not run on invalid 0.8 request: {invalid_wire}"),
        )
        .unwrap();
        let parsed: JsonValue = serde_json::from_str(&response).unwrap();
        assert_eq!(parsed["verdict"]["decision"], "deny", "{invalid_wire}");
        assert_eq!(
            parsed["verdict"]["reason"], "runtime_error:request_invalid",
            "{invalid_wire}"
        );
    }

    // Integral values within i64::MIN..=u64::MAX allow in both decimal and scientific spellings.
    for valid_wire in [
        r#"{"spec":"agent-hooks/0.8","interception_point":"pre_tool_call","timestamp":"2026-01-01T00:00:00Z","tool_call":{"id":"c1","name":"demo","args":{"amount":1e19}}}"#,
        r#"{"spec":"agent-hooks/0.8","interception_point":"pre_tool_call","timestamp":"2026-01-01T00:00:00Z","tool_call":{"id":"c1","name":"demo","args":{"amount":18446744073709551615}}}"#,
    ] {
        let prepared = parse_hook_request(valid_wire, Some("pre_tool_call")).unwrap();
        let response = evaluate_hook_request(
            prepared,
            HookIdentity::StripAndInject(None),
            MissingPointBehavior::BoundaryError,
            |point, snapshot| {
                let p = point.as_str().parse().unwrap();
                policy.evaluate(p, snapshot)
            },
        )
        .unwrap();
        let parsed: JsonValue = serde_json::from_str(&response).unwrap();
        assert_eq!(parsed["verdict"]["decision"], "allow", "{valid_wire}");
    }

    // Spec-less request with explicit_point also denies under StripAndInject.
    let spec_less_explicit = parse_hook_request(
        r#"{"tool_call":{"id":"c1","name":"demo","args":{"amount":10}}}"#,
        Some("pre_tool_call"),
    )
    .unwrap();
    let spec_less_resp = evaluate_hook_request(
        spec_less_explicit,
        HookIdentity::StripAndInject(None),
        MissingPointBehavior::BoundaryError,
        |_, _| panic!("dispatcher must not run on spec-less StripAndInject request"),
    )
    .unwrap();
    let spec_less_parsed: JsonValue = serde_json::from_str(&spec_less_resp).unwrap();
    assert_eq!(spec_less_parsed["verdict"]["decision"], "deny");
    assert_eq!(
        spec_less_parsed["verdict"]["reason"],
        "runtime_error:request_invalid"
    );

    // A spec-bearing request missing interception_point fails closed even when
    // an explicit point is passed; an unknown point name without an explicit
    // point retains runtime_error:intervention_point_unknown per SPECIFICATION.md.
    let missing_point_wire = parse_hook_request(
        r#"{"spec":"agent-hooks/0.8","timestamp":"2026-01-01T00:00:00Z","input":{"role":"user","content":"hi"}}"#,
        Some("input"),
    )
    .unwrap();
    let missing_resp = evaluate_hook_request(
        missing_point_wire,
        HookIdentity::StripAndInject(None),
        MissingPointBehavior::FailClosedDeny,
        |_, _| panic!("dispatcher must not run when spec-bearing request omits interception_point"),
    )
    .unwrap();
    let missing_parsed: JsonValue = serde_json::from_str(&missing_resp).unwrap();
    assert_eq!(
        missing_parsed["verdict"]["reason"],
        "runtime_error:request_invalid"
    );

    let unknown_point_wire = parse_hook_request(
        r#"{"spec":"agent-hooks/0.8","timestamp":"2026-01-01T00:00:00Z","interception_point":"typo","input":{"role":"user","content":"hi"}}"#,
        None,
    )
    .unwrap();
    let unknown_resp = evaluate_hook_request(
        unknown_point_wire,
        HookIdentity::StripAndInject(None),
        MissingPointBehavior::FailClosedDeny,
        |_, _| panic!("dispatcher must not run on unknown interception_point"),
    )
    .unwrap();
    let unknown_parsed: JsonValue = serde_json::from_str(&unknown_resp).unwrap();
    assert_eq!(
        unknown_parsed["verdict"]["reason"],
        "runtime_error:intervention_point_unknown"
    );

    // RFC 8785 canonical byte length accounts for canonical number spelling.
    let ones = format!(r#"{{"ns":[{}]}}"#, vec!["1.0"; 20_000].join(","));
    assert_eq!(canonical_json_len(&ones).unwrap(), 40_008);
    let big_exp = format!(r#"{{"ns":[{}]}}"#, vec!["1e20"; 3_100].join(","));
    assert_eq!(canonical_json_len(&big_exp).unwrap(), 68_208);

    // Every committed Agent Hooks 0.8 bench snapshot passes StripAndInject schema validation.
    let snapshots_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../examples/bank_agent/snapshots_v08");
    for point_name in [
        "agent_startup",
        "input",
        "pre_model_call",
        "post_model_call",
        "pre_tool_call",
        "post_tool_call",
        "output",
        "agent_shutdown",
    ] {
        let raw = std::fs::read_to_string(snapshots_dir.join(format!("{point_name}.json")))
            .expect("read v08 bench snapshot");
        let prepared = parse_hook_request(&raw, Some(point_name)).expect("parse v08 snapshot");
        let mut evaluated = false;
        let response = evaluate_hook_request(
            prepared,
            HookIdentity::StripAndInject(Some("bank-agent-bench")),
            MissingPointBehavior::BoundaryError,
            |_point, snapshot| {
                evaluated = true;
                assert_eq!(snapshot["agent"]["id"], "bank-agent-bench");
                agent_control_spec::EvaluationResult {
                    verdict: agent_control_spec::Verdict::allow(),
                    policy_input: None,
                }
            },
        )
        .expect("v08 bench snapshot evaluates");
        assert!(
            evaluated,
            "{point_name} did not reach policy evaluation: {response}"
        );
        let parsed: JsonValue = serde_json::from_str(&response).unwrap();
        assert_eq!(parsed["verdict"]["decision"], "allow", "{point_name}");
    }
}
