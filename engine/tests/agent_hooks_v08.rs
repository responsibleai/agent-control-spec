// Copyright (c) Microsoft. All rights reserved.

#![cfg(all(
    any(feature = "rego", feature = "opa"),
    feature = "default-dispatchers"
))]

use agent_control_spec::ActivatedPolicy;
use agent_hooks::v08::{PreToolCallRequest, ValidateWire, WireJsonError};
use agent_hooks::{
    AgentContext, AgentContextBuilder, Decision, EnforcementMode, InterceptionEmitter, SpecVersion,
};
use serde_json::{json, Map, Value};

mod common;

fn request(spec: &str, timestamp: &str, id: &str, tool: &str, args: Value) -> String {
    json!({
        "spec": spec,
        "interception_point": "pre_tool_call",
        "timestamp": timestamp,
        "tool_call": {"id": id, "name": tool, "args": args},
    })
    .to_string()
}

fn v08_request(id: &str, tool: &str, args: Value) -> String {
    request(
        PreToolCallRequest::SPEC_VERSION,
        "2026-10-30T16:00:04Z",
        id,
        tool,
        args,
    )
}

fn build_context(
    builder: &mut AgentContextBuilder,
    wire: &str,
) -> Result<AgentContext, WireJsonError> {
    let request = PreToolCallRequest::from_wire_json(wire)?;
    let call = request.tool_call;
    let mut args = Map::with_capacity(call.args.len());
    for (key, value) in call.args {
        args.insert(key, value.to_value().map_err(WireJsonError::Codec)?);
    }
    Ok(builder.pre_tool_call(&call.id, &call.name, Value::Object(args)))
}

fn assert_invalid_wire(
    result: Result<AgentContext, WireJsonError>,
    expected_pointer: &str,
    expected_code: &str,
) {
    match result {
        Err(WireJsonError::InvalidWire(errors)) => {
            assert!(
                errors
                    .iter()
                    .any(|e| e.pointer == expected_pointer && e.code == expected_code),
                "expected ({expected_pointer:?}, {expected_code:?}), got {errors:?}"
            );
        }
        other => {
            panic!("expected InvalidWire({expected_pointer:?}, {expected_code:?}), got {other:?}")
        }
    }
}

#[tokio::test]
async fn generated_v08_request_reaches_acs_policy() {
    let policy = ActivatedPolicy::activate_from_path(
        common::repo_root()
            .join("examples")
            .join("bank_agent")
            .join("manifest.bench.yaml"),
    )
    .expect("activate the bundled local Rego policy");
    let mut emitter = InterceptionEmitter::new(SpecVersion::V0_1, EnforcementMode::Enforce, None);
    emitter.register(Box::new(policy.interceptor()));
    let mut builder = AgentContextBuilder::new(SpecVersion::V0_1, "test-agent", "acs", "test");

    let malformed_args = v08_request("invalid", "wire_transfer", json!([1, 2]));
    assert_invalid_wire(
        build_context(&mut builder, &malformed_args),
        "/tool_call/args",
        "type",
    );

    let wrong_spec = request(
        "agent-hooks/draft",
        "2026-10-30T16:00:04Z",
        "wrong-spec",
        "wire_transfer",
        json!({"amount": 100}),
    );
    assert_invalid_wire(build_context(&mut builder, &wrong_spec), "/spec", "const");

    let bad_timestamp = request(
        PreToolCallRequest::SPEC_VERSION,
        "not-a-timestamp",
        "bad-ts",
        "wire_transfer",
        json!({"amount": 100}),
    );
    assert_invalid_wire(
        build_context(&mut builder, &bad_timestamp),
        "/timestamp",
        "format",
    );

    let duplicate_key = concat!(
        r#"{"spec":"agent-hooks/0.8","interception_point":"pre_tool_call","#,
        r#""timestamp":"2026-10-30T16:00:04Z","#,
        r#""tool_call":{"id":"dup","name":"wire_transfer","args":{"amount":100,"amount":200}}}"#,
    );
    assert_invalid_wire(
        build_context(&mut builder, duplicate_key),
        "",
        "duplicate_key",
    );

    let lossy_number = concat!(
        r#"{"spec":"agent-hooks/0.8","interception_point":"pre_tool_call","#,
        r#""timestamp":"2026-10-30T16:00:04Z","#,
        r#""tool_call":{"id":"big","name":"wire_transfer","args":{"amount":18446744073709551616}}}"#,
    );
    assert!(matches!(
        build_context(&mut builder, lossy_number),
        Err(WireJsonError::Codec(_))
    ));

    let low = v08_request("small", "wire_transfer", json!({"amount": 9999}));
    let mut ctx = build_context(&mut builder, &low).expect("validate and decode v08 request");
    assert_eq!(ctx["sequence"], 0);
    let allowed = emitter
        .emit(&mut ctx)
        .await
        .expect("below-threshold transfer");
    assert_eq!(allowed.record.verdict.decision, Decision::Allow);
    assert_eq!(allowed.target, json!({"amount": 9999}));

    let spoofed = json!({
        "spec": PreToolCallRequest::SPEC_VERSION,
        "interception_point": "pre_tool_call",
        "timestamp": "2026-10-30T16:00:04Z",
        "sequence": 99,
        "agent": {"id": "spoofed-agent", "framework": "spoofed"},
        "tool_call": {"id": "spoof", "name": "wire_transfer", "args": {"amount": 100}},
    })
    .to_string();
    let mut ctx =
        build_context(&mut builder, &spoofed).expect("extra top-level members stay ignored");
    assert_eq!(ctx["sequence"], 1);
    assert_eq!(ctx["agent"]["id"], "test-agent");
    let allowed = emitter
        .emit(&mut ctx)
        .await
        .expect("host-owned metadata stays intact");
    assert_eq!(allowed.record.verdict.decision, Decision::Allow);

    let high = v08_request("large", "wire_transfer", json!({"amount": 10000}));
    let mut ctx = build_context(&mut builder, &high).expect("validate and decode v08 request");
    let blocked = emitter
        .emit(&mut ctx)
        .await
        .expect_err("threshold transfer");
    assert_eq!(blocked.record.verdict.decision, Decision::Deny);
    assert_eq!(
        blocked.record.verdict.reason.as_deref(),
        Some("large_wire_transfer_requires_review")
    );
    assert!(blocked
        .record
        .verdict
        .approval
        .as_ref()
        .is_some_and(|map| map.is_empty()));

    let lookup = v08_request("lookup", "lookup_account", json!({"amount": 10000}));
    let mut ctx = build_context(&mut builder, &lookup).expect("validate and decode v08 request");
    let allowed = emitter
        .emit(&mut ctx)
        .await
        .expect("lookup is not a transfer");
    assert_eq!(allowed.record.verdict.decision, Decision::Allow);

    let unknown = v08_request("unknown", "unknown_tool", json!({"amount": 10000}));
    let mut ctx = build_context(&mut builder, &unknown).expect("validate and decode v08 request");
    let blocked = emitter.emit(&mut ctx).await.expect_err("unknown tool");
    assert_eq!(blocked.record.verdict.decision, Decision::Deny);
    assert_eq!(
        blocked.record.verdict.reason.as_deref(),
        Some("runtime_error:tool_unknown")
    );
    assert!(blocked.record.verdict.approval.is_none());
}
