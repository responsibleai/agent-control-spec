// Copyright (c) Microsoft. All rights reserved.

#![cfg(all(
    any(feature = "rego", feature = "opa"),
    feature = "default-dispatchers"
))]

use agent_control_spec::ActivatedPolicy;
use agent_hooks::contracts::draft::PreToolCallRequest;
use agent_hooks::{
    AgentContext, AgentContextBuilder, Decision, EnforcementMode, InterceptionEmitter, SpecVersion,
};
use serde_json::{json, Value};

mod common;

fn request(id: &str, tool: &str, args: Value) -> String {
    json!({
        "spec": "agent-hooks/draft",
        "interception_point": "pre_tool_call",
        "timestamp": "2026-10-30T16:00:04Z",
        "tool_call": {"id": id, "name": tool, "args": args},
    })
    .to_string()
}

fn build_context(
    builder: &mut AgentContextBuilder,
    wire: &str,
) -> serde_json::Result<AgentContext> {
    let request: PreToolCallRequest = serde_json::from_str(wire)?;
    let call = request.tool_call;
    let args = serde_json::to_value(call.args)?;
    Ok(builder.pre_tool_call(&call.id, &call.name, args))
}

#[tokio::test]
async fn generated_draft_request_reaches_acs_policy() {
    let policy = ActivatedPolicy::activate_from_path(
        common::repo_root()
            .join("examples")
            .join("bank_agent")
            .join("manifest.bench.yaml"),
    )
    .expect("activate the bundled local Rego policy");
    let mut emitter = InterceptionEmitter::new(SpecVersion::Draft, EnforcementMode::Enforce, None);
    emitter.register(Box::new(policy.interceptor()));
    let mut builder = AgentContextBuilder::new(SpecVersion::Draft, "test-agent", "acs", "test");

    let malformed = request("invalid", "wire_transfer", json!([1, 2]));
    assert!(build_context(&mut builder, &malformed).is_err());

    let low = request("small", "wire_transfer", json!({"amount": 9999}));
    let mut ctx = build_context(&mut builder, &low).expect("decode and map draft request");
    assert_eq!(ctx["sequence"], 0);
    let allowed = emitter
        .emit(&mut ctx)
        .await
        .expect("below-threshold transfer");
    assert_eq!(allowed.record.verdict.decision, Decision::Allow);
    assert_eq!(allowed.target, json!({"amount": 9999}));

    let high = request("large", "wire_transfer", json!({"amount": 10000}));
    let mut ctx = build_context(&mut builder, &high).expect("decode and map draft request");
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

    let lookup = request("lookup", "lookup_account", json!({"amount": 10000}));
    let mut ctx = build_context(&mut builder, &lookup).expect("decode and map draft request");
    let allowed = emitter
        .emit(&mut ctx)
        .await
        .expect("lookup is not a transfer");
    assert_eq!(allowed.record.verdict.decision, Decision::Allow);

    let unknown = request("unknown", "unknown_tool", json!({"amount": 10000}));
    let mut ctx = build_context(&mut builder, &unknown).expect("decode and map draft request");
    let blocked = emitter.emit(&mut ctx).await.expect_err("unknown tool");
    assert_eq!(blocked.record.verdict.decision, Decision::Deny);
    assert_eq!(
        blocked.record.verdict.reason.as_deref(),
        Some("runtime_error:tool_unknown")
    );
    assert!(blocked.record.verdict.approval.is_none());
}
