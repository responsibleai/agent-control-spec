// Copyright (c) Microsoft. All rights reserved.

//! Agent Hooks 0.8 conformance for the ACS engine.
//!
//! The `assert`, `declaration`, `harness`, `runner`, `scripts` and `vector`
//! modules are ported from the upstream `agent-hooks-conformance` crate
//! (`sdk/rust/conformance` in responsibleai/agent-hooks at the commit recorded
//! in `conformance/agent-hooks/PROVENANCE.md`). That crate is `publish = false`,
//! so it is carried here as test code. The only changes are module wiring,
//! workspace fixture loading, and replacing `futures_util::BoxFuture` with
//! its std equivalent. Expectations are unchanged.
//!
//! The numbered vectors drive the published `agent-hooks-sdk` 0.8 emitter with
//! scripted interceptors: they prove the emitter this engine registers on meets
//! the 0.8 contract. The `acs_*` tests below drive this repository's real
//! policy path (`ActivatedPolicy::register_hooks`) through the same emitter.

mod assert;
#[path = "../common/mod.rs"]
mod common;
mod declaration;
mod harness;
mod runner;
mod scripts;
mod vector;

use agent_control_spec::{
    ActivatedPolicy, AnnotatorDispatcher, AnnotatorInvocation, JsonValue, Manifest,
    PolicyDispatcher, PreparedPolicyInvocation, RuntimeError,
};
use agent_hooks::v08::{Capability, Decision, HookEmitter, InterceptionRecord};
use runner::{run_vector, Status};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{Arc, Mutex},
};
use vector::{load_vectors, Vector};

pub(crate) type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Pinned outcome of the vendored corpus. A change in any of these fails the
/// suite instead of silently rewriting `REPORT.md`.
const EXPECTED_VECTORS: usize = 117;
const EXPECTED_PASSED: usize = 113;
/// Vectors skipped because the run does not declare `incremental_output`.
const EXPECTED_SKIPS: [&str; 4] = ["AH-CTK-110", "AH-CTK-111", "AH-CTK-112", "AH-CTK-113"];

fn conformance_dir() -> PathBuf {
    common::repo_root().join("conformance").join("agent-hooks")
}

fn vectors_dir() -> PathBuf {
    conformance_dir().join("0.8").join("vectors")
}

fn read_vector_fixture(name: &str) -> String {
    let path = vectors_dir().join(name);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read vector {}: {error}", path.display()))
}

/// What `PROVENANCE.md` records about the vendored corpus.
struct Provenance {
    tag: String,
    commit: String,
    files: usize,
    digest: String,
}

fn read_provenance() -> Provenance {
    let text = std::fs::read_to_string(conformance_dir().join("PROVENANCE.md"))
        .expect("read conformance/agent-hooks/PROVENANCE.md");
    // `- Label: `value`` or `- Label: value (note)`: the first token.
    let field = |label: &str| -> String {
        let prefix = format!("- {label}: ");
        text.lines()
            .find_map(|line| line.strip_prefix(&prefix))
            .map(|rest| rest.trim_start_matches('`'))
            .and_then(|rest| rest.split(['`', ' ']).next())
            .unwrap_or_else(|| panic!("PROVENANCE.md has no `- {label}:` line"))
            .to_owned()
    };
    Provenance {
        tag: field("Tag"),
        commit: field("Commit"),
        files: field("Files").parse().expect("PROVENANCE.md file count"),
        digest: field("Digest"),
    }
}

/// The `agent-hooks-sdk` version the engine resolves, read from the
/// workspace lock file so the report names the SDK the run used.
fn agent_hooks_sdk_version() -> String {
    let lock =
        std::fs::read_to_string(common::repo_root().join("Cargo.lock")).expect("read Cargo.lock");
    let mut lines = lock.lines();
    while let Some(line) = lines.next() {
        if line.trim() == "name = \"agent-hooks-sdk\"" {
            return lines
                .next()
                .and_then(|next| next.trim().strip_prefix("version = \""))
                .and_then(|rest| rest.strip_suffix('"'))
                .expect("Cargo.lock: version follows the package name")
                .to_owned();
        }
    }
    panic!("Cargo.lock does not resolve agent-hooks-sdk");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The SHA-256 of one vector as `sha256sum` reports it on the LF file
/// the upstream repository holds. A checkout that converts text files
/// to CRLF (Windows with `core.autocrlf`) would otherwise change every
/// byte digest, so `\r\n` is normalised to `\n` before hashing; the
/// vectors contain no bare `\r`, and `.gitattributes` pins them to LF.
fn vector_digest(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut normalised = Vec::with_capacity(bytes.len());
    let mut iter = bytes.iter().peekable();
    while let Some(&byte) = iter.next() {
        if byte == b'\r' && iter.peek() == Some(&&b'\n') {
            continue;
        }
        normalised.push(byte);
    }
    hex(&Sha256::digest(&normalised))
}

/// The corpus digest over a list of `<sha256>  <name>` lines, the way
/// `LC_ALL=C sort | sha256sum` computes it.
fn corpus_digest(mut lines: Vec<String>) -> String {
    use sha2::{Digest, Sha256};
    lines.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    hex(&Sha256::digest(lines.concat().as_bytes()))
}

#[test]
fn vector_digest_ignores_crlf_conversion_but_not_content_edits() {
    let lf = b"{\n  \"id\": \"AH-CTK-000\"\n}\n";
    let crlf = b"{\r\n  \"id\": \"AH-CTK-000\"\r\n}\r\n";
    let edited = b"{\n  \"id\": \"AH-CTK-001\"\n}\n";
    assert_eq!(vector_digest(lf), vector_digest(crlf));
    assert_ne!(vector_digest(lf), vector_digest(edited));
    // `printf '{\n  "id": "AH-CTK-000"\n}\n' | sha256sum`
    assert_eq!(
        vector_digest(lf),
        "9331bcc16ca1a4b006f38e4b859a596e06445696146010d851533b5b30fbb216"
    );
}

#[test]
fn vendored_vectors_match_the_provenance_digest() {
    let provenance = read_provenance();
    let dir = vectors_dir();
    let lines: Vec<String> = std::fs::read_dir(&dir)
        .expect("list vendored vectors")
        .map(|entry| entry.expect("directory entry").file_name())
        .filter_map(|name| name.into_string().ok())
        .filter(|name| name.starts_with("AH-CTK-") && name.ends_with(".json"))
        .map(|name| {
            let bytes = std::fs::read(dir.join(&name)).expect("read vector");
            format!("{}  {name}\n", vector_digest(&bytes))
        })
        .collect();
    assert_eq!(
        lines.len(),
        provenance.files,
        "PROVENANCE.md records {} vector files, the directory holds {}; \
         follow the refresh procedure in PROVENANCE.md",
        provenance.files,
        lines.len()
    );
    assert_eq!(
        corpus_digest(lines),
        provenance.digest,
        "the vendored vectors do not match the digest in PROVENANCE.md; \
         a vector was edited or added in-tree. Re-vendor the corpus from \
         agent-hooks {} ({}) or update PROVENANCE.md per its refresh procedure",
        provenance.tag,
        provenance.commit
    );
}

/// The `part` of each vector, read separately so the ported `Vector` type
/// stays identical to upstream.
fn parts() -> BTreeMap<String, String> {
    let dir = vectors_dir();
    std::fs::read_dir(&dir)
        .expect("list vendored vectors")
        .map(|entry| entry.expect("directory entry").path())
        .filter(|path| path.extension().and_then(|e| e.to_str()) == Some("json"))
        .map(|path| {
            let value: Value =
                serde_json::from_slice(&std::fs::read(&path).expect("read vector")).unwrap();
            (
                value["id"].as_str().unwrap().to_owned(),
                value["part"].as_str().unwrap_or("(none)").to_owned(),
            )
        })
        .collect()
}

#[tokio::test(start_paused = true)]
async fn numbered_conformance_0_8() {
    let provenance = read_provenance();
    let vectors = load_vectors(&vectors_dir()).unwrap();
    let parts = parts();
    let mut skipped = Vec::new();
    let mut failures = Vec::new();
    let mut ran = BTreeSet::new();
    let mut passed = 0;
    // part -> (passed, failed, skipped)
    let mut by_part: BTreeMap<&str, (usize, usize, usize)> = BTreeMap::new();
    for v in &vectors {
        assert!(ran.insert(&v.id), "duplicate {}", v.id);
        let tally = by_part.entry(parts[&v.id].as_str()).or_default();
        match run_vector(v).await {
            Ok(Status::Passed) => {
                passed += 1;
                tally.0 += 1;
            }
            Ok(Status::Skipped(missing)) if missing == [Capability::IncrementalOutput] => {
                skipped.push(v.id.as_str());
                tally.2 += 1;
            }
            Ok(other) => {
                failures.push(format!("{}: unexpected status {other:?}", v.id));
                tally.1 += 1;
            }
            Err(error) => {
                failures.push(format!("{} ({}): {error}", v.id, v.title));
                tally.1 += 1;
            }
        }
    }
    println!(
        "Conformance (conformance/agent-hooks/0.8/vectors): {} vectors, {} run, {passed} passed, \
         {} skipped (capability: {}), {} failed",
        vectors.len(),
        ran.len(),
        skipped.len(),
        skipped.join(", "),
        failures.len()
    );

    write_report(&provenance, &vectors, &by_part, passed, &failures, &skipped);

    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert_eq!(ran.len(), EXPECTED_VECTORS);
    assert_eq!(
        passed, EXPECTED_PASSED,
        "pass count changed; if intended, update the pinned expectation, the \
         regenerated REPORT.md and the CHANGELOG entry together"
    );
    assert_eq!(skipped, EXPECTED_SKIPS);
}

fn write_report(
    provenance: &Provenance,
    vectors: &[Vector],
    by_part: &BTreeMap<&str, (usize, usize, usize)>,
    passed: usize,
    failures: &[String],
    skipped: &[&str],
) {
    let mut report = String::from(
        "# Agent Hooks conformance report\n\n\
         Generated by `cargo test -p agent-control-spec --test agent_hooks_conformance`.\n\
         Do not edit by hand.\n\n\
         | Field | Value |\n| --- | --- |\n\
         | Wire spec | `agent-hooks/0.8` |\n",
    );
    report.push_str(&format!(
        "| SDK | `agent-hooks-sdk@{}` (features `v08`, `tokio-timeout`) |\n",
        agent_hooks_sdk_version()
    ));
    report.push_str(&format!(
        "| Kit | agent-hooks `{}` (commit `{}`), {} vectors vendored per `PROVENANCE.md` |\n",
        provenance.tag, provenance.commit, provenance.files
    ));
    report.push_str(
        "| Harness surface (scripted interceptors, not ACS) | `model_calls`, `tool_calls`, \
         `int64_json`, `bigint_json`, `host_declaration` |\n\
         | Posture | `tool_seam_host_error: continue` (the default) |\n\
         \n\
         ## What this proves\n\n\
         The numbered vectors run through the harness ported from upstream\n\
         `sdk/rust/conformance`. Each vector registers scripted interceptors on the\n\
         published `agent-hooks-sdk` 0.8 `HookEmitter`, the same emitter that\n\
         `ActivatedPolicy::register_hooks` binds this engine to. They therefore\n\
         certify the emitter contract this engine relies on (ordering, records,\n\
         identity, approval, composition, timeouts, fail-closed handling), not ACS\n\
         policy semantics. The `host_declaration` vectors load documents through\n\
         the SDK loader using the harness's scripted `ctk.*` interceptor kinds;\n\
         ACS does not register a declaration kind of its own.\n\n\
         ACS policy evaluation through the 0.8 emitter is covered by\n\
         `acs_policy_drives_control_through_a_0_8_emitter` in the same suite and\n\
         by `engine/tests/hooks_v08.rs`, `engine/tests/interceptor_blocking.rs`,\n\
         `engine/tests/evidence_cap.rs` and `engine/tests/activation.rs`.\n\n\
         ## Results by part\n\n\
         | Part | Passed | Failed | Skipped |\n| --- | --- | --- | --- |\n",
    );
    for (part, (pass, fail, skip)) in by_part {
        report.push_str(&format!("| {part} | {pass} | {fail} | {skip} |\n"));
    }
    report.push_str(&format!(
        "\nTotal: {passed} passed, {} failed, {} skipped of {}.\n\n\
         ## Skipped vectors\n\n\
         ### `incremental_output` ({} vectors)\n\n\
         The published `agent-hooks-sdk` 0.8 emitter offers no incremental\n\
         output surface (upstream's own harness pins these same four skips),\n\
         and the ACS 0.8 hook binding evaluates each complete, buffered request.\n\
         So this run does not declare `incremental_output`. ACS's incremental\n\
         stream profile (`StreamSession`, specification section 18.1) is a\n\
         separate surface covered by the `stream_session_*` suites.\n\n",
        failures.len(),
        skipped.len(),
        vectors.len(),
        skipped.len()
    ));
    for id in skipped {
        report.push_str(&format!("- `{id}`\n"));
    }
    std::fs::write(conformance_dir().join("REPORT.md"), report).expect("write conformance report");
}

#[test]
fn unknown_setup_or_expectation_is_not_a_capability_skip() {
    let fixture = read_vector_fixture("AH-CTK-110-incremental-release-within-bound.json");
    let original: Value = serde_json::from_str(&fixture).expect("parse vector");
    for path in [
        "",
        "/expect",
        "/expect/interceptions/0",
        "/scenario",
        "/interceptor_script/0",
    ] {
        let mut fixture = original.clone();
        fixture.pointer_mut(path).unwrap()["unknown_ctk_field"] = true.into();
        let error = serde_json::from_str::<Vector>(&fixture.to_string())
            .err()
            .expect("unhandled CTK field was accepted");
        assert!(
            error
                .to_string()
                .contains("unknown field `unknown_ctk_field`"),
            "{error}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn capped_buffer_preserves_sink_observations_on_every_loader() {
    let source = read_vector_fixture("AH-CTK-140-declaration-max-buffered-at-bound.json");
    let mut fixture: Value = serde_json::from_str(&source).expect("parse vector");
    // Both required records have been evicted by shutdown. The expectations
    // must use actual sink deliveries while the SDK buffer retains only shutdown.
    fixture["host_declaration"]["configuration"]["records"]["max_buffered"] = 1.into();
    fixture["expect"]["records"]
        .as_array_mut()
        .unwrap()
        .insert(0, json!({"interception_point":"agent_startup"}));
    let vector = serde_json::from_str(&fixture.to_string()).unwrap();
    assert_eq!(run_vector(&vector).await.unwrap(), Status::Passed);
}

/// A policy that escalates wire transfers above a threshold, redacts
/// account identifiers, and allows everything else.
struct DemoPolicy;

impl PolicyDispatcher for DemoPolicy {
    fn evaluate(
        &self,
        invocation: &PreparedPolicyInvocation,
    ) -> std::result::Result<JsonValue, RuntimeError> {
        let input = invocation.policy_input().expect("policy input");
        let target = &input["policy_target"]["value"];
        if target["amount"].as_u64().unwrap_or(0) > 10_000 {
            return Ok(json!({
                "decision": "escalate",
                "reason": "large_wire_transfer_requires_review"
            }));
        }
        if target["account"].as_str().is_some() {
            return Ok(json!({
                "decision": "transform",
                "reason": "account_identifier_redacted",
                "transform": {"path": "$target.account", "value": "[redacted]"}
            }));
        }
        Ok(json!({"decision": "allow"}))
    }
}

struct NoAnnotators;

impl AnnotatorDispatcher for NoAnnotators {
    fn dispatch(
        &self,
        _annotator_name: &str,
        _annotator: &AnnotatorInvocation,
        _preliminary_policy_input: &JsonValue,
    ) -> std::result::Result<JsonValue, RuntimeError> {
        Ok(json!({}))
    }
}

const DEMO_MANIFEST: &str = r#"
agent_control_specification_version: 0.4.0-alpha.1
policies:
  demo:
    type: test
intervention_points:
  pre_tool_call:
    policy:
      id: demo
    policy_target: $snap.tool_call.args
  post_tool_call:
    policy:
      id: demo
    policy_target: $snap.tool_result
"#;

fn pre_tool_call(id: &str, args: JsonValue) -> String {
    json!({
        "spec": "agent-hooks/0.8",
        "interception_point": "pre_tool_call",
        "timestamp": "2026-01-01T00:00:00Z",
        "tool_call": {"id": id, "name": "wire_transfer", "args": args}
    })
    .to_string()
}

#[tokio::test]
async fn acs_policy_drives_control_through_a_0_8_emitter() {
    let policy = ActivatedPolicy::activate_with(
        Manifest::from_yaml_str(DEMO_MANIFEST).expect("manifest"),
        Arc::new(NoAnnotators),
        Arc::new(DemoPolicy),
    )
    .expect("activate");
    let records: Arc<Mutex<Vec<InterceptionRecord>>> = Arc::default();
    let sink = Arc::clone(&records);
    let builder = HookEmitter::builder()
        .with_default_timeout_ms(None)
        .with_record_sink(move |record| {
            sink.lock().unwrap().push(record.clone());
            Ok(())
        });
    let emitter = policy
        .register_hooks(builder, Some("demo-agent"))
        .expect("register")
        .build()
        .expect("build");

    // Small transfer with an account identifier: the policy transforms and
    // the host sees the transformed request.
    let small = pre_tool_call("tc-1", json!({"amount": 100, "account": "CHK-1"}));
    let outcome = emitter.emit_raw(&small).await;
    assert!(outcome.proceeds, "{:?}", outcome.verdict);
    assert_eq!(outcome.verdict.decision, Decision::Transform);
    let effective: JsonValue = serde_json::from_str(outcome.request.as_raw_str()).unwrap();
    assert_eq!(
        effective["tool_call"]["args"]["account"],
        json!("[redacted]")
    );
    assert_eq!(effective["tool_call"]["args"]["amount"], json!(100));

    // The emitter carries exactly the verdict the direct path serializes.
    let mut snapshot: JsonValue = serde_json::from_str(&small).unwrap();
    snapshot["agent"] = json!({"id": "demo-agent"});
    let direct = agent_control_spec::wire::serialize_hook_response(
        agent_hooks::v08::InterceptionPoint::PreToolCall,
        policy.evaluate(agent_control_spec::InterceptionPoint::PreToolCall, snapshot),
        &small,
    )
    .unwrap();
    let direct: JsonValue = serde_json::from_str(&direct).unwrap();
    let emitted: JsonValue = serde_json::from_str(outcome.verdict.raw.as_raw_str()).unwrap();
    assert_eq!(direct["verdict"], emitted);

    // Large transfer: the escalation surfaces as a liftable deny and, with no
    // approval resolver registered, the deny stands and the call is blocked.
    let blocked = emitter
        .emit_raw(&pre_tool_call("tc-2", json!({"amount": 50_000})))
        .await;
    assert!(!blocked.proceeds);
    assert_eq!(blocked.verdict.decision, Decision::Deny);
    assert!(blocked.verdict.is_liftable);
    assert_eq!(
        blocked.verdict.reason.as_deref(),
        Some("large_wire_transfer_requires_review")
    );

    // Every emission reached the record sink, attributed to the ACS binding.
    let records = records.lock().unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0], outcome.record);
    assert_eq!(records[1], blocked.record);
    assert_eq!(records[1].verdict.decision, Decision::Deny);
    for record in records.iter() {
        let slots = record.verdicts.as_ref().expect("per-interceptor verdicts");
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].name.as_deref(), Some("acs"));
    }
}
