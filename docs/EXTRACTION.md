# Extraction map

This repository is the Agent Control Specification (ACS) policy
decision runtime, extracted from the `agent-policy-spec/policy-engine`
tree of the Agent Governance Toolkit and re-based on the
[agent-hooks](https://github.com/responsibleai/agent-hooks) control
contract. ACS no longer defines its own interception layer: it is a
conformant interceptor: a host framework emits interception
points through an agent-hooks emitter, and ACS evaluates bound
policies and returns agent-hooks verdicts.

## Source → destination

| Source (`policy-engine/`) | Destination | Notes |
| --- | --- | --- |
| `core/src/manifest.rs` | `engine/src/manifest.rs` | Policy/intervention-point binding grammar. Point names validate against the agent-hooks closed set. |
| `core/src/runtime.rs` | `engine/src/runtime.rs` | Evaluation pipeline (annotators → policy → normalization). Transform application and `evaluate_only` handling removed; those are host obligations under agent-hooks. |
| `core/src/policy.rs`, `cedar.rs`, `opa.rs`, `dispatchers/` | `engine/src/…` | Dispatcher plane, unchanged in structure. `engine/src/rego.rs` adds the in-process Rego dispatcher that supersedes `opa.rs` as the bundled default. |
| `core/src/annotation.rs`, `tool_projection.rs` | `engine/src/…` | Annotator plane. |
| `core/src/paths.rs` | `engine/src/paths.rs` | `$policy_target` root renamed `$target` (agent-hooks transform grammar). `$snap` remains the manifest's name for the agent context. |
| `core/src/policy_input.rs` | `engine/src/policy_input.rs` | Builds the policy-input document from an agent-hooks `AgentContext`. Canonicalization/identity helpers removed; context identity is owned by agent-hooks (§10). |
| `core/src/error.rs` | `engine/src/error.rs` | `runtime_error:*` reserved reasons kept for the policy plane. Approval- and effects-related variants removed (approval seam and transform enforcement are host-side). |
| `core/src/limits.rs`, `telemetry.rs`, `perf_telemetry.rs`, `constants.rs` | `engine/src/…` | Unchanged in role. |
| `core/src/verdict.rs` | `engine/src/policy_output.rs` | Rewritten. The five-decision enum is gone; policy outputs normalize to agent-hooks `Verdict` values natively (`warn` intent → `allow` + `warnings[]`, `escalate` intent → `deny` + `approval{}`). Evidence uses the agent-hooks type and size bound. |
| `core/src/intervention_point.rs` | — | Superseded by `agent_hooks::InterceptionPoint` / `EnforcementMode`. |
| `core/src/effects.rs` | — | Removed (already sunset in the source; `transform` is the only value-changing decision). |
| `core/src/ffi.rs` | `sdk/ffi` | C ABI over the engine, built as the workspace crate `agent-control-spec-ffi` (cdylib and rlib, `publish = false`, not on crates.io). The .NET binding loads it. |
| `spec/SPECIFICATION.md` | `spec/SPECIFICATION.md` | Interception-layer sections replaced by references to AGENT-HOOKS-0.1; policy-plane sections retained. |
| `spec/schema/` | `spec/schema/` | Manifest and advice schemas kept. The wire schemas stay under `spec/schema/wire/`; `verdict.schema.json` describes the normalized policy output, and the verdict a host receives is the agent-hooks verdict. |
| `policy/` | `policy/` | Cedar/Rego policy libraries. |
| `tests/fixtures` | `fixtures/` | Evaluation fixtures. |
| `sdk/python` | `sdk/python` | PyO3 binding; exposes Agent Hooks 0.8 wire types (`HookVerdict`, `HookResponse`, `InterceptionPoint`, `Decision`) and wraps the engine as a 0.8 interceptor. |
| `sdk/node` | `sdk/node` | napi binding (`@responsibleai/agent-control-spec`); exposes Agent Hooks 0.8 TypeScript contracts and wraps the engine as a 0.8 interceptor. |
| `sdk/dotnet` | `sdk/dotnet` | `ResponsibleAI.AgentControlSpec`; wraps the engine as an agent-hooks interceptor (`AcsInterceptor : IInterceptor`) over the `sdk/ffi` C ABI. |
| `sdk/rust` | — | Not reintroduced. Rust consumers use the `engine` crate directly. |
| `core/tests/` | `engine/tests/` | Ported; assertions updated to the native verdict shapes (advisory → `allow`+`warnings`, escalation → `deny`+`approval`). Not ported: `ffi_*.rs` (the C ABI was rebuilt in `sdk/ffi`, which carries its own unit tests in `sdk/ffi/src/lib.rs`), `frozen_contract.rs` (pinned the superseded wire), `parity_canonical.rs` (identity parity is owned by the agent-hooks golden vectors). |
| `tests/conformance/` | `tests/conformance/` | Executable corpus ported, minus the approval-seam and evaluate-only cases (host obligations under AGENT-HOOKS-0.1 §8–§9, covered by that contract's kit). |
| `examples/` | `examples/` | Imported for the end-to-end suites. `python_composition/` and the `bank_agent/` assets are on the current contract. The [.NET records example](../examples/records_agent/README.md) uses the Agent Hooks 0.8 emitter. `basic_host.rs`, `ifc_agent/demo.rs`, `coding_agent/app`, `support_agent/app`, `research_agent/app` and everything under `from_agentshield/` still speak the superseded API and are pending a rewrite as emitter-based hosts or removal. |
| — | `conformance/agent-hooks/` | New: vendored Agent Hooks 0.8 vector corpus (`0.8/vectors/`), provenance, and the per-part conformance report produced by `engine/tests/agent_hooks_conformance/` (a repo-local port of upstream's `publish = false` 0.8 harness). The earlier AGENT-HOOKS-0.1 corpus and CTK reference-host harness were removed when the Rust hook host API became 0.8 only. |
| `integrations/`, `benchmarks/`, `deploy/` | — | Out of scope for the runtime repository. |
| `generator/` | `generator/` | The natural-language path is ported as `agent-control-spec-generator`; guided `acs-generate init` remains in AGT. Regorus parses authoring conditions through the Python native binding, without an OPA executable. ACS `validate_artifacts` and `ActivatedPolicy.from_memory` compile and smoke-evaluate the rendered policy. Generated targets use point-specific Agent Hooks 0.8 selectors (`$.input`, `$.tool_call.args`, `$.output`, `$.messages`, `$.response`). See `generator/README.md` for the source revision and port boundaries. |
