# Agent Control Specification

The Agent Control Specification (ACS) is a stateless, deterministic
**policy decision runtime** for agent security, built on the
[agent-hooks](https://github.com/responsibleai/agent-hooks) control
contract.

The layering:

- agent-hooks defines the control contract: eight interception
  points, the `AgentContext` payload, the three-verdict model
  (`allow` / `deny` / `transform`, with warnings and liftable denies),
  host obligations, composition, and the conformance test kit.
- ACS, this repository, is a conformant interceptor: a host framework
  emits interception points through an agent-hooks emitter, and ACS
  evaluates the bound policy (manifest binding, Cedar, Rego or custom
  dispatchers, annotators, information-flow labels) and returns an
  agent-hooks verdict.
- Hosts and frameworks integrate agent-hooks once and gain ACS (or any
  other interceptor) without bespoke glue.

ACS decisions are deterministic: the same manifest, the same context,
the same annotations and the same dispatcher results give the same
verdict. A dispatcher is the host-trusted code that runs an annotator
or a policy, so a dispatcher that reads a clock or the network breaks
replay. The bundled Rego dispatcher blocks `http.send`, and it blocks
the clock and random builtins (`time.now_ns`, `rand.intn`,
`uuid.rfc4122`, `opa.runtime`), so a policy that calls one fails
closed. Escalation is expressed natively as a liftable deny (`deny` +
`approval`); warnings ride on `allow`.

ACS computes verdicts and nothing else. It does not sandbox, it does
not isolate processes, and it does not mediate a path that bypasses an
intervention point. It applies no transform, resolves no approval and
keeps no record. Enforcement is the job of the agent-hooks emitter and
the host that owns it: the emitter blocks a denied action and hands back
the transformed target the host must use. The host is fully trusted;
conformance is a test result, not a certification. The threat model is
in [specification section 21](spec/SPECIFICATION.md#21-security-considerations)
and in the [agent-hooks threat model](https://github.com/responsibleai/agent-hooks/blob/main/docs/THREAT-MODEL.md).

Security: see [SECURITY.md](SECURITY.md) for the trust model and how to
report a vulnerability.

## Layout

| Path | Contents |
| --- | --- |
| `engine/` | Rust evaluation core (`agent-control-spec` crate): manifest, dispatchers, annotators, policy-output normalization, and the Agent Hooks 0.8 binding (`ActivatedPolicy::register_hooks`) |
| `sdk/ffi/` | C ABI over the engine (`agent-control-spec-ffi`), which the .NET binding calls |
| `sdk/python/` | Python binding: `agent_control_spec` package exposing an Agent Hooks 0.8 interceptor over the engine |
| `sdk/remote-policy/python/` | Optional `agent-control-spec-remote-policy` Python distribution for remote policy downloads and pluggable authentication; not installed with the base SDK |
| `sdk/node/` | Node binding: `@responsibleai/agent-control-spec` |
| `sdk/dotnet/` | .NET binding: `ResponsibleAI.AgentControlSpec` |
| [`generator/`](generator/README.md) | Optional `acs-policy-gen` authoring tool. Produces draft manifests and Rego from prose, with parser checks and ACS validation |
| `spec/` | The ACS specification (policy plane) and schemas |
| `policy/` | Cedar and Rego policy libraries |
| `fixtures/` | Evaluation fixtures |
| `examples/` | Example manifests and hosts; `python_composition/` runs in CI and `bank_agent/` feeds the engine tests and the benchmark |
| `docs/EXTRACTION.md` | Provenance map from the previous tree |

## Status

Rust builds require Rust 1.89 or newer. See
[manifest parsing](docs/manifest-parsing.md) for YAML typing rules, host-controlled
parsing budgets and parser dependency details.

Rust: if your host crate and this checkout are in sibling directories, add
the ACS engine to the host crate with:

```sh
cargo add agent-control-spec --path ../agent-control-spec/engine --features default-dispatchers,tokio
```

If you use the published ACS `0.4.0-beta.2` instead, follow
[that release's README](https://github.com/responsibleai/agent-control-spec/blob/v0.4.0-beta.2/README.md)
for the Agent Hooks `0.1.0-beta.2` API. For the zero-config constructor below,
enable `default-dispatchers` and `tokio` and run the emitter on a Tokio runtime
with time enabled. If you disable the default features on ACS, also enable
`rego` or `opa`. Use the same Agent Hooks Rust SDK version that
[the engine](engine/Cargo.toml) uses:

```toml
[dependencies]
agent-hooks-sdk = { version = "=0.8.0-beta.1", features = ["v08"] }
```

**All ACS SDKs (Rust, .NET, Python, optional remote-policy, and Node) are
Agent Hooks 0.8 only.** Every SDK speaks `spec: "agent-hooks/0.8"` with
whole-member transform projection, strict 0.8 JSON number validation, and
host-configured trusted agent identity. ACS has no wire-version selector
and no 0.1 fallback. To stay on Agent Hooks 0.1, pin the previous ACS
release (`0.4.0-beta.2` and its matching 0.1 Agent Hooks package). In Rust,
register the policy with the 0.8 emitter:

```rust
use agent_control_spec::ActivatedPolicy;
use agent_hooks::v08::{HookEmitter, PreToolCallRequest, ToolCall};

fn guarded_emitter() -> Result<HookEmitter, Box<dyn std::error::Error>> {
    let policy = ActivatedPolicy::activate_from_path("manifest.yaml")?;
    Ok(policy
        .register_hooks(HookEmitter::builder(), Some("demo-agent"))?
        .build()?)
}

async fn guard_call(
    emitter: &HookEmitter,
    request: PreToolCallRequest,
) -> Result<ToolCall, Box<dyn std::error::Error>> {
    let outcome = emitter.emit(request).await;
    if !outcome.proceeds {
        return Err("tool call blocked by policy".into());
    }
    Ok(outcome.request.tool_call)
}
```

Use the returned tool call, not the original: it has any arguments the emitter
replaced. The policy's audit label is `acs` by default. When composing
policies, use `register_named_hooks(builder, agent_id, name)` to give each
binding a distinct, payload-free label in `verdicts[].name`. The label is
separate from the agent identity. Bind `pre_tool_call` in the manifest (for
example, target `$snap.tool_call.args`). Unconfigured points deny; use
`policy.governs(point)` with `agent_control_spec::InterceptionPoint` if the host
intentionally emits only for configured points. Before migrating
a legacy manifest, check its selectors against the 0.8 request shape. For
example, 0.8 uses `$snap.messages` at `pre_model_call` and `$snap.response` at
`post_model_call`. Neither `session` nor `sequence` is a standard 0.8 request
field. Pass a host-configured agent ID for Cedar or policies that read
`$snap.agent`; ACS ignores identity supplied in the request.
The emitter rejects unsupported numbers with `host_error:context_invalid`.
If a number reaches ACS and is an integral value outside `i64::MIN..=u64::MAX`
(in any spelling, including scientific notation such as `1e20` or `-1e19`) or
a non-integral float that cannot round-trip losslessly in `f64`, ACS denies it
with `runtime_error:request_invalid`. Neither case reaches policy dispatch.
Unchanged numbers in an accepted whole-member transform retain their JSON
spelling.

On a Tokio host, enable ACS's `tokio` feature so the emitter can time out
while evaluation runs on a blocking worker. Each binding admits up to eight
queued or running evaluations; additional calls deny. A binding timeout covers
queueing, annotation, and policy evaluation. The built-in HTTP annotators and
in-process Rego take the smaller of their configured timeout and the time
remaining. If the emitter stops waiting, ACS aborts queued work and stops
admitting new dispatcher calls. Work that cannot be interrupted (for example
Cedar or a synchronous host dispatcher) keeps its slot until it returns.
Without an active Tokio runtime, timed bindings deny before calling a
dispatcher; untimed bindings run inline. The Agent Hooks SDK can supply a
default timeout when a timer is present. For deliberately synchronous hooks
with no deadline, set `HookEmitter::builder().with_default_timeout_ms(None)`.
The optional OPA CLI backend denies timed bindings because its subprocess
I/O cannot honor the hook deadline.

The engine's `decision` and `intervention_point.transformed` telemetry
describes the engine evaluation, not the final hook outcome. The 0.8
projection can deny a proposed transform that does not fit the point's
writable member. Enforce and audit the emitter's effective verdict and request.

The Rust `activate_from_path` convenience method uses Rego and the bundled
annotators. Use `ActivatedPolicy::activate_with` for another policy dispatcher,
such as the built-in Cedar evaluator.

Python: [SDK quickstart](sdk/python/README.md) and
[composing ACS controls through Agent Hooks](docs/ACS-AND-AGENT-HOOKS.md).

Node: `npm install @responsibleai/agent-control-spec`, see the
[Node wrapper](sdk/node/README.md). A plain install gets the newest
release, pre-releases included; the channel tags `alpha`, `beta` and
`rc` exist for pinning to one line.

.NET: `dotnet add package ResponsibleAI.AgentControlSpec --prerelease`,
see the [.NET wrapper](sdk/dotnet/README.md).
