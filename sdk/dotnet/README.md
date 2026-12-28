# Agent Control Specification .NET wrapper

`ResponsibleAI.AgentControlSpec` wraps the ACS policy decision engine
as an [Agent Hooks](https://github.com/responsibleai/agent-hooks) interceptor
(`AcsInterceptor : IInterceptor, IHookInterceptor`). Both the managed SDK
and its bundled native library use spec 0.8 only, with no version switch or
fallback. To use spec 0.1, pin ACS `0.4.0-beta.1`. Evaluation failures
return a fail-closed `runtime_error:*` denial.

```csharp
using AgentControlSpec;
using ResponsibleAI.AgentHooks;

using var acs = AcsInterceptor.FromPath("manifest.yaml", name: "acs");
var emitter = HookEmitter.CreateBuilder()
    .WithMode(EnforcementMode.Enforce)
    .AddHook(acs, new BindingOptions { Name = "acs" }) // or .Use(acs, ...) for lower-overhead wire JSON
    .Build();
```

Register an interceptor with **either** `AddHook` (typed `IInterceptor`) **or** `Use`
(raw wire `IHookInterceptor`), never both on the same emitter, so each emission
evaluates once. Prefer `Use` on hot paths to avoid extra typed JSON round-trips.

`FromPath` installs the bundled dispatchers: Rego in process, Cedar
through the built-in evaluator, and the bundled annotators. The bundled
annotators make HTTPS calls during evaluation when the manifest declares
annotators, and evaluation blocks for the annotator budget. A manifest
with no annotators makes no network call.

### Agent Hooks 0.8 contract notes

- **Namespace and API:** Use `ResponsibleAI.AgentHooks` with `HookEmitter`,
  typed `*Request` / `*HookResponse` contracts, and `HookVerdict`.
- **Snapshot shape seen by policies:** Agent Hooks 0.8 omits `agent`, `session`,
  `sequence`, and `target` from wire requests, and wraps `input`/`output` as
  objects (`{ "role": ..., "content": ... }` / `{ "content": ... }`). Manifests
  that previously bound `agent_startup` to `$snap.agent` must either configure
  `agentId` (below) or target `$snap.agent_init`; otherwise evaluation fails
  closed with `runtime_error:path_missing`.
- **Trusted `agentId` for Cedar:** Because Agent Hooks 0.8 forbids taking
  identity from untrusted wire members (§4.1, §4.5), ACS strips
  request-supplied `agent` and `envelope.agent` from hook requests, including
  `ActivatedPolicy.Evaluate<TRequest>`. Pass a host-configured `agentId` to
  `AcsInterceptor.FromPath`,
  `AcsHostInterceptor.FromPath`, `AcsPolicy.Activate`, or
  `AcsPolicy.ActivateFromMemory` to inject a fresh trusted `agent: { id }`
  object for Cedar `Agent::<id>` principal resolution. The overload
  `ActivatedPolicy.Evaluate(InterceptionPoint, string)` takes a trusted,
  host-prepared ACS snapshot, not wire input. Without `agentId` it leaves
  snapshot identity untouched; do not pass untrusted request JSON to it.
- **Whole-target transforms and validation:** Path-based `$target` transforms
  are relative to the evaluated `policy_target`. For example, with
  `$.output.content`, `$target.label` edits `output.content.label` and
  `$target` replaces only `output.content`. The selector must be at or below
  the spec 0.8 point target
  member (`input`, `messages`, `response`, `tool_call.args`, `tool_result.value`,
  `output`). Rust constructs and validates the whole-target Agent Hooks 0.8
  response. Use the native library bundled with the matching .NET package.
  Invalid transform shapes, missing or incompatible selectors, forbidden
  transform points, reserved `host_error:` / `host_warning:` prefixes, I-JSON
  domain violations, and oversized evidence all fail closed with
  `runtime_error:policy_output_invalid`. Engine telemetry describes the
  engine's decision; the final hook result can deny a transform after
  projection. Enforce and audit that final result rather than the engine event.
- **Numeric precision:** The 0.8 binding denies with
  `runtime_error:request_invalid` before dispatch if a snapshot contains a
  mathematically integral number outside `i64::MIN..=u64::MAX` (in any
  spelling, including scientific notation such as `1e20` or `-1e19`) or a
  non-integral float that cannot round-trip losslessly in `f64`. Accepted
  transforms keep the original JSON spelling of unchanged numbers.

The typed `IInterceptor` methods (`OnInputAsync`, `OnPreToolCallAsync`, …)
and `IHookInterceptor.InterceptAsync` run the engine on a thread of their
own, so the emitter's timeout can fire while waiting; cancelling the token
ends the wait, not the engine call, which keeps its thread until every
dispatcher returns.

## Install

```sh
dotnet add package ResponsibleAI.AgentControlSpec --prerelease
```

The package is pre-release, so `--prerelease` is required until a
stable version ships.

Manifests can also be checked on their own, without building a runtime
or resolving a policy bundle. Useful when generating or migrating manifests:

```csharp
try
{
    AcsManifest.Validate(source);
}
catch (ManifestInvalidException error)
{
    Console.Error.WriteLine(error.Message); // names the offending field
}
```

A manifest that uses `extends` cannot be judged from its own source,
because validation checks references across the merged document. Pass a
path instead and the chain is resolved first:

```csharp
AcsManifest.ValidateFile("manifest.yaml");
```

`AcsManifest.SupportedVersions()` reports the grammar versions this
engine accepts. Read it rather than hardcoding the set.

## Upgrade from 0.4.0-beta.1 to 0.5.0-beta.3

This .NET upgrade moves from Agent Hooks 0.1 to 0.8. Once beta.3 is
published, install `ResponsibleAI.AgentControlSpec` version `0.5.0-beta.3`.
If you pin `ResponsibleAI.AgentHooks` directly, replace any 0.1 pin with
a version in `[0.8.0-beta.1, 0.9.0-0.0)`.
If you call `StreamSession.RecordVerdict`, pass the 0.8 `HookVerdict`
returned by `ActivatedPolicy.Evaluate` directly instead of serializing it
to JSON. Use `AgentInputRequest` for `UserRequest` and `PostModelCallRequest`
for `ModelGenerated`, and evaluate the text covered by the span. The session
checks the verdict shape for that point; it cannot tell which text or policy
produced the verdict. Malformed verdicts settle as `host_error:verdict_invalid`,
and unresolved liftable denies still deny. A transform ends the old session
without clearing the original text. Re-evaluate the whole replacement before
emitting it and start a new session if streaming resumes. `RecordOutcome`
is unchanged and is for outcomes the host has already validated and resolved.

Both examples guard the same input. Use a manifest that binds the `input`
hook for the corresponding wire version. If your policy expects the input
text, target `$.input` in 0.1 and `$.input.content` in 0.8.

**Before: ACS `0.4.0-beta.1` (Agent Hooks 0.1)**

```csharp
using AgentControlSpec;
using AgentHooks;

using var acs = AcsInterceptor.FromPath("manifest-v01.yaml", name: "acs");
var emitter = new InterceptionEmitter(EnforcementMode.Enforce);
emitter.Register(acs, "acs");

var context = new AgentContextBuilder(
    agentId: "demo-agent", framework: "demo", sessionId: "demo-session")
    .Input("Hello");

// Throws InterceptionBlockedException when the input is blocked.
var result = await emitter.EmitAsync(context);
var effectiveInput = result.Target;
```

**After: ACS `0.5.0-beta.3` (Agent Hooks 0.8)**

```csharp
using System;
using System.Text.Json;
using AgentControlSpec;
using ResponsibleAI.AgentHooks;

using var acs = AcsInterceptor.FromPath(
    "manifest-v08.yaml", name: "acs", agentId: "demo-agent");
var emitter = HookEmitter.CreateBuilder()
    .WithMode(EnforcementMode.Enforce)
    .AddHook(acs, new BindingOptions { Name = "acs" })
    .Build();

var result = await emitter.EmitAsync(new AgentInputRequest
{
    Timestamp = DateTimeOffset.UtcNow,
    Input = new AgentInput
    {
        Role = AgentInputRole.User,
        Content = JsonSerializer.SerializeToElement("Hello"),
    },
});

if (!result.Proceeds)
{
    Console.Error.WriteLine("Input blocked by ACS.");
    return;
}

var effectiveInput = result.Request.Input.Content;
```

Pass `effectiveInput` to the guarded action rather than the original text
so any transform is applied. In the 0.8 example, the optional `agentId`
comes from trusted host configuration, not the hook request.

## Activating a policy version

`AcsInterceptor` readies a policy lazily, on the first emission. A host
that pins a policy version and serves traffic against it wants the
opposite split: pay to read and compile the bundle once, at a moment of
its choosing, then evaluate a named intervention point with nothing left
to set up. Compiling is bounded by the eval timeout: a policy too slow to
compile in that window activates anyway, not necessarily fully readied, and pays
compilation on its first evaluation instead. The bundled Rego runner reads the
timeout from `ACS_OPA_TIMEOUT_MS` (default 5000 ms) once, when it starts, and
applies it to every policy in the process; there is no per-policy setting:

```csharp
using var policy = AcsPolicy.Activate("manifest.yaml");   // once per policy version
policy.Evaluate(InterceptionPoint.Input, inputContextJson);
policy.Evaluate(InterceptionPoint.PreToolCall, toolCallContextJson);
```

`ActivatedPolicy` is immutable and safe to evaluate from any number of
threads at once; keep one per policy version rather than one per
request. `InterventionPoints` reports the points the manifest binds, so
a host can skip emitting where the policy does not govern:

```csharp
if (policy.Governs(InterceptionPoint.PostToolCall))
    policy.Evaluate(InterceptionPoint.PostToolCall, contextJson);
```

A host that keeps manifests and Rego in a database has no path to give,
and staging both to a temporary directory before every activation is
work it should not have to do. `ActivateFromMemory` takes the manifest
as text and the modules as values:

```csharp
var bundles = new Dictionary<string, RegoBundle>
{
    ["gate"] = new RegoBundle
    {
        Modules = new Dictionary<string, string> { ["gate.rego"] = regoSource },
        Data = [new RegoDataDocument { Mount = ["limits"], Document = limits }],
    },
};

using var policy = AcsPolicy.ActivateFromMemory(manifestYaml, bundles);
```

`Mount` says where a data document lands under `data`; on disk that
comes from the file's directory, and nothing implies it in memory. A
`RegoBundle` carries source text and nothing compiled, so it costs
microseconds to build and is not worth caching on its own. Cache the
activated policy.

A Rego policy left naming a relative `bundle` or data path is refused: a
manifest parsed from text has no directory of its own, so the path would
resolve against the working directory and load a policy nobody chose.
Write it absolute to keep it.

Disposal is deterministic, safe to repeat, and safe against evaluations
already in flight. Evaluating an unbound point is not an exception; like
every other failure it is a fail-closed deny, here with reason
`runtime_error:intervention_point_unknown`.

A manifest names its policy bundle relative to itself, so the manifest
path is the only one that has to be right; the host's working directory
does not matter.

`bench/` measures this surface: activation cost, warm p50/p95/p99, and
throughput at concurrency 32. See [bench/README.md](bench/README.md).

Native libraries: the NuGet package carries `agent_control_spec_ffi`
for `linux-x64`, `linux-arm64`, `osx-x64`, `osx-arm64` and `win-x64`
under `runtimes/`. `ResponsibleAI.AgentHooks` `0.8.0-beta.1` is pure
managed .NET and ships no native library. Package users need no
loader-path setup.

Windows MSVC source builds enable Control Flow Guard (CFG) through the
repository's `.cargo/config.toml`. The package release includes a
CFG-instrumented `win-x64` ACS DLL and targets pure-managed
`ResponsibleAI.AgentHooks` `0.8.0-beta.1`. CI checks the ACS native DLL
metadata, and the release gate checks the exact NuGet payload against the
staged DLL.
The same build flags apply to Windows MSVC builds of the Node and Python
bindings, but their Windows release artifacts do not have CFG verification
gates. The .NET package gates verify only the `win-x64` NuGet assets.

Source checkouts: build the engine binding with
`cargo build --release -p agent-control-spec-ffi`, then run
`dotnet restore && dotnet test` from `sdk/dotnet` with `LD_LIBRARY_PATH`
(the platform loader path) pointing at `target/release`.
