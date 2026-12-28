# Agent Control Specification Node wrapper

`@responsibleai/agent-control-spec` wraps the ACS policy decision
engine for the [Agent Hooks 0.8](https://github.com/responsibleai/agent-hooks)
wire contract (`spec: "agent-hooks/0.8"`). Every evaluation failure is
fail-closed (`runtime_error:*` deny).

## Install

```bash
npm install @responsibleai/agent-control-spec
```

A plain install gets the newest release, pre-releases included. The
channel tags `alpha`, `beta` and `rc` exist for pinning to one line
(`@responsibleai/agent-control-spec@beta`); or pin an exact published
version such as `@0.4.0-beta.1`. Check what the tags resolve to with
`npm view @responsibleai/agent-control-spec dist-tags`.

What the install provides:

- The loader package and one prebuilt native binary, the optional
  dependency that matches the host:
  - `@responsibleai/agent-control-spec-linux-x64-gnu`: Linux x64, glibc
  - `@responsibleai/agent-control-spec-linux-arm64-gnu`: Linux arm64, glibc
  - `@responsibleai/agent-control-spec-darwin-x64`: macOS x64
  - `@responsibleai/agent-control-spec-darwin-arm64`: macOS arm64
  - `@responsibleai/agent-control-spec-win32-x64-msvc`: Windows x64
- Zero runtime JavaScript dependencies: Agent Hooks 0.8 validation and
  whole-member transform projection run in the native Rust engine.
- Node.js 20 or newer.
- No musl (Alpine) binary and no source build on install. Another
  platform builds from a checkout: `npm ci && npm run build` in
  `sdk/node`, with a Rust toolchain installed.

## Usage

```ts
import { AGENT_HOOKS_SPEC, AcsInterceptor } from "@responsibleai/agent-control-spec";

const acs = AcsInterceptor.fromPath("manifest.yaml", { agentId: "demo-agent" });
const verdict = await acs.intercept({
  spec: AGENT_HOOKS_SPEC,
  timestamp: "2026-01-01T00:00:00Z",
  interception_point: "pre_tool_call",
  tool_call: { id: "call-1", name: "issue_refund", args: { order_id: "A-1001", amount: 150 } },
});
```

Zero-config construction: bundled annotators; Rego policies through the
in-process Rego evaluator, Cedar through the built-in evaluator (note:
bundled Cedar policies require `{ agentId }` so the engine can construct
the Cedar principal), `test` policies through their embedded verdict. Custom
policies require a host dispatcher and fail closed under this construction. The bundled
annotators make HTTPS calls during evaluation when the manifest declares
annotators, and evaluation blocks for the annotator budget. A manifest
with no annotators makes no network call.

`intercept` evaluates on a dedicated worker thread and returns a Promise,
so a host deadline (for example `Promise.race` with a fail-closed timeout
returning `{ decision: "deny", reason: "host_error:interceptor_timeout" }`)
can bound the caller's wait without blocking the event loop; `interceptSync`
evaluates inline on the JS thread, which nothing can preempt. Note that a
`Promise.race` timeout stops only the caller's wait, not an already-running
native thread or async custom dispatcher: the evaluation keeps its
`maxConcurrency` slot until it finishes, so custom dispatchers must enforce
finite deadlines. Pass trusted host identity via `{ agentId }` on
`AcsInterceptor` or `ActivatedPolicy`; untrusted request `agent` /
`envelope.agent` fields are stripped before evaluation, so Cedar policies
fail closed with `runtime_error:policy_invocation_failed` unless `agentId`
is configured.

## Activating a policy version

A host that pins a policy version and serves traffic against it wants
the expensive work done once, at a moment of its choosing.
`ActivatedPolicy.activate` reads the manifest, loads every Rego module
and data document, and compiles the entrypoint each intervention point
queries; every later `evaluate` costs no I/O and no compile.

Compiling is bounded by the eval timeout. A policy too slow to compile in
that window activates anyway, not necessarily fully readied, and pays compilation
on its first decision instead. The bundled Rego runner reads the timeout from
`ACS_OPA_TIMEOUT_MS` (default 5000 ms) once, when it starts, and applies it to
every policy in the process; there is no per-policy setting.


```ts
import { ActivatedPolicy } from "@responsibleai/agent-control-spec";

const policy = ActivatedPolicy.activate("manifest.yaml"); // once per version
const verdict = policy.evaluate("input", context);        // many times, hot path
policy.interventionPoints();                              // what this version governs
```

The instance is immutable and safe to use from concurrent evaluations. A
policy edit on disk needs a new activation: the host decides when a
version changes. Evaluation stays fail-closed, including for a point the
version does not bind; only boundary problems (an unknown point name, a
non-object context) throw.

### Activating from memory

A service that keeps manifests and Rego in a database has no directory to
point a manifest at. `ActivatedPolicy.activateFromMemory` takes both as
values, so nothing is staged to a temporary directory per activation:

```ts
const policy = ActivatedPolicy.activateFromMemory(manifestYaml, {
  gate: {
    modules: { "gate.rego": moduleSource },
    data: [{ mount: ["limits"], document: { daily: 42 } }],
  },
});
```

Each key names a Rego policy the manifest declares, and the bundle
replaces whatever `bundle` path that policy names. A data document
mounts at `data.<mount[0]>.<mount[1]>...`; an omitted or empty `mount`
puts it at the data root. Activation is refused when a Rego policy is
left naming a relative `bundle` or data path, since a manifest parsed from a
string has no directory to resolve it against. Absolute paths are left
alone, so a manifest can mix policy from the database with policy from a
known location on disk.

Manifests can also be checked on their own, without building a runtime
or resolving a policy bundle. Useful when generating or migrating manifests:

```ts
import { validateManifest, ManifestInvalidError } from "@responsibleai/agent-control-spec";

try {
  validateManifest(source);
} catch (error) {
  if (error instanceof ManifestInvalidError) console.error(error.message);
}
```

A manifest that uses `extends` cannot be judged from its own source,
because validation checks references across the merged document. Pass a
path instead and the chain is resolved first:

```ts
import { validateManifestFile } from "@responsibleai/agent-control-spec";

validateManifestFile("manifest.yaml");
```

`supportedManifestVersions()` reports the grammar versions this engine
accepts. Read it rather than hardcoding the set.

Build/test: `npm ci && npm test` (compiles the native engine binding; a
Rust toolchain is required).

Benchmark: `npm run bench` runs `bench/activation.bench.mjs` against
`examples/bank_agent`, reporting activation cost, first-evaluate cost,
warm p50/p95/p99, and throughput at concurrency 32.
