# agent-control-spec (Python)

Python binding for the Agent Control Specification runtime: a stateless
policy decision engine that plugs into any
[agent-hooks](https://github.com/responsibleai/agent-hooks) host as an
interceptor.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --pre agent-control-spec
python -m pip check
```

ACS requires Python 3.11 or newer. `--pre` includes prereleases.
Use normal dependency resolution, not `--no-deps`.

The example files are not included in the wheel. From the repository root,
run the complete
[two-policy example](https://github.com/responsibleai/agent-control-spec/blob/main/examples/python_composition/README.md):

```bash
python examples/python_composition/compose.py
python -m unittest discover -s examples/python_composition -v
```

It includes both manifests, their Rego policies, an evaluation context,
and an inert operation. For the composition logic, see
[ACS and Agent Hooks](https://github.com/responsibleai/agent-control-spec/blob/main/docs/ACS-AND-AGENT-HOOKS.md).

The Python snippets below build on one another. Run them in the same
interpreter from the repository root; the async example is independent.
First, construct an Agent Hooks 0.8 interceptor for one policy:

```python
from agent_control_spec import AcsInterceptor

limits = AcsInterceptor("examples/python_composition/limits.yaml", name="limits")
```

The manifest binds policies (Rego and Cedar through their built-in
evaluators, or `test` doubles) to interception points; the
runtime evaluates each Agent Hooks 0.8 request and returns a
schema-validated `HookVerdict`.
Evaluation failures normalize into fail-closed `deny` verdicts with
`runtime_error:*` reasons. Construction raises on loading errors, and
`intercept()` raises if the request cannot be serialized. An unknown or
missing point name in that request returns a fail-closed deny.
Do not catch failures and return an allow.

`AcsInterceptor` is synchronous. Releasing the GIL lets other threads
run, but does not yield the calling event loop. Async hosts should use
`AsyncAcsInterceptor` so timeouts can preempt waiting.

## Async hosts and partial-policy scope

`AsyncAcsInterceptor` is an awaitable adapter over an `ActivatedPolicy`,
with a dedicated worker pool for local manifests. Activate once outside the serving loop,
reuse the adapter across requests, and close it before shutting down
that loop.

```python
from agent_control_spec import (
    AGENT_HOOKS_SPEC,
    ActivatedPolicy,
    AsyncAcsInterceptor,
    Decision,
)

async_policy = ActivatedPolicy.activate("examples/python_composition/limits.yaml")


async def serve():
    async with AsyncAcsInterceptor(async_policy, max_concurrency=8) as control:
        request = {
            "spec": AGENT_HOOKS_SPEC,
            "timestamp": "2026-01-01T00:00:00Z",
            "interception_point": "pre_tool_call",
            "tool_call": {
                "id": "call-1",
                "name": "issue_refund",
                "args": {"order_id": "A-1001", "amount": 150},
            },
        }
        verdict = await control.intercept(request)
        if verdict.decision is Decision.TRANSFORM and verdict.transform is not None:
            return verdict.to_wire()["transform"]["args"]
        if verdict.decision is Decision.ALLOW:
            return request["tool_call"]["args"]
        raise RuntimeError(f"blocked: {verdict.reason}")
```

This isolated tool-call example returns an amount capped to 100 (using
`verdict.to_wire()["transform"]["args"]` to deep-thaw read-only nested mappings).
It is not a complete lifecycle host: a strict control must also bind any other
points that host emits, or the host must explicitly configure its scope.

The default is `Scope.STRICT`: evaluate every point, including unbound
points, preserving the existing fail-closed behavior.
For a deliberately partial control, opt in with
`AsyncAcsInterceptor(policy, scope=Scope.BOUND_POINTS_ONLY)` after
importing `Scope` from `agent_control_spec`. This allows **known**
lifecycle points that this activation does not bind. It never catches evaluation errors
and turns them into allows. Invalid point names remain boundary errors;
bound-point runtime failures remain denials. Keep emitting every host
lifecycle point so other registered controls still run. A scoped allow
is only this control's verdict, not a global exemption.
It carries `acs_point_unbound` in `verdict.reason`, so hosts can
distinguish a bypass from an ordinary bare allow.

### Admission, cancellation, and shutdown

For local policies, `max_concurrency` (default 8) bounds submitted evaluations per adapter.
The adapter does not put overflow evaluations into the executor queue.

| Setting | Behavior at capacity |
| --- | --- |
| `on_saturation=Saturation.REJECT` (default) | Immediate deny, `runtime_error:acs_async_capacity_exceeded`. |
| `on_saturation=Saturation.WAIT` | Wait up to `admission_timeout` (default 5 seconds), then deny `runtime_error:acs_async_admission_timeout`. |
| Waiter count reaches `max_pending` (default 64) | Immediate deny, `runtime_error:acs_async_capacity_exceeded`. |

Import `Saturation` from `agent_control_spec`; the equivalent strings
`"reject"` and `"wait"` are also accepted. `admission_timeout` bounds only
how long a queued call waits for a worker slot; it does not cap the native
evaluation itself. Enforce an end-to-end host deadline around
`await control.intercept(...)` (for example with `asyncio.wait_for(..., timeout=...)`,
denying fail-closed on `TimeoutError`) when you want one budget across wait
and evaluation. Set a shorter admission timeout when earlier rejection is
preferable.

Admission uses elapsed time, including event-loop delays, through
submission of a queued call. A busy loop can consume the budget even
after a worker becomes free. Expired queued calls are not submitted.
Choose a budget that accounts for expected evaluation latency, queue
depth and host-loop work; a longer timeout does not create capacity.

All these denials are final (no approval). The three
`runtime_error:acs_async_*` reasons are reserved for the `sdk-adapter`
producer. ACS rejects policy output that tries to use them, so a
policy cannot impersonate these adapter failures.

`acs_point_unbound` remains an ordinary diagnostic label on an allow,
not a runtime error. A policy can return that label too; it does not
provide authenticated attribution for a scope bypass.

The read-only `control.in_flight`, `control.waiting`, and
`control.closed` properties expose current occupancy and whether closing
has started. Read them on the adapter's event loop; `closed` can be true
while active calls are draining. Eligible waiters receive slots in FIFO
order; new calls cannot overtake a waiter whose slot was just granted.
This is admission order, not execution or completion order across workers.
`waiting` excludes granted reservations, while `in_flight` counts
submitted calls, so their sum can briefly exclude reserved slots.
Configuration must use positive integer capacities and a finite positive
admission timeout.

An expired waiter still occupies its queue entry until the event loop
processes its timeout or admission removes it. During that interval a
new call can receive `runtime_error:acs_async_capacity_exceeded` even
though an older waiter's deadline has passed. Expired work never starts.

A host deadline around `await control.intercept(...)` covers admission
**and** the awaited evaluation; treat expiry as a fail-closed denial
(for example `host_error:interceptor_timeout`). Caller cancellation
propagates as cancellation. Neither cancels a running native call:
capacity stays occupied until that call actually returns. A timed-out
call's eventual verdict cannot authorize the abandoned action.

For multi-agent remote policies, pass the trusted host `agent_id` to
`await control.intercept(request, agent_id=...)` (or pin it once on
`ActivatedPolicy.activate(..., agent_id=...)` / `AsyncAcsInterceptor(..., agent_id=...)`);
untrusted request-supplied `agent` / `envelope.agent` fields are stripped
before policy evaluation and routing.

Use `async with` or `await control.aclose()`. Closing wakes queued
waiters and rejects new calls with `runtime_error:acs_async_closed`, drains active
work, and joins the executor without blocking the loop. Cancellation
of `aclose()` leaves cleanup running; await it again before closing the
loop. An operation that never returns can prevent draining and interpreter
exit indefinitely: the interpreter joins the executor's worker threads.
Even `shutdown(wait=False)` cannot forcibly stop a running native callback.
Do not create a replacement adapter per timeout: that would defeat the
capacity bound. An adapter belongs to one event loop. A cross-loop
call raises `AsyncAcsLoopMismatchError` (a `RuntimeError` subclass).
Prefer closing the adapter before the owning loop. If that loop has
already closed, call `control.close()` synchronously, or await
`control.aclose()` from a replacement loop. Both reject further work,
cancel native work that has not started, join running workers, and clear
the abandoned loop's bookkeeping after native completion. Late worker
exceptions are still reported by type. Recovery does not make evaluation
on another loop valid.

`close()` can block while native work finishes. Never call it while the
owning loop is still open, even if temporarily stopped; use that loop's
`aclose()` instead. Cancelling an `aclose()` recovery awaiter does not
stop its shutdown thread. Recovery cannot terminate a hung callback.

Context variables are copied to evaluation workers. Custom annotator,
policy, and telemetry callbacks must be thread-safe. Unexpected worker
exceptions are propagated to the awaiter and logged by exception type
only, including after timeout; payloads and exception messages are not
logged by the adapter. Context serialization happens before submission;
serialization errors reach the caller without occupying a worker.

Adapter denials and scope bypasses never enter the engine, so they
return a `HookVerdict` directly without emitting engine telemetry events. An abandoned
call can later emit an engine decision of `allow` even though the host
already denied it on timeout or cancellation. That event describes the
evaluation, not what the host enforced.

A sink may receive one session's decision events out of lifecycle order.
Engine telemetry has no session/sequence fields; use the host's own
ordered audit trail to reconstruct lifecycle order and determine
what the host enforced.

### Operation deadlines

A host-side `asyncio.wait_for` timeout bounds the caller's wait, not downstream
execution. Configure finite deadlines before activation:

- Bundled HTTP annotators accept a positive `timeout_ms` in their
  declaration, for example `timeout_ms: 1000`. A local HTTP regression
  checks that this returns `runtime_error:annotation_timeout` even with
  no outer caller timeout.
- Custom dispatchers own connect/read/overall deadlines and retry
  budgets. A thread wrapper cannot impose hard termination on them.
- The bundled Rego runner reads `ACS_OPA_TIMEOUT_MS` at initialization
  (default 5000 ms). This bounds policy evaluation/readying, not the
  whole annotation-plus-policy pipeline. Its internal worker controls
  remain separate from the adapter's bound on calls to `evaluate`.
- `limits["manifest_url_timeout_ms"]` applies to manifest loading,
  not annotation or policy execution.

Budget for the sum of this point's sequential annotator deadlines,
policy work, and callback overhead. There is no universal wall-clock
bound when arbitrary host callbacks are involved. Eight lifecycle
points do not imply eight annotator calls: only each point's configured
`annotations` request annotation work.

## Activating a policy version

A host that pins a policy version and serves traffic against it wants
the expensive work done once, at a moment of its choosing.
`ActivatedPolicy` reads the manifest, loads every Rego module and data
document, and compiles the entrypoint each intervention point queries,
avoiding repeated bundle loading and compilation.

Compiling is bounded by the eval timeout. A policy too slow to compile in
that window activates anyway, not necessarily fully readied, and pays compilation
on its first decision instead.

```python
from pathlib import Path
from agent_control_spec import AGENT_HOOKS_SPEC, ActivatedPolicy

manifest_path = Path("examples/python_composition/limits.yaml")
policy = ActivatedPolicy(str(manifest_path))  # once per policy version
for amount in (40, 150):
    context = {
        "spec": AGENT_HOOKS_SPEC,
        "timestamp": "2026-01-01T00:00:00Z",
        "interception_point": "pre_tool_call",
        "tool_call": {
            "id": f"refund-{amount}",
            "name": "issue_refund",
            "args": {"order_id": "A-1001", "amount": amount},
        },
    }
    verdict = policy.evaluate("pre_tool_call", context)
    print(verdict.to_wire())
```

This returns `allow` for 40 and an Agent Hooks 0.8 whole-member `transform`
(`{"args": {"order_id": "A-1001", "amount": 100}}`) for 150. Evaluation
alone neither changes the context nor runs the operation. The host must
prevent denied calls and apply permitted transforms so the operation uses
the replaced member.

`warn` policy output becomes an allow carrying warnings; `escalate`
becomes a deny carrying an `approval` block. Without a resolver, an
enforcing host treats a liftable deny as a deny.

The instance is immutable and evaluation releases the GIL, so one
instance serves concurrent threads. A policy edit on disk needs a new
activation: the host decides when a version changes. Evaluation stays
fail-closed, including for a point the version does not bind; only
boundary problems (an unknown point name, a context that will not
serialize) raise. A known unbound point returns
`runtime_error:intervention_point_unknown`. Read
`policy.intervention_points` or `policy.governs(point)` to inspect an
activation's scope. These methods belong to `ActivatedPolicy`, not
`AcsInterceptor`. When wiring controls in a host, either bind every point
the host dispatches or configure `Scope.BOUND_POINTS_ONLY` on partial controls.

The constructor, `activate`, and `from_memory` all accept
`annotator_dispatcher`, `policy_dispatcher`, `telemetry_sink`,
`perf_telemetry` (`"off"`, `"external"`, or `"full"`), and `limits`,
as keyword arguments. These configure the activation used by the async
adapter too. Limits default field by field; inspect `DEFAULT_LIMITS`.
File activation applies loader limits while resolving `extends`.
In-memory activation still requires already-composed manifest text
and rejects unresolved relative bundle paths.
The `AcsInterceptor` constructor applies the same limits while loading
its manifest.

`evaluate()` and `AcsInterceptor.intercept()` are synchronous. GIL
release is not an asyncio yield, and an outer caller timeout cannot
preempt an inline synchronous call. Async services should use
`AsyncAcsInterceptor` as described above and drain outstanding work at
shutdown; cancelling the await does not stop the worker.

The supplied policies have no annotators. A manifest that opts into
bundled annotators can make network requests during evaluation.

`from_memory` takes manifest text and Rego sources as values, so nothing
is staged to a temporary directory per activation. Using the files above:

```python
manifest_yaml = manifest_path.read_text()
rego_source = (manifest_path.parent / "policy" / "limits.rego").read_text()
policy = ActivatedPolicy.from_memory(
    manifest_yaml,
    {"limits": {"modules": {"limits.rego": rego_source}}},
)
```

A bundle may also carry data documents, as
`{"mount": ["limits"], "document": {...}}` entries under `"data"`. A Rego
policy left naming a relative `bundle` or data path is rejected: manifest text
has no directory of its own, so the path would resolve against the
process working directory. Absolute paths are left as written.

Manifests can also be checked on their own, without building a runtime
or resolving a policy bundle. Useful when generating or migrating manifests:

```python
from agent_control_spec import ManifestInvalidError, validate_manifest

try:
    validate_manifest(manifest_path.read_text())
except ManifestInvalidError as error:
    print(error)  # names the offending field; do not serve this version
    raise
```

A manifest that uses `extends` cannot be judged from its own source,
because validation checks references across the merged document. Pass a
path instead and the chain is resolved first:

```python
from agent_control_spec import validate_manifest_file

validate_manifest_file(str(manifest_path))
```

`supported_manifest_versions()` reports the grammar versions this
engine accepts. Read it rather than hardcoding the set.

## Remote policies

Remote polling is a separate optional distribution,
`agent-control-spec-remote-policy`, not an extra or module in this base package.
Customers who need it install the
[polling package](https://github.com/responsibleai/agent-control-spec/blob/main/sdk/remote-policy/python/README.md).
Use the same async application setup shown above for a local ACS manifest or
`remote_policy` YAML: `policy = ActivatedPolicy.activate(path)`, then
`async with AsyncAcsInterceptor(policy) as control`.
See the complete
[managed remote example](https://github.com/responsibleai/agent-control-spec/blob/main/examples/remote_policy/README.md#same-application-setup-for-local-and-remote-yaml)
for registration and configuration.

For remote YAML, synchronous activation only captures validated configuration.
Async entry opens configured credentials, fetches **all** initial valid snapshots,
and starts the default HTTP source/poller. Revisions are replaced atomically in
memory; the stable policy object never swaps its native handle. Evaluation uses
the bounded isolated native worker. The outer interceptor checks the exact
snapshot after its final internal await and returns the full ACS verdict.
The API must return
the documented v1 ACS manifest/bundle envelope; no deployment-specific parser
is needed. The lower-level `PolicyPoller` downloads complete ACS/Rego
artifacts at startup, then every 300 seconds by default, using YAML
`agent_id`/`tenant_id`/`policy_id` registrations and independent in-memory caches.
Advanced hosts can inject `RemotePolicyFileLoader` through
`ActivatedPolicy.activate(path, remote_loader=loader)`. The optional adapter
accepts typed `source_factory`, `poller_factory`, and independent credential
registries or credentials; no cloud
provider or existing service API is assumed. No secret belongs in YAML.

`remote_policy.credentials` selects a trusted credential factory and its
non-secret provider options. Hosts can register factories for any platform;
an optional Azure credential adapter is available through that package's `azure`
extra. The default registry is empty: a `credential_ref` is refused unless the
host registered the provider its YAML names. Installing the base SDK does not
install polling, HTTP or cloud SDKs.
`CredentialProviderRegistry.open(config)` supplies the existing source's
credential mapping and owns factory cleanup. Request-aware providers can sign
the final HTTP request; the old single-header interface remains supported.
There is no module loading from YAML, ambient provider fallback or built-in AWS
policy source. See the
[custom-provider contract](https://github.com/responsibleai/agent-control-spec/blob/main/examples/remote_policy/README.md#custom-providers).

Remote activations are **single-owner/single-use**, including an interceptor
that is constructed and then closed without entry. Call `activate()` again for a
new lifetime and use separate loaders/registries for concurrent lifetimes.
Remote evaluation has one process-wide slot and no queue; every overlapping call
denies with `runtime_error:acs_async_capacity_exceeded`, not local default
concurrency 8. Each evaluation starts a fresh child process (median about 0.29
seconds on a Linux developer laptop), so the ceiling is roughly 3 to 4 evaluations
per second per process; measure your own host.
Only strict scope/default admission arguments are accepted. Remote synchronous
`evaluate`, `governs`, and `intervention_points` raise `ManagedPolicyUsageError`.
Before READY, calls raise that usage error; closing/closed calls deny, including
an evaluation cancelled by close. Caller-requested cancellation still propagates.
A failed startup remains a pre-READY usage error: create a fresh activation
instead of retrying that interceptor.
Closing during startup raises `ManagedPolicyUsageError("Remote startup was closed")`
unless the startup caller itself requested cancellation. Managed startup waits
up to 240 seconds and close waits up to 30 seconds for the loader owner.
Exceeding either outer budget raises `ManagedPolicyUsageError`; cleanup may
remain retained, so keep the owner loop running until it actually drains.
Repeated `aclose()` calls reuse cleanup and replay recorded failures, including
startup failures, rather than silently treating them as success.

The existing optional `RemotePolicyClient.open(path)` remains supported and
returns full `HookVerdict` objects for advanced integrations. Hosts using
the lower-level poller must supply those checks themselves. Keep the client
or interceptor open for the application's lifetime. A later application
await is not covered by the interceptor's final fence: re-evaluate if execution
is deferred or another control awaits afterwards.
Existing local constructors and interceptors are unchanged. For a local manifest,
`ActivatedPolicy.activate(path)` is the native constructor: it runs first and
raises the same native `ValueError`s. `remote_policy` YAML is recognized only
after native loading fails and the file is regular remote configuration.
`agent-control-spec-remote-policy` requires an Agent Hooks 0.8 core exporting
`HookVerdict` (`0.5.0` line or later), and managed integration requires
capability 2 in both packages; mismatched versions fail explicitly. See the
optional package's README for the version relationship.
See the [contract and runnable remote-polling example](https://github.com/responsibleai/agent-control-spec/blob/main/examples/remote_policy/README.md)
for installation, authentication, leases and first-slice limitations.

## Authoring inspection

This checkout adds an in-process Rego parser for Python authoring tools:

```python
from agent_control_spec.authoring import REGORUS_AST_VERSION, parse_rego_ast

policies = parse_rego_ast("package example\nallow if { input.approved == true }\n")
assert REGORUS_AST_VERSION == "0.12.0"
module = policies[0]["ast"]
```

The helper calls Regorus's `add_policy` and `get_ast_as_json` without evaluating
the policy, fetching imports or reading files. It releases the GIL and raises
`ValueError` for malformed source or exceeded authoring limits. Input is capped
at 64 KiB and serialized output at 8 MiB; Regorus's parser limits also apply.
Before parsing, a conservative guard rejects nesting beyond 12 levels, more
than 1,024 structural tokens, or more than 262,144 depth-weighted byte units.
Each byte costs `2^nesting_depth` units. Delimiters inside strings and comments
do not change depth, but their bytes still count toward the work budget.
This bounds admission to parser paths that can otherwise backtrack excessively
on tiny nested arrays. Budget failures are ordinary `ValueError` exceptions.

The returned structure is the pinned Regorus AST, not a stable ACS wire format.
It is separate from the runtime API and intended for inspection rather than
cross-SDK interchange or persistent artifacts. The generator uses it instead
of an external OPA installation.

This helper first shipped in SDK `0.4.0a4` and remains available in
`0.4.0b1`. Tests compare the compiled Regorus version marker with
the exact Cargo requirement and resolved lockfile to catch dependency-pin drift.

Trust model: a cooperative contract, not a security boundary. The host
is fully trusted. See the
[Agent Hooks threat model](https://github.com/responsibleai/agent-hooks/blob/main/docs/THREAT-MODEL.md).

Benchmark: `python sdk/python/bench/activation_bench.py` runs against
`examples/bank_agent`, reporting activation cost, first-evaluate cost,
warm p50/p95/p99, and a thread-count throughput sweep up to 32.

Docs and spec: https://github.com/responsibleai/agent-control-spec
