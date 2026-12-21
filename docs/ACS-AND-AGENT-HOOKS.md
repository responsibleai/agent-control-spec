# Add ACS policy checks to a tool call with Agent Hooks

Put the hook where your application dispatches a tool, immediately before
the tool executes. ACS evaluates each policy. Agent Hooks combines the
verdicts. Your application either stops the call or executes it with the
permitted arguments.

This guide wraps a refund operation with two policies: one caps the amount,
and the other checks which orders may receive it. Follow the
[SDK README](../sdk/python/README.md) to install the packages. The Python
blocks below form one program; run them in order from the repository root.

## 1. Identify the operation to guard

Start with the function your application already calls. Here it writes to
an in-memory ledger so you can see what executed without making a payment:

```python
ledger = []


def issue_refund(ledger, *, order_id, amount):
    ledger.append({"order_id": order_id, "amount": amount})
```

Route every call to this function through the guard in step 4. In an agent,
that usually means changing the shared tool dispatcher, not just the code
that asks the model to choose a tool. A `pre_tool_call` check can prevent
the effect; a `post_tool_call` check can only govern the result after it
happens.

If your framework already emits Agent Hooks contexts, register the policies
with its emitter instead of creating a second interception path. Otherwise,
build the context at your application's dispatch boundary as shown next.

## 2. Map application data to an Agent Hooks 0.8 request

Build an Agent Hooks 0.8 `pre_tool_call` request at the tool boundary:

```python
from agent_control_spec import AGENT_HOOKS_SPEC


def refund_context(call_id, order_id, amount):
    return {
        "spec": AGENT_HOOKS_SPEC,
        "timestamp": "2026-01-01T00:00:00Z",
        "interception_point": "pre_tool_call",
        "tool_call": {
            "id": call_id,
            "name": "issue_refund",
            "args": {"order_id": order_id, "amount": amount},
        },
    }
```

In your application, supply the actual invocation's ID, tool name, and
arguments, and configure any trusted agent identity via `agent_id=` on
the ACS constructor (Agent Hooks 0.8 treats request-carried `agent` as
untrusted and strips it).

The [limits manifest](../examples/python_composition/limits.yaml) and
[orders manifest](../examples/python_composition/orders.yaml) both select
`$.tool_call.args` as `policy_target` and `$.tool_call.name` as
`tool_name_from`. Their Rego rules therefore read the amount at
`input.policy_target.value.amount`. When adapting the example, keep the
request shape, manifest paths, tool catalog, and policy field names aligned.

Both manifests bind `pre_tool_call` only, so send only that point to these
controls. For other points, use dedicated controls or extend every manifest
to cover all points a shared host dispatches. An unbound point is a denial,
not an implicit pass.

## 3. Construct the policies in the order they should run

Construct the controls at startup and reuse them across calls:

```python
from pathlib import Path
from agent_control_spec import AcsInterceptor, Decision

policies = Path("examples/python_composition")
controls = [
    ("limits", AcsInterceptor(str(policies / "limits.yaml"), name="limits")),
    ("orders", AcsInterceptor(str(policies / "orders.yaml"), name="orders")),
]
```

The limits policy rejects invalid amounts and caps positive amounts at 100
by emitting a whole-member 0.8 transform (`{"args": ...}`).
The orders policy permits `A-1001` and `A-1003` only for a positive amount
no greater than 100.

Running `limits` before `orders` sequentially lets the order check see the
amount **after** the cap (`sequential/run_all`). An ordinary deny does not
stop evaluation of the remaining controls, but it blocks the operation.

All ACS SDKs (Rust, .NET, Python, optional remote-policy, and Node) speak
**Agent Hooks 0.8 only** (`spec: "agent-hooks/0.8"`):
- **Rust:** register policies on an `agent_hooks::v08::HookEmitterBuilder`
  with `ActivatedPolicy::register_hooks` / `register_named_hooks` (with the
  `tokio` feature for timed blocking workers), as the [README](../README.md#status)
  shows.
- **.NET:** register `AcsInterceptor` / `AcsHostInterceptor` with
  `ResponsibleAI.AgentHooks` 0.8.
- **Python and Node:** ACS validates 0.8 requests and returns schema-validated
  0.8 `HookVerdict` objects (including whole-member transforms) directly via
  the Rust `agent_hooks::v08` engine, with no 0.1 `agent-hooks` package
  dependency. Use `AsyncAcsInterceptor` in async Python services and
  `AcsInterceptor.intercept` in Node so evaluations run off the event loop.

## 4. Execute only after the combined decision permits it

Replace the direct tool invocation with a guarded call that folds
whole-member transforms and stops on any denial:

```python
import copy


async def guarded_refund(call_id, order_id, amount):
    request = refund_context(call_id, order_id, amount)
    effective = copy.deepcopy(request)
    contributions = []
    denied = None
    transformed = None

    for name, control in controls:
        verdict = control.intercept(effective)
        contributions.append((name, verdict.decision.value))
        if verdict.decision is Decision.DENY and denied is None:
            denied = verdict
        elif verdict.decision is Decision.TRANSFORM and verdict.transform is not None:
            transformed = verdict
            effective["tool_call"] = {
                **effective["tool_call"],
                "args": copy.deepcopy(dict(verdict.transform["args"])),
            }

    if denied is not None:
        return denied.decision.value, False, contributions
    final_decision = transformed.decision.value if transformed is not None else "allow"
    issue_refund(ledger, **effective["tool_call"]["args"])
    return final_decision, True, contributions
```

On denial, the application returns before calling `issue_refund`. On
permission, it passes `effective["tool_call"]["args"]`, which contains any
whole-member replacement applied by `limits`. Passing the original `amount`
would bypass the cap. Evaluation errors fail closed; do not catch them and
run the operation anyway.

## 5. Check the decision and the arguments actually used

Run one allowed request, one denied request, and one transformed request:

```python
import asyncio


async def run():
    for call_id, order_id, amount in (
        ("allow", "A-1001", 40),
        ("deny", "blocked-order", 40),
        ("transform", "A-1003", 150),
    ):
        decision, proceeds, contributions = await guarded_refund(
            call_id, order_id, amount
        )
        print(call_id, decision, proceeds)
        print(contributions)

    assert ledger == [
        {"order_id": "A-1001", "amount": 40},
        {"order_id": "A-1003", "amount": 100},
    ]
    print(ledger)


asyncio.run(run())
```

The first request produces two allows. The second is denied by `orders`
and never reaches the ledger. The third produces a transform from `limits`
and an allow from `orders`; the operation receives 100 rather than 150.

`record.verdict` is the combined decision. `record.verdicts` identifies the
contributing controls and their decisions. Check both, but also test the
operation itself: a denial must mean zero invocations, and a transform must
change the arguments received. `take_records()` drains the retained copies
after this example handles the returned record. The
[example and tests](../examples/python_composition/README.md) exercise these
conditions using the published packages.

## If your policies require approval

Neither policy above requests approval. If you add a liftable deny, register
a resolver only for decisions the application allows a reviewer to override.
Without a resolver, that deny still blocks. With `run_all`, an ordinary deny
from another control takes precedence and prevents approval from allowing
the operation.

Do not assume approval continues through later controls. The default
`first_deny` profile uses `on_approval: stop`, which can skip them after an
approval. `OnApproval.RESUME` continues that fold, but a standing deny still
stops dispatch. Keep the profile explicit, and revalidate required constraints
if an approval resolver changes the final arguments.
