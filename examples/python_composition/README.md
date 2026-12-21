# Two ACS policies at a tool boundary

Follow the [SDK README](../../sdk/python/README.md) for installation and
the [integration guide](../../docs/ACS-AND-AGENT-HOOKS.md) for the code changes.
From the repository root:

```bash
python examples/python_composition/compose.py
python -m unittest discover -s examples/python_composition -v
```

`limits.yaml` and `orders.yaml` load their respective Rego files from
`policy/`. `compose.py` builds a pre-tool context, runs both ACS controls,
and invokes an inert refund operation only when permitted.

The tests execute the guide's Python blocks and the SDK README snippets.
They also check transform visibility, denied invocations, evaluation errors,
unbound points, and approval-offered denial payloads. No private service,
annotator, or paid model is required.

The example targets Agent Hooks 0.8 (`spec: "agent-hooks/0.8"`). The previous
published PyPI consumer baseline (`examples/python_composition/requirements.txt`)
still pins ACS `0.4.0b1` (Agent Hooks 0.1); the Python CI job tests the
documentation against both the checkout build and the built wheel until the
first Agent Hooks 0.8 `agent-control-spec` wheel is published on PyPI, at which
point `requirements.txt` and `.github/workflows/ci.yml` will be re-pinned per
[RELEASING.md](../../RELEASING.md).

The example isolates `pre_tool_call` to show how to add enforcement at
one dispatch boundary. A complete host must retain its other lifecycle
hooks, including the matching `post_tool_call` after an executed tool.
These local synchronous policies run inline; they do not demonstrate
nonblocking evaluation or a complete framework integration.
