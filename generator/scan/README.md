# Local Python/HTTPX policy drafts

`acs-policy-gen scan SOURCE` reads local Python source and supplied requirement
documents, asks an explicitly configured model for a policy plan, and writes a
**draft for human review**. It does not import or execute the application, apply
the patch, run generated code, activate a policy, or open a pull request.
Only send source and documents to an endpoint approved to receive them.

## Deliberately limited support

- Undecorated top-level sync/async Python functions with nonvariadic parameters.
- Direct HTTPX calls using bounded module/local client creation or annotated
  `httpx.Client` / `httpx.AsyncClient` parameters.
- Function-entry guards only. A guarded HTTP destination must be an unchanged
  source parameter. Derived or reassigned URLs and unsupported client seams are
  reported, not represented as downstream HTTP enforcement.

Nested functions, methods, one-line bodies, duplicate definitions, and
global/nonlocal rebinding are unsupported. Docstrings that share their final line
with another statement are reported as unsupported before model authoring.
Space- and tab-indented bodies retain their original indentation and docstrings.
Discovery is bounded to 128 Python
files / 128 KB total, 64 KB per file, and 64 candidates; requirements are limited
to 16 documents / 32 KB total. Symlink/junction paths and existing output
directories are rejected. Static HTTPX names are assumed not monkey-patched.

This is not arbitrary-workflow instrumentation, framework integration, taint
analysis, or proof of application-wide coverage. Review `coverage.json` for
unsupported scope and unresolved requirements, and inspect every proposed edit.
An entry check cannot establish what an arbitrary downstream dependency does.

Policies capture only statically named argument fields, using direct reads such
as `input.policy_target.value.url` or literal
`object.get(input.policy_target.value, "url", null)`. Whole-object reads and
dynamic top-level keys are rejected. Unreferenced opaque contexts and client
objects stay outside the policy input; captured values must be finite JSON.
The native engine compiles the Rego, checks the model's allow/deny examples, and
checks required-input omission before a patch is emitted. Invalid plans receive
bounded repair attempts. These checks do not prove the prose is complete or that
the application is safe.

## Produce and inspect a draft

Install the generator and SDK from this checkout as described in the
[generator guide](../README.md). Runtime guard dependencies are
`agent-control-spec==0.4.0b2` and `agent-hooks-sdk==0.1.0b3`;
the controlled HTTPX tests use `httpx==0.28.1`.

Use an explicit approved endpoint, deployment/model, and a new output directory
outside the source:

```bash
acs-policy-gen scan ./my-app --document ./requirements.md \
  --out ./review-draft --api-base https://YOUR-APPROVED-ENDPOINT/openai/v1 \
  --model YOUR-DEPLOYMENT --api-key-file ./model-key.txt --max-attempts 3
```

The existing provider options also support `ACS_GENERATOR_API_KEY`,
`ACS_GENERATOR_MODEL`, `ACS_GENERATOR_API_BASE`, and
`ACS_GENERATOR_API_VERSION`. See the [provider configuration](../README.md#provider-configuration)
for Azure endpoint/version and credential handling.

For Azure CLI authentication, first `az login` in the same environment, then
replace `--api-key-file` with `--azure-cli-auth`. Set `--api-base` explicitly
(or `ACS_GENERATOR_API_BASE`) to your approved HTTPS Azure OpenAI/Foundry
endpoint and select the deployment with `--model`; add `--api-version` when
using deployment-style completions. The scan-owned provider acquires an Azure
CLI bearer token in memory; no token belongs in source or the draft.

Output includes `coverage.json`, `changes.patch`, proposed source under
`changes/`, and `changes/acs_policy/` containing `guard.py`, `__init__.py`,
`manifest.yaml`, `policy/<slug>.rego`, `routes.json`, `requirements.json`, and
`requirements.txt`. A coverage-only result can have no patch. Install and test
the reviewed runtime requirements in the target application's own environment
before applying any draft.

Python callers may supply a model with `complete(system, user) -> str`:

```python
from pathlib import Path
from agent_control_spec_generator.scan.service import scan

result = scan(
    Path("my-app"), Path("review-draft"),
    documents=[Path("requirements.md")], model=approved_model, max_attempts=3,
)
```

## Repeatable installed-wheel checks

From the repository root, with Rust and `uv` available (POSIX shell):

```bash
uv build sdk/python --wheel --out-dir .scan-wheels
uv build generator --wheel --out-dir .scan-wheels
uv venv .scan-tests
uv pip install --python .scan-tests/bin/python --require-hashes \
  -r generator/scan/requirements-test.lock
uv pip install --python .scan-tests/bin/python --no-deps .scan-wheels/*.whl
uv pip check --python .scan-tests/bin/python
.scan-tests/bin/python -I -m pytest generator -o pythonpath=
.scan-tests/bin/python -I generator/examples/payments_agent.py
.scan-tests/bin/python -I -m pytest generator/scan/tests/test_plain_httpx.py \
  -o pythonpath= -k "native_httpx_guard or native_plain_python_guard" -v
```

On Windows use `.scan-tests\Scripts\python.exe` instead of
`.scan-tests/bin/python` and pass the two wheel filenames explicitly.
The controlled examples execute only their own emitted applications. HTTPX cases
use real sync/async clients and `MockTransport`, covering annotated parameters,
module clients, local assignments, and context-managed clients. Plain Python
cases enforce numeric limits with space/tab indentation and preserved docstrings.
They check allow, denial without a body effect, and allow after denial; the
annotated-client cases also check opaque arguments, named field access, and
repair. No model credentials, public application
download, or remote HTTP service are needed. Missing native/HTTPX dependencies
are failures, not skipped advertised guard tests.

Regenerate the minimal universal SHA256 lock after changing the test extra:

```bash
uv pip compile generator/pyproject.toml --extra scan-tests \
  --constraint sdk/python/requirements-dev.lock --universal --generate-hashes \
  --no-emit-package agent-control-spec \
  --output-file generator/scan/requirements-test.lock
```

The core SDK is intentionally excluded from that lock: checks install the
checkout-built native wheel, not a separately downloaded engine.
