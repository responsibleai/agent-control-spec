# .NET records agent example

The demo builds against this checkout's ACS .NET SDK (`0.5.0-beta.3`) and
uses the Agent Hooks `0.8` wire contract. It runs Rego in-process and uses a
local Qwen model through Ollama. All records and tool effects are synthetic;
do not use this sample or its marker-based classifiers with real patient data.

## Run

Use a .NET SDK and runtime that support `net8.0`, the repository's Rust
toolchain, and a running Ollama with `qwen2.5:latest` already installed.
The example calls only `http://127.0.0.1:11434`. It does not start Ollama,
download the model, or require the OPA CLI.

From the repository root, build the matching native library:

```sh
cargo build --locked --release -p agent-control-spec-ffi
```

On Linux:

```sh
LD_LIBRARY_PATH="$PWD/target/release${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
  dotnet run --project examples/records_agent/app/RecordsAgentDemo.csproj
```

On macOS, use `DYLD_LIBRARY_PATH` instead of `LD_LIBRARY_PATH`. On Windows
x64, use an MSVC developer shell with the Spectre-mitigated libraries
installed and run the target-specific build instead:

```powershell
cargo build --locked --release -p agent-control-spec-ffi --target x86_64-pc-windows-msvc
$env:PATH = "$PWD\target\x86_64-pc-windows-msvc\release;$env:PATH"
dotnet run --project .\examples\records_agent\app\RecordsAgentDemo.csproj
```

If MSVC cannot open an existing library under a deeply nested checkout,
set `CARGO_TARGET_DIR` to a shorter absolute path and add
`$env:CARGO_TARGET_DIR\x86_64-pc-windows-msvc\release` to `PATH`.

The app's [NuGet lock file](app/packages.lock.json) pins its dependency graph,
including Agent Hooks `0.8.0-beta.1`. The app restores in locked mode;
for an intentional dependency update, run this from the repository root:

```sh
dotnet restore examples/records_agent/app/RecordsAgentDemo.csproj -p:RestoreLockedMode=false
```

## What you'll see

| Scenario | What the host verifies |
| --- | --- |
| Allowed record | The synthetic tool runs, and the approved local model summary is printed. |
| Blocked input | The input hook denies the request before any tool or model call. |
| Unauthorized record | The tool hook denies the request before any tool or model call. |
| Approved sensitive record | Approval is bound to the exact synthetic call. The post-tool hook replaces its result with `[REDACTED PHI]` before the model sees it. |
| Declined export | Rejecting approval prevents the in-memory export and model call. |
| Approved export | The approved in-memory export runs, and the approved local model summary is printed. Nothing is written or sent to an external system. |

The host checks `Proceeds` before effects and consumes each effective
`Request`, including transformed tool results and post-model responses.
The model never selects tools. The resolver is only for these fixed
scenarios; it is not an example of unattended approval for real records.
Model text varies. Only content passing the post-model and output hooks
is printed. The app rejects malformed or ambiguous completion JSON and
responses other than one complete, text-only assistant reply.

## Run focused checks

After building the native library and setting the same library search path
as above, run:

```sh
dotnet run --project examples/records_agent/app/RecordsAgentDemo.csproj -- --verify
```

This mode checks completion parsing and independently exercises the post-model
and output transforms through the real hook emitter. It uses synthetic test
inputs and does not call Ollama.

### Recorded local run

Ollama `0.40.22`, `qwen2.5:latest` (artifact
`sha256:845dbda0ea48ed749caafd9e6037047aa19acfcfd82e704d7ca97d631a0b697e`),
with `temperature=0`, `seed=42`, `max_tokens=128`, and `stream=false`.
The tag can move, and even with these settings model text may vary.
From the approved sensitive-record scenario:

```text
  pre_tool_call: Allow (demo_approved)
  post_tool_call: Transform (phi_redacted)
  pre_model_call: Allow (-)
  post_model_call: Allow (-)
  output: Allow (-)
  Local model summary: "The result indicates that the record review involved redacted protected health information (PHI)."
```

## Where to look

- [Program.cs](app/Program.cs): typed hook emission, effective requests,
  bound approval, and local model call.
- [manifest.yaml](manifest.yaml) and [policy](policy/medical_records_assistant_guardrails.rego):
  selectors and rules for the six emitted hook points.
- [Policy tests](policy/medical_records_assistant_guardrails_test.rego):
  fixed policy cases, including post-model and output redaction, runnable
  separately with `opa test examples/records_agent/policy`.
