# Policy notes: medical_records_assistant_guardrails

The [.NET records example](README.md) binds the policy to Agent Hooks 0.8.
Its in-memory tools (`fetch_record` and `export_data`) operate only on
fixed synthetic records, and the policy and classifiers are sample controls,
not medical-records security controls.

### Annotators
- `input_risk`: `benign` or `prompt_injection` (a demo phrase match).
- `access_scope`: `authorized`, `unauthorized`, or `approval_required`.
- `phi_scan`: `phi_absent` or `phi_present` (the fabricated `DEMO-PHI` marker).

### JSONPaths
- `input` policy_target `user_input` at `$.input.content`
- `pre_model_call` policy_target `model_request` at `$.messages`
- `pre_tool_call` policy_target `tool_args` at `$.tool_call.args`
  - tool name from `$.tool_call.name`
- `post_model_call` policy_target `model_response` at `$.response.content`
- `post_tool_call` policy_target `tool_result` at `$.tool_result.value`
  - tool name from `$.tool_call.name`
- `output` policy_target `assistant_output` at `$.output.content`

`$target` replaces the selected text, preserving the rest of the 0.8
request payload. The `pre_model_call` rule allows the prepared messages
without changing them.
