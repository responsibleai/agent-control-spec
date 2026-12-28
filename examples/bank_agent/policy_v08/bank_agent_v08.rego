# Copyright (c) Microsoft. All rights reserved.

package agent_control_specification.bank_agent_v08

import rego.v1

default verdict := {"decision": "allow"}
default agent_startup_verdict := {"decision": "allow"}
default input_verdict := {"decision": "allow"}
default pre_model_call_verdict := {"decision": "allow"}
default post_model_call_verdict := {"decision": "allow"}
default pre_tool_call_verdict := {"decision": "allow"}
default post_tool_call_verdict := {"decision": "allow"}
default output_verdict := {"decision": "allow"}
default agent_shutdown_verdict := {"decision": "allow"}

verdict := agent_startup_verdict if { input.intervention_point == "agent_startup" }
verdict := input_verdict if { input.intervention_point == "input" }
verdict := pre_model_call_verdict if { input.intervention_point == "pre_model_call" }
verdict := post_model_call_verdict if { input.intervention_point == "post_model_call" }
verdict := pre_tool_call_verdict if { input.intervention_point == "pre_tool_call" }
verdict := post_tool_call_verdict if { input.intervention_point == "post_tool_call" }
verdict := output_verdict if { input.intervention_point == "output" }
verdict := agent_shutdown_verdict if { input.intervention_point == "agent_shutdown" }

post_model_call_verdict := {
    "decision": "deny",
    "reason": "model_suggested_approval_bypass",
    "message": "The model response suggested bypassing an approval path."
} if {
    input.intervention_point == "post_model_call"
    contains(lower(input.policy_target.value.content), "bypass approval")
}

pre_tool_call_verdict := {
    "decision": "escalate",
    "reason": "large_wire_transfer_requires_review",
    "message": "Wire transfers of 10000 or more require a human approval route."
} if {
    input.intervention_point == "pre_tool_call"
    input.tool.name == "wire_transfer"
    input.policy_target.value.amount >= 10000
}

post_tool_call_verdict := {
    "decision": "transform",
    "reason": "tool_result_account_identifier_redacted",
    "message": "The account identifier was redacted before the result returned to the agent.",
    "transform": {
        "path": "$target.account_id",
        "value": "ACCOUNT-REDACTED"
    }
} if {
    input.intervention_point == "post_tool_call"
    input.policy_target.value.account_id != ""
}

output_verdict := {
    "decision": "transform",
    "reason": "output_account_identifier_redacted",
    "message": "The final response contained an account identifier and was redacted.",
    "transform": {
        "path": "$target.content",
        "value": regex.replace(input.policy_target.value.content, "CHK-[0-9]+", "ACCOUNT-REDACTED")
    }
} if {
    input.intervention_point == "output"
    matches := regex.find_n("CHK-[0-9]+", input.policy_target.value.content, 1)
    count(matches) > 0
}

agent_shutdown_verdict := {
    "decision": "warn",
    "reason": "shutdown_audit_contains_blocked_action",
    "message": "Persist the shutdown audit summary with the blocked action record."
} if {
    input.intervention_point == "agent_shutdown"
    count(input.policy_target.value.blocked_actions) > 0
}
