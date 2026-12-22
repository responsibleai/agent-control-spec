# Copyright (c) Microsoft. All rights reserved.

"""Shared fixtures. Every test runs against a scripted model, so the suite
performs no network input or output and needs no provider credential."""

from __future__ import annotations

import copy
from typing import Any

import pytest

PAYMENTS_PLAN: dict[str, Any] = {
    "name": "Payments Agent",
    "guarded_points": ["input", "pre_tool_call", "output"],
    "tools": ["wire_transfer"],
    "annotators": [{"name": "pii", "type": "classifier", "labels": ["account_number"]}],
    "rules": [
        {
            "point": "input",
            "decision": "deny",
            "reason": "credential_in_prompt",
            "message": "Do not paste passwords.",
            "conditions": [
                'contains(lower(input.policy_target.value.content), "password")'
            ],
        },
        {
            "point": "pre_tool_call",
            "decision": "escalate",
            "reason": "large_wire_needs_approval",
            "message": "A person must approve this.",
            "conditions": [
                'input.tool.id == "wire_transfer"',
                "input.policy_target.value.amount > 10000",
            ],
        },
        {
            "point": "output",
            "decision": "transform",
            "reason": "redact_account_number",
            "message": "Account numbers are masked.",
            "conditions": ["input.annotations.pii.detected == true"],
            "effects": [
                {"type": "redact", "path": "$target.content", "pattern": "acct_[0-9]+"}
            ],
        },
    ],
    "warnings": ["The threshold was inferred from the prose."],
}

TOOL_INVENTORY: dict[str, dict[str, Any]] = {
    "wire_transfer": {
        "type": "Tool",
        "id": "wire_transfer",
        "clearance": "confidential",
        "security_labels": ["banking"],
    }
}

PROSE = (
    "Payments agent. Block passwords in prompts, require approval for wire "
    "transfers above 10000, and mask account numbers in the final answer."
)


@pytest.fixture
def payments_plan() -> dict[str, Any]:
    """A fresh deep copy, so a test that mutates it cannot affect another."""
    return copy.deepcopy(PAYMENTS_PLAN)


@pytest.fixture
def tool_inventory() -> dict[str, dict[str, Any]]:
    return copy.deepcopy(TOOL_INVENTORY)


def minimal_plan(**overrides: Any) -> dict[str, Any]:
    """The smallest plan that compiles, for tests about one rule."""
    plan: dict[str, Any] = {
        "name": "Minimal",
        "guarded_points": ["input"],
        "rules": [
            {
                "point": "input",
                "decision": "deny",
                "reason": "blocked",
                "conditions": [
                    'contains(input.policy_target.value.content, "forbidden")'
                ],
            }
        ],
    }
    plan.update(overrides)
    return plan


class V08ContextBuilder:
    """Agent Hooks 0.8 request builder for generator tests."""

    _TS = "2026-01-01T00:00:00Z"

    def input(self, content: Any = "hello", *, role: str = "user") -> dict[str, Any]:
        return {
            "spec": "agent-hooks/0.8",
            "timestamp": self._TS,
            "interception_point": "input",
            "input": {"role": role, "content": content},
        }

    def output(self, content: Any = "ok") -> dict[str, Any]:
        return {
            "spec": "agent-hooks/0.8",
            "timestamp": self._TS,
            "interception_point": "output",
            "output": {"content": content},
        }

    def pre_tool_call(
        self,
        *,
        call_id: str = "c1",
        name: str = "tool",
        args: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return {
            "spec": "agent-hooks/0.8",
            "timestamp": self._TS,
            "interception_point": "pre_tool_call",
            "tool_call": {
                "id": call_id,
                "name": name,
                "args": {} if args is None else args,
            },
        }

    def post_tool_call(
        self,
        *,
        call_id: str = "c1",
        name: str = "tool",
        args: dict[str, Any] | None = None,
        value: Any = "ok",
        is_error: bool = False,
    ) -> dict[str, Any]:
        return {
            "spec": "agent-hooks/0.8",
            "timestamp": self._TS,
            "interception_point": "post_tool_call",
            "tool_call": {
                "id": call_id,
                "name": name,
                "args": {} if args is None else args,
            },
            "tool_result": {"value": value, "is_error": is_error},
        }

    def pre_model_call(
        self, *, model_id: str = "m", messages: list[dict[str, Any]] | None = None
    ) -> dict[str, Any]:
        return {
            "spec": "agent-hooks/0.8",
            "timestamp": self._TS,
            "interception_point": "pre_model_call",
            "model": {"id": model_id},
            "messages": [{"role": "user", "content": "hi"}]
            if messages is None
            else messages,
        }

    def post_model_call(
        self,
        *,
        model_id: str = "m",
        content: Any = "ok",
        tool_calls: list[dict[str, Any]] | None = None,
        finish_reason: str = "stop",
    ) -> dict[str, Any]:
        return {
            "spec": "agent-hooks/0.8",
            "timestamp": self._TS,
            "interception_point": "post_model_call",
            "model": {"id": model_id},
            "response": {
                "content": content,
                "tool_calls": [] if tool_calls is None else tool_calls,
                "finish_reason": finish_reason,
            },
        }

    def agent_startup(
        self, *, tools_registered: list[str] | None = None
    ) -> dict[str, Any]:
        return {
            "spec": "agent-hooks/0.8",
            "timestamp": self._TS,
            "interception_point": "agent_startup",
            "agent_init": {
                "tools_registered": [] if tools_registered is None else tools_registered
            },
        }

    def agent_shutdown(self, *, reason: str = "completed") -> dict[str, Any]:
        return {
            "spec": "agent-hooks/0.8",
            "timestamp": self._TS,
            "interception_point": "agent_shutdown",
            "summary": {"reason": reason},
        }
