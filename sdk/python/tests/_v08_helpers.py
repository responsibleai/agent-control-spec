# Copyright (c) Microsoft. All rights reserved.

"""Shared Agent Hooks 0.8 request builders for Python SDK tests."""

from __future__ import annotations

from typing import Any

from agent_control_spec import AGENT_HOOKS_SPEC

_DEFAULT_TIMESTAMP = "2026-01-01T00:00:00Z"


def v08_input(content: Any = "hello", *, role: str = "user") -> dict[str, Any]:
    return {
        "spec": AGENT_HOOKS_SPEC,
        "timestamp": _DEFAULT_TIMESTAMP,
        "interception_point": "input",
        "input": {"role": role, "content": content},
    }


def v08_output(content: Any = "final answer") -> dict[str, Any]:
    return {
        "spec": AGENT_HOOKS_SPEC,
        "timestamp": _DEFAULT_TIMESTAMP,
        "interception_point": "output",
        "output": {"content": content},
    }


def v08_pre_tool_call(
    *,
    call_id: str = "t1",
    name: str = "search",
    args: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "spec": AGENT_HOOKS_SPEC,
        "timestamp": _DEFAULT_TIMESTAMP,
        "interception_point": "pre_tool_call",
        "tool_call": {
            "id": call_id,
            "name": name,
            "args": {} if args is None else args,
        },
    }


def v08_post_tool_call(
    *,
    call_id: str = "t1",
    name: str = "search",
    args: dict[str, Any] | None = None,
    value: Any = "r",
    is_error: bool = False,
) -> dict[str, Any]:
    return {
        "spec": AGENT_HOOKS_SPEC,
        "timestamp": _DEFAULT_TIMESTAMP,
        "interception_point": "post_tool_call",
        "tool_call": {
            "id": call_id,
            "name": name,
            "args": {} if args is None else args,
        },
        "tool_result": {
            "value": value,
            "is_error": is_error,
        },
    }


def v08_pre_model_call(
    *,
    model: str | dict[str, Any] = "test-model",
    messages: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    model_obj = {"id": model} if isinstance(model, str) else model
    return {
        "spec": AGENT_HOOKS_SPEC,
        "timestamp": _DEFAULT_TIMESTAMP,
        "interception_point": "pre_model_call",
        "model": model_obj,
        "messages": [{"role": "user", "content": "hello"}]
        if messages is None
        else messages,
    }


def v08_post_model_call(
    *,
    model: str | dict[str, Any] = "test-model",
    content: Any = "ok",
    tool_calls: list[dict[str, Any]] | None = None,
    finish_reason: str = "stop",
) -> dict[str, Any]:
    model_obj = {"id": model} if isinstance(model, str) else model
    return {
        "spec": AGENT_HOOKS_SPEC,
        "timestamp": _DEFAULT_TIMESTAMP,
        "interception_point": "post_model_call",
        "model": model_obj,
        "response": {
            "content": content,
            "tool_calls": [] if tool_calls is None else tool_calls,
            "finish_reason": finish_reason,
        },
    }


def v08_agent_startup(*, tools_registered: list[str] | None = None) -> dict[str, Any]:
    return {
        "spec": AGENT_HOOKS_SPEC,
        "timestamp": _DEFAULT_TIMESTAMP,
        "interception_point": "agent_startup",
        "agent_init": {
            "tools_registered": [] if tools_registered is None else tools_registered
        },
    }


def v08_agent_shutdown(*, reason: str = "completed") -> dict[str, Any]:
    return {
        "spec": AGENT_HOOKS_SPEC,
        "timestamp": _DEFAULT_TIMESTAMP,
        "interception_point": "agent_shutdown",
        "summary": {"reason": reason},
    }


class V08ContextBuilder:
    """Test helper matching the builder ergonomics using Agent Hooks 0.8 shapes."""

    def input(self, content: Any = "hello", *, role: str = "user") -> dict[str, Any]:
        return v08_input(content=content, role=role)

    def output(self, content: Any = "final answer") -> dict[str, Any]:
        return v08_output(content=content)

    def pre_tool_call(
        self,
        *,
        call_id: str = "t1",
        name: str = "search",
        args: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return v08_pre_tool_call(call_id=call_id, name=name, args=args)

    def post_tool_call(
        self,
        *,
        call_id: str = "t1",
        name: str = "search",
        args: dict[str, Any] | None = None,
        value: Any = "r",
        is_error: bool = False,
    ) -> dict[str, Any]:
        return v08_post_tool_call(
            call_id=call_id, name=name, args=args, value=value, is_error=is_error
        )

    def pre_model_call(
        self,
        *,
        model: str | dict[str, Any] = "test-model",
        messages: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        return v08_pre_model_call(model=model, messages=messages)

    def post_model_call(
        self,
        *,
        model: str | dict[str, Any] = "test-model",
        content: Any = "ok",
        tool_calls: list[dict[str, Any]] | None = None,
        finish_reason: str = "stop",
    ) -> dict[str, Any]:
        return v08_post_model_call(
            model=model,
            content=content,
            tool_calls=tool_calls,
            finish_reason=finish_reason,
        )

    def agent_startup(
        self, *, tools_registered: list[str] | None = None
    ) -> dict[str, Any]:
        return v08_agent_startup(tools_registered=tools_registered)

    def agent_shutdown(self, *, reason: str = "completed") -> dict[str, Any]:
        return v08_agent_shutdown(reason=reason)
