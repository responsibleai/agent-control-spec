# Copyright (c) Microsoft. All rights reserved.

"""Shared native evaluation of an immutable Agent Hooks 0.8 request snapshot."""

from __future__ import annotations

from agent_control_spec import _native
from agent_control_spec.hooks import HookVerdict


def evaluate_wire(handle: object, point: str, context_json: str) -> HookVerdict:
    wire = _native.policy_evaluate(handle, point, context_json)
    return HookVerdict.from_response_json(wire)
