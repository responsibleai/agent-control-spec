# Copyright (c) Microsoft. All rights reserved.

"""Two ACS policies guarding one inert tool invocation over Agent Hooks 0.8."""

from __future__ import annotations

import asyncio
import copy
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent_control_spec import AGENT_HOOKS_SPEC, AcsInterceptor, Decision, HookVerdict

EXAMPLE = Path(__file__).resolve().parent


@dataclass(frozen=True, slots=True)
class ControlContribution:
    name: str
    decision: Decision
    verdict: HookVerdict


@dataclass(frozen=True, slots=True)
class CompositionRecord:
    sequence: int
    proceeds: bool
    verdict: HookVerdict
    verdicts: tuple[ControlContribution, ...]
    effective_args: dict[str, Any]
    profile: str


class SequentialHookHost:
    """Minimal Agent Hooks 0.8 sequential/parallel composition harness for examples."""

    def __init__(
        self,
        controls: list[tuple[str, AcsInterceptor]],
        *,
        profile: str = "sequential/run_all",
        max_records: int = 100,
    ) -> None:
        self._controls = list(controls)
        self.profile = profile
        self._max_records = max_records
        self.results: deque[CompositionRecord] = deque(maxlen=max_records)
        self.records_dropped = 0
        self._sequence = 0

    def take_records(self) -> list[CompositionRecord]:
        drained = list(self.results)
        self.results.clear()
        return drained

    async def evaluate(self, request: dict[str, Any]) -> CompositionRecord:
        effective = copy.deepcopy(request)
        contributions: list[ControlContribution] = []
        denied: HookVerdict | None = None
        transforms: list[HookVerdict] = []

        for name, control in self._controls:
            current = effective if self.profile == "sequential/run_all" else request
            verdict = control.intercept(current)
            contributions.append(ControlContribution(name, verdict.decision, verdict))
            if verdict.decision is Decision.DENY:
                if denied is None:
                    denied = verdict
            elif (
                verdict.decision is Decision.TRANSFORM and verdict.transform is not None
            ):
                transforms.append(verdict)
                if self.profile == "sequential/run_all" and "args" in verdict.transform:
                    thawed_args = verdict.to_wire()["transform"]["args"]
                    effective["tool_call"] = {
                        **effective["tool_call"],
                        "args": thawed_args,
                    }

        if denied is not None:
            combined = denied
            proceeds = False
        elif self.profile == "parallel/strictest" and len(transforms) > 1:
            combined = HookVerdict.deny(
                reason="host_error:transform_conflict",
                message="multiple parallel controls proposed transforms",
            )
            proceeds = False
        elif transforms:
            combined = transforms[-1]
            if (
                self.profile == "parallel/strictest"
                and combined.transform is not None
                and "args" in combined.transform
            ):
                thawed_args = combined.to_wire()["transform"]["args"]
                effective["tool_call"] = {
                    **effective["tool_call"],
                    "args": thawed_args,
                }
            proceeds = True
        else:
            combined = HookVerdict.allow()
            proceeds = True

        tool_call = effective.get("tool_call")
        effective_args = (
            dict(tool_call["args"])
            if isinstance(tool_call, dict) and isinstance(tool_call.get("args"), dict)
            else {}
        )
        if len(self.results) == self._max_records:
            self.records_dropped += 1
        record = CompositionRecord(
            sequence=self._sequence,
            proceeds=proceeds,
            verdict=combined,
            verdicts=tuple(contributions),
            effective_args=effective_args,
            profile=self.profile,
        )
        self._sequence += 1
        self.results.append(record)
        return record


def make_host(*, profile: str = "sequential/run_all") -> SequentialHookHost:
    return SequentialHookHost(
        [
            ("limits", AcsInterceptor(str(EXAMPLE / "limits.yaml"))),
            ("orders", AcsInterceptor(str(EXAMPLE / "orders.yaml"))),
        ],
        profile=profile,
        max_records=100,
    )


def refund_request(call_id: str, order_id: str, amount: Any) -> dict[str, Any]:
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


def issue_refund(ledger: list[dict[str, Any]], *, order_id: str, amount: float) -> None:
    """The operation under control: append to a local ledger, not a payment service."""
    ledger.append({"order_id": order_id, "amount": amount})


async def refund(
    host: SequentialHookHost,
    request: dict[str, Any],
    ledger: list[dict[str, Any]],
) -> CompositionRecord:
    record = await host.evaluate(request)
    if record.proceeds:
        issue_refund(ledger, **record.effective_args)
    return record


async def main(host: SequentialHookHost) -> None:
    ledger: list[dict[str, Any]] = []
    for call_id, order_id, amount in (
        ("allow", "A-1001", 40),
        ("deny", "blocked-order", 40),
        ("transform", "A-1003", 150),
    ):
        record = await refund(host, refund_request(call_id, order_id, amount), ledger)
        contributions = [
            f"{item.name}={item.decision.value}" for item in record.verdicts
        ]
        print(
            f"{call_id}: combined={record.verdict.decision.value}, "
            f"proceeds={record.proceeds}, controls={', '.join(contributions)}"
        )
        host.take_records()
    assert ledger == [
        {"order_id": "A-1001", "amount": 40},
        {"order_id": "A-1003", "amount": 100},
    ]
    print(f"Executed refunds: {ledger}")


if __name__ == "__main__":
    # Construction loads policies before entering the example's event loop.
    asyncio.run(main(make_host()))
