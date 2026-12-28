# Copyright (c) Microsoft. All rights reserved.
"""Portable worker limits without changing the test runner's own resources."""
# pyright: reportPrivateUsage=false

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from types import ModuleType

import pytest
from agent_control_spec_remote_policy import _worker


class ResourceStub(ModuleType):
    RLIMIT_AS = 0
    RLIMIT_CPU = 1
    RLIM_INFINITY = -1

    def __init__(self, inherited: bool = False) -> None:
        super().__init__("resource")
        self.calls: list[tuple[int, tuple[int, int]]] = []
        self.inherited = inherited

    def getrlimit(self, kind: int) -> tuple[int, int]:
        if self.inherited:
            return (512 * 1024**2, 768 * 1024**2) if kind == self.RLIMIT_AS else (2, 3)
        return self.RLIM_INFINITY, self.RLIM_INFINITY

    def setrlimit(self, kind: int, limits: tuple[int, int]) -> None:
        self.calls.append((kind, limits))


@pytest.mark.parametrize("platform", ["linux", "darwin", "win32"])
def test_worker_limits_are_finite_and_platform_appropriate(
    monkeypatch: pytest.MonkeyPatch, platform: str
) -> None:
    resources = ResourceStub()
    probes: list[list[str]] = []

    def measure(
        arguments: list[str], **options: object
    ) -> subprocess.CompletedProcess[str]:
        assert arguments == ["/bin/ps", "-o", "vsz=", "-p", str(os.getpid())]
        assert options == {
            "check": True,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.DEVNULL,
            "encoding": "ascii",
            "env": {},
            "timeout": 1,
        }
        probes.append(arguments)
        return subprocess.CompletedProcess(arguments, 0, stdout=str(4 * 1024**2))

    with monkeypatch.context() as scoped:
        scoped.setattr(_worker.os, "name", "nt" if platform == "win32" else "posix")
        scoped.setattr(_worker.sys, "platform", platform)
        scoped.setitem(sys.modules, "resource", resources)
        scoped.setattr(_worker.subprocess, "run", measure)
        _worker._apply_resource_limits()

    if platform == "win32":
        assert resources.calls == []
    else:
        memory_bytes = (5 if platform == "darwin" else 1) * 1024**3
        assert resources.calls == [
            (resources.RLIMIT_AS, (memory_bytes, memory_bytes)),
            (resources.RLIMIT_CPU, (5, 6)),
        ]
    assert len(probes) == (1 if platform == "darwin" else 0)


def test_worker_never_raises_inherited_resource_limits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    resources = ResourceStub(inherited=True)
    with monkeypatch.context() as scoped:
        scoped.setattr(_worker.os, "name", "posix")
        scoped.setattr(_worker.sys, "platform", "linux")
        scoped.setitem(sys.modules, "resource", resources)
        _worker._apply_resource_limits()
    assert resources.calls == [
        (resources.RLIMIT_AS, (512 * 1024**2, 768 * 1024**2)),
        (resources.RLIMIT_CPU, (2, 3)),
    ]


@pytest.mark.parametrize("failure", ["timeout", "missing", "invalid", "zero", "limit"])
def test_resource_setup_failure_never_evaluates_or_falls_back(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    failure: str,
) -> None:
    resources = ResourceStub()

    def measure(
        arguments: list[str], **options: object
    ) -> subprocess.CompletedProcess[str]:
        if failure == "timeout":
            raise subprocess.TimeoutExpired(arguments, 1)
        if failure == "missing":
            raise FileNotFoundError("private host details")
        return subprocess.CompletedProcess(
            arguments, 0, stdout="invalid" if failure == "invalid" else "0"
        )

    def reject(kind: int, limits: tuple[int, int]) -> None:
        raise ValueError("private resource details")

    with monkeypatch.context() as scoped:
        scoped.setattr(_worker.os, "name", "posix")
        scoped.setattr(
            _worker.sys, "platform", "linux" if failure == "limit" else "darwin"
        )
        scoped.setitem(sys.modules, "resource", resources)
        scoped.setattr(_worker.subprocess, "run", measure)
        if failure == "limit":
            scoped.setattr(resources, "setrlimit", reject)
        assert _worker.main() == 2
    output = capsys.readouterr().out
    assert output.strip() == '{"error":"resource_limit_failed"}'
    assert json.loads(output) == {"error": "resource_limit_failed"}
    assert resources.calls == []


def test_evaluation_failure_wire_matches_parent_diagnostics(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with (
        io.TextIOWrapper(io.BytesIO(b"{}")) as request,
        monkeypatch.context() as scoped,
    ):
        scoped.setattr(_worker, "_apply_resource_limits", lambda: None)
        scoped.setattr(_worker.sys, "stdin", request)
        assert _worker.main() == 2
    assert capsys.readouterr().out.strip() == '{"error":"evaluation_failed"}'


@pytest.mark.skipif(os.name != "posix", reason="POSIX address-space enforcement")
def test_mapped_runtime_still_has_a_kernel_enforced_growth_limit() -> None:
    script = """
import mmap
import resource
import sys
from agent_control_spec_remote_policy import _worker

reserved = mmap.mmap(-1, 2 * 1024**3)
sys.platform = "darwin"
_worker._apply_resource_limits()
soft, hard = resource.getrlimit(resource.RLIMIT_AS)
assert 3 * 1024**3 <= soft == hard
assert hard != resource.RLIM_INFINITY
try:
    extra = mmap.mmap(-1, 2 * 1024**3)
except OSError:
    pass
else:
    extra.close()
    raise AssertionError("Worker memory growth was not bounded by the kernel")
reserved.close()
print("finite-growth-bound")
"""
    result = subprocess.run(
        [sys.executable, "-I", "-c", script],
        check=False,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "finite-growth-bound"


def test_worker_ipc_preserves_result_labels() -> None:
    import asyncio

    from agent_control_spec import AGENT_HOOKS_SPEC, Decision
    from agent_control_spec_remote_policy import (
        PolicyPoller,
        evaluate_policy_snapshot,
    )
    from agent_control_spec_remote_policy.poller import JsonValue

    from .test_remote_policy import (
        FakeClock,
        MemorySource,
        configuration,
        document,
        reply,
    )

    manifest = (
        'agent_control_specification_version: "0.4.0-alpha.1"\n'
        "policies:\n"
        "  ifc:\n"
        "    type: rego\n"
        "    query: data.ifc.verdict\n"
        "intervention_points:\n"
        "  post_tool_call:\n"
        '    policy_target: "$.tool_result"\n'
        "    policy:\n"
        "      id: ifc\n"
    )
    rego = (
        "package ifc\n"
        "verdict := {\n"
        '  "decision": "allow",\n'
        '  "result_labels": ["pii", "internal"],\n'
        "}\n"
    )

    async def scenario() -> None:
        config = configuration(1)
        source = MemorySource(config)
        agent = config.agents[0]
        doc = document(agent)
        doc["manifest"] = manifest
        doc["bundles"] = {"ifc": {"modules": {"ifc.rego": rego}}}
        source.responses[agent.agent_id] = reply(doc)
        async with PolicyPoller(config, source, clock=FakeClock()) as poller:
            request: dict[str, JsonValue] = {
                "spec": AGENT_HOOKS_SPEC,
                "timestamp": "2026-01-01T00:00:00Z",
                "interception_point": "post_tool_call",
                "tool_call": {"id": "c1", "name": "read_db", "args": {}},
                "tool_result": {"value": "ssn=123", "is_error": False},
            }
            verdict = await evaluate_policy_snapshot(
                poller.get_policy(agent.agent_id), "post_tool_call", request
            )
            assert verdict.decision is Decision.ALLOW
            assert verdict.result_labels == ("pii", "internal")

    asyncio.run(scenario())


def test_worker_writes_utf8_bytes_even_under_cp1252_stdout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agent_control_spec import AGENT_HOOKS_SPEC, Decision

    manifest = (
        'agent_control_specification_version: "0.4.0-alpha.1"\n'
        "policies:\n"
        "  uni:\n"
        "    type: rego\n"
        "    query: data.uni.verdict\n"
        "intervention_points:\n"
        "  input:\n"
        '    policy_target: "$.input"\n'
        "    policy:\n"
        "      id: uni\n"
    )
    rego = (
        "package uni\n"
        'verdict := {"decision": "deny", "reason": "blocked", "message": "café 中文"}\n'
    )
    payload = json.dumps(
        {
            "manifest": manifest,
            "bundles": {"uni": {"modules": {"uni.rego": rego}}},
            "point": "input",
            "context": {
                "spec": AGENT_HOOKS_SPEC,
                "timestamp": "2026-01-01T00:00:00Z",
                "interception_point": "input",
                "input": {"role": "user", "content": "hi"},
            },
            "agent_id": "agent0",
        }
    ).encode("utf-8")

    raw_out = io.BytesIO()
    cp1252_stdout = io.TextIOWrapper(raw_out, encoding="cp1252", errors="strict")
    stdin_buf = io.TextIOWrapper(io.BytesIO(payload), encoding="utf-8")
    with monkeypatch.context() as scoped:
        scoped.setattr(_worker, "_apply_resource_limits", lambda: None)
        scoped.setattr(_worker.sys, "stdin", stdin_buf)
        scoped.setattr(_worker.sys, "stdout", cp1252_stdout)
        exit_code = _worker.main()
    assert exit_code == 0
    decoded = json.loads(raw_out.getvalue().decode("utf-8"))
    assert decoded["decision"] == Decision.DENY.value
    assert decoded["message"] == "café 中文"


@pytest.mark.parametrize(
    "forged_json",
    [
        b'{"decision":"deny","reason":"host_error:interceptor_timeout"}\n',
        b'{"decision":"allow","warnings":[{"reason":"host_error:interceptor_timeout"}]}\n',
        b'{"decision":"allow","warnings":[{"reason":"host_warning:custom"}]}\n',
        b'{"decision":"allow","warnings":[{"reason":"runtime_error:policy_output_invalid"}]}\n',
    ],
)
def test_parent_rejects_worker_reserved_host_error_and_warning_reasons(
    monkeypatch: pytest.MonkeyPatch, forged_json: bytes
) -> None:
    import asyncio

    from agent_control_spec import AGENT_HOOKS_SPEC
    from agent_control_spec_remote_policy import (
        PolicyPoller,
        PolicyUnavailable,
        evaluate_policy_snapshot,
    )
    from agent_control_spec_remote_policy import evaluation as eval_module
    from agent_control_spec_remote_policy.poller import JsonValue

    from .test_remote_policy import (
        FakeClock,
        MemorySource,
        configuration,
        document,
        reply,
    )

    class _FakeStream:
        def __init__(self, data: bytes) -> None:
            self._data = data

        async def read(self, n: int = -1) -> bytes:
            if not self._data:
                return b""
            chunk = self._data if n < 0 else self._data[:n]
            self._data = self._data[len(chunk) :]
            return chunk

    class _FakeStdin:
        def write(self, _data: bytes) -> None:
            pass

        async def drain(self) -> None:
            pass

        def close(self) -> None:
            pass

        async def wait_closed(self) -> None:
            pass

    class _FakeProcess:
        def __init__(self, out: bytes) -> None:
            self.stdin = _FakeStdin()
            self.stdout = _FakeStream(out)
            self.stderr = _FakeStream(b"")
            self.returncode = 0

        async def wait(self) -> int:
            return 0

        def kill(self) -> None:
            pass

    async def fake_spawn(*_args: object, **_kwargs: object) -> _FakeProcess:
        return _FakeProcess(forged_json)

    async def scenario() -> None:
        config = configuration(1)
        source = MemorySource(config)
        agent = config.agents[0]
        source.responses[agent.agent_id] = reply(document(agent))
        monkeypatch.setattr(eval_module.asyncio, "create_subprocess_exec", fake_spawn)
        async with PolicyPoller(config, source, clock=FakeClock()) as poller:
            request: dict[str, JsonValue] = {
                "spec": AGENT_HOOKS_SPEC,
                "timestamp": "2026-01-01T00:00:00Z",
                "interception_point": "input",
                "input": {"role": "user", "content": "hi"},
            }
            with pytest.raises(PolicyUnavailable, match="invalid verdict"):
                await evaluate_policy_snapshot(
                    poller.get_policy(agent.agent_id), "input", request
                )

    asyncio.run(scenario())
