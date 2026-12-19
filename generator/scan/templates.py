# Copyright (c) Microsoft. All rights reserved.
"""An enforcing Agent Hooks entry adapter, emitted as reviewable source."""

GUARD = '''# Copyright (c) Microsoft. All rights reserved.
"""Generated entry guard. Review the policy before applying this local draft."""
import asyncio
import json
import math
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path
from uuid import uuid4

from agent_control_spec import ActivatedPolicy, AsyncAcsInterceptor
from agent_hooks import (
    AgentContextBuilder, CompositionConfig, EnforcementMode,
    InterceptionBlocked, InterceptionEmitter,
)

ROOT = Path(__file__).parent
ROUTES = {item["id"]: item for item in json.loads((ROOT / "routes.json").read_text(encoding="utf-8"))}
PolicyBlocked = InterceptionBlocked


@lru_cache(maxsize=1)
def policy():
    slug = json.loads((ROOT / "routes.json").read_text(encoding="utf-8"))[0]["policy"]
    return ActivatedPolicy.from_memory(
        (ROOT / "manifest.yaml").read_text(encoding="utf-8"),
        {slug: {"modules": {slug + ".rego":
            (ROOT / "policy" / (slug + ".rego")).read_text(encoding="utf-8")}}},
    )


def policy_value(value, depth=0):
    if depth > 32:
        raise ValueError("policy JSON nesting exceeds 32 levels")
    if value is None or type(value) in (str, int, float, bool):
        if type(value) is float and not math.isfinite(value):
            raise ValueError("policy numbers must be finite")
        return value
    if type(value) is dict:
        if not all(type(key) is str for key in value):
            raise TypeError("policy objects require string keys")
        return {key: policy_value(item, depth + 1) for key, item in value.items()}
    if type(value) is list:
        return [policy_value(item, depth + 1) for item in value]
    raise TypeError("unsupported policy argument type: " + type(value).__qualname__)


class PolicyInterceptor:
    async def intercept(self, context):
        async with AsyncAcsInterceptor(policy()) as interceptor:
            return await interceptor.intercept(context)


async def check_async(binding, arguments):
    route = ROUTES[binding]
    if type(arguments) is not dict or set(arguments) != set(route["parameters"]):
        raise ValueError("guard arguments must match named policy parameters")
    arguments = policy_value(arguments)
    if len(json.dumps(arguments, allow_nan=False).encode("utf-8")) > 1_000_000:
        raise ValueError("policy arguments exceed 1 MB")
    emitter = InterceptionEmitter(
        mode=EnforcementMode.ENFORCE, composition=CompositionConfig.run_all(),
    )
    emitter.set_max_records(1)
    emitter.register(PolicyInterceptor(), "acs-source-scan")
    context = AgentContextBuilder(
        agent_id="source-scan-function", framework="python", session_id=uuid4().hex,
    ).pre_tool_call(call_id=uuid4().hex, name=route["tool"], args=arguments)
    try:
        outcome = await emitter.emit(context)
        if outcome.target != arguments:
            raise RuntimeError("entry adapter supports allow/deny only")
    finally:
        emitter.take_records()


def check(binding, arguments):
    # A worker loop also handles sync functions called by an async application.
    with ThreadPoolExecutor(max_workers=1) as executor:
        executor.submit(asyncio.run, check_async(binding, arguments)).result()
'''
