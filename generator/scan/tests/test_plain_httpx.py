# Copyright (c) Microsoft. All rights reserved.

"""Controlled applications exercise installed native guards, never public services."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import sys
import pytest
from agent_control_spec_generator.engine import GenerationError
from agent_control_spec_generator.llm import StubLanguageModel
from agent_control_spec_generator.scan.service import scan

ENDPOINT = "https://approved.example.test/ingest"
REQUIREMENT = f"HTTP POST URLs must be exactly {ENDPOINT}."
TARGET = "app.py::http_post"


def envelope(*, lookup="direct", target=TARGET, requirement=REQUIREMENT):
    tool = "scan_" + hashlib.sha256(target.encode()).hexdigest()[:16]
    reference = (
        "input.policy_target.value.url"
        if lookup == "direct"
        else 'object.get(input.policy_target.value, "url", null)'
    )
    return {
        "bindings": [
            {
                "target": target,
                "citations": [{"document": 0, "line": 1, "quote": requirement}],
                "tests": [
                    {
                        "name": "approved",
                        "arguments": {"url": ENDPOINT},
                        "decision": "allow",
                    },
                    {
                        "name": "other",
                        "arguments": {"url": ENDPOINT + "/other"},
                        "decision": "deny",
                    },
                ],
            }
        ],
        "policy": {
            "name": "Approved destination",
            "guarded_points": ["pre_tool_call"],
            "tools": [tool],
            "rules": [
                {
                    "point": "pre_tool_call",
                    "decision": "deny",
                    "reason": "destination_not_approved",
                    "conditions": [
                        f"input.tool.id == {json.dumps(tool)}",
                        f"not {reference} == {json.dumps(ENDPOINT)}",
                    ],
                }
            ],
        },
        "unresolved": [],
    }


def application(tmp_path, *, asynchronous=False, source=None):
    root = tmp_path / "source"
    root.mkdir()
    prefix, await_ = ("async ", "await ") if asynchronous else ("", "")
    client_type = "AsyncClient" if asynchronous else "Client"
    source = source or (
        "import httpx\n"
        f"{prefix}def http_post(ctx, client: httpx.{client_type}, url, body=None):\n"
        f"    return {await_}client.post(url, json=body)\n"
    )
    (root / "app.py").write_text(source, encoding="utf-8")
    document = tmp_path / "requirements.md"
    document.write_text(REQUIREMENT + "\n", encoding="utf-8")
    return root, document


def generate(root, document, out, responses):
    model = StubLanguageModel(responses)
    result = scan(
        root,
        out,
        documents=[document],
        model=model,
        max_attempts=len(responses),
    )
    return result, model


def apply_draft(root, out):
    for path in (out / "changes").rglob("*"):
        if path.is_file():
            destination = root / path.relative_to(out / "changes")
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(path.read_bytes())


def run_application(root, script):
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            f"import sys; sys.path.insert(0, {str(root)!r})\n" + script,
        ],
        cwd=root,
        text=True,
        capture_output=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("asynchronous", [False, True], ids=["sync", "async"])
@pytest.mark.parametrize("lookup", ["direct", "literal", "repaired"])
def test_native_httpx_guard_only_captures_named_json_arguments(
    tmp_path, asynchronous, lookup
):
    root, document = application(tmp_path, asynchronous=asynchronous)
    original = (root / "app.py").read_bytes()
    response = envelope(lookup=lookup)
    responses = []
    if lookup == "repaired":
        bad = copy.deepcopy(response)
        bad["policy"]["rules"][0]["conditions"].append(
            'not "url" in object.keys(input.policy_target.value)'
        )
        responses.append(json.dumps(bad))
    responses.append(json.dumps(response))
    out = tmp_path / "draft"
    _, model = generate(root, document, out, responses)
    assert len(model.prompts) == len(responses)
    assert (root / "app.py").read_bytes() == original
    assert (out / "changes.patch").is_file()
    changes = out / "changes" / "acs_policy"
    routes = json.loads((changes / "routes.json").read_text(encoding="utf-8"))
    assert routes[0]["parameters"] == ["url"]
    apply_draft(root, out)
    client_type = "AsyncClient" if asynchronous else "Client"
    await_ = "await " if asynchronous else ""
    script = (
        "import asyncio, httpx, app\n"
        "from agent_hooks import InterceptionBlocked\n"
        "requests = []\n"
        "def transport(request):\n"
        "    requests.append(str(request.url))\n"
        "    return httpx.Response(204)\n"
        "async def run():\n"
        f"    client = httpx.{client_type}(transport=httpx.MockTransport(transport))\n"
        "    ctx = object()\n"
        f"    assert ({await_}app.http_post(ctx, client, {ENDPOINT!r})).status_code == 204\n"
        f"    try: {await_}app.http_post(ctx, client, {ENDPOINT + '/other'!r})\n"
        "    except InterceptionBlocked as exc:\n"
        "        assert exc.result.verdict.reason == 'destination_not_approved'\n"
        "    else: raise AssertionError('POST was not blocked')\n"
        "    assert len(requests) == 1, requests\n"
        "    for value in (object(), float('nan'), float('inf')):\n"
        f"        try: {await_}app.http_post(ctx, client, value)\n"
        "        except (TypeError, ValueError): pass\n"
        "        else: raise AssertionError('non-JSON policy argument was accepted')\n"
        "        assert len(requests) == 1, requests\n"
        f"    assert ({await_}app.http_post(ctx, client, {ENDPOINT!r})).status_code == 204\n"
        f"    {await_}client.{'aclose' if asynchronous else 'close'}()\n"
        "asyncio.run(run())\n"
        f"assert requests == [{ENDPOINT!r}] * 2, requests\n"
    )
    run_application(root, script)


@pytest.mark.parametrize("asynchronous", [False, True], ids=["sync", "async"])
@pytest.mark.parametrize("scope", ["module", "local", "context"])
def test_native_httpx_guard_for_created_clients(tmp_path, asynchronous, scope):
    prefix, await_ = ("async ", "await ") if asynchronous else ("", "")
    client_type = "AsyncClient" if asynchronous else "Client"
    creation = f"httpx.{client_type}(transport=httpx.MockTransport(transport))"
    bodies = {
        "module": f"    return {await_}client.post(url, json=body)\n",
        "local": (
            f"    client = {creation}\n"
            "    try:\n"
            f"        return {await_}client.post(url, json=body)\n"
            "    finally:\n"
            f"        {await_}client.{'aclose' if asynchronous else 'close'}()\n"
        ),
        "context": (
            f"    {'async ' if asynchronous else ''}with {creation} as client:\n"
            f"        return {await_}client.post(url, json=body)\n"
        ),
    }
    source = (
        "import httpx\n"
        "requests = []\n"
        "def transport(request):\n"
        "    requests.append(str(request.url))\n"
        "    return httpx.Response(204)\n"
        + (f"client = {creation}\n" if scope == "module" else "")
        + f"{prefix}def http_post(ctx, url, body=None):\n"
        + bodies[scope]
    )
    root, document = application(tmp_path, source=source)
    original = (root / "app.py").read_bytes()
    out = tmp_path / "draft"
    report, _ = generate(root, document, out, [json.dumps(envelope())])
    route = report["boundaries"][0]
    assert route["kind"] == "httpx"
    assert route["parameters"] == ["url"]
    assert [effect["url_parameter"] for effect in route["effects"]] == ["url"]
    assert (root / "app.py").read_bytes() == original
    apply_draft(root, out)
    run_application(
        root,
        "import asyncio, app\n"
        "from agent_hooks import InterceptionBlocked\n"
        "async def run():\n"
        "    ctx = object()\n"
        f"    assert ({await_}app.http_post(ctx, {ENDPOINT!r})).status_code == 204\n"
        f"    try: {await_}app.http_post(ctx, {ENDPOINT + '/other'!r})\n"
        "    except InterceptionBlocked as exc:\n"
        "        assert exc.result.verdict.reason == 'destination_not_approved'\n"
        "    else: raise AssertionError('POST was not blocked')\n"
        f"    assert app.requests == [{ENDPOINT!r}]\n"
        f"    assert ({await_}app.http_post(ctx, {ENDPOINT!r})).status_code == 204\n"
        + (
            f"    {await_}app.client.{'aclose' if asynchronous else 'close'}()\n"
            if scope == "module"
            else ""
        )
        + "asyncio.run(run())\n"
        + f"assert app.requests == [{ENDPOINT!r}] * 2\n",
    )


@pytest.mark.parametrize("asynchronous", [False, True], ids=["sync", "async"])
@pytest.mark.parametrize("indent", ["    ", "\t"], ids=["spaces", "tabs"])
def test_native_plain_python_guard_preserves_layout(tmp_path, asynchronous, indent):
    requirement = "Transfer amounts must be numbers from 0 to 100 inclusive."
    prefix, await_ = ("async ", "await ") if asynchronous else ("", "")
    source = (
        "completed = []\n"
        f"{prefix}def transfer(ctx, amount):\n"
        f'{indent}"""Transfer an amount."""\n'
        f"{indent}completed.append(amount)\n"
        f"{indent}return amount\n"
    )
    root, document = application(tmp_path, source=source)
    document.write_text(requirement + "\n", encoding="utf-8")
    response = envelope(target="app.py::transfer", requirement=requirement)
    response["policy"]["name"] = "Bounded transfer"
    response["bindings"][0]["tests"] = [
        {"name": "zero", "arguments": {"amount": 0}, "decision": "allow"},
        {"name": "limit", "arguments": {"amount": 100}, "decision": "allow"},
        {"name": "over", "arguments": {"amount": 101}, "decision": "deny"},
    ]
    rule = response["policy"]["rules"][0]
    response["policy"]["rules"] = [
        {
            **rule,
            "reason": "invalid_amount",
            "conditions": [rule["conditions"][0], condition],
        }
        for condition in (
            "not is_number(input.policy_target.value.amount)",
            "input.policy_target.value.amount < 0",
            "input.policy_target.value.amount > 100",
        )
    ]
    out = tmp_path / "draft"
    report, _ = generate(root, document, out, [json.dumps(response)])
    assert report["boundaries"][0]["kind"] == "function"
    assert report["boundaries"][0]["parameters"] == ["amount"]
    assert (root / "app.py").read_text(encoding="utf-8") == source
    apply_draft(root, out)
    run_application(
        root,
        "import asyncio, app\n"
        "from agent_hooks import InterceptionBlocked\n"
        "assert app.transfer.__doc__ == 'Transfer an amount.'\n"
        "async def run():\n"
        "    ctx = object()\n"
        f"    assert ({await_}app.transfer(ctx, 0)) == 0\n"
        "    for amount in (101, -1, '100', None, True):\n"
        f"        try: {await_}app.transfer(ctx, amount)\n"
        "        except InterceptionBlocked as exc:\n"
        "            assert exc.result.verdict.reason == 'invalid_amount'\n"
        "        else: raise AssertionError('invalid amount was not blocked')\n"
        "        assert app.completed == [0]\n"
        f"    assert ({await_}app.transfer(ctx, 100)) == 100\n"
        "asyncio.run(run())\n"
        "assert app.completed == [0, 100]\n",
    )


@pytest.mark.parametrize("asynchronous", [False, True], ids=["sync", "async"])
def test_tab_indented_docstring_only_function_keeps_docstring(tmp_path, asynchronous):
    prefix = "async " if asynchronous else ""
    await_ = "await " if asynchronous else ""
    source = (
        f"{prefix}def http_post(ctx, client, url):\n"
        '\t"""Documentation without another body statement."""'
    )
    root, document = application(tmp_path, source=source)
    out = tmp_path / "draft"
    generate(root, document, out, [json.dumps(envelope())])
    assert (root / "app.py").read_text(encoding="utf-8") == source
    apply_draft(root, out)
    run_application(
        root,
        "import asyncio, app\n"
        "from agent_hooks import InterceptionBlocked\n"
        "assert app.http_post.__doc__ == 'Documentation without another body statement.'\n"
        "async def run():\n"
        f"    assert ({await_}app.http_post(object(), object(), {ENDPOINT!r})) is None\n"
        f"    try: {await_}app.http_post(object(), object(), {ENDPOINT + '/other'!r})\n"
        "    except InterceptionBlocked: pass\n"
        "    else: raise AssertionError('docstring-only function was not guarded')\n"
        "asyncio.run(run())\n",
    )


@pytest.mark.parametrize("asynchronous", [False, True], ids=["sync", "async"])
@pytest.mark.parametrize("docstring", ['"""Docs"""', '"""Docs\n    continue here."""'])
def test_shared_docstring_line_is_reported_before_model_call(
    tmp_path, asynchronous, docstring
):
    prefix = "async " if asynchronous else ""
    source = f"{prefix}def http_post(ctx, client, url):\n    {docstring}; return url\n"
    root, document = application(tmp_path, source=source)
    model = StubLanguageModel([json.dumps(envelope())])
    out = tmp_path / "draft"
    report = scan(root, out, documents=[document], model=model)
    assert model.prompts == []
    assert report["boundaries"] == []
    assert report["unsupported"] == [
        {
            "file": "app.py",
            "function": "http_post",
            "reason": "docstrings sharing a line with another statement are unsupported",
        }
    ]
    assert (out / "coverage.json").is_file()
    assert not (out / "changes.patch").exists()
    assert (root / "app.py").read_text(encoding="utf-8") == source


@pytest.mark.parametrize(
    "condition",
    [
        'not "url" in object.keys(input.policy_target.value)',
        'input.policy_target.value == {"url": "unapproved"}',
        'some key in ["url"]; input.policy_target.value[key] == "unapproved"',
    ],
)
def test_unbounded_argument_reads_exhaust_repair_without_patch(tmp_path, condition):
    root, document = application(tmp_path)
    response = envelope()
    response["policy"]["rules"][0]["conditions"].append(condition)
    out = tmp_path / "draft"
    with pytest.raises(GenerationError):
        generate(root, document, out, [json.dumps(response)])
    assert not (out / "changes.patch").exists()
    assert not (out / "changes" / "app.py").exists()


def test_examples_cannot_hide_a_policy_that_allows_missing_required_input(tmp_path):
    root, document = application(tmp_path)
    response = envelope()
    response["policy"]["rules"][0]["conditions"][1] = (
        f"input.policy_target.value.url != {json.dumps(ENDPOINT)}"
    )
    out = tmp_path / "draft"
    with pytest.raises(GenerationError):
        generate(root, document, out, [json.dumps(response)])
    assert not (out / "changes.patch").exists()


@pytest.mark.parametrize(
    "source",
    [
        "import httpx\n"
        "def http_post(ctx, client: httpx.Client, url):\n"
        "    return client.post(url + '/derived')\n",
        "import httpx\n"
        "def http_post(ctx, client: httpx.Client, url):\n"
        "    url = 'https://other.example.test'\n"
        "    return client.post(url)\n",
        "import httpx\n"
        "def http_post(ctx, client: httpx.Client, url):\n"
        "    return client.send(httpx.Request('POST', url))\n",
        "import httpx\n"
        "def decorate(fn): return fn\n"
        "@decorate\n"
        "def http_post(ctx, client: httpx.Client, url):\n"
        "    return client.post(url)\n",
    ],
    ids=["derived-url", "reassigned-url", "unsupported-send", "decorated"],
)
def test_unsupported_http_seams_are_reported_not_guarded(tmp_path, source):
    root, document = application(tmp_path, source=source)
    out = tmp_path / "draft"
    try:
        generate(root, document, out, [json.dumps(envelope())])
    except GenerationError:
        pass
    coverage = json.loads((out / "coverage.json").read_text(encoding="utf-8"))
    assert "http_post" in json.dumps(coverage)
    assert not (out / "changes" / "app.py").exists()
    assert not (out / "changes.patch").exists()
    assert (root / "app.py").read_text(encoding="utf-8") == source


def test_scan_does_not_import_or_execute_source(tmp_path, monkeypatch):
    source = (
        "raise AssertionError('target source was executed')\n"
        "import httpx\n"
        "def http_post(ctx, client: httpx.Client, url):\n"
        "    return client.post(url)\n"
    )
    root, document = application(tmp_path, source=source)
    monkeypatch.setattr(
        subprocess, "run", lambda *a, **k: pytest.fail("scanner launched a subprocess")
    )
    out = tmp_path / "draft"
    generate(root, document, out, [json.dumps(envelope())])
    assert (out / "changes.patch").is_file()
    assert (root / "app.py").read_text(encoding="utf-8") == source


@pytest.mark.parametrize("location", ["source", "inside-source", "nonempty"])
def test_scan_rejects_unsafe_output_without_changing_source(tmp_path, location):
    root, document = application(tmp_path)
    original = (root / "app.py").read_bytes()
    out = {
        "source": root,
        "inside-source": root / "draft",
        "nonempty": tmp_path / "existing",
    }[location]
    if location == "nonempty":
        out.mkdir()
        (out / "keep.txt").write_text("preserve", encoding="utf-8")
    with pytest.raises(ValueError):
        generate(root, document, out, [json.dumps(envelope())])
    assert (root / "app.py").read_bytes() == original
    assert not (root / "acs_policy").exists()
    if location == "nonempty":
        assert (out / "keep.txt").read_text(encoding="utf-8") == "preserve"


@pytest.mark.parametrize("source_kind", ["missing", "file"])
def test_scan_rejects_non_directory_source(tmp_path, source_kind):
    root, document = application(tmp_path)
    source = tmp_path / "missing" if source_kind == "missing" else root / "app.py"
    out = tmp_path / "draft"
    with pytest.raises(ValueError):
        generate(source, document, out, [json.dumps(envelope())])
    assert not out.exists()
    assert (root / "app.py").is_file()


def test_native_rego_compilation_rejects_invalid_policy(tmp_path):
    root, document = application(tmp_path)
    response = envelope()
    response["policy"]["rules"][0]["conditions"][1] = "not valid rego {"
    out = tmp_path / "draft"
    with pytest.raises(GenerationError):
        generate(root, document, out, [json.dumps(response)])
    assert not (out / "changes.patch").exists()


@pytest.mark.parametrize("line_ending", ["crlf", "no-final-newline"])
def test_draft_patch_preserves_source_line_endings(tmp_path, line_ending):
    root, document = application(tmp_path)
    original = (root / "app.py").read_bytes()
    original = (
        original.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
        if line_ending == "crlf"
        else original.rstrip(b"\r\n")
    )
    (root / "app.py").write_bytes(original)
    out = tmp_path / "draft"
    generate(root, document, out, [json.dumps(envelope())])
    drafted = (out / "changes" / "app.py").read_bytes()
    assert b"\r\r\n" not in drafted
    assert (root / "app.py").read_bytes() == original
    if line_ending == "crlf":
        assert b"\n" not in drafted.replace(b"\r\n", b"")
    else:
        assert not drafted.endswith(b"\n")
    for flags in (["--check"], []):
        result = subprocess.run(
            ["git", "apply", *flags, str(out / "changes.patch")],
            cwd=root,
            env={**os.environ, "GIT_CEILING_DIRECTORIES": str(root.parent)},
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )
        assert result.returncode == 0, result.stdout + result.stderr
    assert (root / "app.py").read_bytes() == drafted
