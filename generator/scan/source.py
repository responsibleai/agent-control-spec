# Copyright (c) Microsoft. All rights reserved.
"""Bounded AST discovery. Application modules are never imported."""

from __future__ import annotations

import ast
import hashlib
import os
from pathlib import Path

MAX_FILE_BYTES = 64_000
MAX_SOURCE_BYTES = 128_000
SKIP = {".git", ".venv", "venv", "__pycache__", "node_modules", ".pytest_cache"}
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "request"}


def safe_path(path: Path) -> Path:
    path = Path(os.path.abspath(path))
    for part in (path, *path.parents):
        if part.is_symlink() or getattr(part, "is_junction", lambda: False)():
            raise ValueError(f"symlink/junction paths are unsupported: {part}")
    if any(ord(char) < 32 or ord(char) == 127 for char in str(path)):
        raise ValueError("control characters in paths are unsupported")
    return path


def read_text(path: Path, limit: int = MAX_FILE_BYTES) -> str:
    safe_path(path)
    if not path.is_file():
        raise ValueError(f"not a regular input file: {path}")
    with path.open("rb") as handle:
        raw = handle.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"input exceeds {limit} bytes: {path}")
    return raw.decode("utf-8")


def _name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return _name(node.value) + "." + node.attr
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return ""


def _stores(node):
    return {
        item.id
        for item in ast.walk(node)
        if isinstance(item, ast.Name) and isinstance(item.ctx, (ast.Store, ast.Del))
    }


def _discover(text, relative):
    tree = ast.parse(text, filename=relative)
    modules, constructors = set(), set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            modules.update(
                alias.asname or "httpx" for alias in node.names if alias.name == "httpx"
            )
        elif (
            isinstance(node, ast.ImportFrom)
            and node.module == "httpx"
            and node.level == 0
        ):
            constructors.update(
                alias.asname or alias.name
                for alias in node.names
                if alias.name in {"Client", "AsyncClient"}
            )
    rebound = set().union(*(_stores(node) for node in tree.body))
    rebound.update(
        node.name for node in tree.body if isinstance(node, (*FUNCTIONS, ast.ClassDef))
    )
    modules.difference_update(rebound)
    constructors.difference_update(rebound)
    types = constructors | {
        f"{module}.{kind}" for module in modules for kind in ("Client", "AsyncClient")
    }
    globals_ = {}
    for node in tree.body:
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
        ):
            if isinstance(node.value, ast.Call) and _name(node.value.func) in types:
                globals_[node.targets[0].id] = node
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if isinstance(node.value, ast.Call) and _name(node.value.func) in types:
                globals_[node.target.id] = node
    candidates, unsupported = {}, []
    for statement in tree.body:
        if not isinstance(statement, (*FUNCTIONS, ast.ClassDef)):
            unsupported.extend(
                {
                    "file": relative,
                    "function": item.name,
                    "reason": "conditional/nested function definitions are unsupported",
                }
                for item in ast.walk(statement)
                if isinstance(item, FUNCTIONS)
            )
    counts = {}
    for node in tree.body:
        if isinstance(node, FUNCTIONS):
            counts[node.name] = counts.get(node.name, 0) + 1
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            unsupported.append(
                {
                    "file": relative,
                    "reason": "class methods and framework adapters are unsupported",
                }
            )
        if not isinstance(node, FUNCTIONS):
            continue
        reason = None
        parameters = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
        names = [arg.arg for arg in parameters]
        required = [
            arg.arg
            for arg in [*node.args.posonlyargs, *node.args.args][
                : len(node.args.posonlyargs)
                + len(node.args.args)
                - len(node.args.defaults)
            ]
        ]
        required += [
            arg.arg
            for arg, default in zip(node.args.kwonlyargs, node.args.kw_defaults)
            if default is None
        ]
        if node.decorator_list or node.args.vararg or node.args.kwarg:
            reason = "only undecorated nonvariadic top-level functions are supported"
        elif counts[node.name] != 1:
            reason = "duplicate function definitions are unsupported"
        elif any(
            isinstance(item, (ast.ClassDef, *FUNCTIONS, ast.Global, ast.Nonlocal))
            for statement in node.body
            for item in ast.walk(statement)
        ):
            reason = "nested definitions and global/nonlocal rebinding are unsupported"
        elif any(
            isinstance(item, (ast.Yield, ast.YieldFrom)) for item in ast.walk(node)
        ):
            reason = "generator function entry timing is unsupported"
        elif node.body[0].lineno == node.lineno:
            reason = "one-line function bodies are unsupported"
        elif (
            ast.get_docstring(node) is not None
            and len(node.body) > 1
            and node.body[0].end_lineno == node.body[1].lineno
        ):
            reason = "docstrings sharing a line with another statement are unsupported"
        elif any(
            isinstance(item, ast.Name) and item.id == "_acs_scan_check"
            for item in ast.walk(node)
        ):
            reason = "reserved guard name already exists"
        writes = _stores(node)
        local_types = {
            name for name in types if name.split(".")[0] not in writes | set(names)
        }
        clients = {arg.arg for arg in parameters if _name(arg.annotation) in types}
        clients.update(
            name
            for name, creation in globals_.items()
            if creation.lineno < node.lineno
            and name not in writes
            and sum(name in _stores(statement) for statement in tree.body) == 1
        )
        for item in ast.walk(node):
            target = (
                item.targets[0]
                if isinstance(item, ast.Assign) and len(item.targets) == 1
                else item.target
                if isinstance(item, ast.AnnAssign)
                else None
            )
            if isinstance(target, ast.Name):
                if (
                    isinstance(item.value, ast.Call)
                    and _name(item.value.func) in local_types
                ):
                    name = target.id
                    if (
                        sum(
                            isinstance(other, ast.Name)
                            and other.id == name
                            and isinstance(other.ctx, (ast.Store, ast.Del))
                            for other in ast.walk(node)
                        )
                        == 1
                    ):
                        clients.add(name)
            if isinstance(item, (ast.With, ast.AsyncWith)):
                for context in item.items:
                    if (
                        isinstance(context.context_expr, ast.Call)
                        and _name(context.context_expr.func) in local_types
                        and isinstance(context.optional_vars, ast.Name)
                    ):
                        name = context.optional_vars.id
                        if (
                            sum(
                                isinstance(other, ast.Name)
                                and other.id == name
                                and isinstance(other.ctx, (ast.Store, ast.Del))
                                for other in ast.walk(node)
                            )
                            == 1
                        ):
                            clients.add(name)
        clients.difference_update(set(names) & writes)
        effects = []
        for call in ast.walk(node):
            if not isinstance(call, ast.Call) or not isinstance(
                call.func, ast.Attribute
            ):
                continue
            receiver, method = call.func.value, call.func.attr
            if (
                isinstance(receiver, ast.Name)
                and receiver.id in modules
                and method in METHODS | {"stream", "send"}
            ):
                reason = "module-level HTTPX calls are unsupported; use a resolved Client/AsyncClient"
                continue
            if not isinstance(receiver, ast.Name) or receiver.id not in clients:
                continue
            if method in {"close", "aclose", "__enter__", "__exit__"}:
                continue
            if method not in METHODS:
                reason = "unsupported HTTPX client seam: " + method
                continue
            index = 1 if method == "request" else 0
            urls = ([call.args[index]] if len(call.args) > index else []) + [
                kw.value for kw in call.keywords if kw.arg == "url"
            ]
            if (
                any(isinstance(arg, ast.Starred) for arg in call.args)
                or any(kw.arg is None for kw in call.keywords)
                or len(urls) != 1
                or not isinstance(urls[0], ast.Name)
                or urls[0].id not in names
                or urls[0].id in writes
            ):
                reason = "HTTP destination must be an unchanged source parameter; derived/reassigned URLs are unsupported"
                continue
            effects.append(
                {
                    "kind": "httpx",
                    "method": method,
                    "url_parameter": urls[0].id,
                    "line": call.lineno,
                }
            )
        # A reassigned annotated client must not silently become a plain-function binding.
        if any(
            arg.arg in writes and _name(arg.annotation) in types for arg in parameters
        ):
            reason = "reassigned HTTPX client parameters are unsupported"
        if reason:
            unsupported.append(
                {"file": relative, "function": node.name, "reason": reason}
            )
            continue
        target = relative + "::" + node.name
        candidates[target] = {
            "id": target,
            "file": relative,
            "function": node.name,
            "tool": "scan_" + hashlib.sha256(target.encode()).hexdigest()[:16],
            "parameters": names,
            "required_parameters": required,
            "async": isinstance(node, ast.AsyncFunctionDef),
            "kind": "httpx" if effects else "function",
            "effects": effects,
            "argument_semantics": "entry_parameters_only_not_downstream_effects",
            "source": ast.get_source_segment(text, node),
        }
    return candidates, unsupported


def discover(root: Path):
    sources, candidates, unsupported = {}, {}, []
    total, count = 0, 0
    for directory, dirs, files in os.walk(root, followlinks=False):
        for name in [*dirs, *files]:
            safe_path(Path(directory) / name)
        dirs[:] = sorted(name for name in dirs if name not in SKIP)
        if "acs_policy" in dirs or "acs_policy" in files or "acs_policy.py" in files:
            raise ValueError("existing acs_policy bundles are unsupported")
        for name in sorted(files):
            if not name.endswith(".py"):
                continue
            path = Path(directory) / name
            relative = path.relative_to(root).as_posix()
            if any(not (char.isalnum() or char in "_-./") for char in relative):
                raise ValueError(f"unsafe source filename: {relative}")
            count += 1
            text = read_text(path)
            total += len(text.encode("utf-8"))
            if count > 128 or total > MAX_SOURCE_BYTES:
                raise ValueError(
                    "source exceeds 128 files or 128 KB; select a smaller directory"
                )
            sources[relative] = text
            try:
                found, skipped = _discover(text, relative)
            except (SyntaxError, RecursionError) as exc:
                unsupported.append(
                    {
                        "file": relative,
                        "reason": f"cannot parse Python source: {type(exc).__name__}",
                    }
                )
                continue
            candidates.update(found)
            unsupported.extend(skipped)
    if len(candidates) > 64:
        raise ValueError("more than 64 candidate functions; select a smaller directory")
    return sources, candidates, unsupported


def instrument(text: str, routes: list[dict]) -> str:
    tree = ast.parse(text)
    lines = text.splitlines(keepends=True)
    newline = "\r\n" if "\r\n" in text else "\n"
    edits = []
    for route in routes:
        node = next(
            item
            for item in tree.body
            if isinstance(item, FUNCTIONS) and item.name == route["function"]
        )
        indent = lines[node.body[0].lineno - 1][: node.body[0].col_offset]
        index = 1 if ast.get_docstring(node) is not None else 0
        if index == len(node.body):
            line = node.end_lineno
        else:
            line = node.body[index].lineno - 1
        method = "check_async" if route["async"] else "check"
        arguments = ", ".join(f"{name!r}: {name}" for name in route["parameters"])
        statement = f"{'await ' if route['async'] else ''}_acs_scan_check({route['id']!r}, {{{arguments}}})"
        edits.append(
            (
                line,
                f"{indent}from acs_policy.guard import {method} as _acs_scan_check{newline}{indent}{statement}{newline}",
            )
        )
    for line, insertion in sorted(edits, reverse=True):
        if line and not lines[line - 1].endswith(("\r", "\n")):
            lines[line - 1] += newline
        lines.insert(line, insertion)
    result = "".join(lines)
    ast.parse(result)
    return result
