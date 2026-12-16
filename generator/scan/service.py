# Copyright (c) Microsoft. All rights reserved.
"""Create a local review draft, never modifying or executing the application."""

from __future__ import annotations

import difflib
import json
from pathlib import Path

from ..output import output_lock, write_artifacts
from .author import author
from .source import discover, instrument, read_text, safe_path
from .templates import GUARD


def _json(value):
    return json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + "\n"


def scan(
    source: Path, out: Path, *, documents: list[Path], model, max_attempts=3
) -> dict:
    source, out = safe_path(source), safe_path(out)
    if not source.is_dir():
        raise ValueError("scan source must be a directory")
    if out == source or out.is_relative_to(source) or source.is_relative_to(out):
        raise ValueError("output must be outside and separate from source")
    if out.exists():
        raise ValueError("scan output must not already exist")
    if not isinstance(documents, list) or not 1 <= len(documents) <= 16:
        raise ValueError("supply 1..16 local requirements documents")
    document_paths = [safe_path(path) for path in documents]
    if any(path == out or path.is_relative_to(out) for path in document_paths):
        raise ValueError("requirements documents cannot be inside output")
    docs = [
        {"path": str(path), "content": read_text(path, 32_000)}
        for path in document_paths
    ]
    if sum(len(item["content"].encode("utf-8")) for item in docs) > 32_000:
        raise ValueError("requirements documents exceed 32 KB")
    if type(max_attempts) is not int or not 1 <= max_attempts <= 3:
        raise ValueError("max_attempts must be an integer between 1 and 3")
    with output_lock(out, force=False) as destination:
        sources, candidates, unsupported = discover(source)
        result, envelope, dependencies, checks = (
            None,
            {"bindings": [], "unresolved": []},
            {},
            {},
        )
        if candidates:
            result, envelope, dependencies, checks = author(
                model, candidates, docs, max_attempts
            )
        routes, changes = [], {}
        if result is not None:
            for binding in envelope["bindings"]:
                candidate = candidates[binding["target"]]
                routes.append(
                    {
                        **{
                            key: value
                            for key, value in candidate.items()
                            if key != "source"
                        },
                        "parameters": dependencies[binding["target"]],
                        "policy": result.slug,
                    }
                )
            for name, text in sources.items():
                selected = [route for route in routes if route["file"] == name]
                if selected:
                    changes[name] = instrument(text, selected)
            changes.update(
                {
                    "acs_policy/__init__.py": '"""Generated entry-policy draft; review before applying."""\n',
                    "acs_policy/guard.py": GUARD,
                    "acs_policy/manifest.yaml": result.manifest_yaml,
                    f"acs_policy/policy/{result.slug}.rego": result.rego,
                    "acs_policy/routes.json": _json(routes),
                    "acs_policy/requirements.json": _json(envelope["bindings"]),
                    "acs_policy/requirements.txt": "agent-control-spec==0.4.0b2\nagent-hooks-sdk==0.1.0b3\n",
                }
            )
        selected_targets = {route["id"] for route in routes}
        report = {
            "boundaries": routes,
            "unsupported": unsupported,
            "unselected": [
                target for target in candidates if target not in selected_targets
            ],
            "unresolved": envelope["unresolved"],
            "scope": "entry_parameters_only_not_downstream_effects",
            "limitations": [
                "Local draft only; review changes.patch before applying.",
                "No framework, dispatch, helper-call, redirect, proxy or client-configuration coverage.",
                "Static imported HTTPX names are assumed not monkey-patched at runtime.",
                "Generated examples are not independent business or application proof.",
            ],
            "validation": checks,
            "out": str(out),
        }
        files = {"coverage.json": _json(report)}
        if changes:
            patch = []
            for name, text in changes.items():
                original = sources.get(name, "")
                diff = difflib.unified_diff(
                    original.splitlines(keepends=True),
                    text.splitlines(keepends=True),
                    fromfile="a/" + name if name in sources else "/dev/null",
                    tofile="b/" + name,
                )
                for line in diff:
                    patch.append(
                        line
                        if line.endswith("\n")
                        else line + "\n\\ No newline at end of file\n"
                    )
                files["changes/" + name] = text
            files["changes.patch"] = "".join(patch)
        # Re-read all bounded inputs, not only edited files, after model work.
        current_sources, _, _ = discover(source)
        if current_sources != sources or any(
            read_text(path, 32_000) != document["content"]
            for path, document in zip(document_paths, docs)
        ):
            raise ValueError(
                "source or requirements changed during scan; refusing stale draft"
            )
        safe_path(out)
        if out.exists():
            raise ValueError("output appeared during scan; refusing overwrite")
        write_artifacts(destination, files)
    return report
