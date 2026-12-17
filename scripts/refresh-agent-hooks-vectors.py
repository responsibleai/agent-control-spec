#!/usr/bin/env python3
# Copyright (c) Microsoft. All rights reserved.

"""Generate a reviewable patch for the vendored Agent Hooks 0.1 corpus."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import NoReturn, cast

_CORPUS = Path("conformance", "agent-hooks")
_VERSIONED = "conformance/0.1/vectors"
_LEGACY = "conformance/vectors"
_TAG = re.compile(r"v-?[A-Za-z0-9][A-Za-z0-9._-]{0,125}")
_SHA = re.compile(r"[0-9a-f]{40}")
_VECTOR = re.compile(r"(AH-CTK-[0-9]+)(?:-[A-Za-z0-9._-]+)?\.json")
_MAX_TREE_BYTES = 128 * 1024
_MAX_FILE_BYTES = 1024 * 1024
_MAX_CORPUS_BYTES = 8 * 1024 * 1024
_MAX_VECTORS = 256
_GIT_BUDGET_SECONDS = 30


class _Args(argparse.Namespace):
    upstream: Path
    tag: str
    commit: str
    legacy_layout: bool


def _git(cwd: Path, deadline: float, command: str, *args: str) -> bytes:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ValueError("timed out preparing the vector refresh")
    # GIT_DIFF_OPTS takes precedence over Git's config and --unified option.
    env = {**os.environ, "GIT_DIFF_OPTS": "--unified=3"} if command == "diff" else None
    result = subprocess.run(
        [
            "git",
            "--no-pager",
            "--no-replace-objects",
            "--no-lazy-fetch",
            "-c",
            "core.autocrlf=false",
            "-C",
            str(cwd),
            command,
            *args,
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
        env=env,
        timeout=remaining,
    )
    if result.returncode == 0 or (
        command == "diff"
        and result.returncode == 1
        and result.stdout.startswith(b"diff --git ")
    ):
        return result.stdout
    raise ValueError(f"git {command} failed (exit {result.returncode})")


def _vector_id(name: str) -> str | None:
    if not (name.startswith("AH-CTK-") and name.endswith(".json")):
        return None
    match = _VECTOR.fullmatch(name)
    if match is None:
        raise ValueError(f"unsupported vector filename: {name!r}")
    return match[1]


def _reject_json_constant(value: str) -> NoReturn:
    raise ValueError(f"invalid JSON constant: {value}")


def _validate_vector(name: str, vector_id: str, content: bytes) -> None:
    try:
        decoded: object = json.loads(
            content.decode("utf-8"), parse_constant=_reject_json_constant
        )
        if not isinstance(decoded, dict):
            raise TypeError("vector must be a JSON object")
    except (ValueError, TypeError, RecursionError) as error:
        raise ValueError(f"invalid JSON in upstream vector: {name}") from error
    fields = cast("dict[str, object]", decoded)
    if fields.get("id") != vector_id or fields.get("introduced_in") not in (
        None,
        "0.1",
    ):
        raise ValueError(f"unexpected vector ID or wire version: {name}")


def _read_upstream(args: _Args, source: str, deadline: float) -> dict[str, bytes]:
    commit = _git(
        args.upstream,
        deadline,
        "rev-parse",
        "--verify",
        f"refs/tags/{args.tag}^{{commit}}",
    )
    if commit.strip() != args.commit.encode("ascii"):
        raise ValueError("the local tag does not resolve to the pinned commit")
    tree = f"{args.commit}:{source}"
    tree_size = _git(args.upstream, deadline, "cat-file", "-s", tree).strip()
    if not tree_size.isdigit() or int(tree_size) > _MAX_TREE_BYTES:
        raise ValueError("upstream vector directory exceeds the refresh size limit")
    listing = _git(args.upstream, deadline, "ls-tree", "-lz", tree)
    if listing and not listing.endswith(b"\0"):
        raise ValueError("incomplete upstream tree listing")
    vectors: dict[str, bytes] = {}
    ids: set[str] = set()
    total_bytes = 0
    for row in listing.split(b"\0")[:-1]:
        metadata, separator, raw_name = row.partition(b"\t")
        if not separator:
            raise ValueError("invalid upstream tree entry")
        name = raw_name.decode("utf-8", "surrogateescape")
        vector_id = _vector_id(name)
        if vector_id is None:
            continue
        mode, kind, oid, size = metadata.decode("ascii").split()
        if (
            mode != "100644"
            or kind != "blob"
            or not _SHA.fullmatch(oid)
            or not size.isdecimal()
            or int(size) > _MAX_FILE_BYTES
            or vector_id in ids
        ):
            raise ValueError(f"unsupported upstream vector entry: {name}")
        total_bytes += int(size)
        if len(vectors) >= _MAX_VECTORS or total_bytes > _MAX_CORPUS_BYTES:
            raise ValueError("upstream vector corpus exceeds the refresh size limit")
        blob = _git(args.upstream, deadline, "cat-file", "blob", oid)
        if len(blob) != int(size):
            raise ValueError(f"incomplete upstream vector: {name}")
        content = blob.replace(b"\r\n", b"\n")
        _validate_vector(name, vector_id, content)
        vectors[name] = content
        ids.add(vector_id)
    if not vectors:
        raise ValueError("the pinned upstream tree contains no vectors")
    return vectors


def _read_local(path: Path) -> bytes:
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError(f"expected a regular file: {path.name}")
    with path.open("rb") as file:
        content = file.read(_MAX_FILE_BYTES + 1)
    if len(content) > _MAX_FILE_BYTES:
        raise ValueError(f"local file exceeds the refresh size limit: {path.name}")
    return content


def _render_provenance(
    original: bytes, args: _Args, source: str, vectors: dict[str, bytes]
) -> bytes:
    newline = "\r\n" if b"\r\n" in original else "\n"
    start = f"## Source{newline}{newline}"
    end = f"## Refresh{newline}"
    text = original.decode("utf-8")
    before, marker, body = text.partition(start)
    _, next_section, after = body.partition(end)
    if not marker or not next_section or text.count(start) != 1 or text.count(end) != 1:
        raise ValueError(
            "expected one Source section followed by Refresh in PROVENANCE.md"
        )
    rows = sorted(
        f"{hashlib.sha256(content).hexdigest()}  {name}\n".encode("ascii")
        for name, content in vectors.items()
    )
    digest = hashlib.sha256(b"".join(rows)).hexdigest()
    fields = newline.join(
        (
            f"- Tag: `{args.tag}`",
            f"- Commit: `{args.commit}`",
            f"- Path: `{source}`",
            f"- Files: {len(vectors)}",
            f"- Digest: `{digest}`",
            "",
            "",
        )
    )
    return (before + marker + fields + next_section + after).encode("utf-8")


def _make_patch(root: Path, args: _Args, deadline: float) -> bytes:
    if not _TAG.fullmatch(args.tag) or not _SHA.fullmatch(args.commit):
        raise ValueError("supply a release tag and its full lowercase commit SHA")
    if args.legacy_layout and not args.tag.startswith("v0.1."):
        raise ValueError(
            "the unversioned layout is only supported for legacy v0.1 tags"
        )
    source = _LEGACY if args.legacy_layout else _VERSIONED
    vectors = _read_upstream(args, source, deadline)
    local = root / _CORPUS
    provenance = _read_local(local / "PROVENANCE.md")
    rendered = _render_provenance(provenance, args, source, vectors)

    with tempfile.TemporaryDirectory(prefix="acs-hooks-refresh-") as directory:
        tmp = Path(directory)
        before = tmp / "before" / _CORPUS
        after = tmp / "after" / _CORPUS
        for copy in (before, after):
            (copy / "vectors").mkdir(parents=True)
        (before / "PROVENANCE.md").write_bytes(provenance)
        (after / "PROVENANCE.md").write_bytes(rendered)
        total_bytes = 0
        count = 0
        for path in (local / "vectors").iterdir():
            if _vector_id(path.name) is not None:
                content = _read_local(path)
                total_bytes += len(content)
                count += 1
                if count > _MAX_VECTORS or total_bytes > _MAX_CORPUS_BYTES:
                    raise ValueError(
                        "local vector corpus exceeds the refresh size limit"
                    )
                (before / "vectors" / path.name).write_bytes(content)
        for name, content in vectors.items():
            (after / "vectors" / name).write_bytes(content)
        return _git(
            tmp,
            deadline,
            "diff",
            "--no-index",
            "--binary",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--no-prefix",
            "--",
            "before",
            "after",
        )


def main(argv: list[str] | None = None) -> int:
    """Write an applicable Git patch to stdout or fail without changing the checkout."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "upstream", type=Path, help="trusted local Agent Hooks repository"
    )
    parser.add_argument("tag", help="upstream release tag")
    parser.add_argument(
        "commit", help="independently verified full upstream commit SHA"
    )
    parser.add_argument(
        "--legacy-layout",
        action="store_true",
        help="use conformance/vectors for a legacy v0.1 release",
    )
    args = parser.parse_args(argv, namespace=_Args())
    deadline = time.monotonic() + _GIT_BUDGET_SECONDS
    try:
        patch = _make_patch(Path(__file__).resolve().parents[1], args, deadline)
        if patch:
            sys.stdout.buffer.write(patch)
            sys.stdout.buffer.flush()
        else:
            print("The vendored corpus already matches the pin.", file=sys.stderr)
    except subprocess.TimeoutExpired:
        parser.exit(1, f"{parser.prog}: timed out preparing the vector refresh\n")
    except (OSError, ValueError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
