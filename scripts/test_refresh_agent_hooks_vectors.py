# Copyright (c) Microsoft. All rights reserved.

"""Exercise the refresh CLI and its patch against local Git fixtures."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_SCRIPT = Path(__file__).with_name("refresh-agent-hooks-vectors.py")
_TAG = "v-rust-0.8.0-test"
_CORPUS = Path("conformance", "agent-hooks")
_FIXTURE = {
    "AH-CTK-000.json": b'{\n  "id": "AH-CTK-000"\n}\n',
    "AH-CTK-001.json": b'{\n  "id": "AH-CTK-001"\n}\n',
}
_GIT_ENV = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}


class AgentHooksVectorRefreshTests(unittest.TestCase):
    """Verify corpus provenance without network or modifications before apply."""

    def setUp(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.upstream = root / "upstream"
        self.source = self.upstream / "conformance" / "0.1" / "vectors"
        self.source.mkdir(parents=True)
        self.acs = root / "acs"
        self.target = self.acs / _CORPUS / "vectors"
        self.target.mkdir(parents=True)
        self.provenance = self.target.parent / "PROVENANCE.md"
        self.provenance.write_bytes(
            b"# Vendored vectors\n\n## Source\n\nold\n\n## Refresh\n"
        )
        self.script = self.acs / "scripts" / _SCRIPT.name
        self.script.parent.mkdir()
        shutil.copyfile(_SCRIPT, self.script)
        shutil.copyfile(
            _SCRIPT.parents[1] / ".gitattributes", self.acs / ".gitattributes"
        )
        self._git("init", "--quiet", "--template=", repo=self.acs)
        self._git("config", "core.autocrlf", "true", repo=self.acs)
        self._git("init", "--quiet", "--template=")
        for name, content in _FIXTURE.items():
            (self.source / name).write_bytes(content)
        modern = self.upstream / "conformance" / "0.8" / "vectors"
        modern.mkdir(parents=True)
        (modern / "AH-CTK-999.json").write_bytes(
            b'{"id":"AH-CTK-999","introduced_in":"0.8"}\n'
        )
        self.commit = self._pin()

    def _git(self, *args: str, repo: Path | None = None) -> str:
        return subprocess.run(
            [
                "git",
                "-c",
                "core.autocrlf=false",
                "-C",
                str(self.upstream if repo is None else repo),
                *args,
            ],
            env=_GIT_ENV,
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        ).stdout.strip()

    def _pin(self) -> str:
        self._git("add", "-A", "--", "conformance")
        tree = self._git("write-tree")
        commit = self._git(
            "-c",
            "user.name=Conformance Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit-tree",
            tree,
            "-m",
            "Test corpus",
        )
        self._git("update-ref", f"refs/tags/{_TAG}", commit)
        return commit

    def _refresh(self, commit: str | None = None) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [
                sys.executable,
                str(self.script),
                str(self.upstream),
                _TAG,
                self.commit if commit is None else commit,
            ],
            env=_GIT_ENV,
            check=False,
            capture_output=True,
            timeout=40,
        )

    def test_patch_replaces_corpus_and_provenance_without_using_upstream_edits(
        self,
    ) -> None:
        original = self.provenance.read_bytes()
        stale = self.target / "AH-CTK-008.json"
        stale.write_bytes(b'{"id":"AH-CTK-008"}\n')
        (self.source / "AH-CTK-000.json").write_bytes(b"uncommitted upstream edit\n")
        with patch.dict(
            _GIT_ENV,
            {
                "GIT_CONFIG_COUNT": "1",
                "GIT_CONFIG_KEY_0": "diff.context",
                "GIT_CONFIG_VALUE_0": "0",
                "GIT_DIFF_OPTS": "--unified=0",
            },
        ):
            result = self._refresh()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(stale.is_file())
        self.assertEqual(self.provenance.read_bytes(), original)
        for args in (("--check",), ()):
            applied = subprocess.run(
                ["git", "apply", *args],
                cwd=self.acs,
                env=_GIT_ENV,
                input=result.stdout,
                capture_output=True,
                check=False,
                timeout=10,
            )
            self.assertEqual(applied.returncode, 0, applied.stderr)
        self.assertEqual(
            {p.name: p.read_bytes() for p in self.target.iterdir()}, _FIXTURE
        )
        self.assertEqual(
            self.provenance.read_text(encoding="utf-8"),
            (
                f"# Vendored vectors\n\n## Source\n\n- Tag: `{_TAG}`\n"
                f"- Commit: `{self.commit}`\n- Path: `conformance/0.1/vectors`\n- Files: 2\n"
                "- Digest: `50459ca3cd739ba4890f36cfd7228a841e0e7bc76d5fb9864e3686e57825f333`\n"
                "\n## Refresh\n"
            ),
        )
        repeated = self._refresh()
        self.assertEqual(repeated.returncode, 0, repeated.stderr)
        self.assertEqual(repeated.stdout, b"")

    def test_refuses_a_tag_that_does_not_match_the_pin(self) -> None:
        result = self._refresh("0" * 40)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"tag does not resolve to the pinned commit", result.stderr)

    def test_refuses_an_oversized_upstream_directory(self) -> None:
        for index in range(1400):
            (self.source / f"note-{index:04d}-{'x' * 60}.txt").write_bytes(b"note\n")
        result = self._refresh(self._pin())
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertIn(
            b"upstream vector directory exceeds the refresh size limit", result.stderr
        )

    def test_refuses_invalid_vectors_without_emitting_a_partial_patch(self) -> None:
        for content, diagnostic in (
            (
                b'{"id":"AH-CTK-001","introduced_in":"0.8"}\n',
                b"unexpected vector ID or wire version",
            ),
            (
                b'{"id":"AH-CTK-001","scenario":NaN}\n',
                b"invalid JSON in upstream vector",
            ),
        ):
            with self.subTest(diagnostic=diagnostic):
                (self.source / "AH-CTK-001.json").write_bytes(content)
                result = self._refresh(self._pin())
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(result.stdout, b"")
                self.assertIn(diagnostic + b": AH-CTK-001.json", result.stderr)


if __name__ == "__main__":
    unittest.main()
