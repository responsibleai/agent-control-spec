# Copyright (c) Microsoft. All rights reserved.

"""Unit tests for release version consistency and changelog note extraction."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent


def _load_module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS_DIR / filename)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


check_versions = _load_module(
    "check_version_consistency", "check-version-consistency.py"
)
release_notes = _load_module("release_notes", "release-notes.py")


class CheckVersionConsistencyTests(unittest.TestCase):
    def test_dotnet_single_prerelease_labels_start_with_a_letter(self) -> None:
        # NuGet Gallery checks each bound independently. A single prerelease
        # label must start with a letter, even when the other bound is SemVer 2.
        lock = (check_versions.ROOT / check_versions.DOTNET_CSPROJ).with_name(
            "packages.lock.json"
        )
        dependencies = json.loads(lock.read_text(encoding="utf-8"))["dependencies"]
        for packages in dependencies.values():
            for name, package in packages.items():
                if package["type"] != "Direct":
                    continue
                for bound in package["requested"].strip("[]()").split(","):
                    _, _, label = bound.strip().partition("-")
                    if label and "." not in label:
                        self.assertRegex(label, r"^[a-zA-Z]", f"{name}: {bound}")

    def test_repo_versions_pass_all_and_track_checks(self) -> None:
        shared = check_versions.normalize(check_versions.read_versions()["Cargo.toml"])
        dotnet = check_versions.read_dotnet_version()
        self.assertEqual(check_versions.main([]), 0)
        self.assertEqual(
            check_versions.main(
                [
                    "--track",
                    "dotnet",
                    "--release-tag",
                    f"v-dotnet-{dotnet}",
                    "--expected-version",
                    dotnet,
                ]
            ),
            0,
        )
        self.assertEqual(
            check_versions.main(
                [
                    "--track",
                    "shared",
                    "--release-tag",
                    f"v{shared}",
                    "--expected-version",
                    shared,
                ]
            ),
            0,
        )

    def test_release_target_rejects_mismatched_tags_and_tracks(self) -> None:
        self.assertIsNotNone(
            check_versions.check_release_target(
                track="dotnet",
                shared_version="0.4.0-beta.2",
                dotnet_version="0.5.0-beta.1",
                release_tag="v0.5.0-beta.1",
            )
        )
        self.assertIsNotNone(
            check_versions.check_release_target(
                track="dotnet",
                shared_version="0.4.0-beta.2",
                dotnet_version="0.5.0-beta.1",
                release_tag="v-dotnet-0.4.0-beta.2",
            )
        )
        self.assertIsNotNone(
            check_versions.check_release_target(
                track="shared",
                shared_version="0.4.0-beta.2",
                dotnet_version="0.5.0-beta.1",
                release_tag="v-dotnet-0.4.0-beta.2",
            )
        )
        self.assertIsNotNone(
            check_versions.check_release_target(
                track="all",
                shared_version="0.4.0-beta.2",
                dotnet_version="0.5.0-beta.1",
                release_tag="v0.4.0-beta.2",
            )
        )
        self.assertIsNotNone(
            check_versions.check_release_target(
                track="all",
                shared_version="0.4.0-beta.2",
                dotnet_version="0.5.0-beta.1",
                expected_version="0.4.0-beta.2",
            )
        )
        self.assertIsNotNone(
            check_versions.check_release_target(
                track="dotnet",
                shared_version="0.4.0-beta.2",
                dotnet_version="0.5.0-beta.1",
                expected_version="0.4.0-beta.2",
            )
        )

    def test_read_dotnet_version_rejects_invalid_semver(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            csproj = root / check_versions.DOTNET_CSPROJ
            csproj.parent.mkdir(parents=True)
            csproj.write_text(
                "<Project><PropertyGroup>"
                "<Version>not-semver</Version>"
                "</PropertyGroup></Project>"
            )
            with self.assertRaises(AssertionError):
                check_versions.read_dotnet_version(root)


class ReleaseNotesTests(unittest.TestCase):
    def test_extracts_shared_and_dotnet_sections(self) -> None:
        changelog = (SCRIPTS_DIR.parent / "CHANGELOG.md").read_text(encoding="utf-8")
        dotnet_ver = check_versions.read_dotnet_version()
        shared_ver = check_versions.normalize(
            check_versions.read_versions()["Cargo.toml"]
        )
        dotnet_body = release_notes.section(changelog, f".NET SDK {dotnet_ver}")
        self.assertIsNotNone(dotnet_body)
        assert dotnet_body is not None
        self.assertIn("ResponsibleAI.AgentHooks", dotnet_body)
        self.assertNotIn("Control Flow Guard", dotnet_body)

        shared_body = release_notes.section(changelog, shared_ver)
        self.assertIsNotNone(shared_body)
        assert shared_body is not None
        self.assertIn("Control Flow Guard", shared_body)
        self.assertNotIn("v-dotnet-<version>", shared_body)

    def test_rejects_missing_or_empty_sections(self) -> None:
        sample = "# Changelog\n\n## Unreleased\n\n## .NET SDK 0.5.0-beta.1\n\n- Entry\n"
        self.assertEqual(release_notes.section(sample, "Unreleased"), "")
        self.assertIsNone(release_notes.section(sample, "0.9.9"))
        self.assertIsNone(release_notes.section(sample, "   "))


if __name__ == "__main__":
    unittest.main()
