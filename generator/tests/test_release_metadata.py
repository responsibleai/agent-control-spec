# Copyright (c) Microsoft. All rights reserved.

"""Release metadata gates include the separate, unpublished generator."""

import importlib.util
import json
import re
from pathlib import Path

import pytest


def checker():
    path = Path(__file__).resolve().parents[2] / "scripts/check-version-consistency.py"
    spec = importlib.util.spec_from_file_location("version_consistency", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def copied_metadata(tmp_path):
    module = checker()
    for key in module.read_versions():
        relative = key.split(" (", 1)[0]
        destination = tmp_path / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes((module.ROOT / relative).read_bytes())
    for relative in (
        "Cargo.lock",
        "sdk/python/Cargo.lock",
        module.DOTNET_CSPROJ,
        *module.MATURIN_PIN_FILES,
        *module.SETUPTOOLS_PIN_FILES,
    ):
        destination = tmp_path / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes((module.ROOT / relative).read_bytes())
    module.ROOT = tmp_path
    return module


def test_generator_is_part_of_version_consistency_check():
    module = checker()
    assert "generator/pyproject.toml" in module.read_versions()
    assert module.main() == 0


@pytest.mark.parametrize(
    "version,expected",
    [
        ("0.4.0b1", "agent-control-spec>=0.4.0b1,<0.5"),
        ("0.4.1", "agent-control-spec>=0.4.1,<0.5"),
        ("0.5.0a1", "agent-control-spec>=0.5.0a1,<0.6"),
        ("1.2.0", "agent-control-spec>=1.2.0,<2"),
    ],
)
def test_polling_requirement_is_derived_from_the_core_version(version, expected):
    assert checker().sdk_requirement(version) == expected


def replace_once(path, old, new):
    text = path.read_text(encoding="utf-8")
    assert text.count(old) == 1, f"{old!r} must occur exactly once in {path.name}"
    path.write_text(text.replace(old, new), encoding="utf-8")


def test_polling_requirement_cannot_name_an_older_core(tmp_path):
    module = copied_metadata(tmp_path)
    core = module.read_versions()["sdk/python/pyproject.toml"]
    replace_once(
        tmp_path / "sdk/remote-policy/python/pyproject.toml",
        module.sdk_requirement(core),
        "agent-control-spec>=0.0.1,<0.5",
    )
    with pytest.raises(AssertionError, match="polling package must require"):
        module.read_versions()


def test_core_version_bump_must_move_the_polling_requirement(tmp_path):
    module = copied_metadata(tmp_path)
    core = module.read_versions()["sdk/python/pyproject.toml"]
    replace_once(
        tmp_path / "sdk/python/pyproject.toml",
        f'version = "{core}"',
        f'version = "{core}.post9"',
    )
    with pytest.raises(AssertionError, match="polling package must require"):
        module.read_versions()


def test_generator_raises_clear_error_when_core_lacks_agent_hooks_spec():
    import subprocess
    import sys

    probe = """
import agent_control_spec as core

delattr(core, "AGENT_HOOKS_SPEC")
try:
    import agent_control_spec_generator.validation
except ImportError as exc:
    msg = str(exc)
    assert "AGENT_HOOKS_SPEC" in msg and "0.5.0" in msg, msg
    raise SystemExit(0)
raise AssertionError("generator must raise ImportError when AGENT_HOOKS_SPEC is missing")
"""
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-c", probe],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr


def test_setuptools_pin_drift_is_rejected(tmp_path, capsys):
    module = copied_metadata(tmp_path)
    path = tmp_path / ".github/requirements/setuptools.txt"
    text, count = re.subn(
        r"^setuptools==[\w.]+",
        "setuptools==0.0.1",
        path.read_text(encoding="utf-8"),
        flags=re.MULTILINE,
    )
    assert count == 1
    path.write_text(text, encoding="utf-8")
    assert module.main() == 1
    diagnostic = capsys.readouterr().out
    assert "setuptools pins disagree" in diagnostic
    assert ".github/requirements/setuptools.txt: 0.0.1" in diagnostic


def test_generator_version_drift_is_rejected(tmp_path):
    module = copied_metadata(tmp_path)
    path = tmp_path / "generator/pyproject.toml"
    source = path.read_text(encoding="utf-8")
    version = module.read_versions()["generator/pyproject.toml"]
    path.write_text(
        source.replace(f'version = "{version}"', 'version = "9.9.9"'), encoding="utf-8"
    )
    assert module.main() == 1


def test_floor_cannot_admit_sdk_without_authoring(tmp_path):
    module = copied_metadata(tmp_path)
    core = module.read_versions()["sdk/python/pyproject.toml"]
    expected_floor = module.sdk_requirement(core)
    path = tmp_path / "generator/pyproject.toml"
    source = path.read_text(encoding="utf-8")
    assert expected_floor in source
    path.write_text(
        source.replace(expected_floor, "agent-control-spec>=0.4.0a3,<0.5", 1),
        encoding="utf-8",
    )
    with pytest.raises(AssertionError, match="generator package must require"):
        module.read_versions()


@pytest.mark.parametrize(
    "relative,crate",
    [
        ("Cargo.lock", "agent-control-spec"),
        ("Cargo.lock", "agent-control-spec-ffi"),
        ("Cargo.lock", "agent-control-spec-node"),
        ("sdk/python/Cargo.lock", "agent-control-spec"),
        ("sdk/python/Cargo.lock", "agent-control-spec-py"),
    ],
)
def test_stale_local_crate_is_rejected(tmp_path, capsys, relative, crate):
    module = copied_metadata(tmp_path)
    version = module.read_versions()["Cargo.toml"]
    replace_once(
        tmp_path / relative,
        f'name = "{crate}"\nversion = "{version}"',
        f'name = "{crate}"\nversion = "0.0.1"',
    )
    assert module.main() == 1
    assert f"{relative} ({crate}): 0.0.1" in capsys.readouterr().out


def test_registry_crate_neither_conflicts_with_nor_replaces_local_crate(tmp_path):
    module = copied_metadata(tmp_path)
    path = tmp_path / "Cargo.lock"
    source = 'source = "registry+https://github.com/rust-lang/crates.io-index"'
    with path.open("a", encoding="utf-8") as lock:
        lock.write(
            f'\n[[package]]\nname = "agent-control-spec"\nversion = "0.0.1"\n{source}\n'
        )
    assert module.main() == 0
    version = module.read_versions()["Cargo.toml"]
    local = f'name = "agent-control-spec"\nversion = "{version}"'
    replace_once(path, local, f"{local}\n{source}")
    assert module.main() == 1


@pytest.mark.parametrize("root_package", [False, True])
def test_node_lock_version_drift_is_rejected(tmp_path, capsys, root_package):
    module = copied_metadata(tmp_path)
    path = tmp_path / "sdk/node/package-lock.json"
    lock = json.loads(path.read_text(encoding="utf-8"))
    entry = lock["packages"][""] if root_package else lock
    entry["version"] = "0.0.1"
    path.write_text(json.dumps(lock), encoding="utf-8")
    key = "sdk/node/package-lock.json"
    if root_package:
        key += " (root package)"
    assert checker().read_versions(root=tmp_path)[key] == "0.0.1"
    assert module.main() == 1
    assert "sdk/node/package-lock.json" in capsys.readouterr().out


@pytest.mark.parametrize("relative", ["Cargo.lock", "sdk/python/Cargo.lock"])
def test_regorus_cannot_drift_between_lockfiles(tmp_path, capsys, relative):
    module = copied_metadata(tmp_path)
    path = tmp_path / relative
    source, count = re.subn(
        r'(\[\[package\]\]\nname = "regorus"\nversion = ")[^"]+',
        r"\g<1>0.12.99",
        path.read_text(encoding="utf-8"),
    )
    assert count == 1
    path.write_text(source, encoding="utf-8")
    assert module.main() == 1
    diagnostic = capsys.readouterr().out
    assert "Regorus versions disagree" in diagnostic
    assert "Cargo.lock:" in diagnostic
    assert "sdk/python/Cargo.lock:" in diagnostic


def test_missing_surface_is_one_line_not_a_traceback(tmp_path, capsys):
    module = copied_metadata(tmp_path)
    (tmp_path / ".github/requirements/maturin.txt").unlink()
    assert module.main() == 1
    assert (
        "missing version surface: .github/requirements/maturin.txt"
        in capsys.readouterr().out
    )
