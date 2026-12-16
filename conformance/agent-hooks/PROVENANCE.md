# Vendored conformance vectors

The vectors under `vectors/` are the AGENT-HOOKS-0.1 Conformance Test
Kit corpus, vendored from [Agent Hooks](https://github.com/responsibleai/agent-hooks)
with LF line endings. They are consumed by
`engine/tests/agent_hooks_conformance.rs`, which runs the full corpus
against this repository's reference host and is the source of the
conformance report in `conformance/agent-hooks/REPORT.md`.

These vectors test the native engine's Agent Hooks 0.1 wire contract.
The [Agent Hooks Rust SDK](../../engine/Cargo.toml) can change versions
without changing that contract. The [conformance report](REPORT.md) lists
the wire spec, resolved Rust SDK version, and vendored kit separately.

The digest is computed from inside `vectors/` with:

```sh
LC_ALL=C sha256sum AH-CTK-*.json | LC_ALL=C sort | sha256sum
```

## Source

- Tag: `v0.1.0-beta.2`
- Commit: `064173e31b02be4cdea1342dc16d739e451846bb`
- Path: `conformance/vectors`
- Files: 73
- Digest: `ace2c33cf5b0134ddd98200e19f1645b7745aa745f694186eaa8422d43a2eb8d`

## Refresh

Refresh the corpus only when intentionally adopting a new snapshot of the
0.1 kit. An SDK-only bump leaves this provenance unchanged.

From a clean ACS checkout, run the script with a trusted local Agent Hooks
clone, a release tag already present in that clone, and the full commit SHA
verified against the upstream release. It reads pinned Git objects, not local
upstream edits. The default source is `conformance/0.1/vectors`; use
`--legacy-layout` for `v0.1.*` releases with `conformance/vectors`.

```sh
python3 scripts/refresh-agent-hooks-vectors.py "$hooks_clone" "$tag" "$commit" > hooks-vectors.patch
```

If the command succeeds and the patch is non-empty, review it, then use
`git apply --check hooks-vectors.patch` and `git apply hooks-vectors.patch`.
The patch replaces the complete vector set (including removing stale vectors)
and updates the source fields together. It does not update the SDK dependency,
import 0.8 vectors, or bless a new pass/skip baseline.

Re-run conformance after changing either the vectors or the SDK dependency:

```sh
cargo test -p agent-control-spec --test agent_hooks_conformance
```

The suite verifies the file count and digest and rewrites `REPORT.md` using
the SDK version from `Cargo.lock`. If the pass/skip baseline changes, review
the changed outcomes before updating the test expectations. Commit the
regenerated report only after the suite passes.
