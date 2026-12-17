# Vendored conformance vectors

The vectors under `vectors/` are the AGENT-HOOKS-0.1 Conformance Test
Kit corpus, vendored verbatim from agent-hooks `0.1.0-beta.2`
(https://github.com/responsibleai/agent-hooks). They are consumed by
`engine/tests/agent_hooks_conformance.rs`, which runs the full corpus
against this repository's reference host and is the source of the
conformance report in `conformance/agent-hooks/REPORT.md`.

These vectors test the native engine's Agent Hooks 0.1 wire contract.
The [Agent Hooks Rust SDK](../../engine/Cargo.toml) can change versions
without changing that contract. The [conformance report](REPORT.md) lists
the wire spec, resolved Rust SDK version, and vendored kit separately.

Source of the current copy:

- Tag: `v0.1.0-beta.2`
- Commit: `064173e31b02be4cdea1342dc16d739e451846bb`
- Files: 73 (`AH-CTK-001` through `AH-CTK-141`)
- Digest: `ace2c33cf5b0134ddd98200e19f1645b7745aa745f694186eaa8422d43a2eb8d`

The digest is computed from inside `vectors/` with:

```sh
LC_ALL=C sha256sum AH-CTK-*.json | LC_ALL=C sort | sha256sum
```

Refresh the corpus only when intentionally adopting a new snapshot of the
0.1 kit. Copy the `AH-CTK-*.json` files from the chosen upstream tag's
`conformance/0.1/vectors/` directory (`conformance/vectors/` for the tag
above). Update the source version, tag, commit, file count, and digest.
An SDK-only bump leaves this provenance unchanged. Re-run the conformance
suite when either the vectors or the SDK dependency change:

```sh
cargo test -p agent-control-spec --test agent_hooks_conformance
```

The suite verifies the file count and digest and rewrites `REPORT.md` using
the SDK version from `Cargo.lock`. Commit the regenerated report.
