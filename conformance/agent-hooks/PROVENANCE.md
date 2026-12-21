# Vendored conformance vectors

The vectors under `0.8/vectors/` are the Agent Hooks 0.8 Conformance Test
Kit corpus. They are vendored verbatim from
https://github.com/responsibleai/agent-hooks (`conformance/0.8/vectors/`).
`engine/tests/agent_hooks_conformance/` runs the whole corpus through the
published `agent-hooks-sdk` 0.8 emitter that `ActivatedPolicy::register_hooks`
binds this engine to. That run produces
[`conformance/agent-hooks/REPORT.md`](REPORT.md).

The harness modules in `engine/tests/agent_hooks_conformance/` (`assert`,
`declaration`, `harness`, `runner`, `scripts` and `vector`) are ported from
the same upstream commit's `sdk/rust/conformance/src/`. That crate is
`publish = false`, so it cannot be a dependency. The port changes only module
wiring, workspace fixture loading, and `futures_util::BoxFuture` (replaced with
a std `Pin<Box<dyn Future>>`). No expectation was changed.

The upstream repository is MIT-licensed ("Copyright (c) Microsoft
Corporation."), the same license and organisation as this repository.
Ported source files keep their upstream copyright headers.

Source of the current copy:

- Tag: `v-rust-0.8.0-beta.1`
- Commit: `79aa6d9b474e07bd828f5f99933e250b4f3ec3f2`
- Files: 117 (`AH-CTK-001` through `AH-CTK-189`, 0.8 numbering, not contiguous)
- Digest: `15f5a9a30ad97f035f1b79a12a9c9bb7966bc8e7992fd019fc829b41263b36b5`
- License: MIT (upstream `LICENSE`)

The commit is the one the published `agent-hooks-sdk` `0.8.0-beta.1` crate
was packaged from (its `.cargo_vcs_info.json` records the same SHA).

To compute the digest, run this from inside `0.8/vectors/`:

```sh
LC_ALL=C sha256sum AH-CTK-*.json | LC_ALL=C sort | sha256sum
```

Refresh the corpus only when you intend to adopt a new 0.8 kit snapshot.
Follow these steps:

1. Copy the `AH-CTK-*.json` files from the chosen upstream commit's
   `conformance/0.8/vectors/` directory.
2. Re-port any changed harness modules from that commit's
   `sdk/rust/conformance/src/`.
3. Update the tag, commit, file count and digest above.
4. Re-run the suite:

```sh
cargo test -p agent-control-spec --test agent_hooks_conformance
```

Run the suite from the repository checkout: the published crate does not
include the workspace fixtures. The suite verifies the file count and digest.
It rewrites `REPORT.md` using the SDK version from `Cargo.lock`. Commit the
regenerated report.

The Agent Hooks 0.1 corpus and its CTK reference-host harness were removed
when the Rust engine's public hook host API became 0.8-only. The Python and
Node bindings still speak the 0.1 wire contract internally until upstream
ships 0.8 runtimes for those languages. No vendored hook vectors cover them;
`tests/conformance/` covers them instead.
