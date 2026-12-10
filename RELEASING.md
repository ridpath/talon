# Releasing

Everything that is checked before a tag, and who or what checks it.

Two of these are automated and are the ones that matter most: `scripts/verify.ps1`
for one machine, and the CI workflow for the platforms. The rest are steps a
person takes, and each says what "done" looks like so the list is not a ritual.

## 1. The local gate

```powershell
powershell -ExecutionPolicy Bypass -File scripts\verify.ps1
```

It must print `GATE PASSED`. It runs:

| Step | What it proves |
|------|----------------|
| repository completeness | every file under `src/`, `tests/` and `benches/` is tracked by git |
| check all targets | the library, the binary, every test and every benchmark build |
| check all features | every optional feature builds, or is skipped with the reason it cannot |
| clippy library and tests | no lint error |
| test suite | every test passes, including the golden suite |
| benchmarks build | the benchmark binaries compile |
| fuzz targets | each in-scope fuzz target compiles |

`--all-features` is skipped on a machine without the C toolchains that
`llvm-sys`, `keystone-engine` and `yara-sys` need. A skip is recorded with its
reason; it is never counted as a pass.

## 2. The platforms

The gate above ran on one operating system. The crate has failed to compile on
Linux before while every Windows check passed, so both must be run:

- **Linux** (verified under WSL): `cargo test` on the pinned toolchain, including
  the tests that only run there: `exploit_run_test`, `gdb_session_test`,
  `ctf_example_test`. They need `cc` and `gdb`; each says "not run" and returns
  when the tool is absent, which is why a reading of the log matters, not only
  the exit code.
- **Windows**: `cargo test` on the pinned toolchain.

## 3. The toolchain

`rust-toolchain.toml` pins 1.92. Rust 1.93 hits an internal compiler error on
this crate while resolving names, on older commits too, so the pin is not
cosmetic. Moving it forward means proving the build with the new version on
Windows and Linux first.

## 4. The examples

```powershell
talon run examples\ctf\ret2win\solve.talon
```

On Linux or WSL this must print the flag the target returns. The golden test
names every shipped script that does not parse; that list must not grow, and it
should shrink.

## 5. Dependencies, secrets and unsafe

Run by hand; none is in the gate yet.

| Check | Command | Done looks like |
|-------|---------|-----------------|
| advisories | `cargo audit` | no advisory, or one recorded here with a reason |
| licences, bans, sources | `cargo deny check` | passes with the repo's `deny.toml` |
| secrets | `detect-secrets scan` against `.secrets.baseline` | no new finding |
| unused dependencies | `cargo machete` | every remaining dependency is used, or justified |
| unsafe surface | `cargo geiger` | the count is recorded in the release notes |

Record the numbers in the release notes. A number nobody wrote down cannot be
compared with the last release.

## 6. Version and changelog

- `Cargo.toml` `version`, `CHANGELOG.md` and `talon --version` agree. The banner
  reads the version from the crate, so only the first two can drift.
- `CHANGELOG.md` has an entry for the release, with a "Breaking changes" section
  when there is one. Every deliberate behaviour change is in
  `docs/COMPAT_CONTRACT.md` with its reason.

## 7. Documentation

- `README.md`, `BUILTIN_FUNCTIONS_REFERENCE.md` and `docs/*` describe the code as
  it is. Nothing describes a feature that reports "not implemented".
- No decorative marks: `Select-String -Pattern "[\u2190-\u21FF\u2300-\u23FF\u25A0-\u27BF\u2B00-\u2BFF\uFE0F]" -Path src\*.rs, docs\*.md, examples\**\*.talon`
  returns nothing.
- The quickstart runs on a cold checkout.

## 8. The tag

- Nothing is pushed and no branch is merged without the owner's word.
- The release branch is the main branch; finished feature branches are merged
  into it only when the owner says so, and the branches are kept.
- The tag is semantic: `v0.2.0` for this tree.

## 9. After the tag

Two things are worth doing while the release is fresh:

- run the examples on a machine that has never built the project;
- read one error message from a script with a mistake in it, as a new user
  would, and check it says where and why.
