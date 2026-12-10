# Unwired modules

Files in this directory are **not** part of the compiled crate. They are not
declared in `src/lib.rs` or `src/main.rs`, have no callers, and are retained
here only for reference while the features they sketch remain unimplemented.

| File | Lines | State |
|------|-------|-------|
| `dll_injector.rs` | 6 | Stub. `inject_dll` only prints a placeholder message. |
| `dotnet_scanner.rs` | 11 | Stub. Checks for the `BSJB` metadata header; does not compile as written (`fs::read` error type is not converted to `String`). |
| `ghidra_bridge.rs` | 20 | Stub. Shells out to a non-bundled `ghidra_bridge_cli`. |

To bring any of these back into the build, finish the implementation, move the
file back to `src/`, and add the corresponding `pub mod` declaration.
