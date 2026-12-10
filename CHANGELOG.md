# Changelog

Changes are grouped by what a script or a user sees. Every behaviour change is
also listed with its reason in `docs/COMPAT_CONTRACT.md`.

## 0.2.0

### New: an intent-level exploit block

```talon
exploit "./vuln_binary":
    goal: shell
    leak: puts
    libc: local "./libc.so.6"
    offset: 264
end
```

The block reads the target, prints its context (arch, bits, endianness, NX, PIE,
canary, RELRO), prefers a function whose own code calls `system`, otherwise
builds a chain, and puts a `ret` in front of a function jump so the stack is
aligned when the function starts. When a fact is missing it prints which one and
leaves the payload unbuilt. The plan is left in the variable `exploit`.

### New: `pwn()` runs the plan

`pwn(target, offset: N, libc: ..., base: ..., dry_run: 1)` builds the same plan,
starts the process, sends the payload and returns the connection. `shell(p)` and
`get_shell(p)` take over the terminal for it. `shell("command")` keeps its
previous meaning.

### New: a debugger session

`debug_attach(process_or_pid)` keeps a live `gdb` (Linux) or `cdb` (Windows)
session, and `debug_read_reg`, `debug_registers`, `debug_read_mem` and
`breakpoint(session, address)` ask that process directly. `TALON_GDB` and
`TALON_CDB` name an exact debugger build.

### New: libc identity

`libc.identify(leak, symbol)` and `libc_identify(leak, symbol)` ask libc.rip
which build produced a leak and return it with `base` set. A candidate whose
base does not land on a page boundary is rejected, so a wrong build cannot be
returned as the answer.

### New: objects follow their base

Assigning `elf.address` or `libc.address` rebuilds `symbols`, `sym`, `plt`,
`got`, `strings` and `one_gadgets` from the stored offsets. `elf.bss()`,
`elf.search(...)`, `elf.build_id` and `libc.build_id` are new.

### New: `-e` and `-c`

`talon -e 'cyclic(16)'` runs code from the command line. A lone value is
printed; a lone `print(...)` is printed once.

### New: a session that outlives one script

`talon::interpreter::Session` keeps variables, functions and connections between
runs, which is what the REPL now uses, so a variable defined on line 1 is there
on line 5.

### New: `--safe` and `--dry-run`

`--safe` refuses every `exec`/`shell`. `--dry-run` reports what would run and
runs nothing. An allowed command is named on stderr before it starts.

### Fixed

- `libc_search` posted the wrong request body and could not read the reply, so
  every lookup failed with `400 Bad Request`.
- A blocking HTTP call inside a script aborted the process: the client builds a
  runtime and tokio refuses to drop one inside another. Such calls now run on a
  thread of their own.
- A command the parser accepted but the interpreter did not implement printed a
  note and carried on, so part of a script silently did nothing. It is an error
  now.
- `talon run` on a failing script panicked with `Interpretation failed`. It
  prints `file, line N: reason` and exits 1.
- A script starting with a byte-order mark was a syntax error at 1:1, which is
  what Notepad and PowerShell's UTF-8 writer produce.
- `null == null` and `x == null` were type-mismatch errors.
- `.gitignore` matched `src/debugger_session.rs` and had hidden two modules that
  `src/lib.rs` declares, so a fresh clone could not build.

### Changed

- `shell(x)` with a connection drives that session; with a string it runs the
  command as before.
- `recv(conn, n)` returns up to `n` bytes; `recvn` is the exact read.

## 0.1.0

The first tagged state of the tree. See `docs/COMPAT_CONTRACT.md` for the full
list of corrections to literals, parsers, mocks and binary analysis that landed
before this entry.
