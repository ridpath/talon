# Talon Examples

Runnable `.talon` scripts that show the language end to end: binary analysis,
payload building, and delivery, in one file.

## Run an example

```bash
cargo build --release
./target/release/talon run examples/01_buffer_overflow_rop.talon
```

Drop into the REPL (`talon repl`) and type `help` for a guided tour of the
builtins.

## Examples

### Basics

- `tutorial_01_basics.talon` — language fundamentals: values, lists, maps, control flow.
- `tutorial_03_web_exploitation.talon` — web/network basics.
- `tutorial_04_ctf_toolkit.talon` — the CTF helper surface.
- `00_demo_without_binary.talon` — the object model and builtins without a target.
- `beginner_ctf_template.talon` — a starting scaffold for a pwn challenge.

### Core exploitation

- `01_basic_overflow.talon` / `01_buffer_overflow_rop.talon` — buffer overflow and a ROP chain.
- `02_format_string_attack.talon` — format-string arbitrary write and GOT overwrite.
- `02_rop_libc_attack.talon` — ret2libc from a leaked address.
- `03_automated_synthesis.talon` — the `suggest` synthesis workflow.
- `04_symbolic_execution.talon` — constraint solving and input generation.
- `05_heap_exploitation.talon` — heap grooming and tcache techniques.
- `06_ctf_automation.talon` — download, analyze, exploit, and submit a challenge.

### CTF techniques

- `ctf_ret2libc_pwn.talon`, `ctf_format_string_leak_write.talon`,
  `ctf_heap_tcache_poison.talon`, `ctf_one_gadget_pwn.talon`,
  `ctf_blind_rop.talon`, `ctf_multi_stage_pwn.talon`,
  `ctf_shellcode_encoder.talon`, `ctf_kernel_exploit.talon`,
  `ctf_quick_exploitation.talon`.

### Showcases

- `showcase_01_match_dispatch.talon` through `showcase_05_offset_through_tooling.talon` — one idea each: match dispatch, leak/classify, destructuring, function defaults, offsets through tooling.
- `rop_dsl_showcase.talon` — the ROP DSL.
- `new_ctf_functions_showcase.talon` — newer builtins.
- `advanced_fmtstr_showcase.talon`, `advanced_rop_exploitation.talon`, `advanced_shellcode_showcase.talon`.
- `exploit_chain_buffer_overflow.talon`, `exploit_chain_format_string.talon`, `exploit_chain_heap_uaf.talon`, `exploit_chain_with_recovery.talon`.
- `ultimate_exploit_combo.talon` — a combined workflow.
- `natural_language_examples.talon` — the `talon nl` path.

### Solved challenges

- `ctf/` — ROP Emporium solves (ret2win, split, callme, write4, badchars, pivot), each with the binary and the script.
- `otw/` — OverTheWire bandit and narnia solves.
- `srop/` — a kernel sigreturn proof.

## Learning path

1. `tutorial_01_basics.talon`, then `00_demo_without_binary.talon`.
2. `01_buffer_overflow_rop.talon` and `02_format_string_attack.talon` against a local target.
3. `ctf/ret2win/solve.talon` — a real challenge solved by a script and nothing else.
4. The `showcase_*.talon` files for one language feature each.

## Notes

- Always test against a local binary first; run `checksec` before picking a technique.
- These examples are for authorized testing and CTF practice only.
