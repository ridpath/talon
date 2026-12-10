# write4, solved in Talon

Challenge 4 of [ROP Emporium](https://ropemporium.com/), solved end to end by
[`solve.talon`](solve.talon): the script reads the binary, writes a path into its
own memory, calls `print_file` with it, and prints the flag the target returns.

```text
$ talon run examples/ctf/write4/solve.talon
Thank you!
ROPE{a_placeholder_32byte_flag!}
```

## Where the binary comes from

ROP Emporium, challenge 4. The original download is
`https://ropemporium.com/binary/write4.zip`; it is vendored here so the example
runs offline, together with `libwrite4.so`.

The binary is Linux x86-64, so the script runs on Linux or under WSL.

## What it demonstrates

- writing a string into the binary's own memory, because `print_file(path)` needs
  a path and the binary contains none: `mov qword ptr [r14], r15; ret` stores
  eight bytes per step;
- taking the writable address from `elf.bss()` rather than a guessed constant;
- turning `"flag.txt"` into two little-endian words with `ord()` and `<<`, which
  is what a script has to do when it cannot simply put a string in the payload.
