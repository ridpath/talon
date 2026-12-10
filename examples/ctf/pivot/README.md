# pivot, solved in Talon

Challenge 6 of [ROP Emporium](https://ropemporium.com/), solved end to end by
[`solve.talon`](solve.talon): the script reads the binary and its library,
takes the address the target prints, pivots the stack into that buffer, works
out the library's function address at run time, and prints the flag the target
returns.

```text
$ talon run examples/ctf/pivot/solve.talon
Thank you!
ROPE{a_placeholder_32byte_flag!}
```

## Where the binary comes from

ROP Emporium, challenge 6. The original download is
`https://ropemporium.com/binary/pivot.zip`; it is vendored here so the example
runs offline, together with `libpivot.so` and the placeholder `flag.txt`.

The binary is Linux x86-64, so the script runs on Linux or under WSL. It loads
`libpivot.so` relative to the current directory, which is why `process()` is
given `cwd:`. A binary unpacked from the archive has no execute bit;
`chmod +x pivot` if the script reports that it cannot start it.

## What it demonstrates

- the pivot: `main()` hands `pwnme()` a foothold buffer and the program prints
  its address. `pop rax; ret` puts that address in `rax` and
  `xchg rsp, rax; ret` makes it the stack, so the chain read into the foothold
  is what runs;
- an address that only exists at run time: `ret2win()` lives in `libpivot.so`,
  which is loaded at a different base on every run, so no address can be written
  into the script. The chain calls `foothold_function@plt` once to make the
  loader fill in its GOT entry, reads that entry back with
  `mov rax, qword ptr [rax]; ret`, adds the fixed distance to `ret2win()`
  (`0xa81 - 0x96a`, taken from the library's symbols) with `add rax, rbp; ret`,
  and jumps with `call rax`;
- the two rounds: the first smash only resolves the GOT entry and returns to
  `main`, which starts the program again with a fresh foothold; the second
  smash ends in `ret2win()`;
- reading the leak: the printed address is taken with `recvline` and turned from
  hex text into a number with `int(strip(...))`;
- every stage is sent without a newline and at exactly the size the target
  reads, so a stray byte cannot be picked up by the next read, and the bare
  `ret` before `call rax` keeps the stack 16-byte aligned for the library's own
  calls.
