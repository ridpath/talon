# badchars, solved in Talon

Challenge 5 of [ROP Emporium](https://ropemporium.com/), solved end to end by
[`solve.talon`](solve.talon): the script reads the binary, writes an encoded
`"flag.txt"` into the target's own memory, decodes it there, calls `print_file`
with it, and prints the flag the target returns.

```text
$ talon run examples/ctf/badchars/solve.talon
Thank you!
ROPE{a_placeholder_32byte_flag!}
```

## Where the binary comes from

ROP Emporium, challenge 5. The original download is
`https://ropemporium.com/binary/badchars.zip`; it is vendored here so the example
runs offline, together with `libbadchars.so` and the placeholder `flag.txt`.

The binary is Linux x86-64, so the script runs on Linux or under WSL. It loads
`libbadchars.so` and opens `flag.txt` relative to the current directory, which is
why `process()` is given `cwd:`. A binary unpacked from the archive has no
execute bit; `chmod +x badchars` if the script reports that it cannot start it.

## What it demonstrates

- the filter: `pwnme()` lives in `libbadchars.so` and blanks four bytes of
  everything it reads, `'x'`, `'g'`, `'a'` and `'.'`, by overwriting each with
  `0xeb`. `"flag.txt"` contains three of them, so it cannot be written as it
  stands;
- the encoding: every byte of the path has the key `32` added, which is written
  into `.bss` as one 64-bit word with `mov qword ptr [r13], r12; ret`, then
  decoded in place one byte at a time with `sub byte ptr [r15], r14b; ret`;
- checking the bytes instead of trusting them: the chain from offset 40 onwards
  contains none of the four filtered bytes, and `0x9498944e87818c86` with 32
  subtracted from each byte is `flag.txt`;
- `r14` holds the key for the whole decode, so only `r15` has to be reset for
  each of the eight bytes, and the writable address comes from `elf.bss()`.

The first 40 bytes are `cyclic()` filler: they fill the buffer up to the saved
return address and are never used as data, so the letters in them that the
filter replaces do not matter.
