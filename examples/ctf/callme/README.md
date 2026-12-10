# callme, solved in Talon

Challenge 3 of [ROP Emporium](https://ropemporium.com/), solved end to end by
[`solve.talon`](solve.talon): the script reads the binary, builds the payload
from the binary's own gadgets, starts the target, delivers it, and prints the
flag the target returns.

```text
$ talon run examples/ctf/callme/solve.talon
Thank you!
callme_one() called correctly
callme_two() called correctly
ROPE{a_placeholder_32byte_flag!}
```

## Where the binary comes from

ROP Emporium, challenge 3. The original download is
`https://ropemporium.com/binary/callme.zip`; it is vendored here so the example
runs offline, together with `libcallme.so` and the three data files the library
reads.

The binary is Linux x86-64, so the script runs on Linux or under WSL. The library
is loaded from the binary's own directory, which is why `process()` is given
`cwd:`.

## What it demonstrates

- three calls in order, each with three arguments, using `pop rdi; ret`,
  `pop rsi; pop r15; ret` and `pop rdx; ret`;
- reading the arguments the *library actually checks*
  (`0xdeadbeefdeadbeef`, `0xcafebabecafebabe`, `0xd00df00dd00df00d`) instead of
  the `(1, 2, 3)` an older release of the challenge wanted. A chain built for the
  old one prints "Incorrect parameters" here, which is how the difference was
  found;
- the padded `r15` the rsi gadget consumes, written as a named `filler` so the
  layout is visible rather than implied.
