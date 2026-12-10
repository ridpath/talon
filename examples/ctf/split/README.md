# split, solved in Talon

Challenge 2 of [ROP Emporium](https://ropemporium.com/), solved end to end by
[`solve.talon`](solve.talon): the script reads the binary, builds the payload
from the binary's own gadgets, starts the target, delivers it, and prints the
flag the target returns.

```text
$ talon run examples/ctf/split/solve.talon
ROPE{a_placeholder_32byte_flag!}
```

## Where the binary comes from

ROP Emporium, challenge 2. The original download is
`https://ropemporium.com/binary/split.zip`; it is vendored here so the example
runs offline. `flag.txt` is the placeholder file from that archive.

The binary is Linux x86-64, so the script runs on Linux or under WSL.

## What it demonstrates

- a chain built from the binary's own gadgets: `pop rdi; ret`, the
  `/bin/cat flag.txt` string that nothing calls, and `system@plt`;
- the leading `ret`: a function reached straight from an overflow enters with
  the stack one word off what the ABI expects, and glibc faults on its first
  aligned SSE store without it.
