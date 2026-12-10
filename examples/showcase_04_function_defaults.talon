# Showcase: default parameters, named arguments, and typed null.

define function target(host, port = 31337, proto = "tcp")
    print("[*] connecting to", host, "port", port, "over", proto)
end

target("pwn.ctf")              # port and proto take their defaults
target("pwn.ctf", 1337)        # positional override of port
target("pwn.ctf", proto: "udp")  # named arg; port stays at its default

# A typed null is an explicit "no value yet" slot.
let session: null = null
print("[*] session initialized:", session)
