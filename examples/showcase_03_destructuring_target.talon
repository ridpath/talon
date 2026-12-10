# Showcase: destructuring a "host:port" string in one line.
# No split() + indexing boilerplate.

let [host, port] = "10.10.14.7:31337"
print("[*] target host:", host)
print("[*] target port:", port)

# The parenthesised form works too, so older scripts keep running.
let (user, pass) = "admin:hunter2"
print("[*] creds:", user, "/", pass)
