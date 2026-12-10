// OverTheWire Bandit levels 0 -> 1 -> 2 -> 3 -> 4, solved in one Talon script.
// Each level's password unlocks the next; the chain runs with no shelling out.
let host = "bandit.labs.overthewire.org"
let port = 2220

// 0 -> 1: the password is a 32-char token at the end of `readme`.
let s0 = ssh_connect(host, "bandit0", "bandit0", port)
let p1 = ssh_exec(s0, "cat readme | grep -oE '[A-Za-z0-9]{32}' | head -c 32").stdout
ssh_close(s0)

// 1 -> 2: the password is in a file literally named `-`.
let s1 = ssh_connect(host, "bandit1", p1, port)
let p2 = ssh_exec(s1, "cat ./- | head -c 32").stdout
ssh_close(s1)

// 2 -> 3: the password is in a file named `--spaces in this filename--`
// (the `--` before the path stops cat treating the leading dashes as flags).
let s2 = ssh_connect(host, "bandit2", p2, port)
let p3 = ssh_exec(s2, "cat -- '--spaces in this filename--' | head -c 32").stdout
ssh_close(s2)

// 3 -> 4: the password is in a hidden file inside the `inhere` directory.
let s3 = ssh_connect(host, "bandit3", p3, port)
let p4 = ssh_exec(s3, "cat 'inhere/...Hiding-From-You' | head -c 32").stdout
ssh_close(s3)

print("bandit1 password: " + p1)
print("bandit2 password: " + p2)
print("bandit3 password: " + p3)
print("bandit4 password: " + p4)
