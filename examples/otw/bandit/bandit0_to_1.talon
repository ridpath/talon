// OverTheWire Bandit level 0 -> 1, solved in Talon.
//
// The password for the next level lives in a file named "readme" in the
// home directory. The whole challenge is: connect, cat the file, read the
// password out of the result. No shelling out, no Python, no pwntools.
let ssh = ssh_connect("bandit.labs.overthewire.org", "bandit0", "bandit0", 2220)
let r = ssh_exec(ssh, "cat readme")
print(r.stdout)
ssh_close(ssh)
