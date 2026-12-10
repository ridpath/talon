# Showcase: elif chains.
# Classify a leaked pointer with a readable if / elif / else ladder.

let leak = 0x7ffff7a52290

if leak < 0x10000
    print("[-] not a real leak (too small)")
elif leak < 0x400000
    print("[*] small value:", hex(leak))
elif leak > 0x7f0000000000
    print("[+] looks like a libc or stack pointer:", hex(leak))
else
    print("[*] heap or PIE pointer:", hex(leak))
end
