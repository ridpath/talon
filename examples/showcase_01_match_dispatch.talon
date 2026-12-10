# Showcase: match with guards and a default case.
# Pattern-match a value, bind it in a guard, and fall through to `_`.

let action = "exploit"

match action
case "scan":
    print("[*] scanning target...")
case "exploit":
    print("[*] launching exploit")
case _:
    print("[*] unknown action:", action)
end

# Guards let a single arm bind the value and test a condition.
# Arms are tried top-to-bottom; the first match wins.
let status = 403

match status
case 200:
    print("[+] OK")
case code if code >= 500:
    print("[!] server error:", code)
case code if code >= 400:
    print("[-] client error:", code)
case _:
    print("[*] status:", status)
end
