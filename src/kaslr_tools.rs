//! Kernel Address Space Layout Randomization (KASLR) base-address leak.
//!
//! The running kernel's base address is read from procfs and sysfs. A value is
//! returned only when the kernel actually exposes one. When addresses are
//! hidden by `kptr_restrict`, or the files are missing, an error is returned
//! instead of guessing. No fabricated address is ever produced.

#[cfg(target_os = "linux")]
use std::fs::File;
#[cfg(target_os = "linux")]
use std::io::Read;

/// Message returned when the kernel hides its addresses.
#[cfg(target_os = "linux")]
const UNREADABLE: &str =
    "kernel addresses are not readable (kptr_restrict or missing /proc/kallsyms)";

/// Return the running kernel's base address, if it is readable.
///
/// Sources are tried in order:
///
/// 1. `/proc/kallsyms` -- the first non-zero symbol address (`_text` on
/// x86_64).
/// 2. `/proc/modules` -- the first module's load address. This is a module
/// base, not the kernel text base, and is used only as a fallback.
/// 3. `/sys/kernel/notes` -- the kernel's ELF note section. On stock kernels
/// this holds the build ID and (on Xen hosts) compatibility notes, not a
/// base address, so it normally yields nothing.
///
/// A zero address (printed by the kernel when `kptr_restrict` hides values) is
/// treated as "not readable", never as a real base.
pub fn kaslr_leak() -> Result<u64, String> {
    #[cfg(target_os = "linux")]
    {
        if let Some(base) = leak_from_kallsyms() {
            return Ok(base);
        }
        if let Some(base) = leak_from_modules() {
            return Ok(base);
        }
        if let Some(base) = leak_from_notes() {
            return Ok(base);
        }
        Err(UNREADABLE.to_string())
    }

    #[cfg(not(target_os = "linux"))]
    {
        Err("kernel base address is only available on Linux".to_string())
    }
}

/// Read a whole text file, or None if it is missing or unreadable.
#[cfg(target_os = "linux")]
fn read_to_string(path: &str) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut text = String::new();
    file.read_to_string(&mut text).ok()?;
    Some(text)
}

/// Parse a hex address, tolerating a leading `0x`.
#[cfg(target_os = "linux")]
fn parse_hex_u64(s: &str) -> Option<u64> {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()
}

/// First non-zero address from `/proc/kallsyms`.
///
/// `/proc/kallsyms` lists one `address type symbol` per line. Addresses that
/// are zero are either hidden by `kptr_restrict` or are absolute (non-address)
/// symbols such as `fixed_percpu_data`, so they are skipped. The first real
/// address is the kernel text base (`_text` on x86_64).
#[cfg(target_os = "linux")]
fn leak_from_kallsyms() -> Option<u64> {
    let text = read_to_string("/proc/kallsyms")?;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(addr_str) = parts.next() else { continue };
        let Some(addr) = parse_hex_u64(addr_str) else { continue };
        if addr != 0 {
            return Some(addr);
        }
    }
    None
}

/// First module base address from `/proc/modules`.
///
/// Each line is `name size refcount deps state address`, so the address is the
/// last field. A zero address means `kptr_restrict` is hiding it.
#[cfg(target_os = "linux")]
fn leak_from_modules() -> Option<u64> {
    let text = read_to_string("/proc/modules")?;
    let line = text.lines().next()?;
    let base_str = line.split_whitespace().last()?;
    let base = parse_hex_u64(base_str)?;
    if base != 0 {
        return Some(base);
    }
    None
}

/// Round a length up to the next 4-byte boundary (ELF note alignment).
#[cfg(target_os = "linux")]
fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Read a little-endian u32 at `at`, or None if out of bounds.
#[cfg(target_os = "linux")]
fn read_u32(data: &[u8], at: usize) -> Option<u32> {
    let b = data.get(at..at + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Walk `/sys/kernel/notes` looking for a note that carries a base address.
///
/// `/sys/kernel/notes` is the running kernel's ELF `.notes` section. On Linux
/// it contains the `NT_GNU_BUILD_ID` note (a 20-byte SHA-1 hash of the image,
/// which is not an address) and, on Xen hosts, Xen compatibility notes. No
/// standard Linux note encodes the kernel base, so a stock kernel yields
/// nothing here and the caller falls through to the honest error.
#[cfg(target_os = "linux")]
fn leak_from_notes() -> Option<u64> {
    let data = std::fs::read("/sys/kernel/notes").ok()?;
    let mut off = 0usize;

    while off + 12 <= data.len() {
        let namesz = read_u32(&data, off)? as usize;
        let descsz = read_u32(&data, off + 4)? as usize;
        let note_type = read_u32(&data, off + 8)?;

        let name = data.get(off + 12..off + 12 + namesz)?;
        let desc_start = off + 12 + align4(namesz);
        let desc = data.get(desc_start..desc_start + descsz)?;

        // NT_GNU_BUILD_ID (type 3) is a hash, and the Xen notes are
        // compatibility data; neither is a base address, so none is returned
        // from them. A non-standard note that did encode a base address would
        // be handled here.
        let _ = (note_type, name, desc);

        let next = desc_start + align4(descsz);
        if next <= off {
            // Malformed note; stop rather than loop forever.
            return None;
        }
        off = next;
    }

    None
}

#[cfg(test)]
mod tests {
    use super::kaslr_leak;

    #[test]
    fn kaslr_leak_returns_result_without_panicking() {
        match kaslr_leak() {
            Ok(base) => {
                // A real leak is always non-zero; a zero address means the
                // values were hidden, which is reported as an error instead.
                assert_ne!(base, 0);
            }
            Err(_) => {
                // Unprivileged or non-Linux: a clean error is expected and
                // must not panic.
            }
        }
    }
}
