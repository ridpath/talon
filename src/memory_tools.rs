// Parameters here are used by the operating-system branch at the bottom of each
// function; on the other platform that branch is compiled out, so the binding
// looks unused. Saying so once is clearer than an underscore on every name.
#![allow(unused_variables)]
#[cfg(target_os = "linux")]
use std::fs::{self, File};
#[cfg(target_os = "linux")]
use std::io::Write;

use std::collections::HashSet;

pub fn read_process_memory(pid: u32, address: usize, size: usize) -> Result<Vec<u8>, String> {
    #[cfg(target_os = "linux")]
    {
        let mem_path = format!("/proc/{}/mem", pid);
        let mut file =
            File::open(&mem_path).map_err(|e| format!("Failed to open memory: {}", e))?;

        use std::os::unix::fs::FileExt;
        let mut buffer = vec![0u8; size];
        file.read_exact_at(&mut buffer, address as u64)
            .map_err(|e| format!("Failed to read memory: {}", e))?;

        Ok(buffer)
    }

    #[cfg(not(target_os = "linux"))]
    {
        Err("Memory reading not implemented for this platform".to_string())
    }
}

pub fn write_process_memory(pid: u32, address: usize, data: &[u8]) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let mem_path = format!("/proc/{}/mem", pid);
        let mut file = File::options()
            .write(true)
            .open(&mem_path)
            .map_err(|e| format!("Failed to open memory for writing: {}", e))?;

        use std::os::unix::fs::FileExt;
        file.write_all_at(data, address as u64)
            .map_err(|e| format!("Failed to write memory: {}", e))?;

        println!(
            "[MEM] Wrote {} bytes to PID {} at 0x{:x}",
            data.len(),
            pid,
            address
        );
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    {
        Err("Memory writing not implemented for this platform".to_string())
    }
}

pub fn pattern_scan(haystack: &[u8], pattern: &[u8]) -> Vec<usize> {
    let mut offsets = Vec::new();

    if pattern.is_empty() || haystack.len() < pattern.len() {
        return offsets;
    }

    for i in 0..=(haystack.len() - pattern.len()) {
        if &haystack[i..i + pattern.len()] == pattern {
            offsets.push(i);
        }
    }

    offsets
}

pub fn pattern_scan_wildcard(haystack: &[u8], pattern: &str) -> Vec<usize> {
    let parts: Vec<&str> = pattern.split_whitespace().collect();
    let mut pattern_bytes = Vec::new();
    let mut mask = Vec::new();

    for part in parts {
        if part == "??" {
            pattern_bytes.push(0);
            mask.push(false);
        } else if let Ok(byte) = u8::from_str_radix(part, 16) {
            pattern_bytes.push(byte);
            mask.push(true);
        }
    }

    let mut offsets = Vec::new();

    if pattern_bytes.is_empty() || haystack.len() < pattern_bytes.len() {
        return offsets;
    }

    'outer: for i in 0..=(haystack.len() - pattern_bytes.len()) {
        for (j, &masked) in mask.iter().enumerate() {
            if masked && haystack[i + j] != pattern_bytes[j] {
                continue 'outer;
            }
        }
        offsets.push(i);
    }

    offsets
}

pub fn dump_process_memory(pid: u32, output_path: &str) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let maps_path = format!("/proc/{}/maps", pid);
        let maps_content =
            fs::read_to_string(&maps_path).map_err(|e| format!("Failed to read maps: {}", e))?;

        let mut dump_file =
            File::create(output_path).map_err(|e| format!("Failed to create dump file: {}", e))?;

        for line in maps_content.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.is_empty() {
                continue;
            }

            let addr_range = parts[0];
            let range_parts: Vec<&str> = addr_range.split('-').collect();
            if range_parts.len() != 2 {
                continue;
            }

            if let (Ok(start), Ok(end)) = (
                usize::from_str_radix(range_parts[0], 16),
                usize::from_str_radix(range_parts[1], 16),
            ) {
                let size = end - start;
                if let Ok(data) = read_process_memory(pid, start, size) {
                    dump_file.write_all(&data).ok();
                }
            }
        }

        println!("[MEM] Dumped memory from PID {} to {}", pid, output_path);
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    {
        Err("Memory dumping not implemented for this platform".to_string())
    }
}

pub fn allocate_shellcode_memory(size: usize) -> Result<*mut u8, String> {
    #[cfg(unix)]
    {
        use std::ptr;

        unsafe {
            let addr = libc::mmap(
                ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );

            if addr == libc::MAP_FAILED {
                Err("Failed to allocate executable memory".to_string())
            } else {
                Ok(addr as *mut u8)
            }
        }
    }

    #[cfg(not(unix))]
    {
        Err("Memory allocation not implemented for this platform".to_string())
    }
}

pub fn execute_shellcode(shellcode: &[u8]) -> Result<(), String> {
    let mem_ptr = allocate_shellcode_memory(shellcode.len())?;

    unsafe {
        std::ptr::copy_nonoverlapping(shellcode.as_ptr(), mem_ptr, shellcode.len());

        let shellcode_fn: extern "C" fn() = std::mem::transmute(mem_ptr);
        shellcode_fn();
    }

    Ok(())
}

pub fn find_gadget_rop(binarydata: &[u8], gadgetpattern: &str) -> Vec<usize> {
    pattern_scan_wildcard(binarydata, gadgetpattern)
}

pub fn list_process_maps(pid: u32) -> Result<Vec<String>, String> {
    #[cfg(target_os = "linux")]
    {
        let maps_path = format!("/proc/{}/maps", pid);
        let content =
            fs::read_to_string(&maps_path).map_err(|e| format!("Failed to read maps: {}", e))?;

        Ok(content.lines().map(|s| s.to_string()).collect())
    }

    #[cfg(not(target_os = "linux"))]
    {
        Err("Maps listing not implemented for this platform".to_string())
    }
}

// ---------------------------------------------------------------------------
// A readable region of a process address space, parsed from /proc/<pid>/maps.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryRegion {
    pub start: usize,
    pub end: usize,
    pub perms: String,
    pub offset: u64,
    pub path: String,
}

impl MemoryRegion {
    pub fn len(&self) -> usize {
        self.end - self.start
    }

    pub fn is_readable(&self) -> bool {
        self.perms.contains('r')
    }

    pub fn is_writable(&self) -> bool {
        self.perms.contains('w')
    }

    pub fn is_executable(&self) -> bool {
        self.perms.contains('x')
    }
}

#[cfg(target_os = "linux")]
pub fn list_process_regions(pid: u32) -> Result<Vec<MemoryRegion>, String> {
    let maps_path = format!("/proc/{}/maps", pid);
    let content =
        fs::read_to_string(&maps_path).map_err(|e| format!("cannot read {}: {}", maps_path, e))?;

    let mut regions = Vec::new();
    for line in content.lines() {
        if let Some(region) = parse_maps_line(line) {
            regions.push(region);
        }
    }

    if regions.is_empty() {
        return Err(format!("no memory regions parsed from {}", maps_path));
    }
    Ok(regions)
}

#[cfg(not(target_os = "linux"))]
pub fn list_process_regions(pid: u32) -> Result<Vec<MemoryRegion>, String> {
    Err("process memory regions are not supported on this platform (Linux only)".to_string())
}

#[cfg(target_os = "linux")]
fn parse_maps_line(line: &str) -> Option<MemoryRegion> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 5 {
        return None;
    }

    let range: Vec<&str> = parts[0].split('-').collect();
    if range.len() != 2 {
        return None;
    }

    let start = usize::from_str_radix(range[0], 16).ok()?;
    let end = usize::from_str_radix(range[1], 16).ok()?;
    if end <= start {
        return None;
    }

    let perms = parts[1].to_string();
    let offset = u64::from_str_radix(parts[2], 16).ok()?;
    let path = if parts.len() >= 6 {
        parts[5..].join(" ")
    } else {
        String::new()
    };

    Some(MemoryRegion {
        start,
        end,
        perms,
        offset,
        path,
    })
}

// ---------------------------------------------------------------------------
// Value scan / narrow / pointer scan. Linux-only: they walk /proc/<pid>/maps
// and read through /proc/<pid>/mem. Only bytes actually read are reported;
// pages that cannot be read are skipped, never fabricated.
// ---------------------------------------------------------------------------

fn validate_size(size: usize) -> Result<(), String> {
    match size {
        1 | 2 | 4 | 8 => Ok(()),
        other => Err(format!(
            "unsupported value size {} (expected 1, 2, 4, or 8)",
            other
        )),
    }
}

fn bytes_to_value(bytes: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    let n = bytes.len().min(8);
    buf[..n].copy_from_slice(&bytes[..n]);
    u64::from_le_bytes(buf)
}

fn mask_for_size(size: usize) -> u64 {
    match size {
        1 => 0xFF,
        2 => 0xFFFF,
        4 => 0xFFFF_FFFF,
        8 => u64::MAX,
        _ => 0,
    }
}

fn sign_extend(value: u64, size: usize) -> i64 {
    let shift = 64 - size * 8;
    ((value << shift) as i64) >> shift
}

#[cfg(target_os = "linux")]
fn align_up(value: usize, alignment: usize) -> usize {
    if alignment <= 1 {
        value
    } else {
        ((value + alignment - 1) / alignment) * alignment
    }
}

/// Reads the address range `start..end` page by page. Returns a list of
/// contiguous readable runs as (base_address, bytes). Pages that fail to read
/// (guard pages, unmapped holes, kernel-only mappings) are skipped rather than
/// replaced with filler.
#[cfg(target_os = "linux")]
fn read_region_runs(pid: u32, start: usize, end: usize) -> Result<Vec<(usize, Vec<u8>)>, String> {
    use std::os::unix::fs::FileExt;

    const PAGE: usize = 4096;

    if end <= start {
        return Err(format!("invalid scan range [{:#x}, {:#x})", start, end));
    }

    let mem_path = format!("/proc/{}/mem", pid);
    let file = File::open(&mem_path).map_err(|e| format!("cannot open {}: {}", mem_path, e))?;

    let mut runs: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut buf = vec![0u8; PAGE];
    let mut addr = start;

    while addr < end {
        let want = (end - addr).min(PAGE);
        let n = match file.read_at(&mut buf[..want], addr as u64) {
            Ok(n) => n,
            Err(_) => 0,
        };

        if n == want {
            match runs.last_mut() {
                Some((base, data)) if *base + data.len() == addr => {
                    data.extend_from_slice(&buf[..n]);
                }
                _ => {
                    runs.push((addr, buf[..n].to_vec()));
                }
            }
            addr += n;
        } else {
            // Short or failed read: move to the next page boundary and start a
            // fresh run, so an unreadable page is simply absent from the result.
            addr = align_up(addr + 1, PAGE);
        }
    }

    Ok(runs)
}

/// Reads a single little-endian value of `size` bytes from a process address.
/// Delegates to `read_process_memory`, so on non-Linux it returns that honest
/// error rather than a value.
pub fn read_value(pid: u32, address: usize, size: usize) -> Result<u64, String> {
    validate_size(size)?;
    let bytes = read_process_memory(pid, address, size)?;
    Ok(bytes_to_value(&bytes))
}

/// Reads the same little-endian value from each of `addresses`.
pub fn read_values(pid: u32, addresses: &[usize], size: usize) -> Result<Vec<u64>, String> {
    validate_size(size)?;
    addresses
        .iter()
        .map(|&address| read_value(pid, address, size))
        .collect()
}

/// Scans the address range `start..end` for every occurrence of `value` stored
/// as a little-endian integer of `size` bytes (1, 2, 4, or 8). Returns the
/// addresses where the exact byte pattern matched.
#[cfg(target_os = "linux")]
pub fn value_scan_in(
    pid: u32,
    value: u64,
    size: usize,
    start: usize,
    end: usize,
) -> Result<Vec<usize>, String> {
    validate_size(size)?;
    if end <= start {
        return Err(format!("invalid scan range [{:#x}, {:#x})", start, end));
    }

    let pat = value.to_le_bytes();
    let mut results = Vec::new();
    for (base, data) in read_region_runs(pid, start, end)? {
        if data.len() < size {
            continue;
        }
        for i in 0..=(data.len() - size) {
            if &data[i..i + size] == &pat[..size] {
                results.push(base + i);
            }
        }
    }
    Ok(results)
}

#[cfg(not(target_os = "linux"))]
pub fn value_scan_in(
    pid: u32,
    value: u64,
    size: usize,
    start: usize,
    end: usize,
) -> Result<Vec<usize>, String> {
    Err("value scanning is not supported on this platform (Linux only)".to_string())
}

/// Scans every readable region of the process for `value` of `size` bytes.
#[cfg(target_os = "linux")]
pub fn value_scan(pid: u32, value: u64, size: usize) -> Result<Vec<usize>, String> {
    validate_size(size)?;
    let regions = list_process_regions(pid)?;
    let mut results = Vec::new();
    for region in &regions {
        if !region.is_readable() {
            continue;
        }
        results.extend(value_scan_in(pid, value, size, region.start, region.end)?);
    }
    Ok(results)
}

#[cfg(not(target_os = "linux"))]
pub fn value_scan(pid: u32, value: u64, size: usize) -> Result<Vec<usize>, String> {
    Err("value scanning is not supported on this platform (Linux only)".to_string())
}

/// How a narrowed scan compares the current value at each address against the
/// value that was there when the previous scan ran.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NarrowKind {
    Changed,
    Unchanged,
    Increased,
    Decreased,
}

/// Re-reads each of `addresses` and keeps the ones whose current value, compared
/// against the corresponding entry in `previous`, matches `kind`. `signed` picks
/// whether Increased/Decreased compare the values as signed or unsigned
/// integers. `previous` must have one entry per address, in the same order.
pub fn narrow_scan(
    pid: u32,
    addresses: &[usize],
    previous: &[u64],
    size: usize,
    signed: bool,
    kind: NarrowKind,
) -> Result<Vec<usize>, String> {
    validate_size(size)?;
    if addresses.len() != previous.len() {
        return Err(format!(
            "narrow_scan: {} addresses but {} previous values",
            addresses.len(),
            previous.len()
        ));
    }

    let mut kept = Vec::new();
    for (&address, &prev) in addresses.iter().zip(previous.iter()) {
        let current = bytes_to_value(&read_process_memory(pid, address, size)?);
        let matches = if signed {
            let cur = sign_extend(current, size);
            let old = sign_extend(prev, size);
            match kind {
                NarrowKind::Changed => cur != old,
                NarrowKind::Unchanged => cur == old,
                NarrowKind::Increased => cur > old,
                NarrowKind::Decreased => cur < old,
            }
        } else {
            let cur = current;
            let old = prev & mask_for_size(size);
            match kind {
                NarrowKind::Changed => cur != old,
                NarrowKind::Unchanged => cur == old,
                NarrowKind::Increased => cur > old,
                NarrowKind::Decreased => cur < old,
            }
        };

        if matches {
            kept.push(address);
        }
    }
    Ok(kept)
}

/// Finds addresses in `start..end` whose value (a `size`-byte pointer) equals
/// `target + offset` for some offset in `0..=max_offset`. Candidates are checked
/// on `alignment`-byte boundaries (`0` means every byte). Returns (address,
/// offset) pairs.
#[cfg(target_os = "linux")]
pub fn find_pointers_to_in(
    pid: u32,
    target: usize,
    size: usize,
    max_offset: usize,
    alignment: usize,
    start: usize,
    end: usize,
) -> Result<Vec<(usize, usize)>, String> {
    validate_size(size)?;
    if end <= start {
        return Err(format!("invalid scan range [{:#x}, {:#x})", start, end));
    }

    let align = if alignment == 0 { 1 } else { alignment };
    let mut results = Vec::new();

    for (base, data) in read_region_runs(pid, start, end)? {
        if data.len() < size {
            continue;
        }
        let run_end = base + data.len();
        let mut addr = align_up(base, align);
        while addr + size <= run_end {
            let idx = addr - base;
            let raw = bytes_to_value(&data[idx..idx + size]) as usize;
            for offset in 0..=max_offset {
                if let Some(needle) = target.checked_add(offset) {
                    if raw == needle {
                        results.push((addr, offset));
                        break;
                    }
                }
            }
            addr += align;
        }
    }

    Ok(results)
}

#[cfg(not(target_os = "linux"))]
pub fn find_pointers_to_in(
    pid: u32,
    target: usize,
    size: usize,
    max_offset: usize,
    alignment: usize,
    start: usize,
    end: usize,
) -> Result<Vec<(usize, usize)>, String> {
    Err("pointer scanning is not supported on this platform (Linux only)".to_string())
}

/// Same as `find_pointers_to_in`, over every readable region of the process.
#[cfg(target_os = "linux")]
pub fn find_pointers_to(
    pid: u32,
    target: usize,
    size: usize,
    max_offset: usize,
    alignment: usize,
) -> Result<Vec<(usize, usize)>, String> {
    validate_size(size)?;
    let regions = list_process_regions(pid)?;
    let mut results = Vec::new();
    for region in &regions {
        if !region.is_readable() {
            continue;
        }
        results.extend(find_pointers_to_in(
            pid,
            target,
            size,
            max_offset,
            alignment,
            region.start,
            region.end,
        )?);
    }
    Ok(results)
}

#[cfg(not(target_os = "linux"))]
pub fn find_pointers_to(
    pid: u32,
    target: usize,
    size: usize,
    max_offset: usize,
    alignment: usize,
) -> Result<Vec<(usize, usize)>, String> {
    Err("pointer scanning is not supported on this platform (Linux only)".to_string())
}

/// A pointer chain: `addresses[0]` holds a pointer to `addresses[1]` plus
/// `offsets[0]`, and so on, until `addresses[last]` is the target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PointerChain {
    pub addresses: Vec<usize>,
    pub offsets: Vec<usize>,
}

/// Builds pointer chains up to `depth` levels deep that lead to `target`. A
/// chain of depth 1 is a single address whose value equals `target + offset`.
/// Depth 2 additionally finds addresses whose value points at a depth-1 address,
/// and so on. Each hop uses the given `max_offset` and `alignment`.
#[cfg(target_os = "linux")]
pub fn pointer_scan(
    pid: u32,
    target: usize,
    depth: usize,
    size: usize,
    max_offset: usize,
    alignment: usize,
) -> Result<Vec<PointerChain>, String> {
    validate_size(size)?;
    if depth == 0 {
        return Err("pointer_scan depth must be at least 1".to_string());
    }

    let level0 = find_pointers_to(pid, target, size, max_offset, alignment)?;
    let mut chains: Vec<PointerChain> = level0
        .into_iter()
        .map(|(address, offset)| PointerChain {
            addresses: vec![address, target],
            offsets: vec![offset],
        })
        .collect();

    for _ in 1..depth {
        let mut next_chains = Vec::new();
        for chain in &chains {
            let top = chain.addresses[0];
            let found = find_pointers_to(pid, top, size, max_offset, alignment)?;
            for (address, offset) in found {
                let mut extended = chain.clone();
                extended.addresses.insert(0, address);
                extended.offsets.insert(0, offset);
                next_chains.push(extended);
            }
        }
        if next_chains.is_empty() {
            break;
        }
        chains = next_chains;
    }

    Ok(chains)
}

#[cfg(not(target_os = "linux"))]
pub fn pointer_scan(
    pid: u32,
    target: usize,
    depth: usize,
    size: usize,
    max_offset: usize,
    alignment: usize,
) -> Result<Vec<PointerChain>, String> {
    Err("pointer scanning is not supported on this platform (Linux only)".to_string())
}

// ---------------------------------------------------------------------------
// Array-of-bytes scanning. The pattern parser is platform independent; only the
// process variant needs /proc, so it is Linux-only.
// ---------------------------------------------------------------------------

/// Parses an AOB pattern into (bytes, mask). Each token is a two-digit hex byte
/// or a `??`/`?` wildcard. Tokens are separated by whitespace, or the whole
/// pattern may be written compact without whitespace, in which case it is split
/// into two-character groups. Returns an error naming the offending token.
pub fn parse_aob_pattern(pattern: &str) -> Result<(Vec<u8>, Vec<bool>), String> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return Err("AOB pattern is empty".to_string());
    }

    let tokens: Vec<&str> = if trimmed.chars().any(char::is_whitespace) {
        trimmed.split_whitespace().collect()
    } else {
        if trimmed.len() % 2 != 0 {
            return Err(format!(
                "AOB pattern '{}' has odd length without whitespace",
                trimmed
            ));
        }
        trimmed
            .as_bytes()
            .chunks(2)
            .map(|pair| std::str::from_utf8(pair).expect("ascii-only chunks"))
            .collect()
    };

    let mut bytes = Vec::with_capacity(tokens.len());
    let mut mask = Vec::with_capacity(tokens.len());

    for token in tokens {
        if token == "??" || token == "?" {
            bytes.push(0);
            mask.push(false);
        } else if token.len() == 2 && token.chars().all(|c| c.is_ascii_hexdigit()) {
            let byte = u8::from_str_radix(token, 16)
                .map_err(|e| format!("invalid AOB byte '{}': {}", token, e))?;
            bytes.push(byte);
            mask.push(true);
        } else {
            return Err(format!(
                "invalid AOB token '{}' (expected a two-digit hex byte or ??)",
                token
            ));
        }
    }

    Ok((bytes, mask))
}

fn scan_with_mask(haystack: &[u8], pattern: &[u8], mask: &[bool]) -> Vec<usize> {
    let mut offsets = Vec::new();
    if pattern.is_empty() || haystack.len() < pattern.len() {
        return offsets;
    }

    'outer: for i in 0..=(haystack.len() - pattern.len()) {
        for (j, &masked) in mask.iter().enumerate() {
            if masked && haystack[i + j] != pattern[j] {
                continue 'outer;
            }
        }
        offsets.push(i);
    }
    offsets
}

/// Scans a byte slice for an AOB pattern and returns every matching offset.
pub fn aob_scan(haystack: &[u8], pattern: &str) -> Result<Vec<usize>, String> {
    let (bytes, mask) = parse_aob_pattern(pattern)?;
    Ok(scan_with_mask(haystack, &bytes, &mask))
}

/// Reads a file from disk and scans it for an AOB pattern.
pub fn aob_scan_file(path: &str, pattern: &str) -> Result<Vec<usize>, String> {
    let data = std::fs::read(path).map_err(|e| format!("cannot read '{}': {}", path, e))?;
    aob_scan(&data, pattern)
}

/// Scans a process's readable memory for an AOB pattern, returning absolute
/// addresses (not offsets).
#[cfg(target_os = "linux")]
pub fn aob_scan_process(pid: u32, pattern: &str) -> Result<Vec<usize>, String> {
    let (bytes, mask) = parse_aob_pattern(pattern)?;
    let regions = list_process_regions(pid)?;
    let mut results = Vec::new();
    for region in &regions {
        if !region.is_readable() {
            continue;
        }
        for (base, data) in read_region_runs(pid, region.start, region.end)? {
            for offset in scan_with_mask(&data, &bytes, &mask) {
                results.push(base + offset);
            }
        }
    }
    Ok(results)
}

#[cfg(not(target_os = "linux"))]
pub fn aob_scan_process(pid: u32, pattern: &str) -> Result<Vec<usize>, String> {
    Err("AOB scanning a process is not supported on this platform (Linux only)".to_string())
}

// ---------------------------------------------------------------------------
// Structure dissection: define a struct from (name, offset, size) fields and
// read or write its fields either in a byte buffer or at a process address.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StructField {
    pub name: String,
    pub offset: usize,
    pub size: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StructDef {
    fields: Vec<StructField>,
}

impl StructDef {
    /// Builds a struct definition from (name, offset, size) triples. Field sizes
    /// must be 1, 2, 4, or 8 bytes and names must be non-empty and unique.
    pub fn new(fields: Vec<(String, usize, usize)>) -> Result<StructDef, String> {
        let mut seen = HashSet::new();
        let mut parsed = Vec::with_capacity(fields.len());
        for (name, offset, size) in fields {
            if name.trim().is_empty() {
                return Err("struct field name cannot be empty".to_string());
            }
            if !seen.insert(name.clone()) {
                return Err(format!("duplicate struct field '{}'", name));
            }
            validate_size(size).map_err(|e| format!("field '{}': {}", name, e))?;
            parsed.push(StructField { name, offset, size });
        }
        parsed.sort_by_key(|field| field.offset);
        Ok(StructDef { fields: parsed })
    }

    pub fn fields(&self) -> &[StructField] {
        &self.fields
    }

    pub fn field(&self, name: &str) -> Option<&StructField> {
        self.fields.iter().find(|field| field.name == name)
    }

    /// Total size of the struct: one past the end of the last field, or 0 for
    /// an empty struct.
    pub fn size(&self) -> usize {
        self.fields
            .iter()
            .map(|field| field.offset + field.size)
            .max()
            .unwrap_or(0)
    }

    /// Reads a field from a byte buffer at `base`, interpreting its bytes as a
    /// little-endian integer.
    pub fn read_field(&self, buffer: &[u8], base: usize, name: &str) -> Result<u64, String> {
        let field = self
            .field(name)
            .ok_or_else(|| format!("struct has no field '{}'", name))?;
        let start = base + field.offset;
        let end = start + field.size;
        if end > buffer.len() {
            return Err(format!(
                "field '{}' at {:#x}..{:#x} exceeds buffer length {}",
                name,
                start,
                end,
                buffer.len()
            ));
        }
        Ok(bytes_to_value(&buffer[start..end]))
    }

    /// Writes the low `size` bytes of `value` (little-endian) into a field in a
    /// byte buffer at `base`.
    pub fn write_field(
        &self,
        buffer: &mut [u8],
        base: usize,
        name: &str,
        value: u64,
    ) -> Result<(), String> {
        let field = self
            .field(name)
            .ok_or_else(|| format!("struct has no field '{}'", name))?;
        let start = base + field.offset;
        let end = start + field.size;
        if end > buffer.len() {
            return Err(format!(
                "field '{}' at {:#x}..{:#x} exceeds buffer length {}",
                name,
                start,
                end,
                buffer.len()
            ));
        }
        let bytes = value.to_le_bytes();
        buffer[start..end].copy_from_slice(&bytes[..field.size]);
        Ok(())
    }

    /// Reads a field from a process at `base + field.offset`. Delegates to
    /// `read_process_memory`, so on non-Linux it returns that honest error.
    pub fn read_field_at(&self, pid: u32, base: usize, name: &str) -> Result<u64, String> {
        let field = self
            .field(name)
            .ok_or_else(|| format!("struct has no field '{}'", name))?;
        let bytes = read_process_memory(pid, base + field.offset, field.size)?;
        Ok(bytes_to_value(&bytes))
    }

    /// Writes the low `size` bytes of `value` (little-endian) into a field of a
    /// process at `base + field.offset`.
    pub fn write_field_at(
        &self,
        pid: u32,
        base: usize,
        name: &str,
        value: u64,
    ) -> Result<(), String> {
        let field = self
            .field(name)
            .ok_or_else(|| format!("struct has no field '{}'", name))?;
        let bytes = value.to_le_bytes();
        write_process_memory(pid, base + field.offset, &bytes[..field.size])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_spaced_and_compact_patterns_the_same() {
        let spaced = parse_aob_pattern("48 8B ?? ?? 90").unwrap();
        let compact = parse_aob_pattern("488B????90").unwrap();
        assert_eq!(spaced, compact);
        assert_eq!(spaced.0, vec![0x48, 0x8B, 0x00, 0x00, 0x90]);
        assert_eq!(spaced.1, vec![true, true, false, false, true]);
    }

    #[test]
    fn accepts_single_question_mark_as_wildcard() {
        let (bytes, mask) = parse_aob_pattern("48 ? 90").unwrap();
        assert_eq!(bytes, vec![0x48, 0x00, 0x90]);
        assert_eq!(mask, vec![true, false, true]);
    }

    #[test]
    fn rejects_malformed_patterns() {
        assert!(parse_aob_pattern("").is_err());
        assert!(parse_aob_pattern("   ").is_err());
        assert!(parse_aob_pattern("48 8G").is_err());
        assert!(parse_aob_pattern("48 GG 90").is_err());
        assert!(parse_aob_pattern("ABC").is_err()); // odd length, no whitespace
    }

    #[test]
    fn aob_scan_matches_with_wildcards() {
        let haystack = [
            0x48, 0x8B, 0x01, 0x02, 0x90, // match at 0
            0xAA, // filler
            0x48, 0x8B, 0x03, 0x04, 0x90, // match at 6
        ];
        let found = aob_scan(&haystack, "48 8B ?? ?? 90").unwrap();
        assert_eq!(found, vec![0, 6]);
    }

    #[test]
    fn aob_scan_returns_empty_on_no_match() {
        let haystack = [0x00, 0x01, 0x02, 0x03];
        assert_eq!(aob_scan(&haystack, "DE AD").unwrap(), Vec::<usize>::new());
    }

    #[test]
    fn aob_scan_requires_enough_haystack() {
        let haystack = [0x48, 0x8B];
        assert_eq!(
            aob_scan(&haystack, "48 8B 90").unwrap(),
            Vec::<usize>::new()
        );
    }

    #[test]
    fn struct_reads_and_writes_fields_in_a_buffer() {
        let def = StructDef::new(vec![
            ("id".to_string(), 0, 4),
            ("flag".to_string(), 4, 1),
            ("ptr".to_string(), 8, 8),
        ])
        .unwrap();

        assert_eq!(def.size(), 16);
        assert_eq!(def.field("flag").unwrap().offset, 4);

        let mut buffer = vec![0u8; 16];
        def.write_field(&mut buffer, 0, "id", 0x12345678).unwrap();
        def.write_field(&mut buffer, 0, "flag", 0xAB).unwrap();
        def.write_field(&mut buffer, 0, "ptr", 0xDEADBEEF_12345678)
            .unwrap();

        assert_eq!(def.read_field(&buffer, 0, "id").unwrap(), 0x12345678);
        assert_eq!(def.read_field(&buffer, 0, "flag").unwrap(), 0xAB);
        assert_eq!(
            def.read_field(&buffer, 0, "ptr").unwrap(),
            0xDEADBEEF_12345678
        );
    }

    #[test]
    fn struct_read_uses_an_explicit_base() {
        let def = StructDef::new(vec![("word".to_string(), 0, 4)]).unwrap();
        let buffer = [0x00, 0x00, 0x34, 0x12, 0x00, 0x00];
        assert_eq!(def.read_field(&buffer, 2, "word").unwrap(), 0x1234);
    }

    #[test]
    fn struct_rejects_bad_definitions() {
        assert!(StructDef::new(vec![("a".to_string(), 0, 3)]).is_err());
        assert!(StructDef::new(vec![("x".to_string(), 0, 4), ("x".to_string(), 4, 4),]).is_err());
        assert!(StructDef::new(vec![(" ".to_string(), 0, 4)]).is_err());
    }

    #[test]
    fn struct_reports_missing_and_out_of_bounds_fields() {
        let def = StructDef::new(vec![("word".to_string(), 0, 4)]).unwrap();
        let buffer = [0u8; 4];

        assert!(def.read_field(&buffer, 0, "nope").is_err());
        assert!(def.read_field(&buffer, 1, "word").is_err()); // 1..5 exceeds 4
        assert!(def.write_field(&mut buffer.clone(), 0, "nope", 0).is_err());
    }

    #[test]
    fn value_helpers_round_trip_sizes() {
        assert_eq!(bytes_to_value(&[0x78, 0x56, 0x34, 0x12]), 0x12345678);
        assert_eq!(sign_extend(0x0000_00FF, 1), -1);
        assert_eq!(sign_extend(0x0000_007F, 1), 127);
        assert_eq!(sign_extend(0x0000_FFFF, 2), -1);
        assert_eq!(mask_for_size(1), 0xFF);
        assert_eq!(mask_for_size(8), u64::MAX);
        assert!(validate_size(3).is_err());
        assert!(validate_size(8).is_ok());
    }
}
