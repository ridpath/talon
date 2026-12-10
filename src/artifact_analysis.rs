//! Offline static analyzers for binary artifacts.
//!
//! Every analyzer in this module reads a byte slice and returns either a real
//! result parsed from that data or an `Err` naming exactly what could not be
//! parsed. There are no subprocess calls, no network access, and no fabricated
//! fallback values: a format this code cannot read is reported, not guessed.
//!
//! Supported artifacts:
//! - Go build information (toolchain version, module path, dependencies, build
//!   settings) embedded in a Go executable.
//! - `cargo-auditable` dependency data embedded in a Rust executable.
//! - SQLite schema (tables, columns, indexes, triggers) read from the
//!   `sqlite_master` b-tree.
//! - WebAssembly modules (validation, section listing, import/export decoding,
//!   and a WAT text skeleton).
//! - EVM bytecode function dispatch (Solidity-style `PUSH4 .. EQ .. JUMPI`
//!   selectors and their jump offsets).
//! - .NET PE metadata (assembly references, type definitions, method
//!   definitions, and P/Invoke native dependencies).

use std::io::Read;

use flate2::read::ZlibDecoder;
use goblin::Object;

/// The result type used throughout this module: a value or a plain message.
pub type Result<T> = std::result::Result<T, String>;

// ---------------------------------------------------------------------------
// Small reading helpers.
// ---------------------------------------------------------------------------

fn range<'a>(data: &'a [u8], start: usize, len: usize, what: &str) -> Result<&'a [u8]> {
    let end = start
        .checked_add(len)
        .ok_or_else(|| format!("length overflow while reading {}", what))?;
    if end > data.len() {
        return Err(format!(
            "unexpected end of data reading {} (needed {} bytes at offset {})",
            what, len, start
        ));
    }
    Ok(&data[start..end])
}

fn u16le(data: &[u8], pos: usize) -> Result<u16> {
    let b = range(data, pos, 2, "u16")?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn u32le(data: &[u8], pos: usize) -> Result<u32> {
    let b = range(data, pos, 4, "u32")?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn u16be(data: &[u8], pos: usize) -> Result<u16> {
    let b = range(data, pos, 2, "u16")?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

fn u32be(data: &[u8], pos: usize) -> Result<u32> {
    let b = range(data, pos, 4, "u32")?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn u64le(data: &[u8], pos: usize) -> Result<u64> {
    let b = range(data, pos, 8, "u64")?;
    Ok(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

/// Unsigned LEB128 (also used for Go's `binary.Uvarint`).
fn read_uleb128(data: &[u8], pos: &mut usize, max_bytes: usize) -> Result<u64> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    for _ in 0..max_bytes {
        let b = *data
            .get(*pos)
            .ok_or_else(|| "unexpected end of data reading LEB128".to_string())?;
        *pos += 1;
        if shift < 64 {
            result |= u64::from(b & 0x7f) << shift;
        }
        if b & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err("LEB128 value too long".to_string())
}

fn find_subslice(haystack: &[u8], start: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() || start > haystack.len() {
        return None;
    }
    haystack[start..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| start + p)
}

// ---------------------------------------------------------------------------
// Go build information.
// ---------------------------------------------------------------------------

/// Module information for one module referenced by a Go build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoModule {
    pub path: String,
    pub version: String,
    pub sum: String,
    pub replace: Option<Box<GoModule>>,
}

/// A single `-X=Y` build setting recorded in the binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoBuildSetting {
    pub key: String,
    pub value: String,
}

/// Build information extracted from a Go executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoBuildInfo {
    /// The Go toolchain version, e.g. `go1.21.5`.
    pub go_version: String,
    /// The compiler from the `-compiler` build setting (`gc` or `gccgo`),
    /// empty when the build information does not record it.
    pub compiler: String,
    /// The module path of the main package, when built in module mode.
    pub module_path: String,
    /// The main module, when the build recorded it.
    pub main_module: Option<GoModule>,
    /// All dependency modules, direct and indirect.
    pub deps: Vec<GoModule>,
    /// All build settings (`CGO_ENABLED`, `GOOS`, `-buildmode`, and so on).
    pub settings: Vec<GoBuildSetting>,
}

const GO_BUILD_MAGIC: &[u8] = b"\xff Go buildinf:";
const GO_HEADER_SIZE: usize = 32;

/// Extracts Go build information from the bytes of a Go executable.
///
/// Supports both the modern inline-string format (Go 1.18 and later) and the
/// older pointer format (before 1.18, which requires an ELF or PE image so the
/// embedded virtual addresses can be mapped back to file offsets).
pub fn go_build_info(data: &[u8]) -> Result<GoBuildInfo> {
    let va_map = build_va_map(data);
    let mut search_from = 0usize;
    let mut last_err: Option<String> = None;
    while let Some(idx) = find_subslice(data, search_from, GO_BUILD_MAGIC) {
        match parse_go_blob(data, idx, va_map.as_deref()) {
            Ok(info) => return Ok(info),
            Err(e) => last_err = Some(e),
        }
        search_from = idx + 1;
    }
    match last_err {
        Some(e) => Err(format!(
            "Go build information magic was found but could not be parsed: {}",
            e
        )),
        None => {
            Err("no Go build information found (magic '\\xff Go buildinf:' is absent)".to_string())
        }
    }
}

/// A list of (virtual address, file offset, file size) mappings used to turn
/// pre-1.18 Go build-info pointers back into file offsets.
type VaMap = Vec<(u64, u64, u64)>;

fn build_va_map(data: &[u8]) -> Option<VaMap> {
    match Object::parse(data) {
        Ok(Object::Elf(elf)) => Some(
            elf.program_headers
                .iter()
                .filter(|p| p.p_type == goblin::elf::program_header::PT_LOAD)
                .map(|p| (p.p_vaddr, p.p_offset, p.p_filesz))
                .collect(),
        ),
        Ok(Object::PE(pe)) => Some(
            pe.sections
                .iter()
                .map(|s| {
                    (
                        u64::from(s.virtual_address),
                        u64::from(s.pointer_to_raw_data),
                        u64::from(s.size_of_raw_data),
                    )
                })
                .collect(),
        ),
        _ => None,
    }
}

fn va_to_offset(map: &[(u64, u64, u64)], va: u64, len: usize) -> Option<u64> {
    let len = len as u64;
    for &(vaddr, off, fsz) in map {
        if va >= vaddr && va.saturating_add(len) <= vaddr.saturating_add(fsz) {
            return Some(off + (va - vaddr));
        }
    }
    None
}

fn read_ptr_bytes(bytes: &[u8], big: bool) -> u64 {
    if big {
        if bytes.len() == 8 {
            u64::from_be_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ])
        } else {
            u64::from(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        }
    } else if bytes.len() == 8 {
        u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ])
    } else {
        u64::from(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }
}

fn read_uleb128_string(data: &[u8], pos: &mut usize) -> Result<String> {
    let len = read_uleb128(data, pos, 10)? as usize;
    let bytes = range(data, *pos, len, "Go build info string")?;
    *pos += len;
    String::from_utf8(bytes.to_vec())
        .map_err(|e| format!("Go build info string is not valid UTF-8: {}", e))
}

fn read_go_string(
    data: &[u8],
    map: Option<&[(u64, u64, u64)]>,
    addr: u64,
    ptr_size: usize,
    big: bool,
) -> Result<String> {
    let map = map.ok_or_else(|| {
        "pre-1.18 Go build information uses absolute addresses, but the file is not an ELF or PE image that can be mapped".to_string()
    })?;
    let hdr_off = va_to_offset(map, addr, ptr_size * 2).ok_or_else(|| {
        "Go build info string header address is not mapped in the file".to_string()
    })? as usize;
    let hdr = range(data, hdr_off, ptr_size * 2, "Go string header")?;
    let data_addr = read_ptr_bytes(&hdr[..ptr_size], big);
    let data_len = read_ptr_bytes(&hdr[ptr_size..], big) as usize;
    let data_off = va_to_offset(map, data_addr, data_len)
        .ok_or_else(|| "Go build info string data address is not mapped in the file".to_string())?
        as usize;
    let bytes = range(data, data_off, data_len, "Go string data")?;
    String::from_utf8(bytes.to_vec()).map_err(|e| format!("Go string is not valid UTF-8: {}", e))
}

fn parse_go_blob(data: &[u8], idx: usize, map: Option<&[(u64, u64, u64)]>) -> Result<GoBuildInfo> {
    let hdr = range(data, idx, GO_HEADER_SIZE, "Go build info header")?;
    let flags = hdr[15];
    let (vers, mod_raw) = if flags & 0x2 != 0 {
        let mut pos = idx + GO_HEADER_SIZE;
        let v = read_uleb128_string(data, &mut pos)?;
        let m = read_uleb128_string(data, &mut pos)?;
        (v, m)
    } else {
        let ptr_size = hdr[14] as usize;
        if ptr_size != 4 && ptr_size != 8 {
            return Err(format!("unsupported Go pointer size {}", ptr_size));
        }
        let big = flags & 0x1 != 0;
        let vers_ptr = read_ptr_bytes(&hdr[16..16 + ptr_size], big);
        let mod_ptr = read_ptr_bytes(&hdr[16 + ptr_size..16 + 2 * ptr_size], big);
        let v = read_go_string(data, map, vers_ptr, ptr_size, big)?;
        let m = read_go_string(data, map, mod_ptr, ptr_size, big)?;
        (v, m)
    };
    if vers.is_empty() {
        return Err("Go build information has an empty toolchain version".to_string());
    }
    // The module information is framed by 16-byte sentinels; when it is not
    // framed (or the trailing newline check fails) the binary was not built
    // with module support, matching Go's own readRawBuildInfo behavior.
    let mod_bytes = mod_raw.as_bytes();
    let mod_content = if mod_bytes.len() >= 33 && mod_bytes[mod_bytes.len() - 17] == b'\n' {
        &mod_raw[16..mod_raw.len() - 16]
    } else {
        ""
    };
    let (module_path, main_module, deps, settings) = parse_go_modinfo(mod_content)?;
    let compiler = settings
        .iter()
        .find(|s| s.key == "-compiler")
        .map(|s| s.value.clone())
        .unwrap_or_default();
    Ok(GoBuildInfo {
        go_version: vers,
        compiler,
        module_path,
        main_module,
        deps,
        settings,
    })
}

fn parse_go_modinfo(
    content: &str,
) -> Result<(String, Option<GoModule>, Vec<GoModule>, Vec<GoBuildSetting>)> {
    let mut path = String::new();
    let mut main: Option<GoModule> = None;
    let mut deps: Vec<GoModule> = Vec::new();
    let mut settings: Vec<GoBuildSetting> = Vec::new();

    enum Last {
        Main,
        Dep(usize),
    }
    let mut last: Option<Last> = None;

    for line in content.split('\n') {
        if let Some(rest) = line.strip_prefix("path\t") {
            path = rest.to_string();
        } else if let Some(rest) = line.strip_prefix("mod\t") {
            main = Some(parse_go_module_line(rest, "mod")?);
            last = Some(Last::Main);
        } else if let Some(rest) = line.strip_prefix("dep\t") {
            deps.push(parse_go_module_line(rest, "dep")?);
            let i = deps.len() - 1;
            last = Some(Last::Dep(i));
        } else if let Some(rest) = line.strip_prefix("=>\t") {
            let replacement = parse_go_replace_line(rest)?;
            match last {
                Some(Last::Main) => {
                    if let Some(m) = main.as_mut() {
                        m.replace = Some(Box::new(replacement));
                    }
                }
                Some(Last::Dep(i)) => deps[i].replace = Some(Box::new(replacement)),
                None => {
                    return Err(
                        "Go build info has a '=>' replacement with no module on the previous line"
                            .to_string(),
                    )
                }
            }
            last = None;
        } else if let Some(rest) = line.strip_prefix("build\t") {
            let (key, value) = split_go_key_value(rest)?;
            settings.push(GoBuildSetting { key, value });
        }
    }
    Ok((path, main, deps, settings))
}

fn parse_go_module_line(rest: &str, kind: &str) -> Result<GoModule> {
    let parts: Vec<&str> = rest.split('\t').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return Err(format!(
            "Go build info {} line has {} columns; expected path\\tversion[\\tsum]",
            kind,
            parts.len()
        ));
    }
    Ok(GoModule {
        path: parts[0].to_string(),
        version: parts[1].to_string(),
        sum: if parts.len() == 3 {
            parts[2].to_string()
        } else {
            String::new()
        },
        replace: None,
    })
}

fn parse_go_replace_line(rest: &str) -> Result<GoModule> {
    let parts: Vec<&str> = rest.split('\t').collect();
    if parts.len() != 3 {
        return Err(format!(
            "Go build info replacement line has {} columns; expected path\\tversion\\tsum",
            parts.len()
        ));
    }
    Ok(GoModule {
        path: parts[0].to_string(),
        version: parts[1].to_string(),
        sum: parts[2].to_string(),
        replace: None,
    })
}

fn split_go_key_value(kv: &str) -> Result<(String, String)> {
    let bytes = kv.as_bytes();
    let mut eq: Option<usize> = None;
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else if q == b'"' && c == b'\\' {
                    i += 1;
                }
            }
            None => {
                if c == b'=' {
                    eq = Some(i);
                    break;
                }
                if c == b'"' || c == b'`' {
                    quote = Some(c);
                }
            }
        }
        i += 1;
    }
    let eq = eq.ok_or_else(|| "Go build setting line is missing '='".to_string())?;
    let key = unquote_go_string(&kv[..eq]);
    let value = unquote_go_string(&kv[eq + 1..]);
    Ok((key, value))
}

/// A minimal Go `strconv.Unquote` covering backtick raw strings and the common
/// double-quoted escapes. Unrecognized escapes are kept verbatim rather than
/// invented.
fn unquote_go_string(s: &str) -> String {
    let b = s.as_bytes();
    if b.len() >= 2 && b[0] == b'`' && b[b.len() - 1] == b'`' {
        return s[1..s.len() - 1].to_string();
    }
    if b.len() >= 2 && b[0] == b'"' && b[b.len() - 1] == b'"' {
        return unquote_go_double(&s[1..s.len() - 1]);
    }
    s.to_string()
}

fn unquote_go_double(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let mut emitted = false;
        if let Some(e) = chars.next() {
            let decoded = match e {
                'n' => Some('\n'),
                't' => Some('\t'),
                'r' => Some('\r'),
                'a' => Some('\u{07}'),
                'b' => Some('\u{08}'),
                'f' => Some('\u{0c}'),
                'v' => Some('\u{0b}'),
                '\\' => Some('\\'),
                '"' => Some('"'),
                '\'' => Some('\''),
                'x' => {
                    let hex: String = chars.by_ref().take(2).collect();
                    u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32)
                }
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32)
                }
                'U' => {
                    let hex: String = chars.by_ref().take(8).collect();
                    u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32)
                }
                other => {
                    out.push('\\');
                    out.push(other);
                    emitted = true;
                    None
                }
            };
            if let Some(d) = decoded {
                out.push(d);
            } else if !emitted {
                // A malformed hex escape leaves the raw sequence in place.
            }
        } else {
            out.push('\\');
        }
    }
    out
}

// ---------------------------------------------------------------------------
// cargo-auditable (Rust).
// ---------------------------------------------------------------------------

/// One crate in a cargo-auditable dependency tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditablePackage {
    pub name: String,
    pub version: String,
    /// `crates.io`, `registry`, `git`, `local`, or another source string.
    pub source: String,
    /// `build` or `runtime`; empty when omitted (which means runtime).
    pub kind: String,
    /// Names of the packages this one depends on, resolved from the stored
    /// indices.
    pub dependencies: Vec<String>,
    pub root: bool,
}

/// The dependency tree embedded by `cargo auditable`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustAuditInfo {
    pub format: u32,
    pub packages: Vec<AuditablePackage>,
}

/// Extracts and parses cargo-auditable data from a Rust executable.
///
/// The dependency JSON lives in a `.dep-v0` section (ELF and PE) or a `.dep-v0`
/// custom section (WebAssembly) and is zlib-compressed before being embedded.
pub fn cargo_auditable(data: &[u8]) -> Result<RustAuditInfo> {
    let raw = extract_dep_v0(data)?;
    let json_bytes = decompress_audit_data(&raw)?;
    parse_audit_json(&json_bytes)
}

fn extract_dep_v0(data: &[u8]) -> Result<Vec<u8>> {
    match Object::parse(data) {
        Ok(Object::Elf(elf)) => {
            for header in &elf.section_headers {
                if let Some(name) = elf.shdr_strtab.get_at(header.sh_name) {
                    if name == ".dep-v0" {
                        let start = header.sh_offset as usize;
                        let size = header.sh_size as usize;
                        return range(data, start, size, ".dep-v0 section").map(|s| s.to_vec());
                    }
                }
            }
            Err("no .dep-v0 section found; the file is not cargo-auditable".to_string())
        }
        Ok(Object::PE(pe)) => {
            for section in &pe.sections {
                let name = section_name(&section.name, section.real_name.as_deref());
                if name == ".dep-v0" {
                    let start = section.pointer_to_raw_data as usize;
                    let size = section.size_of_raw_data as usize;
                    return range(data, start, size, ".dep-v0 section").map(|s| s.to_vec());
                }
            }
            Err("no .dep-v0 section found; the file is not cargo-auditable".to_string())
        }
        Ok(_) => {
            if data.starts_with(b"\0asm") {
                match find_wasm_custom_section(data, ".dep-v0") {
                    Some(section) => Ok(section.to_vec()),
                    None => Err(
                        "no .dep-v0 custom section found; the WebAssembly module is not cargo-auditable"
                            .to_string(),
                    ),
                }
            } else {
                Err(
                    "cargo-auditable extraction supports ELF, PE and WebAssembly files only"
                        .to_string(),
                )
            }
        }
        Err(e) => Err(format!("could not parse the file as an executable: {}", e)),
    }
}

fn section_name(raw: &[u8; 8], real: Option<&str>) -> String {
    if let Some(r) = real {
        if !r.is_empty() {
            return r.to_string();
        }
    }
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).to_string()
}

/// Finds a named custom section in a WebAssembly module and returns its
/// payload (the bytes after the name), or `None` when the module is not WASM
/// or has no such custom section.
fn find_wasm_custom_section<'a>(data: &'a [u8], name: &str) -> Option<&'a [u8]> {
    if data.len() < 8 || &data[0..4] != b"\0asm" {
        return None;
    }
    let mut pos = 8usize;
    while pos < data.len() {
        let id = *data.get(pos)?;
        pos += 1;
        let size = read_uleb128(data, &mut pos, 5).ok()? as usize;
        let end = pos.checked_add(size)?;
        if end > data.len() {
            return None;
        }
        let content = &data[pos..end];
        if id == 0 {
            let mut npos = 0usize;
            if let Ok(section_name) = read_wasm_name(content, &mut npos) {
                if section_name == name {
                    return Some(&content[npos..]);
                }
            }
        }
        pos = end;
    }
    None
}

fn decompress_audit_data(raw: &[u8]) -> Result<Vec<u8>> {
    // A leading `{` means the data was embedded uncompressed; otherwise it is
    // a zlib stream (RFC 1950), which is what cargo-auditable writes.
    if raw.first() == Some(&b'{') {
        return Ok(raw.to_vec());
    }
    let mut out = Vec::new();
    let mut decoder = ZlibDecoder::new(raw);
    decoder
        .read_to_end(&mut out)
        .map_err(|e| format!("could not decompress cargo-auditable data: {}", e))?;
    Ok(out)
}

fn parse_audit_json(json: &[u8]) -> Result<RustAuditInfo> {
    let value: serde_json::Value = serde_json::from_slice(json)
        .map_err(|e| format!("cargo-auditable JSON is invalid: {}", e))?;
    let root = value
        .as_object()
        .ok_or_else(|| "cargo-auditable JSON is not an object".to_string())?;
    let format = root.get("format").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let packages = root
        .get("packages")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "cargo-auditable JSON has no 'packages' array".to_string())?;

    struct RawPackage {
        name: String,
        version: String,
        source: String,
        kind: String,
        deps: Vec<usize>,
        root: bool,
    }
    let mut raw_packages: Vec<RawPackage> = Vec::with_capacity(packages.len());
    for (i, pkg) in packages.iter().enumerate() {
        let obj = pkg
            .as_object()
            .ok_or_else(|| format!("cargo-auditable package at index {} is not an object", i))?;
        let name = string_field(obj, "name")?
            .ok_or_else(|| format!("cargo-auditable package at index {} has no name", i))?;
        let version = string_field(obj, "version")?
            .ok_or_else(|| format!("cargo-auditable package '{}' has no version", name))?;
        let source = string_field(obj, "source")?.unwrap_or_else(|| "registry".to_string());
        let kind = string_field(obj, "kind")?.unwrap_or_default();
        let root = obj.get("root").and_then(|v| v.as_bool()).unwrap_or(false);
        let deps = obj
            .get("dependencies")
            .map(|v| {
                v.as_array()
                    .ok_or_else(|| format!("package '{}' dependencies is not an array", name))?
                    .iter()
                    .map(|d| {
                        d.as_u64().map(|n| n as usize).ok_or_else(|| {
                            format!("package '{}' has a non-integer dependency", name)
                        })
                    })
                    .collect::<Result<Vec<usize>>>()
            })
            .transpose()?
            .unwrap_or_default();
        raw_packages.push(RawPackage {
            name,
            version,
            source,
            kind,
            deps,
            root,
        });
    }

    let names: Vec<String> = raw_packages.iter().map(|p| p.name.clone()).collect();
    let mut resolved: Vec<AuditablePackage> = Vec::with_capacity(raw_packages.len());
    for raw in raw_packages {
        let mut dependencies = Vec::with_capacity(raw.deps.len());
        for idx in raw.deps {
            let dep = names.get(idx).ok_or_else(|| {
                format!(
                    "package '{}' depends on index {} which is out of range",
                    raw.name, idx
                )
            })?;
            dependencies.push(dep.clone());
        }
        resolved.push(AuditablePackage {
            name: raw.name,
            version: raw.version,
            source: raw.source,
            kind: raw.kind,
            dependencies,
            root: raw.root,
        });
    }
    Ok(RustAuditInfo {
        format,
        packages: resolved,
    })
}

fn string_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Option<String>> {
    match obj.get(key) {
        None => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("field '{}' is not a string", key)),
    }
}

// ---------------------------------------------------------------------------
// SQLite schema.
// ---------------------------------------------------------------------------

/// One column of a SQLite table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteColumn {
    pub name: String,
    /// The declared type as written in the CREATE TABLE statement (best effort,
    /// empty when no type is present).
    pub declared_type: String,
    pub not_null: bool,
    pub primary_key: bool,
}

/// A SQLite table with its columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteTable {
    pub name: String,
    pub columns: Vec<SqliteColumn>,
    /// The full CREATE TABLE text, when present in sqlite_master.
    pub sql: String,
}

/// A SQLite index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteIndex {
    pub name: String,
    pub table: String,
    pub columns: Vec<String>,
    pub unique: bool,
    pub sql: String,
}

/// A SQLite trigger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteTrigger {
    pub name: String,
    pub table: String,
    pub sql: String,
}

/// A SQLite view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteView {
    pub name: String,
    pub sql: String,
}

/// The schema of a SQLite database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteSchema {
    pub page_size: u32,
    pub text_encoding: String,
    pub tables: Vec<SqliteTable>,
    pub indexes: Vec<SqliteIndex>,
    pub triggers: Vec<SqliteTrigger>,
    pub views: Vec<SqliteView>,
}

/// Reads the schema (tables, columns, indexes, triggers, views) directly from
/// the `sqlite_master` b-tree in a SQLite database file.
pub fn sqlite_schema(data: &[u8]) -> Result<SqliteSchema> {
    if data.len() < 100 {
        return Err("file is too small to be a SQLite database".to_string());
    }
    if &data[0..16] != b"SQLite format 3\0" {
        return Err("not a SQLite database (missing 'SQLite format 3' magic)".to_string());
    }
    let page_size_raw = u16be(data, 16)?;
    let page_size = if page_size_raw == 1 {
        65536
    } else {
        u32::from(page_size_raw)
    };
    if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
        return Err(format!("invalid SQLite page size {}", page_size));
    }
    let reserved = u32::from(data[20]);
    let encoding_code = u32be(data, 56)?;
    let text_encoding = match encoding_code {
        1 => "utf-8".to_string(),
        2 => "utf-16le".to_string(),
        3 => "utf-16be".to_string(),
        other => format!("unknown ({})", other),
    };

    let rows = read_table_btree(data, page_size, reserved, 1, true, encoding_code)?;
    let mut schema = SqliteSchema {
        page_size,
        text_encoding,
        tables: Vec::new(),
        indexes: Vec::new(),
        triggers: Vec::new(),
        views: Vec::new(),
    };
    for row in rows {
        let obj_type = text_value(&row, 0)?;
        let name = text_value(&row, 1)?;
        let tbl_name = text_value(&row, 2)?;
        let sql = match &row.get(4) {
            Some(SqlValue::Null) | None => String::new(),
            Some(SqlValue::Text(t)) => t.clone(),
            Some(_) => return Err("sqlite_master.sql is not text or null".to_string()),
        };
        match obj_type.as_str() {
            "table" => {
                let columns = parse_create_table_columns(&sql);
                schema.tables.push(SqliteTable {
                    name: name.clone(),
                    columns,
                    sql: sql.clone(),
                });
            }
            "index" => {
                let (table, columns, unique) = parse_create_index(&sql, &tbl_name);
                schema.indexes.push(SqliteIndex {
                    name: name.clone(),
                    table,
                    columns,
                    unique,
                    sql: sql.clone(),
                });
            }
            "trigger" => {
                schema.triggers.push(SqliteTrigger {
                    name: name.clone(),
                    table: tbl_name.clone(),
                    sql: sql.clone(),
                });
            }
            "view" => {
                schema.views.push(SqliteView {
                    name: name.clone(),
                    sql: sql.clone(),
                });
            }
            other => {
                return Err(format!("unknown sqlite_master object type '{}'", other));
            }
        }
    }
    Ok(schema)
}

#[derive(Debug, Clone, PartialEq)]
enum SqlValue {
    Null,
    Integer(i64),
    Float(f64),
    Text(String),
    Blob(Vec<u8>),
}

fn text_value(row: &[SqlValue], idx: usize) -> Result<String> {
    match row.get(idx) {
        Some(SqlValue::Text(t)) => Ok(t.clone()),
        Some(SqlValue::Null) | None => Ok(String::new()),
        Some(_) => Err(format!("sqlite_master column {} is not text", idx + 1)),
    }
}

fn read_table_btree(
    data: &[u8],
    page_size: u32,
    reserved: u32,
    page_no: u32,
    is_page_one: bool,
    encoding_code: u32,
) -> Result<Vec<Vec<SqlValue>>> {
    if page_no == 0 {
        return Ok(Vec::new());
    }
    let page_offset = ((page_no - 1) as usize) * (page_size as usize);
    let header_start = if is_page_one { 100usize } else { 0usize };
    let usable = page_size - reserved - if is_page_one { 100 } else { 0 };
    let page_type = *range(data, page_offset + header_start, 1, "page type")?
        .first()
        .unwrap();
    match page_type {
        0x0d => {
            let cells = u16be(data, page_offset + header_start + 3)? as usize;
            let mut rows = Vec::with_capacity(cells);
            let ptr_base = page_offset + header_start + 8;
            for i in 0..cells {
                let cell_offset = u16be(data, ptr_base + i * 2)? as usize;
                if cell_offset == 0 {
                    continue;
                }
                let cell = parse_table_leaf_cell(
                    data,
                    page_offset + cell_offset,
                    page_size,
                    usable,
                    data.len(),
                    encoding_code,
                )?;
                rows.push(cell);
            }
            Ok(rows)
        }
        0x05 => {
            let cells = u16be(data, page_offset + header_start + 3)? as usize;
            let ptr_base = page_offset + header_start + 12;
            let mut rows = Vec::new();
            for i in 0..cells {
                let cell_offset = u16be(data, ptr_base + i * 2)? as usize;
                let child = u32be(data, page_offset + cell_offset)?;
                rows.extend(read_table_btree(
                    data,
                    page_size,
                    reserved,
                    child,
                    false,
                    encoding_code,
                )?);
            }
            let rightmost = u32be(data, page_offset + header_start + 8)?;
            rows.extend(read_table_btree(
                data,
                page_size,
                reserved,
                rightmost,
                false,
                encoding_code,
            )?);
            Ok(rows)
        }
        other => Err(format!(
            "expected a table b-tree page but found page type 0x{:02x}",
            other
        )),
    }
}

fn parse_table_leaf_cell(
    data: &[u8],
    cell_start: usize,
    page_size: u32,
    usable: u32,
    file_len: usize,
    encoding_code: u32,
) -> Result<Vec<SqlValue>> {
    let mut pos = cell_start;
    let payload_len = read_sqlite_varint(data, &mut pos, file_len)? as usize;
    let _rowid = read_sqlite_varint(data, &mut pos, file_len)?;

    let max_local = (usable as i64) - 35;
    let local = if (payload_len as i64) <= max_local {
        payload_len
    } else {
        (((usable as i64 - 12) * 32 / 255) - 23).max(4) as usize
    };
    let mut payload = Vec::with_capacity(payload_len);
    let local_take = local.min(payload_len);
    payload.extend_from_slice(range(data, pos, local_take, "cell payload")?);
    pos += local_take;

    if local_take < payload_len {
        let overflow_first = u32be(data, pos)?;
        let mut remaining = payload_len - local_take;
        let mut page = overflow_first;
        while remaining > 0 {
            if page == 0 {
                return Err("cell overflow chain ended before the payload was complete".to_string());
            }
            let page_offset = ((page - 1) as usize) * (page_size as usize);
            let next = u32be(data, page_offset)?;
            let avail = (page_size as usize) - 4;
            let take = avail.min(remaining);
            payload.extend_from_slice(range(data, page_offset + 4, take, "overflow page")?);
            remaining -= take;
            page = next;
        }
    }
    decode_sqlite_record(&payload, encoding_code)
}

/// SQLite varint: big-endian, 7 bits per byte, high bit set means continuation.
fn read_sqlite_varint(data: &[u8], pos: &mut usize, file_len: usize) -> Result<u64> {
    let mut result: u64 = 0;
    for i in 0..9 {
        if *pos + i >= file_len {
            return Err("truncated SQLite varint".to_string());
        }
        let b = data[*pos + i];
        if i == 8 {
            result = (result << 8) | u64::from(b);
            *pos += 9;
            return Ok(result);
        }
        result = (result << 7) | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            *pos += i + 1;
            return Ok(result);
        }
    }
    Err("invalid SQLite varint".to_string())
}

fn decode_sqlite_record(payload: &[u8], encoding_code: u32) -> Result<Vec<SqlValue>> {
    let mut pos = 0usize;
    let header_len = read_sqlite_varint(payload, &mut pos, payload.len())? as usize;
    if header_len > payload.len() {
        return Err("record header length exceeds the payload".to_string());
    }
    let mut serial_types = Vec::new();
    while pos < header_len {
        serial_types.push(read_sqlite_varint(payload, &mut pos, payload.len())?);
    }
    let mut body = header_len;
    let mut columns = Vec::with_capacity(serial_types.len());
    for st in serial_types {
        columns.push(decode_sqlite_value(payload, &mut body, st, encoding_code)?);
    }
    Ok(columns)
}

fn decode_sqlite_value(
    payload: &[u8],
    body: &mut usize,
    st: u64,
    encoding_code: u32,
) -> Result<SqlValue> {
    match st {
        0 => Ok(SqlValue::Null),
        1 => read_sqlite_int(payload, body, 1),
        2 => read_sqlite_int(payload, body, 2),
        3 => read_sqlite_int(payload, body, 3),
        4 => read_sqlite_int(payload, body, 4),
        5 => read_sqlite_int(payload, body, 6),
        6 => read_sqlite_int(payload, body, 8),
        7 => {
            let b = range(payload, *body, 8, "float")?;
            *body += 8;
            Ok(SqlValue::Float(f64::from_be_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ])))
        }
        8 => Ok(SqlValue::Integer(0)),
        9 => Ok(SqlValue::Integer(1)),
        10 | 11 => Err(format!("reserved SQLite serial type {}", st)),
        _ => {
            if st % 2 == 0 {
                let len = ((st - 12) / 2) as usize;
                let b = range(payload, *body, len, "blob")?;
                *body += len;
                Ok(SqlValue::Blob(b.to_vec()))
            } else {
                let len = ((st - 13) / 2) as usize;
                let b = range(payload, *body, len, "text")?;
                *body += len;
                let text = decode_text(b, encoding_code)?;
                Ok(SqlValue::Text(text))
            }
        }
    }
}

fn decode_text(bytes: &[u8], encoding_code: u32) -> Result<String> {
    match encoding_code {
        1 => String::from_utf8(bytes.to_vec())
            .map_err(|e| format!("invalid UTF-8 in SQLite text column: {}", e)),
        2 => {
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16(&units)
                .map_err(|e| format!("invalid UTF-16 in SQLite text column: {}", e))
        }
        3 => {
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16(&units)
                .map_err(|e| format!("invalid UTF-16 in SQLite text column: {}", e))
        }
        other => Err(format!("unknown SQLite text encoding code {}", other)),
    }
}

fn read_sqlite_int(payload: &[u8], body: &mut usize, len: usize) -> Result<SqlValue> {
    let b = range(payload, *body, len, "integer")?;
    *body += len;
    let mut v: i64 = 0;
    for &byte in b {
        v = (v << 8) | i64::from(byte);
    }
    let shift = 64 - (len * 8);
    if shift > 0 && shift < 64 {
        v = (v << shift) >> shift;
    }
    Ok(SqlValue::Integer(v))
}

// --- SQL DDL parsing (best effort, no invented columns). ---

fn parse_create_table_columns(sql: &str) -> Vec<SqliteColumn> {
    let Some((open, close)) = find_outer_parens(sql) else {
        return Vec::new();
    };
    let inner = &sql[open + 1..close];
    let mut columns = Vec::new();
    for part in split_top_level(inner) {
        let part = part.trim();
        if part.is_empty() || is_table_constraint(part) {
            continue;
        }
        columns.push(parse_column_definition(part));
    }
    columns
}

fn parse_column_definition(def: &str) -> SqliteColumn {
    let name = leading_identifier(def).unwrap_or_default();
    let after_name = def[name.len()..].trim();
    let (declared_type, rest) = split_type_and_constraints(after_name);
    let upper = rest.to_ascii_uppercase();
    SqliteColumn {
        name,
        declared_type: declared_type.trim().to_string(),
        not_null: upper.contains("NOT NULL"),
        primary_key: upper.contains("PRIMARY KEY"),
    }
}

fn is_table_constraint(part: &str) -> bool {
    let upper = part.trim_start().to_ascii_uppercase();
    [
        "PRIMARY KEY",
        "UNIQUE",
        "CHECK",
        "FOREIGN KEY",
        "CONSTRAINT",
    ]
    .iter()
    .any(|kw| upper.starts_with(kw))
}

fn split_type_and_constraints(after_name: &str) -> (&str, &str) {
    let constraint_keywords = [
        "PRIMARY",
        "NOT",
        "NULL",
        "DEFAULT",
        "CHECK",
        "UNIQUE",
        "REFERENCES",
        "COLLATE",
        "GENERATED",
        "AS",
        "CONSTRAINT",
        "AUTOINCREMENT",
    ];
    let bytes = after_name.as_bytes();
    let mut word_start = 0usize;
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else if q == b'\'' && c == b'\'' {
                    i += 1;
                }
            }
            None => match c {
                b'\'' | b'"' | b'`' => quote = Some(c),
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth -= 1,
                b' ' | b'\t' if depth == 0 => {
                    let word = &after_name[word_start..i];
                    if constraint_keywords
                        .iter()
                        .any(|k| word.eq_ignore_ascii_case(k))
                    {
                        return (after_name[..word_start].trim(), &after_name[word_start..]);
                    }
                    word_start = i + 1;
                }
                _ => {}
            },
        }
        i += 1;
    }
    (after_name.trim(), "")
}

fn leading_identifier(s: &str) -> Option<String> {
    let b = s.as_bytes();
    if b.is_empty() {
        return None;
    }
    match b[0] {
        b'"' | b'`' => {
            let end = find_closing_quote(s, b[0])?;
            Some(s[1..end].to_string())
        }
        b'\'' => {
            let end = find_closing_quote(s, b'\'')?;
            Some(s[1..end].to_string())
        }
        b'[' => {
            let end = s.find(']')?;
            Some(s[1..end].to_string())
        }
        _ => {
            let end = s
                .find(|c: char| c.is_whitespace() || c == '(' || c == ',')
                .unwrap_or(s.len());
            if end == 0 {
                None
            } else {
                Some(s[..end].to_string())
            }
        }
    }
}

fn find_closing_quote(s: &str, quote: u8) -> Option<usize> {
    let b = s.as_bytes();
    let mut i = 1usize;
    while i < b.len() {
        if b[i] == quote {
            if quote == b'\'' && i + 1 < b.len() && b[i + 1] == b'\'' {
                i += 2;
                continue;
            }
            return Some(i);
        }
        i += 1;
    }
    None
}

fn parse_create_index(sql: &str, fallback_table: &str) -> (String, Vec<String>, bool) {
    let upper = sql.to_ascii_uppercase();
    let unique = upper.contains("UNIQUE");
    let mut table = fallback_table.to_string();
    let mut columns = Vec::new();
    if let Some(on_pos) = find_keyword(sql, "ON") {
        let after_on = sql[on_pos + 2..].trim_start();
        if let Some(name) = leading_identifier(after_on) {
            table = name;
        }
        if let Some((open, close)) = find_outer_parens(after_on) {
            for part in split_top_level(&after_on[open + 1..close]) {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                if let Some(name) = leading_identifier(part) {
                    columns.push(name);
                }
            }
        }
    }
    (table, columns, unique)
}

/// Finds the first keyword that starts on a token boundary (case-insensitive).
fn find_keyword(haystack: &str, keyword: &str) -> Option<usize> {
    let mut search = 0usize;
    let upper = haystack.to_ascii_uppercase();
    let kw = keyword.to_ascii_uppercase();
    while let Some(rel) = upper[search..].find(&kw) {
        let idx = search + rel;
        let before_ok = idx == 0 || {
            let c = haystack.as_bytes()[idx - 1];
            c == b' ' || c == b'\t' || c == b'\n' || c == b'(' || c == b','
        };
        let after = idx + kw.len();
        let after_ok = after >= haystack.len() || {
            let c = haystack.as_bytes()[after];
            c == b' ' || c == b'\t' || c == b'\n' || c == b'(' || c == b')'
        };
        if before_ok && after_ok {
            return Some(idx);
        }
        search = idx + 1;
    }
    None
}

fn find_outer_parens(s: &str) -> Option<(usize, usize)> {
    let b = s.as_bytes();
    let mut open: Option<usize> = None;
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    for (i, &c) in b.iter().enumerate() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                }
            }
            None => match c {
                b'\'' | b'"' | b'`' => quote = Some(c),
                b'(' => {
                    if depth == 0 {
                        open = Some(i);
                    }
                    depth += 1;
                }
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        if let Some(o) = open {
                            return Some((o, i));
                        }
                    }
                }
                _ => {}
            },
        }
    }
    None
}

/// Splits a string on top-level commas (not inside parentheses, brackets, or
/// quotes).
fn split_top_level(s: &str) -> Vec<&str> {
    let b = s.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    for (i, &c) in b.iter().enumerate() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else if q == b'\'' && c == b'\'' {
                    // escaped quote inside a single-quoted identifier
                }
            }
            None => match c {
                b'\'' | b'"' | b'`' => quote = Some(c),
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth -= 1,
                b',' if depth == 0 => {
                    parts.push(&s[start..i]);
                    start = i + 1;
                }
                _ => {}
            },
        }
    }
    parts.push(&s[start..]);
    parts
}

// ---------------------------------------------------------------------------
// WebAssembly.
// ---------------------------------------------------------------------------

/// A WebAssembly section header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmSection {
    /// The numeric section id (0 = custom, 1 = type, 2 = import, ...).
    pub id: u8,
    /// The section name for a custom section, otherwise empty.
    pub name: String,
    /// Byte offset of the section content (after id and size).
    pub offset: usize,
    pub size: usize,
}

/// A function signature in the type section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmFuncType {
    pub params: Vec<String>,
    pub results: Vec<String>,
}

/// A WebAssembly import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmImport {
    pub module: String,
    pub field: String,
    /// `func`, `table`, `memory`, or `global`.
    pub kind: String,
    /// The type index for a function import.
    pub type_index: Option<u32>,
}

/// A WebAssembly export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmExport {
    pub name: String,
    /// `func`, `table`, `memory`, or `global`.
    pub kind: String,
    pub index: u32,
}

/// A decoded WebAssembly module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmModule {
    pub sections: Vec<WasmSection>,
    pub types: Vec<WasmFuncType>,
    /// Type index for each function (the function section).
    pub function_type_indices: Vec<u32>,
    pub imports: Vec<WasmImport>,
    pub exports: Vec<WasmExport>,
    pub memory_count: u32,
    pub table_count: u32,
    pub global_count: u32,
    pub start: Option<u32>,
    /// Number of code bodies (function section size).
    pub code_bodies: u32,
}

/// Validates and decodes a WebAssembly module: magic, version, and every
/// section are parsed, and imports and exports are fully decoded.
pub fn wasm_analyze(data: &[u8]) -> Result<WasmModule> {
    if data.len() < 8 {
        return Err("file is too small to be a WebAssembly module".to_string());
    }
    if &data[0..4] != b"\0asm" {
        return Err("not a WebAssembly module (missing '\\0asm' magic)".to_string());
    }
    let version = u32le(data, 4)?;
    if version != 1 {
        return Err(format!("unsupported WebAssembly version {}", version));
    }

    let mut module = WasmModule {
        sections: Vec::new(),
        types: Vec::new(),
        function_type_indices: Vec::new(),
        imports: Vec::new(),
        exports: Vec::new(),
        memory_count: 0,
        table_count: 0,
        global_count: 0,
        start: None,
        code_bodies: 0,
    };

    let mut pos = 8usize;
    while pos < data.len() {
        let id = *range(data, pos, 1, "section id")?.first().unwrap();
        pos += 1;
        let size = read_uleb128(data, &mut pos, 5)? as usize;
        let content_end = pos
            .checked_add(size)
            .ok_or_else(|| "section size overflow".to_string())?;
        if content_end > data.len() {
            return Err(format!("section {} size {} overruns the file", id, size));
        }
        let content = &data[pos..content_end];

        let name = if id == 0 {
            let mut npos = 0usize;
            read_wasm_name(content, &mut npos)?
        } else {
            String::new()
        };

        match id {
            0 => {}
            1 => parse_type_section(content, &mut module)?,
            2 => parse_import_section(content, &mut module)?,
            3 => parse_function_section(content, &mut module)?,
            4 => {
                let count = read_count(content, &mut 0, "table")?;
                module.table_count += count;
            }
            5 => {
                let count = read_count(content, &mut 0, "memory")?;
                module.memory_count += count;
            }
            6 => {
                let count = read_count(content, &mut 0, "global")?;
                module.global_count += count;
            }
            7 => parse_export_section(content, &mut module)?,
            8 => {
                let mut sp = 0usize;
                module.start = Some(read_uleb128(content, &mut sp, 5)? as u32);
            }
            9 => {}
            10 => {
                let count = read_count(content, &mut 0, "code")?;
                module.code_bodies = count;
            }
            11 => {}
            12 => {}
            other => {
                return Err(format!("unknown WebAssembly section id {}", other));
            }
        }

        module.sections.push(WasmSection {
            id,
            name,
            offset: pos,
            size,
        });
        pos = content_end;
    }

    Ok(module)
}

fn read_count(content: &[u8], pos: &mut usize, what: &str) -> Result<u32> {
    let n = read_uleb128(content, pos, 5)?;
    if n > u64::from(u32::MAX) {
        return Err(format!("{} section count is too large", what));
    }
    Ok(n as u32)
}

fn read_wasm_name(content: &[u8], pos: &mut usize) -> Result<String> {
    let len = read_uleb128(content, pos, 5)? as usize;
    let bytes = range(content, *pos, len, "name")?;
    *pos += len;
    String::from_utf8(bytes.to_vec()).map_err(|e| format!("name is not valid UTF-8: {}", e))
}

fn parse_type_section(content: &[u8], module: &mut WasmModule) -> Result<()> {
    let mut pos = 0usize;
    let count = read_count(content, &mut pos, "type")?;
    for _ in 0..count {
        let form = *range(content, pos, 1, "type form")?.first().unwrap();
        pos += 1;
        if form != 0x60 {
            return Err(format!("unsupported function type form 0x{:02x}", form));
        }
        let params = read_valtype_vector(content, &mut pos)?;
        let results = read_valtype_vector(content, &mut pos)?;
        module.types.push(WasmFuncType { params, results });
    }
    Ok(())
}

fn read_valtype_vector(content: &[u8], pos: &mut usize) -> Result<Vec<String>> {
    let count = read_uleb128(content, pos, 5)? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let b = *range(content, *pos, 1, "value type")?.first().unwrap();
        *pos += 1;
        out.push(valtype_name(b)?.to_string());
    }
    Ok(out)
}

fn valtype_name(b: u8) -> Result<&'static str> {
    match b {
        0x7f => Ok("i32"),
        0x7e => Ok("i64"),
        0x7d => Ok("f32"),
        0x7c => Ok("f64"),
        0x7b => Ok("v128"),
        0x70 => Ok("funcref"),
        0x6f => Ok("externref"),
        other => Err(format!("unknown WebAssembly value type 0x{:02x}", other)),
    }
}

fn parse_import_section(content: &[u8], module: &mut WasmModule) -> Result<()> {
    let mut pos = 0usize;
    let count = read_count(content, &mut pos, "import")?;
    for _ in 0..count {
        let import_module = read_wasm_name(content, &mut pos)?;
        let field = read_wasm_name(content, &mut pos)?;
        let kind = *range(content, pos, 1, "import kind")?.first().unwrap();
        pos += 1;
        match kind {
            0 => {
                let type_index = read_uleb128(content, &mut pos, 5)? as u32;
                module.imports.push(WasmImport {
                    module: import_module,
                    field,
                    kind: "func".to_string(),
                    type_index: Some(type_index),
                });
            }
            1 => {
                let _ref_type = *range(content, pos, 1, "table reftype")?.first().unwrap();
                pos += 1;
                read_limits(content, &mut pos)?;
                module.imports.push(WasmImport {
                    module: import_module,
                    field,
                    kind: "table".to_string(),
                    type_index: None,
                });
            }
            2 => {
                read_limits(content, &mut pos)?;
                module.imports.push(WasmImport {
                    module: import_module,
                    field,
                    kind: "memory".to_string(),
                    type_index: None,
                });
            }
            3 => {
                let _val = *range(content, pos, 1, "global valtype")?.first().unwrap();
                pos += 1;
                let _mut = *range(content, pos, 1, "global mutability")?
                    .first()
                    .unwrap();
                pos += 1;
                module.imports.push(WasmImport {
                    module: import_module,
                    field,
                    kind: "global".to_string(),
                    type_index: None,
                });
            }
            other => {
                return Err(format!("unknown WebAssembly import kind {}", other));
            }
        }
    }
    Ok(())
}

fn read_limits(content: &[u8], pos: &mut usize) -> Result<()> {
    let flags = read_uleb128(content, pos, 5)?;
    let _min = read_uleb128(content, pos, 5)?;
    if flags & 0x1 != 0 {
        let _max = read_uleb128(content, pos, 5)?;
    }
    Ok(())
}

fn parse_function_section(content: &[u8], module: &mut WasmModule) -> Result<()> {
    let mut pos = 0usize;
    let count = read_count(content, &mut pos, "function")?;
    for _ in 0..count {
        let type_index = read_uleb128(content, &mut pos, 5)? as u32;
        module.function_type_indices.push(type_index);
    }
    Ok(())
}

fn parse_export_section(content: &[u8], module: &mut WasmModule) -> Result<()> {
    let mut pos = 0usize;
    let count = read_count(content, &mut pos, "export")?;
    for _ in 0..count {
        let name = read_wasm_name(content, &mut pos)?;
        let kind = *range(content, pos, 1, "export kind")?.first().unwrap();
        pos += 1;
        let index = read_uleb128(content, &mut pos, 5)? as u32;
        let kind_name = match kind {
            0 => "func",
            1 => "table",
            2 => "memory",
            3 => "global",
            other => return Err(format!("unknown WebAssembly export kind {}", other)),
        };
        module.exports.push(WasmExport {
            name,
            kind: kind_name.to_string(),
            index,
        });
    }
    Ok(())
}

/// Produces a WAT (WebAssembly text) skeleton from a module.
///
/// Types, imports, exports, memories, tables, globals and the function/type
/// mapping are reconstructed. Function bodies are not disassembled; the WAT
/// records the module structure and marks that bodies were left undecoded.
pub fn wasm_wat_recover(data: &[u8]) -> Result<String> {
    let module = wasm_analyze(data)?;
    let mut out = String::new();
    out.push_str("(module\n");
    for (i, ty) in module.types.iter().enumerate() {
        out.push_str(&format!("  (type (;{};) (func", i));
        for p in &ty.params {
            out.push_str(&format!(" (param {})", p));
        }
        for r in &ty.results {
            out.push_str(&format!(" (result {})", r));
        }
        out.push_str("))\n");
    }

    let mut func_index = 0u32;
    for imp in &module.imports {
        out.push_str(&format!("  (import \"{}\" \"{}\"", imp.module, imp.field));
        match imp.kind.as_str() {
            "func" => {
                out.push_str(&format!(
                    " (func (;{};) (type {}))",
                    func_index,
                    imp.type_index.unwrap_or(0)
                ));
                func_index += 1;
            }
            "table" => out.push_str(" (table 0 funcref)"),
            "memory" => out.push_str(" (memory 1)"),
            "global" => out.push_str(" (global i32)"),
            _ => {}
        }
        out.push_str(")\n");
    }

    for type_index in &module.function_type_indices {
        out.push_str(&format!(
            "  (func (;{};) (type {}))\n",
            func_index, type_index
        ));
        func_index += 1;
    }

    for _ in 0..module.memory_count {
        out.push_str("  (memory 1)\n");
    }
    for _ in 0..module.table_count {
        out.push_str("  (table 1 funcref)\n");
    }
    for _ in 0..module.global_count {
        out.push_str("  (global i32)\n");
    }
    if let Some(start) = module.start {
        out.push_str(&format!("  (start {})\n", start));
    }
    for exp in &module.exports {
        out.push_str(&format!(
            "  (export \"{}\" ({} {}))\n",
            exp.name, exp.kind, exp.index
        ));
    }
    out.push_str("  ;; function bodies are not disassembled\n");
    out.push_str(")\n");
    Ok(out)
}

// ---------------------------------------------------------------------------
// EVM bytecode dispatch.
// ---------------------------------------------------------------------------

/// A function selector found in an EVM dispatch sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvmSelector {
    /// The four selector bytes (keccak256 of the signature, truncated).
    pub selector: [u8; 4],
    /// The jump destination (byte offset) of the function handler.
    pub offset: u32,
    /// The width in bytes of the PUSH operand that carried the offset.
    pub offset_width: u8,
}

impl EvmSelector {
    /// The selector as a `0x`-prefixed lowercase hex string.
    pub fn hex(&self) -> String {
        format!(
            "0x{:02x}{:02x}{:02x}{:02x}",
            self.selector[0], self.selector[1], self.selector[2], self.selector[3]
        )
    }
}

/// Extracts Solidity-style function selectors and their jump offsets from raw
/// EVM bytecode given as a hex string (with or without a `0x` prefix).
///
/// The recognized pattern is `PUSH4 <selector> EQ PUSH<n> <offset> JUMPI`, the
/// standard dispatcher emitted by Solidity and Vyper. Selectors whose handler
/// target lies outside the code, or whose PUSH operand is wider than 3 bytes,
/// are not reported.
pub fn evm_dispatch(hex: &str) -> Result<Vec<EvmSelector>> {
    let code = decode_hex(hex)?;
    let mut selectors = Vec::new();
    let mut i = 0usize;
    while i + 8 <= code.len() {
        if code[i] == 0x63 && code[i + 5] == 0x14 {
            let dest_op = code[i + 6];
            let width = match dest_op {
                0x60 => 1,
                0x61 => 2,
                0x62 => 3,
                _ => {
                    i += 1;
                    continue;
                }
            };
            if i + 7 + width >= code.len() {
                break;
            }
            if code[i + 7 + width] != 0x57 {
                i += 1;
                continue;
            }
            let mut offset: u32 = 0;
            for k in 0..width {
                offset = (offset << 8) | u32::from(code[i + 7 + k]);
            }
            if (offset as usize) < code.len() {
                selectors.push(EvmSelector {
                    selector: [code[i + 1], code[i + 2], code[i + 3], code[i + 4]],
                    offset,
                    offset_width: width as u8,
                });
            }
            i += 1;
        } else {
            i += 1;
        }
    }
    Ok(selectors)
}

fn decode_hex(hex: &str) -> Result<Vec<u8>> {
    let s = hex.trim();
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if s.is_empty() {
        return Err("empty EVM hex string".to_string());
    }
    if s.len() % 2 != 0 {
        return Err("EVM hex string has an odd number of digits".to_string());
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for chunk in bytes.chunks(2) {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex digit '{}'", b as char)),
    }
}

// ---------------------------------------------------------------------------
// .NET CIL metadata.
// ---------------------------------------------------------------------------

/// A .NET assembly reference (or the assembly's own definition).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DotNetAssembly {
    pub name: String,
    /// `major.minor.build.revision`.
    pub version: String,
    /// Whether this is the assembly defined by the file (versus a reference).
    pub is_definition: bool,
}

/// A .NET type definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DotNetType {
    /// The full type name, `Namespace.Name`.
    pub full_name: String,
}

/// A .NET method definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DotNetMethod {
    /// The declaring type's full name.
    pub owner_type: String,
    pub name: String,
}

/// A P/Invoke native dependency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DotNetNativeDependency {
    /// The unmanaged library (e.g. `kernel32.dll`).
    pub module: String,
    /// The entry point name imported from that library.
    pub entry_point: String,
}

/// Metadata extracted from a .NET assembly (PE file with a CLR header).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DotNetAssemblyInfo {
    pub assemblies: Vec<DotNetAssembly>,
    pub types: Vec<DotNetType>,
    pub methods: Vec<DotNetMethod>,
    pub native_dependencies: Vec<DotNetNativeDependency>,
}

/// Extracts assemblies, types, methods and P/Invoke native dependencies from a
/// .NET assembly image.
pub fn dotnet_cil(data: &[u8]) -> Result<DotNetAssemblyInfo> {
    let pe = match Object::parse(data) {
        Ok(Object::PE(pe)) => pe,
        Ok(_) => return Err("the file is not a PE image; .NET assemblies are PE files".to_string()),
        Err(e) => return Err(format!("could not parse the PE header: {}", e)),
    };
    let optional = pe
        .header
        .optional_header
        .ok_or_else(|| "PE image has no optional header".to_string())?;
    let clr_dir = optional
        .data_directories
        .get_clr_runtime_header()
        .as_ref()
        .ok_or_else(|| "PE image has no CLR runtime header (not a .NET assembly)".to_string())?;
    let clr_rva = clr_dir.virtual_address;
    let clr_off = pe_rva_to_offset(&pe, clr_rva)
        .ok_or_else(|| "CLR header RVA is not mapped to a section".to_string())?;
    // IMAGE_COR20_HEADER: the MetaData directory is at offset 8.
    let metadata_rva = u32le(data, clr_off + 8)?;
    let metadata_off = pe_rva_to_offset(&pe, metadata_rva)
        .ok_or_else(|| "metadata root RVA is not mapped to a section".to_string())?;
    let metadata = MetadataReader::new(data, metadata_off)?;
    metadata.extract()
}

fn pe_rva_to_offset(pe: &goblin::pe::PE<'_>, rva: u32) -> Option<usize> {
    for section in &pe.sections {
        let start = section.virtual_address;
        let len = section.virtual_size.max(section.size_of_raw_data);
        if rva >= start && rva < start.saturating_add(len) {
            return Some(section.pointer_to_raw_data as usize + (rva - start) as usize);
        }
    }
    None
}

const HAS_CUSTOM_ATTRIBUTE_TABLES: &[usize] = &[
    6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43,
];

/// Byte size of one row of a metadata table, given the heap index sizes and the
/// row count of every table (which drives simple and coded index widths).
fn row_size(
    table: usize,
    counts: &[u32; 64],
    str_sz: usize,
    blob_sz: usize,
    guid_sz: usize,
) -> usize {
    let simple = |t: usize| if counts[t] >= 0x10000 { 4 } else { 2 };
    let coded = |tag_bits: u32, tables: &[usize]| {
        let max = tables.iter().map(|&t| counts[t]).max().unwrap_or(0);
        if max < (1u32 << (16 - tag_bits)) {
            2
        } else {
            4
        }
    };
    match table {
        0 => 2 + str_sz + guid_sz * 3,               // Module
        1 => coded(2, &[0, 26, 35, 1]) + str_sz * 2, // TypeRef
        2 => 4 + str_sz * 2 + coded(2, &[2, 1, 27]) + simple(4) + simple(6), // TypeDef
        3 => simple(4),                              // FieldPtr
        4 => 2 + str_sz + blob_sz,                   // Field
        5 => simple(6),                              // MethodPtr
        6 => 4 + 2 + 2 + str_sz + blob_sz + simple(8), // MethodDef
        7 => simple(8),                              // ParamPtr
        8 => 2 + 2 + str_sz,                         // Param
        9 => simple(2) + coded(2, &[2, 1, 27]),      // InterfaceImpl
        10 => coded(3, &[2, 1, 26, 6, 27]) + str_sz + blob_sz, // MemberRef
        11 => 2 + coded(2, &[4, 8, 23]) + blob_sz,   // Constant
        12 => coded(5, HAS_CUSTOM_ATTRIBUTE_TABLES) + coded(3, &[6, 10]) + blob_sz, // CustomAttribute
        13 => coded(1, &[4, 8]) + blob_sz,                                          // FieldMarshal
        14 => 2 + coded(2, &[2, 6, 32]) + blob_sz,                                  // DeclSecurity
        15 => 2 + 4 + simple(2),                                                    // ClassLayout
        16 => 4 + simple(4),                                                        // FieldLayout
        17 => blob_sz,                                                              // StandAloneSig
        18 => simple(2) + simple(20),                                               // EventMap
        19 => simple(20),                                                           // EventPtr
        20 => 2 + str_sz + coded(2, &[2, 1, 27]),                                   // Event
        21 => simple(2) + simple(23),                                               // PropertyMap
        22 => simple(23),                                                           // PropertyPtr
        23 => 2 + str_sz + blob_sz,                                                 // Property
        24 => 2 + simple(6) + coded(1, &[20, 23]), // MethodSemantics
        25 => simple(2) + coded(1, &[6, 10]) * 2,  // MethodImpl
        26 => str_sz,                              // ModuleRef
        27 => blob_sz,                             // TypeSpec
        28 => 2 + coded(1, &[4, 6]) + str_sz + simple(26), // ImplMap
        29 => 4 + simple(4),                       // FieldRVA
        30 => 4 + 4,                               // EncLog
        31 => 4,                                   // EncMap
        32 => 4 + 2 + 2 + 2 + 2 + 4 + blob_sz + str_sz * 2, // Assembly
        33 => 4,                                   // AssemblyProcessor
        34 => 4 + 4 + 4,                           // AssemblyOS
        35 => 2 + 2 + 2 + 2 + 4 + blob_sz + str_sz * 2 + blob_sz, // AssemblyRef
        36 => 4 + simple(35),                      // AssemblyRefProcessor
        37 => 4 + 4 + 4 + simple(35),              // AssemblyRefOS
        38 => 4 + str_sz + blob_sz,                // File
        39 => 4 + 4 + str_sz * 2 + coded(2, &[38, 35, 39]), // ExportedType
        40 => 4 + 4 + str_sz + coded(2, &[38, 35, 39]), // ManifestResource
        41 => simple(2) + simple(2),               // NestedClass
        42 => 2 + 2 + coded(1, &[2, 6]) + str_sz,  // GenericParam
        43 => coded(1, &[6, 10]) + blob_sz,        // MethodSpec
        44 => simple(42) + coded(2, &[2, 1, 27]),  // GenericParamConstraint
        _ => 0,
    }
}

/// Parsed metadata streams and the `#~` tables header.
struct MetadataReader<'a> {
    tables: &'a [u8],
    strings: &'a [u8],
    string_index_size: usize,
    blob_index_size: usize,
    counts: [u32; 64],
    table_offsets: [usize; 64],
}

impl<'a> MetadataReader<'a> {
    fn new(data: &'a [u8], root_off: usize) -> Result<Self> {
        let sig = u32le(data, root_off)?;
        if sig != 0x424a_5342 {
            return Err("metadata root has an invalid signature (expected BSJB)".to_string());
        }
        let version_len = u32le(data, root_off + 12)? as usize;
        let mut pos = root_off + 16 + version_len;
        while pos % 4 != 0 {
            pos += 1;
        }
        let _flags = u16le(data, pos)?;
        pos += 2;
        let stream_count = u16le(data, pos)? as usize;
        pos += 2;

        let mut tables: Option<&'a [u8]> = None;
        let mut strings: Option<&'a [u8]> = None;
        for _ in 0..stream_count {
            let offset = u32le(data, pos)? as usize;
            let size = u32le(data, pos + 4)? as usize;
            let mut name_end = pos + 8;
            while name_end < data.len() && data[name_end] != 0 {
                name_end += 1;
            }
            let name = std::str::from_utf8(&data[pos + 8..name_end])
                .map_err(|e| format!("stream name is not valid UTF-8: {}", e))?;
            let stream = range(data, root_off + offset, size, "metadata stream")?;
            match name {
                "#~" | "#-" => tables = Some(stream),
                "#Strings" => strings = Some(stream),
                _ => {}
            }
            pos = name_end + 1;
            while pos % 4 != 0 {
                pos += 1;
            }
        }

        let tables =
            tables.ok_or_else(|| "metadata has no tables stream (#~ or #-)".to_string())?;
        let strings = strings.unwrap_or(&[]);
        if tables.len() < 24 {
            return Err("metadata tables stream is too short".to_string());
        }

        let heap_sizes = tables[6];
        let string_index_size = if heap_sizes & 0x01 != 0 { 4 } else { 2 };
        let guid_index_size = if heap_sizes & 0x02 != 0 { 4 } else { 2 };
        let blob_index_size = if heap_sizes & 0x04 != 0 { 4 } else { 2 };

        let valid = u64le(tables, 8)?;
        let mut counts = [0u32; 64];
        let mut data_pos = 24usize;
        for i in 0..64usize {
            if valid & (1u64 << i) != 0 {
                let count = u32le(tables, data_pos)?;
                data_pos += 4;
                counts[i] = count;
            }
        }
        let mut table_offsets = [0usize; 64];
        for i in 0..64usize {
            if valid & (1u64 << i) != 0 {
                table_offsets[i] = data_pos;
                data_pos += counts[i] as usize
                    * row_size(
                        i,
                        &counts,
                        string_index_size,
                        blob_index_size,
                        guid_index_size,
                    );
            }
        }

        Ok(MetadataReader {
            tables,
            strings,
            string_index_size,
            blob_index_size,
            counts,
            table_offsets,
        })
    }

    fn string(&self, index: usize) -> Result<String> {
        if index == 0 {
            return Ok(String::new());
        }
        let pos = index;
        if pos >= self.strings.len() {
            return Err(format!("metadata string index {} is out of range", index));
        }
        let end = self.strings[pos..]
            .iter()
            .position(|&b| b == 0)
            .map(|r| pos + r)
            .ok_or_else(|| "unterminated metadata string".to_string())?;
        String::from_utf8(self.strings[pos..end].to_vec())
            .map_err(|e| format!("metadata string is not UTF-8: {}", e))
    }

    fn read_string_index(&self, pos: &mut usize) -> Result<usize> {
        if self.string_index_size == 4 {
            let v = u32le(self.tables, *pos)? as usize;
            *pos += 4;
            Ok(v)
        } else {
            let v = u16le(self.tables, *pos)? as usize;
            *pos += 2;
            Ok(v)
        }
    }

    fn simple_index_size(&self, table: usize) -> usize {
        if self.counts[table] >= 0x10000 {
            4
        } else {
            2
        }
    }

    fn read_simple_index_value(&self, pos: &mut usize, table: usize) -> Result<u32> {
        if self.simple_index_size(table) == 4 {
            let v = u32le(self.tables, *pos)?;
            *pos += 4;
            Ok(v)
        } else {
            let v = u32::from(u16le(self.tables, *pos)?);
            *pos += 2;
            Ok(v)
        }
    }

    fn coded_index_size(&self, tag_bits: u32, tables: &[usize]) -> usize {
        let max = tables.iter().map(|&t| self.counts[t]).max().unwrap_or(0);
        if max < (1u32 << (16 - tag_bits)) {
            2
        } else {
            4
        }
    }

    fn extract(&self) -> Result<DotNetAssemblyInfo> {
        let mut info = DotNetAssemblyInfo {
            assemblies: Vec::new(),
            types: Vec::new(),
            methods: Vec::new(),
            native_dependencies: Vec::new(),
        };

        // Assembly definitions (table 32).
        let count = self.counts[32] as usize;
        if count > 0 {
            let mut pos = self.table_offsets[32];
            for _ in 0..count {
                pos += 4; // HashAlgId
                let major = u16le(self.tables, pos)?;
                let minor = u16le(self.tables, pos + 2)?;
                let build = u16le(self.tables, pos + 4)?;
                let revision = u16le(self.tables, pos + 6)?;
                pos += 8;
                pos += 4; // Flags
                pos += self.blob_index_size; // PublicKey
                let name = self.string(self.read_string_index(&mut pos)?)?;
                pos += self.string_index_size; // Culture
                info.assemblies.push(DotNetAssembly {
                    name,
                    version: format!("{}.{}.{}.{}", major, minor, build, revision),
                    is_definition: true,
                });
            }
        }

        // Assembly references (table 35).
        let count = self.counts[35] as usize;
        if count > 0 {
            let mut pos = self.table_offsets[35];
            for _ in 0..count {
                let major = u16le(self.tables, pos)?;
                let minor = u16le(self.tables, pos + 2)?;
                let build = u16le(self.tables, pos + 4)?;
                let revision = u16le(self.tables, pos + 6)?;
                pos += 8;
                pos += 4; // Flags
                pos += self.blob_index_size; // PublicKeyOrToken
                let name = self.string(self.read_string_index(&mut pos)?)?;
                pos += self.string_index_size; // Culture
                pos += self.blob_index_size; // HashValue
                info.assemblies.push(DotNetAssembly {
                    name,
                    version: format!("{}.{}.{}.{}", major, minor, build, revision),
                    is_definition: false,
                });
            }
        }

        // Type definitions (table 2), retaining MethodList starts for owner
        // resolution.
        let mut type_names: Vec<String> = Vec::new();
        let mut method_list_starts: Vec<u32> = Vec::new();
        let tcount = self.counts[2] as usize;
        if tcount > 0 {
            let mut pos = self.table_offsets[2];
            for _ in 0..tcount {
                pos += 4; // Flags
                let type_name = self.string(self.read_string_index(&mut pos)?)?;
                let namespace = self.string(self.read_string_index(&mut pos)?)?;
                pos += self.coded_index_size(2, &[2, 1, 27]); // Extends (TypeDefOrRef)
                pos += self.simple_index_size(4); // FieldList
                let method_list = self.read_simple_index_value(&mut pos, 6)?; // MethodList
                let full_name = if namespace.is_empty() {
                    type_name.clone()
                } else {
                    format!("{}.{}", namespace, type_name)
                };
                method_list_starts.push(method_list);
                type_names.push(full_name.clone());
                info.types.push(DotNetType { full_name });
            }
        }

        // Method definitions (table 6).
        let mcount = self.counts[6] as usize;
        if mcount > 0 {
            let mut pos = self.table_offsets[6];
            for _ in 0..mcount {
                pos += 4; // RVA
                pos += 2; // ImplFlags
                pos += 2; // Flags
                let name = self.string(self.read_string_index(&mut pos)?)?;
                pos += self.blob_index_size; // Signature
                pos += self.simple_index_size(8); // ParamList
                info.methods.push(DotNetMethod {
                    owner_type: String::new(),
                    name,
                });
            }
        }
        for (i, method) in info.methods.iter_mut().enumerate() {
            let row = (i + 1) as u32;
            method.owner_type = owner_type_for(&type_names, &method_list_starts, row);
        }

        // Module references (table 26) and P/Invoke impl maps (table 28).
        let mut module_refs: Vec<String> = Vec::new();
        let refcount = self.counts[26] as usize;
        if refcount > 0 {
            let mut pos = self.table_offsets[26];
            for _ in 0..refcount {
                module_refs.push(self.string(self.read_string_index(&mut pos)?)?);
            }
        }
        let icount = self.counts[28] as usize;
        if icount > 0 {
            let mut pos = self.table_offsets[28];
            for _ in 0..icount {
                pos += 2; // MappingFlags
                pos += self.coded_index_size(1, &[4, 6]); // MemberForwarded
                let import_name = self.string(self.read_string_index(&mut pos)?)?;
                let scope = self.read_simple_index_value(&mut pos, 26)? as usize; // ImportScope
                let module = module_refs
                    .get(scope.wrapping_sub(1))
                    .cloned()
                    .unwrap_or_default();
                info.native_dependencies.push(DotNetNativeDependency {
                    module,
                    entry_point: import_name,
                });
            }
        }

        Ok(info)
    }
}

fn owner_type_for(type_names: &[String], method_list_starts: &[u32], row: u32) -> String {
    for (i, &start) in method_list_starts.iter().enumerate() {
        let end = method_list_starts.get(i + 1).copied().unwrap_or(u32::MAX);
        if row >= start && row < end {
            return type_names.get(i).cloned().unwrap_or_default();
        }
    }
    String::new()
}
