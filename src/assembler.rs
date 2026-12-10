// ===========================================================================
// ASSEMBLER - pure-Rust x86/x64 (iced-x86), multi-arch tier + optional keystone
// ===========================================================================
//
// Entry point: `assemble(arch, code) -> Result<Vec<u8>, String>`.
//
// x86 (16/32-bit) and x64 (64-bit) are assembled by a pure-Rust Intel-syntax
// front end feeding `iced_x86`'s CodeAssembler: multi-line input, labels with
// forward/backward branches, memory operands `[base + index*scale + disp]`, and
// `db`/`dw`/`dd`/`dq`/`.ascii`/`.asciz` data directives. No C toolchain is
// required for the default build. Unsupported mnemonics/architectures return a
// clear error - never fabricated bytes.

use iced_x86::code_asm::*;
use std::collections::HashMap;

/// Target bitness selected from the `arch` string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bitness {
    B16,
    B32,
    B64,
}

fn parse_bitness(arch: &str) -> Option<Bitness> {
    match arch.trim().to_lowercase().as_str() {
        "x86-16" | "x16" | "16" | "real" => Some(Bitness::B16),
        "x86" | "i386" | "i686" | "ia32" | "x32" | "32" => Some(Bitness::B32),
        "x64" | "x86-64" | "x86_64" | "amd64" | "em64t" | "64" => Some(Bitness::B64),
        _ => None,
    }
}

/// Assemble `code` for `arch`, returning the encoded machine-code bytes.
///
/// Supported today: `x86` (16/32-bit) and `x64` via the pure-Rust back end.
/// Other architectures route to keystone when built with `--features keystone`,
/// otherwise return a clear, actionable error.
pub fn assemble(arch: &str, code: &str) -> Result<Vec<u8>, String> {
    if let Some(b) = parse_bitness(arch) {
        return assemble_x86(b, code);
    }
    // Pure-Rust multi-architecture tier (no C toolchain required).
    match arch.trim().to_lowercase().as_str() {
        "aarch64" | "arm64" | "a64" => return crate::asm_arm64::assemble(code),
        "arm" | "arm32" | "armel" | "a32" => return crate::asm_arm::assemble(code),
        _ => {}
    }
    assemble_other(arch, code)
}

#[cfg(feature = "keystone")]
fn assemble_other(arch: &str, code: &str) -> Result<Vec<u8>, String> {
    keystone_assemble(arch, code)
}

#[cfg(not(feature = "keystone"))]
fn assemble_other(arch: &str, _code: &str) -> Result<Vec<u8>, String> {
    Err(format!(
        "asm(): architecture '{}' is not supported by the pure-Rust back end \
         (supported: x86, x64). Rebuild with --features keystone for full \
         multi-architecture assembly, or use shellcode()/raw bytes.",
        arch
    ))
}

/// Assemble `code` and reject the result if it contains any byte in `bad`.
///
/// On success returns the encoded bytes; otherwise reports how many bad bytes
/// were found and where, so the caller can rework the source (e.g. avoid NUL in
/// a strcpy sink).
pub fn assemble_clean(arch: &str, code: &str, bad: &[u8]) -> Result<Vec<u8>, String> {
    let bytes = assemble(arch, code)?;
    let offenders: Vec<(usize, u8)> = bytes
        .iter()
        .enumerate()
        .filter(|(_, b)| bad.contains(b))
        .map(|(i, b)| (i, *b))
        .collect();
    if offenders.is_empty() {
        return Ok(bytes);
    }
    let shown = offenders
        .iter()
        .take(8)
        .map(|(i, b)| format!("0x{:02x}@{}", b, i))
        .collect::<Vec<_>>()
        .join(", ");
    Err(format!(
        "asm_clean(): assembled code contains {} bad byte(s): {}{}",
        offenders.len(),
        shown,
        if offenders.len() > 8 { " " } else { "" }
    ))
}

#[cfg(feature = "keystone")]
fn keystone_assemble(arch: &str, code: &str) -> Result<Vec<u8>, String> {
    use keystone_engine::{Arch, Keystone, Mode};
    let (ks_arch, ks_mode) = match arch.trim().to_lowercase().as_str() {
        "arm" | "armel" | "arm32" => (Arch::ARM, Mode::ARM | Mode::LITTLE_ENDIAN),
        "thumb" | "armthumb" => (Arch::ARM, Mode::THUMB | Mode::LITTLE_ENDIAN),
        "aarch64" | "arm64" => (Arch::ARM64, Mode::LITTLE_ENDIAN),
        "mips" | "mips32" => (Arch::MIPS, Mode::MIPS32 | Mode::LITTLE_ENDIAN),
        "mips64" => (Arch::MIPS, Mode::MIPS64 | Mode::LITTLE_ENDIAN),
        "ppc" | "powerpc" => (Arch::PPC, Mode::PPC32 | Mode::BIG_ENDIAN),
        "ppc64" | "powerpc64" => (Arch::PPC, Mode::PPC64 | Mode::LITTLE_ENDIAN),
        "sparc" => (Arch::SPARC, Mode::SPARC32 | Mode::BIG_ENDIAN),
        "sparc64" => (Arch::SPARC, Mode::SPARC64 | Mode::BIG_ENDIAN),
        "systemz" | "s390x" => (Arch::SYSTEMZ, Mode::BIG_ENDIAN),
        other => {
            return Err(format!(
                "asm(): keystone back end does not support architecture '{other}' \
                 (available via keystone: arm, thumb, aarch64, mips, mips64, ppc, \
                 ppc64, sparc, sparc64, systemz)"
            ))
        }
    };
    let engine =
        Keystone::new(ks_arch, ks_mode).map_err(|e| format!("asm(): keystone init failed: {e}"))?;
    let result = engine
        .asm(code.to_string(), 0)
        .map_err(|e| format!("asm(): keystone error: {e}"))?;
    Ok(result.bytes)
}

fn bits(b: Bitness) -> u32 {
    match b {
        Bitness::B16 => 16,
        Bitness::B32 => 32,
        Bitness::B64 => 64,
    }
}

// -----------------------------------------------------------------------------
// Operand model
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpSize {
    Byte,
    Word,
    Dword,
    Qword,
}

#[derive(Clone, Copy)]
enum Reg {
    R8(AsmRegister8),
    R16(AsmRegister16),
    R32(AsmRegister32),
    R64(AsmRegister64),
}

#[derive(Clone)]
struct MemSpec {
    size: Option<OpSize>,
    base: Option<AsmRegister64>,
    index: Option<AsmRegister64>,
    scale: u32,
    disp: i64,
}

enum Operand {
    Reg(Reg),
    Imm(i64),
    Mem(MemSpec),
    Label(String),
}

// -----------------------------------------------------------------------------
// Register tables
// -----------------------------------------------------------------------------

fn parse_register(name: &str) -> Option<Reg> {
    let n = name.to_lowercase();
    Some(match n.as_str() {
        // 64-bit
        "rax" => Reg::R64(rax),
        "rbx" => Reg::R64(rbx),
        "rcx" => Reg::R64(rcx),
        "rdx" => Reg::R64(rdx),
        "rsi" => Reg::R64(rsi),
        "rdi" => Reg::R64(rdi),
        "rbp" => Reg::R64(rbp),
        "rsp" => Reg::R64(rsp),
        "r8" => Reg::R64(r8),
        "r9" => Reg::R64(r9),
        "r10" => Reg::R64(r10),
        "r11" => Reg::R64(r11),
        "r12" => Reg::R64(r12),
        "r13" => Reg::R64(r13),
        "r14" => Reg::R64(r14),
        "r15" => Reg::R64(r15),
        // 32-bit
        "eax" => Reg::R32(eax),
        "ebx" => Reg::R32(ebx),
        "ecx" => Reg::R32(ecx),
        "edx" => Reg::R32(edx),
        "esi" => Reg::R32(esi),
        "edi" => Reg::R32(edi),
        "ebp" => Reg::R32(ebp),
        "esp" => Reg::R32(esp),
        "r8d" => Reg::R32(r8d),
        "r9d" => Reg::R32(r9d),
        "r10d" => Reg::R32(r10d),
        "r11d" => Reg::R32(r11d),
        "r12d" => Reg::R32(r12d),
        "r13d" => Reg::R32(r13d),
        "r14d" => Reg::R32(r14d),
        "r15d" => Reg::R32(r15d),
        // 16-bit
        "ax" => Reg::R16(ax),
        "bx" => Reg::R16(bx),
        "cx" => Reg::R16(cx),
        "dx" => Reg::R16(dx),
        "si" => Reg::R16(si),
        "di" => Reg::R16(di),
        "bp" => Reg::R16(bp),
        "sp" => Reg::R16(sp),
        "r8w" => Reg::R16(r8w),
        "r9w" => Reg::R16(r9w),
        "r10w" => Reg::R16(r10w),
        "r11w" => Reg::R16(r11w),
        "r12w" => Reg::R16(r12w),
        "r13w" => Reg::R16(r13w),
        "r14w" => Reg::R16(r14w),
        "r15w" => Reg::R16(r15w),
        // 8-bit
        "al" => Reg::R8(al),
        "bl" => Reg::R8(bl),
        "cl" => Reg::R8(cl),
        "dl" => Reg::R8(dl),
        "sil" => Reg::R8(sil),
        "dil" => Reg::R8(dil),
        "bpl" => Reg::R8(bpl),
        "spl" => Reg::R8(spl),
        "ah" => Reg::R8(ah),
        "bh" => Reg::R8(bh),
        "ch" => Reg::R8(ch),
        "dh" => Reg::R8(dh),
        "r8b" => Reg::R8(r8b),
        "r9b" => Reg::R8(r9b),
        "r10b" => Reg::R8(r10b),
        "r11b" => Reg::R8(r11b),
        "r12b" => Reg::R8(r12b),
        "r13b" => Reg::R8(r13b),
        "r14b" => Reg::R8(r14b),
        "r15b" => Reg::R8(r15b),
        _ => return None,
    })
}

fn parse_base_index_reg(name: &str) -> Option<AsmRegister64> {
    match parse_register(name)? {
        Reg::R64(r) => Some(r),
        _ => None,
    }
}

// -----------------------------------------------------------------------------
// Immediate / operand parsing
// -----------------------------------------------------------------------------

fn parse_int(tok: &str) -> Option<i64> {
    let t = tok.trim();
    let (neg, body) = if let Some(rest) = t.strip_prefix('-') {
        (true, rest.trim())
    } else {
        (false, t)
    };
    let val = if let Some(h) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        i64::from_str_radix(&h.replace('_', ""), 16).ok()?
    } else if let Some(h) = body.strip_suffix('h').or_else(|| body.strip_suffix('H')) {
        // NASM-style trailing-h hex (must be all hex digits).
        i64::from_str_radix(&h.replace('_', ""), 16).ok()?
    } else if let Some(b) = body.strip_prefix("0b").or_else(|| body.strip_prefix("0B")) {
        i64::from_str_radix(&b.replace('_', ""), 2).ok()?
    } else {
        body.replace('_', "").parse::<i64>().ok()?
    };
    Some(if neg { -val } else { val })
}

fn parse_mem(expr: &str, size: Option<OpSize>) -> Result<MemSpec, String> {
    // Strip the surrounding brackets.
    let inner = expr
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| format!("malformed memory operand: {expr}"))?
        .trim();

    let mut spec = MemSpec {
        size,
        base: None,
        index: None,
        scale: 1,
        disp: 0,
    };

    // Split into additive terms, tracking sign.
    let mut term = String::new();
    let mut sign = 1i64;
    let mut terms: Vec<(i64, String)> = Vec::new();
    for c in inner.chars() {
        match c {
            '+' => {
                terms.push((sign, term.trim().to_string()));
                term.clear();
                sign = 1;
            }
            '-' => {
                terms.push((sign, term.trim().to_string()));
                term.clear();
                sign = -1;
            }
            _ => term.push(c),
        }
    }
    terms.push((sign, term.trim().to_string()));

    for (s, t) in terms {
        if t.is_empty() {
            continue;
        }
        if t.contains('*') {
            // index*scale (either order).
            let parts: Vec<&str> = t.split('*').map(|p| p.trim()).collect();
            if parts.len() != 2 {
                return Err(format!("malformed scaled index: {t}"));
            }
            let (reg_part, scale_part) = if parse_base_index_reg(parts[0]).is_some() {
                (parts[0], parts[1])
            } else {
                (parts[1], parts[0])
            };
            let reg = parse_base_index_reg(reg_part)
                .ok_or_else(|| format!("invalid index register: {reg_part}"))?;
            let scale =
                parse_int(scale_part).ok_or_else(|| format!("invalid scale: {scale_part}"))?;
            if ![1, 2, 4, 8].contains(&scale) {
                return Err(format!("scale must be 1/2/4/8, got {scale}"));
            }
            spec.index = Some(reg);
            spec.scale = scale as u32;
        } else if let Some(reg) = parse_base_index_reg(&t) {
            // Bare register: base if free, else index.
            if spec.base.is_none() {
                spec.base = Some(reg);
            } else if spec.index.is_none() {
                spec.index = Some(reg);
            } else {
                return Err(format!("too many registers in memory operand: {expr}"));
            }
        } else if let Some(d) = parse_int(&t) {
            spec.disp += s * d;
        } else {
            return Err(format!("unrecognized memory term: {t}"));
        }
    }

    if spec.base.is_none() && spec.index.is_none() {
        return Err(format!(
            "absolute [disp] memory operands are not yet supported: {expr}"
        ));
    }
    Ok(spec)
}

fn size_prefix(tok: &str) -> Option<(OpSize, usize)> {
    // Returns the size and the number of whitespace-joined words consumed.
    let lower = tok.to_lowercase();
    let mapping = [
        ("byte", OpSize::Byte),
        ("word", OpSize::Word),
        ("dword", OpSize::Dword),
        ("qword", OpSize::Qword),
    ];
    for (name, sz) in mapping {
        if lower == name {
            return Some((sz, 1));
        }
    }
    None
}

fn parse_operand(raw: &str) -> Result<Operand, String> {
    let mut s = raw.trim();
    if s.is_empty() {
        return Err("empty operand".to_string());
    }

    // Optional size prefix ("byte ptr [..]" / "qword [..]").
    let mut size: Option<OpSize> = None;
    {
        let mut words = s.split_whitespace();
        if let Some(first) = words.next() {
            if let Some((sz, _)) = size_prefix(first) {
                size = Some(sz);
                // Drop the size word and an optional "ptr".
                let rest = s[first.len()..].trim_start();
                let rest = rest
                    .strip_prefix("ptr")
                    .or_else(|| rest.strip_prefix("PTR"))
                    .map(|r| r.trim_start())
                    .unwrap_or(rest);
                s = rest;
            }
        }
    }

    if s.starts_with('[') {
        return Ok(Operand::Mem(parse_mem(s, size)?));
    }
    if let Some(reg) = parse_register(s) {
        return Ok(Operand::Reg(reg));
    }
    if let Some(i) = parse_int(s) {
        return Ok(Operand::Imm(i));
    }
    // Otherwise treat as a label reference (for jmp/call/jcc).
    if is_ident(s) {
        return Ok(Operand::Label(s.to_string()));
    }
    Err(format!("unrecognized operand: {raw}"))
}

fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' || c == '.' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
}

fn split_operands(s: &str) -> Vec<String> {
    // Split on commas, but not inside brackets.
    let mut out = Vec::new();
    let mut depth = 0;
    let mut cur = String::new();
    for c in s.chars() {
        match c {
            '[' => {
                depth += 1;
                cur.push(c);
            }
            ']' => {
                depth -= 1;
                cur.push(c);
            }
            ',' if depth == 0 => {
                out.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

// -----------------------------------------------------------------------------
// Line model
// -----------------------------------------------------------------------------

struct Line {
    lineno: usize,
    labels: Vec<String>,
    mnemonic: Option<String>,
    operands: Vec<String>,
}

fn preprocess(code: &str) -> Vec<Line> {
    let mut lines = Vec::new();
    for (idx, raw) in code.lines().enumerate() {
        // Comments start at '#' or '//' and run to end of line. ';' is a
        // statement separator (keystone/pwntools convention), not a comment.
        let mut line = raw;
        for marker in ["//", "#"] {
            if let Some(pos) = line.find(marker) {
                line = &line[..pos];
            }
        }

        // One source line may hold several ';'-separated statements.
        for stmt in line.split(';') {
            let mut stmt = stmt.trim().to_string();
            if stmt.is_empty() {
                continue;
            }

            // Peel leading "label:" prefixes (possibly several).
            let mut labels = Vec::new();
            loop {
                if let Some(colon) = stmt.find(':') {
                    let candidate = stmt[..colon].trim();
                    if is_ident(candidate) {
                        labels.push(candidate.to_string());
                        stmt = stmt[colon + 1..].trim().to_string();
                        continue;
                    }
                }
                break;
            }

            if stmt.is_empty() {
                lines.push(Line {
                    lineno: idx + 1,
                    labels,
                    mnemonic: None,
                    operands: Vec::new(),
                });
                continue;
            }

            let mut it = stmt.splitn(2, char::is_whitespace);
            let mnemonic = it.next().unwrap().to_lowercase();
            let rest = it.next().unwrap_or("").trim();
            let operands = if rest.is_empty() {
                Vec::new()
            } else {
                split_operands(rest)
            };
            lines.push(Line {
                lineno: idx + 1,
                labels,
                mnemonic: Some(mnemonic),
                operands,
            });
        }
    }
    lines
}

// -----------------------------------------------------------------------------
// Encoding
// -----------------------------------------------------------------------------

fn build_mem(m: &MemSpec) -> Result<AsmMemoryOperand, String> {
    // Combine base + index*scale + disp into an AsmMemoryOperand.
    let mut expr: AsmMemoryOperand = match (m.base, m.index) {
        (Some(b), Some(i)) => b + i * m.scale,
        (Some(b), None) => b + 0i64,
        (None, Some(i)) => i * m.scale,
        (None, None) => return Err("empty memory operand".to_string()),
    };
    if m.disp != 0 {
        expr = expr + m.disp;
    }
    Ok(match m.size {
        Some(OpSize::Byte) => byte_ptr(expr),
        Some(OpSize::Word) => word_ptr(expr),
        Some(OpSize::Dword) => dword_ptr(expr),
        Some(OpSize::Qword) => qword_ptr(expr),
        None => expr,
    })
}

fn assemble_x86(b: Bitness, code: &str) -> Result<Vec<u8>, String> {
    let mut a = CodeAssembler::new(bits(b)).map_err(|e| format!("asm() init failed: {e}"))?;
    let lines = preprocess(code);

    // Pass 1: create a label object per named label.
    let mut labels: HashMap<String, CodeLabel> = HashMap::new();
    for line in &lines {
        for name in &line.labels {
            labels
                .entry(name.clone())
                .or_insert_with(|| a.create_label());
        }
    }

    // Pass 2: emit.
    for line in &lines {
        for name in &line.labels {
            let lbl = labels.get_mut(name).unwrap();
            a.set_label(lbl)
                .map_err(|e| format!("line {}: label '{}': {}", line.lineno, name, e))?;
        }
        let mnemonic = match &line.mnemonic {
            Some(m) => m,
            None => continue,
        };
        emit_instruction(&mut a, b, mnemonic, &line.operands, &mut labels)
            .map_err(|e| format!("line {}: {}", line.lineno, e))?;
    }

    a.assemble(0)
        .map_err(|e| format!("asm() encode failed: {e}"))
}

macro_rules! ice {
    ($e:expr) => {
        $e.map_err(|err: IcedError| err.to_string())?
    };
}

fn emit_instruction(
    a: &mut CodeAssembler,
    bitness: Bitness,
    mnemonic: &str,
    ops: &[String],
    labels: &mut HashMap<String, CodeLabel>,
) -> Result<(), String> {
    // Data directives carry raw literals, not instruction operands - handle
    // them before the generic operand parser.
    match mnemonic {
        "db" | "dw" | "dd" | "dq" => return emit_data(a, mnemonic, ops),
        ".ascii" | ".asciz" | ".string" => return emit_string(a, mnemonic, ops),
        _ => {}
    }

    let parsed: Vec<Operand> = ops
        .iter()
        .map(|o| parse_operand(o))
        .collect::<Result<_, _>>()?;

    match (mnemonic, parsed.as_slice()) {
        // -- zero-operand ---------------------------------------------------
        ("nop", []) => ice!(a.nop()),
        ("ret", []) => ice!(a.ret()),
        ("leave", []) => ice!(a.leave()),
        ("syscall", []) => ice!(a.syscall()),
        ("sysenter", []) => ice!(a.sysenter()),
        ("int3", []) => ice!(a.int3()),
        ("hlt", []) => ice!(a.hlt()),
        ("ud2", []) => ice!(a.ud2()),
        ("cdq", []) => ice!(a.cdq()),
        ("cqo", []) => ice!(a.cqo()),
        ("cwde", []) => ice!(a.cwde()),
        ("pushfq", []) => ice!(a.pushfq()),
        ("popfq", []) => ice!(a.popfq()),

        // -- int imm --------------------------------------------------------
        ("int", [Operand::Imm(i)]) => ice!(a.int(*i as i32)),

        // -- push / pop -----------------------------------------------------
        ("push", [op]) => emit_push(a, op)?,
        ("pop", [op]) => emit_pop(a, op)?,

        // -- mov ------------------------------------------------------------
        ("mov", [d, s]) => emit_mov(a, d, s)?,
        ("lea", [Operand::Reg(d), Operand::Mem(m)]) => emit_lea(a, *d, m)?,

        // -- arithmetic / logic (reg/mem, reg/imm/mem) ----------------------
        ("add", [d, s]) => emit_arith(a, "add", d, s)?,
        ("sub", [d, s]) => emit_arith(a, "sub", d, s)?,
        ("and", [d, s]) => emit_arith(a, "and", d, s)?,
        ("or", [d, s]) => emit_arith(a, "or", d, s)?,
        ("xor", [d, s]) => emit_arith(a, "xor", d, s)?,
        ("cmp", [d, s]) => emit_arith(a, "cmp", d, s)?,
        ("test", [d, s]) => emit_test(a, d, s)?,

        // -- unary ----------------------------------------------------------
        ("inc", [op]) => emit_unary(a, "inc", op)?,
        ("dec", [op]) => emit_unary(a, "dec", op)?,
        ("neg", [op]) => emit_unary(a, "neg", op)?,
        ("not", [op]) => emit_unary(a, "not", op)?,

        // -- shifts (dst, imm8) ---------------------------------------------
        ("shl", [Operand::Reg(d), Operand::Imm(i)]) => emit_shift(a, "shl", *d, *i)?,
        ("shr", [Operand::Reg(d), Operand::Imm(i)]) => emit_shift(a, "shr", *d, *i)?,
        ("sar", [Operand::Reg(d), Operand::Imm(i)]) => emit_shift(a, "sar", *d, *i)?,

        // -- control flow (label / register targets) -----------------------
        (m, [Operand::Label(name)]) if is_branch(m) => {
            let lbl = *labels
                .get(name)
                .ok_or_else(|| format!("undefined label '{name}'"))?;
            emit_branch(a, m, lbl)?;
        }
        ("jmp", [Operand::Reg(Reg::R64(r))]) => ice!(a.jmp(*r)),
        ("call", [Operand::Reg(Reg::R64(r))]) => ice!(a.call(*r)),
        ("jmp", [Operand::Mem(m)]) => ice!(a.jmp(build_mem(m)?)),
        ("call", [Operand::Mem(m)]) => ice!(a.call(build_mem(m)?)),

        _ => {
            let _ = bitness;
            return Err(format!(
                "unsupported instruction '{}' with {} operand(s)",
                mnemonic,
                parsed.len()
            ));
        }
    }
    Ok(())
}

fn is_branch(m: &str) -> bool {
    matches!(
        m,
        "jmp"
            | "call"
            | "je"
            | "jne"
            | "jz"
            | "jnz"
            | "js"
            | "jns"
            | "jg"
            | "jge"
            | "jl"
            | "jle"
            | "ja"
            | "jae"
            | "jb"
            | "jbe"
            | "jo"
            | "jno"
            | "jc"
            | "jnc"
            | "jp"
            | "jnp"
            | "loop"
            | "loope"
            | "loopne"
            | "jcxz"
            | "jecxz"
            | "jrcxz"
    )
}

fn emit_branch(a: &mut CodeAssembler, m: &str, lbl: CodeLabel) -> Result<(), String> {
    match m {
        "jmp" => ice!(a.jmp(lbl)),
        "call" => ice!(a.call(lbl)),
        "je" | "jz" => ice!(a.je(lbl)),
        "jne" | "jnz" => ice!(a.jne(lbl)),
        "js" => ice!(a.js(lbl)),
        "jns" => ice!(a.jns(lbl)),
        "jg" => ice!(a.jg(lbl)),
        "jge" => ice!(a.jge(lbl)),
        "jl" => ice!(a.jl(lbl)),
        "jle" => ice!(a.jle(lbl)),
        "ja" => ice!(a.ja(lbl)),
        "jae" => ice!(a.jae(lbl)),
        "jb" => ice!(a.jb(lbl)),
        "jbe" => ice!(a.jbe(lbl)),
        "jo" => ice!(a.jo(lbl)),
        "jno" => ice!(a.jno(lbl)),
        "jc" => ice!(a.jb(lbl)),
        "jnc" => ice!(a.jae(lbl)),
        "jp" => ice!(a.jp(lbl)),
        "jnp" => ice!(a.jnp(lbl)),
        "loop" => ice!(a.loop_(lbl)),
        "loope" => ice!(a.loope(lbl)),
        "loopne" => ice!(a.loopne(lbl)),
        "jrcxz" => ice!(a.jrcxz(lbl)),
        "jecxz" => ice!(a.jecxz(lbl)),
        other => return Err(format!("unsupported branch '{other}'")),
    }
    Ok(())
}

fn emit_push(a: &mut CodeAssembler, op: &Operand) -> Result<(), String> {
    match op {
        Operand::Reg(Reg::R64(r)) => ice!(a.push(*r)),
        Operand::Reg(Reg::R16(r)) => ice!(a.push(*r)),
        Operand::Imm(i) => ice!(a.push(*i as i32)),
        Operand::Mem(m) => ice!(a.push(build_mem(m)?)),
        _ => return Err("invalid operand for push".to_string()),
    }
    Ok(())
}

fn emit_pop(a: &mut CodeAssembler, op: &Operand) -> Result<(), String> {
    match op {
        Operand::Reg(Reg::R64(r)) => ice!(a.pop(*r)),
        Operand::Reg(Reg::R16(r)) => ice!(a.pop(*r)),
        Operand::Mem(m) => ice!(a.pop(build_mem(m)?)),
        _ => return Err("invalid operand for pop".to_string()),
    }
    Ok(())
}

fn emit_mov(a: &mut CodeAssembler, d: &Operand, s: &Operand) -> Result<(), String> {
    match (d, s) {
        (Operand::Reg(Reg::R64(dr)), Operand::Imm(i)) => emit_mov_r64_imm(a, *dr, *i)?,
        (Operand::Reg(Reg::R32(dr)), Operand::Imm(i)) => ice!(a.mov(*dr, *i as u32)),
        (Operand::Reg(Reg::R16(dr)), Operand::Imm(i)) => ice!(a.mov(*dr, *i as u32)),
        (Operand::Reg(Reg::R8(dr)), Operand::Imm(i)) => ice!(a.mov(*dr, *i as u32)),
        (Operand::Reg(Reg::R64(dr)), Operand::Reg(Reg::R64(sr))) => ice!(a.mov(*dr, *sr)),
        (Operand::Reg(Reg::R32(dr)), Operand::Reg(Reg::R32(sr))) => ice!(a.mov(*dr, *sr)),
        (Operand::Reg(Reg::R16(dr)), Operand::Reg(Reg::R16(sr))) => ice!(a.mov(*dr, *sr)),
        (Operand::Reg(Reg::R8(dr)), Operand::Reg(Reg::R8(sr))) => ice!(a.mov(*dr, *sr)),
        (Operand::Reg(Reg::R64(dr)), Operand::Mem(m)) => ice!(a.mov(*dr, build_mem(m)?)),
        (Operand::Reg(Reg::R32(dr)), Operand::Mem(m)) => ice!(a.mov(*dr, build_mem(m)?)),
        (Operand::Reg(Reg::R16(dr)), Operand::Mem(m)) => ice!(a.mov(*dr, build_mem(m)?)),
        (Operand::Reg(Reg::R8(dr)), Operand::Mem(m)) => ice!(a.mov(*dr, build_mem(m)?)),
        (Operand::Mem(m), Operand::Reg(Reg::R64(sr))) => ice!(a.mov(build_mem(m)?, *sr)),
        (Operand::Mem(m), Operand::Reg(Reg::R32(sr))) => ice!(a.mov(build_mem(m)?, *sr)),
        (Operand::Mem(m), Operand::Reg(Reg::R16(sr))) => ice!(a.mov(build_mem(m)?, *sr)),
        (Operand::Mem(m), Operand::Reg(Reg::R8(sr))) => ice!(a.mov(build_mem(m)?, *sr)),
        (Operand::Mem(m), Operand::Imm(i)) => {
            let mem = build_mem(m)?;
            if m.size.is_none() {
                return Err("mov to memory with immediate requires a size (e.g. qword ptr)".into());
            }
            ice!(a.mov(mem, *i as i32))
        }
        _ => return Err("invalid operands for mov".to_string()),
    }
    Ok(())
}

/// `mov r64, imm`: emit the compact `mov r/m64, imm32` (sign-extended) when the
/// value fits in i32, otherwise `movabs r64, imm64`. iced's typed `mov` always
/// selects movabs for an `i64` argument, so the compact form is built directly.
fn emit_mov_r64_imm(a: &mut CodeAssembler, dr: AsmRegister64, i: i64) -> Result<(), String> {
    if i >= i32::MIN as i64 && i <= i32::MAX as i64 {
        let reg: iced_x86::Register = dr.into();
        let ins = iced_x86::Instruction::with2(iced_x86::Code::Mov_rm64_imm32, reg, i as i32)
            .map_err(|e| e.to_string())?;
        a.add_instruction(ins).map_err(|e| e.to_string())?;
    } else {
        a.mov(dr, i).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn emit_lea(a: &mut CodeAssembler, d: Reg, m: &MemSpec) -> Result<(), String> {
    let mem = build_mem(m)?;
    match d {
        Reg::R64(r) => ice!(a.lea(r, mem)),
        Reg::R32(r) => ice!(a.lea(r, mem)),
        Reg::R16(r) => ice!(a.lea(r, mem)),
        Reg::R8(_) => return Err("lea requires a 16/32/64-bit destination".to_string()),
    }
    Ok(())
}

macro_rules! arith_dispatch {
    ($a:expr, $op:expr, $d:expr, $s:expr, $( $name:literal => $m:ident ),+ $(,)?) => {
        match $op {
            $(
                $name => emit_arith_one!($a, $m, $d, $s),
            )+
            other => return Err(format!("unsupported arithmetic op '{other}'")),
        }
    };
}

macro_rules! emit_arith_one {
    ($a:expr, $m:ident, $d:expr, $s:expr) => {
        match ($d, $s) {
            (Operand::Reg(Reg::R64(dr)), Operand::Reg(Reg::R64(sr))) => ice!($a.$m(*dr, *sr)),
            (Operand::Reg(Reg::R32(dr)), Operand::Reg(Reg::R32(sr))) => ice!($a.$m(*dr, *sr)),
            (Operand::Reg(Reg::R16(dr)), Operand::Reg(Reg::R16(sr))) => ice!($a.$m(*dr, *sr)),
            (Operand::Reg(Reg::R8(dr)), Operand::Reg(Reg::R8(sr))) => ice!($a.$m(*dr, *sr)),
            (Operand::Reg(Reg::R64(dr)), Operand::Imm(i)) => ice!($a.$m(*dr, *i as i32)),
            (Operand::Reg(Reg::R32(dr)), Operand::Imm(i)) => ice!($a.$m(*dr, *i as i32)),
            (Operand::Reg(Reg::R16(dr)), Operand::Imm(i)) => ice!($a.$m(*dr, *i as i32)),
            (Operand::Reg(Reg::R8(dr)), Operand::Imm(i)) => ice!($a.$m(*dr, *i as i32)),
            (Operand::Reg(Reg::R64(dr)), Operand::Mem(m)) => ice!($a.$m(*dr, build_mem(m)?)),
            (Operand::Reg(Reg::R32(dr)), Operand::Mem(m)) => ice!($a.$m(*dr, build_mem(m)?)),
            (Operand::Reg(Reg::R16(dr)), Operand::Mem(m)) => ice!($a.$m(*dr, build_mem(m)?)),
            (Operand::Reg(Reg::R8(dr)), Operand::Mem(m)) => ice!($a.$m(*dr, build_mem(m)?)),
            (Operand::Mem(m), Operand::Reg(Reg::R64(sr))) => ice!($a.$m(build_mem(m)?, *sr)),
            (Operand::Mem(m), Operand::Reg(Reg::R32(sr))) => ice!($a.$m(build_mem(m)?, *sr)),
            (Operand::Mem(m), Operand::Reg(Reg::R16(sr))) => ice!($a.$m(build_mem(m)?, *sr)),
            (Operand::Mem(m), Operand::Reg(Reg::R8(sr))) => ice!($a.$m(build_mem(m)?, *sr)),
            (Operand::Mem(m), Operand::Imm(i)) => {
                if m.size.is_none() {
                    return Err(
                        "arithmetic on memory with an immediate requires a size (e.g. byte ptr)"
                            .to_string(),
                    );
                }
                ice!($a.$m(build_mem(m)?, *i as i32))
            }
            _ => return Err("invalid operands for arithmetic instruction".to_string()),
        }
    };
}

fn emit_arith(a: &mut CodeAssembler, op: &str, d: &Operand, s: &Operand) -> Result<(), String> {
    arith_dispatch!(a, op, d, s,
        "add" => add,
        "sub" => sub,
        "and" => and,
        "or" => or,
        "xor" => xor,
        "cmp" => cmp,
    );
    Ok(())
}

/// `test` has no `reg, mem` form (only `r/m, reg` and `r/m, imm`).
fn emit_test(a: &mut CodeAssembler, d: &Operand, s: &Operand) -> Result<(), String> {
    match (d, s) {
        (Operand::Reg(Reg::R64(dr)), Operand::Reg(Reg::R64(sr))) => ice!(a.test(*dr, *sr)),
        (Operand::Reg(Reg::R32(dr)), Operand::Reg(Reg::R32(sr))) => ice!(a.test(*dr, *sr)),
        (Operand::Reg(Reg::R16(dr)), Operand::Reg(Reg::R16(sr))) => ice!(a.test(*dr, *sr)),
        (Operand::Reg(Reg::R8(dr)), Operand::Reg(Reg::R8(sr))) => ice!(a.test(*dr, *sr)),
        (Operand::Reg(Reg::R64(dr)), Operand::Imm(i)) => ice!(a.test(*dr, *i as i32)),
        (Operand::Reg(Reg::R32(dr)), Operand::Imm(i)) => ice!(a.test(*dr, *i as i32)),
        (Operand::Reg(Reg::R16(dr)), Operand::Imm(i)) => ice!(a.test(*dr, *i as i32)),
        (Operand::Reg(Reg::R8(dr)), Operand::Imm(i)) => ice!(a.test(*dr, *i as i32)),
        (Operand::Mem(m), Operand::Reg(Reg::R64(sr))) => ice!(a.test(build_mem(m)?, *sr)),
        (Operand::Mem(m), Operand::Reg(Reg::R32(sr))) => ice!(a.test(build_mem(m)?, *sr)),
        (Operand::Mem(m), Operand::Reg(Reg::R16(sr))) => ice!(a.test(build_mem(m)?, *sr)),
        (Operand::Mem(m), Operand::Reg(Reg::R8(sr))) => ice!(a.test(build_mem(m)?, *sr)),
        (Operand::Mem(m), Operand::Imm(i)) => {
            if m.size.is_none() {
                return Err("test on memory with an immediate requires a size".to_string());
            }
            ice!(a.test(build_mem(m)?, *i as i32))
        }
        _ => return Err("invalid operands for test".to_string()),
    }
    Ok(())
}

fn emit_unary(a: &mut CodeAssembler, op: &str, operand: &Operand) -> Result<(), String> {
    macro_rules! one {
        ($m:ident) => {
            match operand {
                Operand::Reg(Reg::R64(r)) => ice!(a.$m(*r)),
                Operand::Reg(Reg::R32(r)) => ice!(a.$m(*r)),
                Operand::Reg(Reg::R16(r)) => ice!(a.$m(*r)),
                Operand::Reg(Reg::R8(r)) => ice!(a.$m(*r)),
                Operand::Mem(m) => {
                    if m.size.is_none() {
                        return Err(format!("{} on memory requires a size", op));
                    }
                    ice!(a.$m(build_mem(m)?))
                }
                _ => return Err(format!("invalid operand for {op}")),
            }
        };
    }
    match op {
        "inc" => one!(inc),
        "dec" => one!(dec),
        "neg" => one!(neg),
        "not" => one!(not),
        other => return Err(format!("unsupported unary op '{other}'")),
    }
    Ok(())
}

fn emit_shift(a: &mut CodeAssembler, op: &str, d: Reg, imm: i64) -> Result<(), String> {
    let sh = imm as u32;
    macro_rules! one {
        ($m:ident) => {
            match d {
                Reg::R64(r) => ice!(a.$m(r, sh)),
                Reg::R32(r) => ice!(a.$m(r, sh)),
                Reg::R16(r) => ice!(a.$m(r, sh)),
                Reg::R8(r) => ice!(a.$m(r, sh)),
            }
        };
    }
    match op {
        "shl" => one!(shl),
        "shr" => one!(shr),
        "sar" => one!(sar),
        other => return Err(format!("unsupported shift '{other}'")),
    }
    Ok(())
}

fn emit_data(a: &mut CodeAssembler, mnemonic: &str, ops: &[String]) -> Result<(), String> {
    let width = match mnemonic {
        "db" => 1,
        "dw" => 2,
        "dd" => 4,
        "dq" => 8,
        _ => return Err(format!("unknown data directive '{mnemonic}'")),
    };
    let mut bytes = Vec::new();
    for op in ops {
        let t = op.trim();
        if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
            || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
        {
            bytes.extend_from_slice(&t.as_bytes()[1..t.len() - 1]);
            continue;
        }
        let v = parse_int(t).ok_or_else(|| format!("invalid data value: {t}"))?;
        let le = (v as u64).to_le_bytes();
        bytes.extend_from_slice(&le[..width]);
    }
    a.db(&bytes).map_err(|e| e.to_string())
}

fn emit_string(a: &mut CodeAssembler, mnemonic: &str, ops: &[String]) -> Result<(), String> {
    let mut bytes = Vec::new();
    for op in ops {
        let t = op.trim();
        if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
            || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
        {
            bytes.extend_from_slice(&t.as_bytes()[1..t.len() - 1]);
        } else if let Some(v) = parse_int(t) {
            bytes.push(v as u8);
        } else {
            return Err(format!("invalid string operand: {t}"));
        }
    }
    if mnemonic == ".asciz" || mnemonic == ".string" {
        bytes.push(0);
    }
    a.db(&bytes).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_arch_errors_clearly() {
        let err = assemble("sparc", "nop").unwrap_err();
        assert!(err.contains("not supported"));
    }

    #[test]
    fn x64_exit_syscall() {
        // mov rax, 60 ; xor rdi, rdi ; syscall
        let out = assemble("x64", "mov rax, 60\nxor rdi, rdi\nsyscall").unwrap();
        assert_eq!(
            out,
            vec![0x48, 0xc7, 0xc0, 0x3c, 0x00, 0x00, 0x00, 0x48, 0x31, 0xff, 0x0f, 0x05]
        );
    }

    #[test]
    fn x64_labels_and_loop() {
        // A tiny decode-style loop with a backward branch.
        let code = "xor rcx, rcx\nmov cl, 4\nloop_start:\nxor byte ptr [rsi + rcx - 1], 0x41\nloop loop_start";
        let out = assemble("x64", code).unwrap();
        assert!(!out.is_empty());
        // loop encodes as E2 with a negative rel8.
        assert!(out.windows(1).any(|w| w[0] == 0xe2));
    }

    #[test]
    fn comments_and_separators() {
        // '#' and '//' are comments; ';' separates statements.
        let out = assemble("x64", "nop # a comment\n// full line\nret").unwrap();
        assert_eq!(out, vec![0x90, 0xc3]);
    }

    #[test]
    fn semicolon_separated_one_liner() {
        let out = assemble("x64", "mov rax, 60; xor rdi, rdi; syscall").unwrap();
        assert_eq!(
            out,
            vec![0x48, 0xc7, 0xc0, 0x3c, 0x00, 0x00, 0x00, 0x48, 0x31, 0xff, 0x0f, 0x05]
        );
    }

    #[test]
    fn data_directives() {
        let out = assemble("x64", "db 0x41, 0x42\n.asciz \"hi\"").unwrap();
        assert_eq!(out, vec![0x41, 0x42, b'h', b'i', 0x00]);
    }

    #[test]
    fn x86_32bit_mov() {
        let out = assemble("x86", "mov eax, 1").unwrap();
        assert_eq!(out, vec![0xb8, 0x01, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn asm_clean_detects_and_passes() {
        // `mov rax, 60` encodes with NUL bytes -> rejected when NUL is bad.
        let err = assemble_clean("x64", "mov rax, 60", &[0x00]).unwrap_err();
        assert!(err.contains("bad byte"));
        // A NUL-free sequence passes the same filter.
        let ok = assemble_clean("x64", "xor rax, rax; syscall", &[0x00]).unwrap();
        assert!(!ok.contains(&0x00));
        assert_eq!(ok, vec![0x48, 0x31, 0xc0, 0x0f, 0x05]);
    }
}
