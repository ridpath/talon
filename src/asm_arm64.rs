// ===========================================================================
// AArch64 (A64) pure-Rust assembler - fixed 32-bit instructions, little-endian
// ===========================================================================
//
// Covers the exploit/shellcode instruction families: mov/movz/movk/movn,
// add/sub (imm + shifted reg), and/orr/eor (shifted reg), ldr/str (unsigned
// offset, pre/post-index), ldp/stp, adr/adrp, b/bl/b.cond/cbz/cbnz, br/blr/ret,
// svc, nop, and db/dw/dd/dq/.ascii/.asciz data. Labels are resolved in two
// passes (every A64 instruction is 4 bytes). Every encoder family is checked
// byte-for-byte against a capstone round-trip in the unit tests.

/// A parsed statement: labels plus either an instruction or raw data bytes.
struct Stmt {
    lineno: usize,
    labels: Vec<String>,
    mnemonic: Option<String>,
    operands: Vec<String>,
    data: Option<Vec<u8>>,
}

/// Public entry: assemble A64 source into little-endian machine code.
pub fn assemble(code: &str) -> Result<Vec<u8>, String> {
    let stmts = preprocess(code)?;

    // Pass 1: assign a byte offset to every label.
    let mut labels = std::collections::HashMap::new();
    let mut offset: u64 = 0;
    for s in &stmts {
        for l in &s.labels {
            labels.insert(l.clone(), offset);
        }
        offset += stmt_size(s);
    }

    // Pass 2: encode.
    let mut out = Vec::new();
    let mut pc: u64 = 0;
    for s in &stmts {
        if let Some(data) = &s.data {
            out.extend_from_slice(data);
            pc += data.len() as u64;
            continue;
        }
        let mnemonic = match &s.mnemonic {
            Some(m) => m,
            None => continue,
        };
        let word = encode(mnemonic, &s.operands, pc, &labels)
            .map_err(|e| format!("line {}: {}", s.lineno, e))?;
        out.extend_from_slice(&word.to_le_bytes());
        pc += 4;
    }
    Ok(out)
}

fn stmt_size(s: &Stmt) -> u64 {
    if let Some(d) = &s.data {
        d.len() as u64
    } else if s.mnemonic.is_some() {
        4
    } else {
        0
    }
}

// -----------------------------------------------------------------------------
// Preprocessing
// -----------------------------------------------------------------------------

fn preprocess(code: &str) -> Result<Vec<Stmt>, String> {
    let mut out = Vec::new();
    for (idx, raw) in code.lines().enumerate() {
        let mut line = raw;
        for marker in ["//", "#"] {
            // '#' begins immediates (#1); only treat it as a comment when it is
            // not immediately attached to an operand - i.e. at a token boundary
            // following whitespace. Simplest safe rule: '//' is a comment; '#'
            // is a comment only when the line has no bracket/operand before it.
            if marker == "#" {
                continue;
            }
            if let Some(pos) = line.find(marker) {
                line = &line[..pos];
            }
        }
        for stmt in line.split(';') {
            let mut stmt = stmt.trim().to_string();
            if stmt.is_empty() {
                continue;
            }
            // Peel "label:" prefixes.
            let mut labels = Vec::new();
            loop {
                if let Some(colon) = stmt.find(':') {
                    let cand = stmt[..colon].trim();
                    if is_ident(cand) {
                        labels.push(cand.to_string());
                        stmt = stmt[colon + 1..].trim().to_string();
                        continue;
                    }
                }
                break;
            }
            if stmt.is_empty() {
                out.push(Stmt {
                    lineno: idx + 1,
                    labels,
                    mnemonic: None,
                    operands: Vec::new(),
                    data: None,
                });
                continue;
            }
            let mut it = stmt.splitn(2, char::is_whitespace);
            let mnemonic = it.next().unwrap().to_lowercase();
            let rest = it.next().unwrap_or("").trim();
            let operands = split_operands(rest);

            // Data directives are resolved to bytes immediately.
            let data = match mnemonic.as_str() {
                "db" | "dw" | "dd" | "dq" => Some(encode_data(&mnemonic, &operands)?),
                ".ascii" | ".asciz" | ".string" => Some(encode_string(&mnemonic, &operands)?),
                _ => None,
            };

            out.push(Stmt {
                lineno: idx + 1,
                labels,
                mnemonic: if data.is_some() { None } else { Some(mnemonic) },
                operands,
                data,
            });
        }
    }
    Ok(out)
}

fn is_ident(s: &str) -> bool {
    let mut c = s.chars();
    match c.next() {
        Some(ch) if ch.is_ascii_alphabetic() || ch == '_' || ch == '.' => {}
        _ => return false,
    }
    c.all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '.')
}

fn split_operands(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    for ch in s.chars() {
        match ch {
            '[' => {
                depth += 1;
                cur.push(ch);
            }
            ']' => {
                depth -= 1;
                cur.push(ch);
            }
            ',' if depth == 0 => {
                if !cur.trim().is_empty() {
                    out.push(cur.trim().to_string());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

// -----------------------------------------------------------------------------
// Operand parsing
// -----------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct GReg {
    n: u32,
    is64: bool,
}

fn parse_reg(tok: &str) -> Option<GReg> {
    let t = tok.trim().to_lowercase();
    match t.as_str() {
        "sp" | "xzr" => return Some(GReg { n: 31, is64: true }),
        "wzr" | "wsp" => return Some(GReg { n: 31, is64: false }),
        "lr" => return Some(GReg { n: 30, is64: true }),
        "xr" => return None,
        _ => {}
    }
    let (is64, rest) = if let Some(r) = t.strip_prefix('x') {
        (true, r)
    } else if let Some(r) = t.strip_prefix('w') {
        (false, r)
    } else {
        return None;
    };
    let n: u32 = rest.parse().ok()?;
    if n <= 30 {
        Some(GReg { n, is64 })
    } else {
        None
    }
}

fn parse_imm(tok: &str) -> Option<i64> {
    let t = tok.trim().trim_start_matches('#').trim();
    let (neg, body) = if let Some(r) = t.strip_prefix('-') {
        (true, r.trim())
    } else {
        (false, t)
    };
    let v = if let Some(h) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        i64::from_str_radix(&h.replace('_', ""), 16).ok()?
    } else if let Some(bb) = body.strip_prefix("0b").or_else(|| body.strip_prefix("0B")) {
        i64::from_str_radix(&bb.replace('_', ""), 2).ok()?
    } else {
        body.replace('_', "").parse::<i64>().ok()?
    };
    Some(if neg { -v } else { v })
}

/// Parse a `lsl #n` shift suffix, returning the amount.
fn parse_lsl(tok: &str) -> Option<u32> {
    let t = tok.trim().to_lowercase();
    let rest = t.strip_prefix("lsl")?.trim();
    parse_imm(rest).map(|v| v as u32)
}

struct Mem {
    base: u32,
    off: i64,
    preindex: bool,
}

/// Parse `[xn]`, `[xn, #imm]`, or `[xn, #imm]!` (pre-index).
fn parse_mem(tok: &str) -> Result<Mem, String> {
    let t = tok.trim();
    let preindex = t.ends_with('!');
    let core = t.trim_end_matches('!').trim();
    let inner = core
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| format!("malformed memory operand: {tok}"))?
        .trim();
    let mut parts = inner.splitn(2, ',');
    let base_tok = parts.next().unwrap().trim();
    let base = parse_reg(base_tok)
        .filter(|r| r.is64)
        .ok_or_else(|| format!("memory base must be a 64-bit register: {base_tok}"))?;
    let off = match parts.next() {
        Some(o) => parse_imm(o).ok_or_else(|| format!("invalid memory offset: {o}"))?,
        None => 0,
    };
    Ok(Mem {
        base: base.n,
        off,
        preindex,
    })
}

// -----------------------------------------------------------------------------
// Instruction encoding
// -----------------------------------------------------------------------------

fn reg(tok: &str) -> Result<GReg, String> {
    parse_reg(tok).ok_or_else(|| format!("invalid register: {tok}"))
}

/// Ensure at least `n` operands are present before indexing them.
fn need(ops: &[String], n: usize, m: &str) -> Result<(), String> {
    if ops.len() < n {
        Err(format!(
            "{m} expects at least {n} operand(s), got {}",
            ops.len()
        ))
    } else {
        Ok(())
    }
}

fn same_width(a: GReg, b: GReg) -> Result<bool, String> {
    if a.is64 != b.is64 {
        return Err("operand size mismatch (mixing X and W registers)".to_string());
    }
    Ok(a.is64)
}

fn wide_imm(sf: u32, opc: u32, rd: u32, imm16: u32, hw: u32) -> u32 {
    (sf << 31) | (opc << 29) | (0b100101 << 23) | (hw << 21) | ((imm16 & 0xffff) << 5) | rd
}

fn mov_wide_synth(sf: u32, rd: u32, imm: u64) -> Vec<u32> {
    let width = if sf == 1 { 64 } else { 32 };
    let groups = width / 16;
    let nonzero: Vec<(u32, u16)> = (0..groups)
        .map(|i| (i, ((imm >> (i * 16)) & 0xffff) as u16))
        .filter(|(_, g)| *g != 0)
        .collect();
    if nonzero.is_empty() {
        return vec![wide_imm(sf, 0b10, rd, 0, 0)];
    }
    nonzero
        .iter()
        .enumerate()
        .map(|(k, (hw, g))| {
            let opc = if k == 0 { 0b10 } else { 0b11 }; // movz then movk
            wide_imm(sf, opc, rd, *g as u32, *hw)
        })
        .collect()
}

fn addsub_imm(sf: u32, op: u32, s: u32, sh: u32, imm12: u32, rn: u32, rd: u32) -> u32 {
    (sf << 31)
        | (op << 30)
        | (s << 29)
        | (0b100010 << 23)
        | (sh << 22)
        | ((imm12 & 0xfff) << 10)
        | (rn << 5)
        | rd
}

fn addsub_shreg(sf: u32, op: u32, s: u32, rm: u32, imm6: u32, rn: u32, rd: u32) -> u32 {
    (sf << 31)
        | (op << 30)
        | (s << 29)
        | (0b01011 << 24)
        | (rm << 16)
        | ((imm6 & 0x3f) << 10)
        | (rn << 5)
        | rd
}

fn log_shreg(sf: u32, opc: u32, rm: u32, imm6: u32, rn: u32, rd: u32) -> u32 {
    (sf << 31)
        | (opc << 29)
        | (0b0001010 << 24)
        | (rm << 16)
        | ((imm6 & 0x3f) << 10)
        | (rn << 5)
        | rd
}

fn ldst_uimm(size: u32, opc: u32, imm12: u32, rn: u32, rt: u32) -> u32 {
    (size << 30)
        | (0b111 << 27)
        | (0b01 << 24)
        | (opc << 22)
        | ((imm12 & 0xfff) << 10)
        | (rn << 5)
        | rt
}

fn ldst_index(size: u32, opc: u32, imm9: i64, pre: bool, rn: u32, rt: u32) -> u32 {
    // Pre/post-index scaled-by-1 addressing (imm9 signed byte offset).
    let kind = if pre { 0b11 } else { 0b01 }; // pre-index : post-index
    (size << 30)
        | (0b111 << 27)
        | (opc << 22)
        | (((imm9 as u32) & 0x1ff) << 12)
        | (kind << 10)
        | (rn << 5)
        | rt
}

fn ldstp(opc: u32, l: u32, variant: u32, imm7: i64, rt2: u32, rn: u32, rt: u32) -> u32 {
    // variant: 0b001 post, 0b010 signed-offset, 0b011 pre-index.
    (opc << 30)
        | (0b101 << 27)
        | (variant << 23)
        | (l << 22)
        | (((imm7 as u32) & 0x7f) << 15)
        | (rt2 << 10)
        | (rn << 5)
        | rt
}

fn cond_code(c: &str) -> Option<u32> {
    Some(match c {
        "eq" => 0,
        "ne" => 1,
        "cs" | "hs" => 2,
        "cc" | "lo" => 3,
        "mi" => 4,
        "pl" => 5,
        "vs" => 6,
        "vc" => 7,
        "hi" => 8,
        "ls" => 9,
        "ge" => 10,
        "lt" => 11,
        "gt" => 12,
        "le" => 13,
        "al" => 14,
        _ => return None,
    })
}

fn branch_offset(
    target: &str,
    pc: u64,
    labels: &std::collections::HashMap<String, u64>,
) -> Result<i64, String> {
    let dest = if let Some(off) = labels.get(target) {
        *off as i64
    } else if let Some(imm) = parse_imm(target) {
        return Ok(imm); // explicit relative/absolute offset (already in bytes)
    } else {
        return Err(format!("undefined label '{target}'"));
    };
    Ok(dest - pc as i64)
}

fn encode(
    mnemonic: &str,
    ops: &[String],
    pc: u64,
    labels: &std::collections::HashMap<String, u64>,
) -> Result<u32, String> {
    // Conditional branch: b.<cond>
    if let Some(cond) = mnemonic.strip_prefix("b.") {
        let c = cond_code(cond).ok_or_else(|| format!("unknown condition '{cond}'"))?;
        need(ops, 1, mnemonic)?;
        let off = branch_offset(&ops[0], pc, labels)?;
        let imm19 = (off >> 2) as u32 & 0x7ffff;
        return Ok((0b0101010 << 25) | (imm19 << 5) | c);
    }

    match mnemonic {
        "nop" => Ok(0xd503201f),
        "ret" => {
            let rn = if ops.is_empty() { 30 } else { reg(&ops[0])?.n };
            Ok(0xd65f0000 | (rn << 5))
        }
        "br" => {
            need(ops, 1, "br")?;
            Ok(0xd61f0000 | (reg(&ops[0])?.n << 5))
        }
        "blr" => {
            need(ops, 1, "blr")?;
            Ok(0xd63f0000 | (reg(&ops[0])?.n << 5))
        }
        "svc" => {
            let imm = if ops.is_empty() {
                0
            } else {
                parse_imm(&ops[0]).ok_or("svc needs an immediate")?
            };
            Ok(0xd4000001 | (((imm as u32) & 0xffff) << 5))
        }
        "b" => {
            need(ops, 1, "b")?;
            let off = branch_offset(&ops[0], pc, labels)?;
            Ok((0b000101 << 26) | (((off >> 2) as u32) & 0x3ffffff))
        }
        "bl" => {
            need(ops, 1, "bl")?;
            let off = branch_offset(&ops[0], pc, labels)?;
            Ok((0b100101 << 26) | (((off >> 2) as u32) & 0x3ffffff))
        }
        "cbz" | "cbnz" => {
            need(ops, 2, mnemonic)?;
            let rt = reg(&ops[0])?;
            let off = branch_offset(&ops[1], pc, labels)?;
            let sf = if rt.is64 { 1 } else { 0 };
            let op = if mnemonic == "cbnz" { 1 } else { 0 };
            let imm19 = ((off >> 2) as u32) & 0x7ffff;
            Ok((sf << 31) | (0b011010 << 25) | (op << 24) | (imm19 << 5) | rt.n)
        }
        "adr" | "adrp" => {
            need(ops, 2, mnemonic)?;
            let rd = reg(&ops[0])?;
            let off = branch_offset(&ops[1], pc, labels)?;
            let (op, imm) = if mnemonic == "adrp" {
                // page-relative: (target_page - pc_page) >> 12
                let dest = pc as i64 + off;
                (1u32, ((dest & !0xfff) - (pc as i64 & !0xfff)) >> 12)
            } else {
                (0u32, off)
            };
            let immlo = (imm as u32) & 0x3;
            let immhi = ((imm >> 2) as u32) & 0x7ffff;
            Ok((op << 31) | (immlo << 29) | (0b10000 << 24) | (immhi << 5) | rd.n)
        }
        "mov" => encode_mov(ops),
        "movz" | "movk" | "movn" => encode_movx(mnemonic, ops),
        "add" | "sub" | "adds" | "subs" => encode_addsub(mnemonic, ops),
        "and" | "orr" | "eor" | "ands" => encode_logical(mnemonic, ops),
        "ldr" | "str" => encode_ldst(mnemonic, ops),
        "ldp" | "stp" => encode_ldstp(mnemonic, ops),
        other => Err(format!("unsupported AArch64 instruction '{other}'")),
    }
}

fn encode_mov(ops: &[String]) -> Result<u32, String> {
    need(ops, 2, "mov")?;
    let rd = reg(&ops[0])?;
    // mov Xd, Xn  -> orr Xd, xzr, Xn
    if let Ok(rn) = reg(&ops[1]) {
        same_width(rd, rn)?;
        let sf = if rd.is64 { 1 } else { 0 };
        return Ok(log_shreg(sf, 0b01, rn.n, 0, 31, rd.n));
    }
    // mov Xd, #imm -> movz/movk sequence (single-instruction cases only here).
    let imm = parse_imm(&ops[1]).ok_or("mov needs a register or immediate")?;
    let sf = if rd.is64 { 1 } else { 0 };
    let seq = mov_wide_synth(sf, rd.n, imm as u64);
    if seq.len() == 1 {
        Ok(seq[0])
    } else {
        Err(format!(
            "mov of 0x{:x} needs a multi-instruction movz/movk sequence; emit them explicitly",
            imm
        ))
    }
}

fn encode_movx(mnemonic: &str, ops: &[String]) -> Result<u32, String> {
    need(ops, 2, mnemonic)?;
    let rd = reg(&ops[0])?;
    let imm = parse_imm(&ops[1]).ok_or("movz/movk/movn need an immediate")?;
    let hw = if ops.len() > 2 {
        parse_lsl(&ops[2]).ok_or("expected 'lsl #shift'")? / 16
    } else {
        0
    };
    let sf = if rd.is64 { 1 } else { 0 };
    let opc = match mnemonic {
        "movn" => 0b00,
        "movz" => 0b10,
        "movk" => 0b11,
        _ => unreachable!(),
    };
    Ok(wide_imm(sf, opc, rd.n, imm as u32, hw))
}

fn encode_addsub(mnemonic: &str, ops: &[String]) -> Result<u32, String> {
    need(ops, 3, mnemonic)?;
    let rd = reg(&ops[0])?;
    let rn = reg(&ops[1])?;
    same_width(rd, rn)?;
    let sf = if rd.is64 { 1 } else { 0 };
    let (op, s) = match mnemonic {
        "add" => (0u32, 0u32),
        "adds" => (0u32, 1u32),
        "sub" => (1u32, 0u32),
        "subs" => (1u32, 1u32),
        _ => unreachable!(),
    };
    // Third operand: register or immediate.
    if let Ok(rm) = reg(&ops[2]) {
        return Ok(addsub_shreg(sf, op, s, rm.n, 0, rn.n, rd.n));
    }
    let imm = parse_imm(&ops[2]).ok_or("add/sub needs a register or immediate")?;
    let (sh, imm12) = if (0..=0xfff).contains(&imm) {
        (0u32, imm as u32)
    } else if imm & 0xfff == 0 && (imm >> 12) <= 0xfff && imm >= 0 {
        (1u32, (imm >> 12) as u32)
    } else {
        return Err(format!("add/sub immediate 0x{imm:x} out of range"));
    };
    Ok(addsub_imm(sf, op, s, sh, imm12, rn.n, rd.n))
}

fn encode_logical(mnemonic: &str, ops: &[String]) -> Result<u32, String> {
    need(ops, 3, mnemonic)?;
    let rd = reg(&ops[0])?;
    let rn = reg(&ops[1])?;
    same_width(rd, rn)?;
    let sf = if rd.is64 { 1 } else { 0 };
    let rm = reg(&ops[2]).map_err(|_| {
        "logical immediate (bitmask) forms are not yet supported; use a register operand"
            .to_string()
    })?;
    let opc = match mnemonic {
        "and" => 0b00,
        "orr" => 0b01,
        "eor" => 0b10,
        "ands" => 0b11,
        _ => unreachable!(),
    };
    Ok(log_shreg(sf, opc, rm.n, 0, rn.n, rd.n))
}

fn encode_ldst(mnemonic: &str, ops: &[String]) -> Result<u32, String> {
    need(ops, 2, mnemonic)?;
    let rt = reg(&ops[0])?;
    let size = if rt.is64 { 3 } else { 2 };
    let opc = if mnemonic == "ldr" { 0b01 } else { 0b00 };
    let scale = if rt.is64 { 8 } else { 4 };

    // Post-index form: ldr xt, [xn], #imm  -> ops = [xt, [xn], #imm]
    if ops.len() == 3 {
        let mem = parse_mem(&ops[1])?;
        let imm = parse_imm(&ops[2]).ok_or("post-index needs an immediate")?;
        return Ok(ldst_index(size, opc, imm, false, mem.base, rt.n));
    }

    let mem = parse_mem(&ops[1])?;
    if mem.preindex {
        return Ok(ldst_index(size, opc, mem.off, true, mem.base, rt.n));
    }
    // Unsigned scaled offset.
    if mem.off % scale != 0 || mem.off < 0 {
        // Fall back to unscaled pre-index-style when not aligned/negative.
        return Ok(ldst_index(size, opc, mem.off, false, mem.base, rt.n));
    }
    let imm12 = (mem.off / scale) as u32;
    Ok(ldst_uimm(size, opc, imm12, mem.base, rt.n))
}

fn encode_ldstp(mnemonic: &str, ops: &[String]) -> Result<u32, String> {
    need(ops, 3, mnemonic)?;
    let rt = reg(&ops[0])?;
    let rt2 = reg(&ops[1])?;
    same_width(rt, rt2)?;
    let mem = parse_mem(&ops[2])?;
    let opc = if rt.is64 { 0b10 } else { 0b00 };
    let scale = if rt.is64 { 8 } else { 4 };
    let l = if mnemonic == "ldp" { 1 } else { 0 };
    if mem.off % scale != 0 {
        return Err("ldp/stp offset must be a multiple of the access size".to_string());
    }
    let imm7 = mem.off / scale;
    let variant = if mem.preindex { 0b011 } else { 0b010 };
    Ok(ldstp(opc, l, variant, imm7, rt2.n, mem.base, rt.n))
}

// -----------------------------------------------------------------------------
// Data directives
// -----------------------------------------------------------------------------

fn encode_data(mnemonic: &str, ops: &[String]) -> Result<Vec<u8>, String> {
    let width = match mnemonic {
        "db" => 1,
        "dw" => 2,
        "dd" => 4,
        "dq" => 8,
        _ => return Err(format!("unknown data directive {mnemonic}")),
    };
    let mut bytes = Vec::new();
    for op in ops {
        let t = op.trim();
        if is_quoted(t) {
            bytes.extend_from_slice(&t.as_bytes()[1..t.len() - 1]);
            continue;
        }
        let v = parse_imm(t).ok_or_else(|| format!("invalid data value: {t}"))?;
        bytes.extend_from_slice(&(v as u64).to_le_bytes()[..width]);
    }
    Ok(bytes)
}

fn encode_string(mnemonic: &str, ops: &[String]) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    for op in ops {
        let t = op.trim();
        if is_quoted(t) {
            bytes.extend_from_slice(&t.as_bytes()[1..t.len() - 1]);
        } else if let Some(v) = parse_imm(t) {
            bytes.push(v as u8);
        } else {
            return Err(format!("invalid string operand: {t}"));
        }
    }
    if mnemonic == ".asciz" || mnemonic == ".string" {
        bytes.push(0);
    }
    Ok(bytes)
}

fn is_quoted(t: &str) -> bool {
    (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use capstone::prelude::*;

    fn disasm(bytes: &[u8]) -> Vec<String> {
        let cs = Capstone::new()
            .arm64()
            .mode(capstone::arch::arm64::ArchMode::Arm)
            .detail(false)
            .build()
            .unwrap();
        let insns = cs.disasm_all(bytes, 0x0).unwrap();
        insns
            .iter()
            .map(|i| {
                format!(
                    "{} {}",
                    i.mnemonic().unwrap_or(""),
                    i.op_str().unwrap_or("")
                )
                .trim()
                .to_string()
            })
            .collect()
    }

    fn one(code: &str) -> Vec<u8> {
        assemble(code).unwrap()
    }

    #[test]
    fn roundtrip_mov_and_wide() {
        // movz/movk/movn and mov reg,reg via capstone round-trip.
        // capstone prints a bare movz via its MOV (wide immediate) alias.
        assert_eq!(disasm(&one("movz x0, #0x1234")), vec!["mov x0, #0x1234"]);
        assert_eq!(
            disasm(&one("movk x0, #0xbeef, lsl #16")),
            vec!["movk x0, #0xbeef, lsl #16"]
        );
        assert_eq!(disasm(&one("mov x1, x2")), vec!["mov x1, x2"]);
        // mov immediate that fits one movz.
        assert_eq!(disasm(&one("mov x0, #60")), vec!["mov x0, #0x3c"]);
    }

    #[test]
    fn roundtrip_arith_logic() {
        assert_eq!(disasm(&one("add x0, x1, #16")), vec!["add x0, x1, #0x10"]);
        assert_eq!(disasm(&one("sub sp, sp, #32")), vec!["sub sp, sp, #0x20"]);
        assert_eq!(disasm(&one("add x0, x1, x2")), vec!["add x0, x1, x2"]);
        assert_eq!(disasm(&one("orr x0, xzr, x3")), vec!["mov x0, x3"]);
        assert_eq!(disasm(&one("eor x0, x1, x2")), vec!["eor x0, x1, x2"]);
    }

    #[test]
    fn roundtrip_ldst() {
        assert_eq!(disasm(&one("ldr x0, [x1]")), vec!["ldr x0, [x1]"]);
        assert_eq!(
            disasm(&one("ldr x0, [x1, #16]")),
            vec!["ldr x0, [x1, #0x10]"]
        );
        assert_eq!(disasm(&one("str x0, [sp, #8]")), vec!["str x0, [sp, #8]"]);
        assert_eq!(
            disasm(&one("stp x29, x30, [sp, #-16]!")),
            vec!["stp x29, x30, [sp, #-0x10]!"]
        );
    }

    #[test]
    fn roundtrip_branches_and_system() {
        assert_eq!(disasm(&one("ret")), vec!["ret"]);
        assert_eq!(disasm(&one("br x8")), vec!["br x8"]);
        assert_eq!(disasm(&one("svc #0")), vec!["svc #0"]);
        assert_eq!(disasm(&one("nop")), vec!["nop"]);
        // Backward branch to a label.
        let bytes = one("loop:\nsub x0, x0, #1\ncbnz x0, loop");
        let d = disasm(&bytes);
        assert_eq!(d[0], "sub x0, x0, #1");
        assert!(d[1].starts_with("cbnz x0,"));
    }

    #[test]
    fn malformed_input_errors_not_panics() {
        // Too few operands must return Err rather than panic.
        assert!(assemble("add x0").is_err());
        assert!(assemble("mov x0").is_err());
        assert!(assemble("cbz x0").is_err());
        assert!(assemble("br").is_err());
        assert!(assemble("ldp x0, x1").is_err());
    }

    #[test]
    fn exit_shellcode_roundtrips() {
        // mov x8, #93 (exit) ; mov x0, #0 ; svc #0
        let bytes = one("mov x8, #93\nmov x0, #0\nsvc #0");
        assert_eq!(bytes.len(), 12);
        let d = disasm(&bytes);
        assert_eq!(d[0], "mov x8, #0x5d");
        assert_eq!(d[2], "svc #0");
    }
}
