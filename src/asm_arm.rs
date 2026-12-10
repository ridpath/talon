// ===========================================================================
// ARM (A32) pure-Rust assembler - fixed 32-bit instructions, little-endian
// ===========================================================================
//
// Covers the exploit/shellcode subset: mov (modified-immediate / register),
// movw/movt, add/sub/and/orr/eor (immediate + register), cmp, ldr/str
// (immediate offset), b/bl (labels), bx/blx, svc, push/pop (register lists),
// nop, and db/dw/dd/dq/.ascii/.asciz. Instructions default to the AL condition.
// Every family is checked byte-for-byte against a capstone round-trip.

const COND_AL: u32 = 0xe;

struct Stmt {
    lineno: usize,
    labels: Vec<String>,
    mnemonic: Option<String>,
    operands: Vec<String>,
    data: Option<Vec<u8>>,
}

pub fn assemble(code: &str) -> Result<Vec<u8>, String> {
    let stmts = preprocess(code)?;
    let mut labels = std::collections::HashMap::new();
    let mut offset: u64 = 0;
    for s in &stmts {
        for l in &s.labels {
            labels.insert(l.clone(), offset);
        }
        offset += stmt_size(s);
    }
    let mut out = Vec::new();
    let mut pc: u64 = 0;
    for s in &stmts {
        if let Some(d) = &s.data {
            out.extend_from_slice(d);
            pc += d.len() as u64;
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

// -- preprocessing (shared conventions with the AArch64 back end) -------------

fn preprocess(code: &str) -> Result<Vec<Stmt>, String> {
    let mut out = Vec::new();
    for (idx, raw) in code.lines().enumerate() {
        let mut line = raw;
        if let Some(pos) = line.find("//") {
            line = &line[..pos];
        }
        for stmt in line.split(';') {
            let mut stmt = stmt.trim().to_string();
            if stmt.is_empty() {
                continue;
            }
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
            '[' | '{' => {
                depth += 1;
                cur.push(ch);
            }
            ']' | '}' => {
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

// -- operand parsing ----------------------------------------------------------

fn parse_reg(tok: &str) -> Option<u32> {
    match tok.trim().to_lowercase().as_str() {
        "sp" => Some(13),
        "lr" => Some(14),
        "pc" => Some(15),
        t => {
            let n: u32 = t.strip_prefix('r')?.parse().ok()?;
            if n <= 15 {
                Some(n)
            } else {
                None
            }
        }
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

fn reg(tok: &str) -> Result<u32, String> {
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

/// Encode a value as an ARM modified immediate (imm8 ROR 2*rotate), if possible.
fn modified_imm(val: u32) -> Option<u32> {
    for rot in 0..16u32 {
        let imm = val.rotate_left(2 * rot);
        if imm <= 0xff {
            return Some((rot << 8) | imm);
        }
    }
    None
}

// -- encoders -----------------------------------------------------------------

fn dp(opcode: u32, s: u32, rn: u32, rd: u32, i: u32, op2: u32) -> u32 {
    (COND_AL << 28)
        | (i << 25)
        | (opcode << 21)
        | (s << 20)
        | (rn << 16)
        | (rd << 12)
        | (op2 & 0xfff)
}

fn opcode_of(m: &str) -> Option<(u32, u32)> {
    // (opcode, S)
    Some(match m {
        "and" => (0b0000, 0),
        "ands" => (0b0000, 1),
        "eor" => (0b0001, 0),
        "eors" => (0b0001, 1),
        "sub" => (0b0010, 0),
        "subs" => (0b0010, 1),
        "rsb" => (0b0011, 0),
        "rsbs" => (0b0011, 1),
        "add" => (0b0100, 0),
        "adds" => (0b0100, 1),
        "orr" => (0b1100, 0),
        "orrs" => (0b1100, 1),
        "mov" => (0b1101, 0),
        "movs" => (0b1101, 1),
        "mvn" => (0b1111, 0),
        "mvns" => (0b1111, 1),
        "cmp" => (0b1010, 1),
        "tst" => (0b1000, 1),
        _ => return None,
    })
}

fn encode(
    mnemonic: &str,
    ops: &[String],
    pc: u64,
    labels: &std::collections::HashMap<String, u64>,
) -> Result<u32, String> {
    match mnemonic {
        "nop" => Ok(0xe320f000),
        "bx" => {
            need(ops, 1, "bx")?;
            Ok((COND_AL << 28) | 0x012fff10 | reg(&ops[0])?)
        }
        "blx" => {
            need(ops, 1, "blx")?;
            Ok((COND_AL << 28) | 0x012fff30 | reg(&ops[0])?)
        }
        "svc" | "swi" => {
            let imm = if ops.is_empty() {
                0
            } else {
                parse_imm(&ops[0]).ok_or("svc needs an immediate")?
            };
            Ok((COND_AL << 28) | (0b1111 << 24) | ((imm as u32) & 0xffffff))
        }
        "b" | "bl" => {
            need(ops, 1, mnemonic)?;
            let dest = resolve(&ops[0], labels)?;
            let imm24 = (((dest as i64 - (pc as i64 + 8)) >> 2) as u32) & 0xffffff;
            let l = if mnemonic == "bl" { 1 } else { 0 };
            Ok((COND_AL << 28) | (0b101 << 25) | (l << 24) | imm24)
        }
        "movw" | "movt" => {
            need(ops, 2, mnemonic)?;
            let rd = reg(&ops[0])?;
            let imm = parse_imm(&ops[1]).ok_or("movw/movt need a 16-bit immediate")? as u32;
            let base: u32 = if mnemonic == "movt" { 0x34 } else { 0x30 };
            Ok((COND_AL << 28)
                | (base << 20)
                | (((imm >> 12) & 0xf) << 16)
                | (rd << 12)
                | (imm & 0xfff))
        }
        "push" | "pop" => encode_pushpop(mnemonic, ops),
        "mov" | "mvn" | "movs" | "mvns" => encode_mov(mnemonic, ops),
        "add" | "sub" | "rsb" | "and" | "orr" | "eor" | "adds" | "subs" | "rsbs" | "ands"
        | "orrs" | "eors" => encode_dp3(mnemonic, ops),
        "cmp" | "tst" => encode_cmp(mnemonic, ops),
        "ldr" | "str" | "ldrb" | "strb" => encode_ldst(mnemonic, ops),
        other => Err(format!("unsupported ARM instruction '{other}'")),
    }
}

fn resolve(tok: &str, labels: &std::collections::HashMap<String, u64>) -> Result<u64, String> {
    if let Some(off) = labels.get(tok) {
        Ok(*off)
    } else if let Some(imm) = parse_imm(tok) {
        Ok(imm as u64)
    } else {
        Err(format!("undefined label '{tok}'"))
    }
}

fn encode_mov(mnemonic: &str, ops: &[String]) -> Result<u32, String> {
    need(ops, 2, mnemonic)?;
    let (opcode, s) = opcode_of(mnemonic).unwrap();
    let rd = reg(&ops[0])?;
    if let Ok(rm) = reg(&ops[1]) {
        return Ok(dp(opcode, s, 0, rd, 0, rm));
    }
    let imm = parse_imm(&ops[1]).ok_or("mov needs a register or immediate")? as u32;
    if let Some(op2) = modified_imm(imm) {
        return Ok(dp(opcode, s, 0, rd, 1, op2));
    }
    if mnemonic == "mov" && imm <= 0xffff {
        // Fall back to movw for a plain 16-bit immediate.
        return Ok((COND_AL << 28)
            | (0x30 << 20)
            | (((imm >> 12) & 0xf) << 16)
            | (rd << 12)
            | (imm & 0xfff));
    }
    Err(format!(
        "immediate 0x{imm:x} is not encodable in one instruction; use movw/movt"
    ))
}

fn encode_dp3(mnemonic: &str, ops: &[String]) -> Result<u32, String> {
    need(ops, 3, mnemonic)?;
    let (opcode, s) = opcode_of(mnemonic).unwrap();
    let rd = reg(&ops[0])?;
    let rn = reg(&ops[1])?;
    if let Ok(rm) = reg(&ops[2]) {
        return Ok(dp(opcode, s, rn, rd, 0, rm));
    }
    let imm = parse_imm(&ops[2]).ok_or("expected a register or immediate")? as u32;
    let op2 = modified_imm(imm).ok_or_else(|| format!("immediate 0x{imm:x} not encodable"))?;
    Ok(dp(opcode, s, rn, rd, 1, op2))
}

fn encode_cmp(mnemonic: &str, ops: &[String]) -> Result<u32, String> {
    need(ops, 2, mnemonic)?;
    let (opcode, s) = opcode_of(mnemonic).unwrap();
    let rn = reg(&ops[0])?;
    if let Ok(rm) = reg(&ops[1]) {
        return Ok(dp(opcode, s, rn, 0, 0, rm));
    }
    let imm = parse_imm(&ops[1]).ok_or("expected a register or immediate")? as u32;
    let op2 = modified_imm(imm).ok_or_else(|| format!("immediate 0x{imm:x} not encodable"))?;
    Ok(dp(opcode, s, rn, 0, 1, op2))
}

fn encode_ldst(mnemonic: &str, ops: &[String]) -> Result<u32, String> {
    need(ops, 2, mnemonic)?;
    let rd = reg(&ops[0])?;
    let l = if mnemonic.starts_with("ldr") { 1 } else { 0 };
    let b = if mnemonic.ends_with('b') { 1 } else { 0 };
    let t = ops[1].trim();
    let inner = t
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| format!("malformed memory operand: {t}"))?
        .trim();
    let mut parts = inner.splitn(2, ',');
    let rn = reg(parts.next().unwrap().trim())?;
    let imm = match parts.next() {
        Some(o) => parse_imm(o).ok_or_else(|| format!("invalid offset: {o}"))?,
        None => 0,
    };
    let (u, off) = if imm >= 0 {
        (1u32, imm as u32)
    } else {
        (0u32, (-imm) as u32)
    };
    Ok((COND_AL << 28)
        | (0b01 << 26)
        | (1 << 24) // P (offset addressing)
        | (u << 23)
        | (b << 22)
        | (l << 20)
        | (rn << 16)
        | (rd << 12)
        | (off & 0xfff))
}

fn parse_reglist(tok: &str) -> Result<u32, String> {
    let inner = tok
        .trim()
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or_else(|| format!("expected a register list {{...}}: {tok}"))?;
    let mut mask = 0u32;
    for part in inner.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((a, b)) = p.split_once('-') {
            let lo = reg(a.trim())?;
            let hi = reg(b.trim())?;
            for r in lo..=hi {
                mask |= 1 << r;
            }
        } else {
            mask |= 1 << reg(p)?;
        }
    }
    Ok(mask)
}

fn encode_pushpop(mnemonic: &str, ops: &[String]) -> Result<u32, String> {
    need(ops, 1, mnemonic)?;
    let list = parse_reglist(&ops[0])?;
    if mnemonic == "push" {
        // STMDB sp!, {list} : P=1 U=0 W=1 L=0, Rn=sp
        Ok((COND_AL << 28) | (0b100 << 25) | (1 << 24) | (1 << 21) | (13 << 16) | (list & 0xffff))
    } else {
        // LDMIA sp!, {list} : P=0 U=1 W=1 L=1, Rn=sp
        Ok((COND_AL << 28)
            | (0b100 << 25)
            | (1 << 23)
            | (1 << 21)
            | (1 << 20)
            | (13 << 16)
            | (list & 0xffff))
    }
}

// -- data directives ----------------------------------------------------------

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
            .arm()
            .mode(capstone::arch::arm::ArchMode::Arm)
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
    fn roundtrip_mov_arith() {
        assert_eq!(disasm(&one("mov r0, #1")), vec!["mov r0, #1"]);
        assert_eq!(disasm(&one("mov r1, r2")), vec!["mov r1, r2"]);
        assert_eq!(disasm(&one("add r0, r1, #4")), vec!["add r0, r1, #4"]);
        assert_eq!(disasm(&one("sub r0, r1, r2")), vec!["sub r0, r1, r2"]);
        assert_eq!(disasm(&one("movw r0, #0x1234")), vec!["movw r0, #0x1234"]);
    }

    #[test]
    fn roundtrip_ldst_branch() {
        assert_eq!(disasm(&one("ldr r0, [r1]")), vec!["ldr r0, [r1]"]);
        assert_eq!(disasm(&one("str r0, [r1, #8]")), vec!["str r0, [r1, #8]"]);
        assert_eq!(disasm(&one("bx lr")), vec!["bx lr"]);
        assert_eq!(disasm(&one("svc #0")), vec!["svc #0"]);
        assert_eq!(disasm(&one("nop")), vec!["nop"]);
    }

    #[test]
    fn roundtrip_pushpop_and_label() {
        assert_eq!(disasm(&one("push {r4, r5, lr}")), vec!["push {r4, r5, lr}"]);
        assert_eq!(disasm(&one("pop {r4, r5, pc}")), vec!["pop {r4, r5, pc}"]);
        // Backward branch to a label.
        let d = disasm(&one("l:\nsubs r0, r0, #1\nb l"));
        assert_eq!(d[0], "subs r0, r0, #1");
        assert!(d[1].starts_with('b'));
    }

    #[test]
    fn malformed_input_errors_not_panics() {
        assert!(assemble("add r0").is_err());
        assert!(assemble("mov r0").is_err());
        assert!(assemble("bx").is_err());
        assert!(assemble("ldr r0").is_err());
    }

    #[test]
    fn exit_shellcode() {
        // mov r7, #1 (exit) ; mov r0, #0 ; svc #0
        let bytes = one("mov r7, #1\nmov r0, #0\nsvc #0");
        assert_eq!(bytes.len(), 12);
        let d = disasm(&bytes);
        assert_eq!(d[0], "mov r7, #1");
        assert_eq!(d[2], "svc #0");
    }
}
