use crate::rop::arch::TargetArch;
use crate::rop::error::RopError;
use crate::rop::semantics::{
    deduplicate_pareto, lift_gadget_summary, resolve_x86_reg_canon, GadgetSummary, Reg,
    TerminalKind,
};
use capstone::arch::arm::{ArmInsn, ArmOperandType};
use capstone::arch::arm64::Arm64OperandType;
use capstone::arch::riscv::RiscVOperand;
use capstone::arch::x86::X86OperandType;
use capstone::arch::{ArchDetail, DetailsArchInsn};
use capstone::{Capstone, Insn, InsnGroupType};
use goblin::elf::program_header::{PF_X, PT_LOAD};
use goblin::pe::section_table::IMAGE_SCN_MEM_EXECUTE;
use goblin::Object;
use std::fs;
use std::thread;

/// An executable region extracted from ELF `PT_LOAD (PF_X)` or PE executable sections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutableSegment {
    pub name: Option<String>,
    pub file_offset: usize,
    pub vaddr: u64,
    pub data: Vec<u8>,
}

/// Configuration for backward gadget extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractionConfig {
    pub max_insns: usize,
    pub include_jop: bool,
    pub include_syscalls: bool,
    pub dedup: bool,
    pub base_addr_override: Option<u64>,
}

impl Default for ExtractionConfig {
    fn default() -> Self {
        Self {
            // Eight is the smallest cap that discovers the `__libc_csu_init`
            // argument bank, `pop rbx; pop rbp; pop r12; pop r13; pop r14;
            // pop r15; ret`, which is seven instructions. A cap of six silently
            // hides the widget and makes the ret2csu strategy unreachable on
            // exactly the binaries it exists for.
            max_insns: 8,
            include_jop: false,
            include_syscalls: true,
            dedup: true,
            base_addr_override: None,
        }
    }
}

impl ExtractionConfig {
    pub fn with_max_insns(mut self, max_insns: usize) -> Self {
        self.max_insns = max_insns.max(1);
        self
    }

    pub fn with_jop(mut self, include_jop: bool) -> Self {
        self.include_jop = include_jop;
        self
    }

    pub fn with_syscalls(mut self, include_syscalls: bool) -> Self {
        self.include_syscalls = include_syscalls;
        self
    }

    pub fn with_dedup(mut self, dedup: bool) -> Self {
        self.dedup = dedup;
        self
    }

    pub fn with_base_addr(mut self, base_addr: u64) -> Self {
        self.base_addr_override = Some(base_addr);
        self
    }
}

/// Verified, deterministically decoded gadget sequence ending at a valid terminator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawGadget {
    pub address: u64,
    pub bytes: Vec<u8>,
    pub insns: Vec<String>,
    pub asm: String,
    pub terminal: TerminalKind,
}

impl From<&GadgetSummary> for RawGadget {
    fn from(summary: &GadgetSummary) -> Self {
        Self {
            address: summary.address,
            bytes: summary.bytes.clone(),
            asm: summary.instructions.join(" ; "),
            insns: summary.instructions.clone(),
            terminal: summary.effect.terminal,
        }
    }
}

/// Read an ELF or PE binary from `path` and extract raw decoded gadgets solely from executable segments.
pub fn extract_from_path(
    path: &str,
    config: &ExtractionConfig,
) -> Result<(TargetArch, Vec<RawGadget>), RopError> {
    let mut raw_cfg = *config;
    raw_cfg.dedup = false;
    let (arch, summaries) = extract_summaries_from_path(path, &raw_cfg)?;
    let gadgets = summaries.iter().map(RawGadget::from).collect();
    Ok((arch, gadgets))
}

/// Parse ELF or PE binary bytes and extract raw decoded gadgets solely from executable segments.
pub fn extract_from_binary(
    bytes: &[u8],
    arch_override: Option<TargetArch>,
    config: &ExtractionConfig,
) -> Result<(TargetArch, Vec<RawGadget>), RopError> {
    let mut raw_cfg = *config;
    raw_cfg.dedup = false;
    let (arch, summaries) = extract_summaries_from_binary(bytes, arch_override, &raw_cfg)?;
    let gadgets = summaries.iter().map(RawGadget::from).collect();
    Ok((arch, gadgets))
}

/// Read an ELF or PE binary from `path` and extract semantically lifted, Pareto-deduplicated `GadgetSummary` values.
pub fn extract_summaries_from_path(
    path: &str,
    config: &ExtractionConfig,
) -> Result<(TargetArch, Vec<GadgetSummary>), RopError> {
    let bytes = fs::read(path).map_err(|e| RopError::BinaryParseFailed {
        path: path.to_string(),
        detail: e.to_string(),
    })?;
    extract_summaries_from_binary_named(Some(path), &bytes, None, config)
}

/// Parse ELF or PE binary bytes and extract semantically lifted, Pareto-deduplicated `GadgetSummary` values.
pub fn extract_summaries_from_binary(
    bytes: &[u8],
    arch_override: Option<TargetArch>,
    config: &ExtractionConfig,
) -> Result<(TargetArch, Vec<GadgetSummary>), RopError> {
    extract_summaries_from_binary_named(None, bytes, arch_override, config)
}

fn extract_summaries_from_binary_named(
    path: Option<&str>,
    bytes: &[u8],
    arch_override: Option<TargetArch>,
    config: &ExtractionConfig,
) -> Result<(TargetArch, Vec<GadgetSummary>), RopError> {
    let (arch, big_endian, segments) =
        extract_executable_segments(path, bytes, arch_override, config.base_addr_override)?;
    let gadgets = extract_from_segments(&segments, arch, big_endian, config)?;
    Ok((arch, gadgets))
}

/// Resolve executable segments (`PT_LOAD` with `PF_X` for ELF, `IMAGE_SCN_MEM_EXECUTE` sections for PE).
pub fn extract_executable_segments(
    path: Option<&str>,
    bytes: &[u8],
    arch_override: Option<TargetArch>,
    base_override: Option<u64>,
) -> Result<(TargetArch, bool, Vec<ExecutableSegment>), RopError> {
    let label = path.unwrap_or("<memory>").to_string();
    let obj = Object::parse(bytes).map_err(|e| RopError::BinaryParseFailed {
        path: label.clone(),
        detail: e.to_string(),
    })?;

    match obj {
        Object::Elf(elf) => {
            let arch = match arch_override {
                Some(a) => a,
                None => TargetArch::from_elf(&elf)?,
            };
            let big_endian = !elf.little_endian;

            let min_load_vaddr = elf
                .program_headers
                .iter()
                .filter(|ph| ph.p_type == PT_LOAD)
                .map(|ph| ph.p_vaddr)
                .min()
                .unwrap_or(0);

            let mut segments = Vec::new();
            for (idx, ph) in elf.program_headers.iter().enumerate() {
                if ph.p_type != PT_LOAD || (ph.p_flags & PF_X) == 0 || ph.p_filesz == 0 {
                    continue;
                }
                let start = usize::try_from(ph.p_offset).unwrap_or(usize::MAX);
                if start >= bytes.len() {
                    continue;
                }
                let end = start
                    .saturating_add(usize::try_from(ph.p_filesz).unwrap_or(usize::MAX))
                    .min(bytes.len());
                if start >= end {
                    continue;
                }

                let vaddr = match base_override {
                    Some(base) => base.saturating_add(ph.p_vaddr.saturating_sub(min_load_vaddr)),
                    None => ph.p_vaddr,
                };

                segments.push(ExecutableSegment {
                    name: Some(format!("PT_LOAD#{}", idx)),
                    file_offset: start,
                    vaddr,
                    data: bytes[start..end].to_vec(),
                });
            }

            if segments.is_empty() {
                return Err(RopError::NoExecutableSegments { path: label });
            }

            Ok((arch, big_endian, segments))
        }
        Object::PE(pe) => {
            let arch = match arch_override {
                Some(a) => a,
                None => TargetArch::from_pe(&pe)?,
            };
            let image_base = base_override.unwrap_or(pe.image_base as u64);

            let mut segments = Vec::new();
            for sec in &pe.sections {
                if (sec.characteristics & IMAGE_SCN_MEM_EXECUTE) == 0 || sec.size_of_raw_data == 0 {
                    continue;
                }
                let start = sec.pointer_to_raw_data as usize;
                if start >= bytes.len() {
                    continue;
                }
                let end = start
                    .saturating_add(sec.size_of_raw_data as usize)
                    .min(bytes.len());
                if start >= end {
                    continue;
                }

                let name = String::from_utf8_lossy(&sec.name)
                    .trim_end_matches('\0')
                    .to_string();
                let vaddr = image_base.saturating_add(sec.virtual_address as u64);

                segments.push(ExecutableSegment {
                    name: if name.is_empty() { None } else { Some(name) },
                    file_offset: start,
                    vaddr,
                    data: bytes[start..end].to_vec(),
                });
            }

            if segments.is_empty() {
                return Err(RopError::NoExecutableSegments { path: label });
            }

            Ok((arch, false, segments))
        }
        _ => Err(RopError::UnsupportedArch(
            "binary must be an ELF or PE executable".to_string(),
        )),
    }
}

/// Explicitly analyze a raw headerless byte slice and return `RawGadget` values.
pub fn analyze_bytes(
    code_bytes: &[u8],
    base_addr: u64,
    arch: TargetArch,
    big_endian: bool,
    config: &ExtractionConfig,
) -> Result<Vec<RawGadget>, RopError> {
    let mut raw_cfg = *config;
    raw_cfg.dedup = false;
    let summaries = analyze_bytes_semantic(code_bytes, base_addr, arch, big_endian, &raw_cfg)?;
    Ok(summaries.iter().map(RawGadget::from).collect())
}

/// Explicitly analyze a raw headerless byte slice into semantically lifted, Pareto-deduplicated `GadgetSummary` values.
pub fn analyze_bytes_semantic(
    code_bytes: &[u8],
    base_addr: u64,
    arch: TargetArch,
    big_endian: bool,
    config: &ExtractionConfig,
) -> Result<Vec<GadgetSummary>, RopError> {
    if code_bytes.is_empty() {
        return Ok(Vec::new());
    }
    let seg = ExecutableSegment {
        name: Some("<raw>".to_string()),
        file_offset: 0,
        vaddr: base_addr,
        data: code_bytes.to_vec(),
    };
    extract_from_segments(&[seg], arch, big_endian, config)
}

fn extract_from_segments(
    segments: &[ExecutableSegment],
    arch: TargetArch,
    big_endian: bool,
    config: &ExtractionConfig,
) -> Result<Vec<GadgetSummary>, RopError> {
    if config.max_insns == 0 {
        return Ok(Vec::new());
    }

    // Verify Capstone can be initialized before spawning worker scans.
    let _probe = arch.build_capstone(big_endian)?;

    let mut all_gadgets = Vec::new();
    for seg in segments {
        let seg_gadgets = scan_segment(seg, arch, big_endian, config)?;
        all_gadgets.extend(seg_gadgets);
    }

    all_gadgets.sort_by(|a, b| {
        a.address
            .cmp(&b.address)
            .then_with(|| a.bytes.cmp(&b.bytes))
    });
    all_gadgets.dedup_by(|a, b| a.address == b.address && a.bytes == b.bytes);

    if config.dedup {
        Ok(deduplicate_pareto(all_gadgets, arch.pointer_size()))
    } else {
        Ok(all_gadgets)
    }
}

fn scan_segment(
    seg: &ExecutableSegment,
    arch: TargetArch,
    big_endian: bool,
    config: &ExtractionConfig,
) -> Result<Vec<GadgetSummary>, RopError> {
    if seg.data.is_empty() {
        return Ok(Vec::new());
    }

    let step = arch.scan_step();
    let total_len = seg.data.len();

    let worker_count = if total_len >= 64 * 1024 {
        thread::available_parallelism()
            .map(|n| n.get().clamp(1, 8))
            .unwrap_or(1)
    } else {
        1
    };

    if worker_count <= 1 {
        let cs = arch.build_capstone(big_endian)?;
        return Ok(scan_range(&cs, seg, 0, total_len, arch, config));
    }

    // Partition candidate start offsets into aligned non-overlapping slices per worker.
    // Each worker constructs its own strictly local Capstone instance and reads shared `&[u8]`.
    let approx_chunk = ((total_len / worker_count).max(step) / step) * step;
    let chunk_stride = approx_chunk.max(step);

    let mut ranges = Vec::with_capacity(worker_count);
    let mut cursor = 0usize;
    while cursor < total_len {
        let next = if ranges.len() + 1 == worker_count {
            total_len
        } else {
            (cursor + chunk_stride).min(total_len)
        };
        ranges.push((cursor, next));
        cursor = next;
    }

    let results: Vec<Result<Vec<GadgetSummary>, RopError>> = thread::scope(|s| {
        let mut handles = Vec::with_capacity(ranges.len());
        for (lo, hi) in ranges {
            handles.push(s.spawn(move || {
                let cs = arch.build_capstone(big_endian)?;
                Ok(scan_range(&cs, seg, lo, hi, arch, config))
            }));
        }
        handles
            .into_iter()
            .map(|h| match h.join() {
                Ok(res) => res,
                Err(_) => Err(RopError::DisassemblerInitFailed(
                    "gadget extraction worker panicked".to_string(),
                )),
            })
            .collect()
    });

    let mut merged = Vec::new();
    for res in results {
        merged.extend(res?);
    }
    Ok(merged)
}

fn scan_range(
    cs: &Capstone,
    seg: &ExecutableSegment,
    lo: usize,
    hi: usize,
    arch: TargetArch,
    config: &ExtractionConfig,
) -> Vec<GadgetSummary> {
    let mut found = Vec::new();
    let step = arch.scan_step();
    let data = &seg.data;

    let mut pos = lo;
    while pos < hi {
        if let Some((term_end, terminal)) = detect_terminator(cs, seg, pos, arch, config) {
            extract_backward_at_terminator(
                cs, seg, pos, term_end, terminal, arch, config, &mut found,
            );
        }
        pos = pos.saturating_add(step);
        if pos > data.len() {
            break;
        }
    }

    found
}

fn detect_terminator(
    cs: &Capstone,
    seg: &ExecutableSegment,
    pos: usize,
    arch: TargetArch,
    config: &ExtractionConfig,
) -> Option<(usize, TerminalKind)> {
    let data = &seg.data;
    match arch {
        TargetArch::X86 | TargetArch::X64 => {
            let b0 = *data.get(pos)?;
            match b0 {
                0xc3 => Some((pos + 1, TerminalKind::Ret { imm_bytes: 0 })),
                0xcb => Some((pos + 1, TerminalKind::RetFar { imm_bytes: 0 })),
                0xc2 => {
                    if pos + 3 <= data.len() {
                        let imm = u16::from_le_bytes([data[pos + 1], data[pos + 2]]);
                        Some((pos + 3, TerminalKind::Ret { imm_bytes: imm }))
                    } else {
                        None
                    }
                }
                0xca => {
                    if pos + 3 <= data.len() {
                        let imm = u16::from_le_bytes([data[pos + 1], data[pos + 2]]);
                        Some((pos + 3, TerminalKind::RetFar { imm_bytes: imm }))
                    } else {
                        None
                    }
                }
                0x0f if config.include_syscalls && data.get(pos + 1) == Some(&0x05) => {
                    Some((pos + 2, TerminalKind::Syscall))
                }
                0x0f if config.include_syscalls
                    && arch == TargetArch::X86
                    && data.get(pos + 1) == Some(&0x34) =>
                {
                    Some((pos + 2, TerminalKind::Sysenter))
                }
                0xcd if config.include_syscalls && data.get(pos + 1) == Some(&0x80) => {
                    Some((pos + 2, TerminalKind::Int80))
                }
                0xff if config.include_jop => {
                    let window = &data[pos..(pos + 7).min(data.len())];
                    let insns = cs.disasm_count(window, seg.vaddr + pos as u64, 1).ok()?;
                    let insn = insns.as_ref().first()?;
                    let kind = classify_jop_terminator(cs, insn)?;
                    Some((pos + insn.len(), kind))
                }
                0x40..=0x4f
                    if arch == TargetArch::X64
                        && config.include_jop
                        && data.get(pos + 1) == Some(&0xff) =>
                {
                    let window = &data[pos..(pos + 8).min(data.len())];
                    let insns = cs.disasm_count(window, seg.vaddr + pos as u64, 1).ok()?;
                    let insn = insns.as_ref().first()?;
                    if insn.len() < 2 {
                        return None;
                    }
                    let kind = classify_jop_terminator(cs, insn)?;
                    Some((pos + insn.len(), kind))
                }
                _ => None,
            }
        }
        TargetArch::AArch64 | TargetArch::Arm | TargetArch::ArmThumb | TargetArch::RiscV64 => {
            let max_end = (pos + arch.max_insn_bytes()).min(data.len());
            if pos >= max_end {
                return None;
            }
            let insns = cs
                .disasm_count(&data[pos..max_end], seg.vaddr + pos as u64, 1)
                .ok()?;
            let insn = insns.as_ref().first()?;
            let kind = classify_risc_terminator(cs, insn, arch, config)?;
            Some((pos + insn.len(), kind))
        }
    }
}

fn classify_jop_terminator(cs: &Capstone, insn: &Insn<'_>) -> Option<TerminalKind> {
    let detail = cs.insn_detail(insn).ok()?;
    let groups = detail.groups();
    if has_group(groups, InsnGroupType::CS_GRP_PRIVILEGE)
        || has_group(groups, InsnGroupType::CS_GRP_BRANCH_RELATIVE)
        || has_group(groups, InsnGroupType::CS_GRP_IRET)
    {
        return None;
    }

    let ArchDetail::X86Detail(x86) = detail.arch_detail() else {
        return None;
    };
    let mut ops = x86.operands();
    let X86OperandType::Reg(reg_id) = ops.next()?.op_type else {
        return None;
    };
    let target_reg = resolve_x86_reg_canon(reg_id)?;

    if has_group(groups, InsnGroupType::CS_GRP_CALL) {
        Some(TerminalKind::IndirectCall(target_reg))
    } else if has_group(groups, InsnGroupType::CS_GRP_JUMP) {
        Some(TerminalKind::IndirectJmp(target_reg))
    } else {
        None
    }
}

fn extract_risc_first_reg(cs: &Capstone, insn: &Insn<'_>, arch: TargetArch) -> Option<Reg> {
    let detail = cs.insn_detail(insn).ok()?;
    match (arch, detail.arch_detail()) {
        (TargetArch::AArch64, ArchDetail::Arm64Detail(a64)) => {
            if let Some(op) = a64.operands().next() {
                if let Arm64OperandType::Reg(r) = op.op_type {
                    if let Some(name) = cs.reg_name(r) {
                        return map_risc_reg_name(&name);
                    }
                }
            }
            None
        }
        (TargetArch::Arm | TargetArch::ArmThumb, ArchDetail::ArmDetail(arm)) => {
            if let Some(op) = arm.operands().next() {
                if let ArmOperandType::Reg(r) = op.op_type {
                    if let Some(name) = cs.reg_name(r) {
                        return map_risc_reg_name(&name);
                    }
                }
            }
            None
        }
        (TargetArch::RiscV64, ArchDetail::RiscVDetail(rv)) => {
            for op in rv.operands() {
                if let RiscVOperand::Reg(r) = op {
                    if let Some(name) = cs.reg_name(r) {
                        return map_riscv_abi_reg_name(&name);
                    }
                }
            }
            None
        }
        _ => {
            let _ = ArmInsn::ARM_INS_INVALID;
            None
        }
    }
}

/// Maps RISC-V register names (ABI aliases such as `a0`, `ra`, `t0`, or raw
/// `xN`) to the canonical `Reg`. Capstone emits ABI aliases for RISC-V operands.
fn map_riscv_abi_reg_name(name: &str) -> Option<Reg> {
    let n = name.trim().to_ascii_lowercase();
    let num: u8 = match n.as_str() {
        "zero" => 0,
        "ra" => return Some(Reg::Lr),
        "sp" => return Some(Reg::Sp),
        "pc" => return Some(Reg::Pc),
        "gp" => 3,
        "tp" => 4,
        "t0" => 5,
        "t1" => 6,
        "t2" => 7,
        "s0" | "fp" => 8,
        "s1" => 9,
        "a0" => 10,
        "a1" => 11,
        "a2" => 12,
        "a3" => 13,
        "a4" => 14,
        "a5" => 15,
        "a6" => 16,
        "a7" => 17,
        "s2" => 18,
        "s3" => 19,
        "s4" => 20,
        "s5" => 21,
        "s6" => 22,
        "s7" => 23,
        "s8" => 24,
        "s9" => 25,
        "s10" => 26,
        "s11" => 27,
        "t3" => 28,
        "t4" => 29,
        "t5" => 30,
        "t6" => 31,
        other => {
            let rest = other.strip_prefix('x')?;
            rest.parse::<u8>().ok()?
        }
    };
    match num {
        0 => Some(Reg::X(0)),
        1 => Some(Reg::Lr),
        2 => Some(Reg::Sp),
        n => Some(Reg::X(n)),
    }
}

fn map_risc_reg_name(name: &str) -> Option<Reg> {
    let n = name.trim().to_ascii_lowercase();
    match n.as_str() {
        "sp" => Some(Reg::Sp),
        "lr" => Some(Reg::Lr),
        "pc" => Some(Reg::Pc),
        _ => {
            if let Some(rest) = n.strip_prefix('x').or_else(|| n.strip_prefix('r')) {
                rest.parse::<u8>().ok().map(Reg::X)
            } else {
                None
            }
        }
    }
}

fn classify_risc_terminator(
    cs: &Capstone,
    insn: &Insn<'_>,
    arch: TargetArch,
    config: &ExtractionConfig,
) -> Option<TerminalKind> {
    let mnemonic = insn.mnemonic()?.to_ascii_lowercase();
    if is_trap_mnemonic(&mnemonic) {
        return None;
    }
    let detail = cs.insn_detail(insn).ok()?;
    let groups = detail.groups();
    if has_group(groups, InsnGroupType::CS_GRP_PRIVILEGE)
        || has_group(groups, InsnGroupType::CS_GRP_IRET)
    {
        return None;
    }

    match arch {
        TargetArch::AArch64 => {
            if has_group(groups, InsnGroupType::CS_GRP_RET)
                || matches!(mnemonic.as_str(), "ret" | "retaa" | "retab")
            {
                return Some(TerminalKind::Ret { imm_bytes: 0 });
            }
            if config.include_syscalls && mnemonic == "svc" {
                return Some(TerminalKind::Svc);
            }
            if config.include_jop
                && matches!(
                    mnemonic.as_str(),
                    "br" | "blr" | "braa" | "brab" | "blraa" | "blrab"
                )
            {
                let reg = extract_risc_first_reg(cs, insn, arch)?;
                let kind = if mnemonic.starts_with("bl") {
                    TerminalKind::IndirectCall(reg)
                } else {
                    TerminalKind::IndirectJmp(reg)
                };
                return Some(kind);
            }
            None
        }
        TargetArch::Arm | TargetArch::ArmThumb => {
            let op_str = insn.op_str().unwrap_or("").to_ascii_lowercase();
            let is_uncond_ret = (mnemonic == "bx" && op_str.trim() == "lr")
                || (mnemonic == "mov" && op_str.replace(' ', "") == "pc,lr")
                || ((mnemonic.starts_with("pop") || mnemonic.starts_with("ldm"))
                    && (op_str.contains("pc")
                        && (mnemonic == "pop"
                            || mnemonic == "pop.w"
                            || mnemonic.starts_with("ldm"))));
            if (has_group(groups, InsnGroupType::CS_GRP_RET) && !is_conditional_arm(&mnemonic))
                || is_uncond_ret
            {
                return Some(TerminalKind::Ret { imm_bytes: 0 });
            }
            if config.include_syscalls && mnemonic == "svc" {
                return Some(TerminalKind::Svc);
            }
            if config.include_jop
                && !has_group(groups, InsnGroupType::CS_GRP_BRANCH_RELATIVE)
                && matches!(mnemonic.as_str(), "bx" | "blx")
            {
                let reg = extract_risc_first_reg(cs, insn, arch)?;
                return Some(if mnemonic == "blx" {
                    TerminalKind::IndirectCall(reg)
                } else {
                    TerminalKind::IndirectJmp(reg)
                });
            }
            None
        }
        TargetArch::RiscV64 => {
            let op_str = insn.op_str().unwrap_or("").to_ascii_lowercase();
            let is_ret = has_group(groups, InsnGroupType::CS_GRP_RET)
                || mnemonic == "ret"
                || (matches!(mnemonic.as_str(), "c.jr" | "jr") && op_str.trim() == "ra")
                || (mnemonic == "jalr" && op_str.replace(' ', "") == "zero,0(ra)");
            if is_ret {
                return Some(TerminalKind::Ret { imm_bytes: 0 });
            }
            if config.include_syscalls && mnemonic == "ecall" {
                return Some(TerminalKind::Ecall);
            }
            if config.include_jop
                && !has_group(groups, InsnGroupType::CS_GRP_BRANCH_RELATIVE)
                && matches!(mnemonic.as_str(), "jr" | "c.jr" | "jalr" | "c.jalr")
            {
                let reg = extract_risc_first_reg(cs, insn, arch)?;
                return Some(if mnemonic.contains("jal") {
                    TerminalKind::IndirectCall(reg)
                } else {
                    TerminalKind::IndirectJmp(reg)
                });
            }
            None
        }
        TargetArch::X86 | TargetArch::X64 => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_backward_at_terminator(
    cs: &Capstone,
    seg: &ExecutableSegment,
    term_pos: usize,
    term_end: usize,
    terminal: TerminalKind,
    arch: TargetArch,
    config: &ExtractionConfig,
    out: &mut Vec<GadgetSummary>,
) {
    let data = &seg.data;
    if term_end > data.len() || term_pos >= term_end {
        return;
    }

    let step = arch.scan_step();
    let max_back_bytes = config
        .max_insns
        .saturating_sub(1)
        .saturating_mul(arch.max_insn_bytes());
    let term_vaddr = seg.vaddr.saturating_add(term_pos as u64);
    let term_end_vaddr = seg.vaddr.saturating_add(term_end as u64);
    let expected_term_len = term_end - term_pos;

    let mut back = 0usize;
    while back <= max_back_bytes {
        if back > term_pos {
            break;
        }
        let start = term_pos - back;
        let slice = &data[start..term_end];
        let start_vaddr = seg.vaddr.saturating_add(start as u64);

        if let Ok(insns) = cs.disasm_all(slice, start_vaddr) {
            let list = insns.as_ref();
            if !list.is_empty() && list.len() <= config.max_insns {
                let consumed: usize = list.iter().map(|i| i.len()).sum();
                if consumed == slice.len() {
                    if let Some(last) = list.last() {
                        if last.address() == term_vaddr
                            && last.address().saturating_add(last.len() as u64) == term_end_vaddr
                            && last.len() == expected_term_len
                            && terminator_matches(arch, cs, last, terminal, config)
                        {
                            let prefix_ok = list[..list.len() - 1]
                                .iter()
                                .all(|insn| is_clean_prefix_insn(cs, insn));
                            if prefix_ok {
                                if let Some(summary) = lift_gadget_summary(
                                    arch,
                                    cs,
                                    list,
                                    start_vaddr,
                                    slice,
                                    terminal,
                                ) {
                                    out.push(summary);
                                }
                            }
                        }
                    }
                }
            }
        }

        back += step;
    }
}

fn terminator_matches(
    arch: TargetArch,
    cs: &Capstone,
    insn: &Insn<'_>,
    expected: TerminalKind,
    config: &ExtractionConfig,
) -> bool {
    let mnemonic = insn.mnemonic().unwrap_or("").to_ascii_lowercase();
    if is_trap_mnemonic(&mnemonic) {
        return false;
    }
    let Ok(detail) = cs.insn_detail(insn) else {
        return false;
    };
    let groups = detail.groups();
    if has_group(groups, InsnGroupType::CS_GRP_PRIVILEGE)
        || has_group(groups, InsnGroupType::CS_GRP_IRET)
    {
        return false;
    }

    match arch {
        TargetArch::X86 | TargetArch::X64 => match expected {
            TerminalKind::Ret { .. } => {
                has_group(groups, InsnGroupType::CS_GRP_RET) && mnemonic == "ret"
            }
            TerminalKind::RetFar { .. } => {
                has_group(groups, InsnGroupType::CS_GRP_RET)
                    && (mnemonic == "retf" || mnemonic == "retfq")
            }
            TerminalKind::Syscall => mnemonic == "syscall",
            TerminalKind::Sysenter => mnemonic == "sysenter",
            TerminalKind::Int80 => {
                mnemonic == "int" && insn.op_str().unwrap_or("").trim() == "0x80"
            }
            TerminalKind::IndirectJmp(_) | TerminalKind::IndirectCall(_) => {
                classify_jop_terminator(cs, insn) == Some(expected)
            }
            _ => false,
        },
        _ => classify_risc_terminator(cs, insn, arch, config) == Some(expected),
    }
}

fn is_clean_prefix_insn(cs: &Capstone, insn: &Insn<'_>) -> bool {
    let Some(mnemonic) = insn.mnemonic() else {
        return false;
    };
    let m_lower = mnemonic.to_ascii_lowercase();
    if is_trap_mnemonic(&m_lower) {
        return false;
    }

    let Ok(detail) = cs.insn_detail(insn) else {
        return false;
    };
    let groups = detail.groups();

    !has_group(groups, InsnGroupType::CS_GRP_JUMP)
        && !has_group(groups, InsnGroupType::CS_GRP_CALL)
        && !has_group(groups, InsnGroupType::CS_GRP_RET)
        && !has_group(groups, InsnGroupType::CS_GRP_INT)
        && !has_group(groups, InsnGroupType::CS_GRP_IRET)
        && !has_group(groups, InsnGroupType::CS_GRP_PRIVILEGE)
        && !has_group(groups, InsnGroupType::CS_GRP_BRANCH_RELATIVE)
}

fn has_group(groups: &[capstone::InsnGroupId], target: InsnGroupType::Type) -> bool {
    let raw = target as u8;
    groups.iter().any(|g| g.0 == raw)
}

fn is_trap_mnemonic(m: &str) -> bool {
    matches!(
        m,
        "ud0"
            | "ud1"
            | "ud2"
            | "ud2b"
            | "hlt"
            | "int1"
            | "int3"
            | "into"
            | "bound"
            | "icebp"
            | "brk"
            | "udf"
            | "ebreak"
            | "c.ebreak"
            | "wfi"
            | "illegal"
    )
}

fn is_conditional_arm(mnemonic: &str) -> bool {
    const SUFFIXES: [&str; 14] = [
        "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt",
    ];
    let base = mnemonic.strip_suffix(".w").unwrap_or(mnemonic);
    base == "bxgt" || base == "bxle" || SUFFIXES.iter().any(|s| base.ends_with(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_x64_two_segment_elf(text_bytes: &[u8], rodata_bytes: &[u8], pie: bool) -> Vec<u8> {
        let mut buf = vec![0u8; 0x3000];
        // e_ident: \x7FELF, ELFCLASS64(2), ELFDATA2LSB(1), EV_CURRENT(1)
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[6] = 1;
        // e_type: ET_DYN(3) or ET_EXEC(2)
        let e_type: u16 = if pie { 3 } else { 2 };
        buf[16..18].copy_from_slice(&e_type.to_le_bytes());
        // e_machine: EM_X86_64(62)
        buf[18..20].copy_from_slice(&62u16.to_le_bytes());
        // e_version: 1
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        let entry: u64 = if pie { 0x1000 } else { 0x401000 };
        buf[24..32].copy_from_slice(&entry.to_le_bytes());
        // e_phoff: 64
        buf[32..40].copy_from_slice(&64u64.to_le_bytes());
        // e_ehsize: 64, e_phentsize: 56, e_phnum: 2
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&2u16.to_le_bytes());

        let write_phdr = |b: &mut [u8],
                          idx: usize,
                          p_type: u32,
                          p_flags: u32,
                          p_off: u64,
                          p_vaddr: u64,
                          p_sz: u64| {
            let off = 64 + idx * 56;
            b[off..off + 4].copy_from_slice(&p_type.to_le_bytes());
            b[off + 4..off + 8].copy_from_slice(&p_flags.to_le_bytes());
            b[off + 8..off + 16].copy_from_slice(&p_off.to_le_bytes());
            b[off + 16..off + 24].copy_from_slice(&p_vaddr.to_le_bytes());
            b[off + 24..off + 32].copy_from_slice(&p_vaddr.to_le_bytes());
            b[off + 32..off + 40].copy_from_slice(&p_sz.to_le_bytes());
            b[off + 40..off + 48].copy_from_slice(&p_sz.to_le_bytes());
            b[off + 48..off + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        };

        // Program Header 0: RO data segment (headers + .rodata at file 0x2000; deliberately contains gadget bytes in non-X segment)
        let ro_vaddr: u64 = if pie { 0x0000 } else { 0x400000 };
        write_phdr(
            &mut buf, 0, PT_LOAD, 4, /* PF_R */
            0x0000, ro_vaddr, 0x1000,
        );
        // Program Header 1: RX code segment at file 0x1000
        let code_vaddr: u64 = if pie { 0x1000 } else { 0x401000 };
        write_phdr(
            &mut buf,
            1,
            PT_LOAD,
            5, /* PF_R | PF_X */
            0x1000,
            code_vaddr,
            text_bytes.len().max(0x100) as u64,
        );

        // Place decoy gadget bytes inside RO data segment at file offset 0x0200 (vaddr 0x400200 / 0x200)
        // Must NOT be extracted because segment 0 lacks PF_X!
        buf[0x200..0x200 + rodata_bytes.len()].copy_from_slice(rodata_bytes);
        // Place real executable bytes at file offset 0x1000
        buf[0x1000..0x1000 + text_bytes.len()].copy_from_slice(text_bytes);

        buf
    }

    #[test]
    fn test_ret_imm16_no_truncation_and_slice_validation() {
        // pop rdi (5f) ; ret 8 (c2 08 00)
        let code = [0x5f, 0xc2, 0x08, 0x00];
        let gadgets = analyze_bytes(
            &code,
            0x401000,
            TargetArch::X64,
            false,
            &ExtractionConfig::default(),
        )
        .expect("raw analysis succeeds");

        let full = gadgets
            .iter()
            .find(|g| g.address == 0x401000)
            .expect("gadget starting at 0x401000 found");
        assert_eq!(full.bytes, vec![0x5f, 0xc2, 0x08, 0x00]);
        assert_eq!(full.terminal, TerminalKind::Ret { imm_bytes: 8 });
        assert_eq!(full.insns, vec!["pop rdi", "ret 8"]);
    }

    #[test]
    fn test_pt_load_exec_filter_excludes_rodata_and_header_bytes() {
        // Text has: pop rsi (5e) ; ret (c3)
        // Rodata has: pop rdi (5f) ; ret (c3) -> must be excluded (non-executable PT_LOAD)
        let text = [0x5e, 0xc3];
        let rodata = [0x5f, 0xc3];
        let elf = build_x64_two_segment_elf(&text, &rodata, false);

        let (arch, gadgets) = extract_from_binary(&elf, None, &ExtractionConfig::default())
            .expect("ELF extraction succeeds");
        assert_eq!(arch, TargetArch::X64);
        assert!(gadgets
            .iter()
            .any(|g| g.address == 0x401000 && g.asm == "pop rsi ; ret"));
        assert!(
            gadgets.iter().all(|g| g.address >= 0x401000),
            "found gadget outside executable PT_LOAD: {:?}",
            gadgets
        );
    }

    #[test]
    fn test_pie_rebase_applies_base_override() {
        let text = [0x5f, 0xc3]; // pop rdi ; ret
        let elf = build_x64_two_segment_elf(&text, &[], true);
        let cfg = ExtractionConfig::default().with_base_addr(0x5555_5555_4000);

        let (arch, gadgets) = extract_from_binary(&elf, None, &cfg).expect("PIE ELF succeeds");
        assert_eq!(arch, TargetArch::X64);
        assert!(gadgets
            .iter()
            .any(|g| g.address == 0x5555_5555_5000 && g.asm == "pop rdi ; ret"));
    }

    #[test]
    fn test_trapping_and_branch_prefix_instructions_are_rejected() {
        // 0x0f 0x0b = ud2, followed by pop rax (58); ret (c3)
        // 0x74 0x02 = je +2, followed by pop rbx (5b); ret (c3)
        // 0xfa = cli, followed by pop rcx (59); ret (c3)
        // 0x0f 0x01 0xf8 = swapgs (privileged) followed by pop rdx (5a); ret (c3)
        let code = [
            0x0f, 0x0b, 0x58, 0xc3, // ud2 ; pop rax ; ret
            0x74, 0x02, 0x5b, 0xc3, // je ; pop rbx ; ret
            0xfa, 0x59, 0xc3, // cli ; pop rcx ; ret
            0x0f, 0x01, 0xf8, 0x5a, 0xc3, // swapgs ; pop rdx ; ret
        ];
        let gadgets = analyze_bytes(
            &code,
            0x1000,
            TargetArch::X64,
            false,
            &ExtractionConfig::default(),
        )
        .expect("analysis succeeds");

        assert!(gadgets.iter().all(|g| !g.asm.contains("ud2")));
        assert!(gadgets.iter().all(|g| !g.asm.contains("je")));
        assert!(gadgets.iter().all(|g| !g.asm.contains("cli")));
        assert!(gadgets.iter().all(|g| !g.asm.contains("swapgs")));
        assert!(gadgets.iter().any(|g| g.asm == "pop rax ; ret"));
        assert!(gadgets.iter().any(|g| g.asm == "pop rbx ; ret"));
        assert!(gadgets.iter().any(|g| g.asm == "pop rcx ; ret"));
        assert!(gadgets.iter().any(|g| g.asm == "pop rdx ; ret"));
    }

    #[test]
    fn test_aarch64_and_riscv64_ret_extraction() {
        // AArch64 LE: ldp x29, x30, [sp], #0x10 (fd 7b c1 a8) ; ret (c0 03 5f d6)
        let aarch64_code = [0xfd, 0x7b, 0xc1, 0xa8, 0xc0, 0x03, 0x5f, 0xd6];
        let aarch64_gadgets = analyze_bytes(
            &aarch64_code,
            0x400000,
            TargetArch::AArch64,
            false,
            &ExtractionConfig::default(),
        )
        .expect("AArch64 analysis succeeds");
        assert!(aarch64_gadgets.iter().any(|g| {
            g.address == 0x400000 && g.terminal == TerminalKind::Ret { imm_bytes: 0 }
        }));

        // RISC-V 64 LE: addi sp, sp, 16 (41 01 - compressed c.addi sp, 16) ; ret (67 80 00 00 = jalr zero, 0(ra))
        let rv_code = [0x41, 0x01, 0x67, 0x80, 0x00, 0x00];
        let rv_gadgets = analyze_bytes(
            &rv_code,
            0x10000,
            TargetArch::RiscV64,
            false,
            &ExtractionConfig::default(),
        )
        .expect("RISC-V analysis succeeds");
        assert!(rv_gadgets
            .iter()
            .any(|g| { g.address == 0x10000 && g.terminal == TerminalKind::Ret { imm_bytes: 0 } }));
    }

    #[test]
    fn test_extract_summaries_pareto_dedup_equivalence_and_determinism() {
        // ELF .text contains equivalent RAX-zeroing gadgets:
        // 0x401000: xor eax, eax ; ret (cost=25, byte mask {00, 10, 40}, LSB=0x00)
        // 0x40100a: xor rax, rax ; ret (cost=26, byte mask {00, 0a, 10, 40}) -> dominated by 0x401010!
        // 0x401010: sub eax, eax ; ret (cost=25, byte mask {00, 10, 40}, LSB=0x10) -> dominates 0x401000 & 0x40100a!
        let mut text = vec![0x90u8; 0x40];
        text[0x00..0x03].copy_from_slice(&[0x31, 0xc0, 0xc3]);
        text[0x0a..0x0e].copy_from_slice(&[0x48, 0x31, 0xc0, 0xc3]);
        text[0x10..0x13].copy_from_slice(&[0x29, 0xc0, 0xc3]);

        let elf = build_x64_two_segment_elf(&text, &[], false);
        let cfg = ExtractionConfig::default().with_max_insns(2);
        let (_arch, deduped_1) =
            extract_summaries_from_binary(&elf, None, &cfg).expect("semantic extraction succeeds");
        let (_arch, deduped_2) = extract_summaries_from_binary(&elf, None, &cfg)
            .expect("second extraction deterministic");
        assert_eq!(deduped_1, deduped_2);

        let zero_rax_addrs: Vec<u64> = deduped_1
            .iter()
            .filter(|g| g.effect.const_writes.get(&Reg::Rax) == Some(&0))
            .map(|g| g.address)
            .collect();
        assert_eq!(zero_rax_addrs, vec![0x401010]);
    }
}
