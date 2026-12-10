use crate::rop::arch::TargetArch;
use crate::rop::error::Reg as DiagnosticReg;
use capstone::arch::arm::{ArmCC, ArmInsn, ArmInsnDetail, ArmOperand, ArmOperandType, ArmReg};
use capstone::arch::arm64::{
    Arm64Insn, Arm64InsnDetail, Arm64Operand, Arm64OperandType, Arm64Reg, Arm64Shift,
};
use capstone::arch::riscv::{RiscVInsn, RiscVOperand, RiscVReg};
use capstone::arch::x86::{X86Insn, X86InsnDetail, X86Operand, X86OperandType, X86Reg};
use capstone::arch::{ArchDetail, DetailsArchInsn};
use capstone::{Capstone, Insn, InsnGroupType, RegId, RegIdInt};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Maximum Pareto representatives retained per canonical `(Effect)` equivalence class.
const MAX_PARETO_PER_CLASS: usize = 16;

/// Canonical register identifier across supported ISAs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reg {
    // x86 / x86_64 GP + stack/frame/IP
    Rax,
    Rbx,
    Rcx,
    Rdx,
    Rsi,
    Rdi,
    Rbp,
    Rsp,
    R8,
    R9,
    R10,
    R11,
    R12,
    R13,
    R14,
    R15,
    Rip,
    // AArch64 / ARM / RISC-V canonical slots (for M2b+)
    X(u8),
    Sp,
    Lr,
    Pc,
}

impl Reg {
    /// Human-readable canonical lowercase register name.
    pub fn name(self) -> String {
        match self {
            Reg::Rax => "rax".to_string(),
            Reg::Rbx => "rbx".to_string(),
            Reg::Rcx => "rcx".to_string(),
            Reg::Rdx => "rdx".to_string(),
            Reg::Rsi => "rsi".to_string(),
            Reg::Rdi => "rdi".to_string(),
            Reg::Rbp => "rbp".to_string(),
            Reg::Rsp => "rsp".to_string(),
            Reg::R8 => "r8".to_string(),
            Reg::R9 => "r9".to_string(),
            Reg::R10 => "r10".to_string(),
            Reg::R11 => "r11".to_string(),
            Reg::R12 => "r12".to_string(),
            Reg::R13 => "r13".to_string(),
            Reg::R14 => "r14".to_string(),
            Reg::R15 => "r15".to_string(),
            Reg::Rip => "rip".to_string(),
            Reg::X(n) => format!("x{}", n),
            Reg::Sp => "sp".to_string(),
            Reg::Lr => "lr".to_string(),
            Reg::Pc => "pc".to_string(),
        }
    }
}

impl fmt::Display for Reg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name())
    }
}

impl From<Reg> for DiagnosticReg {
    fn from(reg: Reg) -> Self {
        DiagnosticReg::new(reg.name())
    }
}

/// Control-flow terminator of a gadget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TerminalKind {
    Ret { imm_bytes: u16 },
    RetFar { imm_bytes: u16 },
    Syscall,
    Int80,
    Sysenter,
    Svc,
    Ecall,
    IndirectJmp(Reg),
    IndirectCall(Reg),
}

/// Abstract memory side effect observed within a gadget.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MemOp {
    Read {
        base: Reg,
        disp: i64,
        /// Width in bytes (`1`, `2`, `4`, or `8`).
        width: u8,
        dst: Option<Reg>,
    },
    Write {
        base: Reg,
        disp: i64,
        /// Width in bytes (`1`, `2`, `4`, or `8`).
        width: u8,
        src: Option<Reg>,
    },
}

/// Explicit semantic effect summary replacing raw instruction-string heuristics.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Effect {
    /// Entry-state registers read before being overwritten.
    pub reads: BTreeSet<Reg>,
    /// Registers holding clean entry-stack words `(reg, offset_from_entry_sp)`.
    pub popped: Vec<(Reg, i64)>,
    /// Direct full-width register-to-register transfers: `(dst, entry_src)`.
    pub reg_moves: Vec<(Reg, Reg)>,
    /// Constant register assignments (including 32-bit zero-extended writes on x86_64).
    pub const_writes: BTreeMap<Reg, u64>,
    /// All registers modified or clobbered (superset of popped/reg_moves/const_writes).
    pub clobbers: BTreeSet<Reg>,
    /// Net stack pointer change in bytes across the gadget excluding the return IP pop itself.
    pub sp_delta: i64,
    /// Stack pointer pivot expression `(reg, post_pivot_disp)` relative to entry `reg`.
    pub sp_pivot: Option<(Reg, i64)>,
    /// Memory reads/writes performed by the gadget.
    pub mem_ops: Vec<MemOp>,
    /// Whether CPU flags (`EFLAGS`/`RFLAGS`) are modified.
    pub clobbers_flags: bool,
    /// Terminal control-flow instruction.
    pub terminal: TerminalKind,
}

/// Normalized, pure-Rust (`Send + Sync`), deduplicated gadget representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GadgetSummary {
    pub address: u64,
    pub bytes: Vec<u8>,
    pub instructions: Vec<String>,
    pub effect: Effect,
    pub cost: u32,
}

/// Whether a gadget's instruction sequence begins with the requested pattern.
///
/// This is the alignment-correct matching used by `find_gadget`-style lookups.
/// A gadget's `address` points at its first instruction, so a pattern must match
/// that first instruction (a prefix of the sequence), not merely appear somewhere
/// inside it. A substring match would let `find_gadget("pop rdi; ret")` return a
/// `mov rax, rbx; pop rdi; ret` gadget whose address points at the `mov`: still a
/// real instruction boundary, but not the `pop rdi` the caller asked to reach.
///
/// `instructions` are the gadget's disassembled instruction texts joined with
/// `"; "`, and the pattern is matched case-insensitively, exactly the spelling
/// the facade and the DSL use. A pattern that does not start at the first
/// instruction is never a match, so every returned address is the first
/// instruction of the requested sequence.
pub fn gadget_starts_with(instructions: &[String], pattern: &str) -> bool {
    instructions
        .join("; ")
        .to_lowercase()
        .starts_with(&pattern.to_lowercase())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct X86RegInfo {
    canon: Reg,
    width_bytes: u8,
    is_high8: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SymVal {
    EntryReg(Reg),
    Const(u64),
    StackSlot(i64),
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpBase {
    EntrySp,
    Pivoted { reg: Reg },
    Unknown,
}

struct LifterState {
    arch: TargetArch,
    sp_reg: Reg,
    ptr_bytes: u8,
    regs: BTreeMap<Reg, SymVal>,
    /// Values written to entry-SP-relative stack slots (`[entry_sp + off]`) before being popped.
    stack_writes: BTreeMap<i64, SymVal>,
    reads: BTreeSet<Reg>,
    clobbers: BTreeSet<Reg>,
    mem_ops: Vec<MemOp>,
    sp_base: SpBase,
    sp_disp: i64,
    clobbers_flags: bool,
}

impl LifterState {
    fn new(arch: TargetArch) -> Self {
        let ptr_bytes = arch.pointer_size() as u8;
        let sp_reg = match arch {
            TargetArch::X86 | TargetArch::X64 => Reg::Rsp,
            _ => Reg::Sp,
        };
        Self {
            arch,
            sp_reg,
            ptr_bytes,
            regs: BTreeMap::new(),
            stack_writes: BTreeMap::new(),
            reads: BTreeSet::new(),
            clobbers: BTreeSet::new(),
            mem_ops: Vec::new(),
            sp_base: SpBase::EntrySp,
            sp_disp: 0,
            clobbers_flags: false,
        }
    }

    fn current_val(&self, reg: Reg) -> SymVal {
        self.regs
            .get(&reg)
            .copied()
            .unwrap_or(SymVal::EntryReg(reg))
    }

    /// Symbolic value of the active stack pointer accounting for prior SP adjustments.
    fn current_sp_val(&mut self) -> SymVal {
        match self.sp_base {
            SpBase::EntrySp => {
                self.reads.insert(self.sp_reg);
                if self.sp_disp == 0 {
                    SymVal::EntryReg(self.sp_reg)
                } else {
                    SymVal::Unknown
                }
            }
            SpBase::Pivoted { reg } => {
                if self.sp_disp == 0 {
                    SymVal::EntryReg(reg)
                } else {
                    SymVal::Unknown
                }
            }
            SpBase::Unknown => SymVal::Unknown,
        }
    }

    fn read_reg(&mut self, reg: Reg) -> SymVal {
        if reg == self.sp_reg {
            return self.current_sp_val();
        }
        let val = self.current_val(reg);
        if let SymVal::EntryReg(orig) = val {
            self.reads.insert(orig);
        }
        val
    }

    fn read_if_entry(&mut self, reg: Reg) {
        if reg == self.sp_reg {
            if self.sp_base == SpBase::EntrySp {
                self.reads.insert(self.sp_reg);
            }
            return;
        }
        if let SymVal::EntryReg(orig) = self.current_val(reg) {
            self.reads.insert(orig);
        }
    }

    fn write_reg_sym(&mut self, reg: Reg, val: SymVal) {
        self.clobbers.insert(reg);
        self.regs.insert(reg, val);
    }

    fn clobber_partial(&mut self, reg: Reg) {
        // Partial width write preserves upper/other bits of `reg`.
        self.read_if_entry(reg);
        self.write_reg_sym(reg, SymVal::Unknown);
    }

    fn is_zero_extending_full(&self, info: X86RegInfo) -> bool {
        if self.arch == TargetArch::X64 {
            info.width_bytes == 8 || (info.width_bytes == 4 && !info.is_high8)
        } else {
            info.width_bytes == 4
        }
    }

    fn is_native_width(&self, info: X86RegInfo) -> bool {
        info.width_bytes == self.ptr_bytes
    }

    fn mask_for_width(&self, info: X86RegInfo, raw: u64) -> u64 {
        match info.width_bytes {
            1 => raw & 0xff,
            2 => raw & 0xffff,
            4 => raw & 0xffff_ffff,
            _ => raw,
        }
    }

    fn extract_subreg_const(&self, full: u64, info: X86RegInfo) -> u64 {
        if info.is_high8 {
            (full >> 8) & 0xff
        } else {
            self.mask_for_width(info, full)
        }
    }

    fn write_const_sized(&mut self, info: X86RegInfo, new_sub: u64) {
        if info.canon == self.sp_reg {
            self.sp_base = SpBase::Unknown;
            self.sp_disp = 0;
            self.stack_writes.clear();
        }
        if self.is_zero_extending_full(info) {
            let val = if info.width_bytes == 4 {
                (new_sub as u32) as u64
            } else {
                new_sub
            };
            self.write_reg_sym(info.canon, SymVal::Const(val));
        } else if let SymVal::Const(cur) = self.current_val(info.canon) {
            // Prior instruction established a known constant for the full register:
            // updating low 8/16 bits or high-8 bits preserves the known upper/other bits.
            let updated = if info.is_high8 {
                (cur & !0xff00u64) | ((new_sub & 0xff) << 8)
            } else if info.width_bytes == 1 {
                (cur & !0xffu64) | (new_sub & 0xff)
            } else {
                (cur & !0xffffu64) | (new_sub & 0xffff)
            };
            self.write_reg_sym(info.canon, SymVal::Const(updated));
        } else {
            self.clobber_partial(info.canon);
        }
    }

    fn invalidate_stack_writes_on_mem_write(&mut self, target: Option<(Reg, i64)>, width: u8) {
        if self.sp_base != SpBase::EntrySp {
            self.stack_writes.clear();
            return;
        }
        match target {
            Some((base, disp)) if base == self.sp_reg => {
                let lo = disp.saturating_sub(i64::from(self.ptr_bytes) - 1);
                let hi = disp.saturating_add(i64::from(width.max(1)) - 1);
                self.stack_writes.retain(|&off, _| off < lo || off > hi);
            }
            _ => {
                // Arbitrary base pointer might alias the stack.
                self.stack_writes.clear();
            }
        }
    }

    fn invalidate_unknown_sp_sym(&mut self) {
        if self.sp_base == SpBase::Unknown {
            self.regs.insert(self.sp_reg, SymVal::Unknown);
        }
    }

    fn effective_sp_base_disp(&self) -> Option<(Reg, i64)> {
        match self.sp_base {
            SpBase::EntrySp => Some((self.sp_reg, self.sp_disp)),
            SpBase::Pivoted { reg } => Some((reg, self.sp_disp)),
            SpBase::Unknown => None,
        }
    }

    fn pivot_sp_to_val(&mut self, src_val: SymVal, disp: i64) {
        self.clobbers.insert(self.sp_reg);
        self.regs.insert(self.sp_reg, SymVal::Unknown);
        self.stack_writes.clear();
        match src_val {
            SymVal::EntryReg(orig) if orig != self.sp_reg => {
                self.sp_base = SpBase::Pivoted { reg: orig };
                self.sp_disp = disp;
            }
            SymVal::EntryReg(_) => {
                // Moving/adding relative to entry SP preserves entry-SP frame tracking if already EntrySp.
                if self.sp_base == SpBase::EntrySp {
                    self.sp_disp = disp;
                } else {
                    self.sp_base = SpBase::Unknown;
                    self.sp_disp = 0;
                }
            }
            _ => {
                self.sp_base = SpBase::Unknown;
                self.sp_disp = 0;
            }
        }
    }

    fn apply_pop(&mut self, dst: Reg, width_bytes: u8) {
        let step = if width_bytes == 2 && matches!(self.arch, TargetArch::X86 | TargetArch::X64) {
            2i64
        } else {
            self.ptr_bytes as i64
        };
        if width_bytes != self.ptr_bytes {
            // Partial pop (e.g., `pop ax`) preserves upper bits and advances SP.
            self.clobber_partial(dst);
            match self.sp_base {
                SpBase::Pivoted { reg } => {
                    self.mem_ops.push(MemOp::Read {
                        base: reg,
                        disp: self.sp_disp,
                        width: width_bytes,
                        dst: Some(dst),
                    });
                    self.sp_disp = self.sp_disp.saturating_add(step);
                }
                SpBase::EntrySp => {
                    self.sp_disp = self.sp_disp.saturating_add(step);
                }
                SpBase::Unknown => {
                    self.invalidate_unknown_sp_sym();
                }
            }
            return;
        }

        let sp = self.sp_reg;
        match self.sp_base {
            SpBase::EntrySp => {
                let slot_off = self.sp_disp;
                self.sp_disp = self.sp_disp.saturating_add(step);
                let pushed_val = self.stack_writes.remove(&slot_off);
                if dst == sp {
                    self.clobbers.insert(sp);
                    self.mem_ops.push(MemOp::Read {
                        base: sp,
                        disp: slot_off,
                        width: width_bytes,
                        dst: Some(sp),
                    });
                    if let Some(val) = pushed_val {
                        // e.g. `push rbx ; pop rsp ; ret` pivots SP directly to `rbx`.
                        self.pivot_sp_to_val(val, 0);
                    } else {
                        self.sp_base = SpBase::Unknown;
                        self.sp_disp = 0;
                        self.stack_writes.clear();
                        let sp_sym = if slot_off >= 0 {
                            SymVal::StackSlot(slot_off)
                        } else {
                            SymVal::Unknown
                        };
                        self.regs.insert(sp, sp_sym);
                    }
                } else if let Some(val) = pushed_val {
                    // Value was pushed earlier in the same gadget (e.g. `push rax ; pop rdi` or `push imm ; pop rax`).
                    self.write_reg_sym(dst, val);
                } else if slot_off >= 0 {
                    self.write_reg_sym(dst, SymVal::StackSlot(slot_off));
                } else {
                    // Negative entry-SP offsets are below the caller's ROP chain frame.
                    self.write_reg_sym(dst, SymVal::Unknown);
                }
            }
            SpBase::Pivoted { reg } => {
                let read_off = self.sp_disp;
                self.sp_disp = self.sp_disp.saturating_add(step);
                self.mem_ops.push(MemOp::Read {
                    base: reg,
                    disp: read_off,
                    width: width_bytes,
                    dst: Some(dst),
                });
                if dst == sp {
                    self.sp_base = SpBase::Unknown;
                    self.sp_disp = 0;
                }
                self.write_reg_sym(dst, SymVal::Unknown);
            }
            SpBase::Unknown => {
                self.invalidate_unknown_sp_sym();
                if dst == sp {
                    self.sp_base = SpBase::Unknown;
                }
                self.write_reg_sym(dst, SymVal::Unknown);
            }
        }
    }

    fn apply_leave(&mut self) {
        let rbp_val = self.read_reg(Reg::Rbp);
        self.pivot_sp_to_val(rbp_val, 0);
        self.apply_pop(Reg::Rbp, self.ptr_bytes);
    }

    fn resolve_reg_base_for_mem(&self, base_reg: Reg, disp: i64) -> Option<(Reg, i64)> {
        if base_reg == self.sp_reg {
            return self
                .effective_sp_base_disp()
                .map(|(r, sp_off)| (r, sp_off.saturating_add(disp)));
        }
        match self.current_val(base_reg) {
            SymVal::EntryReg(orig) => Some((orig, disp)),
            _ => Some((base_reg, disp)),
        }
    }

    fn record_mem_reads(&mut self, mem: &capstone::arch::x86::X86OpMem) {
        if let Some(base_info) = resolve_x86_reg_id(mem.base()) {
            if base_info.canon != self.sp_reg || self.sp_base != SpBase::EntrySp {
                self.read_reg(base_info.canon);
            }
        }
        if let Some(idx_info) = resolve_x86_reg_id(mem.index()) {
            self.read_reg(idx_info.canon);
        }
    }

    /// Resolve simple single-base `[base + disp]` memory addressing when no `fs`/`gs` segment or extra index exists.
    fn resolve_simple_mem(&mut self, mem: &capstone::arch::x86::X86OpMem) -> Option<(Reg, i64)> {
        if is_tls_segment(mem.segment()) {
            return None;
        }
        let has_base = resolve_x86_reg_id(mem.base());
        let has_idx = resolve_x86_reg_id(mem.index());

        let (base_reg, base_disp) = match (has_base, has_idx) {
            (Some(b), None) => (b.canon, mem.disp()),
            (None, Some(idx)) if mem.scale() == 1 => (idx.canon, mem.disp()),
            _ => return None,
        };

        self.resolve_reg_base_for_mem(base_reg, base_disp)
    }

    fn finalize(self, terminal: TerminalKind) -> Effect {
        let imm_cleanup = match terminal {
            TerminalKind::Ret { imm_bytes } | TerminalKind::RetFar { imm_bytes } => {
                i64::from(imm_bytes)
            }
            _ => 0,
        };

        let (sp_delta, sp_pivot) = match self.sp_base {
            SpBase::EntrySp => (self.sp_disp.saturating_add(imm_cleanup), None),
            SpBase::Pivoted { reg } => (
                imm_cleanup,
                Some((reg, self.sp_disp.saturating_add(imm_cleanup))),
            ),
            SpBase::Unknown => (0, None),
        };

        let mut popped: Vec<(Reg, i64)> = Vec::new();
        let mut reg_moves: Vec<(Reg, Reg)> = Vec::new();
        let mut const_writes: BTreeMap<Reg, u64> = BTreeMap::new();

        for &reg in &self.clobbers {
            if let Some(&val) = self.regs.get(&reg) {
                match val {
                    SymVal::StackSlot(off) => popped.push((reg, off)),
                    SymVal::EntryReg(src) if src != reg => reg_moves.push((reg, src)),
                    SymVal::Const(v) => {
                        const_writes.insert(reg, v);
                    }
                    SymVal::EntryReg(_) | SymVal::Unknown => {}
                }
            }
        }
        popped.sort_by_key(|&(reg, off)| (off, reg));
        reg_moves.sort();

        Effect {
            reads: self.reads,
            popped,
            reg_moves,
            const_writes,
            clobbers: self.clobbers,
            sp_delta,
            sp_pivot,
            mem_ops: self.mem_ops,
            clobbers_flags: self.clobbers_flags,
            terminal,
        }
    }
}

/// Lift an instruction slice inside a worker with active `Capstone` (`.detail(true)`) into a pure-Rust `GadgetSummary`.
///
/// Returns `Ok(None)` if any intermediate instruction is unsafe, trapping, privileged, or invalid.
pub fn lift_gadget_summary(
    arch: TargetArch,
    cs: &Capstone,
    insns: &[Insn<'_>],
    address: u64,
    bytes: &[u8],
    terminal: TerminalKind,
) -> Option<GadgetSummary> {
    if insns.is_empty() {
        return None;
    }

    let formatted: Vec<String> = insns
        .iter()
        .map(|insn| {
            let m = insn.mnemonic().unwrap_or("");
            let ops = insn.op_str().unwrap_or("");
            if ops.is_empty() {
                m.to_string()
            } else {
                format!("{} {}", m, ops)
            }
        })
        .collect();

    let effect = match arch {
        TargetArch::X86 | TargetArch::X64 => lift_x86_effect(arch, cs, insns, terminal)?,
        TargetArch::AArch64 => lift_arm64_effect(arch, cs, insns, terminal)?,
        TargetArch::Arm | TargetArch::ArmThumb => lift_arm_effect(arch, cs, insns, terminal)?,
        TargetArch::RiscV64 => lift_riscv_effect(arch, cs, insns, terminal)?,
    };

    let cost = compute_gadget_cost(&formatted, bytes, &effect);

    Some(GadgetSummary {
        address,
        bytes: bytes.to_vec(),
        instructions: formatted,
        effect,
        cost,
    })
}

fn lift_x86_effect(
    arch: TargetArch,
    cs: &Capstone,
    insns: &[Insn<'_>],
    terminal: TerminalKind,
) -> Option<Effect> {
    let mut state = LifterState::new(arch);

    let prefix_len = insns.len().saturating_sub(1);
    for insn in &insns[..prefix_len] {
        if !lift_x86_prefix_insn(&mut state, cs, insn) {
            return None;
        }
    }

    // Check terminator instruction safety and account for implicit operand reads on JOP/Syscall.
    let term_insn = insns.last()?;
    let term_detail = cs.insn_detail(term_insn).ok()?;
    let term_groups = term_detail.groups();
    if has_group(term_groups, InsnGroupType::CS_GRP_PRIVILEGE)
        || has_group(term_groups, InsnGroupType::CS_GRP_IRET)
        || is_forbidden_x86_insn_id(term_insn.id().0, true)
    {
        return None;
    }

    match terminal {
        TerminalKind::IndirectJmp(reg) | TerminalKind::IndirectCall(reg) => {
            state.read_reg(reg);
            if matches!(terminal, TerminalKind::IndirectCall(_)) {
                // `call reg` pushes return address onto stack
                state.clobbers.insert(Reg::Rsp);
                state.sp_disp = state.sp_disp.saturating_sub(state.ptr_bytes as i64);
            }
        }
        TerminalKind::Syscall | TerminalKind::Int80 | TerminalKind::Sysenter => {
            if matches!(terminal, TerminalKind::Syscall) {
                state.clobbers.insert(Reg::Rcx);
                state.clobbers.insert(Reg::R11);
                state.clobbers_flags = true;
            }
        }
        TerminalKind::Ret { .. }
        | TerminalKind::RetFar { .. }
        | TerminalKind::Svc
        | TerminalKind::Ecall => {}
    }

    Some(state.finalize(terminal))
}

fn lift_x86_prefix_insn(state: &mut LifterState, cs: &Capstone, insn: &Insn<'_>) -> bool {
    let Ok(detail) = cs.insn_detail(insn) else {
        return false;
    };
    let groups = detail.groups();
    if has_forbidden_group(groups) {
        return false;
    }

    let insn_id = insn.id().0;
    if is_forbidden_x86_insn_id(insn_id, false) {
        return false;
    }

    let ArchDetail::X86Detail(x86) = detail.arch_detail() else {
        return false;
    };

    let ops: Vec<X86Operand> = x86.operands().collect();

    if detail.regs_write().iter().any(|r| is_flags_reg(*r)) {
        state.clobbers_flags = true;
    }

    match insn_id {
        id if id == X86Insn::X86_INS_NOP as u32
            || id == X86Insn::X86_INS_ENDBR64 as u32
            || id == X86Insn::X86_INS_ENDBR32 as u32
            || id == X86Insn::X86_INS_PAUSE as u32
            || id == X86Insn::X86_INS_FNOP as u32 =>
        {
            true
        }

        id if id == X86Insn::X86_INS_POP as u32 => lift_pop(state, &x86, &ops),
        id if id == X86Insn::X86_INS_PUSH as u32 => lift_push(state, &x86, &ops),
        id if id == X86Insn::X86_INS_LEAVE as u32 => {
            state.apply_leave();
            true
        }

        id if id == X86Insn::X86_INS_MOV as u32 || id == X86Insn::X86_INS_MOVABS as u32 => {
            lift_mov(state, &ops)
        }
        id if id == X86Insn::X86_INS_MOVZX as u32
            || id == X86Insn::X86_INS_MOVSX as u32
            || id == X86Insn::X86_INS_MOVSXD as u32 =>
        {
            lift_mov_ext(state, &ops)
        }
        id if id == X86Insn::X86_INS_XCHG as u32 => lift_xchg(state, &ops),
        id if id == X86Insn::X86_INS_LEA as u32 => lift_lea(state, &ops),

        id if id == X86Insn::X86_INS_XOR as u32 => lift_xor_or_sub(state, &ops, true),
        id if id == X86Insn::X86_INS_SUB as u32 => lift_xor_or_sub(state, &ops, false),
        id if id == X86Insn::X86_INS_ADD as u32 => lift_add(state, &ops),
        id if id == X86Insn::X86_INS_AND as u32 => lift_and(state, &ops),
        id if id == X86Insn::X86_INS_OR as u32 => lift_or(state, &ops),

        id if id == X86Insn::X86_INS_INC as u32 => {
            state.clobbers_flags = true;
            lift_rmw_unary(state, &ops, UnaryOp::Inc)
        }
        id if id == X86Insn::X86_INS_DEC as u32 => {
            state.clobbers_flags = true;
            lift_rmw_unary(state, &ops, UnaryOp::Dec)
        }
        id if id == X86Insn::X86_INS_NEG as u32 => {
            state.clobbers_flags = true;
            lift_rmw_unary(state, &ops, UnaryOp::Neg)
        }
        id if id == X86Insn::X86_INS_NOT as u32 => lift_rmw_unary(state, &ops, UnaryOp::Not),

        id if id == X86Insn::X86_INS_POPF as u32
            || id == X86Insn::X86_INS_POPFD as u32
            || id == X86Insn::X86_INS_POPFQ as u32 =>
        {
            let step = if x86.prefix()[2] == 0x66 {
                2
            } else {
                state.ptr_bytes as i64
            };
            state.clobbers_flags = true;
            if state.sp_base != SpBase::Unknown {
                state.sp_disp = state.sp_disp.saturating_add(step);
            } else {
                state.invalidate_unknown_sp_sym();
            }
            true
        }
        id if id == X86Insn::X86_INS_PUSHF as u32
            || id == X86Insn::X86_INS_PUSHFD as u32
            || id == X86Insn::X86_INS_PUSHFQ as u32 =>
        {
            let step = if x86.prefix()[2] == 0x66 {
                2
            } else {
                state.ptr_bytes as i64
            };
            if state.sp_base != SpBase::Unknown {
                state.sp_disp = state.sp_disp.saturating_sub(step);
                if state.sp_base == SpBase::EntrySp {
                    state.stack_writes.insert(state.sp_disp, SymVal::Unknown);
                }
            } else {
                state.invalidate_unknown_sp_sym();
            }
            true
        }
        id if id == X86Insn::X86_INS_CLC as u32
            || id == X86Insn::X86_INS_STC as u32
            || id == X86Insn::X86_INS_CLD as u32
            || id == X86Insn::X86_INS_STD as u32
            || id == X86Insn::X86_INS_CMC as u32 =>
        {
            state.clobbers_flags = true;
            true
        }
        id if id == X86Insn::X86_INS_CDQ as u32 || id == X86Insn::X86_INS_CQO as u32 => {
            state.read_if_entry(Reg::Rax);
            state.write_reg_sym(Reg::Rdx, SymVal::Unknown);
            true
        }
        id if id == X86Insn::X86_INS_CWD as u32 => {
            state.read_if_entry(Reg::Rax);
            state.clobber_partial(Reg::Rdx);
            true
        }
        id if id == X86Insn::X86_INS_CWDE as u32 || id == X86Insn::X86_INS_CDQE as u32 => {
            state.read_if_entry(Reg::Rax);
            state.write_reg_sym(Reg::Rax, SymVal::Unknown);
            true
        }
        id if id == X86Insn::X86_INS_CBW as u32 => {
            state.clobber_partial(Reg::Rax);
            true
        }

        _ => lift_conservative_fallback(state, cs, insn, &detail, &ops),
    }
}

fn operand_stack_width(state: &LifterState, x86: &X86InsnDetail<'_>, ops: &[X86Operand]) -> u8 {
    if let Some(op) = ops.first() {
        if let X86OperandType::Reg(r) = op.op_type {
            if let Some(info) = resolve_x86_reg_id(r) {
                return if info.width_bytes == 2 {
                    2
                } else {
                    state.ptr_bytes
                };
            }
        }
    }
    if x86.prefix()[2] == 0x66 {
        2
    } else {
        state.ptr_bytes
    }
}

fn lift_pop(state: &mut LifterState, x86: &X86InsnDetail<'_>, ops: &[X86Operand]) -> bool {
    let Some(op) = ops.first() else {
        return false;
    };
    let width = operand_stack_width(state, x86, ops);
    match &op.op_type {
        X86OperandType::Reg(r_id) => {
            if is_seg_reg(*r_id) {
                return false;
            }
            let Some(info) = resolve_x86_reg_id(*r_id) else {
                return false;
            };
            state.apply_pop(info.canon, width);
            true
        }
        X86OperandType::Mem(mem) => {
            state.record_mem_reads(mem);
            let target_base = state.resolve_simple_mem(mem);
            let step = i64::from(width);
            state.invalidate_stack_writes_on_mem_write(target_base, width);
            if let Some((base, disp)) = target_base {
                state.mem_ops.push(MemOp::Write {
                    base,
                    disp,
                    width,
                    src: None,
                });
            }
            if state.sp_base != SpBase::Unknown {
                state.sp_disp = state.sp_disp.saturating_add(step);
            } else {
                state.invalidate_unknown_sp_sym();
            }
            true
        }
        _ => false,
    }
}

fn lift_push(state: &mut LifterState, x86: &X86InsnDetail<'_>, ops: &[X86Operand]) -> bool {
    let Some(op) = ops.first() else {
        return false;
    };
    let width = operand_stack_width(state, x86, ops);
    let step = i64::from(width);

    // Evaluate source BEFORE decrementing SP (`push rsp` pushes pre-decrement RSP).
    let pushed_sym = match &op.op_type {
        X86OperandType::Reg(r_id) => {
            if let Some(info) = resolve_x86_reg_id(*r_id) {
                let val = state.read_reg(info.canon);
                if width == state.ptr_bytes && state.is_native_width(info) {
                    (val, Some(info.canon))
                } else {
                    (SymVal::Unknown, Some(info.canon))
                }
            } else {
                (SymVal::Unknown, None)
            }
        }
        X86OperandType::Imm(imm) => {
            if width == state.ptr_bytes {
                let val = if state.ptr_bytes == 4 {
                    (*imm as u32) as u64
                } else {
                    *imm as u64
                };
                (SymVal::Const(val), None)
            } else {
                (SymVal::Unknown, None)
            }
        }
        X86OperandType::Mem(mem) => {
            state.record_mem_reads(mem);
            if let Some((base, disp)) = state.resolve_simple_mem(mem) {
                state.mem_ops.push(MemOp::Read {
                    base,
                    disp,
                    width,
                    dst: None,
                });
            }
            (SymVal::Unknown, None)
        }
        _ => (SymVal::Unknown, None),
    };

    if state.sp_base != SpBase::Unknown {
        state.sp_disp = state.sp_disp.saturating_sub(step);
        if state.sp_base == SpBase::EntrySp {
            state.stack_writes.insert(state.sp_disp, pushed_sym.0);
        }
    } else {
        state.invalidate_unknown_sp_sym();
    }

    if let Some((sp_reg, sp_off)) = state.effective_sp_base_disp() {
        state.mem_ops.push(MemOp::Write {
            base: sp_reg,
            disp: sp_off,
            width,
            src: pushed_sym.1,
        });
    }
    true
}

fn lift_mov(state: &mut LifterState, ops: &[X86Operand]) -> bool {
    if ops.len() < 2 {
        return true;
    }
    match (&ops[0].op_type, &ops[1].op_type) {
        (X86OperandType::Reg(dst_id), X86OperandType::Reg(src_id)) => {
            if is_seg_reg(*dst_id) {
                return false;
            }
            let Some(dst) = resolve_x86_reg_id(*dst_id) else {
                return false;
            };
            let Some(src) = resolve_x86_reg_id(*src_id) else {
                if is_seg_reg(*src_id) {
                    if dst.canon == Reg::Rsp {
                        state.sp_base = SpBase::Unknown;
                        state.sp_disp = 0;
                        state.stack_writes.clear();
                    }
                    if state.is_zero_extending_full(dst) {
                        state.write_reg_sym(dst.canon, SymVal::Unknown);
                    } else {
                        state.clobber_partial(dst.canon);
                    }
                    return true;
                }
                // Reject privileged control/debug register moves (`mov rax, cr0`, `mov rax, dr0`, etc.).
                return false;
            };

            // Exact self-move is a no-op except 32-bit `mov eax, eax` on x64 which zero-extends/truncates high 32 bits.
            if dst_id == src_id && !(state.arch == TargetArch::X64 && dst.width_bytes == 4) {
                return true;
            }

            let src_val = state.read_reg(src.canon);
            if dst.canon == Reg::Rsp && state.is_native_width(dst) && state.is_native_width(src) {
                state.pivot_sp_to_val(src_val, 0);
                return true;
            }

            if dst.canon == Reg::Rsp {
                // Narrow write to SP/ESP in 64-bit mode invalidates stack pointer tracking.
                state.sp_base = SpBase::Unknown;
                state.sp_disp = 0;
                state.stack_writes.clear();
                state.write_reg_sym(Reg::Rsp, SymVal::Unknown);
                return true;
            }

            if state.is_native_width(dst) && state.is_native_width(src) {
                state.write_reg_sym(dst.canon, src_val);
            } else if state.is_zero_extending_full(dst) && src.width_bytes == 4 {
                // On x64, `mov eax, ebx` zero-extends lower 32 bits into full 64-bit `Rax`.
                let effective = match src_val {
                    SymVal::Const(c) => SymVal::Const((c as u32) as u64),
                    _ => SymVal::Unknown,
                };
                state.write_reg_sym(dst.canon, effective);
            } else if let SymVal::Const(src_c) = src_val {
                let sub = state.extract_subreg_const(src_c, src);
                state.write_const_sized(dst, sub);
            } else {
                // 8/16-bit write preserves upper bits.
                state.clobber_partial(dst.canon);
            }
            true
        }
        (X86OperandType::Reg(dst_id), X86OperandType::Imm(imm)) => {
            if is_seg_reg(*dst_id) {
                return false;
            }
            let Some(dst) = resolve_x86_reg_id(*dst_id) else {
                return false;
            };
            state.write_const_sized(dst, *imm as u64);
            true
        }
        (X86OperandType::Reg(dst_id), X86OperandType::Mem(mem)) => {
            if is_seg_reg(*dst_id) {
                return false;
            }
            let Some(dst) = resolve_x86_reg_id(*dst_id) else {
                return false;
            };
            state.record_mem_reads(mem);
            let width = ops[0].size.max(dst.width_bytes);
            if let Some((base, disp)) = state.resolve_simple_mem(mem) {
                state.mem_ops.push(MemOp::Read {
                    base,
                    disp,
                    width,
                    dst: Some(dst.canon),
                });
            }
            if dst.canon == Reg::Rsp {
                state.sp_base = SpBase::Unknown;
                state.sp_disp = 0;
                state.stack_writes.clear();
            }
            if state.is_zero_extending_full(dst) {
                state.write_reg_sym(dst.canon, SymVal::Unknown);
            } else {
                state.clobber_partial(dst.canon);
            }
            true
        }
        (X86OperandType::Mem(mem), X86OperandType::Reg(src_id)) => {
            state.record_mem_reads(mem);
            let src_canon = resolve_x86_reg_id(*src_id).map(|info| {
                let val = state.read_reg(info.canon);
                match val {
                    SymVal::EntryReg(orig) => orig,
                    _ => info.canon,
                }
            });
            let width = ops[0].size.max(ops[1].size).max(1);
            let resolved = state.resolve_simple_mem(mem);
            state.invalidate_stack_writes_on_mem_write(resolved, width);
            if let Some((base, disp)) = resolved {
                state.mem_ops.push(MemOp::Write {
                    base,
                    disp,
                    width,
                    src: src_canon,
                });
            }
            true
        }
        (X86OperandType::Mem(mem), X86OperandType::Imm(_)) => {
            state.record_mem_reads(mem);
            let width = ops[0].size.max(1);
            let resolved = state.resolve_simple_mem(mem);
            state.invalidate_stack_writes_on_mem_write(resolved, width);
            if let Some((base, disp)) = resolved {
                state.mem_ops.push(MemOp::Write {
                    base,
                    disp,
                    width,
                    src: None,
                });
            }
            true
        }
        _ => true,
    }
}

fn lift_mov_ext(state: &mut LifterState, ops: &[X86Operand]) -> bool {
    if ops.len() < 2 {
        return true;
    }
    let X86OperandType::Reg(dst_id) = ops[0].op_type else {
        return true;
    };
    let Some(dst) = resolve_x86_reg_id(dst_id) else {
        return false;
    };

    match &ops[1].op_type {
        X86OperandType::Reg(src_id) => {
            if let Some(src) = resolve_x86_reg_id(*src_id) {
                state.read_reg(src.canon);
            }
        }
        X86OperandType::Mem(mem) => {
            state.record_mem_reads(mem);
            let width = ops[1].size.max(1);
            if let Some((base, disp)) = state.resolve_simple_mem(mem) {
                state.mem_ops.push(MemOp::Read {
                    base,
                    disp,
                    width,
                    dst: Some(dst.canon),
                });
            }
        }
        _ => {}
    }

    if dst.canon == Reg::Rsp {
        state.sp_base = SpBase::Unknown;
    }
    if state.is_zero_extending_full(dst) {
        state.write_reg_sym(dst.canon, SymVal::Unknown);
    } else {
        state.clobber_partial(dst.canon);
    }
    true
}

fn lift_xchg(state: &mut LifterState, ops: &[X86Operand]) -> bool {
    if ops.len() < 2 {
        return true;
    }
    match (&ops[0].op_type, &ops[1].op_type) {
        (X86OperandType::Reg(r0_id), X86OperandType::Reg(r1_id)) => {
            let (Some(r0), Some(r1)) = (resolve_x86_reg_id(*r0_id), resolve_x86_reg_id(*r1_id))
            else {
                return false;
            };
            if r0.canon == r1.canon && state.is_native_width(r0) && state.is_native_width(r1) {
                return true;
            }
            let v0 = state.read_reg(r0.canon);
            let v1 = state.read_reg(r1.canon);

            if state.is_native_width(r0) && state.is_native_width(r1) {
                if r0.canon == Reg::Rsp {
                    state.pivot_sp_to_val(v1, 0);
                    let rsp_val = if state.sp_base == SpBase::Unknown {
                        SymVal::Unknown
                    } else {
                        v0
                    };
                    state.write_reg_sym(r1.canon, rsp_val);
                } else if r1.canon == Reg::Rsp {
                    state.pivot_sp_to_val(v0, 0);
                    let rsp_val = if state.sp_base == SpBase::Unknown {
                        SymVal::Unknown
                    } else {
                        v1
                    };
                    state.write_reg_sym(r0.canon, rsp_val);
                } else {
                    state.write_reg_sym(r0.canon, v1);
                    state.write_reg_sym(r1.canon, v0);
                }
            } else {
                if r0.canon == Reg::Rsp || r1.canon == Reg::Rsp {
                    state.sp_base = SpBase::Unknown;
                    state.sp_disp = 0;
                }
                if state.is_zero_extending_full(r0) {
                    state.write_reg_sym(r0.canon, SymVal::Unknown);
                } else {
                    state.clobber_partial(r0.canon);
                }
                if state.is_zero_extending_full(r1) {
                    state.write_reg_sym(r1.canon, SymVal::Unknown);
                } else {
                    state.clobber_partial(r1.canon);
                }
            }
            true
        }
        (X86OperandType::Reg(r_id), X86OperandType::Mem(mem))
        | (X86OperandType::Mem(mem), X86OperandType::Reg(r_id)) => {
            state.record_mem_reads(mem);
            let Some(reg) = resolve_x86_reg_id(*r_id) else {
                return false;
            };
            state.read_reg(reg.canon);
            let width = reg.width_bytes.max(1);
            if let Some((base, disp)) = state.resolve_simple_mem(mem) {
                state.mem_ops.push(MemOp::Read {
                    base,
                    disp,
                    width,
                    dst: Some(reg.canon),
                });
                state.mem_ops.push(MemOp::Write {
                    base,
                    disp,
                    width,
                    src: Some(reg.canon),
                });
            }
            if reg.canon == Reg::Rsp {
                state.sp_base = SpBase::Unknown;
            }
            if state.is_zero_extending_full(reg) {
                state.write_reg_sym(reg.canon, SymVal::Unknown);
            } else {
                state.clobber_partial(reg.canon);
            }
            true
        }
        _ => true,
    }
}

fn lift_lea(state: &mut LifterState, ops: &[X86Operand]) -> bool {
    if ops.len() < 2 {
        return true;
    }
    let (X86OperandType::Reg(dst_id), X86OperandType::Mem(mem)) =
        (&ops[0].op_type, &ops[1].op_type)
    else {
        return true;
    };
    let Some(dst) = resolve_x86_reg_id(*dst_id) else {
        return false;
    };

    let base_reg = resolve_x86_reg_id(mem.base());
    let idx_reg = resolve_x86_reg_id(mem.index());
    let disp = mem.disp();

    // `lea rsp, [rsp + disp]` adjusts stack pointer without touching flags.
    if dst.canon == Reg::Rsp
        && state.is_native_width(dst)
        && idx_reg.is_none()
        && base_reg.is_some_and(|b| b.canon == Reg::Rsp && state.is_native_width(b))
    {
        if state.sp_base != SpBase::Unknown {
            state.sp_disp = state.sp_disp.saturating_add(disp);
        }
        state.clobbers.insert(Reg::Rsp);
        return true;
    }

    // `lea rsp, [base + disp]` acts as stack pivot.
    if dst.canon == Reg::Rsp
        && state.is_native_width(dst)
        && idx_reg.is_none()
        && base_reg.is_some_and(|b| state.is_native_width(b) && b.canon != Reg::Rip)
    {
        let base_info = base_reg.expect("checked");
        let base_val = state.read_reg(base_info.canon);
        state.pivot_sp_to_val(base_val, disp);
        return true;
    }

    // `lea dst, [base]` (disp == 0, no index) is semantically a clean `mov dst, base`.
    if state.is_native_width(dst)
        && idx_reg.is_none()
        && disp == 0
        && base_reg.is_some_and(|b| state.is_native_width(b) && b.canon != Reg::Rip)
    {
        let base_info = base_reg.expect("checked");
        let val = state.read_reg(base_info.canon);
        state.write_reg_sym(dst.canon, val);
        return true;
    }

    // Constant address `lea reg, [imm]`: no base, no index.
    if state.is_zero_extending_full(dst) && base_reg.is_none() && idx_reg.is_none() {
        let val = if dst.width_bytes == 4 {
            (disp as u32) as u64
        } else {
            disp as u64
        };
        state.write_reg_sym(dst.canon, SymVal::Const(val));
        return true;
    }

    // General LEA reads base & index without accessing memory.
    if let Some(b) = base_reg {
        state.read_reg(b.canon);
    }
    if let Some(i) = idx_reg {
        state.read_reg(i.canon);
    }
    if dst.canon == Reg::Rsp {
        state.sp_base = SpBase::Unknown;
    }
    if state.is_zero_extending_full(dst) {
        state.write_reg_sym(dst.canon, SymVal::Unknown);
    } else {
        state.clobber_partial(dst.canon);
    }
    true
}

fn lift_xor_or_sub(state: &mut LifterState, ops: &[X86Operand], is_xor: bool) -> bool {
    state.clobbers_flags = true;
    if ops.len() < 2 {
        return true;
    }

    // Self-zeroing idiom: `xor reg, reg` / `sub reg, reg` breaks read dependencies on `reg`.
    if let (X86OperandType::Reg(r0_id), X86OperandType::Reg(r1_id)) =
        (&ops[0].op_type, &ops[1].op_type)
    {
        if r0_id == r1_id {
            let Some(info) = resolve_x86_reg_id(*r0_id) else {
                return false;
            };
            state.write_const_sized(info, 0);
            return true;
        }
    }

    if !is_xor {
        // `sub rsp, imm` or `sub rsp, reg`
        if let Some(handled) = try_lift_sp_add_sub(state, ops, false) {
            return handled;
        }
    }

    if let (X86OperandType::Reg(dst_id), X86OperandType::Imm(imm)) =
        (&ops[0].op_type, &ops[1].op_type)
    {
        if let Some(dst) = resolve_x86_reg_id(*dst_id) {
            if let SymVal::Const(cur) = state.current_val(dst.canon) {
                let lhs = state.extract_subreg_const(cur, dst);
                let rhs = state.mask_for_width(dst, *imm as u64);
                let res = if is_xor {
                    lhs ^ rhs
                } else {
                    lhs.wrapping_sub(rhs)
                };
                state.write_const_sized(dst, res);
                return true;
            }
        }
    }

    lift_alu_binary(state, ops)
}

fn lift_add(state: &mut LifterState, ops: &[X86Operand]) -> bool {
    state.clobbers_flags = true;
    if ops.len() < 2 {
        return true;
    }
    if let Some(handled) = try_lift_sp_add_sub(state, ops, true) {
        return handled;
    }
    if let (X86OperandType::Reg(dst_id), X86OperandType::Imm(imm)) =
        (&ops[0].op_type, &ops[1].op_type)
    {
        if let Some(dst) = resolve_x86_reg_id(*dst_id) {
            if let SymVal::Const(cur) = state.current_val(dst.canon) {
                let lhs = state.extract_subreg_const(cur, dst);
                let rhs = state.mask_for_width(dst, *imm as u64);
                state.write_const_sized(dst, lhs.wrapping_add(rhs));
                return true;
            }
        }
    }
    lift_alu_binary(state, ops)
}

fn lift_and(state: &mut LifterState, ops: &[X86Operand]) -> bool {
    state.clobbers_flags = true;
    if ops.len() < 2 {
        return true;
    }
    if let (X86OperandType::Reg(dst_id), X86OperandType::Imm(imm)) =
        (&ops[0].op_type, &ops[1].op_type)
    {
        if let Some(dst) = resolve_x86_reg_id(*dst_id) {
            let mask = state.mask_for_width(dst, *imm as u64);
            if mask == 0 {
                state.write_const_sized(dst, 0);
                return true;
            }
            if let SymVal::Const(cur) = state.current_val(dst.canon) {
                let lhs = state.extract_subreg_const(cur, dst);
                state.write_const_sized(dst, lhs & mask);
                return true;
            }
        }
    }
    lift_alu_binary(state, ops)
}

fn lift_or(state: &mut LifterState, ops: &[X86Operand]) -> bool {
    state.clobbers_flags = true;
    if ops.len() < 2 {
        return true;
    }
    if let (X86OperandType::Reg(dst_id), X86OperandType::Imm(imm)) =
        (&ops[0].op_type, &ops[1].op_type)
    {
        if let Some(dst) = resolve_x86_reg_id(*dst_id) {
            let width_all_ones = state.mask_for_width(dst, u64::MAX);
            let rhs = state.mask_for_width(dst, *imm as u64);
            if rhs == width_all_ones {
                state.write_const_sized(dst, width_all_ones);
                return true;
            }
            if let SymVal::Const(cur) = state.current_val(dst.canon) {
                let lhs = state.extract_subreg_const(cur, dst);
                state.write_const_sized(dst, lhs | rhs);
                return true;
            }
        }
    }
    lift_alu_binary(state, ops)
}

fn try_lift_sp_add_sub(state: &mut LifterState, ops: &[X86Operand], is_add: bool) -> Option<bool> {
    let X86OperandType::Reg(dst_id) = ops[0].op_type else {
        return None;
    };
    let dst = resolve_x86_reg_id(dst_id)?;
    if dst.canon != Reg::Rsp {
        return None;
    }

    if !state.is_native_width(dst) {
        state.sp_base = SpBase::Unknown;
        state.sp_disp = 0;
        state.stack_writes.clear();
        state.clobber_partial(Reg::Rsp);
        return Some(true);
    }

    match &ops[1].op_type {
        X86OperandType::Imm(imm) => {
            if state.sp_base != SpBase::Unknown {
                if is_add {
                    state.sp_disp = state.sp_disp.saturating_add(*imm);
                } else {
                    state.sp_disp = state.sp_disp.saturating_sub(*imm);
                }
            } else {
                state.invalidate_unknown_sp_sym();
            }
            state.clobbers.insert(Reg::Rsp);
            Some(true)
        }
        X86OperandType::Reg(src_id) => {
            let Some(src) = resolve_x86_reg_id(*src_id) else {
                return Some(false);
            };
            state.read_reg(Reg::Rsp);
            let src_val = state.read_reg(src.canon);
            let cur_disp = state.sp_disp;
            // `add rsp, reg` from EntrySp yields SP <- reg + (entry_sp + disp); `sub rsp, reg` has negated reg so is not representable as `reg + disp`.
            if is_add && state.sp_base == SpBase::EntrySp && state.is_native_width(src) {
                if let SymVal::EntryReg(orig) = src_val {
                    if orig != Reg::Rsp {
                        state.sp_base = SpBase::Pivoted { reg: orig };
                        state.sp_disp = cur_disp;
                    } else {
                        state.sp_base = SpBase::Unknown;
                        state.sp_disp = 0;
                    }
                } else {
                    state.sp_base = SpBase::Unknown;
                    state.sp_disp = 0;
                }
            } else {
                state.sp_base = SpBase::Unknown;
                state.sp_disp = 0;
            }
            state.stack_writes.clear();
            state.write_reg_sym(Reg::Rsp, SymVal::Unknown);
            Some(true)
        }
        X86OperandType::Mem(mem) => {
            state.read_reg(Reg::Rsp);
            state.record_mem_reads(mem);
            let width = ops[1].size.max(1);
            if let Some((base, disp)) = state.resolve_simple_mem(mem) {
                state.mem_ops.push(MemOp::Read {
                    base,
                    disp,
                    width,
                    dst: None,
                });
            }
            state.sp_base = SpBase::Unknown;
            state.sp_disp = 0;
            state.stack_writes.clear();
            state.write_reg_sym(Reg::Rsp, SymVal::Unknown);
            Some(true)
        }
        _ => Some(false),
    }
}

fn lift_alu_binary(state: &mut LifterState, ops: &[X86Operand]) -> bool {
    // Source operand
    if ops.len() >= 2 {
        match &ops[1].op_type {
            X86OperandType::Reg(r_id) => {
                if let Some(info) = resolve_x86_reg_id(*r_id) {
                    state.read_reg(info.canon);
                }
            }
            X86OperandType::Mem(mem) => {
                state.record_mem_reads(mem);
                let width = ops[1].size.max(1);
                if let Some((base, disp)) = state.resolve_simple_mem(mem) {
                    state.mem_ops.push(MemOp::Read {
                        base,
                        disp,
                        width,
                        dst: None,
                    });
                }
            }
            _ => {}
        }
    }

    match &ops[0].op_type {
        X86OperandType::Reg(dst_id) => {
            let Some(dst) = resolve_x86_reg_id(*dst_id) else {
                return true;
            };
            state.read_reg(dst.canon);
            if dst.canon == Reg::Rsp {
                state.sp_base = SpBase::Unknown;
                state.sp_disp = 0;
                state.stack_writes.clear();
            }
            if state.is_zero_extending_full(dst) {
                state.write_reg_sym(dst.canon, SymVal::Unknown);
            } else {
                state.clobber_partial(dst.canon);
            }
        }
        X86OperandType::Mem(mem) => {
            state.record_mem_reads(mem);
            let width = ops[0].size.max(1);
            let resolved = state.resolve_simple_mem(mem);
            state.invalidate_stack_writes_on_mem_write(resolved, width);
            if let Some((base, disp)) = resolved {
                state.mem_ops.push(MemOp::Read {
                    base,
                    disp,
                    width,
                    dst: None,
                });
                state.mem_ops.push(MemOp::Write {
                    base,
                    disp,
                    width,
                    src: None,
                });
            }
        }
        _ => {}
    }
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnaryOp {
    Inc,
    Dec,
    Neg,
    Not,
}

fn lift_rmw_unary(state: &mut LifterState, ops: &[X86Operand], op_kind: UnaryOp) -> bool {
    let Some(op) = ops.first() else {
        return true;
    };
    match &op.op_type {
        X86OperandType::Reg(r_id) => {
            let Some(dst) = resolve_x86_reg_id(*r_id) else {
                return true;
            };
            if let SymVal::Const(cur) = state.current_val(dst.canon) {
                let val = state.extract_subreg_const(cur, dst);
                let next = match op_kind {
                    UnaryOp::Inc => val.wrapping_add(1),
                    UnaryOp::Dec => val.wrapping_sub(1),
                    UnaryOp::Neg => 0u64.wrapping_sub(val),
                    UnaryOp::Not => !val,
                };
                state.write_const_sized(dst, next);
                return true;
            }
            state.read_reg(dst.canon);
            if dst.canon == Reg::Rsp {
                state.sp_base = SpBase::Unknown;
                state.sp_disp = 0;
                state.stack_writes.clear();
            }
            if state.is_zero_extending_full(dst) {
                state.write_reg_sym(dst.canon, SymVal::Unknown);
            } else {
                state.clobber_partial(dst.canon);
            }
        }
        X86OperandType::Mem(mem) => {
            state.record_mem_reads(mem);
            let width = op.size.max(1);
            let resolved = state.resolve_simple_mem(mem);
            state.invalidate_stack_writes_on_mem_write(resolved, width);
            if let Some((base, disp)) = resolved {
                state.mem_ops.push(MemOp::Read {
                    base,
                    disp,
                    width,
                    dst: None,
                });
                state.mem_ops.push(MemOp::Write {
                    base,
                    disp,
                    width,
                    src: None,
                });
            }
        }
        _ => {}
    }
    true
}

fn lift_conservative_fallback(
    state: &mut LifterState,
    _cs: &Capstone,
    _insn: &Insn<'_>,
    detail: &capstone::InsnDetail<'_>,
    ops: &[X86Operand],
) -> bool {
    for r_id in detail.regs_read() {
        if is_ctrl_or_debug_reg(*r_id) {
            return false;
        }
        if let Some(info) = resolve_x86_reg_id(*r_id) {
            state.read_reg(info.canon);
        }
    }
    for op in ops {
        match &op.op_type {
            X86OperandType::Reg(r_id) => {
                if is_ctrl_or_debug_reg(*r_id) {
                    return false;
                }
                if let Some(info) = resolve_x86_reg_id(*r_id) {
                    if op.access.is_none_or(|a| a.is_readable()) {
                        state.read_reg(info.canon);
                    }
                    if op.access.is_some_and(|a| a.is_writable()) {
                        if info.canon == Reg::Rsp {
                            state.sp_base = SpBase::Unknown;
                            state.sp_disp = 0;
                            state.stack_writes.clear();
                        }
                        if state.is_zero_extending_full(info) {
                            state.write_reg_sym(info.canon, SymVal::Unknown);
                        } else {
                            state.clobber_partial(info.canon);
                        }
                    }
                }
            }
            X86OperandType::Mem(mem) => {
                state.record_mem_reads(mem);
                let width = op.size.max(1);
                let resolved = state.resolve_simple_mem(mem);
                if op.access.is_some_and(|a| a.is_writable()) {
                    state.invalidate_stack_writes_on_mem_write(resolved, width);
                }
                if let Some((base, disp)) = resolved {
                    if op.access.is_none_or(|a| a.is_readable()) {
                        state.mem_ops.push(MemOp::Read {
                            base,
                            disp,
                            width,
                            dst: None,
                        });
                    }
                    if op.access.is_some_and(|a| a.is_writable()) {
                        state.mem_ops.push(MemOp::Write {
                            base,
                            disp,
                            width,
                            src: None,
                        });
                    }
                }
            }
            _ => {}
        }
    }
    for r_id in detail.regs_write() {
        if is_ctrl_or_debug_reg(*r_id) {
            return false;
        }
        if is_flags_reg(*r_id) {
            state.clobbers_flags = true;
            continue;
        }
        if let Some(info) = resolve_x86_reg_id(*r_id) {
            if info.canon == Reg::Rsp {
                state.sp_base = SpBase::Unknown;
                state.sp_disp = 0;
                state.stack_writes.clear();
            }
            if state.is_zero_extending_full(info) {
                state.write_reg_sym(info.canon, SymVal::Unknown);
            } else {
                state.clobber_partial(info.canon);
            }
        }
    }
    true
}

/// Resolve a Capstone `RegId` to canonical x86/x86_64 `Reg` (any register width).
pub fn resolve_x86_reg_canon(id: RegId) -> Option<Reg> {
    resolve_x86_reg_id(id).map(|info| info.canon)
}

fn resolve_x86_reg_id(id: RegId) -> Option<X86RegInfo> {
    let raw = id.0 as u32;
    let info = |canon, width_bytes| {
        Some(X86RegInfo {
            canon,
            width_bytes,
            is_high8: false,
        })
    };
    let high8 = |canon| {
        Some(X86RegInfo {
            canon,
            width_bytes: 1,
            is_high8: true,
        })
    };

    match raw {
        X86Reg::X86_REG_RAX => info(Reg::Rax, 8),
        X86Reg::X86_REG_EAX => info(Reg::Rax, 4),
        X86Reg::X86_REG_AX => info(Reg::Rax, 2),
        X86Reg::X86_REG_AL => info(Reg::Rax, 1),
        X86Reg::X86_REG_AH => high8(Reg::Rax),

        X86Reg::X86_REG_RBX => info(Reg::Rbx, 8),
        X86Reg::X86_REG_EBX => info(Reg::Rbx, 4),
        X86Reg::X86_REG_BX => info(Reg::Rbx, 2),
        X86Reg::X86_REG_BL => info(Reg::Rbx, 1),
        X86Reg::X86_REG_BH => high8(Reg::Rbx),

        X86Reg::X86_REG_RCX => info(Reg::Rcx, 8),
        X86Reg::X86_REG_ECX => info(Reg::Rcx, 4),
        X86Reg::X86_REG_CX => info(Reg::Rcx, 2),
        X86Reg::X86_REG_CL => info(Reg::Rcx, 1),
        X86Reg::X86_REG_CH => high8(Reg::Rcx),

        X86Reg::X86_REG_RDX => info(Reg::Rdx, 8),
        X86Reg::X86_REG_EDX => info(Reg::Rdx, 4),
        X86Reg::X86_REG_DX => info(Reg::Rdx, 2),
        X86Reg::X86_REG_DL => info(Reg::Rdx, 1),
        X86Reg::X86_REG_DH => high8(Reg::Rdx),

        X86Reg::X86_REG_RSI => info(Reg::Rsi, 8),
        X86Reg::X86_REG_ESI => info(Reg::Rsi, 4),
        X86Reg::X86_REG_SI => info(Reg::Rsi, 2),
        X86Reg::X86_REG_SIL => info(Reg::Rsi, 1),

        X86Reg::X86_REG_RDI => info(Reg::Rdi, 8),
        X86Reg::X86_REG_EDI => info(Reg::Rdi, 4),
        X86Reg::X86_REG_DI => info(Reg::Rdi, 2),
        X86Reg::X86_REG_DIL => info(Reg::Rdi, 1),

        X86Reg::X86_REG_RBP => info(Reg::Rbp, 8),
        X86Reg::X86_REG_EBP => info(Reg::Rbp, 4),
        X86Reg::X86_REG_BP => info(Reg::Rbp, 2),
        X86Reg::X86_REG_BPL => info(Reg::Rbp, 1),

        X86Reg::X86_REG_RSP => info(Reg::Rsp, 8),
        X86Reg::X86_REG_ESP => info(Reg::Rsp, 4),
        X86Reg::X86_REG_SP => info(Reg::Rsp, 2),
        X86Reg::X86_REG_SPL => info(Reg::Rsp, 1),

        X86Reg::X86_REG_R8 => info(Reg::R8, 8),
        X86Reg::X86_REG_R8D => info(Reg::R8, 4),
        X86Reg::X86_REG_R8W => info(Reg::R8, 2),
        X86Reg::X86_REG_R8B => info(Reg::R8, 1),

        X86Reg::X86_REG_R9 => info(Reg::R9, 8),
        X86Reg::X86_REG_R9D => info(Reg::R9, 4),
        X86Reg::X86_REG_R9W => info(Reg::R9, 2),
        X86Reg::X86_REG_R9B => info(Reg::R9, 1),

        X86Reg::X86_REG_R10 => info(Reg::R10, 8),
        X86Reg::X86_REG_R10D => info(Reg::R10, 4),
        X86Reg::X86_REG_R10W => info(Reg::R10, 2),
        X86Reg::X86_REG_R10B => info(Reg::R10, 1),

        X86Reg::X86_REG_R11 => info(Reg::R11, 8),
        X86Reg::X86_REG_R11D => info(Reg::R11, 4),
        X86Reg::X86_REG_R11W => info(Reg::R11, 2),
        X86Reg::X86_REG_R11B => info(Reg::R11, 1),

        X86Reg::X86_REG_R12 => info(Reg::R12, 8),
        X86Reg::X86_REG_R12D => info(Reg::R12, 4),
        X86Reg::X86_REG_R12W => info(Reg::R12, 2),
        X86Reg::X86_REG_R12B => info(Reg::R12, 1),

        X86Reg::X86_REG_R13 => info(Reg::R13, 8),
        X86Reg::X86_REG_R13D => info(Reg::R13, 4),
        X86Reg::X86_REG_R13W => info(Reg::R13, 2),
        X86Reg::X86_REG_R13B => info(Reg::R13, 1),

        X86Reg::X86_REG_R14 => info(Reg::R14, 8),
        X86Reg::X86_REG_R14D => info(Reg::R14, 4),
        X86Reg::X86_REG_R14W => info(Reg::R14, 2),
        X86Reg::X86_REG_R14B => info(Reg::R14, 1),

        X86Reg::X86_REG_R15 => info(Reg::R15, 8),
        X86Reg::X86_REG_R15D => info(Reg::R15, 4),
        X86Reg::X86_REG_R15W => info(Reg::R15, 2),
        X86Reg::X86_REG_R15B => info(Reg::R15, 1),

        X86Reg::X86_REG_RIP => info(Reg::Rip, 8),
        X86Reg::X86_REG_EIP => info(Reg::Rip, 4),
        X86Reg::X86_REG_IP => info(Reg::Rip, 2),

        _ => None,
    }
}

fn is_flags_reg(id: RegId) -> bool {
    id == RegId(X86Reg::X86_REG_EFLAGS as RegIdInt)
}

fn is_ctrl_or_debug_reg(id: RegId) -> bool {
    let raw = id.0 as u32;
    (X86Reg::X86_REG_CR0..=X86Reg::X86_REG_CR15).contains(&raw)
        || (X86Reg::X86_REG_DR0..=X86Reg::X86_REG_DR15).contains(&raw)
}

fn is_seg_reg(id: RegId) -> bool {
    let raw = id.0 as u32;
    matches!(
        raw,
        X86Reg::X86_REG_CS
            | X86Reg::X86_REG_DS
            | X86Reg::X86_REG_ES
            | X86Reg::X86_REG_FS
            | X86Reg::X86_REG_GS
            | X86Reg::X86_REG_SS
    )
}

fn is_tls_segment(id: RegId) -> bool {
    let raw = id.0 as u32;
    raw == X86Reg::X86_REG_FS || raw == X86Reg::X86_REG_GS
}

fn has_group(groups: &[capstone::InsnGroupId], target: InsnGroupType::Type) -> bool {
    let raw = target as u8;
    groups.iter().any(|g| g.0 == raw)
}

fn has_forbidden_group(groups: &[capstone::InsnGroupId]) -> bool {
    has_group(groups, InsnGroupType::CS_GRP_JUMP)
        || has_group(groups, InsnGroupType::CS_GRP_CALL)
        || has_group(groups, InsnGroupType::CS_GRP_RET)
        || has_group(groups, InsnGroupType::CS_GRP_INT)
        || has_group(groups, InsnGroupType::CS_GRP_IRET)
        || has_group(groups, InsnGroupType::CS_GRP_PRIVILEGE)
        || has_group(groups, InsnGroupType::CS_GRP_BRANCH_RELATIVE)
}

fn is_forbidden_x86_insn_id(insn_id: u32, is_terminator: bool) -> bool {
    let common_trap = insn_id == X86Insn::X86_INS_INVALID as u32
        || insn_id == X86Insn::X86_INS_UD0 as u32
        || insn_id == X86Insn::X86_INS_UD1 as u32
        || insn_id == X86Insn::X86_INS_UD2 as u32
        || insn_id == X86Insn::X86_INS_HLT as u32
        || insn_id == X86Insn::X86_INS_INT1 as u32
        || insn_id == X86Insn::X86_INS_INT3 as u32
        || insn_id == X86Insn::X86_INS_INTO as u32
        || insn_id == X86Insn::X86_INS_BOUND as u32
        || insn_id == X86Insn::X86_INS_CLI as u32
        || insn_id == X86Insn::X86_INS_STI as u32
        || insn_id == X86Insn::X86_INS_IN as u32
        || insn_id == X86Insn::X86_INS_OUT as u32
        || insn_id == X86Insn::X86_INS_INSB as u32
        || insn_id == X86Insn::X86_INS_INSW as u32
        || insn_id == X86Insn::X86_INS_INSD as u32
        || insn_id == X86Insn::X86_INS_OUTSB as u32
        || insn_id == X86Insn::X86_INS_OUTSW as u32
        || insn_id == X86Insn::X86_INS_OUTSD as u32
        || insn_id == X86Insn::X86_INS_LGDT as u32
        || insn_id == X86Insn::X86_INS_LIDT as u32
        || insn_id == X86Insn::X86_INS_LLDT as u32
        || insn_id == X86Insn::X86_INS_LTR as u32
        || insn_id == X86Insn::X86_INS_SGDT as u32
        || insn_id == X86Insn::X86_INS_SIDT as u32
        || insn_id == X86Insn::X86_INS_SLDT as u32
        || insn_id == X86Insn::X86_INS_STR as u32
        || insn_id == X86Insn::X86_INS_LMSW as u32
        || insn_id == X86Insn::X86_INS_SMSW as u32
        || insn_id == X86Insn::X86_INS_CLTS as u32
        || insn_id == X86Insn::X86_INS_INVD as u32
        || insn_id == X86Insn::X86_INS_WBINVD as u32
        || insn_id == X86Insn::X86_INS_INVLPG as u32
        || insn_id == X86Insn::X86_INS_RDMSR as u32
        || insn_id == X86Insn::X86_INS_WRMSR as u32
        || insn_id == X86Insn::X86_INS_SWAPGS as u32
        || insn_id == X86Insn::X86_INS_SYSRET as u32
        || insn_id == X86Insn::X86_INS_SYSEXIT as u32
        || insn_id == X86Insn::X86_INS_ARPL as u32
        || insn_id == X86Insn::X86_INS_LAR as u32
        || insn_id == X86Insn::X86_INS_LSL as u32
        || insn_id == X86Insn::X86_INS_VERR as u32
        || insn_id == X86Insn::X86_INS_VERW as u32
        || insn_id == X86Insn::X86_INS_AAM as u32
        || insn_id == X86Insn::X86_INS_AAD as u32
        || insn_id == X86Insn::X86_INS_RSM as u32;

    if common_trap {
        return true;
    }

    if !is_terminator {
        return insn_id == X86Insn::X86_INS_SYSCALL as u32
            || insn_id == X86Insn::X86_INS_SYSENTER as u32
            || insn_id == X86Insn::X86_INS_INT as u32
            || insn_id == X86Insn::X86_INS_RET as u32
            || insn_id == X86Insn::X86_INS_RETF as u32
            || insn_id == X86Insn::X86_INS_RETFQ as u32
            || insn_id == X86Insn::X86_INS_JMP as u32
            || insn_id == X86Insn::X86_INS_CALL as u32
            || insn_id == X86Insn::X86_INS_LOOP as u32
            || insn_id == X86Insn::X86_INS_LOOPE as u32
            || insn_id == X86Insn::X86_INS_LOOPNE as u32
            || insn_id == X86Insn::X86_INS_JECXZ as u32
            || insn_id == X86Insn::X86_INS_JRCXZ as u32;
    }

    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RiscRegInfo {
    canon: Option<Reg>,
    is_zero_reg: bool,
    width_bytes: u8,
}

impl RiscRegInfo {
    fn gpr(canon: Reg, width_bytes: u8) -> Self {
        Self {
            canon: Some(canon),
            is_zero_reg: false,
            width_bytes,
        }
    }

    fn zero(width_bytes: u8) -> Self {
        Self {
            canon: None,
            is_zero_reg: true,
            width_bytes,
        }
    }
}

/// Resolve a Capstone AArch64 `RegId` to canonical `Reg` (`X(0..29)`, `Lr` for `x30/lr`, `Sp`, `None` for `xzr/wzr`/SIMD).
pub fn resolve_arm64_reg_canon(id: RegId) -> Option<Reg> {
    resolve_arm64_reg_info(id).and_then(|info| info.canon)
}

fn resolve_arm64_reg_info(id: RegId) -> Option<RiscRegInfo> {
    let raw = id.0 as u32;
    let x_idx = raw.wrapping_sub(Arm64Reg::ARM64_REG_X0);
    if x_idx <= 28 {
        return Some(RiscRegInfo::gpr(Reg::X(x_idx as u8), 8));
    }
    let w_idx = raw.wrapping_sub(Arm64Reg::ARM64_REG_W0);
    if w_idx <= 28 {
        return Some(RiscRegInfo::gpr(Reg::X(w_idx as u8), 4));
    }
    match raw {
        Arm64Reg::ARM64_REG_FP => Some(RiscRegInfo::gpr(Reg::X(29), 8)), // X29 == FP
        Arm64Reg::ARM64_REG_W29 => Some(RiscRegInfo::gpr(Reg::X(29), 4)),
        Arm64Reg::ARM64_REG_LR => Some(RiscRegInfo::gpr(Reg::Lr, 8)), // X30 == LR
        Arm64Reg::ARM64_REG_W30 => Some(RiscRegInfo::gpr(Reg::Lr, 4)),
        Arm64Reg::ARM64_REG_SP => Some(RiscRegInfo::gpr(Reg::Sp, 8)),
        Arm64Reg::ARM64_REG_WSP => Some(RiscRegInfo::gpr(Reg::Sp, 4)),
        Arm64Reg::ARM64_REG_XZR => Some(RiscRegInfo::zero(8)),
        Arm64Reg::ARM64_REG_WZR => Some(RiscRegInfo::zero(4)),
        _ => None,
    }
}

/// Resolve a Capstone ARM/Thumb `RegId` to canonical `Reg` (`X(0..12)`, `Sp`, `Lr`, `Pc`).
pub fn resolve_arm_reg_canon(id: RegId) -> Option<Reg> {
    resolve_arm_reg_info(id).and_then(|info| info.canon)
}

fn resolve_arm_reg_info(id: RegId) -> Option<RiscRegInfo> {
    let raw = id.0 as u32;
    if (ArmReg::ARM_REG_R0..=ArmReg::ARM_REG_R12).contains(&raw) {
        let idx = (raw - ArmReg::ARM_REG_R0) as u8;
        return Some(RiscRegInfo::gpr(Reg::X(idx), 4));
    }
    match raw {
        ArmReg::ARM_REG_SP => Some(RiscRegInfo::gpr(Reg::Sp, 4)),
        ArmReg::ARM_REG_LR => Some(RiscRegInfo::gpr(Reg::Lr, 4)),
        ArmReg::ARM_REG_PC => Some(RiscRegInfo::gpr(Reg::Pc, 4)),
        _ => None,
    }
}

/// Resolve a Capstone RISC-V `RegId` to canonical `Reg` (`Lr` for `x1/ra`, `Sp` for `x2/sp`, `X(3..31)`; `None` for `x0/zero`).
pub fn resolve_riscv_reg_canon(id: RegId) -> Option<Reg> {
    resolve_riscv_reg_info(id).and_then(|info| info.canon)
}

fn resolve_riscv_reg_info(id: RegId) -> Option<RiscRegInfo> {
    let raw = id.0 as u32;
    match raw {
        RiscVReg::RISCV_REG_X0 => Some(RiscRegInfo::zero(8)),
        RiscVReg::RISCV_REG_X1 => Some(RiscRegInfo::gpr(Reg::Lr, 8)),
        RiscVReg::RISCV_REG_X2 => Some(RiscRegInfo::gpr(Reg::Sp, 8)),
        r if (RiscVReg::RISCV_REG_X3..=RiscVReg::RISCV_REG_X31).contains(&r) => {
            let num = (r - RiscVReg::RISCV_REG_X0) as u8;
            Some(RiscRegInfo::gpr(Reg::X(num), 8))
        }
        _ => None,
    }
}

fn read_risc_sym(state: &mut LifterState, info: RiscRegInfo) -> SymVal {
    if info.is_zero_reg {
        return SymVal::Const(0);
    }
    match info.canon {
        Some(reg) => state.read_reg(reg),
        None => SymVal::Unknown,
    }
}

fn write_risc_sym(state: &mut LifterState, info: RiscRegInfo, val: SymVal, ptr_bytes: u8) {
    if info.is_zero_reg {
        return;
    }
    let Some(dst) = info.canon else {
        return;
    };
    if dst == Reg::Sp {
        state.sp_base = SpBase::Unknown;
        state.sp_disp = 0;
        state.stack_writes.clear();
        state.write_reg_sym(Reg::Sp, SymVal::Unknown);
        return;
    }
    if info.width_bytes == ptr_bytes {
        state.write_reg_sym(dst, val);
    } else if ptr_bytes == 8 && info.width_bytes == 4 {
        // AArch64 W(n) 32-bit write zero-extends into full 64-bit X(n).
        let lifted = match val {
            SymVal::Const(c) => SymVal::Const((c as u32) as u64),
            _ => SymVal::Unknown,
        };
        state.write_reg_sym(dst, lifted);
    } else {
        state.clobber_partial(dst);
    }
}

fn is_arm64_flags_reg(id: RegId) -> bool {
    id.0 as u32 == Arm64Reg::ARM64_REG_NZCV
}

fn is_arm_flags_reg(id: RegId) -> bool {
    let raw = id.0 as u32;
    matches!(
        raw,
        ArmReg::ARM_REG_CPSR
            | ArmReg::ARM_REG_APSR
            | ArmReg::ARM_REG_APSR_NZCV
            | ArmReg::ARM_REG_SPSR
    )
}

pub fn is_forbidden_arm64_insn_id(insn_id: u32, is_terminator: bool) -> bool {
    let common_trap = insn_id == Arm64Insn::ARM64_INS_INVALID as u32
        || insn_id == Arm64Insn::ARM64_INS_BRK as u32
        || insn_id == Arm64Insn::ARM64_INS_HLT as u32
        || insn_id == Arm64Insn::ARM64_INS_HVC as u32
        || insn_id == Arm64Insn::ARM64_INS_SMC as u32
        || insn_id == Arm64Insn::ARM64_INS_DCPS1 as u32
        || insn_id == Arm64Insn::ARM64_INS_DCPS2 as u32
        || insn_id == Arm64Insn::ARM64_INS_DCPS3 as u32
        || insn_id == Arm64Insn::ARM64_INS_DRPS as u32
        || insn_id == Arm64Insn::ARM64_INS_ERET as u32
        || insn_id == Arm64Insn::ARM64_INS_ERETAA as u32
        || insn_id == Arm64Insn::ARM64_INS_ERETAB as u32
        || insn_id == Arm64Insn::ARM64_INS_WFI as u32
        || insn_id == Arm64Insn::ARM64_INS_WFE as u32
        || insn_id == Arm64Insn::ARM64_INS_MSR as u32
        || insn_id == Arm64Insn::ARM64_INS_SYS as u32
        || insn_id == Arm64Insn::ARM64_INS_SYSL as u32
        || insn_id == Arm64Insn::ARM64_INS_IC as u32
        || insn_id == Arm64Insn::ARM64_INS_DC as u32
        || insn_id == Arm64Insn::ARM64_INS_AT as u32
        || insn_id == Arm64Insn::ARM64_INS_TLBI as u32;

    if common_trap {
        return true;
    }

    if !is_terminator {
        return insn_id == Arm64Insn::ARM64_INS_SVC as u32
            || insn_id == Arm64Insn::ARM64_INS_RET as u32
            || insn_id == Arm64Insn::ARM64_INS_RETAA as u32
            || insn_id == Arm64Insn::ARM64_INS_RETAB as u32
            || insn_id == Arm64Insn::ARM64_INS_B as u32
            || insn_id == Arm64Insn::ARM64_INS_BL as u32
            || insn_id == Arm64Insn::ARM64_INS_BR as u32
            || insn_id == Arm64Insn::ARM64_INS_BLR as u32
            || insn_id == Arm64Insn::ARM64_INS_BRAA as u32
            || insn_id == Arm64Insn::ARM64_INS_BRAAZ as u32
            || insn_id == Arm64Insn::ARM64_INS_BRAB as u32
            || insn_id == Arm64Insn::ARM64_INS_BRABZ as u32
            || insn_id == Arm64Insn::ARM64_INS_BLRAA as u32
            || insn_id == Arm64Insn::ARM64_INS_BLRAAZ as u32
            || insn_id == Arm64Insn::ARM64_INS_BLRAB as u32
            || insn_id == Arm64Insn::ARM64_INS_BLRABZ as u32
            || insn_id == Arm64Insn::ARM64_INS_CBZ as u32
            || insn_id == Arm64Insn::ARM64_INS_CBNZ as u32
            || insn_id == Arm64Insn::ARM64_INS_TBZ as u32
            || insn_id == Arm64Insn::ARM64_INS_TBNZ as u32;
    }

    false
}

pub fn is_forbidden_arm_insn_id(insn_id: u32, is_terminator: bool) -> bool {
    let common_trap = insn_id == ArmInsn::ARM_INS_INVALID as u32
        || insn_id == ArmInsn::ARM_INS_BKPT as u32
        || insn_id == ArmInsn::ARM_INS_HLT as u32
        || insn_id == ArmInsn::ARM_INS_UDF as u32
        || insn_id == ArmInsn::ARM_INS_TRAP as u32
        || insn_id == ArmInsn::ARM_INS_HVC as u32
        || insn_id == ArmInsn::ARM_INS_SMC as u32
        || insn_id == ArmInsn::ARM_INS_ERET as u32
        || insn_id == ArmInsn::ARM_INS_WFI as u32
        || insn_id == ArmInsn::ARM_INS_WFE as u32
        || insn_id == ArmInsn::ARM_INS_CPS as u32
        || insn_id == ArmInsn::ARM_INS_MSR as u32
        || insn_id == ArmInsn::ARM_INS_MCR as u32
        || insn_id == ArmInsn::ARM_INS_MCR2 as u32
        || insn_id == ArmInsn::ARM_INS_MCRR as u32
        || insn_id == ArmInsn::ARM_INS_MCRR2 as u32
        || insn_id == ArmInsn::ARM_INS_MRC as u32
        || insn_id == ArmInsn::ARM_INS_MRC2 as u32
        || insn_id == ArmInsn::ARM_INS_MRRC as u32
        || insn_id == ArmInsn::ARM_INS_MRRC2 as u32
        || insn_id == ArmInsn::ARM_INS_SETEND as u32
        || insn_id == ArmInsn::ARM_INS_SETPAN as u32
        || insn_id == ArmInsn::ARM_INS_RFEDA as u32
        || insn_id == ArmInsn::ARM_INS_RFEDB as u32
        || insn_id == ArmInsn::ARM_INS_RFEIA as u32
        || insn_id == ArmInsn::ARM_INS_RFEIB as u32
        || insn_id == ArmInsn::ARM_INS_SRSDA as u32
        || insn_id == ArmInsn::ARM_INS_SRSDB as u32
        || insn_id == ArmInsn::ARM_INS_SRSIA as u32
        || insn_id == ArmInsn::ARM_INS_SRSIB as u32
        || insn_id == ArmInsn::ARM_INS_DCPS1 as u32
        || insn_id == ArmInsn::ARM_INS_DCPS2 as u32
        || insn_id == ArmInsn::ARM_INS_DCPS3 as u32;

    if common_trap {
        return true;
    }

    if !is_terminator {
        return insn_id == ArmInsn::ARM_INS_SVC as u32
            || insn_id == ArmInsn::ARM_INS_B as u32
            || insn_id == ArmInsn::ARM_INS_BL as u32
            || insn_id == ArmInsn::ARM_INS_BX as u32
            || insn_id == ArmInsn::ARM_INS_BXJ as u32
            || insn_id == ArmInsn::ARM_INS_BLX as u32
            || insn_id == ArmInsn::ARM_INS_BXNS as u32
            || insn_id == ArmInsn::ARM_INS_BLXNS as u32
            || insn_id == ArmInsn::ARM_INS_CBZ as u32
            || insn_id == ArmInsn::ARM_INS_CBNZ as u32
            || insn_id == ArmInsn::ARM_INS_TBB as u32
            || insn_id == ArmInsn::ARM_INS_TBH as u32
            || insn_id == ArmInsn::ARM_INS_IT as u32;
    }

    false
}

pub fn is_forbidden_riscv_insn_id(insn_id: u32, is_terminator: bool) -> bool {
    let common_trap = insn_id == RiscVInsn::RISCV_INS_INVALID as u32
        || insn_id == RiscVInsn::RISCV_INS_EBREAK as u32
        || insn_id == RiscVInsn::RISCV_INS_C_EBREAK as u32
        || insn_id == RiscVInsn::RISCV_INS_UNIMP as u32
        || insn_id == RiscVInsn::RISCV_INS_C_UNIMP as u32
        || insn_id == RiscVInsn::RISCV_INS_MRET as u32
        || insn_id == RiscVInsn::RISCV_INS_SRET as u32
        || insn_id == RiscVInsn::RISCV_INS_URET as u32
        || insn_id == RiscVInsn::RISCV_INS_WFI as u32
        || insn_id == RiscVInsn::RISCV_INS_SFENCE_VMA as u32
        || insn_id == RiscVInsn::RISCV_INS_CSRRC as u32
        || insn_id == RiscVInsn::RISCV_INS_CSRRCI as u32
        || insn_id == RiscVInsn::RISCV_INS_CSRRS as u32
        || insn_id == RiscVInsn::RISCV_INS_CSRRSI as u32
        || insn_id == RiscVInsn::RISCV_INS_CSRRW as u32
        || insn_id == RiscVInsn::RISCV_INS_CSRRWI as u32;

    if common_trap {
        return true;
    }

    if !is_terminator {
        return insn_id == RiscVInsn::RISCV_INS_ECALL as u32
            || insn_id == RiscVInsn::RISCV_INS_JAL as u32
            || insn_id == RiscVInsn::RISCV_INS_JALR as u32
            || insn_id == RiscVInsn::RISCV_INS_C_J as u32
            || insn_id == RiscVInsn::RISCV_INS_C_JAL as u32
            || insn_id == RiscVInsn::RISCV_INS_C_JR as u32
            || insn_id == RiscVInsn::RISCV_INS_C_JALR as u32
            || insn_id == RiscVInsn::RISCV_INS_BEQ as u32
            || insn_id == RiscVInsn::RISCV_INS_BNE as u32
            || insn_id == RiscVInsn::RISCV_INS_BLT as u32
            || insn_id == RiscVInsn::RISCV_INS_BGE as u32
            || insn_id == RiscVInsn::RISCV_INS_BLTU as u32
            || insn_id == RiscVInsn::RISCV_INS_BGEU as u32
            || insn_id == RiscVInsn::RISCV_INS_C_BEQZ as u32
            || insn_id == RiscVInsn::RISCV_INS_C_BNEZ as u32;
    }

    false
}

pub fn arm_detail_is_unconditional(arm: &ArmInsnDetail<'_>) -> bool {
    matches!(arm.cc(), ArmCC::ARM_CC_AL | ArmCC::ARM_CC_INVALID)
}

pub fn arm_insn_writes_pc(cs: &Capstone, insn: &Insn<'_>) -> bool {
    let Ok(detail) = cs.insn_detail(insn) else {
        return false;
    };
    if detail
        .regs_write()
        .iter()
        .any(|r| r.0 as u32 == ArmReg::ARM_REG_PC)
    {
        return true;
    }
    let ArchDetail::ArmDetail(arm) = detail.arch_detail() else {
        return false;
    };
    let insn_id = insn.id().0;
    let ops: Vec<ArmOperand> = arm.operands().collect();
    if insn_id == ArmInsn::ARM_INS_POP as u32 {
        return ops.iter().any(
            |op| matches!(op.op_type, ArmOperandType::Reg(r) if r.0 as u32 == ArmReg::ARM_REG_PC),
        );
    }
    if matches!(
        insn_id,
        id if id == ArmInsn::ARM_INS_LDM as u32
            || id == ArmInsn::ARM_INS_LDMDA as u32
            || id == ArmInsn::ARM_INS_LDMDB as u32
            || id == ArmInsn::ARM_INS_LDMIB as u32
    ) {
        return ops.iter().skip(1).any(
            |op| matches!(op.op_type, ArmOperandType::Reg(r) if r.0 as u32 == ArmReg::ARM_REG_PC),
        );
    }
    ops.first().is_some_and(
        |op| matches!(op.op_type, ArmOperandType::Reg(r) if r.0 as u32 == ArmReg::ARM_REG_PC),
    )
}

// ---------------------------------------------------------------------------
// AArch64 Semantic Lifter
// ---------------------------------------------------------------------------

fn lift_arm64_effect(
    arch: TargetArch,
    cs: &Capstone,
    insns: &[Insn<'_>],
    terminal: TerminalKind,
) -> Option<Effect> {
    let mut state = LifterState::new(arch);

    let prefix_len = insns.len().saturating_sub(1);
    for insn in &insns[..prefix_len] {
        if !lift_arm64_prefix_insn(&mut state, cs, insn) {
            return None;
        }
    }

    let term_insn = insns.last()?;
    let term_detail = cs.insn_detail(term_insn).ok()?;
    let term_groups = term_detail.groups();
    if has_group(term_groups, InsnGroupType::CS_GRP_PRIVILEGE)
        || has_group(term_groups, InsnGroupType::CS_GRP_IRET)
        || is_forbidden_arm64_insn_id(term_insn.id().0, true)
    {
        return None;
    }

    if let ArchDetail::Arm64Detail(a64) = term_detail.arch_detail() {
        if !matches!(
            a64.cc(),
            capstone::arch::arm64::Arm64CC::ARM64_CC_INVALID
                | capstone::arch::arm64::Arm64CC::ARM64_CC_AL
                | capstone::arch::arm64::Arm64CC::ARM64_CC_NV
        ) {
            return None;
        }
        // `ret xN` where N != 30 explicitly reads xN; `braa xN, Xm` reads key modifier Xm too.
        if term_insn.id().0 == Arm64Insn::ARM64_INS_RET as u32 {
            if let Some(op0) = a64.operands().next() {
                if let Arm64OperandType::Reg(r) = op0.op_type {
                    if let Some(info) = resolve_arm64_reg_info(r) {
                        if info.canon != Some(Reg::Lr) {
                            read_risc_sym(&mut state, info);
                        }
                    }
                }
            }
        }
        if matches!(
            term_insn.id().0,
            id if id == Arm64Insn::ARM64_INS_BRAA as u32
                || id == Arm64Insn::ARM64_INS_BRAB as u32
                || id == Arm64Insn::ARM64_INS_BLRAA as u32
                || id == Arm64Insn::ARM64_INS_BLRAB as u32
        ) {
            for op in a64.operands().skip(1) {
                if let Arm64OperandType::Reg(r) = op.op_type {
                    if let Some(info) = resolve_arm64_reg_info(r) {
                        read_risc_sym(&mut state, info);
                    }
                }
            }
        }
    }

    match terminal {
        TerminalKind::IndirectJmp(reg) => {
            state.read_reg(reg);
        }
        TerminalKind::IndirectCall(reg) => {
            state.read_reg(reg);
            state.write_reg_sym(Reg::Lr, SymVal::Unknown);
        }
        TerminalKind::Svc | TerminalKind::Ret { .. } => {}
        _ => {}
    }

    Some(state.finalize(terminal))
}

fn arm64_shift_lsl(op: &Arm64Operand) -> Option<u32> {
    match op.shift {
        Arm64Shift::Invalid => Some(0),
        Arm64Shift::Lsl(n) => Some(n),
        _ => None,
    }
}

fn arm64_is_unmodified_reg_op(op: &Arm64Operand) -> bool {
    matches!(op.shift, Arm64Shift::Invalid | Arm64Shift::Lsl(0))
        && matches!(
            op.ext,
            capstone::arch::arm64::Arm64Extender::ARM64_EXT_INVALID
                | capstone::arch::arm64::Arm64Extender::ARM64_EXT_UXTX
        )
}

fn lift_arm64_prefix_insn(state: &mut LifterState, cs: &Capstone, insn: &Insn<'_>) -> bool {
    let Ok(detail) = cs.insn_detail(insn) else {
        return false;
    };
    let groups = detail.groups();
    if has_forbidden_group(groups) {
        return false;
    }

    let insn_id = insn.id().0;
    if is_forbidden_arm64_insn_id(insn_id, false) {
        return false;
    }

    let ArchDetail::Arm64Detail(a64) = detail.arch_detail() else {
        return false;
    };
    let ops: Vec<Arm64Operand> = a64.operands().collect();

    // Reject EL1+ system register accesses (`RegMsr`/`Sys`), allow unprivileged GPR/FP instructions.
    if ops.iter().any(|op| {
        matches!(
            op.op_type,
            Arm64OperandType::RegMsr(_) | Arm64OperandType::Pstate(_) | Arm64OperandType::Sys(_)
        )
    }) {
        return false;
    }

    if a64.update_flags() || detail.regs_write().iter().any(|r| is_arm64_flags_reg(*r)) {
        state.clobbers_flags = true;
    }

    match insn_id {
        id if id == Arm64Insn::ARM64_INS_NOP as u32
            || id == Arm64Insn::ARM64_INS_YIELD as u32
            || id == Arm64Insn::ARM64_INS_CSDB as u32
            || id == Arm64Insn::ARM64_INS_ESB as u32
            || id == Arm64Insn::ARM64_INS_HINT as u32
            || id == Arm64Insn::ARM64_INS_DMB as u32
            || id == Arm64Insn::ARM64_INS_DSB as u32
            || id == Arm64Insn::ARM64_INS_ISB as u32 =>
        {
            true
        }

        id if id == Arm64Insn::ARM64_INS_CMP as u32
            || id == Arm64Insn::ARM64_INS_CMN as u32
            || id == Arm64Insn::ARM64_INS_TST as u32
            || id == Arm64Insn::ARM64_INS_CCMP as u32
            || id == Arm64Insn::ARM64_INS_CCMN as u32 =>
        {
            state.clobbers_flags = true;
            for op in &ops {
                if let Arm64OperandType::Reg(r) = op.op_type {
                    if let Some(info) = resolve_arm64_reg_info(r) {
                        read_risc_sym(state, info);
                    }
                }
            }
            true
        }

        id if id == Arm64Insn::ARM64_INS_MOV as u32 => lift_arm64_mov(state, &ops),
        id if id == Arm64Insn::ARM64_INS_MOVZ as u32 => lift_arm64_movz_n(state, &ops, false),
        id if id == Arm64Insn::ARM64_INS_MOVN as u32 => lift_arm64_movz_n(state, &ops, true),
        id if id == Arm64Insn::ARM64_INS_MOVK as u32 => lift_arm64_movk(state, &ops),
        id if id == Arm64Insn::ARM64_INS_MVN as u32 => lift_arm64_mvn(state, &ops),
        id if id == Arm64Insn::ARM64_INS_ORR as u32 => lift_arm64_orr(state, &ops),
        id if id == Arm64Insn::ARM64_INS_EOR as u32 || id == Arm64Insn::ARM64_INS_EORS as u32 => {
            lift_arm64_eor_or_sub(state, &ops, true)
        }
        id if id == Arm64Insn::ARM64_INS_SUB as u32 || id == Arm64Insn::ARM64_INS_SUBS as u32 => {
            lift_arm64_add_sub(state, &ops, false)
        }
        id if id == Arm64Insn::ARM64_INS_ADD as u32 || id == Arm64Insn::ARM64_INS_ADDS as u32 => {
            lift_arm64_add_sub(state, &ops, true)
        }
        id if id == Arm64Insn::ARM64_INS_AND as u32 || id == Arm64Insn::ARM64_INS_ANDS as u32 => {
            lift_arm64_and(state, &ops)
        }
        id if id == Arm64Insn::ARM64_INS_ADR as u32 || id == Arm64Insn::ARM64_INS_ADRP as u32 => {
            if let Some(Arm64OperandType::Reg(dst_id)) = ops.first().map(|o| &o.op_type) {
                if let Some(dst) = resolve_arm64_reg_info(*dst_id) {
                    write_risc_sym(state, dst, SymVal::Unknown, 8);
                }
            }
            true
        }

        id if id == Arm64Insn::ARM64_INS_LDP as u32 => {
            lift_arm64_ldp_stp(state, &a64, &ops, true, false)
        }
        id if id == Arm64Insn::ARM64_INS_LDPSW as u32 => {
            lift_arm64_ldp_stp(state, &a64, &ops, true, true)
        }
        id if id == Arm64Insn::ARM64_INS_STP as u32 => {
            lift_arm64_ldp_stp(state, &a64, &ops, false, false)
        }
        id if id == Arm64Insn::ARM64_INS_LDR as u32
            || id == Arm64Insn::ARM64_INS_LDUR as u32
            || id == Arm64Insn::ARM64_INS_LDRB as u32
            || id == Arm64Insn::ARM64_INS_LDURB as u32
            || id == Arm64Insn::ARM64_INS_LDRH as u32
            || id == Arm64Insn::ARM64_INS_LDURH as u32
            || id == Arm64Insn::ARM64_INS_LDRSB as u32
            || id == Arm64Insn::ARM64_INS_LDURSB as u32
            || id == Arm64Insn::ARM64_INS_LDRSH as u32
            || id == Arm64Insn::ARM64_INS_LDURSH as u32
            || id == Arm64Insn::ARM64_INS_LDRSW as u32
            || id == Arm64Insn::ARM64_INS_LDURSW as u32 =>
        {
            lift_arm64_ldr_str(state, insn_id, &a64, &ops, true)
        }
        id if id == Arm64Insn::ARM64_INS_STR as u32
            || id == Arm64Insn::ARM64_INS_STUR as u32
            || id == Arm64Insn::ARM64_INS_STRB as u32
            || id == Arm64Insn::ARM64_INS_STURB as u32
            || id == Arm64Insn::ARM64_INS_STRH as u32
            || id == Arm64Insn::ARM64_INS_STURH as u32 =>
        {
            lift_arm64_ldr_str(state, insn_id, &a64, &ops, false)
        }

        _ => lift_arm64_fallback(state, &detail, &a64, &ops),
    }
}

fn lift_arm64_mov(state: &mut LifterState, ops: &[Arm64Operand]) -> bool {
    if ops.len() < 2 {
        return true;
    }
    let Arm64OperandType::Reg(dst_id) = ops[0].op_type else {
        return true;
    };
    let Some(dst) = resolve_arm64_reg_info(dst_id) else {
        return true;
    };
    match &ops[1].op_type {
        Arm64OperandType::Reg(src_id) => {
            let Some(src) = resolve_arm64_reg_info(*src_id) else {
                write_risc_sym(state, dst, SymVal::Unknown, 8);
                return true;
            };
            let src_val = read_risc_sym(state, src);
            if dst.canon == Some(Reg::Sp) {
                if dst.width_bytes == 8 && src.width_bytes == 8 {
                    state.pivot_sp_to_val(src_val, 0);
                } else {
                    write_risc_sym(state, dst, SymVal::Unknown, 8);
                }
                return true;
            }
            if !arm64_is_unmodified_reg_op(&ops[1]) {
                write_risc_sym(state, dst, SymVal::Unknown, 8);
                return true;
            }
            if dst.width_bytes == 4 && src.width_bytes == 4 {
                // `mov w0, w1` zero-extends lower 32 bits; only clean consts propagate cleanly.
                let lifted = match src_val {
                    SymVal::Const(c) => SymVal::Const((c as u32) as u64),
                    _ => SymVal::Unknown,
                };
                write_risc_sym(state, dst, lifted, 8);
            } else {
                write_risc_sym(state, dst, src_val, 8);
            }
            true
        }
        Arm64OperandType::Imm(imm) => {
            let shift = arm64_shift_lsl(&ops[1]);
            if let Some(sh) = shift {
                let raw = (*imm as u64).wrapping_shl(sh);
                write_risc_sym(state, dst, SymVal::Const(raw), 8);
            } else {
                write_risc_sym(state, dst, SymVal::Unknown, 8);
            }
            true
        }
        _ => {
            write_risc_sym(state, dst, SymVal::Unknown, 8);
            true
        }
    }
}

fn lift_arm64_movz_n(state: &mut LifterState, ops: &[Arm64Operand], invert: bool) -> bool {
    if ops.len() < 2 {
        return true;
    }
    let Arm64OperandType::Reg(dst_id) = ops[0].op_type else {
        return true;
    };
    let Some(dst) = resolve_arm64_reg_info(dst_id) else {
        return true;
    };
    if let Arm64OperandType::Imm(imm) = ops[1].op_type {
        if let Some(sh) = arm64_shift_lsl(&ops[1]) {
            let shifted = ((imm as u64) & 0xffff).wrapping_shl(sh);
            let val = if invert { !shifted } else { shifted };
            write_risc_sym(state, dst, SymVal::Const(val), 8);
            return true;
        }
    }
    write_risc_sym(state, dst, SymVal::Unknown, 8);
    true
}

fn lift_arm64_movk(state: &mut LifterState, ops: &[Arm64Operand]) -> bool {
    if ops.len() < 2 {
        return true;
    }
    let Arm64OperandType::Reg(dst_id) = ops[0].op_type else {
        return true;
    };
    let Some(dst) = resolve_arm64_reg_info(dst_id) else {
        return true;
    };
    let Some(dst_reg) = dst.canon else {
        return true;
    };
    if let Arm64OperandType::Imm(imm) = ops[1].op_type {
        if let Some(sh) = arm64_shift_lsl(&ops[1]) {
            if let SymVal::Const(cur) = state.current_val(dst_reg) {
                let mask = !(0xffffu64.wrapping_shl(sh));
                let next = (cur & mask) | (((imm as u64) & 0xffff).wrapping_shl(sh));
                let final_val = if dst.width_bytes == 4 {
                    (next as u32) as u64
                } else {
                    next
                };
                state.write_reg_sym(dst_reg, SymVal::Const(final_val));
                return true;
            }
        }
    }
    if dst.width_bytes == 4 {
        state.read_if_entry(dst_reg);
        state.write_reg_sym(dst_reg, SymVal::Unknown);
    } else {
        state.clobber_partial(dst_reg);
    }
    true
}

fn lift_arm64_mvn(state: &mut LifterState, ops: &[Arm64Operand]) -> bool {
    if ops.len() < 2 {
        return true;
    }
    let Arm64OperandType::Reg(dst_id) = ops[0].op_type else {
        return true;
    };
    let Some(dst) = resolve_arm64_reg_info(dst_id) else {
        return true;
    };
    match &ops[1].op_type {
        Arm64OperandType::Reg(src_id) => {
            if let Some(src) = resolve_arm64_reg_info(*src_id) {
                let val = read_risc_sym(state, src);
                if arm64_is_unmodified_reg_op(&ops[1]) {
                    if let SymVal::Const(c) = val {
                        write_risc_sym(state, dst, SymVal::Const(!c), 8);
                        return true;
                    }
                }
            }
        }
        Arm64OperandType::Imm(imm) => {
            if let Some(sh) = arm64_shift_lsl(&ops[1]) {
                let val = !((*imm as u64).wrapping_shl(sh));
                write_risc_sym(state, dst, SymVal::Const(val), 8);
                return true;
            }
        }
        _ => {}
    }
    write_risc_sym(state, dst, SymVal::Unknown, 8);
    true
}

fn lift_arm64_orr(state: &mut LifterState, ops: &[Arm64Operand]) -> bool {
    if ops.len() < 3 {
        return lift_arm64_alu_generic(state, ops);
    }
    let Arm64OperandType::Reg(dst_id) = ops[0].op_type else {
        return lift_arm64_alu_generic(state, ops);
    };
    let Some(_dst) = resolve_arm64_reg_info(dst_id) else {
        return lift_arm64_alu_generic(state, ops);
    };
    if let Arm64OperandType::Reg(rn_id) = ops[1].op_type {
        if let Some(rn) = resolve_arm64_reg_info(rn_id) {
            if rn.is_zero_reg {
                // `orr rd, xzr, op2` is canonical ARM64 `mov rd, op2`
                let synthetic = [ops[0].clone(), ops[2].clone()];
                return lift_arm64_mov(state, &synthetic);
            }
            if let Arm64OperandType::Reg(rm_id) = ops[2].op_type {
                if let Some(rm) = resolve_arm64_reg_info(rm_id) {
                    if rm.is_zero_reg {
                        let synthetic = [ops[0].clone(), ops[1].clone()];
                        return lift_arm64_mov(state, &synthetic);
                    }
                }
            }
        }
    }
    lift_arm64_alu_generic(state, ops)
}

fn lift_arm64_eor_or_sub(state: &mut LifterState, ops: &[Arm64Operand], is_eor: bool) -> bool {
    if ops.len() >= 3 {
        if let (
            Arm64OperandType::Reg(dst_id),
            Arm64OperandType::Reg(rn_id),
            Arm64OperandType::Reg(rm_id),
        ) = (&ops[0].op_type, &ops[1].op_type, &ops[2].op_type)
        {
            if let (Some(dst), Some(rn), Some(rm)) = (
                resolve_arm64_reg_info(*dst_id),
                resolve_arm64_reg_info(*rn_id),
                resolve_arm64_reg_info(*rm_id),
            ) {
                if rn.canon.is_some()
                    && rn.canon == rm.canon
                    && arm64_is_unmodified_reg_op(&ops[2])
                    && (is_eor || (!rn.is_zero_reg && rn.width_bytes == rm.width_bytes))
                {
                    write_risc_sym(state, dst, SymVal::Const(0), 8);
                    return true;
                }
            }
        }
    }
    lift_arm64_alu_generic(state, ops)
}

fn lift_arm64_add_sub(state: &mut LifterState, ops: &[Arm64Operand], is_add: bool) -> bool {
    if !is_add {
        // Check `sub rd, rm, rm` self-zeroing first.
        if ops.len() >= 3 {
            if let (
                Arm64OperandType::Reg(dst_id),
                Arm64OperandType::Reg(rn_id),
                Arm64OperandType::Reg(rm_id),
            ) = (&ops[0].op_type, &ops[1].op_type, &ops[2].op_type)
            {
                if rn_id == rm_id && arm64_is_unmodified_reg_op(&ops[2]) {
                    if let Some(dst) = resolve_arm64_reg_info(*dst_id) {
                        write_risc_sym(state, dst, SymVal::Const(0), 8);
                        return true;
                    }
                }
            }
        }
    }

    if ops.len() < 3 {
        return lift_arm64_alu_generic(state, ops);
    }

    let Arm64OperandType::Reg(dst_id) = ops[0].op_type else {
        return lift_arm64_alu_generic(state, ops);
    };
    let Arm64OperandType::Reg(rn_id) = ops[1].op_type else {
        return lift_arm64_alu_generic(state, ops);
    };
    let (Some(dst), Some(rn)) = (
        resolve_arm64_reg_info(dst_id),
        resolve_arm64_reg_info(rn_id),
    ) else {
        return lift_arm64_alu_generic(state, ops);
    };

    match &ops[2].op_type {
        Arm64OperandType::Imm(imm) => {
            let Some(sh) = arm64_shift_lsl(&ops[2]) else {
                return lift_arm64_alu_generic(state, ops);
            };
            let delta = imm.wrapping_shl(sh);

            if dst.canon == Some(Reg::Sp) {
                if dst.width_bytes == 8 && rn.canon == Some(Reg::Sp) && rn.width_bytes == 8 {
                    if state.sp_base != SpBase::Unknown {
                        state.sp_disp = if is_add {
                            state.sp_disp.saturating_add(delta)
                        } else {
                            state.sp_disp.saturating_sub(delta)
                        };
                    } else {
                        state.invalidate_unknown_sp_sym();
                    }
                    state.clobbers.insert(Reg::Sp);
                    return true;
                }
                if dst.width_bytes == 8 && rn.canon.is_some() && rn.width_bytes == 8 {
                    let rn_val = read_risc_sym(state, rn);
                    let pivot_disp = if is_add { delta } else { -delta };
                    state.pivot_sp_to_val(rn_val, pivot_disp);
                    return true;
                }
                write_risc_sym(state, dst, SymVal::Unknown, 8);
                return true;
            }

            if delta == 0 && arm64_is_unmodified_reg_op(&ops[2]) {
                // `add rd, rn, #0` (notably `add x0, sp, #0`) == `mov rd, rn`.
                let synthetic = [ops[0].clone(), ops[1].clone()];
                return lift_arm64_mov(state, &synthetic);
            }

            let rn_val = read_risc_sym(state, rn);
            let folded = match rn_val {
                SymVal::Const(c) => {
                    let next = if is_add {
                        c.wrapping_add(delta as u64)
                    } else {
                        c.wrapping_sub(delta as u64)
                    };
                    SymVal::Const(next)
                }
                _ => SymVal::Unknown,
            };
            write_risc_sym(state, dst, folded, 8);
            true
        }
        Arm64OperandType::Reg(rm_id) => {
            let Some(rm) = resolve_arm64_reg_info(*rm_id) else {
                return lift_arm64_alu_generic(state, ops);
            };
            if dst.canon == Some(Reg::Sp) {
                if is_add
                    && dst.width_bytes == 8
                    && rn.canon == Some(Reg::Sp)
                    && rn.width_bytes == 8
                    && rm.width_bytes == 8
                    && arm64_is_unmodified_reg_op(&ops[2])
                    && state.sp_base == SpBase::EntrySp
                {
                    let cur_disp = state.sp_disp;
                    state.read_reg(Reg::Sp);
                    let rm_val = read_risc_sym(state, rm);
                    if let SymVal::EntryReg(orig) = rm_val {
                        if orig != Reg::Sp {
                            state.pivot_sp_to_val(SymVal::EntryReg(orig), cur_disp);
                            return true;
                        }
                    }
                }
                state.read_reg(Reg::Sp);
                read_risc_sym(state, rm);
                write_risc_sym(state, dst, SymVal::Unknown, 8);
                return true;
            }

            let v1 = read_risc_sym(state, rn);
            let v2 = read_risc_sym(state, rm);
            if arm64_is_unmodified_reg_op(&ops[2]) {
                if is_add && rm.is_zero_reg {
                    let synthetic = [ops[0].clone(), ops[1].clone()];
                    return lift_arm64_mov(state, &synthetic);
                }
                if is_add && rn.is_zero_reg {
                    let synthetic = [ops[0].clone(), ops[2].clone()];
                    return lift_arm64_mov(state, &synthetic);
                }
                if let (SymVal::Const(a), SymVal::Const(b)) = (v1, v2) {
                    let next = if is_add {
                        a.wrapping_add(b)
                    } else {
                        a.wrapping_sub(b)
                    };
                    write_risc_sym(state, dst, SymVal::Const(next), 8);
                    return true;
                }
            }
            write_risc_sym(state, dst, SymVal::Unknown, 8);
            true
        }
        _ => lift_arm64_alu_generic(state, ops),
    }
}

fn lift_arm64_and(state: &mut LifterState, ops: &[Arm64Operand]) -> bool {
    if ops.len() >= 3 {
        if let (Arm64OperandType::Reg(dst_id), Arm64OperandType::Reg(rn_id)) =
            (&ops[0].op_type, &ops[1].op_type)
        {
            if let (Some(dst), Some(rn)) = (
                resolve_arm64_reg_info(*dst_id),
                resolve_arm64_reg_info(*rn_id),
            ) {
                if rn.is_zero_reg {
                    write_risc_sym(state, dst, SymVal::Const(0), 8);
                    return true;
                }
                if let Arm64OperandType::Imm(0) = ops[2].op_type {
                    write_risc_sym(state, dst, SymVal::Const(0), 8);
                    return true;
                }
            }
        }
    }
    lift_arm64_alu_generic(state, ops)
}

fn lift_arm64_alu_generic(state: &mut LifterState, ops: &[Arm64Operand]) -> bool {
    for op in ops.iter().skip(1) {
        if let Arm64OperandType::Reg(r) = op.op_type {
            if let Some(info) = resolve_arm64_reg_info(r) {
                read_risc_sym(state, info);
            }
        }
    }
    if let Some(Arm64OperandType::Reg(dst_id)) = ops.first().map(|o| &o.op_type) {
        if let Some(dst) = resolve_arm64_reg_info(*dst_id) {
            write_risc_sym(state, dst, SymVal::Unknown, 8);
        }
    }
    true
}

fn lift_arm64_ldp_stp(
    state: &mut LifterState,
    a64: &Arm64InsnDetail<'_>,
    ops: &[Arm64Operand],
    is_load: bool,
    sign_extend_32: bool,
) -> bool {
    if ops.len() < 3 {
        return true;
    }
    let (Arm64OperandType::Reg(rt1_id), Arm64OperandType::Reg(rt2_id)) =
        (&ops[0].op_type, &ops[1].op_type)
    else {
        return true;
    };
    let Arm64OperandType::Mem(mem) = &ops[2].op_type else {
        return true;
    };
    let Some(base_info) = resolve_arm64_reg_info(mem.base()) else {
        return true;
    };
    let Some(base_reg) = base_info.canon else {
        return true;
    };
    let rt1_info = resolve_arm64_reg_info(*rt1_id);
    let rt2_info = resolve_arm64_reg_info(*rt2_id);
    let slot_width = rt1_info
        .map(|i| i.width_bytes)
        .filter(|&w| w > 0)
        .unwrap_or(if sign_extend_32 { 4 } else { 8 });

    let post_imm = ops.get(3).and_then(|o| match o.op_type {
        Arm64OperandType::Imm(imm) => Some(imm),
        _ => None,
    });
    let writeback = a64.writeback() || post_imm.is_some();
    let is_post_index = post_imm.is_some();
    let mem_disp = i64::from(mem.disp());

    if base_reg == Reg::Sp {
        let pre_step = if writeback && !is_post_index {
            mem_disp
        } else {
            0
        };
        if pre_step != 0 {
            if state.sp_base != SpBase::Unknown {
                state.sp_disp = state.sp_disp.saturating_add(pre_step);
            } else {
                state.invalidate_unknown_sp_sym();
            }
        }
        let access_base = state.effective_sp_base_disp();
        let offset_delta = if is_post_index || writeback {
            0
        } else {
            mem_disp
        };

        if is_load {
            for (slot_idx, rt_opt) in [rt1_info, rt2_info].into_iter().enumerate() {
                let Some(rt) = rt_opt else { continue };
                let slot_off_from_sp = offset_delta + (slot_idx as i64) * i64::from(slot_width);
                if rt.is_zero_reg {
                    continue;
                }
                if is_post_index
                    && slot_width == 8
                    && !sign_extend_32
                    && state.sp_base == SpBase::EntrySp
                {
                    let abs_off = state.sp_disp + slot_off_from_sp;
                    if let Some(dst) = rt.canon {
                        if let Some(pushed) = state.stack_writes.remove(&abs_off) {
                            state.write_reg_sym(dst, pushed);
                        } else if abs_off >= 0 {
                            state.write_reg_sym(dst, SymVal::StackSlot(abs_off));
                        } else {
                            state.write_reg_sym(dst, SymVal::Unknown);
                        }
                    }
                } else {
                    if let Some((b, sp_off)) = access_base {
                        let abs_off = sp_off.saturating_add(slot_off_from_sp);
                        state.mem_ops.push(MemOp::Read {
                            base: b,
                            disp: abs_off,
                            width: slot_width,
                            dst: rt.canon,
                        });
                        if slot_width == 8
                            && !sign_extend_32
                            && state.sp_base == SpBase::EntrySp
                            && abs_off >= 0
                        {
                            if let Some(dst) = rt.canon {
                                if let Some(&pushed) = state.stack_writes.get(&abs_off) {
                                    state.write_reg_sym(dst, pushed);
                                } else {
                                    state.write_reg_sym(dst, SymVal::StackSlot(abs_off));
                                }
                                continue;
                            }
                        }
                    }
                    write_risc_sym(state, rt, SymVal::Unknown, 8);
                }
            }
        } else {
            // `stp rt1, rt2, [sp, ...]`
            for (slot_idx, rt_opt) in [rt1_info, rt2_info].into_iter().enumerate() {
                let slot_off_from_sp = offset_delta + (slot_idx as i64) * i64::from(slot_width);
                let val_and_src = match rt_opt {
                    Some(rt) => {
                        let sym = read_risc_sym(state, rt);
                        (sym, rt.canon)
                    }
                    None => (SymVal::Unknown, None),
                };
                if let Some((b, sp_off)) = access_base {
                    let abs_off = sp_off.saturating_add(slot_off_from_sp);
                    state.invalidate_stack_writes_on_mem_write(Some((b, abs_off)), slot_width);
                    if state.sp_base == SpBase::EntrySp && slot_width == 8 {
                        state.stack_writes.insert(abs_off, val_and_src.0);
                    }
                    state.mem_ops.push(MemOp::Write {
                        base: b,
                        disp: abs_off,
                        width: slot_width,
                        src: val_and_src.1,
                    });
                } else {
                    state.invalidate_stack_writes_on_mem_write(None, slot_width);
                }
            }
        }

        if let Some(post) = post_imm {
            if state.sp_base != SpBase::Unknown {
                state.sp_disp = state.sp_disp.saturating_add(post);
            } else {
                state.invalidate_unknown_sp_sym();
            }
        }
        return true;
    }

    // Non-SP base: `ldp`/`stp` reads base register and records two MemOps.
    let resolved_base = state.resolve_reg_base_for_mem(base_reg, mem_disp);
    let _ = state.read_reg(base_reg);
    let eff_disp = mem_disp;
    if is_load {
        for (slot_idx, rt_opt) in [rt1_info, rt2_info].into_iter().enumerate() {
            let slot_disp = eff_disp.saturating_add((slot_idx as i64) * i64::from(slot_width));
            if let Some((b, d)) = resolved_base {
                let d_slot = d.saturating_add((slot_idx as i64) * i64::from(slot_width));
                state.mem_ops.push(MemOp::Read {
                    base: b,
                    disp: d_slot,
                    width: slot_width,
                    dst: rt_opt.and_then(|r| r.canon),
                });
            }
            let _ = slot_disp;
            if let Some(rt) = rt_opt {
                write_risc_sym(state, rt, SymVal::Unknown, 8);
            }
        }
    } else {
        for (slot_idx, rt_opt) in [rt1_info, rt2_info].into_iter().enumerate() {
            let src_canon = rt_opt.map(|rt| {
                let v = read_risc_sym(state, rt);
                match v {
                    SymVal::EntryReg(orig) => Some(orig),
                    _ => rt.canon,
                }
            });
            let src_reg = src_canon.flatten();
            let target = resolved_base.map(|(b, d)| {
                (
                    b,
                    d.saturating_add((slot_idx as i64) * i64::from(slot_width)),
                )
            });
            state.invalidate_stack_writes_on_mem_write(target, slot_width);
            if let Some((b, d)) = target {
                state.mem_ops.push(MemOp::Write {
                    base: b,
                    disp: d,
                    width: slot_width,
                    src: src_reg,
                });
            }
        }
    }
    if writeback {
        write_risc_sym(state, base_info, SymVal::Unknown, 8);
    }
    true
}

fn arm64_mem_access_width(insn_id: u32, rt: Option<RiscRegInfo>) -> (u8, bool) {
    match insn_id {
        id if id == Arm64Insn::ARM64_INS_LDRB as u32
            || id == Arm64Insn::ARM64_INS_LDURB as u32
            || id == Arm64Insn::ARM64_INS_STRB as u32
            || id == Arm64Insn::ARM64_INS_STURB as u32 =>
        {
            (1, false)
        }
        id if id == Arm64Insn::ARM64_INS_LDRSB as u32
            || id == Arm64Insn::ARM64_INS_LDURSB as u32 =>
        {
            (1, true)
        }
        id if id == Arm64Insn::ARM64_INS_LDRH as u32
            || id == Arm64Insn::ARM64_INS_LDURH as u32
            || id == Arm64Insn::ARM64_INS_STRH as u32
            || id == Arm64Insn::ARM64_INS_STURH as u32 =>
        {
            (2, false)
        }
        id if id == Arm64Insn::ARM64_INS_LDRSH as u32
            || id == Arm64Insn::ARM64_INS_LDURSH as u32 =>
        {
            (2, true)
        }
        id if id == Arm64Insn::ARM64_INS_LDRSW as u32
            || id == Arm64Insn::ARM64_INS_LDURSW as u32 =>
        {
            (4, true)
        }
        _ => (
            rt.map(|i| i.width_bytes).filter(|&w| w > 0).unwrap_or(8),
            false,
        ),
    }
}

fn lift_arm64_ldr_str(
    state: &mut LifterState,
    insn_id: u32,
    a64: &Arm64InsnDetail<'_>,
    ops: &[Arm64Operand],
    is_load: bool,
) -> bool {
    if ops.len() < 2 {
        return true;
    }
    let rt_info = match ops[0].op_type {
        Arm64OperandType::Reg(r) => resolve_arm64_reg_info(r),
        _ => None,
    };
    let (width, sign_ext) = arm64_mem_access_width(insn_id, rt_info);

    let Arm64OperandType::Mem(mem) = &ops[1].op_type else {
        // PC-relative literal `ldr x0, #label`: no base register.
        if is_load {
            if let Some(rt) = rt_info {
                write_risc_sym(state, rt, SymVal::Unknown, 8);
            }
        }
        return true;
    };

    let post_imm = ops.get(2).and_then(|o| match o.op_type {
        Arm64OperandType::Imm(imm) => Some(imm),
        _ => None,
    });
    let writeback = a64.writeback() || post_imm.is_some();
    let is_post_index = post_imm.is_some();
    let mem_disp = i64::from(mem.disp());

    let base_info = resolve_arm64_reg_info(mem.base());
    let has_index = mem.index().0 as u32 != Arm64Reg::ARM64_REG_INVALID;
    if has_index {
        if let Some(idx_info) = resolve_arm64_reg_info(mem.index()) {
            read_risc_sym(state, idx_info);
        }
    }

    if let Some(base) = base_info {
        if base.canon == Some(Reg::Sp) && !has_index {
            let pre_step = if writeback && !is_post_index {
                mem_disp
            } else {
                0
            };
            if pre_step != 0 {
                if state.sp_base != SpBase::Unknown {
                    state.sp_disp = state.sp_disp.saturating_add(pre_step);
                } else {
                    state.invalidate_unknown_sp_sym();
                }
            }
            let offset_delta = if is_post_index || writeback {
                0
            } else {
                mem_disp
            };
            let access_base = state.effective_sp_base_disp();

            if is_load {
                if let Some(rt) = rt_info {
                    if !rt.is_zero_reg {
                        if let Some((b, sp_off)) = access_base {
                            let abs_off = sp_off.saturating_add(offset_delta);
                            if is_post_index
                                && width == 8
                                && !sign_ext
                                && state.sp_base == SpBase::EntrySp
                            {
                                if let Some(dst) = rt.canon {
                                    if let Some(pushed) = state.stack_writes.remove(&abs_off) {
                                        state.write_reg_sym(dst, pushed);
                                    } else if abs_off >= 0 {
                                        state.write_reg_sym(dst, SymVal::StackSlot(abs_off));
                                    } else {
                                        state.write_reg_sym(dst, SymVal::Unknown);
                                    }
                                }
                            } else {
                                state.mem_ops.push(MemOp::Read {
                                    base: b,
                                    disp: abs_off,
                                    width,
                                    dst: rt.canon,
                                });
                                if width == 8
                                    && !sign_ext
                                    && state.sp_base == SpBase::EntrySp
                                    && abs_off >= 0
                                {
                                    if let Some(dst) = rt.canon {
                                        if let Some(&pushed) = state.stack_writes.get(&abs_off) {
                                            state.write_reg_sym(dst, pushed);
                                        } else {
                                            state.write_reg_sym(dst, SymVal::StackSlot(abs_off));
                                        }
                                        if let Some(post) = post_imm {
                                            if state.sp_base != SpBase::Unknown {
                                                state.sp_disp = state.sp_disp.saturating_add(post);
                                            }
                                        }
                                        return true;
                                    }
                                }
                                write_risc_sym(state, rt, SymVal::Unknown, 8);
                            }
                        } else {
                            write_risc_sym(state, rt, SymVal::Unknown, 8);
                        }
                    }
                }
            } else {
                let val_and_src = match rt_info {
                    Some(rt) => (read_risc_sym(state, rt), rt.canon),
                    None => (SymVal::Unknown, None),
                };
                if let Some((b, sp_off)) = access_base {
                    let abs_off = sp_off.saturating_add(offset_delta);
                    state.invalidate_stack_writes_on_mem_write(Some((b, abs_off)), width);
                    if state.sp_base == SpBase::EntrySp && width == 8 {
                        state.stack_writes.insert(abs_off, val_and_src.0);
                    }
                    state.mem_ops.push(MemOp::Write {
                        base: b,
                        disp: abs_off,
                        width,
                        src: val_and_src.1,
                    });
                } else {
                    state.invalidate_stack_writes_on_mem_write(None, width);
                }
            }

            if let Some(post) = post_imm {
                if state.sp_base != SpBase::Unknown {
                    state.sp_disp = state.sp_disp.saturating_add(post);
                } else {
                    state.invalidate_unknown_sp_sym();
                }
            }
            return true;
        }

        if let Some(base_reg) = base.canon {
            let resolved = if has_index {
                read_risc_sym(state, base);
                None
            } else {
                let r = state.resolve_reg_base_for_mem(base_reg, mem_disp);
                let _ = state.read_reg(base_reg);
                r
            };
            if is_load {
                if let Some((b, d)) = resolved {
                    state.mem_ops.push(MemOp::Read {
                        base: b,
                        disp: d,
                        width,
                        dst: rt_info.and_then(|r| r.canon),
                    });
                }
                if let Some(rt) = rt_info {
                    write_risc_sym(state, rt, SymVal::Unknown, 8);
                }
            } else {
                let src_canon = rt_info.and_then(|rt| {
                    let sym = read_risc_sym(state, rt);
                    match sym {
                        SymVal::EntryReg(orig) => Some(orig),
                        _ => rt.canon,
                    }
                });
                state.invalidate_stack_writes_on_mem_write(resolved, width);
                if let Some((b, d)) = resolved {
                    state.mem_ops.push(MemOp::Write {
                        base: b,
                        disp: d,
                        width,
                        src: src_canon,
                    });
                }
            }
            if writeback {
                write_risc_sym(state, base, SymVal::Unknown, 8);
            }
            return true;
        }
    }

    if is_load {
        if let Some(rt) = rt_info {
            write_risc_sym(state, rt, SymVal::Unknown, 8);
        }
    } else if let Some(rt) = rt_info {
        read_risc_sym(state, rt);
        state.invalidate_stack_writes_on_mem_write(None, width);
    }
    true
}

fn lift_arm64_fallback(
    state: &mut LifterState,
    detail: &capstone::InsnDetail<'_>,
    a64: &Arm64InsnDetail<'_>,
    ops: &[Arm64Operand],
) -> bool {
    for r_id in detail.regs_read() {
        if let Some(info) = resolve_arm64_reg_info(*r_id) {
            read_risc_sym(state, info);
        }
    }
    for op in ops {
        match &op.op_type {
            Arm64OperandType::Reg(r) => {
                if let Some(info) = resolve_arm64_reg_info(*r) {
                    read_risc_sym(state, info);
                }
            }
            Arm64OperandType::Mem(mem) => {
                if let Some(b) = resolve_arm64_reg_info(mem.base()) {
                    read_risc_sym(state, b);
                }
                if let Some(idx) = resolve_arm64_reg_info(mem.index()) {
                    read_risc_sym(state, idx);
                }
            }
            _ => {}
        }
    }
    for r_id in detail.regs_write() {
        if is_arm64_flags_reg(*r_id) {
            state.clobbers_flags = true;
            continue;
        }
        if let Some(info) = resolve_arm64_reg_info(*r_id) {
            write_risc_sym(state, info, SymVal::Unknown, 8);
        }
    }
    // Many AArch64 instructions put destination in ops[0] even when regs_write is empty in Capstone.
    if detail.regs_write().is_empty() {
        if let Some(Arm64OperandType::Reg(dst_id)) = ops.first().map(|o| &o.op_type) {
            if let Some(dst) = resolve_arm64_reg_info(*dst_id) {
                write_risc_sym(state, dst, SymVal::Unknown, 8);
            }
        }
    }
    if a64.writeback() {
        for op in ops {
            if let Arm64OperandType::Mem(mem) = &op.op_type {
                if let Some(b) = resolve_arm64_reg_info(mem.base()) {
                    write_risc_sym(state, b, SymVal::Unknown, 8);
                }
            }
        }
    }
    true
}

// ---------------------------------------------------------------------------
// ARM & ARM-Thumb Semantic Lifter
// ---------------------------------------------------------------------------

fn lift_arm_effect(
    arch: TargetArch,
    cs: &Capstone,
    insns: &[Insn<'_>],
    terminal: TerminalKind,
) -> Option<Effect> {
    let mut state = LifterState::new(arch);

    let prefix_len = insns.len().saturating_sub(1);
    for insn in &insns[..prefix_len] {
        if !lift_arm_prefix_insn(&mut state, cs, insn) {
            return None;
        }
    }

    let term_insn = insns.last()?;
    let term_detail = cs.insn_detail(term_insn).ok()?;
    let term_groups = term_detail.groups();
    if has_group(term_groups, InsnGroupType::CS_GRP_PRIVILEGE)
        || has_group(term_groups, InsnGroupType::CS_GRP_IRET)
        || is_forbidden_arm_insn_id(term_insn.id().0, true)
    {
        return None;
    }

    let ArchDetail::ArmDetail(arm) = term_detail.arch_detail() else {
        return None;
    };
    if !arm_detail_is_unconditional(&arm) {
        return None;
    }

    let term_id = term_insn.id().0;
    let ops: Vec<ArmOperand> = arm.operands().collect();

    // Terminal `pop {..., pc}`, `ldm* {..., pc}`, or `ldr pc, ...` ALSO perform register/stack/mem effects!
    if term_id == ArmInsn::ARM_INS_POP as u32 {
        lift_arm_pop_regs(&mut state, &ops, true);
    } else if matches!(
        term_id,
        id if id == ArmInsn::ARM_INS_LDM as u32
            || id == ArmInsn::ARM_INS_LDMDA as u32
            || id == ArmInsn::ARM_INS_LDMDB as u32
            || id == ArmInsn::ARM_INS_LDMIB as u32
    ) {
        lift_arm_ldm(&mut state, term_id, &arm, &ops, true);
    } else if term_id == ArmInsn::ARM_INS_LDR as u32 {
        lift_arm_terminal_ldr_pc(&mut state, &arm, &ops, terminal);
    } else {
        match terminal {
            TerminalKind::IndirectJmp(reg) => {
                state.read_reg(reg);
            }
            TerminalKind::IndirectCall(reg) => {
                state.read_reg(reg);
                state.write_reg_sym(Reg::Lr, SymVal::Unknown);
            }
            TerminalKind::Ret { .. } | TerminalKind::Svc => {}
            _ => {}
        }
    }

    Some(state.finalize(terminal))
}

fn lift_arm_prefix_insn(state: &mut LifterState, cs: &Capstone, insn: &Insn<'_>) -> bool {
    let Ok(detail) = cs.insn_detail(insn) else {
        return false;
    };
    let groups = detail.groups();
    if has_forbidden_group(groups) {
        return false;
    }

    let insn_id = insn.id().0;
    if is_forbidden_arm_insn_id(insn_id, false) || arm_insn_writes_pc(cs, insn) {
        return false;
    }

    let ArchDetail::ArmDetail(arm) = detail.arch_detail() else {
        return false;
    };
    if !arm_detail_is_unconditional(&arm) {
        return false;
    }
    let ops: Vec<ArmOperand> = arm.operands().collect();

    if arm.update_flags() || detail.regs_write().iter().any(|r| is_arm_flags_reg(*r)) {
        state.clobbers_flags = true;
    }

    match insn_id {
        id if id == ArmInsn::ARM_INS_NOP as u32
            || id == ArmInsn::ARM_INS_YIELD as u32
            || id == ArmInsn::ARM_INS_SEV as u32
            || id == ArmInsn::ARM_INS_SEVL as u32
            || id == ArmInsn::ARM_INS_HINT as u32
            || id == ArmInsn::ARM_INS_CSDB as u32
            || id == ArmInsn::ARM_INS_DMB as u32
            || id == ArmInsn::ARM_INS_DSB as u32
            || id == ArmInsn::ARM_INS_ISB as u32 =>
        {
            true
        }

        id if id == ArmInsn::ARM_INS_CMP as u32
            || id == ArmInsn::ARM_INS_CMN as u32
            || id == ArmInsn::ARM_INS_TST as u32
            || id == ArmInsn::ARM_INS_TEQ as u32 =>
        {
            state.clobbers_flags = true;
            for op in &ops {
                if let ArmOperandType::Reg(r) = op.op_type {
                    if let Some(info) = resolve_arm_reg_info(r) {
                        read_risc_sym(state, info);
                    }
                }
            }
            true
        }

        id if id == ArmInsn::ARM_INS_POP as u32 => {
            lift_arm_pop_regs(state, &ops, false);
            true
        }
        id if id == ArmInsn::ARM_INS_PUSH as u32 => {
            lift_arm_push_regs(state, &ops);
            true
        }
        id if id == ArmInsn::ARM_INS_LDM as u32
            || id == ArmInsn::ARM_INS_LDMDA as u32
            || id == ArmInsn::ARM_INS_LDMDB as u32
            || id == ArmInsn::ARM_INS_LDMIB as u32 =>
        {
            lift_arm_ldm(state, insn_id, &arm, &ops, false);
            true
        }
        id if id == ArmInsn::ARM_INS_STM as u32
            || id == ArmInsn::ARM_INS_STMDA as u32
            || id == ArmInsn::ARM_INS_STMDB as u32
            || id == ArmInsn::ARM_INS_STMIB as u32 =>
        {
            lift_arm_stm(state, insn_id, &arm, &ops);
            true
        }

        id if id == ArmInsn::ARM_INS_MOV as u32
            || id == ArmInsn::ARM_INS_MOVS as u32
            || id == ArmInsn::ARM_INS_MOVW as u32 =>
        {
            lift_arm_mov(state, &ops, false)
        }
        id if id == ArmInsn::ARM_INS_MVN as u32 => lift_arm_mov(state, &ops, true),
        id if id == ArmInsn::ARM_INS_MOVT as u32 => lift_arm_movt(state, &ops),
        id if id == ArmInsn::ARM_INS_EOR as u32 => lift_arm_eor_or_sub(state, &ops, true),
        id if id == ArmInsn::ARM_INS_SUB as u32
            || id == ArmInsn::ARM_INS_SUBS as u32
            || id == ArmInsn::ARM_INS_SUBW as u32 =>
        {
            lift_arm_add_sub(state, &ops, false)
        }
        id if id == ArmInsn::ARM_INS_ADD as u32 || id == ArmInsn::ARM_INS_ADDW as u32 => {
            lift_arm_add_sub(state, &ops, true)
        }
        id if id == ArmInsn::ARM_INS_ADR as u32 => {
            if let Some(ArmOperandType::Reg(dst_id)) = ops.first().map(|o| &o.op_type) {
                if let Some(dst) = resolve_arm_reg_info(*dst_id) {
                    write_risc_sym(state, dst, SymVal::Unknown, 4);
                }
            }
            true
        }
        id if id == ArmInsn::ARM_INS_LDR as u32
            || id == ArmInsn::ARM_INS_LDRB as u32
            || id == ArmInsn::ARM_INS_LDRH as u32
            || id == ArmInsn::ARM_INS_LDRSB as u32
            || id == ArmInsn::ARM_INS_LDRSH as u32
            || id == ArmInsn::ARM_INS_LDRD as u32 =>
        {
            lift_arm_ldr_str(state, insn_id, &arm, &ops, true);
            true
        }
        id if id == ArmInsn::ARM_INS_STR as u32
            || id == ArmInsn::ARM_INS_STRB as u32
            || id == ArmInsn::ARM_INS_STRH as u32
            || id == ArmInsn::ARM_INS_STRD as u32 =>
        {
            lift_arm_ldr_str(state, insn_id, &arm, &ops, false);
            true
        }

        _ => lift_arm_fallback(state, &detail, &arm, &ops),
    }
}

fn arm_signed_imm(op: &ArmOperand) -> Option<i64> {
    if let ArmOperandType::Imm(imm) = op.op_type {
        Some(if op.subtracted {
            -(imm as i64)
        } else {
            imm as i64
        })
    } else {
        None
    }
}

fn lift_arm_pop_regs(state: &mut LifterState, ops: &[ArmOperand], is_terminal: bool) {
    for op in ops {
        let ArmOperandType::Reg(r) = op.op_type else {
            continue;
        };
        let Some(canon) = resolve_arm_reg_canon(r) else {
            continue;
        };
        if is_terminal && canon == Reg::Pc {
            // Terminal PC pop consumes the return address slot and does NOT add PC to `clobbers`/`popped`/`sp_delta`.
            continue;
        }
        state.apply_pop(canon, 4);
    }
}

fn lift_arm_push_regs(state: &mut LifterState, ops: &[ArmOperand]) {
    let mut regs = Vec::with_capacity(ops.len());
    for op in ops {
        if let ArmOperandType::Reg(r) = op.op_type {
            regs.push(resolve_arm_reg_info(r));
        }
    }
    let total_bytes = (regs.len() as i64) * 4;
    if state.sp_base != SpBase::Unknown {
        state.sp_disp = state.sp_disp.saturating_sub(total_bytes);
    } else {
        state.invalidate_unknown_sp_sym();
    }
    for (idx, reg_opt) in regs.into_iter().enumerate() {
        let off_delta = (idx as i64) * 4;
        let (val, src_canon) = match reg_opt {
            Some(info) => (read_risc_sym(state, info), info.canon),
            None => (SymVal::Unknown, None),
        };
        if let Some((sp_reg, sp_off)) = state.effective_sp_base_disp() {
            let slot_off = sp_off.saturating_add(off_delta);
            if state.sp_base == SpBase::EntrySp {
                state.stack_writes.insert(slot_off, val);
            }
            state.mem_ops.push(MemOp::Write {
                base: sp_reg,
                disp: slot_off,
                width: 4,
                src: src_canon,
            });
        }
    }
}

fn lift_arm_ldm(
    state: &mut LifterState,
    insn_id: u32,
    arm: &ArmInsnDetail<'_>,
    ops: &[ArmOperand],
    is_terminal: bool,
) {
    let Some(ArmOperandType::Reg(base_id)) = ops.first().map(|o| &o.op_type) else {
        return;
    };
    let Some(base_canon) = resolve_arm_reg_canon(*base_id) else {
        return;
    };
    let writeback = arm.writeback();
    if base_canon == Reg::Sp && writeback && insn_id == ArmInsn::ARM_INS_LDM as u32 {
        lift_arm_pop_regs(state, &ops[1..], is_terminal);
        return;
    }

    let is_before =
        insn_id == ArmInsn::ARM_INS_LDMIB as u32 || insn_id == ArmInsn::ARM_INS_LDMDB as u32;
    let is_dec =
        insn_id == ArmInsn::ARM_INS_LDMDA as u32 || insn_id == ArmInsn::ARM_INS_LDMDB as u32;
    let reg_ops: Vec<Option<Reg>> = ops[1..]
        .iter()
        .filter_map(|o| match o.op_type {
            ArmOperandType::Reg(r) => Some(resolve_arm_reg_canon(r)),
            _ => None,
        })
        .collect();
    let n = reg_ops.len() as i64;
    let start_disp = match (is_dec, is_before) {
        (false, false) => 0,
        (false, true) => 4,
        (true, false) => -((n - 1) * 4),
        (true, true) => -(n * 4),
    };

    if base_canon != Reg::Sp || state.sp_base != SpBase::EntrySp {
        state.read_reg(base_canon);
    }
    let resolved_base = state.resolve_reg_base_for_mem(base_canon, 0);

    for (idx, r_opt) in reg_ops.iter().enumerate() {
        let disp = start_disp + (idx as i64) * 4;
        if let Some((b, d)) = resolved_base {
            state.mem_ops.push(MemOp::Read {
                base: b,
                disp: d.saturating_add(disp),
                width: 4,
                dst: *r_opt,
            });
        }
        if let Some(dst) = r_opt {
            if is_terminal && *dst == Reg::Pc {
                continue;
            }
            state.write_reg_sym(*dst, SymVal::Unknown);
        }
    }

    if writeback {
        if base_canon == Reg::Sp && state.sp_base != SpBase::Unknown {
            let delta = if is_dec { -(n * 4) } else { n * 4 };
            state.sp_disp = state.sp_disp.saturating_add(delta);
        } else {
            state.write_reg_sym(base_canon, SymVal::Unknown);
            if base_canon == Reg::Sp {
                state.sp_base = SpBase::Unknown;
                state.sp_disp = 0;
                state.stack_writes.clear();
            }
        }
    }
}

fn lift_arm_stm(
    state: &mut LifterState,
    insn_id: u32,
    arm: &ArmInsnDetail<'_>,
    ops: &[ArmOperand],
) {
    let Some(ArmOperandType::Reg(base_id)) = ops.first().map(|o| &o.op_type) else {
        return;
    };
    let Some(base_canon) = resolve_arm_reg_canon(*base_id) else {
        return;
    };
    let writeback = arm.writeback();
    if base_canon == Reg::Sp && writeback && insn_id == ArmInsn::ARM_INS_STMDB as u32 {
        lift_arm_push_regs(state, &ops[1..]);
        return;
    }
    let is_before =
        insn_id == ArmInsn::ARM_INS_STMIB as u32 || insn_id == ArmInsn::ARM_INS_STMDB as u32;
    let is_dec =
        insn_id == ArmInsn::ARM_INS_STMDA as u32 || insn_id == ArmInsn::ARM_INS_STMDB as u32;
    let reg_ops: Vec<Option<RiscRegInfo>> = ops[1..]
        .iter()
        .filter_map(|o| match o.op_type {
            ArmOperandType::Reg(r) => Some(resolve_arm_reg_info(r)),
            _ => None,
        })
        .collect();
    let n = reg_ops.len() as i64;
    let start_disp = match (is_dec, is_before) {
        (false, false) => 0,
        (false, true) => 4,
        (true, false) => -((n - 1) * 4),
        (true, true) => -(n * 4),
    };

    if base_canon != Reg::Sp || state.sp_base != SpBase::EntrySp {
        state.read_reg(base_canon);
    }
    let resolved_base = state.resolve_reg_base_for_mem(base_canon, 0);

    for (idx, r_opt) in reg_ops.iter().enumerate() {
        let disp = start_disp + (idx as i64) * 4;
        let src = r_opt.and_then(|info| {
            let v = read_risc_sym(state, info);
            match v {
                SymVal::EntryReg(orig) => Some(orig),
                _ => info.canon,
            }
        });
        let target = resolved_base.map(|(b, d)| (b, d.saturating_add(disp)));
        state.invalidate_stack_writes_on_mem_write(target, 4);
        if let Some((b, d)) = target {
            state.mem_ops.push(MemOp::Write {
                base: b,
                disp: d,
                width: 4,
                src,
            });
        }
    }
    if writeback {
        state.write_reg_sym(base_canon, SymVal::Unknown);
        if base_canon == Reg::Sp {
            state.sp_base = SpBase::Unknown;
            state.sp_disp = 0;
            state.stack_writes.clear();
        }
    }
}

fn lift_arm_terminal_ldr_pc(
    state: &mut LifterState,
    arm: &ArmInsnDetail<'_>,
    ops: &[ArmOperand],
    terminal: TerminalKind,
) {
    let Some(ArmOperandType::Mem(mem)) = ops.get(1).map(|o| &o.op_type) else {
        if let TerminalKind::IndirectJmp(reg) = terminal {
            state.read_reg(reg);
        }
        return;
    };
    let base_info = resolve_arm_reg_info(mem.base());
    let post_imm = ops.get(2).and_then(arm_signed_imm);
    let mem_disp = i64::from(mem.disp());

    if let Some(base) = base_info {
        if base.canon == Some(Reg::Sp) && mem.index().0 as u32 == ArmReg::ARM_REG_INVALID {
            if let Some(post) = post_imm {
                // `ldr pc, [sp], #4` pops PC (consumed in Ret imm_bytes = post - 4).
                let extra = post.saturating_sub(4);
                if let SpBase::Pivoted { reg } = state.sp_base {
                    state.mem_ops.push(MemOp::Read {
                        base: reg,
                        disp: state.sp_disp,
                        width: 4,
                        dst: Some(Reg::Pc),
                    });
                }
                let _ = extra; // imm_bytes already included in finalize()
                return;
            }
            if arm.writeback() && state.sp_base != SpBase::Unknown {
                state.sp_disp = state.sp_disp.saturating_add(mem_disp);
            }
            if let Some((b, sp_off)) = state.effective_sp_base_disp() {
                let off = if arm.writeback() { 0 } else { mem_disp };
                state.mem_ops.push(MemOp::Read {
                    base: b,
                    disp: sp_off.saturating_add(off),
                    width: 4,
                    dst: Some(Reg::Pc),
                });
            }
            return;
        }
        if let Some(base_reg) = base.canon {
            let resolved = state.resolve_reg_base_for_mem(base_reg, mem_disp);
            state.read_reg(base_reg);
            if let Some((b, d)) = resolved {
                state.mem_ops.push(MemOp::Read {
                    base: b,
                    disp: d,
                    width: 4,
                    dst: Some(Reg::Pc),
                });
            }
            if arm.writeback() || post_imm.is_some() {
                write_risc_sym(state, base, SymVal::Unknown, 4);
            }
        }
    }
}

fn lift_arm_mov(state: &mut LifterState, ops: &[ArmOperand], invert: bool) -> bool {
    if ops.len() < 2 {
        return true;
    }
    let ArmOperandType::Reg(dst_id) = ops[0].op_type else {
        return true;
    };
    let Some(dst) = resolve_arm_reg_info(dst_id) else {
        return true;
    };
    let has_shift = ops[1].shift != capstone::arch::arm::ArmShift::Invalid;
    match &ops[1].op_type {
        ArmOperandType::Reg(src_id) => {
            let Some(src) = resolve_arm_reg_info(*src_id) else {
                write_risc_sym(state, dst, SymVal::Unknown, 4);
                return true;
            };
            let val = read_risc_sym(state, src);
            if dst.canon == Some(Reg::Sp) {
                if !invert && !has_shift {
                    state.pivot_sp_to_val(val, 0);
                } else {
                    write_risc_sym(state, dst, SymVal::Unknown, 4);
                }
                return true;
            }
            if has_shift {
                write_risc_sym(state, dst, SymVal::Unknown, 4);
                return true;
            }
            if invert {
                let next = match val {
                    SymVal::Const(c) => SymVal::Const((!(c as u32)) as u64),
                    _ => SymVal::Unknown,
                };
                write_risc_sym(state, dst, next, 4);
            } else {
                write_risc_sym(state, dst, val, 4);
            }
            true
        }
        ArmOperandType::Imm(imm) => {
            let raw = (*imm as u32) as u64;
            let val = if invert { ((!raw) as u32) as u64 } else { raw };
            write_risc_sym(state, dst, SymVal::Const(val), 4);
            true
        }
        _ => {
            write_risc_sym(state, dst, SymVal::Unknown, 4);
            true
        }
    }
}

fn lift_arm_movt(state: &mut LifterState, ops: &[ArmOperand]) -> bool {
    if ops.len() < 2 {
        return true;
    }
    let ArmOperandType::Reg(dst_id) = ops[0].op_type else {
        return true;
    };
    let Some(dst) = resolve_arm_reg_info(dst_id) else {
        return true;
    };
    let Some(dst_reg) = dst.canon else {
        return true;
    };
    if let ArmOperandType::Imm(imm) = ops[1].op_type {
        if let SymVal::Const(cur) = state.current_val(dst_reg) {
            let next = (cur & 0x0000_ffff) | (((imm as u64) & 0xffff) << 16);
            state.write_reg_sym(dst_reg, SymVal::Const(next));
            return true;
        }
    }
    state.clobber_partial(dst_reg);
    true
}

fn lift_arm_eor_or_sub(state: &mut LifterState, ops: &[ArmOperand], is_eor: bool) -> bool {
    if ops.len() >= 3 {
        if let (
            ArmOperandType::Reg(dst_id),
            ArmOperandType::Reg(rn_id),
            ArmOperandType::Reg(rm_id),
        ) = (&ops[0].op_type, &ops[1].op_type, &ops[2].op_type)
        {
            if rn_id == rm_id && ops[2].shift == capstone::arch::arm::ArmShift::Invalid {
                if let Some(dst) = resolve_arm_reg_info(*dst_id) {
                    write_risc_sym(state, dst, SymVal::Const(0), 4);
                    return true;
                }
            }
        }
    } else if is_eor && ops.len() == 2 {
        if let (ArmOperandType::Reg(r0), ArmOperandType::Reg(r1)) =
            (&ops[0].op_type, &ops[1].op_type)
        {
            if r0 == r1 && ops[1].shift == capstone::arch::arm::ArmShift::Invalid {
                if let Some(dst) = resolve_arm_reg_info(*r0) {
                    write_risc_sym(state, dst, SymVal::Const(0), 4);
                    return true;
                }
            }
        }
    }
    lift_arm_alu_generic(state, ops)
}

fn lift_arm_add_sub(state: &mut LifterState, ops: &[ArmOperand], is_add: bool) -> bool {
    if !is_add {
        if ops.len() >= 3 {
            if let (
                ArmOperandType::Reg(dst_id),
                ArmOperandType::Reg(rn_id),
                ArmOperandType::Reg(rm_id),
            ) = (&ops[0].op_type, &ops[1].op_type, &ops[2].op_type)
            {
                if rn_id == rm_id && ops[2].shift == capstone::arch::arm::ArmShift::Invalid {
                    if let Some(dst) = resolve_arm_reg_info(*dst_id) {
                        write_risc_sym(state, dst, SymVal::Const(0), 4);
                        return true;
                    }
                }
            }
        } else if ops.len() == 2 {
            if let (ArmOperandType::Reg(r0), ArmOperandType::Reg(r1)) =
                (&ops[0].op_type, &ops[1].op_type)
            {
                if r0 == r1 && ops[1].shift == capstone::arch::arm::ArmShift::Invalid {
                    if let Some(dst) = resolve_arm_reg_info(*r0) {
                        write_risc_sym(state, dst, SymVal::Const(0), 4);
                        return true;
                    }
                }
            }
        }
    }

    // Handle Thumb 2-op (`add sp, #16`, `add rd, #imm`, `add rd, rn`) and ARM/Thumb 3-op forms.
    if ops.len() == 2 {
        if let ArmOperandType::Reg(dst_id) = ops[0].op_type {
            if let Some(dst) = resolve_arm_reg_info(dst_id) {
                if let Some(imm) = arm_signed_imm(&ops[1]) {
                    if dst.canon == Some(Reg::Sp) {
                        if state.sp_base != SpBase::Unknown {
                            state.sp_disp = if is_add {
                                state.sp_disp.saturating_add(imm)
                            } else {
                                state.sp_disp.saturating_sub(imm)
                            };
                        } else {
                            state.invalidate_unknown_sp_sym();
                        }
                        state.clobbers.insert(Reg::Sp);
                        return true;
                    }
                    let val = read_risc_sym(state, dst);
                    if let SymVal::Const(c) = val {
                        let next = if is_add {
                            (c as u32).wrapping_add(imm as u32) as u64
                        } else {
                            (c as u32).wrapping_sub(imm as u32) as u64
                        };
                        write_risc_sym(state, dst, SymVal::Const(next), 4);
                        return true;
                    }
                    write_risc_sym(state, dst, SymVal::Unknown, 4);
                    return true;
                }
                if let ArmOperandType::Reg(rm_id) = ops[1].op_type {
                    if let Some(rm) = resolve_arm_reg_info(rm_id) {
                        if is_add
                            && dst.canon == Some(Reg::Sp)
                            && ops[1].shift == capstone::arch::arm::ArmShift::Invalid
                            && state.sp_base == SpBase::EntrySp
                        {
                            let cur_disp = state.sp_disp;
                            state.read_reg(Reg::Sp);
                            let rm_val = read_risc_sym(state, rm);
                            if let SymVal::EntryReg(orig) = rm_val {
                                if orig != Reg::Sp {
                                    state.pivot_sp_to_val(SymVal::EntryReg(orig), cur_disp);
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
        }
        return lift_arm_alu_generic(state, ops);
    }

    if ops.len() < 3 {
        return lift_arm_alu_generic(state, ops);
    }

    let ArmOperandType::Reg(dst_id) = ops[0].op_type else {
        return lift_arm_alu_generic(state, ops);
    };
    let ArmOperandType::Reg(rn_id) = ops[1].op_type else {
        return lift_arm_alu_generic(state, ops);
    };
    let (Some(dst), Some(rn)) = (resolve_arm_reg_info(dst_id), resolve_arm_reg_info(rn_id)) else {
        return lift_arm_alu_generic(state, ops);
    };

    if let Some(imm) = arm_signed_imm(&ops[2]) {
        if dst.canon == Some(Reg::Sp) {
            if rn.canon == Some(Reg::Sp) {
                if state.sp_base != SpBase::Unknown {
                    state.sp_disp = if is_add {
                        state.sp_disp.saturating_add(imm)
                    } else {
                        state.sp_disp.saturating_sub(imm)
                    };
                } else {
                    state.invalidate_unknown_sp_sym();
                }
                state.clobbers.insert(Reg::Sp);
                return true;
            }
            let rn_val = read_risc_sym(state, rn);
            let pivot_disp = if is_add { imm } else { -imm };
            state.pivot_sp_to_val(rn_val, pivot_disp);
            return true;
        }
        let rn_val = read_risc_sym(state, rn);
        if imm == 0 {
            write_risc_sym(state, dst, rn_val, 4);
            return true;
        }
        if let SymVal::Const(c) = rn_val {
            let next = if is_add {
                (c as u32).wrapping_add(imm as u32) as u64
            } else {
                (c as u32).wrapping_sub(imm as u32) as u64
            };
            write_risc_sym(state, dst, SymVal::Const(next), 4);
            return true;
        }
        write_risc_sym(state, dst, SymVal::Unknown, 4);
        return true;
    }

    if let ArmOperandType::Reg(rm_id) = ops[2].op_type {
        if dst.canon == Some(Reg::Sp) && rn.canon == Some(Reg::Sp) && is_add {
            if let Some(rm) = resolve_arm_reg_info(rm_id) {
                if ops[2].shift == capstone::arch::arm::ArmShift::Invalid
                    && state.sp_base == SpBase::EntrySp
                {
                    let cur_disp = state.sp_disp;
                    state.read_reg(Reg::Sp);
                    let rm_val = read_risc_sym(state, rm);
                    if let SymVal::EntryReg(orig) = rm_val {
                        if orig != Reg::Sp {
                            state.pivot_sp_to_val(SymVal::EntryReg(orig), cur_disp);
                            return true;
                        }
                    }
                }
            }
        }
    }

    lift_arm_alu_generic(state, ops)
}

fn lift_arm_alu_generic(state: &mut LifterState, ops: &[ArmOperand]) -> bool {
    let skip_first = ops.len() >= 3;
    for op in ops.iter().skip(usize::from(skip_first)) {
        if let ArmOperandType::Reg(r) = op.op_type {
            if let Some(info) = resolve_arm_reg_info(r) {
                read_risc_sym(state, info);
            }
        }
    }
    if let Some(ArmOperandType::Reg(dst_id)) = ops.first().map(|o| &o.op_type) {
        if let Some(dst) = resolve_arm_reg_info(*dst_id) {
            write_risc_sym(state, dst, SymVal::Unknown, 4);
        }
    }
    true
}

fn arm_mem_width(insn_id: u32) -> (u8, bool) {
    match insn_id {
        id if id == ArmInsn::ARM_INS_LDRB as u32 || id == ArmInsn::ARM_INS_STRB as u32 => {
            (1, false)
        }
        id if id == ArmInsn::ARM_INS_LDRSB as u32 => (1, true),
        id if id == ArmInsn::ARM_INS_LDRH as u32 || id == ArmInsn::ARM_INS_STRH as u32 => {
            (2, false)
        }
        id if id == ArmInsn::ARM_INS_LDRSH as u32 => (2, true),
        id if id == ArmInsn::ARM_INS_LDRD as u32 || id == ArmInsn::ARM_INS_STRD as u32 => {
            (8, false)
        }
        _ => (4, false),
    }
}

fn lift_arm_ldr_str(
    state: &mut LifterState,
    insn_id: u32,
    arm: &ArmInsnDetail<'_>,
    ops: &[ArmOperand],
    is_load: bool,
) {
    if ops.len() < 2 {
        return;
    }
    let (width, sign_ext) = arm_mem_width(insn_id);
    let mem_idx = ops
        .iter()
        .position(|o| matches!(o.op_type, ArmOperandType::Mem(_)));
    let Some(m_pos) = mem_idx else {
        if is_load {
            for op in ops {
                if let ArmOperandType::Reg(r) = op.op_type {
                    if let Some(info) = resolve_arm_reg_info(r) {
                        write_risc_sym(state, info, SymVal::Unknown, 4);
                    }
                }
            }
        }
        return;
    };

    let rt_info = match ops[0].op_type {
        ArmOperandType::Reg(r) => resolve_arm_reg_info(r),
        _ => None,
    };
    let ArmOperandType::Mem(mem) = &ops[m_pos].op_type else {
        return;
    };
    let post_imm = ops.get(m_pos + 1).and_then(arm_signed_imm);
    let writeback = arm.writeback() || post_imm.is_some();
    let is_post_index = post_imm.is_some();
    let mem_disp = i64::from(mem.disp()) * i64::from(if mem.scale() == -1 { -1 } else { 1 });

    let base_info = resolve_arm_reg_info(mem.base());
    let has_index = mem.index().0 as u32 != ArmReg::ARM_REG_INVALID;
    if has_index {
        if let Some(idx_info) = resolve_arm_reg_info(mem.index()) {
            read_risc_sym(state, idx_info);
        }
    }

    if let Some(base) = base_info {
        if base.canon == Some(Reg::Sp) && !has_index {
            let pre_step = if writeback && !is_post_index {
                mem_disp
            } else {
                0
            };
            if pre_step != 0 {
                if state.sp_base != SpBase::Unknown {
                    state.sp_disp = state.sp_disp.saturating_add(pre_step);
                } else {
                    state.invalidate_unknown_sp_sym();
                }
            }
            let offset_delta = if is_post_index || writeback {
                0
            } else {
                mem_disp
            };
            let access_base = state.effective_sp_base_disp();

            if is_load {
                if let Some(rt) = rt_info {
                    if let Some((b, sp_off)) = access_base {
                        let abs_off = sp_off.saturating_add(offset_delta);
                        if is_post_index
                            && width == 4
                            && !sign_ext
                            && state.sp_base == SpBase::EntrySp
                        {
                            if let Some(dst) = rt.canon {
                                if let Some(pushed) = state.stack_writes.remove(&abs_off) {
                                    state.write_reg_sym(dst, pushed);
                                } else if abs_off >= 0 {
                                    state.write_reg_sym(dst, SymVal::StackSlot(abs_off));
                                } else {
                                    state.write_reg_sym(dst, SymVal::Unknown);
                                }
                            }
                        } else {
                            state.mem_ops.push(MemOp::Read {
                                base: b,
                                disp: abs_off,
                                width,
                                dst: rt.canon,
                            });
                            if width == 4
                                && !sign_ext
                                && state.sp_base == SpBase::EntrySp
                                && abs_off >= 0
                            {
                                if let Some(dst) = rt.canon {
                                    if let Some(&pushed) = state.stack_writes.get(&abs_off) {
                                        state.write_reg_sym(dst, pushed);
                                    } else {
                                        state.write_reg_sym(dst, SymVal::StackSlot(abs_off));
                                    }
                                    if let Some(post) = post_imm {
                                        if state.sp_base != SpBase::Unknown {
                                            state.sp_disp = state.sp_disp.saturating_add(post);
                                        }
                                    }
                                    return;
                                }
                            }
                            write_risc_sym(state, rt, SymVal::Unknown, 4);
                        }
                    } else {
                        write_risc_sym(state, rt, SymVal::Unknown, 4);
                    }
                }
            } else {
                let val_and_src = match rt_info {
                    Some(rt) => (read_risc_sym(state, rt), rt.canon),
                    None => (SymVal::Unknown, None),
                };
                if let Some((b, sp_off)) = access_base {
                    let abs_off = sp_off.saturating_add(offset_delta);
                    state.invalidate_stack_writes_on_mem_write(Some((b, abs_off)), width);
                    if state.sp_base == SpBase::EntrySp && width == 4 {
                        state.stack_writes.insert(abs_off, val_and_src.0);
                    }
                    state.mem_ops.push(MemOp::Write {
                        base: b,
                        disp: abs_off,
                        width,
                        src: val_and_src.1,
                    });
                } else {
                    state.invalidate_stack_writes_on_mem_write(None, width);
                }
            }

            if let Some(post) = post_imm {
                if state.sp_base != SpBase::Unknown {
                    state.sp_disp = state.sp_disp.saturating_add(post);
                } else {
                    state.invalidate_unknown_sp_sym();
                }
            }
            return;
        }

        if let Some(base_reg) = base.canon {
            let resolved = if has_index || base_reg == Reg::Pc {
                if base_reg != Reg::Pc {
                    read_risc_sym(state, base);
                }
                None
            } else {
                let r = state.resolve_reg_base_for_mem(base_reg, mem_disp);
                let _ = state.read_reg(base_reg);
                r
            };
            if is_load {
                if let Some((b, d)) = resolved {
                    state.mem_ops.push(MemOp::Read {
                        base: b,
                        disp: d,
                        width,
                        dst: rt_info.and_then(|r| r.canon),
                    });
                }
                if let Some(rt) = rt_info {
                    write_risc_sym(state, rt, SymVal::Unknown, 4);
                }
            } else {
                let src_canon = rt_info.and_then(|rt| {
                    let sym = read_risc_sym(state, rt);
                    match sym {
                        SymVal::EntryReg(orig) => Some(orig),
                        _ => rt.canon,
                    }
                });
                state.invalidate_stack_writes_on_mem_write(resolved, width);
                if let Some((b, d)) = resolved {
                    state.mem_ops.push(MemOp::Write {
                        base: b,
                        disp: d,
                        width,
                        src: src_canon,
                    });
                }
            }
            if writeback {
                write_risc_sym(state, base, SymVal::Unknown, 4);
            }
            return;
        }
    }

    if is_load {
        if let Some(rt) = rt_info {
            write_risc_sym(state, rt, SymVal::Unknown, 4);
        }
    } else if let Some(rt) = rt_info {
        read_risc_sym(state, rt);
        state.invalidate_stack_writes_on_mem_write(None, width);
    }
}

fn lift_arm_fallback(
    state: &mut LifterState,
    detail: &capstone::InsnDetail<'_>,
    arm: &ArmInsnDetail<'_>,
    ops: &[ArmOperand],
) -> bool {
    for r_id in detail.regs_read() {
        if let Some(info) = resolve_arm_reg_info(*r_id) {
            read_risc_sym(state, info);
        }
    }
    for op in ops {
        match &op.op_type {
            ArmOperandType::Reg(r) => {
                if let Some(info) = resolve_arm_reg_info(*r) {
                    read_risc_sym(state, info);
                }
            }
            ArmOperandType::Mem(mem) => {
                if let Some(b) = resolve_arm_reg_info(mem.base()) {
                    read_risc_sym(state, b);
                }
                if let Some(idx) = resolve_arm_reg_info(mem.index()) {
                    read_risc_sym(state, idx);
                }
            }
            _ => {}
        }
    }
    for r_id in detail.regs_write() {
        if is_arm_flags_reg(*r_id) {
            state.clobbers_flags = true;
            continue;
        }
        if let Some(info) = resolve_arm_reg_info(*r_id) {
            write_risc_sym(state, info, SymVal::Unknown, 4);
        }
    }
    if detail.regs_write().is_empty() {
        if let Some(ArmOperandType::Reg(dst_id)) = ops.first().map(|o| &o.op_type) {
            if let Some(dst) = resolve_arm_reg_info(*dst_id) {
                write_risc_sym(state, dst, SymVal::Unknown, 4);
            }
        }
    }
    if arm.writeback() {
        for op in ops {
            if let ArmOperandType::Mem(mem) = &op.op_type {
                if let Some(b) = resolve_arm_reg_info(mem.base()) {
                    write_risc_sym(state, b, SymVal::Unknown, 4);
                }
            }
        }
    }
    true
}

// ---------------------------------------------------------------------------
// RISC-V 64 Semantic Lifter
// ---------------------------------------------------------------------------

fn lift_riscv_effect(
    arch: TargetArch,
    cs: &Capstone,
    insns: &[Insn<'_>],
    terminal: TerminalKind,
) -> Option<Effect> {
    let mut state = LifterState::new(arch);

    let prefix_len = insns.len().saturating_sub(1);
    for insn in &insns[..prefix_len] {
        if !lift_riscv_prefix_insn(&mut state, cs, insn) {
            return None;
        }
    }

    let term_insn = insns.last()?;
    let term_detail = cs.insn_detail(term_insn).ok()?;
    if is_forbidden_riscv_insn_id(term_insn.id().0, true) {
        return None;
    }

    match terminal {
        TerminalKind::IndirectJmp(reg) => {
            state.read_reg(reg);
        }
        TerminalKind::IndirectCall(reg) => {
            state.read_reg(reg);
            // Determine link register `rd` (`jalr rd, offset(rs1)` writes PC+4 to `rd` if `rd != x0`).
            let link_reg = if let ArchDetail::RiscVDetail(rv) = term_detail.arch_detail() {
                match rv.operands().next() {
                    Some(RiscVOperand::Reg(r)) if rv.operands().count() >= 2 => {
                        resolve_riscv_reg_info(r)
                    }
                    _ => Some(RiscRegInfo::gpr(Reg::Lr, 8)),
                }
            } else {
                Some(RiscRegInfo::gpr(Reg::Lr, 8))
            };
            if let Some(rd) = link_reg {
                write_risc_sym(&mut state, rd, SymVal::Unknown, 8);
            }
        }
        TerminalKind::Ret { .. } | TerminalKind::Ecall => {}
        _ => {}
    }

    Some(state.finalize(terminal))
}

fn lift_riscv_prefix_insn(state: &mut LifterState, cs: &Capstone, insn: &Insn<'_>) -> bool {
    let Ok(detail) = cs.insn_detail(insn) else {
        return false;
    };
    let groups = detail.groups();
    if has_forbidden_group(groups) {
        return false;
    }

    let insn_id = insn.id().0;
    if is_forbidden_riscv_insn_id(insn_id, false) {
        return false;
    }

    let ArchDetail::RiscVDetail(rv) = detail.arch_detail() else {
        return false;
    };
    let ops: Vec<RiscVOperand> = rv.operands().collect();
    let m_lower = insn.mnemonic().unwrap_or("").to_ascii_lowercase();

    match insn_id {
        id if id == RiscVInsn::RISCV_INS_C_NOP as u32
            || id == RiscVInsn::RISCV_INS_FENCE as u32
            || id == RiscVInsn::RISCV_INS_FENCE_I as u32
            || id == RiscVInsn::RISCV_INS_FENCE_TSO as u32 =>
        {
            true
        }

        id if id == RiscVInsn::RISCV_INS_ADDI as u32
            || id == RiscVInsn::RISCV_INS_ADDIW as u32
            || id == RiscVInsn::RISCV_INS_C_ADDI as u32
            || id == RiscVInsn::RISCV_INS_C_ADDIW as u32
            || id == RiscVInsn::RISCV_INS_C_ADDI16SP as u32
            || id == RiscVInsn::RISCV_INS_C_ADDI4SPN as u32
            || id == RiscVInsn::RISCV_INS_C_LI as u32
            || id == RiscVInsn::RISCV_INS_C_MV as u32 =>
        {
            lift_riscv_addi_family(state, insn_id, &m_lower, &ops)
        }

        id if id == RiscVInsn::RISCV_INS_ADD as u32
            || id == RiscVInsn::RISCV_INS_ADDW as u32
            || id == RiscVInsn::RISCV_INS_C_ADD as u32
            || id == RiscVInsn::RISCV_INS_C_ADDW as u32 =>
        {
            lift_riscv_add(state, insn_id, &ops)
        }

        id if id == RiscVInsn::RISCV_INS_XOR as u32
            || id == RiscVInsn::RISCV_INS_C_XOR as u32
            || id == RiscVInsn::RISCV_INS_SUB as u32
            || id == RiscVInsn::RISCV_INS_SUBW as u32
            || id == RiscVInsn::RISCV_INS_C_SUB as u32
            || id == RiscVInsn::RISCV_INS_C_SUBW as u32 =>
        {
            lift_riscv_xor_sub(state, &ops)
        }

        id if id == RiscVInsn::RISCV_INS_LUI as u32 || id == RiscVInsn::RISCV_INS_C_LUI as u32 => {
            if let (Some(RiscVOperand::Reg(dst_id)), Some(RiscVOperand::Imm(imm))) =
                (ops.first(), ops.get(1))
            {
                if let Some(dst) = resolve_riscv_reg_info(*dst_id) {
                    // Capstone RISC-V stores unshifted 20-bit immediate in LUI unless already shifted.
                    // Mask low 20 bits and sign-extend 32-bit LUI result to 64 bits.
                    let val = ((*imm as i32).wrapping_shl(12) as i64) as u64;
                    write_risc_sym(state, dst, SymVal::Const(val), 8);
                    return true;
                }
            }
            true
        }

        id if id == RiscVInsn::RISCV_INS_AUIPC as u32 => {
            if let Some(RiscVOperand::Reg(dst_id)) = ops.first() {
                if let Some(dst) = resolve_riscv_reg_info(*dst_id) {
                    write_risc_sym(state, dst, SymVal::Unknown, 8);
                }
            }
            true
        }

        id if id == RiscVInsn::RISCV_INS_LD as u32
            || id == RiscVInsn::RISCV_INS_LW as u32
            || id == RiscVInsn::RISCV_INS_LWU as u32
            || id == RiscVInsn::RISCV_INS_LH as u32
            || id == RiscVInsn::RISCV_INS_LHU as u32
            || id == RiscVInsn::RISCV_INS_LB as u32
            || id == RiscVInsn::RISCV_INS_LBU as u32
            || id == RiscVInsn::RISCV_INS_C_LD as u32
            || id == RiscVInsn::RISCV_INS_C_LW as u32
            || id == RiscVInsn::RISCV_INS_C_LDSP as u32
            || id == RiscVInsn::RISCV_INS_C_LWSP as u32 =>
        {
            lift_riscv_load_store(state, insn_id, &ops, true)
        }

        id if id == RiscVInsn::RISCV_INS_SD as u32
            || id == RiscVInsn::RISCV_INS_SW as u32
            || id == RiscVInsn::RISCV_INS_SH as u32
            || id == RiscVInsn::RISCV_INS_SB as u32
            || id == RiscVInsn::RISCV_INS_C_SD as u32
            || id == RiscVInsn::RISCV_INS_C_SW as u32
            || id == RiscVInsn::RISCV_INS_C_SDSP as u32
            || id == RiscVInsn::RISCV_INS_C_SWSP as u32 =>
        {
            lift_riscv_load_store(state, insn_id, &ops, false)
        }

        _ => lift_riscv_fallback(state, &detail, &ops),
    }
}

fn lift_riscv_addi_family(
    state: &mut LifterState,
    insn_id: u32,
    mnemonic: &str,
    ops: &[RiscVOperand],
) -> bool {
    if mnemonic == "nop" {
        return true;
    }
    let is_32bit = insn_id == RiscVInsn::RISCV_INS_ADDIW as u32
        || insn_id == RiscVInsn::RISCV_INS_C_ADDIW as u32;

    match ops {
        // 3 operands: `addi rd, rs1, imm` / `c.addi4spn rd', sp, nzuimm`
        [RiscVOperand::Reg(dst_id), RiscVOperand::Reg(rs1_id), RiscVOperand::Imm(imm)] => {
            let Some(dst) = resolve_riscv_reg_info(*dst_id) else {
                return true;
            };
            let Some(rs1) = resolve_riscv_reg_info(*rs1_id) else {
                write_risc_sym(state, dst, SymVal::Unknown, 8);
                return true;
            };
            apply_riscv_addi_core(state, dst, rs1, *imm, is_32bit)
        }
        // 2 operands: `c.mv rd, rs1` or `"mv rd, rs1"` pseudo-op (`imm == 0`)
        [RiscVOperand::Reg(dst_id), RiscVOperand::Reg(rs1_id)] => {
            let Some(dst) = resolve_riscv_reg_info(*dst_id) else {
                return true;
            };
            let Some(rs1) = resolve_riscv_reg_info(*rs1_id) else {
                write_risc_sym(state, dst, SymVal::Unknown, 8);
                return true;
            };
            apply_riscv_addi_core(state, dst, rs1, 0, is_32bit)
        }
        // 2 operands: `c.li rd, imm` / `"li rd, imm"` (src = x0) vs `c.addi rd, imm` / `c.addi16sp sp, imm` (src = rd)
        [RiscVOperand::Reg(dst_id), RiscVOperand::Imm(imm)] => {
            let Some(dst) = resolve_riscv_reg_info(*dst_id) else {
                return true;
            };
            let is_li = insn_id == RiscVInsn::RISCV_INS_C_LI as u32
                || mnemonic == "li"
                || mnemonic == "c.li";
            let src = if is_li { RiscRegInfo::zero(8) } else { dst };
            apply_riscv_addi_core(state, dst, src, *imm, is_32bit)
        }
        // 1 operand: `c.addi16sp imm` (implicit `sp`)
        [RiscVOperand::Imm(imm)] if insn_id == RiscVInsn::RISCV_INS_C_ADDI16SP as u32 => {
            let sp = RiscRegInfo::gpr(Reg::Sp, 8);
            apply_riscv_addi_core(state, sp, sp, *imm, false)
        }
        _ => true,
    }
}

fn apply_riscv_addi_core(
    state: &mut LifterState,
    dst: RiscRegInfo,
    rs1: RiscRegInfo,
    imm: i64,
    is_32bit: bool,
) -> bool {
    if dst.is_zero_reg {
        return true;
    }

    if !is_32bit && dst.canon == Some(Reg::Sp) {
        if rs1.canon == Some(Reg::Sp) {
            if state.sp_base != SpBase::Unknown {
                state.sp_disp = state.sp_disp.saturating_add(imm);
            } else {
                state.invalidate_unknown_sp_sym();
            }
            state.clobbers.insert(Reg::Sp);
            return true;
        }
        if rs1.is_zero_reg {
            state.sp_base = SpBase::Unknown;
            state.sp_disp = 0;
            state.stack_writes.clear();
            state.write_reg_sym(Reg::Sp, SymVal::Const(imm as u64));
            return true;
        }
        let rs1_val = read_risc_sym(state, rs1);
        state.pivot_sp_to_val(rs1_val, imm);
        return true;
    }

    if rs1.is_zero_reg {
        let val = if is_32bit {
            ((imm as i32) as i64) as u64
        } else {
            imm as u64
        };
        write_risc_sym(state, dst, SymVal::Const(val), 8);
        return true;
    }

    let rs1_val = read_risc_sym(state, rs1);
    if !is_32bit && imm == 0 {
        write_risc_sym(state, dst, rs1_val, 8);
        return true;
    }

    if let SymVal::Const(c) = rs1_val {
        let val = if is_32bit {
            (((c as i32).wrapping_add(imm as i32)) as i64) as u64
        } else {
            (c as i64).wrapping_add(imm) as u64
        };
        write_risc_sym(state, dst, SymVal::Const(val), 8);
        return true;
    }

    write_risc_sym(state, dst, SymVal::Unknown, 8);
    true
}

fn lift_riscv_add(state: &mut LifterState, insn_id: u32, ops: &[RiscVOperand]) -> bool {
    let is_32bit = insn_id == RiscVInsn::RISCV_INS_ADDW as u32
        || insn_id == RiscVInsn::RISCV_INS_C_ADDW as u32;
    let (dst_opt, rs1_opt, rs2_opt) = match ops {
        [RiscVOperand::Reg(d), RiscVOperand::Reg(s1), RiscVOperand::Reg(s2)] => (
            resolve_riscv_reg_info(*d),
            resolve_riscv_reg_info(*s1),
            resolve_riscv_reg_info(*s2),
        ),
        [RiscVOperand::Reg(d), RiscVOperand::Reg(s2)] => (
            resolve_riscv_reg_info(*d),
            resolve_riscv_reg_info(*d),
            resolve_riscv_reg_info(*s2),
        ),
        _ => return true,
    };
    let (Some(dst), Some(rs1), Some(rs2)) = (dst_opt, rs1_opt, rs2_opt) else {
        return true;
    };
    if dst.is_zero_reg {
        return true;
    }

    if !is_32bit && dst.canon == Some(Reg::Sp) {
        if rs1.canon == Some(Reg::Sp) && state.sp_base == SpBase::EntrySp {
            let cur_disp = state.sp_disp;
            state.read_reg(Reg::Sp);
            let s2_val = read_risc_sym(state, rs2);
            if let SymVal::EntryReg(orig) = s2_val {
                if orig != Reg::Sp {
                    state.pivot_sp_to_val(SymVal::EntryReg(orig), cur_disp);
                    return true;
                }
            }
        } else if rs2.canon == Some(Reg::Sp) && state.sp_base == SpBase::EntrySp {
            let cur_disp = state.sp_disp;
            state.read_reg(Reg::Sp);
            let s1_val = read_risc_sym(state, rs1);
            if let SymVal::EntryReg(orig) = s1_val {
                if orig != Reg::Sp {
                    state.pivot_sp_to_val(SymVal::EntryReg(orig), cur_disp);
                    return true;
                }
            }
        }
        read_risc_sym(state, rs1);
        read_risc_sym(state, rs2);
        write_risc_sym(state, dst, SymVal::Unknown, 8);
        return true;
    }

    let v1 = read_risc_sym(state, rs1);
    let v2 = read_risc_sym(state, rs2);
    if !is_32bit && rs1.is_zero_reg {
        write_risc_sym(state, dst, v2, 8);
        return true;
    }
    if !is_32bit && rs2.is_zero_reg {
        write_risc_sym(state, dst, v1, 8);
        return true;
    }
    if let (SymVal::Const(a), SymVal::Const(b)) = (v1, v2) {
        let next = if is_32bit {
            (((a as i32).wrapping_add(b as i32)) as i64) as u64
        } else {
            a.wrapping_add(b)
        };
        write_risc_sym(state, dst, SymVal::Const(next), 8);
        return true;
    }
    write_risc_sym(state, dst, SymVal::Unknown, 8);
    true
}

fn lift_riscv_xor_sub(state: &mut LifterState, ops: &[RiscVOperand]) -> bool {
    let (dst_opt, rs1_opt, rs2_opt) = match ops {
        [RiscVOperand::Reg(d), RiscVOperand::Reg(s1), RiscVOperand::Reg(s2)] => (
            resolve_riscv_reg_info(*d),
            resolve_riscv_reg_info(*s1),
            resolve_riscv_reg_info(*s2),
        ),
        [RiscVOperand::Reg(d), RiscVOperand::Reg(s2)] => (
            resolve_riscv_reg_info(*d),
            resolve_riscv_reg_info(*d),
            resolve_riscv_reg_info(*s2),
        ),
        _ => return true,
    };
    let (Some(dst), Some(rs1), Some(rs2)) = (dst_opt, rs1_opt, rs2_opt) else {
        return true;
    };
    if dst.is_zero_reg {
        return true;
    }
    if rs1.canon == rs2.canon {
        write_risc_sym(state, dst, SymVal::Const(0), 8);
        return true;
    }
    let _ = read_risc_sym(state, rs1);
    let _ = read_risc_sym(state, rs2);
    write_risc_sym(state, dst, SymVal::Unknown, 8);
    true
}

fn riscv_mem_width(insn_id: u32) -> (u8, bool) {
    match insn_id {
        id if id == RiscVInsn::RISCV_INS_LB as u32
            || id == RiscVInsn::RISCV_INS_LBU as u32
            || id == RiscVInsn::RISCV_INS_SB as u32 =>
        {
            (1, false)
        }
        id if id == RiscVInsn::RISCV_INS_LH as u32
            || id == RiscVInsn::RISCV_INS_LHU as u32
            || id == RiscVInsn::RISCV_INS_SH as u32 =>
        {
            (2, false)
        }
        id if id == RiscVInsn::RISCV_INS_LW as u32
            || id == RiscVInsn::RISCV_INS_LWU as u32
            || id == RiscVInsn::RISCV_INS_C_LW as u32
            || id == RiscVInsn::RISCV_INS_C_LWSP as u32
            || id == RiscVInsn::RISCV_INS_SW as u32
            || id == RiscVInsn::RISCV_INS_C_SW as u32
            || id == RiscVInsn::RISCV_INS_C_SWSP as u32 =>
        {
            (4, false)
        }
        _ => (8, true), // LD / C_LD / C_LDSP / SD / C_SD / C_SDSP (native 64-bit)
    }
}

fn lift_riscv_load_store(
    state: &mut LifterState,
    insn_id: u32,
    ops: &[RiscVOperand],
    is_load: bool,
) -> bool {
    let Some(RiscVOperand::Reg(rt_id)) = ops.first() else {
        return true;
    };
    let rt_info = resolve_riscv_reg_info(*rt_id);
    let (width, is_native_64) = riscv_mem_width(insn_id);

    let (base_info, disp) = match ops.get(1) {
        Some(RiscVOperand::Mem(mem)) => (resolve_riscv_reg_info(mem.base()), mem.disp()),
        Some(RiscVOperand::Imm(imm)) => {
            // `c.ldsp` / `c.lwsp` / `c.sdsp` / `c.swsp` implicit `sp` base
            (Some(RiscRegInfo::gpr(Reg::Sp, 8)), *imm)
        }
        _ => return true,
    };

    let Some(base) = base_info else {
        if is_load {
            if let Some(rt) = rt_info {
                write_risc_sym(state, rt, SymVal::Unknown, 8);
            }
        }
        return true;
    };

    if base.canon == Some(Reg::Sp) {
        let access_base = state.effective_sp_base_disp();
        if is_load {
            if let Some((b, sp_off)) = access_base {
                let abs_off = sp_off.saturating_add(disp);
                state.mem_ops.push(MemOp::Read {
                    base: b,
                    disp: abs_off,
                    width,
                    dst: rt_info.and_then(|r| r.canon),
                });
                if let Some(rt) = rt_info {
                    if !rt.is_zero_reg {
                        if is_native_64 && state.sp_base == SpBase::EntrySp && abs_off >= 0 {
                            if let Some(dst) = rt.canon {
                                if let Some(&pushed) = state.stack_writes.get(&abs_off) {
                                    state.write_reg_sym(dst, pushed);
                                } else {
                                    state.write_reg_sym(dst, SymVal::StackSlot(abs_off));
                                }
                                return true;
                            }
                        }
                        write_risc_sym(state, rt, SymVal::Unknown, 8);
                    }
                }
            } else if let Some(rt) = rt_info {
                write_risc_sym(state, rt, SymVal::Unknown, 8);
            }
        } else {
            let (sym, src_canon) = match rt_info {
                Some(rt) => (read_risc_sym(state, rt), rt.canon),
                None => (SymVal::Unknown, None),
            };
            if let Some((b, sp_off)) = access_base {
                let abs_off = sp_off.saturating_add(disp);
                state.invalidate_stack_writes_on_mem_write(Some((b, abs_off)), width);
                if state.sp_base == SpBase::EntrySp && is_native_64 {
                    state.stack_writes.insert(abs_off, sym);
                }
                state.mem_ops.push(MemOp::Write {
                    base: b,
                    disp: abs_off,
                    width,
                    src: src_canon,
                });
            } else {
                state.invalidate_stack_writes_on_mem_write(None, width);
            }
        }
        return true;
    }

    if let Some(base_reg) = base.canon {
        let resolved = state.resolve_reg_base_for_mem(base_reg, disp);
        let _ = state.read_reg(base_reg);
        if is_load {
            if let Some((b, d)) = resolved {
                state.mem_ops.push(MemOp::Read {
                    base: b,
                    disp: d,
                    width,
                    dst: rt_info.and_then(|r| r.canon),
                });
            }
            if let Some(rt) = rt_info {
                write_risc_sym(state, rt, SymVal::Unknown, 8);
            }
        } else {
            let src_canon = rt_info.and_then(|rt| {
                let sym = read_risc_sym(state, rt);
                match sym {
                    SymVal::EntryReg(orig) => Some(orig),
                    _ => rt.canon,
                }
            });
            state.invalidate_stack_writes_on_mem_write(resolved, width);
            if let Some((b, d)) = resolved {
                state.mem_ops.push(MemOp::Write {
                    base: b,
                    disp: d,
                    width,
                    src: src_canon,
                });
            }
        }
    } else if is_load {
        if let Some(rt) = rt_info {
            write_risc_sym(state, rt, SymVal::Unknown, 8);
        }
    } else if let Some(rt) = rt_info {
        read_risc_sym(state, rt);
        state.invalidate_stack_writes_on_mem_write(None, width);
    }
    true
}

fn lift_riscv_fallback(
    state: &mut LifterState,
    detail: &capstone::InsnDetail<'_>,
    ops: &[RiscVOperand],
) -> bool {
    let skip_first = ops.len() >= 2;
    for r_id in detail.regs_read() {
        if let Some(info) = resolve_riscv_reg_info(*r_id) {
            read_risc_sym(state, info);
        }
    }
    for op in ops.iter().skip(usize::from(skip_first)) {
        match op {
            RiscVOperand::Reg(r) => {
                if let Some(info) = resolve_riscv_reg_info(*r) {
                    read_risc_sym(state, info);
                }
            }
            RiscVOperand::Mem(mem) => {
                if let Some(b) = resolve_riscv_reg_info(mem.base()) {
                    read_risc_sym(state, b);
                }
            }
            _ => {}
        }
    }
    for r_id in detail.regs_write() {
        if let Some(info) = resolve_riscv_reg_info(*r_id) {
            write_risc_sym(state, info, SymVal::Unknown, 8);
        }
    }
    if detail.regs_write().is_empty() {
        if let Some(RiscVOperand::Reg(dst_id)) = ops.first() {
            if let Some(dst) = resolve_riscv_reg_info(*dst_id) {
                write_risc_sym(state, dst, SymVal::Unknown, 8);
            }
        }
    }
    true
}

fn compute_gadget_cost(insns: &[String], bytes: &[u8], effect: &Effect) -> u32 {
    let insn_cost = (insns.len() as u32).saturating_mul(10);
    let clobber_cost = (effect.clobbers.len() as u32).saturating_mul(2);
    let mem_cost = (effect.mem_ops.len() as u32).saturating_mul(4);
    let byte_cost = bytes.len() as u32;
    let flags_cost = u32::from(effect.clobbers_flags);
    let neg_sp_penalty = if effect.sp_delta < 0 { 8 } else { 0 };
    insn_cost
        .saturating_add(clobber_cost)
        .saturating_add(mem_cost)
        .saturating_add(byte_cost)
        .saturating_add(flags_cost)
        .saturating_add(neg_sp_penalty)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ByteMask([u64; 4]);

impl ByteMask {
    fn from_address(addr: u64, ptr_size: usize) -> Self {
        let mut mask = [0u64; 4];
        let le = addr.to_le_bytes();
        let len = ptr_size.min(8);
        for &b in &le[..len] {
            let word = (b as usize) >> 6;
            let bit = (b as usize) & 63;
            mask[word] |= 1u64 << bit;
        }
        Self(mask)
    }

    fn is_subset_of(self, other: Self) -> bool {
        (self.0[0] & !other.0[0]) == 0
            && (self.0[1] & !other.0[1]) == 0
            && (self.0[2] & !other.0[2]) == 0
            && (self.0[3] & !other.0[3]) == 0
    }

    fn distinct_count(self) -> u32 {
        self.0.iter().map(|w| w.count_ones()).sum()
    }
}

fn bad_byte_score(addr: u64, ptr_size: usize) -> u32 {
    let le = addr.to_le_bytes();
    let len = ptr_size.min(8);
    let mut score = 0u32;
    for (idx, &b) in le[..len].iter().enumerate() {
        let byte_penalty = match b {
            0x0a | 0x0d => 20, // newline / CR breaks fgets, scanf, HTTP headers
            0x00 => {
                // High zero bytes are expected in canonical non-PIE x64 addresses; low nulls are worse.
                if idx >= 3 {
                    2
                } else {
                    10
                }
            }
            0x09 | 0x0b | 0x0c | 0x20 => 8, // whitespace breaks scanf("%s")
            _ => 0,
        };
        score = score.saturating_add(byte_penalty);
    }
    score
}

/// Deterministically deduplicate gadgets by canonical `(Effect, sp_delta, clobbers)` equivalence,
/// retaining a bounded Pareto frontier per equivalence class across `(cost, address bad-byte profile)`.
pub fn deduplicate_pareto(gadgets: Vec<GadgetSummary>, pointer_size: usize) -> Vec<GadgetSummary> {
    let mut classes: BTreeMap<(Effect, i64, BTreeSet<Reg>), Vec<GadgetSummary>> = BTreeMap::new();

    for gadget in gadgets {
        let key = (
            gadget.effect.clone(),
            gadget.effect.sp_delta,
            gadget.effect.clobbers.clone(),
        );
        classes.entry(key).or_default().push(gadget);
    }

    let mut result = Vec::new();
    for (_key, mut members) in classes {
        // Canonical total sort before Pareto filtering: (cost, bad_byte_score, distinct_bytes, address, bytes).
        members.sort_by(|a, b| {
            a.cost
                .cmp(&b.cost)
                .then_with(|| {
                    bad_byte_score(a.address, pointer_size)
                        .cmp(&bad_byte_score(b.address, pointer_size))
                })
                .then_with(|| {
                    ByteMask::from_address(a.address, pointer_size)
                        .distinct_count()
                        .cmp(&ByteMask::from_address(b.address, pointer_size).distinct_count())
                })
                .then_with(|| a.address.cmp(&b.address))
                .then_with(|| a.bytes.cmp(&b.bytes))
        });
        members.dedup_by(|a, b| a.address == b.address && a.bytes == b.bytes);

        let mut frontier: Vec<(GadgetSummary, ByteMask)> = Vec::new();
        for cand in members {
            let cand_mask = ByteMask::from_address(cand.address, pointer_size);
            let dominated = frontier.iter().any(|(kept, kept_mask)| {
                kept.cost <= cand.cost && kept_mask.is_subset_of(cand_mask)
            });
            if !dominated {
                frontier.push((cand, cand_mask));
            }
            if frontier.len() >= MAX_PARETO_PER_CLASS {
                break;
            }
        }

        for (kept, _) in frontier {
            result.push(kept);
        }
    }

    result.sort_by(|a, b| {
        a.cost
            .cmp(&b.cost)
            .then_with(|| {
                bad_byte_score(a.address, pointer_size)
                    .cmp(&bad_byte_score(b.address, pointer_size))
            })
            .then_with(|| a.address.cmp(&b.address))
            .then_with(|| a.bytes.cmp(&b.bytes))
    });
    result
}

const fn _assert_send_sync<T: Send + Sync>() {}

const _: () = {
    _assert_send_sync::<Reg>();
    _assert_send_sync::<TerminalKind>();
    _assert_send_sync::<MemOp>();
    _assert_send_sync::<Effect>();
    _assert_send_sync::<GadgetSummary>();
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rop::extractor::{analyze_bytes_semantic, ExtractionConfig};

    fn lift_single(arch: TargetArch, bytes: &[u8]) -> GadgetSummary {
        let cfg = ExtractionConfig::default()
            .with_max_insns(6)
            .with_jop(true)
            .with_syscalls(true)
            .with_dedup(false);
        let gadgets = analyze_bytes_semantic(bytes, 0x401000, arch, false, &cfg)
            .expect("semantic extraction succeeds");
        gadgets
            .into_iter()
            .find(|g| g.address == 0x401000)
            .expect("gadget starting at 0x401000")
    }

    #[test]
    fn test_aarch64_semantic_lifting() {
        // mov x0, x1 ; ret -> register move, reads source only.
        let g = lift_single(
            TargetArch::AArch64,
            &[0xe0, 0x03, 0x01, 0xaa, 0xc0, 0x03, 0x5f, 0xd6],
        );
        assert_eq!(g.effect.reg_moves, vec![(Reg::X(0), Reg::X(1))]);
        assert!(g.effect.reads.contains(&Reg::X(1)));
        assert_eq!(g.effect.terminal, TerminalKind::Ret { imm_bytes: 0 });

        // ldp x29, x30, [sp], #0x10 ; ret -> post-index pops fp(x29)@0 and lr(x30)@8, sp += 16.
        let g = lift_single(
            TargetArch::AArch64,
            &[0xfd, 0x7b, 0xc1, 0xa8, 0xc0, 0x03, 0x5f, 0xd6],
        );
        assert_eq!(g.effect.popped, vec![(Reg::X(29), 0), (Reg::Lr, 8)]);
        assert_eq!(g.effect.sp_delta, 16);
        assert!(g.effect.clobbers.contains(&Reg::Lr));

        // add sp, sp, #0x10 ; ret -> pure stack adjustment, nothing popped.
        let g = lift_single(
            TargetArch::AArch64,
            &[0xff, 0x43, 0x00, 0x91, 0xc0, 0x03, 0x5f, 0xd6],
        );
        assert_eq!(g.effect.sp_delta, 16);
        assert!(g.effect.popped.is_empty());

        // movz w0, #0x1337 ; ret -> 32-bit write zero-extends into full X0.
        let g = lift_single(
            TargetArch::AArch64,
            &[0xe0, 0x66, 0x82, 0x52, 0xc0, 0x03, 0x5f, 0xd6],
        );
        assert_eq!(g.effect.const_writes.get(&Reg::X(0)), Some(&0x1337));

        // mov x0, xzr ; ret -> xzr reads as constant 0.
        let g = lift_single(
            TargetArch::AArch64,
            &[0xe0, 0x03, 0x1f, 0xaa, 0xc0, 0x03, 0x5f, 0xd6],
        );
        assert_eq!(g.effect.const_writes.get(&Reg::X(0)), Some(&0));

        // Terminal classification: br / blr / svc.
        let g = lift_single(TargetArch::AArch64, &[0x00, 0x01, 0x1f, 0xd6]);
        assert_eq!(g.effect.terminal, TerminalKind::IndirectJmp(Reg::X(8)));
        let g = lift_single(TargetArch::AArch64, &[0x00, 0x01, 0x3f, 0xd6]);
        assert_eq!(g.effect.terminal, TerminalKind::IndirectCall(Reg::X(8)));
        let g = lift_single(TargetArch::AArch64, &[0x01, 0x00, 0x00, 0xd4]);
        assert_eq!(g.effect.terminal, TerminalKind::Svc);
    }

    #[test]
    fn test_arm_semantic_lifting() {
        // mov r0, r1 ; bx lr -> register move terminated by an architectural return.
        let g = lift_single(
            TargetArch::Arm,
            &[0x01, 0x00, 0xa0, 0xe1, 0x1e, 0xff, 0x2f, 0xe1],
        );
        assert_eq!(g.effect.reg_moves, vec![(Reg::X(0), Reg::X(1))]);
        assert!(g.effect.reads.contains(&Reg::X(1)));
        assert_eq!(g.effect.terminal, TerminalKind::Ret { imm_bytes: 0 });

        // pop {r4, pc} -> pops r4 (sp += 4) and returns via the popped pc.
        let g = lift_single(TargetArch::Arm, &[0x10, 0x80, 0xbd, 0xe8]);
        assert_eq!(g.effect.popped, vec![(Reg::X(4), 0)]);
        assert_eq!(g.effect.sp_delta, 4);
        assert_eq!(g.effect.terminal, TerminalKind::Ret { imm_bytes: 0 });

        // Terminal classification: bx rN (indirect jmp), blx rN (indirect call), svc.
        let g = lift_single(TargetArch::Arm, &[0x13, 0xff, 0x2f, 0xe1]);
        assert_eq!(g.effect.terminal, TerminalKind::IndirectJmp(Reg::X(3)));
        let g = lift_single(TargetArch::Arm, &[0x33, 0xff, 0x2f, 0xe1]);
        assert_eq!(g.effect.terminal, TerminalKind::IndirectCall(Reg::X(3)));
        let g = lift_single(TargetArch::Arm, &[0x00, 0x00, 0x00, 0xef]);
        assert_eq!(g.effect.terminal, TerminalKind::Svc);
    }

    #[test]
    fn test_arm_thumb_semantic_lifting() {
        // pop {r4, pc} (2-byte Thumb) -> pops r4 (sp += 4), returns via popped pc.
        let g = lift_single(TargetArch::ArmThumb, &[0x10, 0xbd]);
        assert_eq!(g.effect.popped, vec![(Reg::X(4), 0)]);
        assert_eq!(g.effect.sp_delta, 4);
        assert_eq!(g.effect.terminal, TerminalKind::Ret { imm_bytes: 0 });

        // mov r0, r1 ; bx lr (mixed 2-byte instructions).
        let g = lift_single(TargetArch::ArmThumb, &[0x08, 0x46, 0x70, 0x47]);
        assert_eq!(g.effect.reg_moves, vec![(Reg::X(0), Reg::X(1))]);
        assert_eq!(g.effect.terminal, TerminalKind::Ret { imm_bytes: 0 });

        // Terminal classification: bx / blx / svc.
        let g = lift_single(TargetArch::ArmThumb, &[0x18, 0x47]);
        assert_eq!(g.effect.terminal, TerminalKind::IndirectJmp(Reg::X(3)));
        let g = lift_single(TargetArch::ArmThumb, &[0x98, 0x47]);
        assert_eq!(g.effect.terminal, TerminalKind::IndirectCall(Reg::X(3)));
        let g = lift_single(TargetArch::ArmThumb, &[0x00, 0xdf]);
        assert_eq!(g.effect.terminal, TerminalKind::Svc);
    }

    #[test]
    fn test_riscv64_semantic_lifting() {
        // c.addi sp, 16 ; ret -> compressed (2-byte) stack adjustment before a 4-byte ret.
        let g = lift_single(TargetArch::RiscV64, &[0x41, 0x01, 0x67, 0x80, 0x00, 0x00]);
        assert_eq!(g.effect.sp_delta, 16);
        assert!(g.effect.clobbers.contains(&Reg::Sp));
        assert_eq!(g.effect.terminal, TerminalKind::Ret { imm_bytes: 0 });

        // ld ra, 8(sp) ; addi sp, sp, 16 ; ret -> standard epilogue: load ra from stack, adjust sp.
        let g = lift_single(
            TargetArch::RiscV64,
            &[
                0x83, 0x30, 0x81, 0x00, 0x13, 0x01, 0x01, 0x01, 0x67, 0x80, 0x00, 0x00,
            ],
        );
        assert_eq!(g.effect.popped, vec![(Reg::Lr, 8)]);
        assert_eq!(g.effect.sp_delta, 16);
        assert!(g.effect.mem_ops.contains(&MemOp::Read {
            base: Reg::Sp,
            disp: 8,
            width: 8,
            dst: Some(Reg::Lr),
        }));

        // mv a0, a1 (addi a0, a1, 0) ; ret -> register move (a0=x10, a1=x11).
        let g = lift_single(
            TargetArch::RiscV64,
            &[0x13, 0x85, 0x05, 0x00, 0x67, 0x80, 0x00, 0x00],
        );
        assert_eq!(g.effect.reg_moves, vec![(Reg::X(10), Reg::X(11))]);
        assert!(g.effect.reads.contains(&Reg::X(11)));

        // li a0, 0 (addi a0, zero, 0) ; ret -> x0/zero reads as constant 0.
        let g = lift_single(
            TargetArch::RiscV64,
            &[0x13, 0x05, 0x00, 0x00, 0x67, 0x80, 0x00, 0x00],
        );
        assert_eq!(g.effect.const_writes.get(&Reg::X(10)), Some(&0));

        // Terminal classification: jr rN (indirect jmp to ABI-named a0=x10), ecall.
        let g = lift_single(TargetArch::RiscV64, &[0x67, 0x00, 0x05, 0x00]);
        assert_eq!(g.effect.terminal, TerminalKind::IndirectJmp(Reg::X(10)));
        let g = lift_single(TargetArch::RiscV64, &[0x73, 0x00, 0x00, 0x00]);
        assert_eq!(g.effect.terminal, TerminalKind::Ecall);
    }

    #[test]
    fn test_x64_pop_mov_xchg_and_sp_delta() {
        // pop rdi ; pop rsi ; ret
        let pop2 = lift_single(TargetArch::X64, &[0x5f, 0x5e, 0xc3]);
        assert_eq!(pop2.effect.popped, vec![(Reg::Rdi, 0), (Reg::Rsi, 8)]);
        assert_eq!(pop2.effect.sp_delta, 16);
        assert_eq!(pop2.effect.clobbers, BTreeSet::from([Reg::Rdi, Reg::Rsi]));
        assert!(pop2.effect.reads.is_empty());
        assert!(!pop2.effect.clobbers_flags);
        assert_eq!(pop2.effect.terminal, TerminalKind::Ret { imm_bytes: 0 });

        // mov rdi, rsi ; add rsp, 0x10 ; pop rbx ; ret
        // 48 89 f7 | 48 83 c4 10 | 5b | c3
        let mov_add_pop = lift_single(
            TargetArch::X64,
            &[0x48, 0x89, 0xf7, 0x48, 0x83, 0xc4, 0x10, 0x5b, 0xc3],
        );
        assert_eq!(mov_add_pop.effect.reg_moves, vec![(Reg::Rdi, Reg::Rsi)]);
        assert_eq!(mov_add_pop.effect.popped, vec![(Reg::Rbx, 16)]);
        assert_eq!(mov_add_pop.effect.sp_delta, 24);
        assert!(mov_add_pop.effect.reads.contains(&Reg::Rsi));
        assert!(mov_add_pop.effect.clobbers_flags);

        // xchg rax, rbx ; ret (48 93 c3)
        let xchg = lift_single(TargetArch::X64, &[0x48, 0x93, 0xc3]);
        assert_eq!(
            xchg.effect.reg_moves,
            vec![(Reg::Rax, Reg::Rbx), (Reg::Rbx, Reg::Rax)]
        );
        assert_eq!(xchg.effect.reads, BTreeSet::from([Reg::Rax, Reg::Rbx]));
        assert_eq!(xchg.effect.clobbers, BTreeSet::from([Reg::Rax, Reg::Rbx]));
        assert!(!xchg.effect.clobbers_flags);
    }

    #[test]
    fn test_x64_subregister_zero_extension_vs_partial_clobber() {
        // xor eax, eax ; ret (31 c0 c3) -> zero-extends into full 64-bit Rax cleanly, no Rax read!
        let xor32 = lift_single(TargetArch::X64, &[0x31, 0xc0, 0xc3]);
        assert_eq!(xor32.effect.const_writes.get(&Reg::Rax), Some(&0));
        assert!(xor32.effect.clobbers.contains(&Reg::Rax));
        assert!(!xor32.effect.reads.contains(&Reg::Rax));
        assert!(xor32.effect.clobbers_flags);

        // mov eax, 0x1337 ; ret (b8 37 13 00 00 c3) -> full Rax = 0x1337
        let mov32 = lift_single(TargetArch::X64, &[0xb8, 0x37, 0x13, 0x00, 0x00, 0xc3]);
        assert_eq!(mov32.effect.const_writes.get(&Reg::Rax), Some(&0x1337));
        assert!(mov32.effect.clobbers.contains(&Reg::Rax));
        assert!(!mov32.effect.reads.contains(&Reg::Rax));

        // mov al, 1 ; ret (b0 01 c3) -> partial 8-bit overwrite: clobbers + reads Rax, NO const_writes!
        let mov8 = lift_single(TargetArch::X64, &[0xb0, 0x01, 0xc3]);
        assert!(mov8.effect.const_writes.is_empty());
        assert!(mov8.effect.clobbers.contains(&Reg::Rax));
        assert!(mov8.effect.reads.contains(&Reg::Rax));

        // add ax, 1 ; ret (66 83 c0 01 c3) -> 16-bit partial write: clobbers + reads Rax, NO clean overwrite!
        let add16 = lift_single(TargetArch::X64, &[0x66, 0x83, 0xc0, 0x01, 0xc3]);
        assert!(add16.effect.const_writes.is_empty());
        assert!(add16.effect.clobbers.contains(&Reg::Rax));
        assert!(add16.effect.reads.contains(&Reg::Rax));
        assert!(add16.effect.clobbers_flags);
    }

    #[test]
    fn test_x86_and_x64_ret_imm16_and_stack_pivots_and_mem_ops() {
        // 32-bit x86: pop eax ; ret 8 (58 c2 08 00)
        let pop_ret8 = lift_single(TargetArch::X86, &[0x58, 0xc2, 0x08, 0x00]);
        assert_eq!(pop_ret8.effect.popped, vec![(Reg::Rax, 0)]);
        assert_eq!(pop_ret8.effect.sp_delta, 12); // +4 from pop eax, +8 from ret 8
        assert_eq!(pop_ret8.effect.terminal, TerminalKind::Ret { imm_bytes: 8 });

        // x64 leave ; ret (c9 c3) -> mov rsp, rbp ; pop rbp ; ret
        let leave_ret = lift_single(TargetArch::X64, &[0xc9, 0xc3]);
        assert_eq!(leave_ret.effect.sp_pivot, Some((Reg::Rbp, 8)));
        assert!(leave_ret.effect.reads.contains(&Reg::Rbp));
        assert!(leave_ret.effect.clobbers.contains(&Reg::Rbp));
        assert!(leave_ret.effect.clobbers.contains(&Reg::Rsp));

        // x64 xchg rsp, rax ; ret (48 94 c3)
        let xchg_pivot = lift_single(TargetArch::X64, &[0x48, 0x94, 0xc3]);
        assert_eq!(xchg_pivot.effect.sp_pivot, Some((Reg::Rax, 0)));

        // x64 mov rsp, rbx ; ret (48 89 dc c3)
        let mov_pivot = lift_single(TargetArch::X64, &[0x48, 0x89, 0xdc, 0xc3]);
        assert_eq!(mov_pivot.effect.sp_pivot, Some((Reg::Rbx, 0)));

        // x64 add rsp, rax ; ret (48 01 c4 c3)
        let add_pivot = lift_single(TargetArch::X64, &[0x48, 0x01, 0xc4, 0xc3]);
        assert_eq!(add_pivot.effect.sp_pivot, Some((Reg::Rax, 0)));
        assert!(add_pivot.effect.reads.contains(&Reg::Rsp));

        // x64 sub rsp, 0x20 ; add rsp, 0x10 ; push rax ; ret -> sp_delta = -32 + 16 - 8 = -24
        let sub_add_push = lift_single(
            TargetArch::X64,
            &[0x48, 0x83, 0xec, 0x20, 0x48, 0x83, 0xc4, 0x10, 0x50, 0xc3],
        );
        assert_eq!(sub_add_push.effect.sp_delta, -24);

        // Reject intermediate jumps/traps/privileged ops in semantic extraction
        let dirty = analyze_bytes_semantic(
            &[
                0xeb, 0x02, 0x58, 0xc3, 0x0f, 0x0b, 0x5b, 0xc3, 0xf4, 0x59, 0xc3,
            ],
            0x401000,
            TargetArch::X64,
            false,
            &ExtractionConfig::default().with_dedup(false),
        )
        .expect("semantic extraction with bad prefixes");
        assert!(dirty.iter().all(|g| !g
            .instructions
            .iter()
            .any(|i| i.starts_with("jmp") || i == "ud2" || i == "hlt")));

        // x64 mov qword ptr [rdi + 8], rax ; ret (48 89 47 08 c3)
        let mem_write = lift_single(TargetArch::X64, &[0x48, 0x89, 0x47, 0x08, 0xc3]);
        assert_eq!(
            mem_write.effect.mem_ops,
            vec![MemOp::Write {
                base: Reg::Rdi,
                disp: 8,
                width: 8,
                src: Some(Reg::Rax),
            }]
        );

        // x64 mov rax, qword ptr [rbx + 0x10] ; ret (48 8b 43 10 c3)
        let mem_read = lift_single(TargetArch::X64, &[0x48, 0x8b, 0x43, 0x10, 0xc3]);
        assert_eq!(
            mem_read.effect.mem_ops,
            vec![MemOp::Read {
                base: Reg::Rbx,
                disp: 0x10,
                width: 8,
                dst: Some(Reg::Rax),
            }]
        );
    }

    #[test]
    fn test_pareto_deduplication_preserves_bad_byte_alternatives() {
        // Construct two zero-RAX classes:
        // 1) 0x40100a: xor eax, eax ; ret (cost = 24, contains 0x0a!)
        // 2) 0x401122: xor rax, rax ; ret (cost = 25, clean of 0x0a/0x20!)
        // 3) 0x401130: sub eax, eax ; ret (exact same bytes/cost = 24, clean address, subset or different non-bad byte? Notice if 0x401122 is clean and higher cost vs 0x40100a lower cost, NEITHER dominates!)
        let base_effect = lift_single(TargetArch::X64, &[0x31, 0xc0, 0xc3]).effect;

        let g_newline = GadgetSummary {
            address: 0x40100a,
            bytes: vec![0x31, 0xc0, 0xc3],
            instructions: vec!["xor eax, eax".to_string(), "ret".to_string()],
            effect: base_effect.clone(),
            cost: 24,
        };
        let g_clean_higher_cost = GadgetSummary {
            address: 0x401122,
            bytes: vec![0x48, 0x31, 0xc0, 0xc3],
            instructions: vec!["xor rax, rax".to_string(), "ret".to_string()],
            effect: base_effect.clone(),
            cost: 25,
        };
        let g_same_bytes_duplicate_cost = GadgetSummary {
            address: 0x40100a,
            bytes: vec![0x48, 0x29, 0xc0, 0xc3], // same address 0x40100a, higher cost -> MUST be dominated!
            instructions: vec!["sub rax, rax".to_string(), "ret".to_string()],
            effect: base_effect,
            cost: 25,
        };

        let deduped = deduplicate_pareto(
            vec![
                g_clean_higher_cost.clone(),
                g_same_bytes_duplicate_cost,
                g_newline.clone(),
            ],
            8,
        );

        let addrs: Vec<u64> = deduped.iter().map(|g| g.address).collect();
        // Lowest-cost 0x40100a kept, bad-byte-free 0x401122 preserved, dominated 0x40100a@25 dropped!
        assert_eq!(addrs, vec![0x40100a, 0x401122]);
    }

    #[test]
    fn test_push_pop_const_folding_lea_and_subregister_const_composition() {
        // push rbx ; pop rax ; ret -> 53 58 c3 => Rax <- Rbx, sp_delta = 0
        let push_pop_reg = lift_single(TargetArch::X64, &[0x53, 0x58, 0xc3]);
        assert_eq!(push_pop_reg.effect.reg_moves, vec![(Reg::Rax, Reg::Rbx)]);
        assert!(push_pop_reg.effect.popped.is_empty());
        assert_eq!(push_pop_reg.effect.sp_delta, 0);
        assert!(push_pop_reg.effect.reads.contains(&Reg::Rbx));

        // push 0x3b ; pop rax ; ret -> 6a 3b 58 c3 => const Rax = 0x3b, sp_delta = 0
        let push_pop_imm = lift_single(TargetArch::X64, &[0x6a, 0x3b, 0x58, 0xc3]);
        assert_eq!(push_pop_imm.effect.const_writes.get(&Reg::Rax), Some(&0x3b));
        assert_eq!(push_pop_imm.effect.sp_delta, 0);

        // xor eax, eax ; mov al, 0x3b ; ret -> 31 c0 b0 3b c3 => const Rax = 0x3b, no Rax read!
        let xor_al = lift_single(TargetArch::X64, &[0x31, 0xc0, 0xb0, 0x3b, 0xc3]);
        assert_eq!(xor_al.effect.const_writes.get(&Reg::Rax), Some(&0x3b));
        assert!(!xor_al.effect.reads.contains(&Reg::Rax));

        // or rax, -1 ; ret -> 48 83 c8 ff c3 => const Rax = u64::MAX, no Rax read
        let or_neg1 = lift_single(TargetArch::X64, &[0x48, 0x83, 0xc8, 0xff, 0xc3]);
        assert_eq!(or_neg1.effect.const_writes.get(&Reg::Rax), Some(&u64::MAX));
        assert!(!or_neg1.effect.reads.contains(&Reg::Rax));

        // lea rdi, [rsi] ; ret -> 48 8d 3e c3 => reg_moves [(Rdi, Rsi)]
        let lea_mov = lift_single(TargetArch::X64, &[0x48, 0x8d, 0x3e, 0xc3]);
        assert_eq!(lea_mov.effect.reg_moves, vec![(Reg::Rdi, Reg::Rsi)]);
        assert!(!lea_mov.effect.clobbers_flags);

        // lea rsp, [rsp + 0x18] ; ret -> 48 8d 64 24 18 c3 => sp_delta = 24, !clobbers_flags
        let lea_sp = lift_single(TargetArch::X64, &[0x48, 0x8d, 0x64, 0x24, 0x18, 0xc3]);
        assert_eq!(lea_sp.effect.sp_delta, 24);
        assert_eq!(lea_sp.effect.sp_pivot, None);
        assert!(!lea_sp.effect.clobbers_flags);

        // lea rsp, [rax + 0x10] ; ret -> 48 8d 60 10 c3 => sp_pivot = Some((Rax, 16))
        let lea_pivot = lift_single(TargetArch::X64, &[0x48, 0x8d, 0x60, 0x10, 0xc3]);
        assert_eq!(lea_pivot.effect.sp_pivot, Some((Reg::Rax, 16)));

        // sub rsp, rax ; ret -> 48 29 c4 c3 => must NOT claim positive sp_pivot!
        let sub_rsp_rax = lift_single(TargetArch::X64, &[0x48, 0x29, 0xc4, 0xc3]);
        assert_eq!(sub_rsp_rax.effect.sp_pivot, None);
        assert!(sub_rsp_rax.effect.clobbers.contains(&Reg::Rsp));
    }

    #[test]
    fn test_x86_32bit_and_jop_rex_terminators_and_forbidden_ctrl_regs() {
        // x86 leave ; ret (c9 c3) -> sp_pivot = Some((Rbp, 4))
        let x86_leave = lift_single(TargetArch::X86, &[0xc9, 0xc3]);
        assert_eq!(x86_leave.effect.sp_pivot, Some((Reg::Rbp, 4)));

        // x64 pop rdi ; jmp r8 (5f 41 ff e0)
        let jmp_r8 = lift_single(TargetArch::X64, &[0x5f, 0x41, 0xff, 0xe0]);
        assert_eq!(jmp_r8.effect.popped, vec![(Reg::Rdi, 0)]);
        assert_eq!(jmp_r8.effect.terminal, TerminalKind::IndirectJmp(Reg::R8));
        assert!(jmp_r8.effect.reads.contains(&Reg::R8));

        // x64 pop rsi ; call rbx (5e ff d3)
        let call_rbx = lift_single(TargetArch::X64, &[0x5e, 0xff, 0xd3]);
        assert_eq!(call_rbx.effect.popped, vec![(Reg::Rsi, 0)]);
        assert_eq!(
            call_rbx.effect.terminal,
            TerminalKind::IndirectCall(Reg::Rbx)
        );
        assert_eq!(call_rbx.effect.sp_delta, 0); // +8 pop rsi, -8 call push

        // Reject mov rax, cr0 ; ret (0f 20 c0 c3), loop ; pop rax ; ret (e2 00 58 c3), syscall ; pop rbx ; ret (0f 05 5b c3)
        let bad = analyze_bytes_semantic(
            &[
                0x0f, 0x20, 0xc0, 0xc3, 0xe2, 0x00, 0x58, 0xc3, 0x0f, 0x05, 0x5b, 0xc3,
            ],
            0x401000,
            TargetArch::X64,
            false,
            &ExtractionConfig::default().with_dedup(false),
        )
        .expect("extraction succeeds");
        assert!(bad.iter().all(|g| {
            let prefix = &g.instructions[..g.instructions.len().saturating_sub(1)];
            !g.instructions
                .iter()
                .any(|i| i.contains("cr0") || i.starts_with("loop"))
                && !prefix.iter().any(|i| i == "syscall")
        }));
    }

    #[test]
    fn gadget_starts_with_anchors_the_match_at_the_first_instruction() {
        let pop_rdi_ret = vec!["pop rdi".to_string(), "ret".to_string()];
        let mov_then_pop_rdi_ret = vec![
            "mov rax, rbx".to_string(),
            "pop rdi".to_string(),
            "ret".to_string(),
        ];

        // The pattern that names the whole gadget is a prefix, so the returned
        // address (the gadget's first instruction) is exactly what was asked for.
        assert!(gadget_starts_with(&pop_rdi_ret, "pop rdi; ret"));

        // A gadget that only contains the sequence after an earlier instruction
        // must NOT match: its address points at `mov rax, rbx`, not at `pop rdi`.
        assert!(!gadget_starts_with(
            &mov_then_pop_rdi_ret,
            "pop rdi; ret"
        ));

        // A suffix of the joined text is not an anchored match either.
        assert!(!gadget_starts_with(&pop_rdi_ret, "rdi; ret"));

        // Matching is case-insensitive, like the facade and the DSL.
        assert!(gadget_starts_with(&pop_rdi_ret, "POP RDI; RET"));

        // A shorter pattern still anchors at the first instruction: `pop rdi`
        // names the first instruction of `pop rdi; ret`.
        assert!(gadget_starts_with(&pop_rdi_ret, "pop rdi"));

        // An empty pattern is a prefix of everything, so a search with no needle
        // keeps returning the full gadget set.
        assert!(gadget_starts_with(&mov_then_pop_rdi_ret, ""));
    }
}
