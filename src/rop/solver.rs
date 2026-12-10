//! M3a - Constraint-aware graph solver core for direct ROP chain synthesis.
//!
//! The planner searches a graph whose nodes are abstract machine states
//! (which registers hold which interesting values, plus the stack cursor) and
//! whose edges are single gadgets from the M2b semantic extractor. Every edge
//! expansion applies the caller's byte, length, preservation and alignment
//! constraints before the edge is admitted, so no constraint is repaired after
//! the fact: a chain that the search returns already satisfies all of them.
//!
//! # Stack layout model
//!
//! The payload is a linear buffer written at a known stack address. A state
//! carries two byte offsets into that buffer:
//!
//! * `addr_pos` - the offset at which the next gadget address is written. This
//!   is exactly the position the previous gadget's `ret` popped its return
//!   address from.
//! * `sp` - the value of the stack pointer while the next gadget executes,
//!   i.e. `addr_pos + pointer_size + pending_ret_imm`. `Effect::popped`
//!   offsets are relative to this value.
//!
//! Placing gadget `g` at `addr_pos` with the stack pointer at `sp` consumes
//! the half-open region `[addr_pos, next_addr_pos)` where
//! `next_addr_pos = sp + (sp_delta - ret_imm)` and the following state has
//! `sp' = next_addr_pos + pointer_size + ret_imm`. Slots inside the region
//! that are neither the address slot nor a popped operand slot are filled with
//! [`ChainConstraints::pad_word`]. This reproduces `add rsp, N` skids,
//! `ret imm16` skids and popped clobber slots without special cases, and
//! rejects gadgets whose net stack movement is negative (they cannot appear in
//! a linear payload).
//!
//! # Optimality and determinism
//!
//! Search is A* over the cost `total payload bytes`, with the tie-break order
//! `payload bytes`, `gadget count`, `goal-relevant clobber count`, then the
//! lexicographic sequence of gadget addresses. All containers are ordered
//! (`BTreeMap`/`BTreeSet`) and the frontier carries a monotone sequence number,
//! so the same inputs always produce byte-identical output.

use crate::rop::arch::TargetArch;
use crate::rop::error::{Reg as DiagnosticReg, RopError, SolverStrategy};
use crate::rop::semantics::{Effect, GadgetSummary, MemOp, Reg, TerminalKind};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

/// Upper bound on frontier expansions before the search reports exhaustion.
const MAX_EXPANSIONS: usize = 400_000;

/// Upper bound on stack-slot value combinations tried for one gadget edge.
const MAX_SLOT_COMBOS: usize = 64;

/// Constraints that govern ROP chain synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainConstraints {
    /// Forbidden byte values in the final payload (e.g., null bytes, newlines).
    pub bad_bytes: BTreeSet<u8>,
    /// When true, restricts payload bytes to alphanumeric ASCII range [a-zA-Z0-9].
    pub alphanumeric_only: bool,
    /// Maximum total byte count of the synthesized chain.
    pub max_bytes: Option<usize>,
    /// Registers that must not be clobbered by the synthesized chain.
    pub preserve_regs: BTreeSet<Reg>,
    /// Required stack alignment (e.g., 16 for x86_64 ABI). `0` disables the check.
    pub stack_alignment: u8,
    /// Padding word to use when inserting padding entries.
    pub pad_word: u64,
}

impl Default for ChainConstraints {
    fn default() -> Self {
        Self {
            bad_bytes: BTreeSet::new(),
            alphanumeric_only: false,
            max_bytes: None,
            preserve_regs: BTreeSet::new(),
            stack_alignment: 16,
            pad_word: 0x4141_4141_4141_4141,
        }
    }
}

impl ChainConstraints {
    /// Whether a single payload byte is acceptable.
    pub fn byte_ok(&self, byte: u8) -> bool {
        if self.bad_bytes.contains(&byte) {
            return false;
        }
        if self.alphanumeric_only && !is_alphanumeric(byte) {
            return false;
        }
        true
    }

    /// First unacceptable byte of `word` once serialized to `ptr` bytes, if any.
    pub fn bad_byte_in(&self, word: u64, ptr: usize) -> Option<u8> {
        serialize_word(word, ptr, false)
            .into_iter()
            .find(|&b| !self.byte_ok(b))
    }

    /// Whether `word` can appear in the payload at width `ptr`.
    pub fn word_ok(&self, word: u64, ptr: usize) -> bool {
        self.bad_byte_in(word, ptr).is_none()
    }

    /// First unacceptable byte of `bytes` as they would be written, if any.
    ///
    /// Used for payload regions that are not a single encoded word, such as a
    /// serialized signal frame.
    pub fn bad_byte_in_slice(&self, bytes: &[u8]) -> Option<(usize, u8)> {
        bytes
            .iter()
            .copied()
            .enumerate()
            .find(|(_, b)| !self.byte_ok(*b))
    }

    /// Registers whose preservation cannot be respected by a linear ROP chain
    /// because moving the stack pointer is the whole point of the technique.
    pub(crate) fn is_preservable(&self, reg: Reg) -> bool {
        !matches!(reg, Reg::Rsp | Reg::Sp)
    }
}

/// Synthesis goals for ROP chain construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SynthesisGoal {
    /// Establish every `(register, value)` pair simultaneously by the end of the chain.
    SetRegisters(BTreeMap<Reg, u64>),
    /// Transfer control to `target` with `args` placed in the architecture's
    /// argument registers (or on the stack for the `cdecl` families).
    Call { target: u64, args: Vec<u64> },
    /// Load `number` into the syscall-number register, `args` into the syscall
    /// argument registers, then execute a syscall instruction.
    Syscall { number: u64, args: Vec<u64> },
    /// Store `data` at `addr` using available `mov [reg + disp], reg` gadgets.
    WriteMem { addr: u64, data: Vec<u8> },
    /// Move the stack pointer to `new_sp` using a pivot gadget and stop there.
    StackPivot { new_sp: u64 },
    /// Linux x86-64 sigreturn-oriented one-shot: load `rax` with the
    /// `rt_sigreturn` number, execute a syscall, then lay down the signal frame
    /// that resumes execution with `rdi = binsh_addr`, `rsi = 0`, `rdx = 0` and
    /// `rax = 59` so the resumed `syscall` performs `execve("/bin/sh", 0, 0)`.
    SropExecve { binsh_addr: u64 },
}

/// Argument registers of `arch` for a call with `n` arguments.
///
/// This is the ABI table the planner and every call-oriented strategy share: it
/// is what makes a chain ABI-conformant instead of relying on one machine's
/// calling convention. `x86` returns an empty table because its `cdecl`
/// convention passes every argument on the stack; callers put those words after
/// the dispatched callee address.
///
/// The failure is tagged [`SolverStrategy::DirectRop`] because the limit belongs
/// to the ABI, not to any one synthesis strategy: every strategy that places
/// arguments is bound by it.
pub fn arg_registers(arch: TargetArch, n: usize) -> Result<Vec<Reg>, RopError> {
    // `cdecl` has no register arguments and therefore no register limit: every
    // argument is a stack word after the callee address.
    let table: &[Reg] = match arch {
        TargetArch::X86 => return Ok(Vec::new()),
        TargetArch::X64 => &[Reg::Rdi, Reg::Rsi, Reg::Rdx, Reg::Rcx, Reg::R8, Reg::R9],
        TargetArch::Arm | TargetArch::ArmThumb => &[Reg::X(0), Reg::X(1), Reg::X(2), Reg::X(3)],
        TargetArch::AArch64 => &[
            Reg::X(0),
            Reg::X(1),
            Reg::X(2),
            Reg::X(3),
            Reg::X(4),
            Reg::X(5),
            Reg::X(6),
            Reg::X(7),
        ],
        TargetArch::RiscV64 => &[
            Reg::X(10),
            Reg::X(11),
            Reg::X(12),
            Reg::X(13),
            Reg::X(14),
            Reg::X(15),
            Reg::X(16),
            Reg::X(17),
        ],
    };
    if n > table.len() {
        return Err(RopError::StrategyUnavailable {
            strategy: SolverStrategy::DirectRop,
            reason: format!(
                "{} accepts at most {} register arguments, goal requests {}",
                arch,
                table.len(),
                n
            ),
        });
    }
    Ok(table.iter().take(n).copied().collect())
}

/// Syscall-number register and argument registers of `arch` for `n` arguments.
///
/// `x86` is the `int 0x80` convention, which takes its arguments in different
/// registers from the x86-64 `syscall` instruction.
pub fn syscall_registers(arch: TargetArch, n: usize) -> Result<(Reg, Vec<Reg>), RopError> {
    let (nr, table): (Reg, &[Reg]) = match arch {
        TargetArch::X64 => (
            Reg::Rax,
            &[Reg::Rdi, Reg::Rsi, Reg::Rdx, Reg::R10, Reg::R8, Reg::R9],
        ),
        TargetArch::X86 => (
            Reg::Rax,
            &[Reg::Rbx, Reg::Rcx, Reg::Rdx, Reg::Rsi, Reg::Rdi, Reg::Rbp],
        ),
        TargetArch::Arm | TargetArch::ArmThumb => (
            Reg::X(7),
            &[
                Reg::X(0),
                Reg::X(1),
                Reg::X(2),
                Reg::X(3),
                Reg::X(4),
                Reg::X(5),
            ],
        ),
        TargetArch::AArch64 => (
            Reg::X(8),
            &[
                Reg::X(0),
                Reg::X(1),
                Reg::X(2),
                Reg::X(3),
                Reg::X(4),
                Reg::X(5),
            ],
        ),
        TargetArch::RiscV64 => (
            Reg::X(17),
            &[
                Reg::X(10),
                Reg::X(11),
                Reg::X(12),
                Reg::X(13),
                Reg::X(14),
                Reg::X(15),
            ],
        ),
    };
    if n > table.len() {
        return Err(RopError::StrategyUnavailable {
            strategy: SolverStrategy::DirectRop,
            reason: format!(
                "{} syscalls accept at most {} register arguments, goal requests {}",
                arch,
                table.len(),
                n
            ),
        });
    }
    Ok((nr, table.iter().take(n).copied().collect()))
}

/// One element of a synthesized chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainEntry {
    /// A gadget dispatch: serialized as the gadget's virtual address, not as
    /// the gadget's machine-code bytes.
    ///
    /// Boxed because a summary carries two vectors plus an [`Effect`], which
    /// would otherwise size every entry - and every entry cloned on every
    /// search expansion - at the largest variant instead of at a pointer.
    Gadget(Box<GadgetSummary>),
    /// A data word: an immediate value or a target address.
    Word(u64),
    /// A filler word carrying [`ChainConstraints::pad_word`].
    Pad,
}

/// A synthesized ROP chain and its serialized payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RopChainPlan {
    /// Target architecture, which fixes the pointer width used for encoding.
    pub arch: TargetArch,
    /// Whether data and address words are serialized big-endian.
    pub big_endian: bool,
    /// Padding word used for [`ChainEntry::Pad`] entries.
    pub pad_word: u64,
    /// Chain contents in payload order.
    pub entries: Vec<ChainEntry>,
    /// Serialized payload (little-endian words of [`TargetArch::pointer_size`]).
    pub bytes: Vec<u8>,
    /// Gadgets referenced by [`ChainEntry::Gadget`], in payload order.
    pub gadgets: Vec<GadgetSummary>,
    /// Registers the chain clobbers that the goal also cares about.
    pub clobbered: BTreeSet<Reg>,
    /// Bytes of stack consumed by the gadget region, before trailing words.
    pub stack_consumed: usize,
    /// Stack-pointer offset for the current stack pointer that a pivot goal
    /// leaves the target at, when the goal is [`SynthesisGoal::StackPivot`].
    pub pivot_target: Option<u64>,
    /// Byte offset of each emitted signal-frame field inside [`Self::bytes`].
    pub srop_frame_offsets: BTreeMap<String, usize>,
}

impl Default for RopChainPlan {
    fn default() -> Self {
        Self::new(TargetArch::X64, false, 0)
    }
}

impl RopChainPlan {
    /// Creates an empty plan for `arch`.
    pub fn new(arch: TargetArch, big_endian: bool, pad_word: u64) -> Self {
        Self {
            arch,
            big_endian,
            pad_word,
            entries: Vec::new(),
            bytes: Vec::new(),
            gadgets: Vec::new(),
            clobbered: BTreeSet::new(),
            stack_consumed: 0,
            pivot_target: None,
            srop_frame_offsets: BTreeMap::new(),
        }
    }

    /// Appends a gadget dispatch word and records the gadget.
    ///
    /// The emitted bytes are the gadget's pointer-encoded virtual address: a
    /// ROP payload contains addresses to return *into*, never the gadget's own
    /// instruction encoding.
    pub fn add_gadget(&mut self, gadget: GadgetSummary) {
        let addr = gadget.address;
        self.gadgets.push(gadget.clone());
        self.entries.push(ChainEntry::Gadget(Box::new(gadget)));
        self.push_word(addr);
    }

    /// Appends a data word (immediate value or target address).
    pub fn add_word(&mut self, word: u64) {
        self.entries.push(ChainEntry::Word(word));
        self.push_word(word);
    }

    /// Appends one [`ChainConstraints::pad_word`] filler word.
    pub fn add_pad(&mut self) {
        let pad = self.pad_word;
        self.entries.push(ChainEntry::Pad);
        self.push_word(pad);
    }

    /// Total byte length of the serialized payload.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the plan emits nothing.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Number of gadget dispatches in the chain.
    pub fn gadget_count(&self) -> usize {
        self.gadgets.len()
    }

    /// Gadget addresses in payload order.
    pub fn gadget_addresses(&self) -> Vec<u64> {
        self.gadgets.iter().map(|g| g.address).collect()
    }

    /// Byte offset of a named signal-frame field, when this plan carries one.
    pub fn srop_frame_offset(&self, field: &str) -> Option<usize> {
        self.srop_frame_offsets.get(field).copied()
    }

    fn push_word(&mut self, word: u64) {
        let ptr = self.arch.pointer_size();
        self.bytes
            .extend_from_slice(&serialize_word(word, ptr, self.big_endian));
    }
}

/// A* / Dijkstra graph planner over [`GadgetSummary`] effects.
pub struct ConstraintAwarePlanner {
    arch: TargetArch,
    gadgets: Vec<GadgetSummary>,
    constraints: ChainConstraints,
    goal: SynthesisGoal,
    big_endian: bool,
}

impl ConstraintAwarePlanner {
    /// Creates a new constraint-aware planner for the given architecture, gadgets, and constraints.
    pub fn new(
        arch: TargetArch,
        gadgets: Vec<GadgetSummary>,
        constraints: ChainConstraints,
        goal: SynthesisGoal,
    ) -> Self {
        Self {
            arch,
            gadgets,
            constraints,
            goal,
            big_endian: false,
        }
    }

    /// Selects big-endian word serialization (default is little-endian).
    pub fn with_big_endian(mut self, big_endian: bool) -> Self {
        self.big_endian = big_endian;
        self
    }

    /// Synthesizes the shortest constraint-satisfying chain for the goal.
    ///
    /// Failures are always structured [`RopError`] diagnostics: no opaque
    /// `None` and no free-form failure strings.
    pub fn plan(&self) -> Result<RopChainPlan, RopError> {
        match &self.goal {
            SynthesisGoal::WriteMem { addr, data } => self.plan_write_mem(*addr, data),
            SynthesisGoal::StackPivot { new_sp } => {
                let plan = self.best_pivot(*new_sp)?;
                self.check_length(&plan)?;
                Ok(plan)
            }
            other => {
                let objective = self.objective_for(other)?;
                let mut plan = self.search_best(&objective)?;
                match other {
                    SynthesisGoal::Call { target, args } => {
                        self.append_call_dispatch(&mut plan, *target, args)?;
                    }
                    SynthesisGoal::SropExecve { binsh_addr } => {
                        let rip = plan
                            .gadgets
                            .iter()
                            .rev()
                            .find(|g| is_syscall_like(&g.effect.terminal))
                            .map(|g| g.address);
                        let rip = rip.ok_or_else(|| RopError::StrategyUnavailable {
                            strategy: SolverStrategy::DirectRop,
                            reason: "accepted chain carries no syscall gadget for the frame rip"
                                .to_string(),
                        })?;
                        self.append_srop_frame(&mut plan, *binsh_addr, rip);
                    }
                    _ => {}
                }
                self.check_length(&plan)?;
                Ok(plan)
            }
        }
    }

    // ---------------------------------------------------------------- goals

    /// Number of words an accepted chain must add for goal dispatch, and the
    /// stack-pointer residue the ABI expects at the dispatched entry point.
    fn objective_for(&self, goal: &SynthesisGoal) -> Result<Objective, RopError> {
        let ptr = self.arch.pointer_size();
        match goal {
            SynthesisGoal::SetRegisters(map) => Ok(Objective {
                need: map.clone(),
                terminal: TerminalSelection::Any,
                rsp_expectation: None,
            }),
            SynthesisGoal::Call { target, args } => {
                if !self.constraints.word_ok(*target, ptr) {
                    let byte = self.constraints.bad_byte_in(*target, ptr).unwrap_or(0);
                    return Err(RopError::BadByteConflict {
                        context: "call target address".to_string(),
                        byte,
                    });
                }
                let regs = self.arg_regs(args.len())?;
                let mut need = BTreeMap::new();
                for (reg, value) in regs.iter().zip(args.iter()) {
                    need.insert(*reg, *value);
                }
                Ok(Objective {
                    need,
                    terminal: TerminalSelection::Any,
                    rsp_expectation: Some(self.rsp_expectation()),
                })
            }
            SynthesisGoal::Syscall { number, args } => {
                let (nr_reg, regs) = self.syscall_abi(args.len())?;
                let mut need = BTreeMap::new();
                need.insert(nr_reg, *number);
                for (reg, value) in regs.iter().zip(args.iter()) {
                    need.insert(*reg, *value);
                }
                Ok(Objective {
                    need,
                    terminal: TerminalSelection::SyscallLike,
                    rsp_expectation: None,
                })
            }
            SynthesisGoal::StackPivot { .. } => Err(RopError::StrategyUnavailable {
                strategy: SolverStrategy::DirectRop,
                reason: "stack pivot synthesis is searched over pivot gadgets directly".to_string(),
            }),
            SynthesisGoal::WriteMem { .. } => Err(RopError::StrategyUnavailable {
                strategy: SolverStrategy::DirectRop,
                reason: "memory write synthesis is searched one store at a time".to_string(),
            }),
            SynthesisGoal::SropExecve { .. } => {
                if self.arch != TargetArch::X64 {
                    return Err(RopError::StrategyUnavailable {
                        strategy: SolverStrategy::DirectRop,
                        reason: format!(
                            "sigreturn frame layout is only modeled for x86_64, not {}",
                            self.arch
                        ),
                    });
                }
                let mut need = BTreeMap::new();
                need.insert(Reg::Rax, SIGRETURN_NR);
                Ok(Objective {
                    need,
                    terminal: TerminalSelection::SyscallLike,
                    rsp_expectation: None,
                })
            }
        }
    }

    /// Appends the trailing words that hand control to `target`.
    ///
    /// Dispatch is a plain return: the final payload slot holds the callee
    /// address, so the last gadget's `ret` jumps there. For the `cdecl`
    /// families the arguments follow the address slot on the stack.
    fn append_call_dispatch(
        &self,
        plan: &mut RopChainPlan,
        target: u64,
        args: &[u64],
    ) -> Result<(), RopError> {
        let ptr = self.arch.pointer_size();
        plan.stack_consumed = plan.bytes.len();
        plan.add_word(target);
        if self.arch == TargetArch::X86 {
            for arg in args {
                if !self.constraints.word_ok(*arg, ptr) {
                    let byte = self.constraints.bad_byte_in(*arg, ptr).unwrap_or(0);
                    return Err(RopError::BadByteConflict {
                        context: format!("stack argument 0x{:x}", arg),
                        byte,
                    });
                }
                plan.add_word(*arg);
            }
        }
        Ok(())
    }

    /// Appends the Linux x86-64 signal frame consumed by `rt_sigreturn`.
    ///
    /// The frame is written as the kernel reads it: the `ucontext_t` header,
    /// then the `sigcontext` registers, then the tail up to and including
    /// `sigmask`, so the block is exactly [`SROP_FRAME_BYTES`] long. Field names
    /// are recorded in [`RopChainPlan::srop_frame_offsets`] relative to the
    /// start of the frame, letting a caller patch any of them (most often
    /// `sp`, whose correct value depends on where the payload lands).
    fn append_srop_frame(&self, plan: &mut RopChainPlan, binsh_addr: u64, rip: u64) {
        plan.stack_consumed = plan.bytes.len();
        let pad = self.constraints.pad_word;
        let mut values: BTreeMap<usize, u64> = BTreeMap::new();
        // Header: a null uc_link and an inert alternate signal stack.
        values.insert(0, 0);
        values.insert(8, 0);
        values.insert(16, pad);
        values.insert(24, 0);
        values.insert(32, 0);
        // Callee-saved and scratch registers the restored program does not
        // read before setting them up itself.
        for offset in [40, 48, 56, 64, 72, 80, 88, 96, 128, 152] {
            values.insert(offset, pad);
        }
        values.insert(104, binsh_addr); // di = filename
        values.insert(112, 0); // si = argv
        values.insert(120, 0); // bp
        values.insert(136, 0); // dx = envp
        values.insert(144, EXECVE_NR); // ax
                                       // sp is deliberately left at the pad word: the planner does not know
                                       // where the payload lands, so callers patch it (see srop_frame_offset).
        values.insert(160, pad);
        values.insert(168, rip); // resumes on the syscall gadget
        values.insert(176, FIXED_EFLAGS);
        values.insert(184, CODE64_CS | (STACK64_SS << 16)); // csgsfs
        values.insert(192, 0); // err
        values.insert(200, 0); // trapno
        values.insert(208, 0); // oldmask
        values.insert(216, 0); // cr2
        values.insert(224, pad); // fpstate pointer word
        values.insert(232, 0); // __reserved
        values.insert(296, 0); // sigmask

        let words = SROP_FRAME_BYTES / self.arch.pointer_size();
        for index in 0..words {
            let offset = index * self.arch.pointer_size();
            let value = values.get(&offset).copied().unwrap_or(pad);
            plan.add_word(value);
        }
        for (name, offset) in SROP_FRAME_LAYOUT {
            plan.srop_frame_offsets
                .insert((*name).to_string(), plan.stack_consumed + *offset);
        }
    }

    // ------------------------------------------------------- memory writes

    /// Plans `WriteMem` as one store objective per chunk of `data`.
    fn plan_write_mem(&self, addr: u64, data: &[u8]) -> Result<RopChainPlan, RopError> {
        if data.is_empty() {
            return Err(RopError::StrategyUnavailable {
                strategy: SolverStrategy::DirectRop,
                reason: "memory write goal has no data to store".to_string(),
            });
        }
        let writers = self.store_writers();
        if writers.is_empty() {
            return Err(RopError::MissingRegisterTransfer {
                target: DiagnosticReg::new("memory"),
                available_sources: Vec::new(),
                eliminated_by_bad_bytes: 0,
            });
        }
        let width = writers.iter().filter_map(write_width_of).max().unwrap_or(8);
        let chunk = usize::from(width);

        let mut plan = RopChainPlan::new(self.arch, self.big_endian, self.constraints.pad_word);
        let mut start = 0usize;
        while start < data.len() {
            let mut raw = [0u8; 8];
            let end = (start + chunk).min(data.len());
            let len = end - start;
            raw[..len].copy_from_slice(&data[start..end]);
            let value = match chunk {
                1 => u64::from(raw[0]),
                2 => u16::from_le_bytes([raw[0], raw[1]]) as u64,
                4 => u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as u64,
                _ => u64::from_le_bytes(raw),
            };
            let slot_addr = addr.wrapping_add(start as u64);
            let best = self.best_store(&writers, width, slot_addr, value)?;
            for entry in best.entries {
                match entry {
                    ChainEntry::Gadget(g) => plan.add_gadget(*g),
                    ChainEntry::Word(w) => plan.add_word(w),
                    ChainEntry::Pad => plan.add_pad(),
                }
            }
            start = end;
        }
        plan.stack_consumed = plan.bytes.len();
        self.check_length(&plan)?;
        Ok(plan)
    }

    /// Cheapest chain that performs one `width`-byte store of `value` at `addr`.
    fn best_store(
        &self,
        writers: &[GadgetSummary],
        width: u8,
        addr: u64,
        value: u64,
    ) -> Result<RopChainPlan, RopError> {
        let mut best: Option<RopChainPlan> = None;
        let mut last_err: Option<RopError> = None;
        for g in writers {
            let Some((base, disp, src, gw)) = first_write_of(g) else {
                continue;
            };
            if gw != width || src == base {
                continue;
            }
            let mut need = BTreeMap::new();
            need.insert(base, addr.wrapping_sub(disp as u64));
            need.insert(src, value);
            let objective = Objective {
                need,
                terminal: TerminalSelection::Gadget(g.address),
                rsp_expectation: None,
            };
            match self.search_best(&objective) {
                Ok(plan) => {
                    let better = best
                        .as_ref()
                        .map(|b| plan_key(&plan) < plan_key(b))
                        .unwrap_or(true);
                    if better {
                        best = Some(plan);
                    }
                }
                Err(e) => {
                    if last_err.is_none() {
                        last_err = Some(e);
                    }
                }
            }
        }
        match best {
            Some(plan) => Ok(plan),
            None => Err(last_err.unwrap_or(RopError::MissingRegisterTransfer {
                target: DiagnosticReg::new("memory"),
                available_sources: Vec::new(),
                eliminated_by_bad_bytes: 0,
            })),
        }
    }

    fn store_writers(&self) -> Vec<GadgetSummary> {
        self.gadgets
            .iter()
            .filter(|g| first_write_of(g).is_some())
            .cloned()
            .collect()
    }

    // ------------------------------------------------------- stack pivots

    /// Cheapest chain that pivots the stack pointer to `new_sp`.
    fn best_pivot(&self, new_sp: u64) -> Result<RopChainPlan, RopError> {
        let mut best: Option<RopChainPlan> = None;
        let mut last_err: Option<RopError> = None;
        let mut saw_pivot = false;
        for g in &self.gadgets {
            let Some((pivot_reg, disp)) = g.effect.sp_pivot else {
                continue;
            };
            if !is_continuing(&g.effect.terminal) {
                continue;
            }
            saw_pivot = true;
            let mut need = BTreeMap::new();
            need.insert(pivot_reg, new_sp.wrapping_sub(disp as u64));
            let objective = Objective {
                need,
                terminal: TerminalSelection::Gadget(g.address),
                rsp_expectation: None,
            };
            match self.search_best(&objective) {
                Ok(mut plan) => {
                    plan.pivot_target = Some(new_sp);
                    let better = best
                        .as_ref()
                        .map(|b| plan_key(&plan) < plan_key(b))
                        .unwrap_or(true);
                    if better {
                        best = Some(plan);
                    }
                }
                Err(e) => {
                    if last_err.is_none() {
                        last_err = Some(e);
                    }
                }
            }
        }
        match best {
            Some(plan) => Ok(plan),
            None if !saw_pivot => Err(RopError::StrategyUnavailable {
                strategy: SolverStrategy::DirectRop,
                reason: "no stack pivot gadget available".to_string(),
            }),
            None => Err(last_err.unwrap_or(RopError::StrategyUnavailable {
                strategy: SolverStrategy::DirectRop,
                reason: "no pivot chain satisfies the constraints".to_string(),
            })),
        }
    }

    // ------------------------------------------------------------ searching

    /// Runs the graph search for `objective` and turns every failure into a
    /// structured diagnostic. This is the only entry to [`Search`]: goal routing
    /// happens in [`ConstraintAwarePlanner::plan`], so a goal that is searched
    /// over a gadget subset (a pivot) can call the searcher directly without
    /// re-entering its own selector.
    fn search_best(&self, objective: &Objective) -> Result<RopChainPlan, RopError> {
        let search = Search::new(self, objective);
        match search.run() {
            SearchOutcome::Found(plan) => Ok(plan),
            SearchOutcome::Unaligned(actual_mod) => Err(RopError::UnalignedStack {
                required: self.constraints.stack_alignment,
                actual_mod: alignment_residue(actual_mod, self.constraints.stack_alignment),
                missing_ret_gadget: !self.has_ret_slip(),
            }),
            SearchOutcome::Exhausted { unmet, unaligned } => {
                if let Some(actual_mod) = unaligned {
                    return Err(RopError::UnalignedStack {
                        required: self.constraints.stack_alignment,
                        actual_mod: alignment_residue(actual_mod, self.constraints.stack_alignment),
                        missing_ret_gadget: !self.has_ret_slip(),
                    });
                }
                Err(self.transfer_diagnostic(objective, &unmet))
            }
        }
    }

    /// Whether some gadget can be used purely to shift stack parity by one word.
    fn has_ret_slip(&self) -> bool {
        let ptr = self.arch.pointer_size();
        self.gadgets.iter().any(|g| {
            is_plain_ret(&g.effect.terminal)
                && g.effect.popped.is_empty()
                && g.effect.sp_delta == 0
                && self.constraints.word_ok(g.address, ptr)
                && !self.clobbers_preserved(&g.effect)
        })
    }

    /// Builds the structured `MissingRegisterTransfer` diagnostic for the
    /// unsatisfied need that is hardest to satisfy, so a failed synthesis says
    /// *which* register blocked the chain and *why*.
    ///
    /// A producer counts as eliminated when the bytes it would need are banned:
    /// its own address, the immediate it writes, or the `pad_word` the chain
    /// must emit around it. A need with no producer at all reports zero
    /// eliminations, which distinguishes "the gadget set cannot do this" from
    /// "the only gadget that could was filtered out by the byte constraints".
    fn transfer_diagnostic(&self, objective: &Objective, unmet: &[(Reg, u64)]) -> RopError {
        let ptr = self.arch.pointer_size();
        let pad_ok = self.constraints.word_ok(self.constraints.pad_word, ptr);

        let mut best: Option<(usize, usize, Reg, BTreeSet<Reg>)> = None;
        for &(reg, value) in unmet {
            let mut sources: BTreeSet<Reg> = BTreeSet::new();
            let mut producers = 0usize;
            let mut eliminated = 0usize;
            for g in &self.gadgets {
                let addr_ok = self.constraints.word_ok(g.address, ptr);

                let moves: Vec<Reg> = g
                    .effect
                    .reg_moves
                    .iter()
                    .filter(|(dst, _)| *dst == reg)
                    .map(|(_, src)| *src)
                    .collect();
                if !moves.is_empty() {
                    producers += 1;
                    if addr_ok {
                        sources.extend(moves);
                    } else {
                        eliminated += 1;
                    }
                }

                if g.effect.popped.iter().any(|(r, _)| *r == reg) {
                    // A pop delivers `value` only when the value itself can be
                    // written into a stack word under the byte constraints.
                    producers += 1;
                    if addr_ok && self.constraints.word_ok(value, ptr) && pad_ok {
                        sources.insert(Reg::Rsp);
                    } else {
                        eliminated += 1;
                    }
                }

                if g.effect.const_writes.contains_key(&reg) {
                    // An immediate write carries no register source; it serves
                    // the need only when it already holds exactly that value.
                    producers += 1;
                    let serves = g.effect.const_writes.get(&reg) == Some(&value);
                    if addr_ok && serves {
                        sources.insert(Reg::Rip);
                    } else {
                        eliminated += 1;
                    }
                }
            }

            // Needs with no producer at all are the hardest: no gadget in the
            // set can reach them, whatever the byte constraints allow.
            let rank = (usize::from(producers == 0), eliminated, reg, sources);
            match &best {
                Some(prev) if prev.0 >= rank.0 && prev.1 >= rank.1 => {}
                _ => best = Some(rank),
            }
        }

        let Some((_, eliminated, reg, sources)) = best else {
            return RopError::StrategyUnavailable {
                strategy: SolverStrategy::DirectRop,
                reason: format!(
                    "search exhausted with {} register needs and none unmet",
                    objective.need.len()
                ),
            };
        };

        let sources: BTreeSet<Reg> = sources.into_iter().filter(|r| *r != Reg::Rip).collect();
        RopError::MissingRegisterTransfer {
            target: DiagnosticReg::from(reg),
            available_sources: sources.into_iter().map(DiagnosticReg::from).collect(),
            eliminated_by_bad_bytes: eliminated,
        }
    }

    fn check_length(&self, plan: &RopChainPlan) -> Result<(), RopError> {
        if let Some(max) = self.constraints.max_bytes {
            if plan.bytes.len() > max {
                return Err(RopError::LengthExceeded {
                    max_bytes: max,
                    actual_bytes: plan.bytes.len(),
                });
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------ ABI

    /// Argument registers of the target ABI for `n` arguments.
    fn arg_regs(&self, n: usize) -> Result<Vec<Reg>, RopError> {
        arg_registers(self.arch, n)
    }

    /// Syscall-number register and argument registers of the target kernel ABI.
    fn syscall_abi(&self, n: usize) -> Result<(Reg, Vec<Reg>), RopError> {
        syscall_registers(self.arch, n)
    }

    /// Expected stack-pointer residue, modulo the ABI alignment, at the first
    /// instruction of a called function. A return-based dispatch has to
    /// reproduce it because no call instruction pushes a return address.
    fn rsp_expectation(&self) -> u64 {
        let align = self.align();
        let expect: u64 = match self.arch {
            TargetArch::X64 => 8,
            TargetArch::X86 => 12,
            TargetArch::Arm | TargetArch::ArmThumb | TargetArch::AArch64 | TargetArch::RiscV64 => 0,
        };
        expect % align
    }

    fn align(&self) -> u64 {
        u64::from(self.constraints.stack_alignment).max(1)
    }

    fn clobbers_preserved(&self, effect: &Effect) -> bool {
        effect.clobbers.iter().any(|r| {
            self.constraints.is_preservable(*r) && self.constraints.preserve_regs.contains(r)
        })
    }
}

/// Which gadget is allowed to close a chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TerminalSelection {
    /// Any return-terminated gadget; the chain simply ends.
    Any,
    /// The chain must end on a syscall-family instruction.
    SyscallLike,
    /// The chain must end on one specific gadget, selected by address.
    Gadget(u64),
}

/// A resolved search objective derived from a [`SynthesisGoal`].
#[derive(Debug, Clone)]
struct Objective {
    /// Registers that must hold these values at the accept point.
    need: BTreeMap<Reg, u64>,
    terminal: TerminalSelection,
    /// Stack-pointer residue required at the dispatched entry point, if the
    /// goal hands control to an ABI-conformant callee.
    rsp_expectation: Option<u64>,
}

/// One search state: what the registers hold and where the stack is.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Node {
    /// Bytes of payload emitted so far; also the address slot of the next gadget.
    bytes: usize,
    /// Stack pointer while the next gadget executes.
    sp: u64,
    /// Accumulated goal-relevant clobber count.
    clobbers: usize,
    /// Gadget addresses in payload order.
    addrs: Vec<u64>,
    /// Payload entries in order.
    entries: Vec<ChainEntry>,
    /// Registers holding a tracked value.
    store: BTreeMap<Reg, u64>,
    /// Whether the required terminal gadget has been placed.
    terminal_done: bool,
}

impl Node {
    /// Canonical state identity for the closed set.
    ///
    /// The payload layout is translation invariant: a continuation placed at
    /// offset `k` produces exactly the same slot indices and the same pad
    /// pattern as one placed at offset `0`, so two nodes whose registers hold
    /// the same tracked values, whose required terminal is in the same state,
    /// and whose payload length agrees modulo the ABI alignment are
    /// interchangeable: appending the same continuation to either leaves the
    /// same stack residue at the dispatched entry point. The node that got
    /// there with fewer payload bytes therefore dominates, and the cheaper one
    /// is all the closed set needs to keep.
    ///
    /// The residue is taken on `bytes`, not on `sp`. Keying on `sp % align`
    /// would identify a chain with that same chain plus one bare `ret`: such a
    /// gadget clobbers no register and leaves `sp - bytes` fixed, so the
    /// parity-correcting slip gadget would always be pruned as though it were a
    /// self-loop and stack alignment could never be repaired. `bytes % align`
    /// separates the two while still merging every genuinely interchangeable
    /// pair, and `sp % align` stays recoverable from `bytes % align` together
    /// with `sp - bytes`.
    fn key(&self, align: u64) -> StateKey {
        (
            self.store.iter().map(|(r, v)| (*r, *v)).collect(),
            self.terminal_done,
            self.sp as i64 - self.bytes as i64,
            self.bytes as u64 % align,
        )
    }
}

/// Abstract search state identity: the register store, whether the terminal has
/// been dispatched, the fixed `sp - bytes` offset, and the payload residue that
/// fixes stack alignment. See [`Node::key`].
type StateKey = (Vec<(Reg, u64)>, bool, i64, u64);

/// Rank of a path reaching one [`StateKey`]: payload bytes first, then the
/// lexicographic gadget address sequence, matching the frontier's ordering.
type StateRank = (usize, Vec<u64>);

/// Frontier element: ordering key plus its state.
///
/// Ordering is defined on the key alone: `(f, payload bytes, gadget count,
/// clobber count, gadget address sequence, sequence number)`. The state itself
/// carries a `GadgetSummary` per entry, which has no ordering, and comparing
/// two frontiers by their machine-code bytes would be meaningless anyway. The
/// trailing sequence number is what makes the ordering total, so pops are
/// reproducible run to run.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Item {
    /// `(f, payload bytes, gadget count, clobber count, address sequence, seq)`.
    key: (u64, u64, u64, u64, Vec<u64>, u64),
    node: Node,
}

impl Ord for Item {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.key.cmp(&other.key)
    }
}

impl PartialOrd for Item {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

enum SearchOutcome {
    Found(RopChainPlan),
    /// The needs are reachable but the stack alignment cannot be satisfied;
    /// carries the residue the best chain would leave.
    Unaligned(u64),
    Exhausted {
        unmet: Vec<(Reg, u64)>,
        unaligned: Option<u64>,
    },
}

/// A* over gadget edges with in-search constraint enforcement.
struct Search<'a> {
    arch: TargetArch,
    ptr: usize,
    align: u64,
    enforce_parity: bool,
    big_endian: bool,
    cons: &'a ChainConstraints,
    obj: &'a Objective,
    gadgets: Vec<GadgetSummary>,
    tracked: BTreeSet<u64>,
}

impl<'a> Search<'a> {
    fn new(planner: &'a ConstraintAwarePlanner, objective: &'a Objective) -> Self {
        let ptr = planner.arch.pointer_size();
        let mut gadgets = planner.gadgets.clone();
        gadgets.sort_by_key(|g| g.address);
        gadgets.dedup_by(|a, b| a.address == b.address && a.effect == b.effect);

        let mut tracked: BTreeSet<u64> = objective.need.values().copied().collect();
        tracked.insert(planner.constraints.pad_word);

        Self {
            arch: planner.arch,
            ptr,
            align: planner.align(),
            enforce_parity: objective.rsp_expectation.is_some()
                && planner.constraints.stack_alignment != 0,
            big_endian: planner.big_endian,
            cons: &planner.constraints,
            obj: objective,
            gadgets,
            tracked,
        }
    }

    fn run(self) -> SearchOutcome {
        let start = Node {
            bytes: 0,
            sp: self.ptr as u64,
            clobbers: 0,
            addrs: Vec::new(),
            entries: Vec::new(),
            store: BTreeMap::new(),
            terminal_done: false,
        };

        let mut best: Option<Node> = None;
        if self.accepts(&start) {
            return SearchOutcome::Found(self.materialize(start));
        }

        let mut heap: BinaryHeap<Reverse<Item>> = BinaryHeap::new();
        // Per abstract state the closed set keeps the best path found to it,
        // ranked as the frontier is: fewer payload bytes first, then the
        // lexicographically smaller gadget address sequence. Keeping the byte
        // count alone would let whichever path was generated first block the
        // other, so the documented tie-break on the address sequence would
        // depend on iteration order instead of on the chains themselves.
        let mut closed: BTreeMap<StateKey, StateRank> = BTreeMap::new();
        closed.insert(start.key(self.align), (0, Vec::new()));
        let mut seq = 0u64;
        let mut expansions = 0usize;
        let mut saw_aligned_state = false;
        let start_h = self.heuristic(&start);
        push_item(&mut heap, &mut seq, start, start_h);

        while let Some(Reverse(item)) = heap.pop() {
            if expansions >= MAX_EXPANSIONS {
                return self.exhausted(best, saw_aligned_state);
            }
            expansions += 1;
            let node = item.node;
            if self.accepts(&node) {
                return SearchOutcome::Found(self.materialize(node));
            }
            match &mut best {
                Some(b) => {
                    if unmet_count(&node.store, &self.obj.need)
                        < unmet_count(&b.store, &self.obj.need)
                    {
                        best = Some(node.clone());
                    }
                }
                None => best = Some(node.clone()),
            }

            // A chain that has placed its terminal gadget is complete: nothing
            // may follow a syscall or the pinned final gadget, so such nodes are
            // never expanded further.
            if node.terminal_done {
                continue;
            }

            for gadget in self.gadgets.iter() {
                // A gadget may be placed either as a step the chain continues
                // from, or as the edge that closes it.
                let continuable = self.is_continuable(gadget);
                let terminal_edge = self.is_terminal_edge(gadget);
                if !continuable && !terminal_edge {
                    continue;
                }
                let delta_sp = gadget.effect.sp_delta - ret_imm(&gadget.effect.terminal);
                if delta_sp < 0 {
                    // Negative net stack movement cannot live in a linear payload.
                    continue;
                }
                for combo in self.slot_combos(gadget) {
                    if let Some(next) = self.expand(&node, gadget, &combo) {
                        if self.enforce_parity && self.parity_ok(&next) {
                            saw_aligned_state = true;
                        }
                        let key = next.key(self.align);
                        let rank = (next.bytes, next.addrs.clone());
                        match closed.get(&key) {
                            Some(prev) if prev <= &rank => continue,
                            Some(_) => {}
                            None => {}
                        }
                        closed.insert(key, rank);
                        let h = self.heuristic_store(&next.store);
                        push_item(&mut heap, &mut seq, next, h);
                    }
                }
            }
        }

        self.exhausted(best, saw_aligned_state)
    }

    fn exhausted(&self, best: Option<Node>, aligned: bool) -> SearchOutcome {
        if self.enforce_parity && !aligned {
            let residue = best
                .map(|n| n.sp % self.align)
                .unwrap_or((self.ptr as u64) % self.align);
            return SearchOutcome::Unaligned(residue);
        }
        let unmet = match best {
            Some(node) => self
                .obj
                .need
                .iter()
                .filter(|(r, v)| node.store.get(*r) != Some(*v))
                .map(|(r, v)| (*r, *v))
                .collect(),
            None => self.obj.need.iter().map(|(r, v)| (*r, *v)).collect(),
        };
        SearchOutcome::Exhausted {
            unmet,
            unaligned: if self.enforce_parity && !aligned {
                Some((self.ptr as u64) % self.align)
            } else {
                None
            },
        }
    }

    /// Whether `gadget` may be placed as a non-final step.
    fn is_continuable(&self, gadget: &GadgetSummary) -> bool {
        if !is_continuing(&gadget.effect.terminal) {
            return false;
        }
        match self.obj.terminal {
            // A syscall ends the process' control flow, so it can only ever be
            // the closing edge of a chain, never an intermediate step.
            TerminalSelection::Any | TerminalSelection::SyscallLike => {
                !is_syscall_like(&gadget.effect.terminal)
            }
            TerminalSelection::Gadget(addr) => gadget.address != addr,
        }
    }

    /// Whether the objective is closed by placing a specific terminal gadget.
    fn terminal_required(&self) -> bool {
        self.obj.terminal != TerminalSelection::Any
    }

    /// Whether `gadget` may close the chain.
    fn is_terminal_edge(&self, gadget: &GadgetSummary) -> bool {
        match self.obj.terminal {
            TerminalSelection::Any => false,
            TerminalSelection::SyscallLike => is_syscall_like(&gadget.effect.terminal),
            TerminalSelection::Gadget(addr) => gadget.address == addr,
        }
    }

    /// Candidate `(popped register, stack offset, emitted word)` assignments for
    /// one gadget.
    ///
    /// Slots are grouped by stack offset first. The lifter reports *entry-state*
    /// effects, so when two registers are loaded from the same stack word they
    /// must be given the same value; enumerating them independently would let
    /// the search assume two different values for one word and emit a chain
    /// that does not work. Each group is then offered `pad_word` plus every
    /// goal value that passes the byte constraints, in ascending order, so the
    /// enumeration itself is deterministic.
    fn slot_combos(&self, gadget: &GadgetSummary) -> Vec<Vec<(Reg, i64, u64)>> {
        let popped: Vec<(Reg, i64)> = gadget.effect.popped.clone();
        if popped.is_empty() {
            return vec![Vec::new()];
        }
        let mut needed: Vec<u64> = self
            .obj
            .need
            .values()
            .filter(|v| self.cons.word_ok(**v, self.ptr))
            .copied()
            .collect();
        needed.sort_unstable();
        needed.dedup();

        let mut groups: BTreeMap<i64, Vec<Reg>> = BTreeMap::new();
        for (reg, off) in popped {
            groups.entry(off).or_default().push(reg);
        }

        let mut acc: Vec<Vec<(Reg, i64, u64)>> = vec![Vec::new()];
        'groups: for (off, regs) in groups {
            let mut options: Vec<u64> = vec![self.cons.pad_word];
            options.extend(needed.iter().copied());
            options.sort_unstable();
            options.dedup();

            let mut next: Vec<Vec<(Reg, i64, u64)>> = Vec::new();
            for base in &acc {
                for value in &options {
                    let mut combo = base.clone();
                    for reg in &regs {
                        combo.push((*reg, off, *value));
                    }
                    next.push(combo);
                    if next.len() >= MAX_SLOT_COMBOS {
                        break 'groups;
                    }
                }
            }
            acc = next;
        }
        acc
    }

    /// Applies one gadget edge, or returns `None` when a constraint rejects it.
    fn expand(
        &self,
        node: &Node,
        gadget: &GadgetSummary,
        combo: &[(Reg, i64, u64)],
    ) -> Option<Node> {
        let addr_pos = node.bytes;
        let sp = node.sp as i64;
        let ret_imm = ret_imm(&gadget.effect.terminal);
        let delta_sp = gadget.effect.sp_delta - ret_imm;
        let next_addr_pos = sp.checked_add(delta_sp)?;
        if next_addr_pos < addr_pos as i64 {
            return None;
        }
        let next_addr_pos = next_addr_pos as usize;
        let region = next_addr_pos - addr_pos;
        let words = region / self.ptr;
        if words == 0 || words > 4096 {
            return None;
        }

        // Constraint: the dispatch address of this gadget itself.
        if !self.cons.word_ok(gadget.address, self.ptr) {
            return None;
        }
        // Constraint: preserved registers must survive this gadget.
        if self.clobbers_preserved(&gadget.effect) {
            return None;
        }

        // Every popped slot must lie inside the consumed region.
        let mut slot_word: BTreeMap<usize, u64> = BTreeMap::new();
        for &(reg, off, value) in combo {
            let _ = reg;
            let byte_off = sp + off;
            if byte_off < addr_pos as i64 {
                return None;
            }
            let idx = (byte_off - addr_pos as i64) as usize / self.ptr;
            if !((byte_off - addr_pos as i64) as usize).is_multiple_of(self.ptr) || idx >= words {
                return None;
            }
            // Constraint: the immediate this edge pushes into a register.
            if !self.cons.word_ok(value, self.ptr) {
                return None;
            }
            slot_word.insert(idx, value);
        }

        // Constraint: every pad word this edge has to insert.
        if !self.cons.word_ok(self.cons.pad_word, self.ptr) && slot_word.len() < words - 1 {
            return None;
        }

        let terminal_edge = self.is_terminal_edge(gadget);
        let mut entries = node.entries.clone();
        entries.push(ChainEntry::Gadget(Box::new(gadget.clone())));
        for idx in 1..words {
            match slot_word.get(&idx) {
                Some(value) => entries.push(ChainEntry::Word(*value)),
                None => entries.push(ChainEntry::Pad),
            }
        }

        let mut store = self.apply_effects(&node.store, gadget, combo);
        // A stack pivot reads its own source register as the *last* thing it
        // does: `xchg rsp, rax` reloads rsp from rax and only then writes the
        // old rsp into rax. The value the goal asked for is therefore already
        // committed once the pivot retires, so the abstract store must keep it
        // visible for the accept test instead of letting the swap erase it.
        if terminal_edge {
            if let Some((src, _)) = gadget.effect.sp_pivot {
                if let Some(value) = node.store.get(&src) {
                    store.insert(src, *value);
                }
            }
        }
        let clobbers = node.clobbers
            + gadget
                .effect
                .clobbers
                .iter()
                .filter(|r| self.obj.need.contains_key(*r))
                .count();

        let mut addrs = node.addrs.clone();
        addrs.push(gadget.address);

        Some(Node {
            bytes: next_addr_pos,
            sp: next_addr_pos as u64 + self.ptr as u64 + ret_imm as u64,
            clobbers,
            addrs,
            entries,
            store,
            terminal_done: node.terminal_done || terminal_edge,
        })
    }

    /// Folds one gadget's semantic effect into the abstract register store.
    ///
    /// Effects are applied in the order a CPU would retire them: register to
    /// register moves first, then the values popped into registers from stack
    /// slots, then immediate (constant) writes, and finally the clobber list. A
    /// register written by an earlier class keeps that value, which is what
    /// makes `pop rax; mov rdx, rax; ret` model correctly.
    fn apply_effects(
        &self,
        old: &BTreeMap<Reg, u64>,
        gadget: &GadgetSummary,
        combo: &[(Reg, i64, u64)],
    ) -> BTreeMap<Reg, u64> {
        let mut next = old.clone();
        let mut written: BTreeSet<Reg> = BTreeSet::new();
        let slots: BTreeMap<Reg, u64> = combo.iter().map(|(r, _, v)| (*r, *v)).collect();

        // `reg_moves` carries *entry-state* sources, so the value is always read
        // from the entry store and never from a slot of this gadget. That is
        // what makes a swap like `xchg rax, rdx; ret`, reported as
        // `[(rax, rdx), (rdx, rax)]`, model correctly: both sides read the
        // pre-gadget value.
        for (dst, src) in &gadget.effect.reg_moves {
            let value = old.get(src).copied();
            Self::assign_effect(&mut next, &mut written, &self.tracked, *dst, value);
        }
        for (reg, _) in &gadget.effect.popped {
            if written.contains(reg) {
                continue;
            }
            Self::assign_effect(
                &mut next,
                &mut written,
                &self.tracked,
                *reg,
                slots.get(reg).copied(),
            );
        }
        for (reg, value) in &gadget.effect.const_writes {
            if written.contains(reg) {
                continue;
            }
            Self::assign_effect(&mut next, &mut written, &self.tracked, *reg, Some(*value));
        }
        for reg in &gadget.effect.clobbers {
            if written.contains(reg) {
                continue;
            }
            written.insert(*reg);
            next.remove(reg);
        }
        next
    }

    /// Records one retirement: a value the goal tracks is kept, anything else
    /// (an untracked immediate or a destroyed register) makes the register
    /// unknown, so later edges cannot rely on it.
    fn assign_effect(
        next: &mut BTreeMap<Reg, u64>,
        written: &mut BTreeSet<Reg>,
        tracked: &BTreeSet<u64>,
        reg: Reg,
        value: Option<u64>,
    ) {
        written.insert(reg);
        match value {
            Some(v) if tracked.contains(&v) => {
                next.insert(reg, v);
            }
            _ => {
                next.remove(&reg);
            }
        }
    }

    /// Admissible, consistent heuristic: one dispatch word per unsatisfied need.
    fn heuristic(&self, node: &Node) -> u64 {
        self.heuristic_store(&node.store)
    }

    fn heuristic_store(&self, store: &BTreeMap<Reg, u64>) -> u64 {
        let unsatisfied = unmet_count(store, &self.obj.need);
        (unsatisfied as u64) * self.ptr as u64
    }

    fn parity_ok(&self, node: &Node) -> bool {
        match self.obj.rsp_expectation {
            Some(want) => node.sp % self.align == want,
            None => true,
        }
    }

    fn accepts(&self, node: &Node) -> bool {
        if node.terminal_done != self.terminal_required() {
            return false;
        }
        if unmet_count(&node.store, &self.obj.need) != 0 {
            return false;
        }
        if self.enforce_parity && !self.parity_ok(node) {
            return false;
        }
        true
    }

    fn clobbers_preserved(&self, effect: &Effect) -> bool {
        effect
            .clobbers
            .iter()
            .any(|r| self.cons.is_preservable(*r) && self.cons.preserve_regs.contains(r))
    }

    /// Turns an accepted state into the public plan.
    fn materialize(&self, node: Node) -> RopChainPlan {
        let mut plan = RopChainPlan::new(self.arch, self.big_endian, self.cons.pad_word);
        plan.stack_consumed = node.bytes;
        for entry in node.entries {
            match entry {
                ChainEntry::Gadget(g) => {
                    let effect = g.effect.clone();
                    plan.add_gadget(*g);
                    for reg in effect.clobbers {
                        if self.obj.need.contains_key(&reg) {
                            plan.clobbered.insert(reg);
                        }
                    }
                }
                ChainEntry::Word(w) => plan.add_word(w),
                ChainEntry::Pad => plan.add_pad(),
            }
        }
        plan
    }
}

fn push_item(heap: &mut BinaryHeap<Reverse<Item>>, seq: &mut u64, node: Node, h: u64) {
    let key = (
        node.bytes as u64 + h,
        node.bytes as u64,
        node.addrs.len() as u64,
        node.clobbers as u64,
        node.addrs.clone(),
        *seq,
    );
    *seq += 1;
    heap.push(Reverse(Item { key, node }));
}

fn unmet_count(store: &BTreeMap<Reg, u64>, need: &BTreeMap<Reg, u64>) -> usize {
    need.iter()
        .filter(|(r, v)| store.get(*r) != Some(*v))
        .count()
}

fn off_value(combo: &[(Reg, i64, u64)], reg: Reg, _off: i64) -> u64 {
    combo
        .iter()
        .find(|(r, _, _)| *r == reg)
        .map(|(_, _, v)| *v)
        .unwrap_or(0)
}

/// The residue of `value` modulo the required alignment, narrowed for the
/// diagnostic. The modulus is at most 256 for any real target, so the value
/// always fits; the saturating cast keeps the narrowing total.
fn alignment_residue(value: u64, stack_alignment: u8) -> u8 {
    let modulus = u64::from(stack_alignment).max(1);
    (value % modulus).try_into().unwrap_or(u8::MAX)
}

/// Comparison key for choosing between two complete plans.
fn plan_key(plan: &RopChainPlan) -> (usize, usize, usize, Vec<u64>) {
    (
        plan.bytes.len(),
        plan.gadgets.len(),
        plan.clobbered.len(),
        plan.gadget_addresses(),
    )
}

pub(crate) fn serialize_word(word: u64, ptr: usize, big_endian: bool) -> Vec<u8> {
    let mut raw = word.to_le_bytes().to_vec();
    raw.truncate(ptr.min(8));
    if big_endian {
        raw.reverse();
    }
    raw
}

fn is_alphanumeric(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_uppercase() || byte.is_ascii_digit()
}

fn ret_imm(term: &TerminalKind) -> i64 {
    match term {
        TerminalKind::Ret { imm_bytes } | TerminalKind::RetFar { imm_bytes } => *imm_bytes as i64,
        _ => 0,
    }
}

/// Whether a gadget's terminator leaves the chain able to continue.
fn is_continuing(term: &TerminalKind) -> bool {
    matches!(term, TerminalKind::Ret { .. } | TerminalKind::RetFar { .. })
}

/// A bare `ret`: usable as a one-word parity slip.
fn is_plain_ret(term: &TerminalKind) -> bool {
    matches!(term, TerminalKind::Ret { imm_bytes: 0 })
}

fn is_syscall_like(term: &TerminalKind) -> bool {
    matches!(
        term,
        TerminalKind::Syscall
            | TerminalKind::Int80
            | TerminalKind::Sysenter
            | TerminalKind::Svc
            | TerminalKind::Ecall
    )
}

/// The memory write a gadget performs, as `(base, disp, src, width)`.
fn first_write_of(g: &GadgetSummary) -> Option<(Reg, i64, Reg, u8)> {
    g.effect.mem_ops.iter().find_map(|op| match op {
        MemOp::Write {
            base,
            disp,
            width,
            src: Some(src),
        } => Some((*base, *disp, *src, *width)),
        _ => None,
    })
}

fn write_width_of(g: &GadgetSummary) -> Option<u8> {
    first_write_of(g).map(|(_, _, _, w)| w)
}

/// Linux x86-64 `rt_sigreturn` system call number.
const SIGRETURN_NR: u64 = 15;
/// Linux x86-64 `execve` system call number, restored into `rax` by the frame.
const EXECVE_NR: u64 = 59;
/// `__KERNEL_CS`-style 64-bit code selector stored into `cs`.
const CODE64_CS: u64 = 0x33;
/// 64-bit data selector stored into `ss`.
const STACK64_SS: u64 = 0x2b;
/// `RFLAGS` value sigreturn restores: IF set, reserved bit 1 set.
const FIXED_EFLAGS: u64 = 0x246;

/// Byte length of the full `ucontext_t` + `struct sigcontext` block a
/// `rt_sigreturn` one-shot consumes on x86-64: `sigmask` sits at 296 and is
/// one word, so the frame ends at 304.
const SROP_FRAME_BYTES: usize = 304;

/// Names and byte offsets inside the frame `__restore_rt` hands to
/// `restore_sigcontext`: the five-word `ucontext_t` header, then the
/// `struct sigcontext` registers it restores (Linux
/// `arch/x86/include/uapi/asm/sigcontext.h`, and the layout the SROP paper and
/// pwntools' `SigreturnFrame(kernel='amd64')` use).
///
/// `csgsfs` is the single word the kernel takes the code and data selectors
/// from, which is why `cs` and `ss` are reported at the same offset.
const SROP_FRAME_LAYOUT: &[(&str, usize)] = &[
    ("uc_flags", 0),
    ("uc_link", 8),
    ("uc_stack.ss_sp", 16),
    ("uc_stack.ss_flags", 24),
    ("uc_stack.ss_size", 32),
    ("r8", 40),
    ("r9", 48),
    ("r10", 56),
    ("r11", 64),
    ("r12", 72),
    ("r13", 80),
    ("r14", 88),
    ("r15", 96),
    ("di", 104),
    ("si", 112),
    ("bp", 120),
    ("bx", 128),
    ("dx", 136),
    ("ax", 144),
    ("cx", 152),
    ("sp", 160),
    ("ip", 168),
    ("flags", 176),
    ("csgsfs", 184),
    ("cs", 184),
    ("ss", 184),
    ("err", 192),
    ("trapno", 200),
    ("oldmask", 208),
    ("cr2", 216),
    ("fpstate", 224),
    ("reserved", 232),
    ("sigmask", 296),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rop::extractor::{analyze_bytes_semantic, ExtractionConfig};

    /// Lifts one gadget from raw bytes with the real M2b lifter, taken from the
    /// production extraction pipeline so the planner is tested against exactly
    /// the summaries the extractor hands a caller.
    fn lift(arch: TargetArch, base: u64, bytes: &[u8]) -> GadgetSummary {
        extract(arch, base, bytes)
            .into_iter()
            .find(|g| g.address == base)
            .unwrap_or_else(|| panic!("no gadget starting at {base:#x}"))
    }

    /// Extracts every gadget in a byte blob through the production pipeline.
    fn extract(arch: TargetArch, base: u64, bytes: &[u8]) -> Vec<GadgetSummary> {
        let cfg = ExtractionConfig::default()
            .with_max_insns(4)
            .with_jop(false)
            .with_syscalls(true)
            .with_dedup(false);
        analyze_bytes_semantic(bytes, base, arch, false, &cfg).expect("extraction")
    }

    fn word(arch: TargetArch, value: u64) -> Vec<u8> {
        serialize_word(value, arch.pointer_size(), false)
    }

    fn concat(arch: TargetArch, words: &[u64]) -> Vec<u8> {
        let mut out = Vec::new();
        for w in words {
            out.extend_from_slice(&word(arch, *w));
        }
        out
    }

    // ------------------------------------------------------------ scenario 1

    #[test]
    fn multi_hop_indirect_assignment() {
        // pop rax ; ret   and   mov rdx, rax ; ret    (no pop rdx anywhere)
        let gadgets = extract(
            TargetArch::X64,
            0x400000,
            &[
                0x58, 0xc3, // 0x400000 pop rax ; ret
                0x48, 0x89, 0xc2, 0xc3, // 0x400002 mov rdx, rax ; ret
                0x5e, 0xc3, // 0x400006 pop rsi ; ret (decoy)
            ],
        );
        assert!(
            !gadgets
                .iter()
                .any(|g| g.effect.popped.iter().any(|(r, _)| *r == Reg::Rdx)),
            "no pop rdx gadget may exist in this fixture"
        );

        let mut need = BTreeMap::new();
        need.insert(Reg::Rdx, 0x4142_4344_4546_4748u64);
        let constraints = ChainConstraints {
            stack_alignment: 0,
            ..ChainConstraints::default()
        };
        let planner = ConstraintAwarePlanner::new(
            TargetArch::X64,
            gadgets,
            constraints,
            SynthesisGoal::SetRegisters(need),
        );
        let plan = planner.plan().expect("two-hop chain");

        assert_eq!(
            plan.gadget_addresses(),
            vec![0x400000, 0x400002],
            "pop rax must come before mov rdx, rax"
        );
        assert_eq!(
            plan.bytes,
            concat(
                TargetArch::X64,
                &[0x400000, 0x4142_4344_4546_4748, 0x400002]
            ),
            "payload is address words plus the stack immediate"
        );
        assert_eq!(plan.len(), 24);
    }

    #[test]
    fn multi_hop_via_xchg_and_xor_for_zero() {
        // pop rax ; ret  +  xchg rax, rbx ; ret  =>  rbx = value with no pop rbx
        let gadgets = extract(
            TargetArch::X64,
            0x400100,
            &[
                0x58, 0xc3, // 0x400100 pop rax ; ret
                0x48, 0x93, 0xc3, // 0x400102 xchg rax, rbx ; ret
            ],
        );
        let mut need = BTreeMap::new();
        need.insert(Reg::Rbx, 0x2021_2223_2425_2627u64);
        let constraints = ChainConstraints {
            stack_alignment: 0,
            ..ChainConstraints::default()
        };
        let plan = ConstraintAwarePlanner::new(
            TargetArch::X64,
            gadgets.clone(),
            constraints.clone(),
            SynthesisGoal::SetRegisters(need),
        )
        .plan()
        .expect("xchg hop");
        assert_eq!(plan.gadget_addresses(), vec![0x400100, 0x400102]);

        // xor eax, eax ; ret sets rax = 0 with no zero byte anywhere in the payload.
        let mut zero_need = BTreeMap::new();
        zero_need.insert(Reg::Rax, 0u64);
        let mut bad = BTreeSet::new();
        bad.insert(0x00u8);
        let zero_constraints = ChainConstraints {
            bad_bytes: bad,
            stack_alignment: 0,
            ..ChainConstraints::default()
        };
        // The fixture is 32-bit on purpose: every x86-64 address embeds null
        // bytes, so a null ban would eliminate the gadget itself, not just the
        // zero immediate. 0x804a090 serialises without a single 0x00 byte.
        let zero_plan = ConstraintAwarePlanner::new(
            TargetArch::X86,
            vec![lift(TargetArch::X86, 0x0804_a090, &[0x31, 0xc0, 0xc3])],
            zero_constraints,
            SynthesisGoal::SetRegisters(zero_need),
        )
        .plan()
        .expect("zero via xor, not via a null immediate");
        assert_eq!(zero_plan.gadget_addresses(), vec![0x0804_a090]);
        assert_eq!(zero_plan.len(), 4);
        assert!(!zero_plan.bytes.contains(&0x00));
    }

    // ------------------------------------------------------------ scenario 2

    #[test]
    fn clobber_aware_ordering() {
        // 0x400000: pop rdi ; mov rsi, rax ; ret   (setting rdi clobbers rsi)
        // 0x400005: pop rsi ; ret
        let gadgets = extract(
            TargetArch::X64,
            0x400000,
            &[
                0x5f, 0x48, 0x89, 0xc6, 0xc3, // pop rdi ; mov rsi, rax ; ret
                0x5e, 0xc3, // pop rsi ; ret
            ],
        );
        let clobbering = gadgets
            .iter()
            .find(|g| g.address == 0x400000)
            .expect("clobbering gadget present");
        assert_eq!(clobbering.effect.popped, vec![(Reg::Rdi, 0)]);
        assert!(clobbering.effect.clobbers.contains(&Reg::Rsi));

        let mut need = BTreeMap::new();
        need.insert(Reg::Rdi, 0x1112_1314_1516_1718u64);
        need.insert(Reg::Rsi, 0x2122_2324_2526_2728u64);
        let constraints = ChainConstraints {
            stack_alignment: 0,
            ..ChainConstraints::default()
        };
        let plan = ConstraintAwarePlanner::new(
            TargetArch::X64,
            gadgets,
            constraints,
            SynthesisGoal::SetRegisters(need),
        )
        .plan()
        .expect("ordered chain");

        // The rdi gadget has to run first, then rsi is loaded last and survives.
        // `pop rsi ; ret` sits at 0x400005: the clobbering gadget is five bytes.
        assert_eq!(plan.gadget_addresses(), vec![0x400000, 0x400005]);
        assert_eq!(
            plan.bytes,
            concat(
                TargetArch::X64,
                &[
                    0x400000,
                    0x1112_1314_1516_1718,
                    0x400005,
                    0x2122_2324_2526_2728
                ]
            )
        );
    }

    #[test]
    fn preserve_regs_rejects_conflicting_gadgets() {
        // pop rdi ; pop rsi ; ret   with rsi preserved is unusable, so rdi alone fails.
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x5f, 0x5e, 0xc3]);
        let mut need = BTreeMap::new();
        need.insert(Reg::Rdi, 0x3132_3334_3536_3738u64);
        let constraints = ChainConstraints {
            preserve_regs: BTreeSet::from([Reg::Rsi]),
            stack_alignment: 0,
            ..ChainConstraints::default()
        };
        let err = ConstraintAwarePlanner::new(
            TargetArch::X64,
            gadgets,
            constraints,
            SynthesisGoal::SetRegisters(need),
        )
        .plan()
        .expect_err("pop rdi ; pop rsi ; ret clobbers a preserved register");
        match err {
            RopError::MissingRegisterTransfer {
                target,
                eliminated_by_bad_bytes,
                ..
            } => {
                assert_eq!(target, DiagnosticReg::new("rdi"));
                assert_eq!(eliminated_by_bad_bytes, 0);
            }
            other => panic!("unexpected diagnostic: {other}"),
        }
    }

    // ------------------------------------------------------------ scenario 3

    #[test]
    fn automatic_padding_for_sp_delta_excess() {
        // pop rbx ; add rsp, 0x10 ; ret -> three stack words: address, value, pad.
        let gadgets = extract(
            TargetArch::X64,
            0x400000,
            &[0x5b, 0x48, 0x83, 0xc4, 0x10, 0xc3],
        );
        let g = gadgets
            .iter()
            .find(|g| g.address == 0x400000 && g.effect.sp_delta == 24)
            .expect("pop rbx ; add rsp, 0x10 ; ret");
        assert_eq!(g.effect.popped, vec![(Reg::Rbx, 0)]);

        let mut need = BTreeMap::new();
        need.insert(Reg::Rbx, 0x5152_5354_5556_5758u64);
        let constraints = ChainConstraints {
            stack_alignment: 0,
            pad_word: 0x4d4d_4d4d_4d4d_4d4d,
            ..ChainConstraints::default()
        };
        let plan = ConstraintAwarePlanner::new(
            TargetArch::X64,
            vec![g.clone()],
            constraints,
            SynthesisGoal::SetRegisters(need),
        )
        .plan()
        .expect("padded chain");

        assert_eq!(
            plan.bytes,
            concat(
                TargetArch::X64,
                &[
                    0x400000,
                    0x5152_5354_5556_5758,
                    0x4d4d_4d4d_4d4d_4d4d,
                    0x4d4d_4d4d_4d4d_4d4d,
                ]
            ),
            "the add rsp, 0x10 skid is 16 bytes, so two pad words in layout order"
        );
        assert_eq!(
            plan.entries.len(),
            4,
            "one gadget entry, one immediate, and two pads for the 0x10 skid"
        );
        assert!(matches!(plan.entries[2], ChainEntry::Pad));
        assert!(matches!(plan.entries[3], ChainEntry::Pad));
    }

    #[test]
    fn padding_for_popped_clobber_slots() {
        // pop rbx ; pop r12 ; ret  with only rbx requested: the unwanted popped
        // slot is emitted as a pad word at its exact layout position.
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x5b, 0x41, 0x5c, 0xc3]);
        let g = gadgets
            .iter()
            .find(|g| g.effect.popped.len() == 2)
            .expect("two-pop gadget");
        let mut need = BTreeMap::new();
        need.insert(Reg::Rbx, 0x6162_6364_6566_6768u64);
        let constraints = ChainConstraints {
            stack_alignment: 0,
            pad_word: 0x5a5a_5a5a_5a5a_5a5a,
            ..ChainConstraints::default()
        };
        let plan = ConstraintAwarePlanner::new(
            TargetArch::X64,
            vec![g.clone()],
            constraints,
            SynthesisGoal::SetRegisters(need),
        )
        .plan()
        .expect("popped clobber slot padded");
        assert_eq!(
            plan.bytes,
            concat(
                TargetArch::X64,
                &[0x400000, 0x6162_6364_6566_6768, 0x5a5a_5a5a_5a5a_5a5a]
            )
        );
    }

    // ------------------------------------------------------------ scenario 4

    #[test]
    fn bad_bytes_eliminate_gadget_addresses_and_immediates() {
        // A 32-bit fixture, because every x86-64 address embeds null bytes: 0x56
        // encodes as 56 00 00 00, so a null ban would eliminate the gadgets rather
        // than the immediates they carry. 0x0804a056 encodes as 56 a0 04 08.
        let gads = extract(
            TargetArch::X86,
            0x0804_a056,
            &[
                0x58, 0xc3, // pop eax ; ret
                0x31, 0xc0, 0xc3, // xor eax, eax ; ret
                0x68, 0x20, 0x00, 0x00, 0x00, 0x58, 0xc3, // push 0x20 ; pop eax ; ret
            ],
        );
        let mut bad = BTreeSet::new();
        bad.insert(0x00u8);
        let constraints = ChainConstraints {
            bad_bytes: bad,
            stack_alignment: 0,
            ..ChainConstraints::default()
        };

        // A null immediate is unavailable, so eax = 0 must come from the xor.
        let mut zero_need = BTreeMap::new();
        zero_need.insert(Reg::Rax, 0u64);
        let plan = ConstraintAwarePlanner::new(
            TargetArch::X86,
            gads.clone(),
            constraints.clone(),
            SynthesisGoal::SetRegisters(zero_need),
        )
        .plan()
        .expect("xor zeroing under bad bytes");
        let xor = gads
            .iter()
            .find(|g| {
                g.effect.const_writes.get(&Reg::Rax) == Some(&0)
                    && g.instructions.iter().any(|i| i.starts_with("xor"))
            })
            .expect("xor gadget in fixture");
        assert_eq!(plan.gadget_addresses(), vec![xor.address]);
        assert_eq!(plan.bytes, concat(TargetArch::X86, &[xor.address]));

        // The ban reaches values the chain itself writes into a stack slot, not
        // the immediates baked into a gadget's own code bytes: `push 0x20 ; pop
        // eax` is usable even under a null ban, because 0x20 never enters the
        // payload. What the ban does remove is a *popped* value whose encoded
        // form carries a banned byte: the pop gadget below is the only producer
        // of that value and it is unusable, so the diagnostic says the ban took
        // it out rather than that no gadget could ever do it.
        let mut bad_need = BTreeMap::new();
        bad_need.insert(Reg::Rax, 0x0804_0020u64);
        let err = ConstraintAwarePlanner::new(
            TargetArch::X86,
            gads,
            constraints,
            SynthesisGoal::SetRegisters(bad_need),
        )
        .plan()
        .expect_err("0x08040020 encodes with a null byte");
        match err {
            RopError::MissingRegisterTransfer {
                target,
                available_sources,
                eliminated_by_bad_bytes,
            } => {
                // 32-bit registers canonicalise to their 64-bit names, so the
                // diagnostic reports eax as rax.
                assert_eq!(target, DiagnosticReg::new("rax"));
                assert!(available_sources.is_empty());
                assert!(
                    eliminated_by_bad_bytes >= 1,
                    "the push/pop producer was eliminated by the null ban"
                );
            }
            other => panic!("unexpected diagnostic: {other}"),
        }
    }

    #[test]
    fn bad_bytes_reject_a_gadget_whose_address_is_poisoned() {
        // The only producer of rdi sits at an address containing 0x0a.
        let gadgets = extract(TargetArch::X64, 0x40100a, &[0x5f, 0xc3]);
        let mut bad = BTreeSet::new();
        bad.insert(0x0au8);
        let constraints = ChainConstraints {
            bad_bytes: bad,
            stack_alignment: 0,
            ..ChainConstraints::default()
        };
        let mut need = BTreeMap::new();
        need.insert(Reg::Rdi, 0x1122_3344_5566_7788u64);
        let err = ConstraintAwarePlanner::new(
            TargetArch::X64,
            gadgets,
            constraints,
            SynthesisGoal::SetRegisters(need),
        )
        .plan()
        .expect_err("gadget address embeds 0x0a");
        match err {
            RopError::MissingRegisterTransfer {
                target,
                available_sources,
                eliminated_by_bad_bytes,
            } => {
                assert_eq!(target, DiagnosticReg::new("rdi"));
                assert!(available_sources.is_empty());
                assert_eq!(
                    eliminated_by_bad_bytes, 1,
                    "the only producer was eliminated by bad bytes"
                );
            }
            other => panic!("unexpected diagnostic: {other}"),
        }
    }

    #[test]
    fn pad_word_is_validated_against_bad_bytes() {
        // A 32-bit fixture: every x86-64 address embeds null bytes, so a byte ban
        // there would eliminate the gadgets rather than the filler word under test.
        // 0x0804a0a0 encodes as a0 a0 04 08. `pop ebx ; add esp, 0x10 ; ret` pops
        // one register over four consumed words, so three slots need pad_word.
        let g = lift(
            TargetArch::X86,
            0x0804_a0a0,
            &[0x5b, 0x83, 0xc4, 0x10, 0xc3],
        );
        let mut need = BTreeMap::new();
        need.insert(Reg::Rbx, 0x0c0d_0e0fu64);

        let ok = ChainConstraints {
            stack_alignment: 0,
            pad_word: 0x2525_2525,
            ..ChainConstraints::default()
        };
        let plan = ConstraintAwarePlanner::new(
            TargetArch::X86,
            vec![g.clone()],
            ok.clone(),
            SynthesisGoal::SetRegisters(need.clone()),
        )
        .plan()
        .expect("chain with an acceptable pad word");
        assert_eq!(plan.gadget_addresses(), vec![0x0804_a0a0]);
        assert!(plan.bytes.len() > 8, "the skid forces filler words");

        // 0x21212121 is banned, so no edge out of this gadget can fill its slots.
        let mut banned = BTreeSet::new();
        banned.insert(0x21u8);
        let bad_pad = ChainConstraints {
            bad_bytes: banned,
            pad_word: 0x2121_2121,
            ..ok
        };
        let err = ConstraintAwarePlanner::new(
            TargetArch::X86,
            vec![g.clone()],
            bad_pad,
            SynthesisGoal::SetRegisters(need),
        )
        .plan()
        .expect_err("the pad word is banned so the producer is unusable");
        match err {
            RopError::MissingRegisterTransfer {
                target,
                eliminated_by_bad_bytes,
                ..
            } => {
                assert_eq!(target, DiagnosticReg::new("rbx"));
                assert!(
                    eliminated_by_bad_bytes >= 1,
                    "the pop producer was dropped: its pad slot was unusable"
                );
            }
            other => panic!("unexpected diagnostic: {other}"),
        }
    }

    // ------------------------------------------------------------ scenario 5

    #[test]
    fn stack_alignment_parity_corrected_with_ret_gadget() {
        // pop rdi ; pop rsi ; ret  at 0x400000, bare ret at 0x400010.
        let gadgets = extract(
            TargetArch::X64,
            0x400000,
            &[
                0x5f, 0x5e, 0xc3, // 0x400000 pop rdi ; pop rsi ; ret
                0xc3, // 0x400003 ret
            ],
        );
        let pop2 = gadgets
            .iter()
            .find(|g| g.effect.popped.len() == 2)
            .expect("two-pop gadget");
        assert_eq!(pop2.address, 0x400000);

        let constraints = ChainConstraints {
            stack_alignment: 16,
            ..ChainConstraints::default()
        };
        let plan = ConstraintAwarePlanner::new(
            TargetArch::X64,
            gadgets.clone(),
            constraints,
            SynthesisGoal::Call {
                target: 0x400020,
                args: vec![0x6161_6161_6161_6161, 0x6262_6262_6262_6262],
            },
        )
        .plan()
        .expect("aligned call");
        // The blob also yields a bare `ret` at 0x400002: the 0xc3 terminator of
        // the pop/pop/ret gadget is itself a gadget, and it is the
        // lexicographically smallest slip available. Without it the chain would
        // be 4 words (32 bytes) and enter the callee with rsp % 16 == 0.
        assert!(
            plan.gadget_addresses().contains(&0x400002),
            "alignment slip ret must be inserted, got {:?}",
            plan.gadget_addresses()
        );
        assert_eq!(
            plan.bytes.len() % 16,
            8,
            "rsp at the dispatched entry point must satisfy the ABI residue"
        );
        assert_eq!(
            plan.bytes,
            concat(
                TargetArch::X64,
                &[
                    0x400000,
                    0x6161_6161_6161_6161,
                    0x6262_6262_6262_6262,
                    0x400002, // parity slip
                    0x400020, // dispatched target
                ]
            )
        );
    }

    #[test]
    fn already_aligned_chain_gets_no_slip_gadget() {
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x5f, 0xc3, 0xc3]);
        let constraints = ChainConstraints {
            stack_alignment: 16,
            ..ChainConstraints::default()
        };
        let plan = ConstraintAwarePlanner::new(
            TargetArch::X64,
            gadgets,
            constraints,
            SynthesisGoal::Call {
                target: 0x400020,
                args: vec![0x6161_6161_6161_6161],
            },
        )
        .plan()
        .expect("one pop plus target is already aligned");
        assert_eq!(plan.gadget_addresses(), vec![0x400000]);
        assert_eq!(plan.bytes.len(), 24);
        assert_eq!(plan.bytes.len() % 16, 8);
    }

    #[test]
    fn unaligned_stack_without_slip_gadget_is_structured() {
        // A 32-bit fixture, where the ABI wants rsp % 16 == 12 at the first
        // instruction of the callee. A chain of k gadgets each consuming r
        // words plus the one-word dispatch slot is 4(k(r - 1) + r + 1) bytes,
        // so with the single three-pop gadget here (r = 4) every chain is
        // 16k + 4 bytes and the residue can only ever be 4: 12 is unreachable
        // whatever the chain length. The fixture keeps just that gadget,
        // because the same blob also yields suffix gadgets (a bare `ret`) that
        // would each shift the residue by one word.
        let base = 0x0804_a056;
        let mut gadgets = extract(TargetArch::X86, base, &[0x58, 0x59, 0x5a, 0xc3]);
        gadgets.retain(|g| g.address == base);
        assert_eq!(
            gadgets.len(),
            1,
            "the fixture needs exactly one three-pop gadget"
        );
        assert_eq!(gadgets[0].effect.popped.len(), 3);
        assert!(
            gadgets.iter().all(|g| !g.effect.popped.is_empty()),
            "the fixture must leave no bare ret behind"
        );
        let constraints = ChainConstraints {
            stack_alignment: 16,
            ..ChainConstraints::default()
        };
        let err = ConstraintAwarePlanner::new(
            TargetArch::X86,
            gadgets,
            constraints,
            SynthesisGoal::Call {
                target: 0x0804_c0d0,
                args: Vec::new(),
            },
        )
        .plan()
        .expect_err("no gadget can reach the ABI residue");
        match err {
            RopError::UnalignedStack {
                required,
                actual_mod,
                missing_ret_gadget,
            } => {
                assert_eq!(required, 16);
                assert_eq!(actual_mod, 4, "every chain here leaves rsp % 16 == 4");
                assert!(missing_ret_gadget);
            }
            other => panic!("unexpected diagnostic: {other}"),
        }
    }

    // ------------------------------------------------------------ scenario 6

    #[test]
    fn impossible_goal_reports_missing_register_transfer() {
        // Only pop rax exists; rdx can never be reached.
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x58, 0xc3]);
        let mut need = BTreeMap::new();
        need.insert(Reg::Rdx, 0x1122_3344_5566_7788u64);
        let constraints = ChainConstraints {
            stack_alignment: 0,
            ..ChainConstraints::default()
        };
        let err = ConstraintAwarePlanner::new(
            TargetArch::X64,
            gadgets,
            constraints,
            SynthesisGoal::SetRegisters(need),
        )
        .plan()
        .expect_err("rdx is unreachable");
        match err {
            RopError::MissingRegisterTransfer {
                target,
                available_sources,
                eliminated_by_bad_bytes,
            } => {
                assert_eq!(target, DiagnosticReg::new("rdx"));
                assert!(
                    available_sources.is_empty(),
                    "no transfer exists, got {available_sources:?}"
                );
                assert_eq!(eliminated_by_bad_bytes, 0);
            }
            other => panic!("unexpected diagnostic: {other}"),
        }
    }

    #[test]
    fn call_target_with_bad_byte_reports_conflict() {
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x5f, 0xc3]);
        let mut bad = BTreeSet::new();
        bad.insert(0x00u8);
        let constraints = ChainConstraints {
            bad_bytes: bad,
            stack_alignment: 16,
            ..ChainConstraints::default()
        };
        let err = ConstraintAwarePlanner::new(
            TargetArch::X64,
            gadgets,
            constraints,
            SynthesisGoal::Call {
                target: 0x400000, // embeds nulls once encoded
                args: vec![0x6161_6161_6161_6161],
            },
        )
        .plan()
        .expect_err("call address embeds null bytes");
        match err {
            RopError::BadByteConflict { context, byte } => {
                assert_eq!(byte, 0x00);
                assert!(context.contains("call"), "context was {context}");
            }
            other => panic!("unexpected diagnostic: {other}"),
        }
    }

    #[test]
    fn over_budget_chain_reports_length_exceeded() {
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x5f, 0xc3]);
        let constraints = ChainConstraints {
            max_bytes: Some(8),
            stack_alignment: 0,
            ..ChainConstraints::default()
        };
        let err = ConstraintAwarePlanner::new(
            TargetArch::X64,
            gadgets,
            constraints,
            SynthesisGoal::SetRegisters(BTreeMap::from([(Reg::Rdi, 0x6161_6161_6161_6161u64)])),
        )
        .plan()
        .expect_err("one pop plus its immediate is 16 bytes, the budget is 8");
        match err {
            RopError::LengthExceeded {
                max_bytes,
                actual_bytes,
            } => {
                assert_eq!(max_bytes, 8);
                assert_eq!(actual_bytes, 16);
            }
            other => panic!("unexpected diagnostic: {other}"),
        }
    }

    #[test]
    fn syscall_goal_sets_number_and_args_and_ends_on_syscall() {
        // pop rdi ; syscall   and   pop rax ; syscall   and   xor eax, eax ; ret
        let gadgets = extract(
            TargetArch::X64,
            0x400000,
            &[
                0x5f, 0x0f, 0x05, // 0x400000 pop rdi ; syscall
                0x58, 0x0f, 0x05, // 0x400003 pop rax ; syscall
                0x31, 0xc0, 0xc3, // 0x400006 xor eax, eax ; ret
            ],
        );
        let constraints = ChainConstraints {
            stack_alignment: 0,
            ..ChainConstraints::default()
        };
        let plan = ConstraintAwarePlanner::new(
            TargetArch::X64,
            gadgets,
            constraints,
            SynthesisGoal::Syscall {
                number: 0,
                args: vec![0x6161_6161_6161_6161],
            },
        )
        .plan()
        .expect("read-like syscall");
        assert!(is_syscall_like(
            &plan
                .gadgets
                .last()
                .expect("terminal gadget")
                .effect
                .terminal
        ));
        // rax = 0 comes from `xor eax, eax ; ret`, rdi from the terminating
        // `pop rdi ; syscall`. `pop rax ; syscall` at 0x400003 is redundant
        // here, and a syscall gadget can never sit mid-chain, so the cheapest
        // legal chain is two gadgets, not three.
        assert_eq!(
            plan.gadget_addresses(),
            vec![0x400006, 0x400000],
            "number gadget, then the terminating pop rdi ; syscall"
        );
        assert_eq!(
            plan.bytes,
            concat(
                TargetArch::X64,
                &[0x400006, 0x400000, 0x6161_6161_6161_6161]
            )
        );
        assert_eq!(plan.bytes.len(), 24);
    }

    #[test]
    fn write_mem_uses_mov_to_reg_indirect() {
        // pop rdi ; ret ; pop rax ; ret ; mov qword ptr [rdi], rax ; ret
        let gadgets = extract(
            TargetArch::X64,
            0x400000,
            &[
                0x5f, 0xc3, // 0x400000 pop rdi ; ret
                0x58, 0xc3, // 0x400002 pop rax ; ret
                0x48, 0x89, 0x07, 0xc3, // 0x400004 mov [rdi], rax ; ret
            ],
        );
        let constraints = ChainConstraints {
            stack_alignment: 0,
            ..ChainConstraints::default()
        };
        let plan = ConstraintAwarePlanner::new(
            TargetArch::X64,
            gadgets,
            constraints,
            SynthesisGoal::WriteMem {
                addr: 0x0060_1000_6010,
                data: b"AAAAAAAA".to_vec(),
            },
        )
        .plan()
        .expect("single 8-byte store");
        assert_eq!(
            plan.gadget_addresses(),
            vec![0x400000, 0x400002, 0x400004],
            "base register, value register, then the store gadget"
        );
        assert_eq!(
            plan.bytes,
            concat(
                TargetArch::X64,
                &[
                    0x400000,
                    0x0060_1000_6010,
                    0x400002,
                    0x4141_4141_4141_4141,
                    0x400004
                ]
            )
        );
    }

    #[test]
    fn stack_pivot_sets_pivot_register() {
        // xchg rsp, rax ; ret  preceded by pop rax ; ret
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x58, 0xc3, 0x48, 0x94, 0xc3]);
        let constraints = ChainConstraints {
            stack_alignment: 0,
            ..ChainConstraints::default()
        };
        let plan = ConstraintAwarePlanner::new(
            TargetArch::X64,
            gadgets,
            constraints,
            SynthesisGoal::StackPivot {
                new_sp: 0x7fff_0000_1000,
            },
        )
        .plan()
        .expect("pivot via xchg rsp, rax");
        assert_eq!(plan.pivot_target, Some(0x7fff_0000_1000));
        assert_eq!(plan.gadget_addresses(), vec![0x400000, 0x400002]);
        assert_eq!(
            plan.bytes,
            concat(TargetArch::X64, &[0x400000, 0x7fff_0000_1000, 0x400002])
        );
    }

    #[test]
    fn srop_execve_lays_down_a_sigreturn_frame() {
        // pop rax ; syscall  and  xor eax, eax ; ret  and  pop rdi ; ret
        let gadgets = extract(
            TargetArch::X64,
            0x400000,
            &[
                0x58, 0x0f, 0x05, // pop rax ; syscall
            ],
        );
        let constraints = ChainConstraints {
            stack_alignment: 0,
            pad_word: 0x4141_4141_4141_4141,
            ..ChainConstraints::default()
        };
        let plan = ConstraintAwarePlanner::new(
            TargetArch::X64,
            gadgets,
            constraints,
            SynthesisGoal::SropExecve {
                binsh_addr: 0x404040,
            },
        )
        .plan()
        .expect("sigreturn one-shot");

        assert_eq!(plan.gadget_addresses(), vec![0x400000]);
        // One address word for the syscall gadget, one word for the rax need
        // (the rt_sigreturn number), then the SROP_FRAME_BYTES signal frame.
        assert_eq!(plan.bytes.len(), 8 + 8 + SROP_FRAME_BYTES);
        let ip_off = plan.srop_frame_offset("ip").expect("ip field");
        assert_eq!(
            u64::from_le_bytes(plan.bytes[ip_off..ip_off + 8].try_into().unwrap()),
            0x400000,
            "the frame resumes on the syscall gadget"
        );
        let ax_off = plan.srop_frame_offset("ax").expect("ax field");
        assert_eq!(
            u64::from_le_bytes(plan.bytes[ax_off..ax_off + 8].try_into().unwrap()),
            EXECVE_NR
        );
        let di_off = plan.srop_frame_offset("di").expect("di field");
        assert_eq!(
            u64::from_le_bytes(plan.bytes[di_off..di_off + 8].try_into().unwrap()),
            0x404040
        );
    }

    // ------------------------------------------------------- serialization

    #[test]
    fn plan_serializes_gadget_addresses_not_instruction_bytes() {
        // `push rax ; ret` (50 c3) has two instruction bytes but dispatches as
        // one pointer-sized address word.
        let gadget = lift(TargetArch::X64, 0x0040_0500, &[0x50, 0xc3]);
        let mut plan = RopChainPlan::new(TargetArch::X64, false, 0);
        let bytes_of_gadget = gadget.bytes.clone();
        plan.add_gadget(gadget);
        assert_eq!(
            plan.bytes,
            vec![0x00, 0x05, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
        assert!(
            !bytes_of_gadget.is_empty(),
            "the instruction encoding must not appear in the payload"
        );
        assert!(!plan.bytes.contains(&0x50));

        // 32-bit targets encode four-byte words.
        let mut plan32 = RopChainPlan::new(TargetArch::X86, false, 0);
        plan32.add_word(0x0804_90a4);
        assert_eq!(plan32.bytes, vec![0xa4, 0x90, 0x04, 0x08]);

        // Big-endian encoding reverses the word.
        let mut be = RopChainPlan::new(TargetArch::AArch64, true, 0);
        be.add_word(0x0000_0000_4141_4141);
        assert_eq!(be.bytes, vec![0, 0, 0, 0, 0x41, 0x41, 0x41, 0x41]);
    }

    #[test]
    fn constraints_default_shape_is_unchanged() {
        let constraints = ChainConstraints::default();
        assert!(constraints.bad_bytes.is_empty());
        assert!(!constraints.alphanumeric_only);
        assert_eq!(constraints.max_bytes, None);
        assert!(constraints.preserve_regs.is_empty());
        assert_eq!(constraints.stack_alignment, 16);
        assert_eq!(constraints.pad_word, 0x4141_4141_4141_4141);
        assert!(RopChainPlan::default().is_empty());
        assert_eq!(RopChainPlan::default().len(), 0);
    }

    #[test]
    fn is_alphanumeric_boundaries() {
        assert!(is_alphanumeric(b'a'));
        assert!(is_alphanumeric(b'Z'));
        assert!(is_alphanumeric(b'5'));
        assert!(!is_alphanumeric(0x00));
        assert!(!is_alphanumeric(b'\n'));
        assert!(!is_alphanumeric(b' '));
    }

    #[test]
    fn deterministic_output_across_repeated_runs() {
        let build = || {
            extract(
                TargetArch::X64,
                0x400000,
                &[
                    0x58, 0xc3, // pop rax ; ret
                    0x5f, 0xc3, // pop rdi ; ret
                    0x48, 0x89, 0xf7, 0xc3, // mov rdi, rsi ; ret
                    0x5e, 0xc3, // pop rsi ; ret
                ],
            )
        };
        let goal =
            || SynthesisGoal::SetRegisters(BTreeMap::from([(Reg::Rdi, 0x4142_4344_4546_4748u64)]));
        let constraints = ChainConstraints {
            stack_alignment: 0,
            ..ChainConstraints::default()
        };
        let first =
            ConstraintAwarePlanner::new(TargetArch::X64, build(), constraints.clone(), goal())
                .plan()
                .expect("first");
        for _ in 0..3 {
            let again =
                ConstraintAwarePlanner::new(TargetArch::X64, build(), constraints.clone(), goal())
                    .plan()
                    .expect("repeat");
            assert_eq!(first.bytes, again.bytes);
            assert_eq!(first.gadget_addresses(), again.gadget_addresses());
        }
    }
}
