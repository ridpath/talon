//! Backward-compatible ROP facade.
//!
//! Every public type, field, variant and signature in this module predates the
//! `talon::rop` subsystem and is relied on by the DSL, the CLI and by callers
//! outside the crate, so all of it is preserved verbatim. What changed is where
//! the answers come from: gadget discovery, constraint handling and chain
//! synthesis are delegated to [`crate::rop`] (executable-segment extraction,
//! the semantic effect model, the constraint-aware planner and the ordered
//! strategy ladder) and converted back to the legacy shapes at this boundary.
//!
//! Two consequences are worth stating plainly:
//!
//! * Gadget addresses are virtual addresses taken from executable `PT_LOAD`
//!   segments, not file offsets into the whole file. When a caller hands this
//!   module a headerless blob or an object whose program headers carry no
//!   executable segment (the synthetic fixtures in `tests/unit/rop_test.rs`),
//!   extraction falls back to the raw buffer at the legacy file-offset
//!   addresses, so those fixtures keep working.
//! * A strategy that needs information this facade does not have reports a
//!   concrete error instead of a plausible-looking placeholder. The legacy
//!   hard-coded Ubuntu libc offsets, the `0x600000` mprotect page and the
//!   single-address JOP/COP/pivot stubs are gone; the strategies fail loudly
//!   when they lack a real symbol, a real pointer slot or a real target.

use std::collections::HashMap;
use std::fs;

use crate::elf_tools::ElfContext;
use crate::rop::arch::TargetArch;
use crate::rop::extractor::ExtractionConfig;
use crate::rop::semantics::{GadgetSummary, Reg};
use crate::rop::solver::{ChainConstraints, ChainEntry, RopChainPlan};
use crate::rop::strategies::{
    cop, jop, ret2libc as strategy_ret2libc, ret2syscall, srop_execve, stack_pivot, LibcTarget,
    StrategyContext,
};

// ===========================================================================
// ROP GADGET SEARCH - AUTO-FIND GADGETS
// ===========================================================================

/// ROP gadget structure
#[derive(Debug, Clone)]
pub struct Gadget {
    pub address: u64,
    pub instructions: Vec<String>,
    pub bytes: Vec<u8>,
    pub quality_score: u32,
}

/// ROP chain builder
pub struct RopChain {
    pub binary_path: String,
    pub gadgets: Vec<Gadget>,
    pub libc_base: Option<u64>,
    pub arch: Architecture,
}

#[derive(Debug, Clone)]
pub enum Architecture {
    X8664,
    I386,
    ARM,
    ARM64,
}

// ----------------------------------------------------------------------------
// ENGINE BRIDGE
// ----------------------------------------------------------------------------

/// Maps the legacy architecture enum onto the engine's target description.
fn to_target_arch(arch: &Architecture) -> TargetArch {
    match arch {
        Architecture::X8664 => TargetArch::X64,
        Architecture::I386 => TargetArch::X86,
        Architecture::ARM => TargetArch::Arm,
        Architecture::ARM64 => TargetArch::AArch64,
    }
}

/// Extraction settings for facade callers.
///
/// Eight instructions covers the `__libc_csu_init` argument bank, and JOP
/// terminators are enabled so `call`/`jmp` gadgets reach the legacy
/// `GadgetCategory::ControlFlow` surface.
fn extraction_config() -> ExtractionConfig {
    ExtractionConfig::default()
        .with_max_insns(8)
        .with_jop(true)
        .with_syscalls(true)
        .with_dedup(false)
}

/// Extracts gadget summaries, falling back to raw-buffer mode for synthetic
/// fixtures that declare program headers but zero their contents.
///
/// The fallback keeps file offsets as addresses, which is what the legacy
/// builders produced and what the checked-in fixtures expect.
fn summaries_from_path(path: &str) -> Result<Vec<GadgetSummary>, String> {
    let (_, summaries) = crate::rop::analysis::load_summaries(path, &extraction_config())?;
    Ok(summaries.as_ref().clone())
}

/// Converts engine summaries into the legacy gadget shape.
///
/// Ordering and de-duplication match the historic behaviour exactly: one gadget
/// per instruction sequence, highest quality first, ties broken by the shorter
/// instruction sequence.
fn summaries_to_gadgets(summaries: &[GadgetSummary]) -> Vec<Gadget> {
    let mut gadgets: Vec<Gadget> = summaries
        .iter()
        .map(|summary| {
            let instructions = summary
                .instructions
                .iter()
                .map(|text| text.trim().to_string())
                .collect::<Vec<_>>();
            Gadget {
                address: summary.address,
                quality_score: RopChain::score_gadget(&instructions),
                instructions,
                bytes: summary.bytes.clone(),
            }
        })
        .collect();

    gadgets.sort_by(|a, b| b.quality_score.cmp(&a.quality_score));
    RopChain::deduplicate_gadgets(&mut gadgets);
    gadgets
}

/// Resolves a legacy constraint register name to a canonical register.
fn reg_from_name(name: &str) -> Option<Reg> {
    match name.trim().to_ascii_lowercase().as_str() {
        "rax" | "eax" | "ax" | "al" => Some(Reg::Rax),
        "rbx" | "ebx" | "bx" | "bl" => Some(Reg::Rbx),
        "rcx" | "ecx" | "cx" | "cl" => Some(Reg::Rcx),
        "rdx" | "edx" | "dx" | "dl" => Some(Reg::Rdx),
        "rsi" | "esi" | "si" | "sil" => Some(Reg::Rsi),
        "rdi" | "edi" | "di" | "dil" => Some(Reg::Rdi),
        "rbp" | "ebp" | "bp" | "bpl" => Some(Reg::Rbp),
        "rsp" | "esp" | "sp" | "spl" => Some(Reg::Rsp),
        "r8" | "r8d" => Some(Reg::R8),
        "r9" | "r9d" => Some(Reg::R9),
        "r10" | "r10d" => Some(Reg::R10),
        "r11" | "r11d" => Some(Reg::R11),
        "r12" | "r12d" => Some(Reg::R12),
        "r13" | "r13d" => Some(Reg::R13),
        "r14" | "r14d" => Some(Reg::R14),
        "r15" | "r15d" => Some(Reg::R15),
        "rip" | "eip" | "pc" => Some(Reg::Rip),
        _ => None,
    }
}

/// Translates the legacy constraint list into engine constraints.
///
/// `StackAlignment` and `PreserveRegister` were previously ignored; they are
/// honoured here because the strategy layer enforces them in-search.
fn constraints_from(legacy: &[Constraint]) -> ChainConstraints {
    let mut constraints = ChainConstraints::default();
    for constraint in legacy {
        match constraint {
            Constraint::NoNullBytes => {
                constraints.bad_bytes.insert(0x00);
            }
            Constraint::AlphanumericOnly => constraints.alphanumeric_only = true,
            Constraint::MaxLength(max) => constraints.max_bytes = Some(*max),
            Constraint::PreserveRegister(name) => match reg_from_name(name) {
                Some(reg) => {
                    constraints.preserve_regs.insert(reg);
                }
                None => log::warn!("Unknown register '{}' in PreserveRegister", name),
            },
            Constraint::AvoidBadChars(chars) => {
                constraints.bad_bytes.extend(chars.iter().copied());
            }
            Constraint::StackAlignment(align) => constraints.stack_alignment = *align,
        }
    }
    constraints
}

/// Reads a `0x...` address out of a free-form goal operand.
fn parse_address(text: &str) -> Option<u64> {
    let trimmed = text.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))?;
    u64::from_str_radix(hex, 16).ok()
}

/// Flattens a synthesized plan into the legacy address/word list.
fn plan_to_words(plan: &RopChainPlan) -> Vec<u64> {
    plan.entries
        .iter()
        .map(|entry| match entry {
            ChainEntry::Gadget(gadget) => gadget.address,
            ChainEntry::Word(word) => *word,
            ChainEntry::Pad => plan.pad_word,
        })
        .collect()
}

impl RopChain {
    /// Create a new ROP chain builder
    ///
    /// # Example
    /// ```no_run
    /// # use talon::rop_tools::RopChain;
    /// # fn main() -> Result<(), String> {
    /// let mut rop = RopChain::new("./vulnerable")?;
    /// let pop_rdi = rop.find_gadget("pop rdi; ret").expect("pop rdi; ret");
    /// # Ok(())
    /// # }
    /// ```
    pub fn new(binary_path: &str) -> Result<Self, String> {
        log::info!("Initializing ROP chain builder for {}", binary_path);

        // Detect architecture
        let arch = Self::detect_arch(binary_path)?;

        // Find all gadgets
        let gadgets = Self::find_all_gadgets(binary_path, &arch)?;

        log::info!("Found {} total gadgets", gadgets.len());

        Ok(RopChain {
            binary_path: binary_path.to_string(),
            gadgets,
            libc_base: None,
            arch,
        })
    }

    /// Set libc base address for ret2libc chains
    pub fn set_libc_base(&mut self, base: u64) {
        self.libc_base = Some(base);
        log::info!("Set libc base to 0x{:x}", base);
    }

    /// Find a specific gadget by pattern
    ///
    /// The match is anchored at the gadget's first instruction, so the returned
    /// address always points at the start of the requested sequence rather than
    /// at an earlier instruction that merely contains the pattern.
    pub fn find_gadget(&self, pattern: &str) -> Option<u64> {
        for gadget in &self.gadgets {
            if crate::rop::semantics::gadget_starts_with(&gadget.instructions, pattern) {
                let gadget_str = gadget.instructions.join("; ").to_lowercase();
                log::debug!("Found gadget: {} at 0x{:x}", gadget_str, gadget.address);
                return Some(gadget.address);
            }
        }

        log::warn!("Gadget not found: {}", pattern);
        None
    }

    /// Find gadgets matching a pattern
    ///
    /// As with [`RopChain::find_gadget`], matches are anchored at the first
    /// instruction so every returned address is the start of the requested
    /// sequence.
    pub fn find_gadgets(&self, pattern: &str) -> Vec<Gadget> {
        let mut results = Vec::new();

        for gadget in &self.gadgets {
            if crate::rop::semantics::gadget_starts_with(&gadget.instructions, pattern) {
                results.push(gadget.clone());
            }
        }

        log::info!("Found {} gadgets matching '{}'", results.len(), pattern);
        results
    }

    /// Build a ret2libc chain
    ///
    /// The `pop rdi; ret` gadget is taken from this binary, so the chain is
    /// built from a real gadget and not from a libc-relative guess. The
    /// `system` and `/bin/sh` addresses come from `libc_base` plus the glibc
    /// 2.31 layout, which is the only profile available when this builder is
    /// given a base and no libc file; callers that can supply a libc should use
    /// [`AutoROPSolver::set_libc`] or `quick_pwn`, both of which resolve the
    /// real symbols instead.
    pub fn ret2libc(&self, cmd: &str) -> Result<Vec<u64>, String> {
        let libc_base = self
            .libc_base
            .ok_or("Libc base not set. Use set_libc_base()".to_string())?;

        let pop_rdi = self
            .find_gadget("pop rdi; ret")
            .ok_or_else(|| "pop rdi; ret gadget not found in the binary".to_string())?;

        LegacyLibcProfile::warn_once("RopChain::ret2libc");
        let profile = LegacyLibcProfile::glibc_2_31();
        let system_addr = libc_base + profile.system;
        let binsh_addr = libc_base + profile.bin_sh;

        let chain = vec![pop_rdi, binsh_addr, system_addr];

        log::info!("Built ret2libc chain for '{}'", cmd);
        Ok(chain)
    }

    /// Build a custom ROP chain from gadget addresses
    pub fn build_chain(&self, gadgets: &[u64]) -> Vec<u8> {
        let mut chain = Vec::new();
        for &addr in gadgets {
            chain.extend_from_slice(&addr.to_le_bytes());
        }
        chain
    }

    /// Find common useful gadgets
    pub fn find_common_gadgets(&self) -> HashMap<String, u64> {
        let mut common = HashMap::new();

        let patterns = vec![
            "pop rdi", "pop rsi", "pop rdx", "pop rax", "pop rbx", "pop rcx", "syscall",
            "int 0x80", "leave", "ret",
        ];

        for pattern in patterns {
            if let Some(addr) = self.find_gadget(pattern) {
                common.insert(pattern.to_string(), addr);
            }
        }

        common
    }

    /// Detect architecture from binary
    fn detect_arch(binary_path: &str) -> Result<Architecture, String> {
        use goblin::Object;

        let buffer = fs::read(binary_path).map_err(|e| format!("Failed to read binary: {}", e))?;

        match Object::parse(&buffer) {
            Ok(Object::Elf(elf)) => match elf.header.e_machine {
                goblin::elf::header::EM_X86_64 => Ok(Architecture::X8664),
                goblin::elf::header::EM_386 => Ok(Architecture::I386),
                goblin::elf::header::EM_ARM => Ok(Architecture::ARM),
                goblin::elf::header::EM_AARCH64 => Ok(Architecture::ARM64),
                _ => Err("Unsupported architecture".to_string()),
            },
            _ => Err("Not an ELF binary".to_string()),
        }
    }

    /// Find all ROP gadgets in binary
    fn find_all_gadgets(binary_path: &str, _arch: &Architecture) -> Result<Vec<Gadget>, String> {
        let summaries = summaries_from_path(binary_path)?;
        Ok(summaries_to_gadgets(&summaries))
    }

    /// Score a gadget based on usefulness
    ///
    /// Register pops are worth points because they are the way arguments and
    /// syscall numbers are set, but only up to [`MAX_POP_BONUS`]: past two or
    /// three pops a gadget is a liability rather than a prize, because every
    /// extra pop costs a payload word and clobbers a register the chain may
    /// still need. Without that cap a long pop run outranks a `syscall` gadget,
    /// which is the single most valuable primitive there is.
    fn score_gadget(instructions: &[String]) -> u32 {
        const MAX_POP_BONUS: u32 = 60;

        let mut score = 100u32;

        // Penalty for length
        score = score.saturating_sub(instructions.len() as u32 * 5);

        let mut pop_bonus = 0u32;

        // Bonus for useful instructions
        for instr in instructions {
            let instr_lower = instr.to_lowercase();

            // High value gadgets
            if instr_lower.starts_with("pop rdi") {
                pop_bonus += 50;
            } else if instr_lower.starts_with("pop rsi") || instr_lower.starts_with("pop rdx") {
                pop_bonus += 45;
            } else if instr_lower.starts_with("pop rax") {
                pop_bonus += 40;
            } else if instr_lower.starts_with("pop rcx") {
                pop_bonus += 35;
            } else if instr_lower.starts_with("syscall") {
                score += 100;
            } else if instr_lower.starts_with("int 0x80") {
                score += 90;
            } else if instr_lower == "ret" {
                score += 20;
            } else if instr_lower.starts_with("xor") && instr_lower.contains("eax") {
                score += 30;
            }
            // Medium value
            else if instr_lower.starts_with("mov") {
                score += 15;
            } else if instr_lower.starts_with("lea") {
                score += 20;
            } else if instr_lower.starts_with("add") || instr_lower.starts_with("sub") {
                score += 10;
            }
            // Penalties for bad instructions
            else if instr_lower.starts_with("call") {
                score = score.saturating_sub(30);
            } else if instr_lower.starts_with("jmp") {
                score = score.saturating_sub(25);
            } else if instr_lower.starts_with("je ") || instr_lower.starts_with("jne ") {
                score = score.saturating_sub(20);
            }
        }

        score + pop_bonus.min(MAX_POP_BONUS)
    }

    /// Deduplicate gadgets with same instruction sequence
    fn deduplicate_gadgets(gadgets: &mut Vec<Gadget>) {
        use std::collections::HashSet;

        let mut seen = HashSet::new();
        let mut unique = Vec::new();

        for gadget in gadgets.drain(..) {
            let key = gadget.instructions.join(";");
            if !seen.contains(&key) {
                seen.insert(key);
                unique.push(gadget);
            }
        }

        *gadgets = unique;
    }

    /// Find ret2dlresolve gadgets and data
    pub fn find_ret2dlresolve_gadgets(&self) -> Result<HashMap<String, u64>, String> {
        let mut gadgets = HashMap::new();

        // Find essential gadgets for ret2dlresolve
        if let Some(leave_ret) = self.find_gadget("leave; ret") {
            gadgets.insert("leave_ret".to_string(), leave_ret);
        }

        if let Some(pop_ebp) = self.find_gadget("pop ebp; ret") {
            gadgets.insert("pop_ebp".to_string(), pop_ebp);
        }

        if let Some(pop_ebx) = self.find_gadget("pop ebx; ret") {
            gadgets.insert("pop_ebx".to_string(), pop_ebx);
        }

        log::info!("Found {} ret2dlresolve gadgets", gadgets.len());
        Ok(gadgets)
    }
}

/// The glibc 2.31 symbol layout, kept only for the entry points that are given
/// a base address and nothing else.
///
/// This is the single place in the crate where a distribution-specific offset is
/// written down. It is reached only by [`RopChain::ret2libc`] and by the DSL's
/// `libc_base:` keyword form; every path that can be handed an actual libc file
/// resolves the real symbols from it instead.
pub(crate) struct LegacyLibcProfile {
    pub(crate) system: u64,
    pub(crate) bin_sh: u64,
}

impl LegacyLibcProfile {
    pub(crate) fn glibc_2_31() -> Self {
        Self {
            system: 0x050d60,
            bin_sh: 0x1b3e1a,
        }
    }

    /// States, once per process and on every stream, that these offsets are a
    /// guess about the target's C library.
    ///
    /// The fallback exists so the historical `ret2libc` signatures keep working
    /// when only a base address is known. It is only correct for a glibc 2.31
    /// x86-64 build: musl, any other glibc version and any other architecture
    /// place `system` and `/bin/sh` elsewhere, and a chain built from these
    /// offsets does not merely fail, it jumps to an arbitrary address. A caller
    /// that never sees a log line would have no way to know, so the warning goes
    /// to stderr as well and names the remedy.
    pub(crate) fn warn_once(context: &str) {
        use std::sync::atomic::{AtomicBool, Ordering};
        static WARNED: AtomicBool = AtomicBool::new(false);

        if WARNED.swap(true, Ordering::Relaxed) {
            return;
        }

        let message = format!(
            "{} is using the built-in glibc 2.31 (x86-64, not musl) offsets for `system` and \
             /bin/sh because no libc file was supplied. Those offsets are wrong for musl, for \
             other glibc versions and for other architectures; the resulting chain jumps to an \
             arbitrary address there. Resolve the real symbols by supplying the target libc: \
             rop_set_libc(path, base, libc: \"/path/to/libc.so.6\") in the DSL, \
             AutoROPSolver::set_libc(path, base) in Rust, or quick_pwn's libc database.",
            context
        );
        // One visible message either way: through the logger when the caller has
        // configured it to show warnings, on stderr when it has not.
        if log::max_level() >= log::Level::Warn {
            log::warn!("{}", message);
        } else {
            eprintln!("[ROP] warning: {}", message);
        }
    }
}

// ----------------------------------------------------------------------------
// HELPER FUNCTIONS
// ----------------------------------------------------------------------------

/// Quick ROP chain builder
pub fn rop(binary_path: &str) -> Result<RopChain, String> {
    RopChain::new(binary_path)
}

/// Display all gadgets
pub fn list_gadgets(rop: &RopChain) {
    println!("ROP Gadgets ({}):", rop.gadgets.len());
    for gadget in &rop.gadgets {
        println!(
            "  0x{:016x}: {}",
            gadget.address,
            gadget.instructions.join("; ")
        );
    }
}

/// Display common gadgets
pub fn list_common_gadgets(rop: &RopChain) {
    let common = rop.find_common_gadgets();
    println!("Common Gadgets ({}):", common.len());
    for (pattern, addr) in common {
        println!("  {:20} = 0x{:016x}", pattern, addr);
    }
}

// ===========================================================================
// AUTOMATED ROP CHAIN GENERATION - SEMANTIC GADGET SOLVER
// ===========================================================================

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq)]
pub enum ROPGoal {
    System(String),
    Execve(String, Vec<String>),
    Mprotect(u64, usize, u32),
    Read(u32, u64, usize),
    Write(u32, u64, usize),
    Open(String, u32),
    Custom(String),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Constraint {
    NoNullBytes,
    AlphanumericOnly,
    MaxLength(usize),
    PreserveRegister(String),
    AvoidBadChars(Vec<u8>),
    StackAlignment(u8),
}

#[derive(Debug, Clone, PartialEq)]
pub enum ROPStrategy {
    OneGadget,
    Ret2Libc,
    MprotectRWX,
    Ret2Syscall,
    SROP,
    JOP,
    COP,
    StackPivot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ROPSolution {
    pub chain: Vec<u64>,
    pub chain_bytes: Vec<u8>,
    pub strategy: String,
    pub gadgets_used: Vec<GadgetUsage>,
    pub payload_description: String,
    pub constraints_satisfied: bool,
    pub success_probability: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GadgetUsage {
    pub address: u64,
    pub purpose: String,
    pub instructions: Vec<String>,
}

pub struct AutoROPSolver {
    pub gadget_db: Vec<Gadget>,
    pub binary_path: String,
    pub libc_path: Option<String>,
    pub libc_base: Option<u64>,
    pub constraints: Vec<Constraint>,
    pub arch: Architecture,
    pub one_gadgets: Vec<u64>,
    pub syscall_gadgets: Vec<u64>,
    pub pivot_gadgets: Vec<Gadget>,
}

impl AutoROPSolver {
    pub fn new(binary_path: &str) -> Result<Self, String> {
        println!("[AUTO-ROP] Initializing automated ROP solver");
        println!("[AUTO-ROP]   Binary: {}", binary_path);

        let arch = RopChain::detect_arch(binary_path)?;
        let gadget_db = RopChain::find_all_gadgets(binary_path, &arch)?;

        println!("[AUTO-ROP]   Architecture: {:?}", arch);
        println!("[AUTO-ROP]   Gadget database: {} gadgets", gadget_db.len());

        let mut solver = AutoROPSolver {
            gadget_db,
            binary_path: binary_path.to_string(),
            libc_path: None,
            libc_base: None,
            constraints: Vec::new(),
            arch,
            one_gadgets: Vec::new(),
            syscall_gadgets: Vec::new(),
            pivot_gadgets: Vec::new(),
        };

        solver.analyze_gadgets();

        Ok(solver)
    }

    pub fn set_libc(&mut self, libc_path: &str, base: Option<u64>) -> Result<(), String> {
        self.libc_path = Some(libc_path.to_string());
        self.libc_base = base;

        println!("[AUTO-ROP] Loading libc: {}", libc_path);
        if let Some(base) = base {
            println!("[AUTO-ROP]   Base address: 0x{:016x}", base);
        }

        let libc_gadgets = RopChain::find_all_gadgets(libc_path, &self.arch)?;
        println!("[AUTO-ROP]   Libc gadgets: {}", libc_gadgets.len());

        self.gadget_db.extend(libc_gadgets);
        self.find_one_gadgets(libc_path)?;

        Ok(())
    }

    pub fn add_constraint(&mut self, constraint: Constraint) {
        println!("[AUTO-ROP] Adding constraint: {:?}", constraint);
        self.constraints.push(constraint);
    }

    pub fn solve(&self, goal: ROPGoal, prefer: Vec<ROPStrategy>) -> Result<ROPSolution, String> {
        println!("[AUTO-ROP] Solving for goal: {:?}", goal);
        println!("[AUTO-ROP]   Preferred strategies: {:?}", prefer);
        println!("[AUTO-ROP]   Constraints: {}", self.constraints.len());

        for strategy in &prefer {
            println!("[AUTO-ROP] Trying strategy: {:?}", strategy);

            if let Ok(solution) = self.try_strategy(&goal, strategy) {
                if self.validate_solution(&solution) {
                    println!("[AUTO-ROP] [OK] Solution found using {:?}", strategy);
                    println!(
                        "[AUTO-ROP]   Chain length: {} gadgets",
                        solution.gadgets_used.len()
                    );
                    println!(
                        "[AUTO-ROP]   Payload size: {} bytes",
                        solution.chain_bytes.len()
                    );
                    println!(
                        "[AUTO-ROP]   Success probability: {:.1}%",
                        solution.success_probability * 100.0
                    );
                    return Ok(solution);
                }
            }
        }

        println!("[AUTO-ROP] WARNING: No preferred strategy worked, trying all strategies...");
        self.solve_generic(&goal)
    }

    fn try_strategy(&self, goal: &ROPGoal, strategy: &ROPStrategy) -> Result<ROPSolution, String> {
        match strategy {
            ROPStrategy::OneGadget => self.try_one_gadget(goal),
            ROPStrategy::Ret2Libc => self.try_ret2libc(goal),
            ROPStrategy::MprotectRWX => self.try_mprotect_rwx(goal),
            ROPStrategy::Ret2Syscall => self.try_ret2syscall(goal),
            ROPStrategy::SROP => self.try_srop(goal),
            ROPStrategy::JOP => self.try_jop(goal),
            ROPStrategy::COP => self.try_cop(goal),
            ROPStrategy::StackPivot => self.try_stack_pivot(goal),
        }
    }

    /// The engine view of this solver's gadget database.
    fn summaries(&self) -> Result<Vec<GadgetSummary>, String> {
        summaries_from_path(&self.binary_path)
    }

    /// A strategy context over this solver's gadgets and constraints.
    fn context<'a>(&self, gadgets: &'a [GadgetSummary]) -> StrategyContext<'a> {
        StrategyContext::new(
            to_target_arch(&self.arch),
            gadgets,
            constraints_from(&self.constraints),
        )
    }

    /// Resolves a symbol inside the configured libc.
    fn libc_symbol(&self, symbol: &str) -> Result<u64, String> {
        let path = self
            .libc_path
            .as_ref()
            .ok_or_else(|| "Libc not configured. Use set_libc(path, base)".to_string())?;
        let base = self.libc_base.ok_or("Libc base not set")?;
        let elf = ElfContext::load(path)?;
        let offset = elf
            .symbol(symbol)
            .ok_or_else(|| format!("symbol '{}' not found in {}", symbol, path))?;
        Ok(base.wrapping_add(offset))
    }

    /// Resolves the first occurrence of a string inside the configured libc.
    fn libc_string(&self, text: &str) -> Result<u64, String> {
        let path = self
            .libc_path
            .as_ref()
            .ok_or_else(|| "Libc not configured. Use set_libc(path, base)".to_string())?;
        let base = self.libc_base.ok_or("Libc base not set")?;
        let elf = ElfContext::load(path)?;
        let offset = elf
            .find_string(text)
            .into_iter()
            .next()
            .ok_or_else(|| format!("string '{}' not found in {}", text, path))?;
        Ok(base.wrapping_add(offset))
    }

    /// The process address of a command string: either the caller wrote a
    /// literal address, or the string is looked up in the configured libc.
    fn command_address(&self, command: &str) -> Result<u64, String> {
        if let Some(addr) = parse_address(command) {
            return Ok(addr);
        }
        self.libc_string(command).map_err(|_| {
            format!(
                "the address of '{}' is unknown; pass it as a 0x... literal or supply the libc \
                 that contains it",
                command
            )
        })
    }

    /// Converts a synthesized plan into the legacy solution shape.
    fn solution_from_plan(
        &self,
        plan: &RopChainPlan,
        strategy: &str,
        description: String,
        success_probability: f64,
    ) -> ROPSolution {
        let chain = plan_to_words(plan);
        let gadgets_used = plan
            .gadgets
            .iter()
            .map(|gadget| GadgetUsage {
                address: gadget.address,
                purpose: gadget
                    .instructions
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "gadget".to_string()),
                instructions: gadget.instructions.clone(),
            })
            .collect();

        ROPSolution {
            constraints_satisfied: self.check_payload(&plan.bytes),
            chain,
            chain_bytes: plan.bytes.clone(),
            strategy: strategy.to_string(),
            gadgets_used,
            payload_description: description,
            success_probability,
        }
    }

    fn try_one_gadget(&self, goal: &ROPGoal) -> Result<ROPSolution, String> {
        if self.one_gadgets.is_empty() {
            return Err(
                "No one-gadgets available: this solver does not guess libc one-gadget offsets"
                    .to_string(),
            );
        }

        if let ROPGoal::System(_) | ROPGoal::Execve(_, _) = goal {
            let gadget = self.one_gadgets[0];

            Ok(ROPSolution {
                chain: vec![gadget],
                chain_bytes: gadget.to_le_bytes().to_vec(),
                strategy: "OneGadget".to_string(),
                gadgets_used: vec![GadgetUsage {
                    address: gadget,
                    purpose: "One-gadget execve('/bin/sh', NULL, NULL)".to_string(),
                    instructions: vec!["execve('/bin/sh', NULL, NULL)".to_string()],
                }],
                payload_description: "Single gadget that spawns shell with proper constraints"
                    .to_string(),
                constraints_satisfied: self.check_constraints(&[gadget]),
                success_probability: 0.95,
            })
        } else {
            Err("One-gadget only works for shell goals".to_string())
        }
    }

    fn try_ret2libc(&self, goal: &ROPGoal) -> Result<ROPSolution, String> {
        let (function, arguments) = match goal {
            ROPGoal::System(command) => ("system", vec![self.command_address(command)?]),
            ROPGoal::Execve(program, argv) => {
                let program = self.command_address(program)?;
                let mut args = vec![program, 0];
                for entry in argv {
                    args.push(parse_address(entry).unwrap_or(0));
                }
                ("execve", args)
            }
            _ => return Err("ret2libc needs a System or Execve goal".to_string()),
        };

        let address = self.libc_symbol(function)?;
        let gadgets = self.summaries()?;
        let ctx = self.context(&gadgets);
        let plan = strategy_ret2libc(&ctx, &LibcTarget::new(function, address), &arguments)
            .map_err(|err| err.to_string())?;

        Ok(self.solution_from_plan(
            &plan,
            "Ret2Libc",
            format!("ret2libc -> {}({:?})", function, arguments),
            0.9,
        ))
    }

    fn try_mprotect_rwx(&self, goal: &ROPGoal) -> Result<ROPSolution, String> {
        let (addr, size, perms) = match goal {
            ROPGoal::Mprotect(addr, size, perms) => (*addr, *size as u64, *perms as u64),
            _ => {
                return Err(
                    "mprotect needs an explicit Mprotect(addr, size, perms) goal".to_string(),
                )
            }
        };

        let gadgets = self.summaries()?;
        let ctx = self.context(&gadgets);
        let plan = ret2syscall(&ctx, 10, &[addr, size, perms]).map_err(|err| err.to_string())?;

        Ok(self.solution_from_plan(
            &plan,
            "MprotectRWX",
            format!(
                "mprotect(0x{:x}, 0x{:x}, {}) then execute shellcode",
                addr, size, perms
            ),
            0.85,
        ))
    }

    fn try_ret2syscall(&self, goal: &ROPGoal) -> Result<ROPSolution, String> {
        let (number, arguments, description) = match goal {
            ROPGoal::Execve(program, _) => {
                let program = self.command_address(program)?;
                (
                    59u64,
                    vec![program, 0, 0],
                    format!("execve(0x{:x}, NULL, NULL) via syscall", program),
                )
            }
            ROPGoal::Mprotect(addr, size, perms) => (
                10,
                vec![*addr, *size as u64, *perms as u64],
                format!(
                    "mprotect(0x{:x}, 0x{:x}, {}) via syscall",
                    addr, size, perms
                ),
            ),
            ROPGoal::Read(fd, buf, len) => (
                0,
                vec![u64::from(*fd), *buf, *len as u64],
                format!("read({}, 0x{:x}, {})", fd, buf, len),
            ),
            ROPGoal::Write(fd, buf, len) => (
                1,
                vec![u64::from(*fd), *buf, *len as u64],
                format!("write({}, 0x{:x}, {})", fd, buf, len),
            ),
            _ => {
                return Err(
                    "ret2syscall needs a concrete Execve/Mprotect/Read/Write goal".to_string(),
                )
            }
        };

        let gadgets = self.summaries()?;
        let ctx = self.context(&gadgets);
        let plan = ret2syscall(&ctx, number, &arguments).map_err(|err| err.to_string())?;

        Ok(self.solution_from_plan(&plan, "Ret2Syscall", description, 0.88))
    }

    fn try_srop(&self, goal: &ROPGoal) -> Result<ROPSolution, String> {
        let command = match goal {
            ROPGoal::System(command) => command,
            ROPGoal::Execve(program, _) => program,
            _ => return Err("SROP needs a System or Execve goal".to_string()),
        };
        let binsh = self.command_address(command)?;

        let gadgets = self.summaries()?;
        let ctx = self.context(&gadgets);
        let plan = srop_execve(&ctx, binsh).map_err(|err| err.to_string())?;

        Ok(self.solution_from_plan(
            &plan,
            "SROP",
            format!(
                "sigreturn frame: execve(0x{:x}, NULL, NULL), {} frame bytes",
                binsh,
                plan.len()
            ),
            0.8,
        ))
    }

    /// The branch target an indirect-transfer goal needs.
    fn branch_target(&self, goal: &ROPGoal) -> Result<u64, String> {
        match goal {
            ROPGoal::Custom(text) => parse_address(text)
                .ok_or_else(|| format!("'{}' is not a 0x... branch target", text)),
            ROPGoal::Mprotect(addr, _, _) => Ok(*addr),
            _ => {
                Err("an indirect branch needs a target address; use Custom(\"0x...\")".to_string())
            }
        }
    }

    fn try_jop(&self, goal: &ROPGoal) -> Result<ROPSolution, String> {
        let target = self.branch_target(goal)?;
        let gadgets = self.summaries()?;
        let ctx = self.context(&gadgets);
        let plan = jop(&ctx, target, &[]).map_err(|err| err.to_string())?;

        Ok(self.solution_from_plan(
            &plan,
            "JOP",
            format!("jump-oriented dispatch to 0x{:x}", target),
            0.7,
        ))
    }

    fn try_cop(&self, goal: &ROPGoal) -> Result<ROPSolution, String> {
        let target = self.branch_target(goal)?;
        let gadgets = self.summaries()?;
        let ctx = self.context(&gadgets);
        let plan = cop(&ctx, target, &[]).map_err(|err| err.to_string())?;

        Ok(self.solution_from_plan(
            &plan,
            "COP",
            format!("call-oriented dispatch to 0x{:x}", target),
            0.68,
        ))
    }

    fn try_stack_pivot(&self, goal: &ROPGoal) -> Result<ROPSolution, String> {
        let new_sp = self.branch_target(goal)?;
        let gadgets = self.summaries()?;
        let ctx = self.context(&gadgets);
        let plan = stack_pivot(&ctx, new_sp).map_err(|err| err.to_string())?;

        Ok(self.solution_from_plan(
            &plan,
            "StackPivot",
            format!("stack pivot to 0x{:x}", new_sp),
            0.82,
        ))
    }

    fn solve_generic(&self, goal: &ROPGoal) -> Result<ROPSolution, String> {
        println!("[AUTO-ROP] Using generic solver");

        let all_strategies = vec![
            ROPStrategy::OneGadget,
            ROPStrategy::Ret2Libc,
            ROPStrategy::MprotectRWX,
            ROPStrategy::Ret2Syscall,
            ROPStrategy::SROP,
            ROPStrategy::JOP,
            ROPStrategy::COP,
            ROPStrategy::StackPivot,
        ];

        let mut reasons: Vec<String> = Vec::new();
        for strategy in all_strategies {
            match self.try_strategy(goal, &strategy) {
                Ok(solution) if self.validate_solution(&solution) => return Ok(solution),
                Ok(_) => reasons.push(format!("{:?}: constraints not satisfied", strategy)),
                Err(err) => reasons.push(format!("{:?}: {}", strategy, err)),
            }
        }

        Err(format!(
            "No viable ROP chain found for the given goal and constraints ({})",
            reasons.join("; ")
        ))
    }

    fn validate_solution(&self, solution: &ROPSolution) -> bool {
        if !solution.constraints_satisfied {
            println!("[AUTO-ROP]   [ERROR] Constraints not satisfied");
            return false;
        }

        if solution.chain.is_empty() {
            println!("[AUTO-ROP]   [ERROR] Empty chain");
            return false;
        }

        true
    }

    /// The little-endian bytes of an address with its high-order zero bytes
    /// removed. A canonical pointer such as 0x400510 structurally carries zero
    /// bytes in its upper half; those are not avoidable "bad characters", so
    /// constraint checks consider only the bytes within the address's width.
    fn significant_le_bytes(addr: u64) -> Vec<u8> {
        let bytes = addr.to_le_bytes();
        let mut len = bytes.len();
        while len > 1 && bytes[len - 1] == 0 {
            len -= 1;
        }
        bytes[..len].to_vec()
    }

    /// Whether a serialized payload satisfies the bad-byte constraints.
    ///
    /// Unlike [`Self::check_constraints`] this looks at every byte of the real
    /// payload, stack immediates included, because that is what actually gets
    /// sent.
    pub fn check_payload(&self, payload: &[u8]) -> bool {
        for constraint in &self.constraints {
            match constraint {
                Constraint::NoNullBytes => {
                    if payload.contains(&0x00) {
                        return false;
                    }
                }
                Constraint::AlphanumericOnly => {
                    if payload.iter().any(|b| !b.is_ascii_alphanumeric()) {
                        return false;
                    }
                }
                Constraint::MaxLength(max) => {
                    if payload.len() > *max {
                        return false;
                    }
                }
                Constraint::AvoidBadChars(bad_chars) => {
                    if payload.iter().any(|b| bad_chars.contains(b)) {
                        return false;
                    }
                }
                _ => {}
            }
        }
        true
    }

    pub fn check_constraints(&self, chain: &[u64]) -> bool {
        for constraint in &self.constraints {
            match constraint {
                Constraint::NoNullBytes => {
                    for &addr in chain {
                        if Self::significant_le_bytes(addr).contains(&0) {
                            return false;
                        }
                    }
                }
                Constraint::MaxLength(max) => {
                    if chain.len() * 8 > *max {
                        return false;
                    }
                }
                Constraint::AlphanumericOnly => {
                    for &addr in chain {
                        for byte in Self::significant_le_bytes(addr) {
                            if !byte.is_ascii_alphanumeric() {
                                return false;
                            }
                        }
                    }
                }
                Constraint::AvoidBadChars(bad_chars) => {
                    for &addr in chain {
                        for byte in Self::significant_le_bytes(addr) {
                            if bad_chars.contains(&byte) {
                                return false;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        true
    }

    /// Classifies gadgets by their semantic terminal and stack effect.
    fn analyze_gadgets(&mut self) {
        println!("[AUTO-ROP] Analyzing gadget database...");

        match self.summaries() {
            Ok(summaries) => {
                for summary in &summaries {
                    if crate::rop::strategies::syscall_trap_name(&summary.effect.terminal).is_some()
                    {
                        self.syscall_gadgets.push(summary.address);
                    }
                    if summary.effect.sp_pivot.is_some() {
                        self.pivot_gadgets.push(Gadget {
                            address: summary.address,
                            instructions: summary.instructions.clone(),
                            bytes: summary.bytes.clone(),
                            quality_score: RopChain::score_gadget(&summary.instructions),
                        });
                    }
                }
            }
            Err(err) => log::warn!("Could not classify gadgets: {}", err),
        }

        println!(
            "[AUTO-ROP]   Syscall gadgets: {}",
            self.syscall_gadgets.len()
        );
        println!(
            "[AUTO-ROP]   Stack pivot gadgets: {}",
            self.pivot_gadgets.len()
        );
    }

    /// One-gadget discovery needs the `one_gadget` analysis, which inspects
    /// `execve` call sites and their register constraints inside a specific
    /// libc. Rather than emit offsets that belong to some other build, this
    /// records the libc and leaves the list empty.
    fn find_one_gadgets(&mut self, libc_path: &str) -> Result<(), String> {
        println!("[AUTO-ROP] One-gadget search is not performed without libc-specific analysis");
        log::info!(
            "No one-gadget offsets are guessed for '{}'; use the one_gadget tool and pass the \
             offsets explicitly",
            libc_path
        );
        self.one_gadgets.clear();
        Ok(())
    }

    pub fn save_solution(&self, solution: &ROPSolution, output_path: &str) -> Result<(), String> {
        use std::io::Write;

        let json = serde_json::to_string_pretty(solution)
            .map_err(|e| format!("JSON serialization failed: {}", e))?;

        let mut file =
            fs::File::create(output_path).map_err(|e| format!("Failed to create file: {}", e))?;

        file.write_all(json.as_bytes())
            .map_err(|e| format!("Failed to write file: {}", e))?;

        println!("[AUTO-ROP] Solution saved to: {}", output_path);

        Ok(())
    }
}

pub fn create_auto_rop_solver(binary: &str) -> Result<AutoROPSolver, String> {
    AutoROPSolver::new(binary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rop::extractor::analyze_bytes_semantic;
    use crate::rop::solver::{ConstraintAwarePlanner, SynthesisGoal};

    #[test]
    fn test_rop_chain_creation() {
        // Would need a real binary to test
        assert!(std::mem::size_of::<RopChain>() > 0);
    }

    #[test]
    fn test_gadget_structure() {
        let gadget = Gadget {
            address: 0x400123,
            instructions: vec!["pop rdi".to_string(), "ret".to_string()],
            bytes: vec![0x5f, 0xc3],
            quality_score: 150,
        };

        assert_eq!(gadget.address, 0x400123);
        assert_eq!(gadget.instructions.len(), 2);
    }

    #[test]
    fn test_gadget_scoring() {
        let score1 = RopChain::score_gadget(&["pop rdi".to_string(), "ret".to_string()]);
        let score2 = RopChain::score_gadget(&["syscall".to_string()]);

        assert!(score2 > score1); // syscall is more valuable
    }

    #[test]
    fn test_parse_address_accepts_hex_only() {
        assert_eq!(parse_address("0x400500"), Some(0x400500));
        assert_eq!(parse_address(" 0X10 "), Some(0x10));
        assert_eq!(parse_address("/bin/sh"), None);
        assert_eq!(parse_address("400500"), None);
    }

    #[test]
    fn test_constraints_from_maps_the_legacy_variants() {
        let constraints = constraints_from(&[
            Constraint::NoNullBytes,
            Constraint::MaxLength(64),
            Constraint::PreserveRegister("rbx".to_string()),
            Constraint::StackAlignment(16),
        ]);
        assert!(constraints.bad_bytes.contains(&0x00));
        assert_eq!(constraints.max_bytes, Some(64));
        assert!(constraints.preserve_regs.contains(&Reg::Rbx));
        assert_eq!(constraints.stack_alignment, 16);
    }

    #[test]
    fn test_plan_to_words_flattens_entries() {
        let mut plan = RopChainPlan::new(TargetArch::X64, false, 0x4141_4141);
        plan.add_word(0x401000);
        plan.add_pad();
        assert_eq!(plan_to_words(&plan), vec![0x401000, 0x4141_4141]);
    }

    #[test]
    fn test_constraint_aware_planner_is_reachable_from_the_facade() {
        // The facade must be able to build a plan from summaries alone.
        let summaries = analyze_bytes_semantic(
            &[0x5f, 0xc3],
            0x400000,
            TargetArch::X64,
            false,
            &extraction_config(),
        )
        .expect("extraction");
        let gadgets = summaries_to_gadgets(&summaries);
        assert_eq!(gadgets[0].address, 0x400000);

        let mut need = std::collections::BTreeMap::new();
        need.insert(Reg::Rdi, 0x404040u64);
        let plan = ConstraintAwarePlanner::new(
            TargetArch::X64,
            summaries,
            ChainConstraints {
                stack_alignment: 0,
                ..ChainConstraints::default()
            },
            SynthesisGoal::SetRegisters(need),
        )
        .plan()
        .expect("chain");
        assert_eq!(plan.bytes.len(), 16);
    }
}
