// Backward-compatible ROP gadget finder facade.
//
// The public types, fields, variants and method signatures are unchanged. What
// changed is the engine underneath: gadget discovery now runs through
// `talon::rop` (executable-segment extraction plus the semantic effect model)
// instead of scanning raw file bytes and guessing a base address, and
// `build_rop_chain` asks the constraint-aware planner for a real chain instead
// of matching substrings such as "pop rdi" and taking the first hit.
//
// Two consequences of the engine are worth knowing:
//
// * Addresses are virtual addresses from executable segments, rebased by the
// `base_addr` a caller passes to `analyze_bytes`.
// * `GadgetCategory::ControlFlow` is now reachable, because the engine models
// `call reg` / `jmp reg` terminators as first-class effects rather than
// discarding them.

use crate::rop::arch::TargetArch;
use crate::rop::error::RopError;
use crate::rop::extractor::{
    analyze_bytes_semantic, extract_summaries_from_path, ExtractionConfig,
};
use crate::rop::semantics::{Effect, GadgetSummary, MemOp, Reg, TerminalKind};
use crate::rop::solver::{
    ChainConstraints, ChainEntry, ConstraintAwarePlanner, RopChainPlan, SynthesisGoal,
};
use crate::rop::strategies::syscall_trap_name;
use std::fs;

/// Legacy gadget view.
#[derive(Debug, Clone)]
pub struct Gadget {
    pub address: u64,
    pub bytes: Vec<u8>,
    pub instructions: Vec<String>,
    pub category: GadgetCategory,
    pub quality: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GadgetCategory {
    StackPivot,
    LoadRegister,
    StoreMemory,
    ArithmeticOperation,
    Syscall,
    ControlFlow,
    MemoryOperation,
    General,
}

pub struct ROPGadgetFinder {
    /// Semantic summaries behind [`Self::gadgets`], kept so chain building does
    /// not have to re-extract the binary.
    summaries: Vec<GadgetSummary>,
    gadgets: Vec<Gadget>,
    base_address: u64,
    arch: Architecture,
}

impl ROPGadgetFinder {
    pub fn new(arch: Architecture) -> Result<Self, String> {
        // Every architecture the engine decodes is accepted; the previous
        // implementation rejected ARM and ARM64 outright.
        match arch {
            Architecture::X86 | Architecture::X64 | Architecture::ARM | Architecture::ARM64 => {
                Ok(ROPGadgetFinder {
                    summaries: Vec::new(),
                    gadgets: Vec::new(),
                    base_address: 0,
                    arch,
                })
            }
        }
    }

    /// Maps the legacy architecture enum onto the engine's target description.
    fn target_arch(&self) -> TargetArch {
        match self.arch {
            Architecture::X86 => TargetArch::X86,
            Architecture::X64 => TargetArch::X64,
            Architecture::ARM => TargetArch::Arm,
            Architecture::ARM64 => TargetArch::AArch64,
        }
    }

    fn extraction_config() -> ExtractionConfig {
        ExtractionConfig::default()
            .with_max_insns(8)
            .with_jop(true)
            .with_syscalls(true)
            .with_dedup(false)
    }

    pub fn analyze_file(&mut self, path: &str) -> Result<(), String> {
        use colored::Colorize;
        use std::path::Path;

        if path.is_empty() {
            return Err("Binary path cannot be empty".to_string());
        }

        if !Path::new(path).exists() {
            return Err(format!("File not found: {}", path));
        }

        eprintln!("{} Analyzing binary: {}", "[SEARCH]".cyan(), path.green());
        let data = fs::read(path).map_err(|e| format!("Failed to read file: {}", e))?;

        if data.is_empty() {
            return Err("Binary file is empty".to_string());
        }

        if data.len() < 100 {
            eprintln!(
                "{} Binary is very small ({} bytes), may not contain useful gadgets",
                "[WARNING]".yellow(),
                data.len()
            );
        }

        match extract_summaries_from_path(path, &Self::extraction_config()) {
            Ok((_, summaries)) => {
                self.base_address = 0x400000;
                self.install(summaries);
                Ok(())
            }
            Err(
                err @ (RopError::NoExecutableSegments { .. } | RopError::BinaryParseFailed { .. }),
            ) => {
                // A headerless blob or an object with no executable segment has
                // no virtual addresses to recover; fall back to the historic
                // raw-buffer scan at the historic base address.
                eprintln!(
                    "{} {}; scanning the raw buffer instead",
                    "[WARNING]".yellow(),
                    err
                );
                self.analyze_bytes(&data, 0x400000)
            }
            Err(err) => Err(err.to_string()),
        }
    }

    pub fn analyze_bytes(&mut self, data: &[u8], base_addr: u64) -> Result<(), String> {
        use colored::Colorize;

        if data.is_empty() {
            return Err("Cannot analyze empty data".to_string());
        }

        self.base_address = base_addr;
        self.gadgets.clear();
        self.summaries.clear();

        let summaries = analyze_bytes_semantic(
            data,
            base_addr,
            self.target_arch(),
            false,
            &Self::extraction_config(),
        )
        .map_err(|err| err.to_string())?;

        self.install(summaries);

        if self.gadgets.is_empty() {
            eprintln!("{} No ROP gadgets found in binary", "[WARNING]".yellow());
            return Ok(());
        }

        eprintln!(
            "{} Found {} gadgets",
            "[OK]".green(),
            self.gadgets.len().to_string().cyan()
        );

        Ok(())
    }

    /// Converts semantic summaries into the legacy gadget list.
    fn install(&mut self, summaries: Vec<GadgetSummary>) {
        self.summaries = summaries;
        let mut gadgets: Vec<Gadget> = self
            .summaries
            .iter()
            .map(|summary| {
                let instructions = summary
                    .instructions
                    .iter()
                    .map(|text| text.trim().to_string())
                    .collect::<Vec<_>>();
                let category = match self.category_from_effect(&summary.effect) {
                    GadgetCategory::General => self.categorize_gadget(&instructions),
                    other => other,
                };
                Gadget {
                    address: summary.address,
                    bytes: summary.bytes.clone(),
                    quality: self.calculate_quality(&instructions, &category),
                    instructions,
                    category,
                }
            })
            .collect();

        // One entry per address and instruction sequence, highest quality first.
        let mut seen_addresses = std::collections::HashSet::new();
        let mut seen_sequences = std::collections::HashSet::new();
        gadgets.retain(|gadget| {
            seen_addresses.insert(gadget.address)
                && seen_sequences.insert(gadget.instructions.clone())
        });
        gadgets.sort_by(|a, b| {
            b.quality
                .cmp(&a.quality)
                .then_with(|| a.instructions.len().cmp(&b.instructions.len()))
        });
        self.gadgets = gadgets;
    }

    /// Classifies a gadget by its semantic effect.
    ///
    /// The order matters: a gadget that ends on a syscall instruction is a
    /// syscall gadget even if it also pops registers on the way.
    fn category_from_effect(&self, effect: &Effect) -> GadgetCategory {
        if syscall_trap_name(&effect.terminal).is_some() {
            return GadgetCategory::Syscall;
        }
        if effect.sp_pivot.is_some() {
            return GadgetCategory::StackPivot;
        }
        if matches!(
            effect.terminal,
            TerminalKind::IndirectJmp(_) | TerminalKind::IndirectCall(_)
        ) {
            return GadgetCategory::ControlFlow;
        }
        if effect
            .mem_ops
            .iter()
            .any(|op| matches!(op, MemOp::Write { .. }))
        {
            return GadgetCategory::StoreMemory;
        }
        if effect
            .mem_ops
            .iter()
            .any(|op| matches!(op, MemOp::Read { .. }))
        {
            return GadgetCategory::MemoryOperation;
        }
        GadgetCategory::General
    }

    /// Text-based classification, used for gadgets the semantic engine leaves as
    /// [`GadgetCategory::General`].
    fn categorize_gadget(&self, instructions: &[String]) -> GadgetCategory {
        let combined = instructions.join(" ").to_lowercase();

        if combined.contains("syscall")
            || combined.contains("int 0x80")
            || combined.contains("sysenter")
        {
            return GadgetCategory::Syscall;
        }

        if combined.contains("xchg") && (combined.contains("esp") || combined.contains("rsp")) {
            return GadgetCategory::StackPivot;
        }

        if combined.contains("leave") {
            return GadgetCategory::StackPivot;
        }

        if combined.contains("pop") && instructions.len() <= 4 {
            return GadgetCategory::LoadRegister;
        }

        if combined.contains("mov") && combined.contains("[") {
            return GadgetCategory::StoreMemory;
        }

        if combined.contains("add")
            || combined.contains("sub")
            || combined.contains("xor")
            || combined.contains("or")
        {
            return GadgetCategory::ArithmeticOperation;
        }

        if combined.contains("jmp") || combined.contains("call") {
            return GadgetCategory::ControlFlow;
        }

        GadgetCategory::General
    }

    fn calculate_quality(&self, instructions: &[String], category: &GadgetCategory) -> u8 {
        let mut quality: u8 = 100;

        quality = quality.saturating_sub((instructions.len() as u8) * 10);

        match category {
            GadgetCategory::Syscall => quality = quality.saturating_add(50),
            GadgetCategory::StackPivot => quality = quality.saturating_add(40),
            GadgetCategory::LoadRegister => quality = quality.saturating_add(30),
            GadgetCategory::StoreMemory => quality = quality.saturating_add(25),
            _ => {}
        }

        let combined = instructions.join(" ").to_lowercase();
        if combined.contains("bad") || combined.contains("invalid") {
            quality = quality.saturating_sub(50);
        }

        quality
    }

    pub fn find_gadgets_by_pattern(&self, pattern: &str) -> Vec<&Gadget> {
        let pattern_lower = pattern.to_lowercase();

        self.gadgets
            .iter()
            .filter(|g| {
                g.instructions
                    .iter()
                    .any(|i| i.to_lowercase().contains(&pattern_lower))
            })
            .collect()
    }

    pub fn find_gadgets_by_category(&self, category: GadgetCategory) -> Vec<&Gadget> {
        self.gadgets
            .iter()
            .filter(|g| g.category == category)
            .collect()
    }

    pub fn get_best_gadgets(&self, count: usize) -> Vec<&Gadget> {
        self.gadgets.iter().take(count).collect()
    }

    pub fn build_rop_chain(&self, target: ROPTarget) -> Result<Vec<u64>, String> {
        let goal = match target {
            // A syscall-based chain returns straight to the kernel, so the
            // number and its arguments are the whole goal.
            ROPTarget::Execve { binsh_addr, .. } => SynthesisGoal::Syscall {
                number: 59,
                args: vec![binsh_addr, 0, 0],
            },
            ROPTarget::System {
                binsh_addr,
                system_addr,
            } => SynthesisGoal::Call {
                target: system_addr,
                args: vec![binsh_addr],
            },
            ROPTarget::Mprotect { addr, size, prot } => SynthesisGoal::Syscall {
                number: 10,
                args: vec![addr, size, prot],
            },
        };

        if self.summaries.is_empty() {
            return Err("No gadget set: analyze a binary before building a chain".to_string());
        }

        let plan = ConstraintAwarePlanner::new(
            self.target_arch(),
            self.summaries.clone(),
            ChainConstraints::default(),
            goal,
        )
        .plan()
        .map_err(|err| err.to_string())?;

        Ok(plan_words(&plan))
    }

    pub fn print_gadgets(&self, limit: Option<usize>) {
        let count = limit.unwrap_or(self.gadgets.len());

        println!(
            "Found {} gadgets (showing top {})",
            self.gadgets.len(),
            count
        );
        println!("{:-<80}", "");

        for (i, gadget) in self.gadgets.iter().take(count).enumerate() {
            println!(
                "{:4}. 0x{:016x}: {} (quality: {}, category: {:?})",
                i + 1,
                gadget.address,
                gadget.instructions.join("; "),
                gadget.quality,
                gadget.category
            );
        }
    }

    pub fn export_json(&self) -> String {
        let gadgets_data: Vec<_> = self
            .gadgets
            .iter()
            .map(|g| {
                serde_json::json!({
                    "address": format!("0x{:x}", g.address),
                    "instructions": g.instructions,
                    "category": format!("{:?}", g.category),
                    "quality": g.quality,
                    "bytes": hex::encode(&g.bytes)
                })
            })
            .collect();

        serde_json::to_string_pretty(&gadgets_data).unwrap_or_default()
    }
}

/// Flattens a synthesized plan into an address/word list.
fn plan_words(plan: &RopChainPlan) -> Vec<u64> {
    plan.entries
        .iter()
        .map(|entry| match entry {
            ChainEntry::Gadget(gadget) => gadget.address,
            ChainEntry::Word(word) => *word,
            ChainEntry::Pad => plan.pad_word,
        })
        .collect()
}

/// The register a gadget's first pop targets, for callers that need it.
///
/// Exposed because the legacy `Gadget` view carries no effect summary and a
/// facade caller occasionally needs to know which register a load gadget sets.
pub fn first_popped_register(summary: &GadgetSummary) -> Option<Reg> {
    summary.effect.popped.first().map(|(reg, _)| *reg)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Architecture {
    X86,
    X64,
    ARM,
    ARM64,
}

pub enum ROPTarget {
    Execve { binsh_addr: u64, libc_base: u64 },
    System { binsh_addr: u64, system_addr: u64 },
    Mprotect { addr: u64, size: u64, prot: u64 },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gadget_finder() {
        let x64_code = vec![
            0x5f, // pop rdi
            0xc3, // ret
            0x5e, // pop rsi
            0xc3, // ret
            0x48, 0x89, 0xe0, // mov rax, rsp
            0xc3, // ret
        ];

        let mut finder = ROPGadgetFinder::new(Architecture::X64).unwrap();
        finder.analyze_bytes(&x64_code, 0x400000).unwrap();

        assert!(!finder.gadgets.is_empty());

        let pop_rdi = finder.find_gadgets_by_pattern("pop rdi");
        assert!(!pop_rdi.is_empty());
    }

    #[test]
    fn test_categorization() {
        let finder = ROPGadgetFinder::new(Architecture::X64).unwrap();

        let syscall_gadget = vec!["syscall".to_string(), "ret".to_string()];
        assert_eq!(
            finder.categorize_gadget(&syscall_gadget),
            GadgetCategory::Syscall
        );

        let pop_gadget = vec!["pop rdi".to_string(), "ret".to_string()];
        assert_eq!(
            finder.categorize_gadget(&pop_gadget),
            GadgetCategory::LoadRegister
        );
    }

    #[test]
    fn test_semantic_categories() {
        let mut finder = ROPGadgetFinder::new(Architecture::X64).unwrap();
        finder.analyze_bytes(&[0x48, 0x94, 0xc3], 0x400000).unwrap();
        assert!(
            !finder
                .find_gadgets_by_category(GadgetCategory::StackPivot)
                .is_empty(),
            "xchg rax, rsp is a stack pivot"
        );

        let mut finder = ROPGadgetFinder::new(Architecture::X64).unwrap();
        finder.analyze_bytes(&[0xff, 0xe0], 0x400000).unwrap();
        assert!(
            !finder
                .find_gadgets_by_category(GadgetCategory::ControlFlow)
                .is_empty(),
            "jmp rax reaches ControlFlow"
        );
    }

    #[test]
    fn test_build_chain_uses_the_planner() {
        let mut finder = ROPGadgetFinder::new(Architecture::X64).unwrap();
        finder.analyze_bytes(&[0x5f, 0xc3], 0x400000).unwrap();

        let chain = finder
            .build_rop_chain(ROPTarget::System {
                binsh_addr: 0x601000,
                system_addr: 0x7fff_f7a5_2390,
            })
            .expect("system chain");
        assert_eq!(chain, vec![0x400000, 0x601000, 0x7fff_f7a5_2390]);
    }
}
