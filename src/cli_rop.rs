//! `talon rop` CLI verbs.
//!
//! Two additive subcommands:
//!
//! * `talon rop scan <binary> [--pattern P] [--limit N] [--json]` lists the
//!   gadgets the extraction engine finds in the executable segments.
//! * `talon rop solve <binary> <goal flags> [--json]` runs the ordered strategy
//!   ladder and prints the synthesized chain.
//!
//! The plain-text form keeps the `0x<address>: <instructions>` line shape that
//! `vscode-extension/src/visualizers/ropChainBuilder.ts` parses. `--json` adds a
//! machine-readable document on the same stream for tooling that prefers it.

use crate::rop::arch::TargetArch;
use crate::rop::error::RopError;
use crate::rop::extractor::{
    analyze_bytes_semantic, extract_summaries_from_path, ExtractionConfig,
};
use crate::rop::semantics::{Effect, GadgetSummary, MemOp, TerminalKind};
use crate::rop::solver::{ChainConstraints, ChainEntry, RopChainPlan, SynthesisGoal};
use crate::rop::strategies::{syscall_trap_name, StrategyOrchestrator};
use colored::Colorize;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// The goal flags a `solve` invocation carries.
#[derive(Debug, Clone, Default)]
pub struct GoalSpec {
    /// Dispatch to this address.
    pub call: Option<u64>,
    /// Perform this syscall number.
    pub syscall: Option<u64>,
    /// Pivot the stack to this address.
    pub pivot: Option<u64>,
    /// `execve("/bin/sh")` through a signal frame at this string address.
    pub srop: Option<u64>,
    /// Arguments for the call or syscall.
    pub args: Vec<u64>,
    /// Registers to establish, as `(name, value)`.
    pub registers: Vec<(String, u64)>,
}

impl GoalSpec {
    /// Converts the flags into one engine goal.
    pub fn to_goal(&self) -> Result<SynthesisGoal, String> {
        if let Some(target) = self.call {
            return Ok(SynthesisGoal::Call {
                target,
                args: self.args.clone(),
            });
        }
        if let Some(number) = self.syscall {
            return Ok(SynthesisGoal::Syscall {
                number,
                args: self.args.clone(),
            });
        }
        if let Some(new_sp) = self.pivot {
            return Ok(SynthesisGoal::StackPivot { new_sp });
        }
        if let Some(binsh_addr) = self.srop {
            return Ok(SynthesisGoal::SropExecve { binsh_addr });
        }
        if !self.registers.is_empty() {
            let mut need = BTreeMap::new();
            for (name, value) in &self.registers {
                let reg = crate::rop::strategies::reg_from_name(name)
                    .ok_or_else(|| format!("unknown register '{}'", name))?;
                need.insert(reg, *value);
            }
            return Ok(SynthesisGoal::SetRegisters(need));
        }
        Err("no goal given; pass --call, --syscall, --pivot, --srop or --registers".to_string())
    }
}

/// Parses `0x...`, a bare hex address, or a decimal number.
pub fn parse_address(text: &str) -> Option<u64> {
    let trimmed = text.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        return u64::from_str_radix(hex, 16).ok();
    }
    trimmed.parse::<u64>().ok()
}

/// Parses `rdi=0x404040,rsi=7` into register assignments.
pub fn parse_register_assignments(text: &str) -> Result<Vec<(String, u64)>, String> {
    let mut pairs = Vec::new();
    for item in text.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let (name, value) = item
            .split_once('=')
            .ok_or_else(|| format!("'{}' is not name=value", item))?;
        let value = parse_address(value)
            .ok_or_else(|| format!("'{}' is not an address or number", value.trim()))?;
        pairs.push((name.trim().to_string(), value));
    }
    if pairs.is_empty() {
        return Err("no register assignments given".to_string());
    }
    Ok(pairs)
}

/// Extraction settings shared by both verbs.
fn extraction_config() -> ExtractionConfig {
    ExtractionConfig::default()
        .with_max_insns(8)
        .with_jop(true)
        .with_syscalls(true)
        .with_dedup(false)
}

/// Engine view of a binary, with the raw-buffer fallback for headerless blobs.
fn load(path: &str) -> Result<(TargetArch, Vec<GadgetSummary>), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("failed to read '{}': {}", path, e))?;

    match extract_summaries_from_path(path, &extraction_config()) {
        Ok(result) => Ok(result),
        Err(err @ (RopError::NoExecutableSegments { .. } | RopError::BinaryParseFailed { .. })) => {
            let arch = TargetArch::detect_from_bytes(&bytes).unwrap_or(TargetArch::X64);
            let summaries = analyze_bytes_semantic(&bytes, 0, arch, false, &extraction_config())
                .map_err(|e| e.to_string())?;
            eprintln!(
                "{}",
                format!("[ROP] {}; scanned the raw buffer", err).yellow()
            );
            Ok((arch, summaries))
        }
        Err(err) => Err(err.to_string()),
    }
}

/// A coarse category, matching the labels the IDE extension uses.
fn category_of(effect: &Effect) -> &'static str {
    if syscall_trap_name(&effect.terminal).is_some() {
        return "syscall";
    }
    if effect.sp_pivot.is_some() {
        return "pivot";
    }
    if matches!(
        effect.terminal,
        TerminalKind::IndirectJmp(_) | TerminalKind::IndirectCall(_)
    ) {
        return "control";
    }
    if effect
        .mem_ops
        .iter()
        .any(|op| matches!(op, MemOp::Write { .. }))
    {
        return "write";
    }
    if effect
        .mem_ops
        .iter()
        .any(|op| matches!(op, MemOp::Read { .. }))
    {
        return "read";
    }
    if !effect.popped.is_empty() {
        return "load";
    }
    "general"
}

/// `talon rop scan`.
pub fn scan(
    binary: &str,
    pattern: Option<&str>,
    limit: Option<usize>,
    json: bool,
) -> Result<(), String> {
    let (arch, summaries) = load(binary)?;

    let mut selected: Vec<&GadgetSummary> = match pattern {
        Some(pattern) => {
            let needle = pattern.to_lowercase();
            summaries
                .iter()
                .filter(|gadget| {
                    gadget
                        .instructions
                        .join("; ")
                        .to_lowercase()
                        .contains(&needle)
                })
                .collect()
        }
        None => summaries.iter().collect(),
    };
    selected.sort_by(|a, b| {
        a.instructions
            .len()
            .cmp(&b.instructions.len())
            .then_with(|| a.address.cmp(&b.address))
    });
    if let Some(limit) = limit {
        selected.truncate(limit);
    }

    if json {
        let gadgets: Vec<serde_json::Value> = selected
            .iter()
            .map(|gadget| {
                serde_json::json!({
                    "address": format!("0x{:x}", gadget.address),
                    "addr": gadget.address,
                    "instruction": gadget.instructions.join("; "),
                    "text": gadget.instructions.join("; "),
                    "category": category_of(&gadget.effect),
                    "bytes": hex::encode(&gadget.bytes),
                    "cost": gadget.cost,
                })
            })
            .collect();
        let document = serde_json::json!({
            "path": binary,
            "arch": arch.to_string(),
            "bits": arch.pointer_size() * 8,
            "count": gadgets.len(),
            "gadgets": gadgets,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&document).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    println!(
        "{} {} gadgets in {} ({}, {} bits)",
        "[ROP]".cyan(),
        selected.len().to_string().green(),
        binary.yellow(),
        arch,
        arch.pointer_size() * 8
    );
    for gadget in &selected {
        println!(
            "0x{:016x}: {}",
            gadget.address,
            gadget.instructions.join("; ")
        );
    }
    Ok(())
}

/// `talon rop solve`.
pub fn solve(binary: &str, goal: &GoalSpec, json: bool) -> Result<(), String> {
    let goal = goal.to_goal()?;
    let (arch, summaries) = load(binary)?;

    let orchestrator = StrategyOrchestrator::new(arch, &summaries, ChainConstraints::default());
    let synthesized = orchestrator.solve(&goal).map_err(|err| err.to_string())?;
    let plan = synthesized.plan();

    if json {
        let document = serde_json::json!({
            "path": binary,
            "arch": arch.to_string(),
            "strategy": synthesized.strategy().as_str(),
            "length": plan.bytes.len(),
            "bytes": hex::encode(&plan.bytes),
            "chain": plan
                .entries
                .iter()
                .map(|entry| match entry {
                    ChainEntry::Gadget(gadget) => format!("0x{:x}", gadget.address),
                    ChainEntry::Word(word) => format!("0x{:x}", word),
                    ChainEntry::Pad => format!("0x{:x}", plan.pad_word),
                })
                .collect::<Vec<_>>(),
            "gadgets": plan
                .gadgets
                .iter()
                .map(|gadget| serde_json::json!({
                    "address": format!("0x{:x}", gadget.address),
                    "instruction": gadget.instructions.join("; "),
                    "text": gadget.instructions.join("; "),
                }))
                .collect::<Vec<_>>(),
            "failed_strategies": synthesized
                .failed_attempts()
                .iter()
                .map(|(strategy, error)| serde_json::json!({
                    "strategy": strategy.as_str(),
                    "reason": error.to_string(),
                }))
                .collect::<Vec<_>>(),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&document).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    let mut report = String::new();
    writeln!(
        report,
        "{} strategy={} length={} bytes",
        "[ROP]".cyan(),
        synthesized.strategy().to_string().green(),
        plan.bytes.len()
    )
    .ok();
    for gadget in &plan.gadgets {
        writeln!(
            report,
            "0x{:016x}: {}",
            gadget.address,
            gadget.instructions.join("; ")
        )
        .ok();
    }
    print!("{}", report);
    println!("payload: {}", hex::encode(&plan.bytes));
    Ok(())
}

/// Serialized words of a plan, for callers that want them without the payload.
pub(crate) fn plan_words(plan: &RopChainPlan) -> Vec<u64> {
    plan.entries
        .iter()
        .map(|entry| match entry {
            ChainEntry::Gadget(gadget) => gadget.address,
            ChainEntry::Word(word) => *word,
            ChainEntry::Pad => plan.pad_word,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_address_accepts_hex_and_decimal() {
        assert_eq!(parse_address("0x401000"), Some(0x401000));
        assert_eq!(parse_address("0X10"), Some(0x10));
        assert_eq!(parse_address("256"), Some(256));
        assert_eq!(parse_address("pop rdi"), None);
    }

    #[test]
    fn register_assignments_parse() {
        let pairs = parse_register_assignments("rdi=0x404040,rsi=7").expect("pairs");
        assert_eq!(
            pairs,
            vec![("rdi".to_string(), 0x404040), ("rsi".to_string(), 7)]
        );
        assert!(parse_register_assignments("").is_err());
        assert!(parse_register_assignments("rdi").is_err());
    }

    #[test]
    fn goal_spec_requires_a_goal() {
        let spec = GoalSpec::default();
        assert!(spec.to_goal().is_err());

        let spec = GoalSpec {
            call: Some(0x401000),
            args: vec![1, 2],
            ..GoalSpec::default()
        };
        assert_eq!(
            spec.to_goal().unwrap(),
            SynthesisGoal::Call {
                target: 0x401000,
                args: vec![1, 2]
            }
        );
    }
}
