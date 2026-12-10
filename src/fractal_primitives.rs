//! Fractal primitive assembler.
//!
//! Primitives are assembled into real ROP payloads by [`crate::rop`]: the
//! constraint-aware planner picks the gadgets, so a write primitive becomes a
//! `WriteMem` chain using whatever store gadgets the binary really contains, a
//! pivot becomes a `StackPivot` chain, and a jump becomes a dispatch chain.
//!
//! The gadget table is populated from a binary ([`FractalAssembler::with_binary`])
//! or by a caller ([`FractalAssembler::add_gadget`]). An assembler created with
//! [`FractalAssembler::new`] has no gadgets and says so instead of emitting
//! placeholder addresses, and payloads are aligned with real stack words rather
//! than with `0x90` filler.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::rop::arch::TargetArch;
use crate::rop::extractor::ExtractionConfig;
use crate::rop::semantics::GadgetSummary;
use crate::rop::solver::{
    ChainConstraints, ChainEntry, ConstraintAwarePlanner, RopChainPlan, SynthesisGoal,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Primitive {
    pub name: String,
    pub primitive_type: PrimitiveType,
    pub address: Option<u64>,
    pub value: Option<u64>,
    pub metadata: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PrimitiveType {
    Write,
    Read,
    Jump,
    Arithmetic,
    StackPivot,
    RegisterControl,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssembledConstruct {
    pub name: String,
    pub primitives: Vec<Primitive>,
    pub gadgets: Vec<u64>,
    pub payload: Vec<u8>,
    pub description: String,
}

/// Extraction settings used when the assembler loads a binary.
fn extraction_config() -> ExtractionConfig {
    ExtractionConfig::default()
        .with_max_insns(8)
        .with_jop(true)
        .with_syscalls(true)
        .with_dedup(false)
}

/// Semantic gadget summaries for `path`, falling back to a raw-buffer scan for
/// headerless blobs and for objects with no executable segment.
fn summaries_for(path: &str) -> Result<Vec<GadgetSummary>, String> {
    let (_, summaries) = crate::rop::analysis::load_summaries(path, &extraction_config())?;
    Ok(summaries.as_ref().clone())
}

/// Flattens a plan into its address/word list.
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

pub struct FractalAssembler {
    gadget_database: HashMap<String, Vec<u64>>,
    summaries: Vec<GadgetSummary>,
    arch: TargetArch,
    constraints: ChainConstraints,
}

impl Default for FractalAssembler {
    fn default() -> Self {
        Self::new()
    }
}

impl FractalAssembler {
    /// Creates an assembler with no gadget source.
    ///
    /// Populate it with [`Self::with_binary`] or [`Self::add_gadget`]; an
    /// assembly attempt before that reports the missing gadget database rather
    /// than inventing addresses.
    pub fn new() -> Self {
        FractalAssembler {
            gadget_database: HashMap::new(),
            summaries: Vec::new(),
            arch: TargetArch::X64,
            constraints: ChainConstraints::default(),
        }
    }

    /// Creates an assembler over a real binary.
    pub fn with_binary(path: &str) -> Result<Self, String> {
        let summaries = summaries_for(path)?;
        let arch = std::fs::read(path)
            .ok()
            .and_then(|bytes| TargetArch::detect_from_bytes(&bytes).ok())
            .unwrap_or(TargetArch::X64);

        let mut assembler = FractalAssembler {
            gadget_database: HashMap::new(),
            summaries,
            arch,
            constraints: ChainConstraints::default(),
        };
        assembler.classify_gadgets();
        Ok(assembler)
    }

    /// Overrides the constraints every synthesized payload must satisfy.
    pub fn with_constraints(mut self, constraints: ChainConstraints) -> Self {
        self.constraints = constraints;
        self
    }

    /// Fills the named gadget table from the semantic gadget set.
    fn classify_gadgets(&mut self) {
        use crate::rop::strategies::syscall_trap_name;

        for summary in &self.summaries {
            let text = summary.instructions.join("; ").to_lowercase();

            if let Some(first) = summary.effect.popped.first() {
                let key = format!("pop_{}_ret", first.0.name());
                self.gadget_database
                    .entry(key)
                    .or_default()
                    .push(summary.address);
            }
            if matches!(
                summary.effect.terminal,
                crate::rop::semantics::TerminalKind::Ret { .. }
            ) && summary.effect.popped.is_empty()
                && summary.effect.sp_delta == 0
            {
                self.gadget_database
                    .entry("ret".to_string())
                    .or_default()
                    .push(summary.address);
            }
            if syscall_trap_name(&summary.effect.terminal).is_some() {
                self.gadget_database
                    .entry("syscall".to_string())
                    .or_default()
                    .push(summary.address);
            }
            if summary.effect.sp_pivot.is_some() {
                self.gadget_database
                    .entry("stack_pivot".to_string())
                    .or_default()
                    .push(summary.address);
            }
            if summary
                .effect
                .mem_ops
                .iter()
                .any(|op| matches!(op, crate::rop::semantics::MemOp::Write { .. }))
            {
                self.gadget_database
                    .entry("store_memory".to_string())
                    .or_default()
                    .push(summary.address);
            }
            if text.contains("mov") && text.contains('[') {
                self.gadget_database
                    .entry("mov_deref_rdi_rsi_ret".to_string())
                    .or_default()
                    .push(summary.address);
            }
        }

        for addresses in self.gadget_database.values_mut() {
            addresses.sort_unstable();
            addresses.dedup();
        }
    }

    pub fn assemble(&self, primitives: Vec<Primitive>) -> Result<AssembledConstruct, String> {
        let mut gadgets = Vec::new();
        let mut payload = Vec::new();
        let mut description_parts = Vec::new();

        let construct_type = self.identify_construct_type(&primitives);
        description_parts.push(format!("Assembled {} construct", construct_type));

        for primitive in &primitives {
            match primitive.primitive_type {
                PrimitiveType::Write => {
                    let plan = self.plan_write(primitive)?;
                    gadgets.extend(plan_words(&plan));
                    payload.extend_from_slice(&plan.bytes);
                    description_parts.push(format!(
                        "Write {:?} to address {:?}",
                        primitive.value, primitive.address
                    ));
                }
                PrimitiveType::StackPivot => {
                    let plan = self.plan_stack_pivot(primitive)?;
                    gadgets.extend(plan_words(&plan));
                    payload.extend_from_slice(&plan.bytes);
                    description_parts.push("Stack pivot to controlled memory".to_string());
                }
                PrimitiveType::Jump => {
                    let plan = self.plan_jump(primitive)?;
                    gadgets.extend(plan_words(&plan));
                    payload.extend_from_slice(&plan.bytes);
                    description_parts.push(format!("Jump to {:?}", primitive.address));
                }
                _ => {}
            }
        }

        // Every plan is a whole number of stack words, so alignment is structural
        // rather than padded with 0x90 filler.
        let alignment_padding = self.calculate_alignment_padding(&payload);
        for _ in 0..alignment_padding {
            payload.extend_from_slice(&self.constraints.pad_word.to_le_bytes());
        }

        if alignment_padding > 0 {
            description_parts.push(format!(
                "Added {} bytes of pad-word alignment",
                alignment_padding
            ));
        }

        Ok(AssembledConstruct {
            name: construct_type.clone(),
            primitives,
            gadgets,
            payload,
            description: description_parts.join("; "),
        })
    }

    /// Plans a memory write through the constraint-aware planner.
    fn plan_write(&self, primitive: &Primitive) -> Result<RopChainPlan, String> {
        let address = primitive.address.ok_or("Write primitive missing address")?;
        let value = primitive.value.ok_or("Write primitive missing value")?;
        self.plan(SynthesisGoal::WriteMem {
            addr: address,
            data: value.to_le_bytes().to_vec(),
        })
    }

    /// Plans a stack pivot through the constraint-aware planner.
    fn plan_stack_pivot(&self, primitive: &Primitive) -> Result<RopChainPlan, String> {
        let target = primitive
            .address
            .ok_or("Stack pivot missing target address")?;
        self.plan(SynthesisGoal::StackPivot { new_sp: target })
    }

    /// Plans a dispatch through the constraint-aware planner.
    fn plan_jump(&self, primitive: &Primitive) -> Result<RopChainPlan, String> {
        let target = primitive
            .address
            .ok_or("Jump primitive missing target address")?;
        self.plan(SynthesisGoal::Call {
            target,
            args: Vec::new(),
        })
    }

    fn plan(&self, goal: SynthesisGoal) -> Result<RopChainPlan, String> {
        if self.summaries.is_empty() {
            return Err(
                "No gadget database: construct the assembler with with_binary(path) or add \
                 gadgets with add_gadget()"
                    .to_string(),
            );
        }
        ConstraintAwarePlanner::new(
            self.arch,
            self.summaries.clone(),
            self.constraints.clone(),
            goal,
        )
        .plan()
        .map_err(|err| err.to_string())
    }

    fn identify_construct_type(&self, primitives: &[Primitive]) -> String {
        let has_write = primitives
            .iter()
            .any(|p| matches!(p.primitive_type, PrimitiveType::Write));
        let has_pivot = primitives
            .iter()
            .any(|p| matches!(p.primitive_type, PrimitiveType::StackPivot));
        let has_jump = primitives
            .iter()
            .any(|p| matches!(p.primitive_type, PrimitiveType::Jump));

        if has_write && has_pivot && has_jump {
            "ROP Chain".to_string()
        } else if has_write && has_jump {
            "Write-What-Where".to_string()
        } else if has_pivot && has_jump {
            "Stack Pivot Exploit".to_string()
        } else {
            "Generic Exploit".to_string()
        }
    }

    fn calculate_alignment_padding(&self, payload: &[u8]) -> usize {
        let alignment = 8;
        let remainder = payload.len() % alignment;
        if remainder == 0 {
            0
        } else {
            alignment - remainder
        }
    }

    pub fn add_gadget(&mut self, name: String, addresses: Vec<u64>) {
        self.gadget_database.insert(name, addresses);
    }

    pub fn suggest_optimizations(&self, construct: &AssembledConstruct) -> Vec<String> {
        let mut suggestions = Vec::new();

        if construct.payload.len() > 256 {
            suggestions.push("Payload is large. Consider: 1) Reducing primitive count 2) Using more efficient gadgets 3) Compressing data".to_string());
        }

        if construct.gadgets.len() < 3 {
            suggestions.push("Simple chain detected. This may be fragile. Consider: 1) Adding redundancy 2) Using alternative gadgets 3) Testing multiple paths".to_string());
        }

        let unique_gadgets: std::collections::HashSet<_> = construct.gadgets.iter().collect();
        if unique_gadgets.len() != construct.gadgets.len() {
            suggestions.push("Duplicate gadgets detected. Chain may be optimizable.".to_string());
        }

        suggestions
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rop::extractor::analyze_bytes_semantic;

    fn write_primitive(address: u64, value: u64) -> Primitive {
        Primitive {
            name: "write".to_string(),
            primitive_type: PrimitiveType::Write,
            address: Some(address),
            value: Some(value),
            metadata: HashMap::new(),
        }
    }

    #[test]
    fn an_assembler_without_gadgets_reports_it() {
        let assembler = FractalAssembler::new();
        let err = assembler
            .assemble(vec![write_primitive(0x601000, 0x4141_4141)])
            .expect_err("no gadget database");
        assert!(err.contains("with_binary"), "error was {err}");
    }

    #[test]
    fn a_write_primitive_becomes_a_real_store_chain() {
        // pop rdi ; ret   pop rax ; ret   mov qword ptr [rdi], rax ; ret
        let bytes = [
            0x5f, 0xc3, // 0x400000 pop rdi ; ret
            0x58, 0xc3, // 0x400002 pop rax ; ret
            0x48, 0x89, 0x07, 0xc3, // 0x400004 mov [rdi], rax ; ret
        ];
        let summaries = analyze_bytes_semantic(
            &bytes,
            0x400000,
            TargetArch::X64,
            false,
            &extraction_config(),
        )
        .expect("extraction");
        let assembler = FractalAssembler {
            gadget_database: HashMap::new(),
            summaries,
            arch: TargetArch::X64,
            constraints: ChainConstraints {
                stack_alignment: 0,
                ..ChainConstraints::default()
            },
        };

        let construct = assembler
            .assemble(vec![write_primitive(0x601000, 0x4141_4141)])
            .expect("store chain");

        assert_eq!(
            construct.gadgets,
            vec![0x400000, 0x601000, 0x400002, 0x4141_4141, 0x400004],
            "base register, address, value register, value, store gadget"
        );
        assert_eq!(construct.payload.len(), construct.gadgets.len() * 8);
        assert!(construct.description.contains("write") || construct.description.contains("Write"));
    }

    #[test]
    fn a_jump_primitive_dispatches_to_the_target() {
        let summaries = analyze_bytes_semantic(
            &[0x5f, 0xc3],
            0x400000,
            TargetArch::X64,
            false,
            &extraction_config(),
        )
        .expect("extraction");
        let assembler = FractalAssembler {
            gadget_database: HashMap::new(),
            summaries,
            arch: TargetArch::X64,
            constraints: ChainConstraints {
                stack_alignment: 0,
                ..ChainConstraints::default()
            },
        };

        let construct = assembler
            .assemble(vec![Primitive {
                name: "jump".to_string(),
                primitive_type: PrimitiveType::Jump,
                address: Some(0x401234),
                value: None,
                metadata: HashMap::new(),
            }])
            .expect("dispatch chain");

        assert_eq!(
            construct.payload,
            0x0040_1234u64.to_le_bytes().to_vec(),
            "a no-argument dispatch is the target word itself"
        );
    }
}
