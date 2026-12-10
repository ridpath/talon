#![allow(dead_code)]

use crate::ast::{Command, Expr, Literal};
use crate::rop::arch::TargetArch;
use crate::rop::extractor::ExtractionConfig;
use crate::rop::semantics::{GadgetSummary, TerminalKind};
use crate::rop::solver::{
    ChainConstraints, ChainEntry, ConstraintAwarePlanner, RopChainPlan, SynthesisGoal,
};
use crate::rop_gadget_finder::{Architecture, GadgetCategory, ROPGadgetFinder};
use crate::z3_solver::{Z3Constraint, Z3Solver, Z3Type};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};

/// Extraction settings for planning.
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

/// A `Command::VarDecl` holding a numeric constant.
fn number_var(name: &str, value: u64) -> Command {
    Command::VarDecl {
        name: name.to_string(),
        value: Expr::Literal(Literal::Number(value as i64)),
    }
}

/// A `Command::VarDecl` holding a list of numbers.
fn list_var(name: &str, values: &[u64]) -> Command {
    Command::VarDecl {
        name: name.to_string(),
        value: Expr::List(
            values
                .iter()
                .map(|value| Expr::Literal(Literal::Number(*value as i64)))
                .collect(),
        ),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Goal {
    pub goal_type: String,
    pub target_address: Option<u64>,
    pub target_value: Option<u64>,
    pub constraints: Vec<String>,
    pub available_primitives: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Primitive {
    pub name: String,
    pub capability: String,
    pub cost: u32,
    pub prerequisites: Vec<String>,
    pub effects: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ActionNode {
    pub action: String,
    pub cost: u32,
    pub children: Vec<usize>,
}

pub struct GoalPlanner {
    primitives: HashMap<String, Primitive>,
    knowledge_base: HashMap<String, Vec<String>>,
    gadget_finder: Option<ROPGadgetFinder>,
    binary_path: Option<String>,
    /// Semantic view of the loaded binary, used by the ROP planner.
    gadgets: Vec<GadgetSummary>,
    arch: TargetArch,
    constraints: ChainConstraints,
}

impl Default for GoalPlanner {
    fn default() -> Self {
        Self::new()
    }
}

impl GoalPlanner {
    pub fn new() -> Self {
        let mut planner = GoalPlanner {
            primitives: HashMap::new(),
            knowledge_base: HashMap::new(),
            gadget_finder: None,
            binary_path: None,
            gadgets: Vec::new(),
            arch: TargetArch::X64,
            constraints: ChainConstraints::default(),
        };
        planner.initialize_primitives();
        planner
    }

    pub fn set_binary(&mut self, binary_path: String) -> Result<(), String> {
        log::info!("Goal planner analyzing binary: {}", binary_path);
        let mut finder = ROPGadgetFinder::new(Architecture::X64)?;
        finder.analyze_file(&binary_path)?;
        self.gadgets = summaries_for(&binary_path)?;
        self.arch = std::fs::read(&binary_path)
            .ok()
            .and_then(|bytes| TargetArch::detect_from_bytes(&bytes).ok())
            .unwrap_or(TargetArch::X64);
        self.gadget_finder = Some(finder);
        self.binary_path = Some(binary_path);
        Ok(())
    }

    fn initialize_primitives(&mut self) {
        self.primitives.insert(
            "write4".to_string(),
            Primitive {
                name: "write4".to_string(),
                capability: "write_4_bytes".to_string(),
                cost: 1,
                prerequisites: vec!["control_flow".to_string()],
                effects: vec!["arbitrary_write".to_string()],
            },
        );

        self.primitives.insert(
            "read8".to_string(),
            Primitive {
                name: "read8".to_string(),
                capability: "read_8_bytes".to_string(),
                cost: 1,
                prerequisites: vec![],
                effects: vec!["information_leak".to_string()],
            },
        );

        self.primitives.insert(
            "stack_pivot".to_string(),
            Primitive {
                name: "stack_pivot".to_string(),
                capability: "control_stack_pointer".to_string(),
                cost: 2,
                prerequisites: vec!["buffer_overflow".to_string()],
                effects: vec!["control_flow".to_string()],
            },
        );

        self.primitives.insert(
            "rop_gadget".to_string(),
            Primitive {
                name: "rop_gadget".to_string(),
                capability: "execute_gadget".to_string(),
                cost: 1,
                prerequisites: vec!["control_flow".to_string()],
                effects: vec!["arbitrary_code_execution".to_string()],
            },
        );

        self.primitives.insert(
            "format_string".to_string(),
            Primitive {
                name: "format_string".to_string(),
                capability: "format_string_exploit".to_string(),
                cost: 1,
                prerequisites: vec![],
                effects: vec![
                    "arbitrary_write".to_string(),
                    "information_leak".to_string(),
                ],
            },
        );

        self.primitives.insert(
            "heap_spray".to_string(),
            Primitive {
                name: "heap_spray".to_string(),
                capability: "spray_heap".to_string(),
                cost: 3,
                prerequisites: vec![],
                effects: vec!["controlled_memory_layout".to_string()],
            },
        );

        self.primitives.insert(
            "uaf_trigger".to_string(),
            Primitive {
                name: "uaf_trigger".to_string(),
                capability: "use_after_free".to_string(),
                cost: 2,
                prerequisites: vec!["controlled_memory_layout".to_string()],
                effects: vec!["arbitrary_write".to_string()],
            },
        );
    }

    pub async fn synthesize_plan(&self, goal: &Goal) -> Result<Vec<String>, String> {
        let target_capability = match goal.goal_type.as_str() {
            "arbitrary_write" => "arbitrary_write",
            "code_execution" => "arbitrary_code_execution",
            "information_leak" => "information_leak",
            _ => return Err(format!("Unknown goal type: {}", goal.goal_type)),
        };

        let plan = self.backward_search(target_capability, &goal.constraints)?;

        if plan.is_empty() {
            return Err(format!("No plan found for goal: {}", goal.goal_type));
        }

        Ok(plan)
    }

    fn backward_search(&self, target: &str, constraints: &[String]) -> Result<Vec<String>, String> {
        let mut plan = Vec::new();
        let mut current_goals = VecDeque::new();
        let mut satisfied = HashSet::new();

        current_goals.push_back(target.to_string());

        while let Some(goal) = current_goals.pop_front() {
            if satisfied.contains(&goal) {
                continue;
            }

            let applicable_primitives: Vec<&Primitive> = self
                .primitives
                .values()
                .filter(|p| p.effects.contains(&goal) && self.meets_constraints(p, constraints))
                .collect();

            if let Some(best_primitive) = applicable_primitives.iter().min_by_key(|p| p.cost) {
                plan.push(best_primitive.name.clone());
                satisfied.insert(goal.clone());

                for prereq in &best_primitive.prerequisites {
                    if !satisfied.contains(prereq) {
                        current_goals.push_back(prereq.clone());
                    }
                }
            } else if goal == target {
                return Err(format!(
                    "Cannot satisfy goal: {} with given constraints",
                    goal
                ));
            }
        }

        plan.reverse();
        Ok(plan)
    }

    fn meets_constraints(&self, primitive: &Primitive, constraints: &[String]) -> bool {
        for constraint in constraints {
            match constraint.as_str() {
                "no_null_bytes" => {
                    if primitive.name.contains("write4") {
                        return false;
                    }
                }
                "must_preserve_rdx" => {
                    if primitive.name == "rop_gadget" {
                        return false;
                    }
                }
                "nx_enabled" => {
                    if primitive.name.contains("shellcode") {
                        return false;
                    }
                }
                _ => {}
            }
        }
        true
    }

    pub async fn generate_exploit_code(
        &self,
        plan: &[String],
        goal: &Goal,
    ) -> Result<Vec<Command>, String> {
        let mut commands = Vec::new();

        let finder = self
            .gadget_finder
            .as_ref()
            .ok_or_else(|| "No binary loaded. Call set_binary() first".to_string())?;

        for step in plan {
            match step.as_str() {
                "format_string" => {
                    commands.extend(self.generate_format_string_commands(goal)?);
                }
                "stack_pivot" => {
                    commands.extend(self.generate_stack_pivot_commands(goal, finder)?);
                }
                "write4" => {
                    commands.extend(self.generate_write4_commands(goal, finder)?);
                }
                "rop_gadget" => {
                    commands.extend(self.generate_rop_commands(goal, finder)?);
                }
                "heap_spray" => {
                    commands.extend(self.generate_heap_spray_commands(goal)?);
                }
                "uaf_trigger" => {
                    commands.extend(self.generate_uaf_commands(goal)?);
                }
                _ => {
                    log::warn!("Unknown exploit step: {}", step);
                }
            }
        }

        log::info!(
            "Generated {} commands from plan with {} steps",
            commands.len(),
            plan.len()
        );
        Ok(commands)
    }

    fn generate_format_string_commands(&self, goal: &Goal) -> Result<Vec<Command>, String> {
        // A format-string write has to be told where it writes and what it
        // writes. A placeholder address here would produce a command that looks
        // like a plan and points nowhere.
        let target = goal
            .target_address
            .ok_or("a format-string goal needs target_address: the address to write to")?;
        let value = goal
            .target_value
            .ok_or("a format-string goal needs target_value: the value to write")?;

        let mut solver = Z3Solver::new();
        solver.add_variable("offset".to_string(), Z3Type::Integer, 32);
        for constraint in &goal.constraints {
            if constraint == "no_null_bytes" {
                solver.add_constraint(Z3Constraint::NoNullBytes("offset".to_string()));
            }
        }

        let commands = vec![
            Command::VarDecl {
                name: "target_addr".to_string(),
                value: Expr::Literal(Literal::Number(target as i64)),
            },
            Command::VarDecl {
                name: "target_value".to_string(),
                value: Expr::Literal(Literal::Number(value as i64)),
            },
        ];

        log::info!("Generated format string exploit for address 0x{:x}", target);
        Ok(commands)
    }

    fn generate_stack_pivot_commands(
        &self,
        goal: &Goal,
        finder: &ROPGadgetFinder,
    ) -> Result<Vec<Command>, String> {
        // The pivot gadget is chosen by its semantic effect, not by position in
        // the gadget list: `sp_pivot` is what actually moves rsp.
        let pivot = self
            .gadgets
            .iter()
            .filter(|gadget| gadget.effect.sp_pivot.is_some())
            .min_by_key(|gadget| (gadget.cost, gadget.address))
            .ok_or_else(|| "No stack pivot gadgets found in binary".to_string())?;

        log::info!(
            "Using stack pivot gadget at 0x{:x}: {:?}",
            pivot.address,
            pivot.instructions
        );

        let mut commands = vec![number_var("pivot_gadget", pivot.address)];

        // With a target address the planner can build the whole chain, which is
        // what makes the pivot usable rather than merely located.
        if let Some(target) = goal.target_address {
            let plan = ConstraintAwarePlanner::new(
                self.arch,
                self.gadgets.clone(),
                self.constraints.clone(),
                SynthesisGoal::StackPivot { new_sp: target },
            )
            .plan()
            .map_err(|err| format!("stack pivot planning failed: {}", err))?;
            commands.push(list_var("pivot_chain", &plan_words(&plan)));
        } else {
            // Fall back to the category view so callers that predate the
            // semantic planner still see the gadget they came for.
            let pivots = finder.find_gadgets_by_category(GadgetCategory::StackPivot);
            if pivots.is_empty() {
                return Err("No stack pivot gadgets found in binary".to_string());
            }
        }

        Ok(commands)
    }

    fn generate_write4_commands(
        &self,
        goal: &Goal,
        finder: &ROPGadgetFinder,
    ) -> Result<Vec<Command>, String> {
        // A format-string write has to be told where it writes and what it
        // writes. A placeholder address here would produce a command that looks
        // like a plan and points nowhere.
        let target = goal
            .target_address
            .ok_or("a format-string goal needs target_address: the address to write to")?;
        let value = goal
            .target_value
            .ok_or("a format-string goal needs target_value: the value to write")?;

        // The planner decides which gadgets perform the store; picking the first
        // load and store gadget from a category list is what used to go wrong.
        let plan = ConstraintAwarePlanner::new(
            self.arch,
            self.gadgets.clone(),
            self.constraints.clone(),
            SynthesisGoal::WriteMem {
                addr: target,
                data: value.to_le_bytes().to_vec(),
            },
        )
        .plan();

        let mut commands = vec![
            number_var("target_addr", target),
            number_var("target_value", value),
        ];

        match plan {
            Ok(plan) => {
                log::info!(
                    "Planned write4 chain of {} bytes using {} gadgets",
                    plan.len(),
                    plan.gadget_count()
                );
                commands.push(list_var("write4_chain", &plan_words(&plan)));
                if let Some(gadget) = plan.gadgets.first() {
                    commands.push(number_var("load_gadget", gadget.address));
                }
                if let Some(gadget) = plan.gadgets.last() {
                    commands.push(number_var("store_gadget", gadget.address));
                }
            }
            Err(err) => {
                // Report the reason and fall back to the category view so a
                // caller still receives the addresses it asked for.
                log::warn!("write4 planning failed: {}", err);
                let load_gadgets = finder.find_gadgets_by_category(GadgetCategory::LoadRegister);
                let store_gadgets = finder.find_gadgets_by_category(GadgetCategory::StoreMemory);
                if load_gadgets.is_empty() || store_gadgets.is_empty() {
                    return Err(format!(
                        "Insufficient gadgets for write4 primitive ({})",
                        err
                    ));
                }
                commands.push(number_var("load_gadget", load_gadgets[0].address));
                commands.push(number_var("store_gadget", store_gadgets[0].address));
            }
        }

        Ok(commands)
    }

    fn generate_rop_commands(
        &self,
        goal: &Goal,
        finder: &ROPGadgetFinder,
    ) -> Result<Vec<Command>, String> {
        // With a target address the chain dispatches into it, which is the whole
        // point of the primitive; the planner produces the words in order.
        if let Some(target) = goal.target_address {
            let plan = ConstraintAwarePlanner::new(
                self.arch,
                self.gadgets.clone(),
                self.constraints.clone(),
                SynthesisGoal::Call {
                    target,
                    args: Vec::new(),
                },
            )
            .plan()
            .map_err(|err| format!("ROP planning failed: {}", err))?;

            log::info!(
                "Planned dispatch chain of {} bytes to 0x{:x}",
                plan.len(),
                target
            );
            let mut commands = vec![list_var("rop_chain", &plan_words(&plan))];
            commands.push(number_var(
                "rop_gadget",
                plan.gadgets
                    .first()
                    .map(|gadget| gadget.address)
                    .unwrap_or(target),
            ));
            return Ok(commands);
        }

        // No target: hand back the cheapest indirect-branch gadget, chosen by
        // its semantic terminal rather than by its position in a list.
        let gadget = self
            .gadgets
            .iter()
            .filter(|gadget| {
                matches!(
                    gadget.effect.terminal,
                    TerminalKind::IndirectJmp(_) | TerminalKind::IndirectCall(_)
                )
            })
            .min_by_key(|gadget| (gadget.cost, gadget.address))
            .ok_or_else(|| "No control flow gadgets found".to_string())?;

        log::info!(
            "Selected control flow gadget at 0x{:x}: {:?}",
            gadget.address,
            gadget.instructions
        );

        let _ = finder.find_gadgets_by_category(GadgetCategory::ControlFlow);
        Ok(vec![number_var("rop_gadget", gadget.address)])
    }

    fn generate_heap_spray_commands(&self, _goal: &Goal) -> Result<Vec<Command>, String> {
        Ok(vec![
            Command::VarDecl {
                name: "spray_count".to_string(),
                value: Expr::Literal(Literal::Number(1000)),
            },
            Command::VarDecl {
                name: "spray_size".to_string(),
                value: Expr::Literal(Literal::Number(256)),
            },
        ])
    }

    fn generate_uaf_commands(&self, _goal: &Goal) -> Result<Vec<Command>, String> {
        Ok(vec![Command::VarDecl {
            name: "chunk_size".to_string(),
            value: Expr::Literal(Literal::Number(256)),
        }])
    }

    pub fn add_primitive(&mut self, primitive: Primitive) {
        self.primitives.insert(primitive.name.clone(), primitive);
    }

    pub fn add_knowledge(&mut self, key: String, techniques: Vec<String>) {
        self.knowledge_base.insert(key, techniques);
    }
}
