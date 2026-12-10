//! A stateful ROP builder.
//!
//! The single-call planner ([`ConstraintAwarePlanner`]) is stateless: each goal
//! is planned in isolation, so a multi-call exploit has to reason about the
//! stack layout by hand. [`RopBuilder`] is the opposite: it *accumulates* calls
//! and writes and owns the offset, so an exploit reads like intent instead of a
//! wall of words:
//!
//! ```text
//! let rop = RopBuilder::new(arch, gadgets, constraints)
//!     .call(elf.plt.system, &[binsh])     // 1
//!     .ret()                              // ABI alignment between calls
//!     .call(elf.plt.exit, &[0]);          // 2
//! let payload = rop.build()?;             // one chain, correct offsets
//! ```
//!
//! Every step is a [`SynthesisGoal`] planned by the existing engine, so the
//! builder inherits all of its constraint enforcement and diagnostics. The only
//! thing it adds is state: the segments are concatenated in order, and the
//! caller uses [`RopBuilder::ret`] to insert a bare `ret` sled where the SysV
//! ABI needs the stack re-aligned between two return-dispatched calls.

use crate::rop::arch::TargetArch;
use crate::rop::error::{RopError, SolverStrategy};
use crate::rop::semantics::{GadgetSummary, TerminalKind};
use crate::rop::solver::{
    ChainConstraints, ChainEntry, ConstraintAwarePlanner, RopChainPlan, SynthesisGoal,
};

/// A stateful accumulator of ROP segments (calls, writes, pivots, ret sleds).
#[derive(Debug, Clone)]
pub struct RopBuilder {
    arch: TargetArch,
    gadgets: Vec<GadgetSummary>,
    constraints: ChainConstraints,
    big_endian: bool,
    segments: Vec<RopChainPlan>,
}

impl RopBuilder {
    /// A new, empty builder over `gadgets`.
    pub fn new(
        arch: TargetArch,
        gadgets: Vec<GadgetSummary>,
        constraints: ChainConstraints,
    ) -> Self {
        Self {
            arch,
            gadgets,
            constraints,
            big_endian: false,
            segments: Vec::new(),
        }
    }

    /// Serialize address and data words big-endian.
    pub fn with_big_endian(mut self, big_endian: bool) -> Self {
        self.big_endian = big_endian;
        self
    }

    /// The number of segments accumulated so far.
    pub fn len(&self) -> usize {
        self.segments.len()
    }

    /// Whether nothing has been accumulated.
    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }

    /// Plan a single goal through the engine this builder wraps.
    fn plan(&self, goal: SynthesisGoal) -> Result<RopChainPlan, RopError> {
        let mut planner = ConstraintAwarePlanner::new(
            self.arch,
            self.gadgets.clone(),
            self.constraints.clone(),
            goal,
        );
        if self.big_endian {
            planner = planner.with_big_endian(true);
        }
        planner.plan()
    }

    /// Append a function call: set the argument registers, then return into
    /// `target`. On x86 the arguments ride on the stack after `target` (cdecl).
    pub fn call(&mut self, target: u64, args: &[u64]) -> Result<&mut Self, RopError> {
        let plan = self.plan(SynthesisGoal::Call {
            target,
            args: args.to_vec(),
        })?;
        self.segments.push(plan);
        Ok(self)
    }

    /// Append an arbitrary memory write of `data` at `addr`.
    pub fn write(&mut self, addr: u64, data: &[u8]) -> Result<&mut Self, RopError> {
        let plan = self.plan(SynthesisGoal::WriteMem {
            addr,
            data: data.to_vec(),
        })?;
        self.segments.push(plan);
        Ok(self)
    }

    /// Append a bare `ret` sled gadget. This is the ABI-alignment shim to place
    /// between two return-dispatched calls when the stack residue is wrong.
    pub fn ret(&mut self) -> Result<&mut Self, RopError> {
        let sled = self
            .gadgets
            .iter()
            .find(|g| {
                g.effect.terminal == TerminalKind::Ret { imm_bytes: 0 }
                    && g.effect.popped.is_empty()
                    && g.effect.reg_moves.is_empty()
                    && g.effect.const_writes.is_empty()
                    && g.effect.sp_pivot.is_none()
            })
            .cloned()
            .ok_or_else(|| RopError::StrategyUnavailable {
                strategy: SolverStrategy::DirectRop,
                reason: "no bare `ret` gadget is available for stack alignment".to_string(),
            })?;

        let mut plan = RopChainPlan::new(self.arch, self.big_endian, self.constraints.pad_word);
        plan.add_gadget(sled);
        self.segments.push(plan);
        Ok(self)
    }

    /// Concatenate every accumulated segment into one chain, in order.
    ///
    /// The segments are re-serialized through [`RopChainPlan`], so the result's
    /// `bytes`, `gadgets`, and `stack_consumed` reflect the combined chain. The
    /// caller is responsible for any `ret` sleds between calls (see [`Self::ret`]);
    /// this method performs no alignment magic of its own.
    pub fn build(&self) -> Result<RopChainPlan, RopError> {
        let mut out = RopChainPlan::new(self.arch, self.big_endian, self.constraints.pad_word);
        for segment in &self.segments {
            for entry in &segment.entries {
                match entry {
                    ChainEntry::Gadget(g) => out.add_gadget((**g).clone()),
                    ChainEntry::Word(w) => out.add_word(*w),
                    ChainEntry::Pad => out.add_pad(),
                }
            }
        }
        out.stack_consumed = out.bytes.len();
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_builder_builds_an_empty_plan() {
        let builder = RopBuilder::new(TargetArch::X64, Vec::new(), ChainConstraints::default());
        assert!(builder.is_empty());
        let plan = builder.build().unwrap();
        assert!(plan.is_empty());
        assert_eq!(plan.bytes.len(), 0);
    }

    #[test]
    fn ret_without_a_ret_gadget_reports_a_strategy_error() {
        let mut builder = RopBuilder::new(TargetArch::X64, Vec::new(), ChainConstraints::default());
        let err = builder.ret().unwrap_err();
        assert!(matches!(err, RopError::StrategyUnavailable { .. }));
    }

    #[test]
    fn len_tracks_segments() {
        let mut builder = RopBuilder::new(TargetArch::X64, Vec::new(), ChainConstraints::default());
        assert_eq!(builder.len(), 0);
        // A builder with no gadgets cannot plan a call, so just exercise the
        // length bookkeeping via a directly pushed plan segment.
        let mut plan = RopChainPlan::new(TargetArch::X64, false, 0x41);
        plan.add_word(0x1234);
        builder.segments.push(plan);
        assert_eq!(builder.len(), 1);
        assert!(!builder.is_empty());
        let built = builder.build().unwrap();
        assert_eq!(built.bytes.len(), 8);
    }

    /// Lifts every gadget in a raw byte blob through the production extraction
    /// pipeline, so the builder is tested against the summaries a caller gets.
    fn extract(arch: TargetArch, base: u64, bytes: &[u8]) -> Vec<GadgetSummary> {
        use crate::rop::extractor::{analyze_bytes_semantic, ExtractionConfig};
        let cfg = ExtractionConfig::default()
            .with_max_insns(4)
            .with_jop(false)
            .with_syscalls(true)
            .with_dedup(false);
        analyze_bytes_semantic(bytes, base, arch, false, &cfg).expect("extraction")
    }

    #[test]
    fn call_and_ret_build_a_concatenated_chain() {
        // pop rdi; ret at 0x400000, a bare ret at 0x400001 (the 0xc3 terminator).
        let gadgets = extract(TargetArch::X64, 0x400000, &[0x5f, 0xc3, 0x90, 0x90]);
        assert!(gadgets.iter().any(|g| g.address == 0x400000));

        let mut builder = RopBuilder::new(TargetArch::X64, gadgets, ChainConstraints::default());

        // First call: set rdi = 0x1234, return into 0x404000.
        builder.call(0x404000, &[0x1234]).expect("call plans");
        assert_eq!(builder.len(), 1);

        // The bare ret must be discoverable for explicit alignment.
        builder.ret().expect("ret sled found");
        assert_eq!(builder.len(), 2);

        let plan = builder.build().expect("build concatenates");
        assert_eq!(plan.gadget_count(), 2); // pop rdi + ret
                                            // [pop rdi][0x1234][0x404000][ret] = 4 words = 32 bytes.
        assert_eq!(plan.bytes.len(), 32);
    }
}
