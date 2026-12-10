pub mod analysis;
pub mod arch;
pub mod builder;
pub mod error;
pub mod extractor;
pub mod semantics;
pub mod solver;
pub mod strategies;

pub use analysis::{clear_cache, load_summaries, load_summaries_owned};
pub use arch::TargetArch;
pub use builder::RopBuilder;
pub use error::{RopError, SolverStrategy};
pub use extractor::{
    analyze_bytes, analyze_bytes_semantic, extract_executable_segments, extract_from_binary,
    extract_from_path, extract_summaries_from_binary, extract_summaries_from_path,
    ExecutableSegment, ExtractionConfig, RawGadget,
};
pub use semantics::{
    deduplicate_pareto, gadget_starts_with, Effect, GadgetSummary, MemOp, Reg, TerminalKind,
};
pub use solver::{
    arg_registers, syscall_registers, ChainConstraints, ChainEntry, ConstraintAwarePlanner,
    RopChainPlan, SynthesisGoal,
};
pub use strategies::{
    cop, detect_csu_pair, jop, ret2csu, ret2libc, ret2syscall, sigreturn_frame_words, srop_execve,
    stack_pivot, CsuPair, LibcTarget, StrategyContext, StrategyOrchestrator, StrategyPlan,
    DEFAULT_STRATEGY_ORDER, SIGRETURN_FRAME_BYTES, SIGRETURN_FRAME_FIELDS,
};
