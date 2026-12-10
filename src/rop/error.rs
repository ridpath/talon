use crate::rop::arch::TargetArch;
use std::fmt;

/// Symbolic register identifier used in planner error diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Reg(pub String);

impl Reg {
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }
}

impl From<&str> for Reg {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

impl From<String> for Reg {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl fmt::Display for Reg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Synthesis strategies, in the order the orchestrator tries them.
///
/// The ordering is the fallback ladder: the direct, most general planner comes
/// first, then the call-oriented strategies, then the syscall and sigreturn
/// ones, then the control-flow-transfer strategies. Each is tried only for the
/// goals it can actually serve; see [`crate::rop::strategies`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SolverStrategy {
    /// Constraint-aware graph search over direct gadgets.
    DirectRop,
    /// ABI-conformant argument setup followed by a resolved libc function.
    Ret2Libc,
    /// `__libc_csu_init` six-register pop widget plus its indirect-call widget.
    Ret2Csu,
    /// Syscall number and argument registers plus a syscall-family terminal.
    Ret2Syscall,
    /// `rt_sigreturn` number, one syscall, then a complete signal frame.
    Srop,
    /// Stack-pointer pivot through `xchg`/`mov rsp`/`leave` and friends.
    StackPivot,
    /// Register setup followed by an indirect jump gadget.
    Jop,
    /// Register setup followed by an indirect call gadget.
    Cop,
}

impl SolverStrategy {
    /// Stable lowercase identifier used in diagnostics and serialized output.
    pub fn as_str(self) -> &'static str {
        match self {
            SolverStrategy::DirectRop => "direct-rop",
            SolverStrategy::Ret2Libc => "ret2libc",
            SolverStrategy::Ret2Csu => "ret2csu",
            SolverStrategy::Ret2Syscall => "ret2syscall",
            SolverStrategy::Srop => "srop",
            SolverStrategy::StackPivot => "stack-pivot",
            SolverStrategy::Jop => "jop",
            SolverStrategy::Cop => "cop",
        }
    }
}

impl fmt::Display for SolverStrategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured errors returned by the ROP extraction and synthesis subsystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RopError {
    BinaryParseFailed {
        path: String,
        detail: String,
    },
    UnsupportedArch(String),
    NoExecutableSegments {
        path: String,
    },
    NoGadgetsFound {
        arch: TargetArch,
    },
    MissingRegisterTransfer {
        target: Reg,
        available_sources: Vec<Reg>,
        eliminated_by_bad_bytes: usize,
    },
    BadByteConflict {
        context: String,
        byte: u8,
    },
    UnalignedStack {
        required: u8,
        actual_mod: u8,
        missing_ret_gadget: bool,
    },
    LengthExceeded {
        max_bytes: usize,
        actual_bytes: usize,
    },
    StrategyUnavailable {
        strategy: SolverStrategy,
        reason: String,
    },
    DisassemblerInitFailed(String),
}

impl fmt::Display for RopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RopError::BinaryParseFailed { path, detail } => {
                write!(f, "failed to parse binary '{}': {}", path, detail)
            }
            RopError::UnsupportedArch(arch) => {
                write!(f, "unsupported architecture: {}", arch)
            }
            RopError::NoExecutableSegments { path } => {
                write!(f, "no executable segments found in '{}'", path)
            }
            RopError::NoGadgetsFound { arch } => {
                write!(f, "no usable gadgets found for architecture {}", arch)
            }
            RopError::MissingRegisterTransfer {
                target,
                available_sources,
                eliminated_by_bad_bytes,
            } => {
                let srcs: Vec<&str> = available_sources.iter().map(|r| r.0.as_str()).collect();
                write!(
                    f,
                    "cannot transfer to register {} (sources: [{}], {} eliminated by bad bytes)",
                    target,
                    srcs.join(", "),
                    eliminated_by_bad_bytes
                )
            }
            RopError::BadByteConflict { context, byte } => {
                write!(f, "bad byte 0x{:02x} conflict in {}", byte, context)
            }
            RopError::UnalignedStack {
                required,
                actual_mod,
                missing_ret_gadget,
            } => {
                write!(
                    f,
                    "stack misaligned: requires {}-byte alignment (mod={}), missing ret gadget={}",
                    required, actual_mod, missing_ret_gadget
                )
            }
            RopError::LengthExceeded {
                max_bytes,
                actual_bytes,
            } => {
                write!(
                    f,
                    "payload length {} exceeds maximum allowed {} bytes",
                    actual_bytes, max_bytes
                )
            }
            RopError::StrategyUnavailable { strategy, reason } => {
                write!(f, "solver strategy '{}' unavailable: {}", strategy, reason)
            }
            RopError::DisassemblerInitFailed(detail) => {
                write!(f, "failed to initialize disassembler: {}", detail)
            }
        }
    }
}

impl std::error::Error for RopError {}

impl From<RopError> for String {
    fn from(err: RopError) -> Self {
        err.to_string()
    }
}
