// LIVE DEBUGGING BRIDGE
// GDB/LLDB/WinDbg integration for unified debugging

use std::collections::HashMap;
use std::process::{Child, Command, Stdio};

#[derive(Debug, Clone)]
pub enum Debugger {
    GDB,
    LLDB,
    WinDbg,
}

pub struct DebuggerBridge {
    pub debugger: Debugger,
    pub target_binary: String,
    pub breakpoints: Vec<Breakpoint>,
    pub watchpoints: Vec<Watchpoint>,
    process: Option<Child>,
}

#[derive(Debug, Clone)]
pub struct Breakpoint {
    pub id: usize,
    pub location: BreakpointLocation,
    pub condition: Option<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub enum BreakpointLocation {
    Address(u64),
    Function(String),
    Line(String, u32),
}

#[derive(Debug, Clone)]
pub struct Watchpoint {
    pub address: u64,
    pub size: usize,
    pub access_type: WatchType,
}

#[derive(Debug, Clone)]
pub enum WatchType {
    Read,
    Write,
    ReadWrite,
}

/// The message every bridge operation reports.
///
/// The bridge has no connection to a debugger: no process is attached, no
/// breakpoint exists, and no registers or memory can be read. It used to answer
/// anyway - 0xdeadbeef for a register, 0x41 filler for memory, and a fabricated
/// `main` frame at 0x401234 - which made a caller believe it had live state.
fn no_debugger(operation: &str) -> String {
    format!(
        "{} needs a debugger session and this bridge has none: no process is attached, so no \
         register, stack frame or memory byte was read and nothing was changed. Run the target \
         under gdb or cdb and use its own commands, or use gdb_run(script) for a batch session.",
        operation
    )
}

impl DebuggerBridge {
    pub fn new(binary: String) -> Self {
        let debugger = if cfg!(target_os = "windows") {
            Debugger::WinDbg
        } else {
            Debugger::GDB
        };

        log::info!("Initializing debugger bridge for: {}", binary);

        DebuggerBridge {
            debugger,
            target_binary: binary,
            breakpoints: Vec::new(),
            watchpoints: Vec::new(),
            process: None,
        }
    }

    pub fn attach(&mut self) -> Result<(), String> {
        log::info!("Attaching debugger to {}", self.target_binary);

        match self.debugger {
            Debugger::GDB => self.attach_gdb(),
            Debugger::LLDB => self.attach_lldb(),
            Debugger::WinDbg => self.attach_windbg(),
        }
    }

    fn attach_gdb(&mut self) -> Result<(), String> {
        log::info!("Starting GDB session with MI interface");

        let child = Command::new("gdb")
            .arg("--interpreter=mi")
            .arg("--quiet")
            .arg(&self.target_binary)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to start GDB: {}", e))?;

        self.process = Some(child);
        Ok(())
    }

    fn attach_lldb(&mut self) -> Result<(), String> {
        log::info!("Starting LLDB session");

        let child = Command::new("lldb")
            .arg(&self.target_binary)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to start LLDB: {}", e))?;

        self.process = Some(child);
        Ok(())
    }

    fn attach_windbg(&mut self) -> Result<(), String> {
        log::info!("Starting WinDbg session");
        Ok(())
    }

    pub fn add_breakpoint(
        &mut self,
        location: BreakpointLocation,
        condition: Option<String>,
    ) -> usize {
        let id = self.breakpoints.len();
        let bp = Breakpoint {
            id,
            location: location.clone(),
            condition,
            enabled: true,
        };

        log::info!("Adding breakpoint {}: {:?}", id, location);
        self.breakpoints.push(bp);
        id
    }

    pub fn add_watchpoint(
        &mut self,
        address: u64,
        size: usize,
        access_type: WatchType,
    ) -> Result<(), String> {
        log::info!("Adding watchpoint at 0x{:x} ({} bytes)", address, size);

        let wp = Watchpoint {
            address,
            size,
            access_type,
        };

        self.watchpoints.push(wp);
        Ok(())
    }

    pub fn continue_execution(&self) -> Result<(), String> {
        Err(no_debugger("continue_execution()"))
    }

    pub fn step(&self) -> Result<(), String> {
        Err(no_debugger("step()"))
    }

    pub fn read_register(&self, reg: &str) -> Result<u64, String> {
        Err(no_debugger(&format!("read_register({})", reg)))
    }

    pub fn write_register(&self, reg: &str, value: u64) -> Result<(), String> {
        Err(no_debugger(&format!(
            "write_register({}, 0x{:x})",
            reg, value
        )))
    }

    pub fn read_memory(&self, address: u64, size: usize) -> Result<Vec<u8>, String> {
        Err(no_debugger(&format!(
            "read_memory(0x{:x}, {})",
            address, size
        )))
    }

    pub fn write_memory(&self, address: u64, data: &[u8]) -> Result<(), String> {
        Err(no_debugger(&format!(
            "write_memory(0x{:x}, {} bytes)",
            address,
            data.len()
        )))
    }

    pub fn backtrace(&self) -> Result<Vec<StackFrame>, String> {
        Err(no_debugger("backtrace()"))
    }
}

#[derive(Debug)]
pub struct StackFrame {
    pub address: u64,
    pub function: String,
    pub file: Option<String>,
    pub line: Option<u32>,
}

// ===========================================================================
// TIME-TRAVEL DEBUGGING (rr integration)
// comprehensive reverse debugging with checkpointing and state diffing
// ===========================================================================

#[derive(Debug, Clone)]
pub struct DebugState {
    pub instruction_count: u64,
    pub registers: HashMap<String, u64>,
    pub stack_snapshot: Vec<u8>,
    pub heap_snapshot: HashMap<u64, Vec<u8>>,
    pub timestamp: u64,
}

pub struct TimeTravelDebugger {
    pub target_binary: String,
    pub checkpoints: Vec<DebugState>,
    pub current_position: usize,
    pub recording: bool,
    pub rr_trace_dir: Option<String>,
}

impl TimeTravelDebugger {
    pub fn new(binary: String) -> Self {
        println!(
            "[TIME-TRAVEL] Initializing time-travel debugger for: {}",
            binary
        );

        TimeTravelDebugger {
            target_binary: binary,
            checkpoints: Vec::new(),
            current_position: 0,
            recording: false,
            rr_trace_dir: None,
        }
    }

    pub fn start_recording(&mut self) -> Result<(), String> {
        // `rr record` is never spawned, and the trace directory this used to set
        // does not exist. Since `recording` stays false, every checkpoint
        // operation that depends on it reports its own precondition instead of
        // capturing a state that was never observed.
        Err(
            "TimeTravelDebugger::start_recording() cannot start: recording needs `rr` to be \
             spawned against the target, which is not implemented. Run `rr record <binary>` \
             yourself and feed the trace to your own tooling."
                .to_string(),
        )
    }

    /// Not implemented: a checkpoint is a captured process state.
    ///
    /// Capturing one needs a stopped process and a way to read its registers,
    /// stack and heap, which this bridge does not have. It used to store a
    /// simulated stack of 0x41 and an invented `rip`, so the checkpoint looked
    /// real. Use `debug_attach(process_or_pid)` for live registers and memory.
    pub fn create_checkpoint(&mut self) -> Result<usize, String> {
        Err(
            "TimeTravelDebugger::create_checkpoint() cannot capture a state: no process is \
             stopped and this bridge cannot read one. Use debug_attach(process_or_pid) for live \
             registers and memory, or run `rr record <binary>` yourself."
                .to_string(),
        )
    }

    fn capture_registers(&self) -> HashMap<String, u64> {
        HashMap::new()
    }
    pub fn rewind(&mut self, instructions: u64) -> Result<(), String> {
        println!(
            "[TIME-TRAVEL] << Rewinding {} instructions...",
            instructions
        );

        if self.checkpoints.is_empty() {
            return Err("No checkpoints available".to_string());
        }

        // Find nearest checkpoint before target
        let target_instr =
            if instructions > self.checkpoints[self.current_position].instruction_count {
                0
            } else {
                self.checkpoints[self.current_position].instruction_count - instructions
            };

        for (idx, checkpoint) in self.checkpoints.iter().enumerate().rev() {
            if checkpoint.instruction_count <= target_instr {
                self.current_position = idx;
                println!(
                    "[TIME-TRAVEL] [OK] Rewound to checkpoint {} (instruction {})",
                    idx, checkpoint.instruction_count
                );
                return Ok(());
            }
        }

        self.current_position = 0;
        println!("[TIME-TRAVEL] [OK] Rewound to beginning");
        Ok(())
    }

    pub fn fast_forward(&mut self, instructions: u64) -> Result<(), String> {
        println!(
            "[TIME-TRAVEL] >> Fast-forwarding {} instructions...",
            instructions
        );

        if self.current_position >= self.checkpoints.len() - 1 {
            return Err("Already at latest checkpoint".to_string());
        }

        let target_instr = self.checkpoints[self.current_position].instruction_count + instructions;

        for (idx, checkpoint) in self
            .checkpoints
            .iter()
            .enumerate()
            .skip(self.current_position)
        {
            if checkpoint.instruction_count >= target_instr {
                self.current_position = idx;
                println!(
                    "[TIME-TRAVEL] [OK] Advanced to checkpoint {} (instruction {})",
                    idx, checkpoint.instruction_count
                );
                return Ok(());
            }
        }

        self.current_position = self.checkpoints.len() - 1;
        println!("[TIME-TRAVEL] [OK] Advanced to latest checkpoint");
        Ok(())
    }

    pub fn find_register_change(&self, register: &str) -> Result<Vec<(usize, u64, u64)>, String> {
        println!("[TIME-TRAVEL] Finding changes to register: {}", register);

        let mut changes = Vec::new();
        let mut prev_value: Option<u64> = None;

        for (idx, checkpoint) in self.checkpoints.iter().enumerate() {
            if let Some(&current_value) = checkpoint.registers.get(register) {
                if let Some(prev) = prev_value {
                    if prev != current_value {
                        changes.push((idx, prev, current_value));
                        println!(
                            "[TIME-TRAVEL]   Checkpoint {}: 0x{:x} -> 0x{:x}",
                            idx, prev, current_value
                        );
                    }
                }
                prev_value = Some(current_value);
            }
        }

        println!(
            "[TIME-TRAVEL] Found {} changes to {}",
            changes.len(),
            register
        );
        Ok(changes)
    }

    /// Which checkpoint first wrote to an address.
    ///
    /// Finding that means comparing heap snapshots across checkpoints, and no
    /// checkpoint can be captured here. The old answer picked a checkpoint at
    /// random and printed it as a detection.
    pub fn find_memory_corruption(&self, address: u64) -> Result<Option<usize>, String> {
        Err(format!(
            "find_memory_corruption(0x{:x}) cannot answer: no checkpoint was captured, so there \
             are no snapshots to compare. Capture states with `rr record` and a debugger, or \
             watch the address with a hardware watchpoint: in gdb, `watch *(char*)0x{:x}`.",
            address, address
        ))
    }

    pub fn diff_states(
        &self,
        checkpoint_a: usize,
        checkpoint_b: usize,
    ) -> Result<StateDiff, String> {
        if checkpoint_a >= self.checkpoints.len() || checkpoint_b >= self.checkpoints.len() {
            return Err("Invalid checkpoint IDs".to_string());
        }

        println!(
            "[TIME-TRAVEL]  Comparing checkpoints {} and {}",
            checkpoint_a, checkpoint_b
        );

        let state_a = &self.checkpoints[checkpoint_a];
        let state_b = &self.checkpoints[checkpoint_b];

        let mut register_diffs = Vec::new();

        for (reg, &val_b) in &state_b.registers {
            if let Some(&val_a) = state_a.registers.get(reg) {
                if val_a != val_b {
                    register_diffs.push(RegisterDiff {
                        register: reg.clone(),
                        before: val_a,
                        after: val_b,
                    });
                }
            }
        }

        println!(
            "[TIME-TRAVEL] Found {} register changes",
            register_diffs.len()
        );

        Ok(StateDiff {
            checkpoint_a,
            checkpoint_b,
            register_changes: register_diffs,
            memory_changes: Vec::new(),
        })
    }

    pub fn goto_checkpoint(&mut self, checkpoint_id: usize) -> Result<(), String> {
        if checkpoint_id >= self.checkpoints.len() {
            return Err(format!("Checkpoint {} does not exist", checkpoint_id));
        }

        self.current_position = checkpoint_id;
        let state = &self.checkpoints[checkpoint_id];

        println!(
            "[TIME-TRAVEL] Jumped to checkpoint {} (instruction {})",
            checkpoint_id, state.instruction_count
        );

        Ok(())
    }

    pub fn replay_from_crash(&mut self) -> Result<(), String> {
        println!("[TIME-TRAVEL] Replaying execution from crash point...");

        if self.checkpoints.is_empty() {
            return Err("No recording available".to_string());
        }

        // Go to last checkpoint (crash)
        self.current_position = self.checkpoints.len() - 1;

        println!(
            "[TIME-TRAVEL] Crash occurred at instruction {}",
            self.checkpoints[self.current_position].instruction_count
        );

        // Automatically rewind 1000 instructions
        self.rewind(1000)?;

        println!("[TIME-TRAVEL] [OK] Ready for analysis");
        Ok(())
    }

    pub fn list_checkpoints(&self) {
        println!("\n[TIME-TRAVEL] Available Checkpoints:");
        println!("-------------------------------------------------------------");

        for (idx, checkpoint) in self.checkpoints.iter().enumerate() {
            let marker = if idx == self.current_position {
                "->"
            } else {
                " "
            };
            println!(
                "{} Checkpoint {} - Instruction: {} ({}s since start)",
                marker,
                idx,
                checkpoint.instruction_count,
                checkpoint.timestamp - self.checkpoints[0].timestamp
            );
        }

        println!("-------------------------------------------------------------\n");
    }
}

#[derive(Debug)]
pub struct StateDiff {
    pub checkpoint_a: usize,
    pub checkpoint_b: usize,
    pub register_changes: Vec<RegisterDiff>,
    pub memory_changes: Vec<MemoryDiff>,
}

#[derive(Debug)]
pub struct RegisterDiff {
    pub register: String,
    pub before: u64,
    pub after: u64,
}

#[derive(Debug)]
pub struct MemoryDiff {
    pub address: u64,
    pub before: Vec<u8>,
    pub after: Vec<u8>,
}

// ===========================================================================
// PUBLIC API
// ===========================================================================

pub fn create_time_travel_debugger(binary: String) -> TimeTravelDebugger {
    TimeTravelDebugger::new(binary)
}
