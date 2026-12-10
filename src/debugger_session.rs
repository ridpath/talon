//! A live debugger session.
//!
//! A script states what it wants to know - a register, a memory range, a
//! breakpoint - and this module asks the debugger the target already runs
//! under. Nothing is remembered between calls: every question is a batch
//! session against the live process, so a value can only come from the process
//! itself.
//!
//! Two debuggers are understood: `gdb` (Linux) and `cdb` (Windows). The
//! program is looked up in this order:
//!
//! 1. the environment variable `TALON_GDB` or `TALON_CDB`, which names the exact
//!    executable to use (a build from source, a wrapper, a cross-debugger);
//! 2. `gdb` or `cdb` on `PATH`.
//!
//! When neither is there, every call reports which tool was looked for instead
//! of answering with a value.

use std::collections::HashMap;
use std::process::Command;

/// Which debugger answers the questions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DebuggerTool {
    Gdb,
    Cdb,
}

impl DebuggerTool {
    /// The debugger for the host, after the environment override.
    pub fn for_host() -> Self {
        if cfg!(windows) {
            DebuggerTool::Cdb
        } else {
            DebuggerTool::Gdb
        }
    }

    fn env_var(self) -> &'static str {
        match self {
            DebuggerTool::Gdb => "TALON_GDB",
            DebuggerTool::Cdb => "TALON_CDB",
        }
    }

    fn default_name(self) -> &'static str {
        match self {
            DebuggerTool::Gdb => "gdb",
            DebuggerTool::Cdb => "cdb",
        }
    }

    /// The executable to run: the environment override, or the default name.
    pub fn executable(self) -> String {
        std::env::var(self.env_var())
            .ok()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| self.default_name().to_string())
    }

    fn label(self) -> &'static str {
        match self {
            DebuggerTool::Gdb => "gdb",
            DebuggerTool::Cdb => "cdb",
        }
    }
}

/// One live session: a process the debugger can be pointed at.
#[derive(Debug, Clone)]
pub struct DebugSession {
    tool: DebuggerTool,
    /// The executable this session runs.
    executable: String,
    /// The process being inspected.
    pid: u32,
}

impl DebugSession {
    /// Point a debugger at a running process.
    ///
    /// The tool is checked first, so a missing debugger is reported once, here,
    /// rather than on the first question.
    pub fn attach(pid: u32, tool: DebuggerTool) -> Result<Self, String> {
        Self::attach_with_executable(pid, tool, &tool.executable())
    }

    /// The same, with an exact executable rather than the configured one.
    pub fn attach_with_executable(
        pid: u32,
        tool: DebuggerTool,
        executable: &str,
    ) -> Result<Self, String> {
        let session = DebugSession {
            tool,
            executable: executable.to_string(),
            pid,
        };
        // A single cheap question proves the tool runs and the process is
        // reachable; its answer is not used.
        let answer = session.batch(&["info registers rip"])?;
        let lowered = answer.to_lowercase();
        if lowered.contains("ptrace") && lowered.contains("not permitted") {
            return Err(format!(
                "the debugger could not attach to pid {}: the system refused ptrace. On Linux \
                 this is usually /proc/sys/kernel/yama/ptrace_scope, which allows attaching only \
                 to a process that is a child of the debugger. Set it to 0 in a session you own \
                 (`echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope`) or run the target \
                 under the debugger instead. The debugger said:\n{}",
                pid,
                answer.trim()
            ));
        }
        Ok(session)
    }

    pub fn attach_for_host(pid: u32) -> Result<Self, String> {
        Self::attach(pid, DebuggerTool::for_host())
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn tool(&self) -> DebuggerTool {
        self.tool
    }

    /// Run one batch of debugger commands against the process and return its
    /// combined output.
    fn batch(&self, commands: &[&str]) -> Result<String, String> {
        let executable = self.executable.clone();
        let mut command = Command::new(&executable);
        match self.tool {
            DebuggerTool::Gdb => {
                command.arg("-q").arg("-batch").arg("-nx");
                for script in commands {
                    command.arg("-ex").arg(script);
                }
                command.arg("-p").arg(self.pid.to_string());
            }
            DebuggerTool::Cdb => {
                let joined = commands.join("; ");
                command
                    .arg("-p")
                    .arg(self.pid.to_string())
                    .arg("-c")
                    .arg(format!("{}; qd", joined));
            }
        }

        let output = command.output().map_err(|reason| {
            format!(
                "the debugger '{}' could not be started ({}). Install {}, or name the \
                 executable with {} to use another build.",
                executable,
                reason,
                self.tool.label(),
                self.tool.env_var()
            )
        })?;

        let mut text = String::from_utf8_lossy(&output.stdout).to_string();
        text.push_str(&String::from_utf8_lossy(&output.stderr));
        if !output.status.success() && text.trim().is_empty() {
            return Err(format!(
                "the debugger '{}' exited with {} and said nothing",
                executable, output.status
            ));
        }
        Ok(text)
    }

    /// One register of the live process.
    pub fn read_register(&self, name: &str) -> Result<u64, String> {
        let text = self.batch(&[&format!("info registers {}", name)])?;
        parse_register(&text, name).ok_or_else(|| {
            format!(
                "the debugger did not report a value for '{}'. Its output was:\n{}",
                name,
                text.trim()
            )
        })
    }

    /// Every general-purpose register the debugger reports.
    pub fn registers(&self) -> Result<HashMap<String, u64>, String> {
        let text = self.batch(&["info registers"])?;
        let registers = parse_registers(&text);
        if registers.is_empty() {
            return Err(format!(
                "the debugger reported no registers. Its output was:\n{}",
                text.trim()
            ));
        }
        Ok(registers)
    }

    /// A range of the process's memory.
    pub fn read_memory(&self, address: u64, length: usize) -> Result<Vec<u8>, String> {
        if length == 0 {
            return Ok(Vec::new());
        }
        let text = self.batch(&[&format!("x/{}xb {:#x}", length, address)])?;
        let bytes = parse_hex_bytes(&text);
        if bytes.is_empty() {
            return Err(format!(
                "the debugger read nothing at {:#x}. It cannot read that address, or the \
                 address is not mapped. Its output was:\n{}",
                address,
                text.trim()
            ));
        }
        Ok(bytes)
    }

    /// Set a breakpoint at an address, and report what the debugger said.
    pub fn set_breakpoint(&self, address: u64) -> Result<String, String> {
        let text = self.batch(&[&format!("break *{:#x}", address)])?;
        if text.to_lowercase().contains("no symbol") || text.to_lowercase().contains("error") {
            return Err(format!(
                "the debugger refused a breakpoint at {:#x}:\n{}",
                address,
                text.trim()
            ));
        }
        Ok(text.trim().to_string())
    }
}

/// Read one register out of `info registers` output.
///
/// The line is a name, then the value, then anything else the debugger adds:
///
/// ```text
/// rip            0x7ffff7fccc8a      0x7ffff7fccc8a <__libc_start_main+138>
/// ```
pub fn parse_register(text: &str, name: &str) -> Option<u64> {
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some(name) {
            continue;
        }
        let Some(value) = fields.next() else {
            continue;
        };
        if let Some(number) = parse_hex(value) {
            return Some(number);
        }
    }
    None
}

/// Read every register in `info registers` output.
pub fn parse_registers(text: &str) -> HashMap<String, u64> {
    let mut registers = HashMap::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let Some(name) = fields.next() else {
            continue;
        };
        // A register name is letters and digits, and the value is hexadecimal.
        if !name.chars().all(|c| c.is_ascii_alphanumeric()) {
            continue;
        }
        let Some(value) = fields.next() else {
            continue;
        };
        if let Some(number) = parse_hex(value) {
            registers.insert(name.to_string(), number);
        }
    }
    registers
}

/// Read the bytes out of an `x/Nxb` dump.
///
/// ```text
/// 0x401000:       0x41    0x42    0x43
/// ```
pub fn parse_hex_bytes(text: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    for line in text.lines() {
        let Some((_, rest)) = line.split_once(':') else {
            continue;
        };
        for field in rest.split_whitespace() {
            if let Some(number) = parse_hex(field) {
                if number <= 0xff {
                    bytes.push(number as u8);
                }
            }
        }
    }
    bytes
}

/// A hexadecimal number, with or without its `0x` prefix.
fn parse_hex(text: &str) -> Option<u64> {
    let trimmed = text.trim();
    let digits = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}
