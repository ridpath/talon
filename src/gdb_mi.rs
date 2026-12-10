// GDB-MI PROTOCOL INTEGRATION
// Machine Interface protocol for programmatic GDB control

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

pub struct GDBSession {
    pub process: Child,
    pub stdin: ChildStdin,
    pub stdout: BufReader<ChildStdout>,
    pub token_counter: u32,
}

#[derive(Debug, Clone)]
pub struct MIResponse {
    pub token: Option<u32>,
    pub response_type: MIResponseType,
    pub data: HashMap<String, String>,
}

#[derive(Debug, Clone)]
pub enum MIResponseType {
    Result,
    Async,
    Stream,
    Done,
    Running,
    Stopped,
    Error,
}

impl GDBSession {
    pub fn new(binary: &str) -> Result<Self, String> {
        log::info!("Starting GDB-MI session for: {}", binary);

        let mut process = Command::new("gdb")
            .args(&["--interpreter=mi", binary])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to start GDB: {}", e))?;

        let stdin = process.stdin.take().ok_or("Failed to get stdin")?;
        let stdout = BufReader::new(process.stdout.take().ok_or("Failed to get stdout")?);

        Ok(GDBSession {
            process,
            stdin,
            stdout,
            token_counter: 0,
        })
    }

    fn send_command(&mut self, command: &str) -> Result<u32, String> {
        self.token_counter += 1;
        let token = self.token_counter;

        let mi_command = format!("{}-{}\n", token, command);
        log::debug!("Sending GDB command: {}", mi_command.trim());

        self.stdin
            .write_all(mi_command.as_bytes())
            .map_err(|e| format!("Failed to send command: {}", e))?;

        self.stdin
            .flush()
            .map_err(|e| format!("Failed to flush stdin: {}", e))?;

        Ok(token)
    }

    /// Read until a result record arrives.
    ///
    /// gdb interleaves four kinds of line: result records (`^done`, `^error`,
    /// `*stopped`), asynchronous records (`=thread-group-added`), stream output
    /// (`~"..."`) and prompts. Only the result answers the command, so the
    /// others are read and passed over.
    fn read_response(&mut self) -> Result<MIResponse, String> {
        for _ in 0..512 {
            let mut line = String::new();
            let read = self
                .stdout
                .read_line(&mut line)
                .map_err(|e| format!("Failed to read response: {}", e))?;
            if read == 0 {
                return Err("gdb closed its output before answering".to_string());
            }
            log::debug!("GDB response: {}", line.trim());

            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed == "(gdb)" {
                continue;
            }
            let parsed = self.parse_mi_response(&line)?;
            match parsed.response_type {
                MIResponseType::Done
                | MIResponseType::Error
                | MIResponseType::Running
                | MIResponseType::Stopped => return Ok(parsed),
                // A line without a record marker is gdb talking to itself.
                _ => continue,
            }
        }
        Err("gdb printed 512 lines without answering the command".to_string())
    }
    fn parse_mi_response(&self, line: &str) -> Result<MIResponse, String> {
        let line = line.trim();

        let response_type = if line.contains("^done") {
            MIResponseType::Done
        } else if line.contains("^running") {
            MIResponseType::Running
        } else if line.contains("*stopped") {
            MIResponseType::Stopped
        } else if line.contains("^error") {
            MIResponseType::Error
        } else {
            MIResponseType::Result
        };

        // A result record is a marker (`^done`, `*stopped`, `^error`), then
        // `,key=value` pairs where a value may be a string, a tuple or a list.
        // Only the top level is split here; a compound value keeps its own
        // text so the caller can read what it contains.
        //
        // The marker ends at the first comma, not at the first space: a value
        // such as `"0x4011f9 <main+4>"` contains spaces of its own.
        let without_marker = line.trim_start_matches(['^', '*', '=']);
        let body = match without_marker.find(',') {
            Some(index) => &without_marker[index + 1..],
            None => "",
        };
        let data = parse_mi_fields(body);

        if matches!(response_type, MIResponseType::Error) {
            if let Some(message) = data.get("msg") {
                return Err(message.clone());
            }
        }

        Ok(MIResponse {
            token: None,
            response_type,
            data,
        })
    }
    pub fn set_breakpoint(&mut self, location: &str) -> Result<u32, String> {
        log::info!("Setting breakpoint at: {}", location);
        let command = format!("break-insert {}", location);
        self.send_command(&command)
    }

    pub fn set_breakpoint_conditional(
        &mut self,
        location: &str,
        condition: &str,
    ) -> Result<u32, String> {
        log::info!(
            "Setting conditional breakpoint at {} with condition: {}",
            location,
            condition
        );
        let command = format!("break-insert -c \"{}\" {}", condition, location);
        self.send_command(&command)
    }

    pub fn run_program(&mut self) -> Result<(), String> {
        log::info!("Starting program execution");
        self.send_command("exec-run")?;
        // `-exec-run` answers `^running` at once; the program is not stopped
        // until the `*stopped` record arrives, and a question asked before that
        // would be answered by the wrong record.
        loop {
            let response = self.read_response()?;
            match response.response_type {
                MIResponseType::Stopped => return Ok(()),
                MIResponseType::Error => {
                    return Err(format!(
                        "gdb could not run the program: {}",
                        response.data.get("msg").cloned().unwrap_or_default()
                    ))
                }
                MIResponseType::Running => continue,
                MIResponseType::Done => continue,
                _ => continue,
            }
        }
    }

    pub fn continue_execution(&mut self) -> Result<(), String> {
        log::info!("Continuing execution");
        self.send_command("exec-continue")?;
        self.read_response()?;
        Ok(())
    }

    pub fn step_instruction(&mut self) -> Result<(), String> {
        log::info!("Stepping one instruction");
        self.send_command("exec-step-instruction")?;
        self.read_response()?;
        Ok(())
    }

    pub fn next_instruction(&mut self) -> Result<(), String> {
        log::info!("Executing next instruction");
        self.send_command("exec-next-instruction")?;
        self.read_response()?;
        Ok(())
    }

    pub fn read_register(&mut self, register: &str) -> Result<String, String> {
        log::info!("Reading register: {}", register);
        let command = format!("data-evaluate-expression ${}", register);
        self.send_command(&command)?;
        let response = self.read_response()?;

        response.data.get("value").cloned().ok_or_else(|| {
            format!(
                "gdb returned no value for ${}; the reply was {:?}",
                register, response.response_type
            )
        })
    }

    pub fn write_register(&mut self, register: &str, value: u64) -> Result<(), String> {
        log::info!("Writing register {} = 0x{:x}", register, value);
        let command = format!("gdb-set ${} = 0x{:x}", register, value);
        self.send_command(&command)?;
        self.read_response()?;
        Ok(())
    }

    pub fn read_memory(&mut self, address: u64, count: usize) -> Result<Vec<u8>, String> {
        log::info!("Reading memory at 0x{:x} ({} bytes)", address, count);
        let command = format!("data-read-memory-bytes 0x{:x} {}", address, count);
        self.send_command(&command)?;
        let response = self.read_response()?;

        // The reply carries the bytes as one hex string:
        // ^done,memory=[{begin="0x401000",offset="0x0",end="0x401004",
        // contents="4889e5c3"}]
        let contents = response.data.get("memory").ok_or_else(|| {
            "GDB did not return a memory block: it cannot read that address".to_string()
        })?;
        let hex = extract_quoted(contents, "contents")
            .ok_or_else(|| "GDB returned a memory block with no contents field".to_string())?;
        let bytes = decode_hex(&hex)
            .ok_or_else(|| format!("GDB returned contents that are not hex: '{}'", hex))?;
        if bytes.len() < count {
            return Err(format!(
                "GDB returned {} bytes of the {} asked for at 0x{:x}",
                bytes.len(),
                count,
                address
            ));
        }
        Ok(bytes[..count].to_vec())
    }

    pub fn write_memory(&mut self, address: u64, data: &[u8]) -> Result<(), String> {
        log::info!("Writing {} bytes to 0x{:x}", data.len(), address);
        let hex_data: String = data.iter().map(|b| format!("{:02x}", b)).collect();
        let command = format!("data-write-memory-bytes 0x{:x} {}", address, hex_data);
        self.send_command(&command)?;
        self.read_response()?;
        Ok(())
    }

    pub fn backtrace(&mut self) -> Result<Vec<StackFrame>, String> {
        log::info!("Getting backtrace");
        self.send_command("stack-list-frames")?;
        let response = self.read_response()?;

        // The reply is a list of frames:
        // ^done,stack=[frame={level="0",addr="0x401176",func="win",
        // file="vuln.c",line="7"},frame={...}]
        let stack = response.data.get("stack").ok_or_else(|| {
            "GDB returned no stack: the program is not stopped in a frame".to_string()
        })?;
        let frames = parse_stack_frames(stack);
        if frames.is_empty() {
            return Err(format!(
                "GDB returned a stack with no frames this build could read: {}",
                stack
            ));
        }
        Ok(frames)
    }
    pub fn list_breakpoints(&mut self) -> Result<Vec<Breakpoint>, String> {
        log::info!("Listing breakpoints");
        self.send_command("break-list")?;
        let _response = self.read_response()?;

        Ok(vec![])
    }

    pub fn delete_breakpoint(&mut self, number: u32) -> Result<(), String> {
        log::info!("Deleting breakpoint: {}", number);
        let command = format!("break-delete {}", number);
        self.send_command(&command)?;
        self.read_response()?;
        Ok(())
    }

    pub fn quit(&mut self) -> Result<(), String> {
        log::info!("Quitting GDB session");
        self.send_command("gdb-exit")?;
        Ok(())
    }
}

#[derive(Debug)]
pub struct StackFrame {
    pub level: u32,
    pub address: u64,
    pub function: String,
    pub file: Option<String>,
    pub line: Option<u32>,
}

#[derive(Debug)]
pub struct Breakpoint {
    pub number: u32,
    pub address: u64,
    pub enabled: bool,
    pub condition: Option<String>,
}

impl Drop for GDBSession {
    fn drop(&mut self) {
        let _ = self.quit();
        let _ = self.process.kill();
    }
}

/// The value of `key="..."` inside a GDB-MI field.
fn extract_quoted(text: &str, key: &str) -> Option<String> {
    let marker = format!("{}=\"", key);
    let start = text.find(&marker)? + marker.len();
    let rest = &text[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

/// Decode a run of hex digits, two per byte.
fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 || !text.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().chunks(2) {
        let pair = std::str::from_utf8(pair).ok()?;
        bytes.push(u8::from_str_radix(pair, 16).ok()?);
    }
    Some(bytes)
}

/// Read `frame={...}` entries out of a `stack-list-frames` reply.
///
/// A frame without an address is left out: a frame nobody can point at is not
/// a frame a script can use.
pub fn parse_stack_frames(text: &str) -> Vec<StackFrame> {
    let mut frames = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("frame={") {
        let body = &rest[start + "frame={".len()..];
        let Some(end) = body.find('}') else {
            break;
        };
        let entry = &body[..end];
        rest = &body[end..];

        let level = extract_quoted(entry, "level")
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or(0);
        let Some(address) = extract_quoted(entry, "addr")
            .or_else(|| extract_quoted(entry, "pc"))
            .and_then(|value| u64::from_str_radix(value.trim_start_matches("0x"), 16).ok())
        else {
            continue;
        };
        let function = extract_quoted(entry, "func")
            .or_else(|| extract_quoted(entry, "function"))
            .unwrap_or_else(|| format!("0x{:x}", address));
        frames.push(StackFrame {
            level,
            address,
            function,
            file: extract_quoted(entry, "file"),
            line: extract_quoted(entry, "line").and_then(|value| value.parse::<u32>().ok()),
        });
    }
    frames
}

/// Split a GDB-MI result record into its top-level `key=value` pairs.
///
/// A value is a quoted string, a tuple in braces, a list in brackets, or a bare
/// token. Strings lose their quotes; compound values keep their own text, which
/// is what the callers read.
pub fn parse_mi_fields(text: &str) -> HashMap<String, String> {
    let mut fields = HashMap::new();
    let bytes: Vec<char> = text.chars().collect();
    let mut index = 0usize;

    while index < bytes.len() {
        while index < bytes.len() && (bytes[index] == ',' || bytes[index].is_whitespace()) {
            index += 1;
        }
        // The key runs to the '='.
        let key_start = index;
        while index < bytes.len() && bytes[index] != '=' && bytes[index] != ',' {
            index += 1;
        }
        if index >= bytes.len() || bytes[index] != '=' {
            break;
        }
        let key: String = bytes[key_start..index].iter().collect();
        index += 1;

        // The value may nest, so it is scanned rather than split.
        let value_start = index;
        let mut depth = 0i32;
        let mut in_string = false;
        let mut escaped = false;
        while index < bytes.len() {
            let character = bytes[index];
            if in_string {
                if escaped {
                    escaped = false;
                } else if character == '\\' {
                    escaped = true;
                } else if character == '"' {
                    in_string = false;
                }
            } else {
                match character {
                    '"' => in_string = true,
                    '{' | '[' => depth += 1,
                    '}' | ']' => {
                        depth -= 1;
                        if depth < 0 {
                            break;
                        }
                    }
                    ',' if depth == 0 => break,
                    _ => {}
                }
            }
            index += 1;
        }

        let raw: String = bytes[value_start..index.min(bytes.len())].iter().collect();
        let value = raw
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
            .map(|inner| inner.replace("\\\"", "\"").replace("\\\\", "\\"))
            .unwrap_or(raw);
        if !key.is_empty() {
            fields.insert(key, value);
        }
    }

    fields
}
