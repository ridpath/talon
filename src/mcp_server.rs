//! An MCP server, so another agent can drive Talon.
//!
//! Model Context Protocol is how coding agents call tools. This exposes the
//! parts of Talon that answer a question about a binary: its protections, its
//! gadgets, Ghidra's function list, and running a script. An agent that speaks
//! MCP can therefore use Talon without writing `.talon` itself.
//!
//! Transport: JSON-RPC 2.0 over standard input and output, one message per
//! line, as the protocol specifies. Nothing else may be written to stdout while
//! the server runs, because a stray line breaks the stream; a script's own
//! output is captured by running it as a child process.
//!
//! Every tool result carries its limitations. A tool that cannot answer says
//! so in the same shape rather than returning an empty answer, which is the
//! same rule the language follows. A failure also names its kind
//! (`error.type`), read from the message by `error_kind::classify`, so a
//! driving agent can branch on what went wrong instead of parsing prose.

use serde_json::{json, Value};
use std::io::{BufRead, Write};

/// The protocol version this server speaks.
pub const PROTOCOL_VERSION: &str = "2024-11-05";

/// Run the server over standard input and output until the input ends.
pub fn serve() {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();

    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }

        // A malformed message is answered with a parse error rather than
        // ending the stream, so one bad caller does not take the server down.
        let request: Value = match serde_json::from_str(line) {
            Ok(value) => value,
            Err(reason) => {
                let _ = writeln!(
                    out,
                    "{}",
                    json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32700, "message": format!("parse error: {}", reason) }
                    })
                );
                let _ = out.flush();
                continue;
            }
        };

        let Some(response) = handle(&request) else {
            continue; // A notification has no answer.
        };
        let _ = writeln!(out, "{}", response);
        let _ = out.flush();
    }
}

/// Answer one JSON-RPC message, or `None` for a notification.
pub fn handle(request: &Value) -> Option<Value> {
    let id = request.get("id").cloned();
    let method = request.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = request.get("params").cloned().unwrap_or(Value::Null);

    // A message without an id is a notification and expects no reply.
    let is_notification = id.is_none();

    let result: Result<Value, (i64, String)> = match method {
        "initialize" => Ok(json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "talon", "version": env!("CARGO_PKG_VERSION") }
        })),
        "notifications/initialized" => Ok(Value::Null),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tool_definitions() })),
        "tools/call" => call_tool(&params),
        other => Err((-32601, format!("unknown method '{}'", other))),
    };

    if is_notification {
        return None;
    }

    Some(match result {
        Ok(value) => json!({ "jsonrpc": "2.0", "id": id, "result": value }),
        Err((code, message)) => {
            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
        }
    })
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "elf_info",
            "description": "Read an ELF file in process: architecture, entry point, protections, \
                            symbol and gadget counts. No external tool is run.",
            "inputSchema": {
                "type": "object",
                "properties": { "path": { "type": "string", "description": "path to the binary" } },
                "required": ["path"]
            }
        },
        {
            "name": "rop_scan",
            "description": "List return-oriented gadgets in a binary, optionally filtered by \
                            assembly text.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "pattern": { "type": "string", "description": "substring to match, e.g. 'pop rdi'" },
                    "limit": { "type": "integer", "description": "how many to return, 20 by default" }
                },
                "required": ["path"]
            }
        },
        {
            "name": "run_script",
            "description": "Run Talon source and return what it printed. The script runs in a \
                            child process, so its output cannot corrupt this stream.",
            "inputSchema": {
                "type": "object",
                "properties": { "source": { "type": "string", "description": "Talon source" } },
                "required": ["source"]
            }
        },
        {
            "name": "ghidra_symbols",
            "description": "Ask a Ghidra headless installation for the binary's functions. Needs \
                            TALON_GHIDRA, GHIDRA_HOME or analyzeHeadless on PATH.",
            "inputSchema": {
                "type": "object",
                "properties": { "path": { "type": "string" } },
                "required": ["path"]
            }
        },
        {
            "name": "eval",
            "description": "Evaluate one Talon expression and return its typed value \
                            (type, value, display). eval(\"p32(0xdeadbeef)\") -> bytes.",
            "inputSchema": {
                "type": "object",
                "properties": { "expression": { "type": "string", "description": "a single Talon expression" } },
                "required": ["expression"]
            }
        },
        {
            "name": "list_builtins",
            "description": "Return the full builtin surface an agent can call: each entry has a \
                            name, signature, one-line description and return kind where known.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "help",
            "description": "Return the full catalog entry for one builtin: name, signature, \
                            description, parameters, returns, examples, module and tags.",
            "inputSchema": {
                "type": "object",
                "properties": { "name": { "type": "string", "description": "the builtin to describe" } },
                "required": ["name"]
            }
        }
    ])
}

/// Why an expression failed, and whether it was rejected while parsing or
/// while running. The stage is honest: it comes from which step failed, not
/// from guessing at the message.
struct EvalFailure {
    stage: &'static str,
    reason: String,
}

/// Why a script failed: it could not be set up, or it ran and exited non-zero.
enum ScriptError {
    /// The script could not be written or the child process could not start.
    Setup(String),
    /// The script ran and exited with a non-zero code.
    Failed { exit_code: i64, stdout: String, stderr: String },
}

fn call_tool(params: &Value) -> Result<Value, (i64, String)> {
    let name = params
        .get("name")
        .and_then(|value| value.as_str())
        .ok_or((-32602, "tools/call needs a 'name'".to_string()))?;
    let arguments = params.get("arguments").cloned().unwrap_or(json!({}));

    let text = |body: String| json!({ "content": [{ "type": "text", "text": body }] });

    match name {
        "elf_info" => {
            let path = string_argument(&arguments, "path")?;
            Ok(match elf_info(&path) {
                Ok(text_body) => text(text_body),
                Err(reason) => failed(&reason),
            })
        }
        "rop_scan" => {
            let path = string_argument(&arguments, "path")?;
            let pattern = arguments
                .get("pattern")
                .and_then(|value| value.as_str())
                .map(|value| value.to_string());
            let limit = arguments
                .get("limit")
                .and_then(|value| value.as_u64())
                .unwrap_or(20) as usize;
            Ok(match rop_scan(&path, pattern.as_deref(), limit) {
                Ok(text_body) => text(text_body),
                Err(reason) => failed(&reason),
            })
        }
        "run_script" => {
            let source = string_argument(&arguments, "source")?;
            Ok(match run_script(&source) {
                Ok(text_body) => text(text_body),
                Err(ScriptError::Setup(reason)) => failed(&reason),
                Err(ScriptError::Failed { exit_code, stdout, stderr }) => {
                    failed_script(exit_code, &stdout, &stderr)
                }
            })
        }
        "ghidra_symbols" => {
            let path = string_argument(&arguments, "path")?;
            Ok(match ghidra_symbols(&path) {
                Ok(text_body) => text(text_body),
                Err(reason) => failed(&reason),
            })
        }
        "eval" => {
            let expression = string_argument(&arguments, "expression")?;
            Ok(match eval_expression(&expression) {
                Ok(text_body) => text(text_body),
                Err(failure) => failed_staged(&failure.reason, failure.stage),
            })
        }
        "list_builtins" => Ok(text(list_builtins())),
        "help" => {
            let name = string_argument(&arguments, "name")?;
            Ok(match help(&name) {
                Ok(text_body) => text(text_body),
                Err(error_value) => error_value,
            })
        }
        other => Err((-32602, format!("no tool named '{}'", other))),
    }
}

fn string_argument(arguments: &Value, name: &str) -> Result<String, (i64, String)> {
    arguments
        .get(name)
        .and_then(|value| value.as_str())
        .map(|value| value.to_string())
        .ok_or((-32602, format!("argument '{}' must be a string", name)))
}

/// A tool failure: the human text is kept, alongside a machine-readable kind
/// read from that same message. Existing clients that read `content` and
/// `isError` are unchanged.
fn failed(reason: &str) -> Value {
    json!({
        "content": [{ "type": "text", "text": reason }],
        "isError": true,
        "error": {
            "type": crate::error_kind::classify(reason).as_str(),
            "message": reason
        }
    })
}

/// A failure at a known pipeline stage (parse vs runtime for eval).
fn failed_staged(reason: &str, stage: &str) -> Value {
    json!({
        "content": [{ "type": "text", "text": reason }],
        "isError": true,
        "error": {
            "type": crate::error_kind::classify(reason).as_str(),
            "message": reason,
            "stage": stage
        }
    })
}

/// A script that ran and failed: its exit code and captured output ride inside
/// the error, so a driving agent sees why without a second call.
fn failed_script(exit_code: i64, stdout: &str, stderr: &str) -> Value {
    let reason = if stderr.trim().is_empty() {
        format!("the script exited with code {}", exit_code)
    } else {
        stderr.trim().to_string()
    };
    let kind = crate::error_kind::classify(&reason).as_str();
    let message = reason.as_str();
    json!({
        "content": [{ "type": "text", "text": message }],
        "isError": true,
        "error": {
            "type": kind,
            "message": message,
            "exit_code": exit_code,
            "stdout": stdout,
            "stderr": stderr
        }
    })
}

/// A typed NotFound error with a nearest-name suggestion when one exists.
fn not_found(reason: &str, suggestion: Option<&str>) -> Value {
    json!({
        "content": [{ "type": "text", "text": reason }],
        "isError": true,
        "error": {
            "type": crate::error_kind::classify(reason).as_str(),
            "message": reason,
            "did_you_mean": suggestion
        }
    })
}

/// What a binary is, with the limits of what was read.
fn elf_info(path: &str) -> Result<String, String> {
    let elf = crate::elf_tools::ElfContext::load(path)?;
    let on_off = |value: bool| if value { "yes" } else { "no" };
    let report = json!({
        "path": path,
        "arch": elf.arch(),
        "bits": if elf.is_64bit() { 64 } else { 32 },
        "entry": format!("{:#x}", elf.entry()),
        "symbols": elf.symbols.len(),
        "plt": elf.plt.len(),
        "got": elf.got.len(),
        "protections": {
            "nx": on_off(elf.nx),
            "pie": on_off(elf.pie),
            "canary": on_off(elf.canary),
            "relro": on_off(elf.relro),
            "full_relro": on_off(elf.full_relro),
            "fortify": on_off(elf.fortify)
        },
        "build_id": elf.build_id.clone(),
        "evidence": [
            "read from the ELF header and program headers of this file",
            "symbols and relocations read from the section tables"
        ],
        "limitations": [
            "protections are what the file asks for, not what the loader enforces",
            "a stripped binary reports fewer symbols; absence here is not absence in memory"
        ]
    });
    Ok(report.to_string())
}

fn rop_scan(path: &str, pattern: Option<&str>, limit: usize) -> Result<String, String> {
    let (arch, summaries) =
        crate::rop::analysis::load_summaries_owned(path, &crate::rop::ExtractionConfig::default())?;
    let needle = pattern.map(|value| value.to_ascii_lowercase());
    let matching: Vec<&crate::rop::GadgetSummary> = summaries
        .iter()
        .filter(|gadget| match &needle {
            Some(needle) => gadget
                .instructions
                .join("; ")
                .to_ascii_lowercase()
                .contains(needle),
            None => true,
        })
        .take(limit)
        .collect();

    let report = json!({
        "path": path,
        "arch": arch_label(arch),
        "total_gadgets": summaries.len(),
        "returned": matching.len(),
        "gadgets": matching.iter().map(|gadget| json!({
            "address": format!("{:#x}", gadget.address),
            "instructions": gadget.instructions
        })).collect::<Vec<_>>(),
        "evidence": ["every gadget is decoded from bytes in an executable segment of this file"],
        "limitations": [
            "gadgets are found by decoding, so one that spans a call target in another \
             function may not work at run time",
            "the chain is not executed here; ROP(path).simulate or a live run proves it"
        ]
    });
    Ok(report.to_string())
}

/// Run a script in a child process and return what it printed.
///
/// A child process is used for two reasons: the interpreter prints to stdout,
/// which would corrupt the protocol stream, and a script that crashes cannot
/// take the server with it. A script that exits non-zero is a failure, with its
/// exit code and captured output in the error so the caller sees why.
fn run_script(source: &str) -> Result<String, ScriptError> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path =
        std::env::temp_dir().join(format!("talon_mcp_{}_{}.talon", std::process::id(), nanos));
    std::fs::write(&path, source)
        .map_err(|e| ScriptError::Setup(format!("the script could not be written: {}", e)))?;

    let executable = std::env::current_exe()
        .map_err(|e| ScriptError::Setup(format!("this server has no path to re-run itself: {}", e)))?;
    let output = std::process::Command::new(executable)
        .arg("run")
        .arg(&path)
        .output();
    let _ = std::fs::remove_file(&path);

    let output = output
        .map_err(|e| ScriptError::Setup(format!("the script could not be started: {}", e)))?;
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let exit_code = output.status.code().unwrap_or(-1) as i64;

    if exit_code != 0 {
        return Err(ScriptError::Failed { exit_code, stdout, stderr });
    }

    let report = json!({
        "exit_code": exit_code,
        "stdout": stdout,
        "stderr": stderr,
        "evidence": [
            "the script ran in a child process of this server; stdout and stderr are what it \
             wrote, verbatim"
        ],
        "limitations": [
            "a script that dials a network host needs that host; nothing here fakes a target",
            "the working directory is this server's, so a target that reads a file beside \
             itself needs cwd: on process()"
        ]
    });
    Ok(report.to_string())
}

fn ghidra_symbols(path: &str) -> Result<String, String> {
    let ghidra = crate::ghidra_headless::GhidraHeadless::discover()?;
    let symbols = ghidra.symbols(path)?;
    let report = json!({
        "path": path,
        "functions": symbols.len(),
        "symbols": symbols.iter().map(|(name, address)| json!({
            "name": name,
            "address": format!("{:#x}", address)
        })).collect::<Vec<_>>(),
        "evidence": ["names come from Ghidra's analysis of this binary"],
        "limitations": [
            "a name Ghidra could not recover is a generated FUN_... label, not a real one"
        ]
    });
    Ok(report.to_string())
}

/// Evaluate a single expression and return its typed value.
///
/// Parse and runtime are separated here rather than in the interpreter's
/// `eval_value`, so a syntax error and a type error are reported with an
/// honest `stage` field instead of the same bare message.
fn eval_expression(expression: &str) -> Result<String, EvalFailure> {
    let trimmed = expression.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() {
        return Err(EvalFailure {
            stage: "parse",
            reason: "eval_value() needs an expression".to_string(),
        });
    }
    let wrapped = format!("let __eval_result__ = {trimmed}");

    let commands = crate::parser::parse_script_located(&wrapped).map_err(|reason| EvalFailure {
        stage: "parse",
        reason,
    })?;
    let session = crate::interpreter::Session::new();
    session.run(&commands).map_err(|reason| EvalFailure {
        stage: "runtime",
        reason,
    })?;
    let value = session
        .variable("__eval_result__")
        .ok_or_else(|| EvalFailure {
            stage: "runtime",
            reason: "the expression did not produce a value".to_string(),
        })?;

    Ok(json!({
        "type": value_type(&value),
        "value": value_json(&value),
        "display": value.to_string(),
        "evidence": ["evaluated in this process; the value is typed, not just printed"],
        "limitations": [
            "a side-effecting expression (connect, exec) runs for real; use run_script for those"
        ]
    })
    .to_string())
}

fn value_type(value: &crate::interpreter::Value) -> &'static str {
    use crate::interpreter::Value;
    match value {
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Bytes(_) => "bytes",
        Value::List(_) => "list",
        Value::Map(_) => "map",
        Value::Set(_) => "set",
        Value::Null => "null",
        Value::Session(_) => "session",
    }
}

fn value_json(value: &crate::interpreter::Value) -> serde_json::Value {
    use crate::interpreter::Value;
    match value {
        Value::Number(n) => json!(*n),
        Value::String(s) => json!(s),
        Value::Bytes(b) => json!(b),
        Value::List(items) => json!(items.iter().map(value_json).collect::<Vec<_>>()),
        Value::Map(m) => {
            let map = m
                .iter()
                .map(|(k, v)| (k.clone(), value_json(v)))
                .collect::<serde_json::Map<String, serde_json::Value>>();
            json!(map)
        }
        Value::Set(s) => json!(s.iter().collect::<Vec<_>>()),
        Value::Null => serde_json::Value::Null,
        Value::Session(id) => json!({ "id": id, "type": "session" }),
    }
}

/// The builtin surface an agent can call, one entry per name with its
/// signature, a one-line description and its return kind where the catalog has
/// one. A name the catalog does not describe is reported with an empty
/// description and return kind, never a made-up one.
fn list_builtins() -> String {
    let docs = crate::doc_generator::DocGenerator::new();
    let builtins: Vec<Value> = crate::builtins::BUILTIN_NAMES
        .iter()
        .map(|name| {
            let doc = docs.get_function_doc(name);
            let signature = doc
                .map(|doc| doc.signature.clone())
                .unwrap_or_else(|| format!("{name}(...)"));
            // The backfill entry points at the reference instead of describing
            // the function; report it honestly as empty.
            let (description, returns) = match doc {
                Some(doc) if !doc.description.starts_with("Built-in function") => {
                    (doc.description.clone(), doc.returns.clone())
                }
                _ => (String::new(), String::new()),
            };
            json!({
                "name": name,
                "signature": signature,
                "description": description,
                "returns": returns
            })
        })
        .collect();
    json!({
        "count": builtins.len(),
        "builtins": builtins,
        "evidence": ["the name list is the one the interpreter and the ctf fallback both dispatch from"],
        "limitations": [
            "signatures, descriptions and returns are the documented form where one exists, else empty",
            "a name with an empty description is still listed; the reference covers it"
        ]
    })
    .to_string()
}

/// The full documentation for one builtin, or a NotFound error naming the
/// nearest real builtin.
fn help(name: &str) -> Result<String, Value> {
    let docs = crate::doc_generator::DocGenerator::new();
    let Some(doc) = docs.get_function_doc(name) else {
        let suggestion = crate::builtins::nearest_names(
            name,
            crate::builtins::BUILTIN_NAMES.iter().copied(),
            1,
            3,
        );
        let reason = format!("builtin '{}' not found", name);
        return Err(not_found(&reason, suggestion.first().map(String::as_str)));
    };

    let parameters: Vec<Value> = doc
        .parameters
        .iter()
        .map(|param| json!({
            "name": param.name,
            "type_hint": param.type_hint,
            "description": param.description,
            "optional": param.optional,
            "default_value": param.default_value,
        }))
        .collect();

    Ok(json!({
        "name": doc.name,
        "signature": doc.signature,
        "description": doc.description,
        "parameters": parameters,
        "returns": doc.returns,
        "examples": doc.examples,
        "module": doc.module,
        "tags": doc.tags,
        "evidence": ["the name, signature, description and examples come from the shared catalog"],
        "limitations": [
            "a builtin not covered by the catalog points at the reference rather than \
             describing itself; help reports only what the catalog says"
        ]
    })
    .to_string())
}

/// The architecture, spelled the way `Elf(...)` and the exploit block spell it.
fn arch_label(arch: crate::rop::TargetArch) -> &'static str {
    match arch {
        crate::rop::TargetArch::X86 => "i386",
        crate::rop::TargetArch::X64 => "x86_64",
        crate::rop::TargetArch::Arm => "arm",
        crate::rop::TargetArch::ArmThumb => "arm-thumb",
        crate::rop::TargetArch::AArch64 => "aarch64",
        crate::rop::TargetArch::RiscV64 => "riscv",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Call a tool by name with its arguments, returning the tool result.
    fn invoke(name: &str, arguments: Value) -> Value {
        call_tool(&json!({ "name": name, "arguments": arguments })).expect("a tool result")
    }

    #[test]
    fn a_failing_eval_carries_the_classified_kind() {
        let result = invoke("eval", json!({ "expression": "does_not_exist(1)" }));
        assert_eq!(result["isError"], true, "a bad eval is an error: {}", result);
        let kind = result["error"]["type"].as_str().expect("a type");
        let message = result["error"]["message"].as_str().expect("a message");
        assert_eq!(
            kind,
            crate::error_kind::classify(message).as_str(),
            "the type is the classified kind: {}",
            result
        );
        assert!(!kind.is_empty());
    }

    #[test]
    fn eval_distinguishes_parse_from_runtime_honestly() {
        // A malformed expression is rejected at the parse stage.
        let parse = invoke("eval", json!({ "expression": "1 +" }));
        assert_eq!(parse["isError"], true, "{}", parse);
        assert_eq!(parse["error"]["stage"], "parse", "{}", parse);

        // A well-formed expression naming an unknown function is a runtime
        // error, not a parse error.
        let runtime = invoke("eval", json!({ "expression": "does_not_exist()" }));
        assert_eq!(runtime["error"]["stage"], "runtime", "{}", runtime);
        assert_eq!(runtime["error"]["type"], "TypeError", "{}", runtime);
    }

    #[test]
    fn failed_carries_the_classified_kind_and_keeps_the_text() {
        let value = failed("connection refused");
        assert_eq!(value["isError"], true);
        assert_eq!(value["content"][0]["text"], "connection refused");
        assert_eq!(value["error"]["type"], "ConnectionRefused");
        assert_eq!(value["error"]["message"], "connection refused");
    }

    #[test]
    fn failed_script_carries_exit_and_output_inside_the_error() {
        let value = failed_script(1, "stdout here", "connection refused");
        assert_eq!(value["isError"], true);
        assert_eq!(value["error"]["type"], "ConnectionRefused");
        assert_eq!(value["error"]["exit_code"], 1);
        assert_eq!(value["error"]["stdout"], "stdout here");
        assert_eq!(value["error"]["stderr"], "connection refused");
    }

    #[test]
    fn help_returns_the_full_catalog_entry() {
        let result = invoke("help", json!({ "name": "p64" }));
        assert!(result.get("isError").is_none(), "help must not fail: {}", result);
        let text = result["content"][0]["text"].as_str().expect("a text result");
        let report: Value = serde_json::from_str(text).expect("the report is JSON");
        assert_eq!(report["name"], "p64");
        assert!(!report["signature"].as_str().unwrap().is_empty());
        assert!(!report["description"].as_str().unwrap().is_empty());
        assert!(report["parameters"].is_array());
        assert!(report["examples"].is_array());
        assert!(report["tags"].is_array());
    }

    #[test]
    fn help_for_an_unknown_name_is_a_typed_not_found() {
        let result = invoke("help", json!({ "name": "p6" }));
        assert_eq!(result["isError"], true, "{}", result);
        assert_eq!(result["error"]["type"], "NotFound", "{}", result);
        let suggestion = result["error"]["did_you_mean"]
            .as_str()
            .expect("a suggestion");
        assert!(
            crate::builtins::BUILTIN_NAMES.contains(&suggestion),
            "the suggestion must be a real builtin name: {}",
            result
        );
    }

    #[test]
    fn list_builtins_entries_carry_description_and_returns() {
        let report: Value = serde_json::from_str(&list_builtins()).expect("the report is JSON");
        let entries = report["builtins"].as_array().expect("a builtin list");
        assert!(!entries.is_empty());
        for entry in entries {
            assert!(entry.get("name").is_some(), "{}", entry);
            assert!(entry.get("signature").is_some(), "{}", entry);
            assert!(
                entry.get("description").is_some(),
                "every entry has a description key: {}",
                entry
            );
            assert!(
                entry.get("returns").is_some(),
                "every entry has a returns key: {}",
                entry
            );
        }
        // A builtin with a catalog entry carries its real description.
        let p64 = entries
            .iter()
            .find(|entry| entry["name"] == "p64")
            .expect("p64 is listed");
        assert!(!p64["description"].as_str().unwrap().is_empty());
        assert!(!p64["returns"].as_str().unwrap().is_empty());
    }
}
