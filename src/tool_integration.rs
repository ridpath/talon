#![allow(dead_code)]

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GhidraProject {
    pub name: String,
    pub binary_path: String,
    pub functions: Vec<FunctionInfo>,
    pub symbols: HashMap<String, u64>,
    pub strings: Vec<StringInfo>,
    pub cfg: Vec<BasicBlock>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionInfo {
    pub name: String,
    pub address: u64,
    pub size: usize,
    pub calling_convention: String,
    pub parameters: usize,
    pub calls: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringInfo {
    pub address: u64,
    pub content: String,
    pub encoding: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BasicBlock {
    pub address: u64,
    pub size: usize,
    pub successors: Vec<u64>,
}

pub struct GhidraIntegration;

impl GhidraIntegration {
    /// Every function in the binary, as Ghidra names it.
    ///
    /// This runs Ghidra headless and reads what its script printed. When Ghidra
    /// is not installed the call says so and names the two variables that can
    /// point at an install; it used to answer `main = 0x400000` instead, which
    /// looked like a symbol and was not one.
    pub fn import_symbols(binary_path: &str) -> Result<HashMap<String, u64>, String> {
        crate::ghidra_headless::GhidraHeadless::discover()?.symbols(binary_path)
    }

    /// Not implemented: Ghidra's control-flow export is not wired up.
    ///
    /// Talon disassembles in process and the ROP engine already builds basic
    /// blocks from that; asking Ghidra for them needs a second script and a
    /// parser for its format. Until then the call reports it rather than
    /// returning an empty graph, which reads as "this binary has no blocks".
    pub fn extract_cfg(_project_path: &str) -> Result<Vec<BasicBlock>, String> {
        Err(
            "GhidraIntegration::extract_cfg() is not implemented: exporting Ghidra's basic \
             blocks needs a second script and a parser for its format. Use the in-process \
             disassembly (disasm(address, count)) or ROP(path) for gadgets, or run your own \
             Ghidra script."
                .to_string(),
        )
    }

    /// Gadget search is done by Talon's own engine, not by Ghidra.
    pub fn find_gadgets(binary_path: &str) -> Result<Vec<String>, String> {
        if !std::path::Path::new(binary_path).is_file() {
            return Err(format!("no such file: {}", binary_path));
        }
        Err(
            "GhidraIntegration::find_gadgets() would run Ghidra to do what Talon already does: \
             use ROP(path).search(pattern) or the `talon rop scan` command, which find and \
             filter gadgets without a project."
                .to_string(),
        )
    }
}
pub struct Radare2Integration;

impl Radare2Integration {
    pub fn analyze_binary(binary_path: &str) -> Result<Radare2Analysis, String> {
        let output = Command::new("r2")
            .arg("-q")
            .arg("-c")
            .arg("aaa; aflj")
            .arg(binary_path)
            .output();

        if let Ok(output) = output {
            let stdout = String::from_utf8_lossy(&output.stdout);
            Ok(Radare2Analysis {
                functions: Vec::new(),
                strings: Vec::new(),
                imports: Vec::new(),
                exports: Vec::new(),
                raw_output: stdout.to_string(),
            })
        } else {
            Err("Failed to run radare2".to_string())
        }
    }

    pub fn find_rop_gadgets(binary_path: &str) -> Result<Vec<RopGadget>, String> {
        let output = Command::new("r2")
            .arg("-q")
            .arg("-c")
            .arg("/R")
            .arg(binary_path)
            .output();

        let mut gadgets = Vec::new();

        if let Ok(output) = output {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    if let Ok(addr) = u64::from_str_radix(parts[0].trim_start_matches("0x"), 16) {
                        gadgets.push(RopGadget {
                            address: addr,
                            instructions: parts[1..].join(" "),
                            length: parts.len() - 1,
                        });
                    }
                }
            }
        }

        Ok(gadgets)
    }

    pub fn decompile_function(binary_path: &str, function_addr: u64) -> Result<String, String> {
        let output = Command::new("r2")
            .arg("-q")
            .arg("-c")
            .arg(&format!("s {}; pdf", function_addr))
            .arg(binary_path)
            .output();

        if let Ok(output) = output {
            Ok(String::from_utf8_lossy(&output.stdout).to_string())
        } else {
            Err("Failed to decompile function".to_string())
        }
    }
}

#[derive(Debug, Clone)]
pub struct Radare2Analysis {
    pub functions: Vec<String>,
    pub strings: Vec<String>,
    pub imports: Vec<String>,
    pub exports: Vec<String>,
    pub raw_output: String,
}

#[derive(Debug, Clone)]
pub struct RopGadget {
    pub address: u64,
    pub instructions: String,
    pub length: usize,
}
