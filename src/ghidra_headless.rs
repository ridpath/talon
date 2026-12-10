//! A Ghidra headless session.
//!
//! Ghidra runs in the background through `analyzeHeadless`: it imports a
//! binary, runs a script against the program, and prints what the script
//! printed. This module finds the launcher, runs one script, and reads its
//! output.
//!
//! The launcher is looked up in this order:
//!
//! 1. `TALON_GHIDRA`, the exact `analyzeHeadless` (or `.bat`) to run;
//! 2. `GHIDRA_HOME` with `support/analyzeHeadless` under it;
//! 3. `analyzeHeadless` (or `analyzeHeadless.bat` on Windows) on `PATH`.
//!
//! When none of them is there, every call reports which paths were tried, so a
//! missing installation is never mistaken for a binary with no symbols.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The script that lists every function by name and address.
///
/// It is written in Java because that is the one script language every Ghidra
/// release can run: Ghidra 12 no longer ships the Jython interpreter, so a
/// `.py` script fails with "Ghidra was not started with PyGhidra".
pub const SYMBOLS_SCRIPT: &str = r#"// Print every function as name:0xaddress, one per line.
// Ghidra compiles this at run time; the class name must match the file name.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

public class talon_symbols extends GhidraScript {
    @Override
    public void run() throws Exception {
        FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
        while (functions.hasNext()) {
            Function function = functions.next();
            println(String.format("%s:0x%x",
                function.getName(),
                function.getEntryPoint().getOffset()));
        }
    }
}
"#;

/// The file name the script is written under. Ghidra matches the class name to
/// the file name, so this cannot drift from [`SYMBOLS_SCRIPT`].
const SYMBOLS_SCRIPT_FILE: &str = "talon_symbols.java";
/// A Ghidra installation that can be asked to analyse a binary.
#[derive(Debug, Clone)]
pub struct GhidraHeadless {
    launcher: PathBuf,
}

impl GhidraHeadless {
    /// Find the launcher, or report every path that was tried.
    pub fn discover() -> Result<Self, String> {
        let mut tried: Vec<String> = Vec::new();

        if let Ok(exact) = std::env::var("TALON_GHIDRA") {
            let exact = exact.trim().to_string();
            if !exact.is_empty() {
                if Path::new(&exact).is_file() {
                    return Ok(GhidraHeadless {
                        launcher: PathBuf::from(exact),
                    });
                }
                tried.push(format!("TALON_GHIDRA = {}", exact));
            }
        }

        if let Ok(home) = std::env::var("GHIDRA_HOME") {
            let home = home.trim().to_string();
            if !home.is_empty() {
                for name in ["analyzeHeadless", "analyzeHeadless.bat"] {
                    let candidate = Path::new(&home).join("support").join(name);
                    if candidate.is_file() {
                        return Ok(GhidraHeadless {
                            launcher: candidate,
                        });
                    }
                }
                tried.push(format!("GHIDRA_HOME = {}", home));
            }
        }

        for name in ["analyzeHeadless", "analyzeHeadless.bat"] {
            if let Some(found) = find_on_path(name) {
                return Ok(GhidraHeadless { launcher: found });
            }
            tried.push(format!("{} on PATH", name));
        }

        Err(format!(
            "Ghidra was not found. Looked for: {}. Install Ghidra, or point at its launcher \
             with TALON_GHIDRA (the full path to analyzeHeadless or analyzeHeadless.bat) or \
             GHIDRA_HOME (the folder that contains support/).",
            tried.join(", ")
        ))
    }

    /// Use an exact launcher, for a test or a non-standard install.
    pub fn with_launcher(launcher: impl Into<PathBuf>) -> Self {
        GhidraHeadless {
            launcher: launcher.into(),
        }
    }

    pub fn launcher(&self) -> &Path {
        &self.launcher
    }

    /// Run one script against a binary and return what it printed.
    ///
    /// The project is created in a temporary directory and deleted afterwards,
    /// so a call leaves nothing behind.
    pub fn run_script(
        &self,
        binary: &str,
        script_name: &str,
        script: &str,
    ) -> Result<String, String> {
        if !Path::new(binary).is_file() {
            return Err(format!("Ghidra cannot import {}: no such file", binary));
        }

        let work = std::env::temp_dir().join(format!(
            "talon_ghidra_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&work)
            .map_err(|e| format!("Ghidra needs a working directory: {}", e))?;
        let script_path = work.join(script_name);
        std::fs::write(&script_path, script)
            .map_err(|e| format!("Ghidra script could not be written: {}", e))?;

        let output = Command::new(&self.launcher)
            .arg(&work)
            .arg("talon_project")
            .arg("-import")
            .arg(binary)
            .arg("-scriptPath")
            .arg(&work)
            .arg("-postScript")
            .arg(&script_path)
            .arg("-deleteProject")
            .output()
            .map_err(|e| {
                format!(
                    "the Ghidra launcher {} could not be started ({}). Set TALON_GHIDRA to the \
                     analyzeHeadless for your installation.",
                    self.launcher.display(),
                    e
                )
            });

        let output = match output {
            Ok(output) => output,
            Err(reason) => {
                let _ = std::fs::remove_dir_all(&work);
                return Err(reason);
            }
        };
        let _ = std::fs::remove_dir_all(&work);

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        if !output.status.success() && stdout.trim().is_empty() {
            return Err(format!(
                "Ghidra exited with {} and printed nothing. Its error output was:\n{}",
                output.status,
                stderr.trim()
            ));
        }
        Ok(stdout)
    }

    /// Every function in the binary, by name and address.
    pub fn symbols(&self, binary: &str) -> Result<HashMap<String, u64>, String> {
        let text = self.run_script(binary, SYMBOLS_SCRIPT_FILE, SYMBOLS_SCRIPT)?;
        let symbols = parse_symbols(&text);
        if symbols.is_empty() {
            return Err(format!(
                "Ghidra analysed {} but reported no functions. Its output was:\n{}",
                binary,
                text.trim()
            ));
        }
        Ok(symbols)
    }
}

/// Read `name:0xaddress` lines out of a Ghidra script's output.
///
/// Ghidra wraps each line the script prints in its own logging, so the line
/// arrives as:
///
/// ```text
/// INFO  talon_symbols.java> win:0x401176 (GhidraScript)
/// ```
///
/// The prefix and the trailing `(GhidraScript)` are stripped, and a line is
/// taken only when both halves parse.
pub fn parse_symbols(text: &str) -> HashMap<String, u64> {
    let mut symbols = HashMap::new();
    for line in text.lines() {
        // Everything before the script's own output is Ghidra's log prefix.
        let body = match line.rfind("> ") {
            Some(index) => &line[index + 2..],
            None => line,
        };
        // The script's log suffix, when there is one.
        let body = match body.rfind(" (") {
            Some(index) => &body[..index],
            None => body,
        };
        let Some((name, address)) = body.rsplit_once(':') else {
            continue;
        };
        let name = name.trim();
        let digits = address.trim().trim_start_matches("0x");
        if name.is_empty() || digits.is_empty() || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        if let Ok(value) = u64::from_str_radix(digits, 16) {
            // A name can repeat across namespaces; the lowest address wins so
            // the answer does not depend on Ghidra's iteration order.
            symbols
                .entry(name.to_string())
                .and_modify(|existing| {
                    if value < *existing {
                        *existing = value;
                    }
                })
                .or_insert(value);
        }
    }
    symbols
}

/// Find an executable on `PATH` without a shell.
fn find_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for directory in std::env::split_paths(&path) {
        let candidate = directory.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}
