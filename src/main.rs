// Thin binary entry point. The full module graph is declared once in `src/lib.rs`;
// `use talon::*` brings every module into scope under its bare name so the
// dispatch in `main` below is unchanged.
use talon::*;

// Standard Library
use colored::*;
use std::env;
use std::fs;

fn main() {
    env_logger::Builder::from_default_env()
        .filter_level(log::LevelFilter::Info)
        .init();

    let args: Vec<String> = env::args().collect();

    if args.len() < 2 {
        print_usage();
        return;
    }

    match args[1].as_str() {
        "--version" | "-v" if args.len() == 2 => {
            print_version();
        }

        "--help" | "-h" | "help" => {
            print_comprehensive_help();
        }

        "run" if args.len() >= 3 => {
            let verbose =
                args.contains(&"--verbose".to_string()) || args.contains(&"-V".to_string());
            if verbose {
                log::set_max_level(log::LevelFilter::Debug);
            }

            let status = run_script_status(&args[2]);
            if status != exit_code::OK {
                std::process::exit(status);
            }
        }

        // `talon mcp`: serve the Model Context Protocol on stdin/stdout so
        // another agent can use Talon without writing .talon itself.
        "mcp" => {
            mcp_server::serve();
        }

        // `talon lsp`: serve the Language Server Protocol on stdin/stdout so an
        // editor can hover, complete and suggest as the script is typed. It reads
        // the same catalog the `help` output is built from.
        "lsp" => {
            if let Err(reason) = talon::lsp::serve() {
                eprintln!("[ERROR] the language server stopped: {}", reason);
                std::process::exit(exit_code::RUNTIME);
            }
        }

        "repl" => {
            interpreter::run_repl();
        }

        "nl" | "natural" if args.len() >= 3 => {
            let query = args[2..].join(" ");
            run_natural_language(&query);
        }

        "wizard" => {
            run_wizard();
        }

        "man" if args.len() >= 3 => {
            let topic = &args[2];
            manpages::ManPages::display_page(topic);
        }

        "cheatsheet" | "cheat" if args.len() >= 3 => {
            let topic = &args[2];
            cheatsheet::CheatSheet::show(topic);
        }

        "quick-ref" | "quickref" => {
            cheatsheet::CheatSheet::show("all");
        }

        _ => {
            cli::run(args);
        }
    }
}

/// Handles running a .talon script file
/// Run a script, and answer with the status that describes what happened.
///
/// The status is what a shell sees, so a caller can tell a script that never
/// parsed from one that failed while running.
fn run_script_status(path: &str) -> i32 {
    let script = match fs::read_to_string(path) {
        Ok(script) => script,
        Err(reason) => {
            eprintln!("[ERROR] {} could not be read: {}", path, reason);
            return exit_code::USAGE;
        }
    };

    if script.trim().is_empty() {
        eprintln!("[ERROR] {} is empty, so there is nothing to run", path);
        return exit_code::USAGE;
    }

    let commands = match parser::parse_script_located(&script) {
        Ok(commands) => commands,
        Err(reason) => {
            eprintln!("[ERROR] {}: {}", path, reason);
            return exit_code::PARSE;
        }
    };

    match interpreter::Session::new().run(&commands) {
        Ok(()) => exit_code::OK,
        Err(reason) => {
            eprintln!("[ERROR] {}, {}", path, reason);
            exit_code::RUNTIME
        }
    }
}

/// Natural language to Talon DSL translation
fn run_natural_language(query: &str) {
    use tokio::runtime::Runtime;

    println!("{}", "TALON Natural Language Interface".bold().cyan());
    println!("{}", "=======================================".cyan());
    println!();
    println!("{} {}", "Query:".bold(), query.italic());
    println!();

    let rt = Runtime::new().unwrap();
    let result = rt.block_on(async {
        let processor = natural_language::NaturalLanguageProcessor::new();
        processor.parse_natural_language(query).await
    });

    match result {
        Ok(talon_code) => {
            println!("{}", "Generated Talon Code:".bold().green());
            println!("{}", "-----------------------------------------".green());
            println!("{}", talon_code);
            println!("{}", "-----------------------------------------".green());
            println!();
            println!(
                "{} Save this to a file and run with: {}",
                "[TIP]".yellow(),
                "talon run exploit.talon".bold().cyan()
            );
        }
        Err(e) => {
            eprintln!("{} {}", "[ERROR]".red(), e);
            std::process::exit(1);
        }
    }
}

/// Interactive exploit wizard
fn run_wizard() {
    println!();
    println!("{}", "TALON Exploit Wizard".bold().purple());
    println!("{}", "=======================================".purple());
    println!();
    println!("This wizard will guide you through creating an exploit.");
    println!();

    let exploit_type = prompt("What type of challenge are you working on?\n  [1] Buffer Overflow (Stack)\n  [2] Format String\n  [3] ROP Chain\n  [4] Heap Exploitation\n  [5] Return-to-libc\n  [6] Reactive Exploit (Self-Healing)\n  [7] Campaign (Lateral Movement)\n  [8] Event-Driven Exploitation\n  [9] Multi-Target Parallel\n> ");

    let template = match exploit_type.trim() {
        "1" => generate_buffer_overflow_wizard(),
        "2" => generate_format_string_wizard(),
        "3" => generate_rop_wizard(),
        "4" => generate_heap_wizard(),
        "5" => generate_ret2libc_wizard(),
        "6" => generate_reactive_exploit_wizard(),
        "7" => generate_campaign_wizard(),
        "8" => generate_event_driven_wizard(),
        "9" => generate_parallel_wizard(),
        _ => {
            println!("{} Invalid selection", "[ERROR]".red());
            return;
        }
    };

    println!();
    println!("{}", "Generated Exploit Template:".bold().green());
    println!("{}", "-----------------------------------------".green());
    println!("{}", template);
    println!("{}", "-----------------------------------------".green());
    println!();

    let filename = prompt("Save to file (e.g., exploit.talon): ");
    if !filename.trim().is_empty() {
        match fs::write(filename.trim(), template) {
            Ok(_) => {
                println!(
                    "{} Exploit saved to: {}",
                    "[OK]".green(),
                    filename.trim().bold()
                );
                println!(
                    "{} Run with: {}",
                    "[TIP]".yellow(),
                    format!("talon run {}", filename.trim()).bold().cyan()
                );
            }
            Err(e) => {
                eprintln!("{} Failed to save file: {}", "[ERROR]".red(), e);
            }
        }
    }
}

fn prompt(message: &str) -> String {
    use std::io::{self, Write};
    print!("{}", message);
    io::stdout().flush().unwrap();
    let mut input = String::new();
    io::stdin().read_line(&mut input).unwrap();
    input
}

fn generate_buffer_overflow_wizard() -> String {
    let binary = prompt("Target binary path: ");
    let host = prompt("Target host (default: 127.0.0.1): ");
    let port = prompt("Target port (default: 9999): ");

    let host = if host.trim().is_empty() {
        "127.0.0.1"
    } else {
        host.trim()
    };
    let port = if port.trim().is_empty() {
        "9999"
    } else {
        port.trim()
    };

    format!(
        r#"# Buffer Overflow Exploit - Generated by TALON Wizard

print("[EXPLOIT] Buffer Overflow")
print("=======================================")

let target_binary = "{}"
let target_host = "{}"
let target_port = {}

# Step 1: Find the crash offset
let pattern_size = 300
print("[CYCLIC] Generating cyclic pattern of size:", pattern_size)

# TODO: Send pattern and find crash offset
# let crash_offset = ???

# Step 2: Build payload
let crash_offset = 264
let padding = cyclic(crash_offset)

# Step 3: Add return address (replace with your ROP chain)
let ret_addr = 0x08048000
let payload = padding

# Step 4: Add shellcode
# let shellcode = [...]

print("[OK] Payload ready!")
print("Payload size:", len(payload), "bytes")

# Step 5: Send exploit (uncomment when ready)
# connect to target_host on port target_port
# send payload
# interactive
"#,
        binary.trim(),
        host,
        port
    )
}

fn generate_format_string_wizard() -> String {
    let binary = prompt("Target binary path: ");

    format!(
        r#"# Format String Exploit - Generated by TALON Wizard

print("[EXPLOIT] Format String")
print("=======================================")

let target_binary = "{}"

# Step 1: Find format string offset
# Send: AAAA%1$p%2$p%3$p...
# Find which offset shows 0x41414141

let offset = 6
let target_addr = 0x0804a000

# Step 2: Build format string payload
# %<value>c%<offset>$n writes <value> to address

print("[OK] Format string offset:", offset)

# TODO: Customize your writes
# let payload = build_format_string(offset, target_addr, value)
"#,
        binary.trim()
    )
}

fn generate_rop_wizard() -> String {
    let binary = prompt("Target binary path: ");

    format!(
        r#"# ROP Chain Exploit - Generated by TALON Wizard

print("[EXPLOIT] ROP Chain")
print("=======================================")

let target_binary = "{}"

# Step 1: Find crash offset
let crash_offset = 264
let padding = cyclic(crash_offset)

# Step 2: Find ROP gadgets
# Use: ROPgadget --binary {{binary}}

let pop_rdi = 0x0000000000400686
let pop_rsi = 0x0000000000400687  
let ret = 0x0000000000400285

# Step 3: Build ROP chain
let rop_chain = [
    pop_rdi,
    0xdeadbeef,
    ret
]

# Step 4: Construct final payload
print("[OK] ROP chain ready with", len(rop_chain), "gadgets")
"#,
        binary.trim()
    )
}

fn generate_heap_wizard() -> String {
    format!(
        r#"# Heap Exploitation - Generated by TALON Wizard

print("[EXPLOIT] Heap Exploitation")
print("=======================================")

# Modern heap exploitation techniques

# Step 1: Heap grooming
# Spray heap with controlled allocations

# Step 2: Trigger vulnerability
# Use-after-free, double-free, overflow, etc.

# Step 3: Hijack control flow
# Overwrite function pointers, vtables, etc.

print("[OK] Heap exploit template ready")
"#
    )
}

fn generate_ret2libc_wizard() -> String {
    format!(
        r#"# Return-to-libc Exploit - Generated by TALON Wizard

print("[EXPLOIT] Return-to-libc")
print("=======================================")

# Step 1: Find crash offset
let crash_offset = 264
let padding = cyclic(crash_offset)

# Step 2: Leak libc base address
# Use puts() or printf() to leak a libc address

# Step 3: Calculate offsets
# let libc_base = leaked_addr - offset
# let system = libc_base + system_offset
# let binsh = libc_base + binsh_offset

# Step 4: Build ret2libc chain
let pop_rdi = 0x400686

# ROP: pop rdi; ret -> /bin/sh -> system
# let rop_chain = [pop_rdi, binsh, system]

print("[OK] Ret2libc chain ready")
"#
    )
}

fn generate_reactive_exploit_wizard() -> String {
    let target = prompt("Target host (default: 127.0.0.1): ");
    let port = prompt("Target port (default: 9999): ");

    let target = if target.trim().is_empty() {
        "127.0.0.1"
    } else {
        target.trim()
    };
    let port = if port.trim().is_empty() {
        "9999"
    } else {
        port.trim()
    };

    format!(
        r#"# Reactive Self-Healing Exploit - Generated by TALON Wizard

print("[EXPLOIT] Reactive Self-Healing Exploit")
print("=======================================")

# Create a session over a TCP connection, and keep its state.
let session = Session.connect("{}:{}")

# Record a checkpoint so a failed attempt can roll back to it.
session.checkpoint()

# The payload size the exploit tunes when a crash is handled.
session.payload_size = 0x200
print("[INFO] payload size:", session.payload_size)

# EVENT-DRIVEN HANDLERS - react to target behavior. These only run when the
# target actually emits the matching event; nothing here invents one.
on session.crash -> {{
    print("[WARNING] Target crashed, analyzing...")
    session.payload_size = session.payload_size - 8
    session.rollback()
    session.retry()
}}

on session.memory_write(0x401000) -> {{
    print("[ALERT] Target modified .text section at", hex(event.address))
}}

# Arm the handlers by starting the session's event loop.
let handlers = session.start_event_loop()
print("[INFO] armed", handlers, "event handler(s)")

print("[OK] Reactive exploit ready - will adapt to crashes and failures")
"#,
        target, port
    )
}

fn generate_campaign_wizard() -> String {
    let objective = prompt("Campaign objective (e.g., 'Domain Admin access'): ");
    let start_point = prompt("Starting point (e.g., 'Compromised workstation'): ");

    format!(
        r#"# Autonomous Campaign - Generated by TALON Wizard

print("[CAMPAIGN] Autonomous Security Campaign")
print("=======================================")
print("[INFO] Objective: {}")
print("[INFO] Starting point: {}")

# TARGETS - the hosts this campaign enumerates. Replace with in-scope hosts.
let targets = ["192.168.1.10", "192.168.1.11", "192.168.1.12"]

# ENUMERATION - scan each target for common ports. The interpreter runs on one
# thread, so `parallel for` executes each item in order and says so.
let scans = parallel for host in targets {{
    let open_ports = port_scan(host, [22, 80, 445, 3389])
    open_ports
}}

# RACE STRATEGIES - the first successful path wins, then the winner block runs
# with winner.name (and winner.value holding the winning result).
race {{
    ssh: {{
        print("[INFO] Trying SSH on", targets[0])
        let session = connect_ssh(targets[0], 22, "root", "toor")
        session
    }}
    web: {{
        print("[INFO] Probing web on", targets[0])
        let response = http_get("http://" + targets[0] + "/")
        response
    }}
}} winner {{
    print("[SUCCESS] Won with strategy:", winner.name)
}}

print("[OK] Campaign orchestration ready")
"#,
        objective.trim(),
        start_point.trim()
    )
}

fn generate_event_driven_wizard() -> String {
    format!(
        r#"# Event-Driven Exploitation - Generated by TALON Wizard

print("[EXPLOIT] Event-Driven Exploitation")
print("=======================================")

# Attach a debugger to a running target by process id. Replace 1337 with the
# real pid. Session.attach_debugger(path) is not supported: attach needs a pid.
let pid = 1337
let session = Session.attach_debugger(pid)

# MEMORY EVENT HANDLERS
on session.memory_write(0x401000) -> {{
    print("[ALERT] Modified .text section at", hex(event.address))
}}

on session.memory_read() -> {{
    print("[ALERT] Memory read detected")
}}

# FUNCTION CALL HANDLERS
on session.function_call("malloc") -> {{
    print("[INFO] malloc called at", hex(event.address))
}}

# EXCEPTION HANDLERS
on session.exception(0xc0000005) -> {{
    print("[CRASH] Access violation at", hex(event.address))
}}

# REGISTER CHANGE HANDLERS
on session.register_modify("rip") -> {{
    print("[INFO] RIP changed:", hex(event.old), "->", hex(event.new))
}}

# Start the event loop and report what it is doing.
let handlers = session.start_event_loop()
print("[INFO] armed", handlers, "event handler(s)")
let status = session.continue_execution()
print("[INFO]", status)

print("[OK] Event-driven exploit ready")
"#
    )
}

fn generate_parallel_wizard() -> String {
    format!(
        r#"# Multi-Target Parallel Exploitation - Generated by TALON Wizard

print("[EXPLOIT] Multi-Target Parallel Exploitation")
print("=======================================")

# Define target list
let targets = [
    {{"host": "192.168.1.10", "port": 9999}},
    {{"host": "192.168.1.11", "port": 9999}},
    {{"host": "192.168.1.12", "port": 9999}}
]

# PARALLEL EXECUTION - attack every target. The interpreter runs on one thread,
# so `parallel for` executes each item in order and records that honestly.
let results = parallel for target in targets {{
    print("[INFO] Attacking", target.host)

    let session = Session.connect(target.host, target.port)

    # Record a libc base in the session and read it back through leak_libc.
    session.set_libc_base(0x7ffff7a00000)
    let libc_base = leak_libc(session)

    # Build a ROP payload from a gadget plus the leaked base.
    let rop = build_rop_chain([0x4007e3, libc_base + 0x4f440])

    # When the target is confirmed compromised, drop to a shell:
    # spawn_shell(session)

    {{"host": target.host, "rop": rop}}
}}

# RACE STRATEGIES - first successful exploit wins.
race {{
    buffer_overflow: {{
        print("[INFO] Trying buffer overflow on", targets[0].host)
        let session = Session.connect(targets[0].host, targets[0].port)
        session
    }}
    format_string: {{
        print("[INFO] Trying format string on", targets[1].host)
        let session = Session.connect(targets[1].host, targets[1].port)
        session
    }}
}} winner {{
    print("[SUCCESS] Won with strategy:", winner.name)
}}

print("[OK] Parallel exploitation ready")
"#
    )
}

/// Usage output for fallback
fn print_usage() {
    println!(
        r#"
{} 

USAGE:
  talon run <file>       - Run a Talon DSL script
  talon repl             - Start an interactive REPL
  talon lsp              - Serve the language server for an editor on stdin/stdout
  talon nl <sentence>    - Draft a script from a request like "get a shell from ./vuln"
  talon mcp              - Serve the Model Context Protocol on stdin/stdout
  talon <command> ...    - Other supported CLI commands

TRY THIS FIRST (no file needed):
  talon -e 'cyclic(16)'                        - print a 16-byte pattern
  talon -e 'p64(0x401000)'                     - pack an address into bytes
  talon run examples/ctf/ret2win/solve.talon   - a real challenge, solved

Then type `talon repl` and `help`, or `help("recvuntil")` for one function.

Talon is a modular DSL for:
  - Reverse Engineering
  - Exploit Generation
  - Blockchain Analysis
  - Red Team Automation

Type `talon --help` for comprehensive help or `talon --version` for version info.
"#,
        "TALON DSL ENGINE".bold().purple()
    );
}

fn print_version() {
    // What this build actually does. Every line below is a capability the code
    // has today; a feature that only reports that it is missing is not listed
    // here, which is why symbolic execution and time-travel debugging are not.
    println!(
        r#"
{}  {}

Rust exploit development DSL and runtime
Homepage: https://github.com/talon-lang/talon
License: MIT

Implemented:
  - Intent blocks: goal, leak, libc, offset, constraints
  - ROP solver: direct, ret2libc, ret2csu, ret2syscall, SROP, pivot, JOP, COP
  - ELF, libc and gadget analysis, in process
  - Tube I/O with recvuntil, sendlineafter and interactive
  - libc lookup through libc.rip
  - Live gdb or cdb sessions for registers, memory and breakpoints
  - Protocol-aware fuzzing harnesses
  - Binary diffing

Not implemented, and reported as such when called:
  - Symbolic execution and Z3 solving
  - Time-travel debugging (rr)
  - Package installation

See CHANGELOG.md and docs/COMPAT_CONTRACT.md for what changed and why.
"#,
        "Talon".bold().purple(),
        format!("v{}", env!("CARGO_PKG_VERSION")).green()
    );
}
fn print_comprehensive_help() {
    println!(
        r#"
{} {}

{}

USAGE:
  talon [OPTIONS] <COMMAND> [ARGS]...

OPTIONS:
  -h, --help              Display this help message
  -v, --version           Display version information
  -V, --verbose           Enable verbose logging
  -q, --quiet             Suppress non-essential output
      --no-color          Disable colored output
      --config <PATH>     Specify alternate configuration file
      --safe              Refuse to start any command (exec, shell)
      --dry-run           Report the commands that would run, run none

COMMANDS:
  {}
    run <file>            Execute a Talon script file
    repl                  Start an interactive REPL shell
    mcp                   Serve MCP on stdin/stdout for another agent

  {}
    new <type> <name>     Generate exploit template
                          Types: buffer-overflow, rop, format-string, heap,
                                 kernel, ret2libc, use-after-free, shellcode,
                                 web-sqli, smart-contract, basic

  {}
    build <file>          Compile script to native binary
    wasm <file>           Compile script to WebAssembly
    analyze <binary>      Detect protections and vulnerabilities
    diff <file1> <file2>  Compare binaries and find exploits

  {}
    db search <query>     Search exploit database
    db list               List all exploits in database
    db show <CVE-ID>      Show exploit details
    db type <type>        Filter by exploit type
    db platform <os>      Filter by platform

  {}
    config init           Create default configuration
    config show           Display current configuration
    config edit           Open config file in editor

  {}
    man <topic>           Display manual page
    completion <shell>    Generate shell completion (bash/zsh/fish/powershell)

EXAMPLES:
  Run an exploit script:
    $ talon run exploit.tal --verbose

  Generate ROP template:
    $ talon new rop my_exploit

  Analyze binary protections:
    $ talon analyze ./vulnerable_app

  Search for CVE:
    $ talon db search CVE-2021-44228

  Start interactive session:
    $ talon repl

  Diff binaries for exploits:
    $ talon diff original.bin patched.bin

  Generate shell completion:
    $ talon completion bash > /etc/bash_completion.d/talon

CONFIGURATION:
  Config file: ~/.config/talon/config.toml (Linux)
               %APPDATA%\talon\config.toml (Windows)

  Options:
    lm_studio_url         - LM Studio API endpoint
    lm_studio_model       - model for exploit synthesis
    verbosity             - Logging level (quiet/normal/verbose/debug)
    enable_colors         - Colored terminal output
    enable_progress_bars  - Show progress indicators
    default_arch          - Default target architecture
    default_os            - Default target OS

EXIT STATUS:
  0   the script ran to the end
  1   the script parsed and failed while running
  2   the command line was wrong (missing file, missing argument)
  3   the script did not parse, so nothing ran

DOCUMENTATION:
  Full manual:     man talon
  ROP guide:       man talon-rop
  Shellcode guide: man talon-shellcode
  Exploit guide:   man talon-exploit
  Templates:       man talon-new
  Database:        man talon-db

For more information, visit: https://github.com/talon-lang/talon
"#,
        "TALON".bold().purple(),
        format!("v{}", env!("CARGO_PKG_VERSION")).green(),
        "Domain-Specific Language for Security Research & Exploit Development".italic(),
        "Script Execution:".bold().cyan(),
        "Template Generation:".bold().cyan(),
        "Binary Analysis:".bold().cyan(),
        "Exploit Database:".bold().cyan(),
        "Configuration:".bold().cyan(),
        "Documentation:".bold().cyan(),
    );
}
