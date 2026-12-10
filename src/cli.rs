use std::fmt::Write;
use std::fs::{self, File};
use std::io::Write as IoWrite;

use crate::ast::{Command, Expr};
use crate::challenge_marketplace::ChallengeMarketplace;
use crate::cheatsheet::CheatSheet;
use crate::completions::CompletionGenerator;
use crate::config::TalonConfig;
use crate::enhanced_binary_diff::EnhancedBinaryDiffer;
use crate::examples::ExampleLibrary;
use crate::exploit_advisor::{suggest_exploits_for_binary, SuggestionEngine};
use crate::exploit_db::ExploitDatabase;
use crate::formatter;
use crate::linter;
use crate::manpages::ManPages;
use crate::one_liners::OneLinerLibrary;
use crate::replay_format::TalonReplay;
use crate::script_translator::ScriptTranslator;
use crate::synthesis_engine::SynthBackend;
use crate::target_detection::TargetDetector;
use crate::templates::TemplateGenerator;
use crate::tutorial_system::TutorialSystem;
use crate::visualizer::visualize;
use crate::workspace::WorkspaceManager;
use colored::*;

/// Entry CLI dispatcher for TALON DSL
pub fn run(args: Vec<String>) {
    let static_build = args.iter().any(|a| a == "--static");
    let auto_run = args.iter().any(|a| a == "--run");

    // What the script may start. `--safe` refuses every command, `--dry-run`
    // reports what would run and runs nothing. Both are applied before any
    // script is read, so nothing can act before the flag does.
    if args.iter().any(|a| a == "--safe") {
        crate::interpreter::set_exec_policy(crate::interpreter::ExecPolicy::Refuse);
        eprintln!("[SAFE] exec() and shell() will refuse to run anything in this session");
    } else if args.iter().any(|a| a == "--dry-run") {
        crate::interpreter::set_exec_policy(crate::interpreter::ExecPolicy::DryRun);
        eprintln!("[DRY RUN] exec() and shell() will report what they would run and run nothing");
    }

    // `talon -e '<code>'` (or `-c`), the counterpart of `python3 -c`: run what
    // is on the command line and exit. Checked before the positional
    // dispatcher so a flag in any position works.
    if let Some(index) = args
        .iter()
        .position(|argument| matches!(argument.as_str(), "-e" | "--eval" | "-c"))
    {
        let Some(code) = args.get(index + 1) else {
            eprintln!("[ERROR] -e needs a program, for example: talon -e 'cyclic(16)'");
            std::process::exit(crate::exit_code::USAGE);
        };
        run_inline(code);
        return;
    }

    // `talon rop <verb> ...` is an additive namespace checked before the
    // positional dispatcher so that no existing arm changes meaning.
    if args.get(1).map(|value| value.as_str()) == Some("rop") {
        run_rop_command(&args[2..]);
        return;
    }

    // Positional arguments after the program name, with flags removed. This lets
    // `--static` / `--run` appear in any position (before or after the script
    // path) while keeping the historical `talon build <file>` form working.
    let positional: Vec<&str> = args
        .iter()
        .skip(1)
        .map(|s| s.as_str())
        .filter(|s| !s.starts_with("--"))
        .collect();

    match positional.as_slice() {
        // `build --matrix` is handled by the main dispatcher below.
        ["build", file] => {
            run_compiled_build(file, static_build, auto_run);
            return;
        }
        ["run", file] => {
            run_interpreted(file);
            return;
        }
        _ => {}
    }

    match args
        .iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .as_slice()
    {
        [_, "build", "--matrix"] => {
            use crate::matrix_builder::MatrixBuilder;

            let builder = MatrixBuilder::new();
            builder.build_matrix().expect("Matrix build failed");
            builder
                .verify_static_linking()
                .expect("Verification failed");
        }

        [_, "build", file] => {
            run_compiled_build(file, static_build, auto_run);
        }

        [_, "run", file] => {
            run_interpreted(file);
        }

        [_, "wasm", file] => {
            let script = fs::read_to_string(file).expect("Unable to read script file");
            let cmds = parse_script_or_exit(&script);
            crate::wasm_codegen::emit_wasm(&cmds, "talon.wasm");
            println!("{}", "[WASM] WebAssembly emitted to talon.wasm".green());
        }

        [_, "analyze", "--binary", file] => {
            let script = fs::read_to_string(file).expect("Unable to read script file");
            let cmds = parse_script_or_exit(&script);
            for c in cmds {
                if let crate::ast::Command::Reverse(ref r) = c {
                    crate::re_tools::handle_re_command(r)
                        .unwrap_or_else(|e| eprintln!("Error: {}", e));
                }
            }
        }

        [_, "ast", file] => {
            let script = fs::read_to_string(file).expect("Unable to read file");
            let cmds = parse_script_or_exit(&script);
            println!("{}", "AST GraphViz Output:".bold().blue());
            visualize(&cmds);
        }

        [_, "doc", file] => {
            let script = fs::read_to_string(file).expect("Unable to read file");
            let cmds = parse_script_or_exit(&script);
            let mut doc = String::new();
            for cmd in &cmds {
                writeln!(doc, "- `{:#?}`", cmd).unwrap();
            }
            fs::write("script.md", doc).expect("Doc write failed");
            println!("{}", "Wrote AST doc to script.md".green());
        }

        [_, "repl"] => {
            crate::interpreter::run_repl();
        }

        [_, "quick-ref"] | [_, "quickref"] | [_, "qref"] => {
            print_quick_reference();
        }

        [_, "cheat", topic] => {
            CheatSheet::show(topic);
        }

        [_, "examples", "list"] | [_, "examples"] => {
            let lib = ExampleLibrary::new();
            lib.list();
        }

        [_, "examples", "show", name] => {
            let lib = ExampleLibrary::new();
            lib.show(name);
        }

        [_, "examples", "run", name] => {
            let lib = ExampleLibrary::new();
            lib.run(name).unwrap_or_else(|e| eprintln!("Error: {}", e));
        }

        [_, "examples", "copy", name] => {
            let lib = ExampleLibrary::new();
            lib.copy(name, None)
                .unwrap_or_else(|e| eprintln!("Error: {}", e));
        }

        [_, "examples", "copy", name, dest] => {
            let lib = ExampleLibrary::new();
            lib.copy(name, Some(dest))
                .unwrap_or_else(|e| eprintln!("Error: {}", e));
        }

        [_, "workspace", "init", name] => {
            WorkspaceManager::init(name).unwrap_or_else(|e| eprintln!("Error: {}", e));
        }

        [_, "workspace", "add", workspace, challenge] => {
            WorkspaceManager::add(workspace, challenge)
                .unwrap_or_else(|e| eprintln!("Error: {}", e));
        }

        [_, "workspace", "list", workspace] => {
            WorkspaceManager::list(workspace).unwrap_or_else(|e| eprintln!("Error: {}", e));
        }

        [_, "workspace", "list"] => {
            WorkspaceManager::list_all().unwrap_or_else(|e| eprintln!("Error: {}", e));
        }

        [_, "workspace", "sync", workspace] => {
            WorkspaceManager::sync(workspace).unwrap_or_else(|e| eprintln!("Error: {}", e));
        }

        [_, "fmt", file] => {
            formatter::format_file(file).unwrap_or_else(|e| eprintln!("Error: {}", e));
        }

        [_, "lint", file] => {
            linter::lint_file(file).unwrap_or_else(|e| eprintln!("Error: {}", e));
        }

        [_, "completion"] => {
            println!(
                r#"# TALON Shell Completion
complete -W "run repl mcp lsp nl rop build analyze suggest fuzz diff lint fmt new template examples tutorial ast doc completion plugin stdlib list-templates load-template cheat qref man wizard translate replay oneliner marketplace config db debug install vscode wasm workspace help version" talon
"#
            );
        }

        [_, "plugin", path] => {
            if path.ends_with(".talon") {
                println!("Running plugin script: {}", path);
                let script = fs::read_to_string(path).expect("Failed to load plugin");
                let cmds = parse_script_or_exit(&script);
                crate::interpreter::interpret(&cmds).expect("Plugin run failed");
            } else if path.ends_with(".so") {
                println!("Dynamic plugin loading not implemented");
            } else {
                println!("Unknown plugin format");
            }
        }

        [_, "fuzz", file] => {
            let script = fs::read_to_string(file).expect("Unable to read script file");
            let cmds = parse_script_or_exit(&script);
            crate::interpreter::interpret(&cmds).expect("Fuzzing run failed");
        }

        [_, "load-template", name] => {
            load_template_cmd(name);
        }

        [_, "list-templates"] => {
            list_templates_cmd();
        }

        [_, "install", pkg] => {
            crate::package_manager::install_package(pkg);
        }

        [_, "vscode"] => {
            generate_vscode_syntax();
        }

        [_, "stdlib", file] => {
            let path = format!("talon_std/{}", file);
            let script = fs::read_to_string(&path).expect("Stdlib file not found");
            let cmds = parse_script_or_exit(&script);
            crate::interpreter::interpret(&cmds).expect("Execution failed");
        }

        [_, "debug", file] => {
            let script = fs::read_to_string(file).expect("Unable to read file");
            let cmds = parse_script_or_exit(&script);
            for (i, cmd) in cmds.iter().enumerate() {
                println!("[{}] {:?}", i, cmd);
            }
        }

        [_, "new", template_type, name] => {
            let gen = TemplateGenerator::new();
            match gen.generate(template_type, name) {
                Ok(filename) => {
                    println!("{} Generated template: {}", "[OK]".green(), filename);
                    if let Some(desc) = gen.get_template_description(template_type) {
                        println!("   {}", desc.bright_black());
                    }
                }
                Err(e) => eprintln!("{} {}", "[ERROR]".red(), e),
            }
        }

        [_, "new", "--list"] | [_, "new"] => {
            let gen = TemplateGenerator::new();
            println!("\n{}", "Available Templates:".bold().cyan());
            for template in gen.list_templates() {
                if let Some(desc) = gen.get_template_description(&template) {
                    println!("  {} - {}", template.green(), desc.bright_black());
                }
            }
            println!("\nUsage: talon new <type> <name>\n");
        }

        [_, "db", "search", query] => {
            let db = ExploitDatabase::new();
            let results = db.search(query);
            println!(
                "\n{} {} result(s) for '{}'",
                "[DB]".blue(),
                results.len(),
                query
            );
            for exploit in results {
                println!("\n  {} - {}", exploit.cve_id.yellow().bold(), exploit.title);
                println!("    Platform: {}", exploit.platform);
                println!("    Type: {}", exploit.exploit_type);
                println!("    {}", exploit.description.bright_black());
            }
        }

        [_, "db", "list"] => {
            let db = ExploitDatabase::new();
            println!("\n{}", "Exploit Database:".bold().cyan());
            for exploit in db.list_all() {
                println!(
                    "  {} - {} [{}]",
                    exploit.cve_id.yellow(),
                    exploit.title,
                    exploit.exploit_type.bright_black()
                );
            }
        }

        [_, "db", "show", cve_id] => {
            let db = ExploitDatabase::new();
            if let Some(exploit) = db.get(cve_id) {
                println!("\n{}", exploit.cve_id.yellow().bold());
                println!("Title: {}", exploit.title.bold());
                println!("Platform: {}", exploit.platform);
                println!("Type: {}", exploit.exploit_type);
                println!("\nDescription:");
                println!("  {}", exploit.description);
                println!("\nReferences:");
                for ref_url in &exploit.references {
                    let formatted: String = ref_url.blue().underline().to_string();
                    println!("  - {}", formatted);
                }
                if let Some(script) = &exploit.script {
                    println!("\nExploit Script:");
                    let formatted: String = script.bright_black().to_string();
                    println!("{}", formatted);
                }
            } else {
                eprintln!("{} CVE not found: {}", "[ERROR]".red(), cve_id);
            }
        }

        [_, "db", "type", exploit_type] => {
            let db = ExploitDatabase::new();
            let results = db.list_by_type(exploit_type);
            println!(
                "\n{} {} exploit(s) of type '{}'",
                "[DB]".blue(),
                results.len(),
                exploit_type
            );
            for exploit in results {
                println!("  {} - {}", exploit.cve_id.yellow(), exploit.title);
            }
        }

        [_, "db", "platform", platform] => {
            let db = ExploitDatabase::new();
            let results = db.list_by_platform(platform);
            println!(
                "\n{} {} exploit(s) for '{}'",
                "[DB]".blue(),
                results.len(),
                platform
            );
            for exploit in results {
                println!("  {} - {}", exploit.cve_id.yellow(), exploit.title);
            }
        }

        [_, "analyze", binary_path] => match TargetDetector::analyze(binary_path) {
            Ok(info) => TargetDetector::print_analysis(&info),
            Err(e) => eprintln!("{} {}", "[ERROR]".red(), e),
        },

        [_, "diff", file1, file2] => match EnhancedBinaryDiffer::diff(file1, file2) {
            Ok(result) => EnhancedBinaryDiffer::print_analysis(&result),
            Err(e) => eprintln!("{} {}", "[ERROR]".red(), e),
        },

        [_, "suggest", binary_path] => {
            println!(
                "\n{} Analyzing binary and suggesting exploits...",
                "[SYNTH]".cyan().bold()
            );
            match suggest_exploits_for_binary(binary_path) {
                Ok(suggestions) => {
                    println!(
                        "\n{} Found {} potential exploit(s):\n",
                        "[SUCCESS]".green().bold(),
                        suggestions.len()
                    );
                    for suggestion in suggestions {
                        println!(
                            "{}. {} - {}",
                            suggestion.rank.to_string().yellow().bold(),
                            suggestion.exploit_type.cyan().bold(),
                            suggestion.technique
                        );
                        println!(
                            "   Success Probability: {}%",
                            (suggestion.success_probability * 100.0).to_string().green()
                        );
                        println!("   Complexity: {}", suggestion.complexity);
                        println!("   Description: {}", suggestion.description.bright_black());
                        if !suggestion.prerequisites.is_empty() {
                            println!("   Prerequisites:");
                            for prereq in &suggestion.prerequisites {
                                println!("     - {}", prereq.bright_black());
                            }
                        }
                        println!();
                    }
                }
                Err(e) => eprintln!("{} {}", "[ERROR]".red().bold(), e),
            }
        }

        [_, "suggest", binary_path, "--generate", rank] => {
            let rank_num: usize = rank.parse().unwrap_or(1);
            println!(
                "\n{} Generating exploit code for suggestion #{}...",
                "[SYNTH]".cyan().bold(),
                rank_num
            );
            match suggest_exploits_for_binary(binary_path) {
                Ok(suggestions) => {
                    if let Some(suggestion) = suggestions.get(rank_num - 1) {
                        let engine = SuggestionEngine::new();
                        match engine.generate_exploit_code(suggestion, binary_path) {
                            Ok(code) => {
                                println!(
                                    "\n{} Generated Exploit Code:\n",
                                    "[SUCCESS]".green().bold()
                                );
                                println!("{}", "-".repeat(70).bright_black());
                                println!("{}", code);
                                println!("{}", "-".repeat(70).bright_black());
                            }
                            Err(e) => eprintln!("{} {}", "[ERROR]".red().bold(), e),
                        }
                    } else {
                        eprintln!(
                            "{} Suggestion #{} not found",
                            "[ERROR]".red().bold(),
                            rank_num
                        );
                    }
                }
                Err(e) => eprintln!("{} {}", "[ERROR]".red().bold(), e),
            }
        }

        [_, "suggest", binary_path, "--remote", api_key] => {
            println!(
                "\n{} Analyzing (remote backend)...",
                "[SYNTH]".cyan().bold()
            );
            println!(
                "{} Synthesis uses a remote model backend: the target details you pass here \
                 (binary metadata, extracted strings/symbols) are sent off this machine. \
                 Use --local for an on-host backend instead.",
                "[NOTICE]".yellow().bold()
            );
            let engine = SuggestionEngine::with_backend(api_key.to_string(), SynthBackend::Remote);
            match engine.analyze_binary(binary_path) {
                Ok(fingerprint) => {
                    let suggestions = engine.suggest_exploits(&fingerprint);
                    println!(
                        "\n{} Synthesis-Enhanced Suggestions:\n",
                        "[SUCCESS]".green().bold()
                    );
                    for suggestion in suggestions {
                        println!(
                            "{}. {} - {}",
                            suggestion.rank.to_string().yellow().bold(),
                            suggestion.exploit_type.cyan().bold(),
                            suggestion.technique
                        );
                        println!("   {}", suggestion.description);
                        println!();
                    }
                }
                Err(e) => eprintln!("{} {}", "[ERROR]".red().bold(), e),
            }
        }

        [_, "config", "init"] => {
            let config = TalonConfig::default();
            match config.save() {
                Ok(_) => {
                    println!("{} Configuration file created", "[OK]".green());
                    TalonConfig::print_config_location();
                }
                Err(e) => eprintln!("{} {}", "[ERROR]".red(), e),
            }
        }

        [_, "config", "show"] => {
            let config = TalonConfig::load();
            println!("\n{}", "Current Configuration:".bold().cyan());
            println!("  local model server URL: {}", config.lm_studio_url);
            println!("  local model server Model: {}", config.lm_studio_model);
            println!("  Verbosity: {}", config.verbosity);
            println!("  Enable Colors: {}", config.enable_colors);
            println!("  Enable Progress Bars: {}", config.enable_progress_bars);
            println!("  Exploit DB URL: {}", config.exploit_db_url);
            println!("  Default Arch: {}", config.default_arch);
            println!("  Default OS: {}", config.default_os);
            println!("  Timeout: {} seconds", config.timeout_seconds);
            println!();
            TalonConfig::print_config_location();
        }

        [_, "config", "edit"] => {
            if let Some(path) = TalonConfig::get_config_path() {
                println!("Config file: {}", path.display());
                #[cfg(target_os = "windows")]
                std::process::Command::new("notepad")
                    .arg(path)
                    .status()
                    .ok();
                #[cfg(not(target_os = "windows"))]
                {
                    let editor = std::env::var("EDITOR").unwrap_or_else(|_| "nano".to_string());
                    std::process::Command::new(editor).arg(path).status().ok();
                }
            } else {
                eprintln!(
                    "{} Could not determine config file location",
                    "[ERROR]".red()
                );
            }
        }

        [_, "man", "--generate"] => match ManPages::generate_all() {
            Ok(_) => println!("{} Man pages generated", "[OK]".green()),
            Err(e) => eprintln!("{} {}", "[ERROR]".red(), e),
        },

        [_, "man", topic] => {
            ManPages::display_page(topic);
        }

        [_, "completion", shell] => match CompletionGenerator::install(shell) {
            Ok(_) => println!("{} Shell completion generated", "[OK]".green()),
            Err(e) => eprintln!("{} {}", "[ERROR]".red(), e),
        },

        [_, "replay", "play", file] => match TalonReplay::load(file) {
            Ok(replay) => replay
                .play()
                .unwrap_or_else(|e| eprintln!("{} {}", "[ERROR]".red(), e)),
            Err(e) => eprintln!("{} {}", "[ERROR]".red(), e),
        },

        [_, "replay", "export", file, output] => match TalonReplay::load(file) {
            Ok(replay) => replay
                .export_to_talon_script(output)
                .unwrap_or_else(|e| eprintln!("{} {}", "[ERROR]".red(), e)),
            Err(e) => eprintln!("{} {}", "[ERROR]".red(), e),
        },

        [_, "tutorial", "first-blood"] | [_, "tutorial"] => {
            let tutorial = TutorialSystem::new();
            tutorial
                .start_first_blood()
                .unwrap_or_else(|e| eprintln!("{} {}", "[ERROR]".red(), e));
        }

        [_, "marketplace", "browse"] | [_, "marketplace"] => match ChallengeMarketplace::browse() {
            Ok(challenges) => {
                println!("\n{}", "Challenge Marketplace".bold().cyan());
                println!("{}", "=".repeat(70));
                for challenge in challenges {
                    println!(
                        "\n{} - {} ({})",
                        challenge.id.yellow(),
                        challenge.title.bold(),
                        challenge.difficulty.green()
                    );
                    println!(
                        "  Author: {} | Rating: {}/5.0 | Downloads: {}",
                        challenge.author, challenge.rating, challenge.downloads
                    );
                    println!("  {}", challenge.description.bright_black());
                }
                println!();
            }
            Err(e) => eprintln!("{} {}", "[ERROR]".red(), e),
        },

        [_, "marketplace", "download", id] => match ChallengeMarketplace::download(id) {
            Ok(file) => println!("{} Downloaded to {}", "[OK]".green(), file),
            Err(e) => eprintln!("{} {}", "[ERROR]".red(), e),
        },

        [_, "translate", "from-pwntools", file] => {
            if let Ok(python_code) = fs::read_to_string(file) {
                match ScriptTranslator::from_pwntools(&python_code) {
                    Ok(talon_code) => println!("{}", talon_code),
                    Err(e) => eprintln!("{} {}", "[ERROR]".red(), e),
                }
            } else {
                eprintln!("{} Failed to read file", "[ERROR]".red());
            }
        }

        [_, "translate", "to-pwntools", file] => {
            if let Ok(talon_code) = fs::read_to_string(file) {
                match ScriptTranslator::to_pwntools(&talon_code) {
                    Ok(python_code) => println!("{}", python_code),
                    Err(e) => eprintln!("{} {}", "[ERROR]".red(), e),
                }
            } else {
                eprintln!("{} Failed to read file", "[ERROR]".red());
            }
        }

        [_, "oneliner", "get-shell", target, port] => {
            let port_num: u16 = port.parse().unwrap_or(1337);
            println!("{}", OneLinerLibrary::get_shell(target, port_num));
        }

        [_, "oneliner", "leak-libc", target, port] => {
            let port_num: u16 = port.parse().unwrap_or(1337);
            println!("{}", OneLinerLibrary::leak_libc(target, port_num));
        }

        [_, "oneliner", "rop-chain", target, port] => {
            let port_num: u16 = port.parse().unwrap_or(1337);
            println!("{}", OneLinerLibrary::rop_chain(target, port_num));
        }

        [_, "template", template_name, target, port] => {
            let port_num: u16 = port.parse().unwrap_or(1337);
            if let Some(template) = OneLinerLibrary::get_template(template_name, target, port_num) {
                println!("{}", template);
            } else {
                eprintln!("Unknown template: {}", template_name);
                eprintln!("\nAvailable templates:");
                for tmpl in OneLinerLibrary::list_templates() {
                    eprintln!("  - {}", tmpl);
                }
            }
        }

        _ => {
            println!(
                r#"
TALON CLI - Modular Red Team DSL

Usage:
  talon build <file>         -> Compile to native ELF binary
  talon run <file>           -> Interpret .talon file
  talon wasm <file>          -> Compile to WebAssembly
  talon analyze <file>       -> Run static + RE analysis
  talon ast <file>           -> Emit DOT/Graphviz for AST
  talon doc <file>           -> Write markdown AST doc
  talon repl                 -> Start interactive shell
  talon install <package>    -> Install stdlib module
  talon fuzz <file>          -> Run in-script fuzzer
  talon list-templates       -> List exploit templates
  talon load-template <x>    -> Load stdlib exploit
  talon stdlib <file>        -> Execute stdlib module
  talon plugin <.talon|.so>  -> Load plugin script
  talon vscode               -> Write VSCode syntax JSON
  talon completion           -> Emit shell autocompletion

Flags:
  --static                   -> Build statically linked binary
  --run                      -> Run after successful build
"#
            );
        }
    }
}

/// Resolve the path of the compiled script binary produced by `talon build`,
/// accounting for the platform-specific executable suffix (`.exe` on Windows).
fn compiled_binary_path() -> std::path::PathBuf {
    let mut path = std::path::PathBuf::from("talon_build");
    path.push("target");
    path.push("release");
    path.push(format!("talon_script{}", std::env::consts::EXE_SUFFIX));
    path
}

/// Compile a `.talon` script to a native binary, optionally running it afterwards.
fn run_compiled_build(file: &str, static_build: bool, auto_run: bool) {
    let script = fs::read_to_string(file).expect("Unable to read script file");
    let cmds = parse_script_or_exit(&script);
    crate::codegen::build_script(&cmds, static_build).expect("Build failed");

    let binary = compiled_binary_path();
    println!(
        "{}",
        format!("[BUILD] Binary: {}", binary.display()).green()
    );

    if auto_run {
        println!("{}", "[RUN] Executing compiled binary...".yellow());
        std::process::Command::new(&binary)
            .status()
            .expect("Execution failed");
    }
}

/// Interpret a `.talon` script directly.
/// Read a piece of code the way `-e`, `-c` and a REPL line need it.
///
/// A lone value (`cyclic(100)`, `2 + 2`, an identifier) is something the user
/// asked to see, so it is wrapped in `print`. A lone call is left alone: it
/// already does its own output, and echoing its return value would add a line
/// nobody asked for.
pub fn read_inline(code: &str) -> Result<Vec<Command>, String> {
    let commands = crate::parser::parse_script_located(code)?;
    if let [command] = commands.as_slice() {
        // A statement from the located parse carries its line in a wrapper, so
        // the shape is read through it.
        let expression = match command.unlocated() {
            Command::Expr(expression) => Some(expression),
            _ => None,
        };
        // Only print(...) already writes its own output; any other expression
        // is a value the user asked to see.
        let already_prints = matches!(expression, Some(Expr::Call { name, .. }) if name == "print");
        if expression.is_some() && !already_prints {
            let wrapped = format!("print({})", code.trim().trim_end_matches(';'));
            return crate::parser::parse_script_located(&wrapped);
        }
    }
    Ok(commands)
}

fn run_interpreted(file: &str) {
    let script = match fs::read_to_string(file) {
        Ok(script) => script,
        Err(reason) => {
            eprintln!("[ERROR] {} could not be read: {}", file, reason);
            std::process::exit(crate::exit_code::USAGE);
        }
    };
    // Every statement carries the line it starts on, nested blocks included.
    let commands = match crate::parser::parse_script_located(&script) {
        Ok(commands) => commands,
        Err(reason) => {
            eprintln!("[ERROR] {}: {}", file, reason);
            std::process::exit(crate::exit_code::PARSE);
        }
    };
    if let Err(reason) = crate::interpreter::Session::new().run(&commands) {
        eprintln!("[ERROR] {}, {}", file, reason);
        std::process::exit(crate::exit_code::RUNTIME);
    }
}

/// `talon -e '<code>'`: run the code given on the command line.
fn run_inline(code: &str) {
    let commands = match read_inline(code) {
        Ok(commands) => commands,
        Err(reason) => {
            eprintln!("{}", reason);
            std::process::exit(crate::exit_code::PARSE);
        }
    };
    if let Err(reason) = crate::interpreter::interpret(&commands) {
        eprintln!("[ERROR] {}", reason);
        std::process::exit(crate::exit_code::RUNTIME);
    }
}

/// Template categories searched by `load-template` / `list-templates`.
const TEMPLATE_CATEGORIES: &[&str] = &["exploit", "blockchain", "malware", "re", "fuzzing"];

/// Collect every `.my` file under `dir`, recursively.
fn collect_my_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_my_files(&path, out);
            } else if path.extension().and_then(|s| s.to_str()) == Some("my") {
                out.push(path);
            }
        }
    }
}

/// Resolve a template name to a path, searching every category under
/// `talon_std/` (excluding `legacy/`). Accepts `name`, `name.my`, or
/// `category/name`.
fn resolve_template(name: &str) -> Option<std::path::PathBuf> {
    let file = if name.ends_with(".my") {
        name.to_string()
    } else {
        format!("{}.my", name)
    };
    let root = std::path::Path::new("talon_std");

    // Explicit "category/name" form.
    let direct = root.join(&file);
    if direct.is_file() && !direct.starts_with("talon_std/legacy") {
        return Some(direct);
    }

    for category in TEMPLATE_CATEGORIES {
        let candidate = root.join(category).join(&file);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Load and run a bundled template, reporting clean errors instead of panicking.
fn load_template_cmd(name: &str) {
    let path = match resolve_template(name) {
        Some(p) => p,
        None => {
            eprintln!(
                "{} template '{}' not found under talon_std/.",
                "[ERROR]".red(),
                name
            );
            let wanted = if name.ends_with(".my") {
                name.to_string()
            } else {
                format!("{}.my", name)
            };
            let mut legacy = Vec::new();
            collect_my_files(std::path::Path::new("talon_std/legacy"), &mut legacy);
            if legacy.iter().any(|p| {
                p.file_name()
                    .map(|n| n.to_string_lossy() == wanted)
                    .unwrap_or(false)
            }) {
                eprintln!(
                    "       '{}' exists under talon_std/legacy/ but does not parse; see talon_std/legacy/README.md.",
                    wanted
                );
            }
            eprintln!("       run 'talon list-templates' to see available templates.");
            return;
        }
    };

    let script = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{} cannot read {}: {}", "[ERROR]".red(), path.display(), e);
            return;
        }
    };
    let cmds = match crate::parser::parse_script(&script) {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "{} failed to parse {}:\n{}",
                "[ERROR]".red(),
                path.display(),
                e
            );
            return;
        }
    };
    if let Err(e) = crate::interpreter::interpret(&cmds) {
        eprintln!(
            "{} template {} failed during execution: {}",
            "[ERROR]".red(),
            path.display(),
            e
        );
    }
}

/// List loadable templates grouped by category, reporting a clean error if none.
fn list_templates_cmd() {
    let root = std::path::Path::new("talon_std");
    let mut found_any = false;

    println!("{}", "Available templates (talon_std/):".bold());
    for category in TEMPLATE_CATEGORIES {
        let mut names: Vec<String> = Vec::new();
        if let Ok(entries) = fs::read_dir(root.join(category)) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) == Some("my") {
                    if let Some(stem) = path.file_stem() {
                        names.push(stem.to_string_lossy().into_owned());
                    }
                }
            }
        }
        if !names.is_empty() {
            names.sort();
            found_any = true;
            println!("  {}", category.cyan());
            for n in names {
                println!("    - {}", n);
            }
        }
    }

    if !found_any {
        eprintln!("{} no templates found under talon_std/.", "[ERROR]".red());
        return;
    }

    let mut legacy = Vec::new();
    collect_my_files(&root.join("legacy"), &mut legacy);
    if !legacy.is_empty() {
        println!(
            "\n  {} {} legacy template(s) are not loadable (see talon_std/legacy/README.md).",
            "note:".yellow(),
            legacy.len()
        );
    }
    println!("\nUsage: talon load-template <name>");
}

/// Print quick reference card
fn print_quick_reference() {
    println!(
        r#"
===========================================================================
                     TALON DSL - QUICK REFERENCE CARD
===========================================================================

PACKING & UNPACKING
---------------------------------------------------------------------------
  addr | p64              Pack 64-bit address (little-endian)
  value | p32             Pack 32-bit value
  data | p16              Pack 16-bit value
  byte | p8               Pack 8-bit value
  
  u64(bytes)              Unpack 64-bit from bytes
  u32(bytes)              Unpack 32-bit from bytes

SPREAD OPERATOR
---------------------------------------------------------------------------
  [...header, ...body]    Unpack lists into new collection
  let payload = [...rop_chain, ...shellcode, ...footer]

PIPE OPERATOR
---------------------------------------------------------------------------
  addr | p64 | send       Chain operations Unix-style
  leak | u64 | compute_base

RANGES & SLICING
---------------------------------------------------------------------------
  for i in 0..100         Iterate numeric range
  for i in 0..n           Variable upper bound
  data[10..20]            Slice list or string
  payload[0..8]           Extract first 8 elements

ROP CHAIN GENERATION
---------------------------------------------------------------------------
  auto_rop "./binary"
    constraints: [no_nulls, alphanumeric]
    objective: shell
    strategy: ret2libc
  end

HEAP EXPLOITATION
---------------------------------------------------------------------------
  heap_exploit "./binary"
    technique: tcache_poisoning
    target: __malloc_hook
    overwrite_with: system
    glibc_version: "2.35"
  end

SAFETY CONTROLS
---------------------------------------------------------------------------
  enable_strict_mode      Enable all safety checks
  set_timeout 30000       Set 30-second execution limit
  set_max_memory 512      Limit memory to 512 MB
  set_recursion_depth 100 Limit recursion depth
  disable_safety          Disable all safety checks

COMMON PATTERNS
---------------------------------------------------------------------------
  let data = recv 1024           Receive 1024 bytes
  send payload                   Send payload to target
  
  if canary != expected          Conditional checks
    print "Canary mismatch"
  end
  
  try                            Error handling
    risky_operation
  catch e
    print "Error: " + e
  end

TEMPLATE GENERATION
---------------------------------------------------------------------------
  talon new buffer-overflow exploit    Classic buffer overflow
  talon new rop chain                  ROP chain builder
  talon new ret2libc attack            Return-to-libc
  talon new heap exploit               Heap exploitation
  talon new kernel privesc             Kernel privilege escalation

USEFUL COMMANDS
---------------------------------------------------------------------------
  talon run script.tal           Execute TALON script
  talon repl                     Start interactive shell
  talon new <type> <name>        Generate exploit template
  talon man <topic>              View manual page
  talon quick-ref                Show this reference (alias: qref)

===========================================================================
            For detailed documentation: talon man talon
===========================================================================
"#
    );
}

/// `talon rop scan <binary>` and `talon rop solve <binary>`.
///
/// The gadget lines keep the historic `0x<address>: <instructions>` shape that
/// `vscode-extension/src/visualizers/ropChainBuilder.ts` parses, and `--json`
/// adds a machine-readable form on the same stream.
fn run_rop_command(args: &[String]) {
    let mut verb: Option<&str> = None;
    let mut binary: Option<String> = None;
    let mut json = false;
    let mut pattern: Option<String> = None;
    let mut goal = crate::cli_rop::GoalSpec::default();
    let mut limit: Option<usize> = None;

    let mut index = 0usize;
    while index < args.len() {
        let arg = args[index].as_str();
        match arg {
            "--json" => json = true,
            "--pattern" => {
                index += 1;
                pattern = args.get(index).cloned();
            }
            "--limit" => {
                index += 1;
                limit = args
                    .get(index)
                    .and_then(|value| value.parse::<usize>().ok());
            }
            "--call" => {
                index += 1;
                goal.call = args
                    .get(index)
                    .and_then(|v| crate::cli_rop::parse_address(v));
            }
            "--syscall" => {
                index += 1;
                goal.syscall = args.get(index).and_then(|v| v.parse::<u64>().ok());
            }
            "--pivot" => {
                index += 1;
                goal.pivot = args
                    .get(index)
                    .and_then(|v| crate::cli_rop::parse_address(v));
            }
            "--srop" => {
                index += 1;
                goal.srop = args
                    .get(index)
                    .and_then(|v| crate::cli_rop::parse_address(v));
            }
            "--args" => {
                index += 1;
                goal.args = args
                    .get(index)
                    .map(|value| {
                        value
                            .split(',')
                            .filter_map(crate::cli_rop::parse_address)
                            .collect()
                    })
                    .unwrap_or_default();
            }
            "--registers" => {
                index += 1;
                if let Some(value) = args.get(index) {
                    match crate::cli_rop::parse_register_assignments(value) {
                        Ok(pairs) => goal.registers = pairs,
                        Err(err) => {
                            eprintln!("{}", format!("[ROP] {}", err).red());
                            std::process::exit(crate::exit_code::USAGE);
                        }
                    }
                }
            }
            other if other.starts_with("--") => {
                eprintln!("{}", format!("[ROP] unknown option '{}'", other).red());
                std::process::exit(crate::exit_code::USAGE);
            }
            other => {
                if verb.is_none() {
                    verb = Some(other);
                } else if binary.is_none() {
                    binary = Some(other.to_string());
                } else {
                    eprintln!("{}", format!("[ROP] unexpected argument '{}'", other).red());
                    std::process::exit(crate::exit_code::USAGE);
                }
            }
        }
        index += 1;
    }

    let verb = match verb {
        Some(verb) => verb,
        None => {
            eprintln!(
                "{}",
                "[ROP] usage: talon rop <scan|solve> <binary> [options]".red()
            );
            std::process::exit(crate::exit_code::USAGE);
        }
    };

    let binary = match binary {
        Some(binary) => binary,
        None => {
            eprintln!("{}", "[ROP] a binary path is required".red());
            std::process::exit(crate::exit_code::USAGE);
        }
    };

    let result = match verb {
        "scan" => crate::cli_rop::scan(&binary, pattern.as_deref(), limit, json),
        "solve" => crate::cli_rop::solve(&binary, &goal, json),
        other => {
            eprintln!(
                "{}",
                format!("[ROP] unknown verb '{}'; expected scan or solve", other).red()
            );
            std::process::exit(crate::exit_code::USAGE);
        }
    };

    if let Err(err) = result {
        eprintln!("{}", format!("[ROP] {}", err).red());
        std::process::exit(1);
    }
}

/// Parses a script, reporting a syntax error and exiting instead of panicking.
///
/// A malformed script is user input, so it must never produce a Rust panic and a
/// backtrace: the message goes to stderr and the process exits with status 1, the
/// same contract `talon rop` follows.
fn parse_script_or_exit(script: &str) -> Vec<crate::ast::Command> {
    match crate::parser::parse_script(script) {
        Ok(commands) => commands,
        Err(err) => {
            eprintln!("{}", err.red());
            std::process::exit(1);
        }
    }
}

/// Generate VSCode syntax highlighting file
fn generate_vscode_syntax() {
    let syntax = r#"
{
  "name": "Talon",
  "scopeName": "source.talon",
  "patterns": [
    {
      "name": "keyword.control.talon",
      "match": "\\b(if|else|for|define|function|struct|let|connect|generate|exit|end)\\b"
    },
    {
      "name": "string.quoted.double.talon",
      "begin": "\"",
      "end": "\""
    },
    {
      "name": "constant.numeric.talon",
      "match": "\\b\\d+\\b"
    },
    {
      "name": "entity.name.function.talon",
      "match": "\\b(parse|call|disassemble|assemble|build|fuzz|encrypt|sign)\\b"
    }
  ]
}
"#;
    let mut file = File::create("talon.tmLanguage.json").expect("Failed to create syntax file");
    file.write_all(syntax.as_bytes()).expect("Write error");
    println!(
        "{}",
        "[VSCODE] Generated syntax: talon.tmLanguage.json".green()
    );
}
