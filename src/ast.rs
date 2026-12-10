#![allow(dead_code)]

use std::collections::HashMap;

// Core Type System

#[derive(Debug, Clone, PartialEq)]
pub enum TypeHint {
    Int,
    String,
    List,
    Map,
    Set,
    Bytes,
    Unknown,
    Null,
}

#[derive(Debug, Clone)]
pub struct TypedVar {
    pub name: String,
    pub var_type: TypeHint,
    pub value: Expr,
}

// Function System 

#[derive(Debug, Clone)]
pub struct FunctionDef {
    pub name: String,
    pub args: Vec<(String, Option<Expr>)>, // (name, default)
    pub return_type: Option<TypeHint>,
    pub body: Vec<Command>,
    pub is_async: bool,
}

// Pattern Matching 

#[derive(Debug, Clone)]
pub struct MatchArm {
    pub pattern: Expr,
    pub guard: Option<Expr>,
    pub body: Vec<Command>,
}

#[derive(Debug, Clone)]
pub struct MatchBlock {
    pub expr: Expr,
    pub arms: Vec<MatchArm>,
}

// Try/Catch 

#[derive(Debug, Clone)]
pub struct TryCatch {
    pub try_body: Vec<Command>,
    pub catch_var: String,
    pub catch_body: Vec<Command>,
}

// Macro Support 

#[derive(Debug, Clone)]
pub struct MacroDef {
    pub name: String,
    pub args: Vec<String>,
    pub body: Vec<Command>,
}

// Control Flow 

#[derive(Debug, Clone)]
pub enum Control {
    If {
        condition: Expr,
        then_body: Vec<Command>,
        else_body: Vec<Command>,
    },
    For {
        var: String,
        iterable: Expr,
        body: Vec<Command>,
    },
    While {
        condition: Expr,
        body: Vec<Command>,
    },
    Break,
    Continue,
    Parallel {
        body: Vec<Command>,
    },
    /// `parallel for x in list ... end`: run the body once per item.
    ///
    /// The interpreter runs the body sequentially on its single thread and
    /// records that, rather than pretending to use the host's cores.
    ParallelFor {
        var: String,
        iterable: Expr,
        body: Vec<Command>,
    },
}

// Command DSL 

#[derive(Debug, Clone)]
pub enum Command {
    // Core Language Constructs
    Include {
        path: String,
    },
    Import {
        module: String,
        items: Option<Vec<String>>,
    },
    DefineFunction(FunctionDef),
    CallFunction {
        name: String,
        args: Vec<(Option<String>, Expr)>,
    },
    VarDecl {
        name: String,
        value: Expr,
    },
    TypedDecl(TypedVar),
    ConstDecl {
        name: String,
        value: Expr,
    },
    Assignment {
        name: String,
        value: Expr,
    },
    IndexAssign {
        name: String,
        keys: Vec<Expr>,
        value: Expr,
    },
    StructDef {
        name: String,
        fields: Vec<(String, String)>,
    },
    DestructuringDecl {
        vars: Vec<String>,
        value: Expr,
    },
    Expr(Expr),
    Control(Control),
    Match(MatchBlock),
    TryCatch(TryCatch),
    DefineMacro(MacroDef),
    CallMacro {
        name: String,
        args: Vec<Expr>,
    },

    // Network & Shellcode
    Connect {
        ip: String,
        port: u16,
    },
    GenerateShellcode(ShellcodeSpec),
    ExecuteShellcode,
    LoadShellcode {
        path: String,
    },
    RunCommand {
        command: String,
    },
    Sleep(u64),
    XorDecode(u8),
    Beacon {
        url: String,
        interval: u64,
    },

    // File & Memory Operations
    ReadFile {
        path: String,
        var: String,
    },
    WriteFile {
        data: Expr,
        path: String,
    },
    DumpMemory {
        address: u64,
        length: u32,
    },
    Assemble {
        code: String,
    },
    Download {
        url: String,
        path: String,
    },

    // Red Team Operations
    AntiDebugCheck,
    ExitIfDebugger,
    ScanSubnet(String),
    Hash(HashTarget),
    BruteFtp {
        ip: String,
        user: String,
        pass_list_path: String,
    },
    Reverse(RECommand),

    // Cryptographic & Security Modules
    Crypto(CryptoCommand),
    Blockchain(BlockchainCommand),
    Offensive(OffensiveCommand),
    Toolchain(ToolchainCommand),
    CTF(CTFCommand),

    // Exploitation Primitives
    FormatStringExploit {
        target: String,
        offset: u32,
    },
    StackOverflowExploit {
        padding: u32,
        ret_addr: u64,
    },
    NopSled {
        length: u32,
    },
    HeapSpray {
        data: String,
    },
    SigropChain {
        lib: String,
    },
    FindFormatOffset {
        binary: String,
    },
    VisualizeHeap {
        binary: String,
    },
    EncodeBase64 {
        data: Expr,
    },
    DecodeBase64 {
        data: Expr,
    },

    // Fuzzing
    Fuzz {
        binary: String,
        seed: String,
        cycles: u32,
    },
    FuzzProtocol(FuzzProtocolSpec),

    // Advanced Features
    BitwiseOp {
        op: String,
        left: Expr,
        right: Expr,
    },
    ToolExec {
        tool: String,
        args: Vec<Expr>,
    },

    // Symbolic Execution & Synthesis
    SymbolicExecution(SymbolicSpec),
    SolveConstraints {
        target: u64,
        constraints: Vec<String>,
    },
    AutoExploit(AutoExploitSpec),

    /// An intent-level `exploit ... end` block.
    ///
    /// Each field is `(key, optional prefix word, value)`, so
    /// `libc: local "./libc.so.6"` keeps both the word and the path instead of
    /// flattening them into one string.
    ExploitBlock {
        target: Expr,
        fields: Vec<(String, Option<String>, Expr)>,
    },

    /// A command with the line it starts on.
    ///
    /// Only a parse that asks for locations produces this wrapper; the ordinary
    /// parser returns the commands themselves, so every tool that walks a
    /// script keeps seeing the shape it always did. The interpreter unwraps it,
    /// which is how a failure inside a nested block names its own line.
    Located {
        line: u32,
        inner: Box<Command>,
    },

    // Live Debugging
    DebugAttach(DebugSpec),

    // Heap Feng Shui
    HeapGroom(HeapGroomSpec),

    // Gadget Finding
    FindOneGadget {
        libc_path: String,
    },
    FindMagicGadget {
        pattern: String,
        constraints: Vec<String>,
    },

    // Kernel Exploitation
    KernelExploit(KernelExploitSpec),

    // Smart Contract Security
    AuditSolidity(SolidityAuditSpec),
    FlashloanAttack(FlashloanSpec),

    // Distributed Exploitation
    DistributeExploit(DistributeSpec),

    // Time-Travel Debugging
    TimeTravelDebug(TimeTravelSpec),

    // ASLR Bypass
    BypassASLR(ASLRBypassSpec),

    // Binary Diffing
    BinaryDiff(BinaryDiffSpec),

    // WebAssembly Analysis
    AnalyzeWasm(WasmAnalysisSpec),

    // Container Escape
    ContainerEscape(ContainerEscapeSpec),

    // Cloud Exploitation
    CloudExploit(CloudExploitSpec),

    // Cross-Architecture Translation
    TranslateShellcode(TranslationSpec),

    // Decompilation
    Decompile(DecompileSpec),

    // Auto-Patching
    AutoPatch(AutoPatchSpec),

    // Differential Fuzzing
    DiffFuzz(DiffFuzzSpec),

    // Taint Analysis
    TaintAnalysis(TaintAnalysisSpec),

    // Automated ROP Chain Generation
    AutoROP(AutoROPSpec),

    // Modern Heap Exploitation
    HeapExploit(HeapExploitSpec),

    // CVE Scanner & Impact Assessment
    CVEScan(CVEScanSpec),

    // Binary Similarity Analysis
    BinarySimilarity(BinarySimilaritySpec),

    // Exploit Chaining & Multi-Stage Attacks
    ChainConnect {
        host: String,
        port: u16,
        timeout: Option<u64>,
    },
    ChainSend {
        data: Expr,
    },
    ChainReceive {
        size: usize,
    },
    ChainReceiveUntil {
        delimiter: String,
        max_size: usize,
    },
    ChainExploitLeak {
        stage_name: String,
        payload: Expr,
        offset: usize,
        size: usize,
    },
    ChainCalculateBase {
        leaked_addr: Expr,
        offset: u64,
        name: String,
    },
    ChainBruteforceASLR {
        attempts: usize,
        payload: Expr,
        offset: usize,
    },
    ChainInteractive,
    ChainSaveState {
        path: String,
    },
    ChainLoadState {
        path: String,
    },
    ChainPrintSummary,

    // Runtime Safety & Resource Management
    SetTimeout {
        milliseconds: u64,
    },
    SetMemoryLimit {
        megabytes: usize,
    },
    SetRecursionLimit {
        max_depth: usize,
    },
    EnableStrictMode,
    DisableStrictMode,
    GetSafetyStats,
    ResetSafety,

    // Differentiation Features
    ParallelExploit {
        targets: Vec<String>,
        payload: Expr,
    },
    GenerateExploitAI {
        binary: String,
        vuln_type: String,
        arch: String,
    },

    // Meta-Programming Primitives
    GetAST {
        script: Option<String>,
    },
    PatchFunction {
        target: String,
        replacement: String,
    },
    GenerateStrategy {
        goal: String,
        constraints: Vec<String>,
    },
    GetScriptMetadata,
    ModifyAST {
        transformations: Vec<String>,
    },

    // Reactive Memory Bindings
    BindMemory {
        name: String,
        address: Expr,
        mem_type: String,
    },
    UnbindMemory {
        name: String,
    },
    WatchMemory {
        address: Expr,
        size: usize,
        callback: String,
    },

    // Event-Driven Constructs: `on <event>(<args>) -> { ... }`.
    //
    // `receiver` is `Some("session")` for `on session.memory_write(...)`;
    // a bare `on memory_write(...)` leaves it `None`. `args` holds the event
    // arguments (a session handle, an address, a register name, ...) as written.
    OnEvent {
        receiver: Option<String>,
        event_type: String,
        args: Vec<Expr>,
        body: Vec<Command>,
    },
    WatchRegister {
        register: String,
        range: Option<(Expr, Expr)>,
        body: Vec<Command>,
    },
    OnMemoryChange {
        address: Expr,
        body: Vec<Command>,
    },

    // Probabilistic Execution
    TryAll {
        strategies: Vec<Vec<Command>>,
        timeout: Option<u64>,
    },
    /// `race { name: { ... } ... } winner { ... }`: run each named strategy,
    /// the first successful one wins, then run the `winner` body with
    /// `winner.name` bound to the winning strategy's name.
    Race {
        strategies: Vec<(String, Vec<Command>)>,
        winner: Vec<Command>,
    },
    Tunable {
        name: String,
        initial: Expr,
        range: (Expr, Expr),
    },
    OptimizeTunable {
        name: String,
        direction: String,
    },

    // Script Continuity
    CheckpointScript {
        name: String,
    },
    ResumeFromCheckpoint {
        name: String,
    },
    ForkStrategy {
        name: String,
    },
    MergeStrategy {
        source: String,
        target: String,
    },

    // Synthesis-in-the-Loop
    InlineSuggest {
        context: String,
    },
    QuerySynthesis {
        question: String,
    },
    ImplementChoice {
        choice_number: usize,
    },

    // Symbiotic Execution
    Symlink {
        var_name: String,
        target_expr: String,
        link_type: String,
    },
    UnsymlinkVariable {
        var_name: String,
    },
    SyncSymlinks,

    // Goal-Oriented Planning
    Achieve {
        goal: String,
        address: Option<Expr>,
        value: Option<Expr>,
        constraints: Vec<String>,
        primitives: Vec<String>,
    },

    // Strategy Definition
    DefineStrategy {
        name: String,
        parameters: Vec<(String, Expr, Expr, Expr)>,
        implementation: Vec<Command>,
    },
    ExecuteStrategy {
        name: String,
    },

    // Speculative Execution
    Speculate {
        commands: Vec<Command>,
    },
    PrecomputeFutures {
        branches: Vec<(String, Vec<Command>)>,
    },

    // Fractal Primitives
    AssemblePrimitives {
        primitives: Vec<AssemblePrimitive>,
    },

    // Vulnerability Forecasting
    AnalyzeTarget {
        binary_path: String,
    },

    // Defense Simulation
    DefenseSimulator {
        profile_name: String,
        exploit_commands: Vec<Command>,
        iterations: usize,
    },
}

impl Command {
    /// The command itself, without its line wrapper.
    ///
    /// A parse that asks for locations wraps every statement; every other
    /// parse does not.
    pub fn unlocated(&self) -> &Command {
        match self {
            Command::Located { inner, .. } => inner.unlocated(),
            other => other,
        }
    }

    /// The line this command starts on, when the parse recorded one.
    pub fn line_of(&self) -> Option<u32> {
        match self {
            Command::Located { line, .. } => Some(*line),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AssemblePrimitive {
    pub primitive_type: String,
    pub address: Option<Expr>,
    pub value: Option<Expr>,
}

// Expression System 

#[derive(Debug, Clone)]
pub enum Expr {
    Literal(Literal),
    Ident(String),
    Return(Box<Expr>),
    BinaryOp {
        op: String,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    ComparisonOp {
        op: String,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    BitwiseOp {
        op: String,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    List(Vec<Expr>),
    Map(HashMap<String, Expr>),
    Set(Vec<Expr>),
    Bytes(Vec<u8>),
    Lambda {
        arg: String,
        body: Box<Expr>,
    },
    InterpolatedString(Vec<Expr>),
    MethodChain {
        base: Box<Expr>,
        calls: Vec<String>,
    },
    ListComprehension {
        expr: Box<Expr>,
        var: String,
        iterable: Box<Expr>,
    },
    /// `parallel for x in list { ... }` in expression position: evaluate the
    /// body per item and return the list of the body's final values.
    ParallelFor {
        var: String,
        iterable: Box<Expr>,
        body: Vec<Command>,
    },
    Variant(String, Option<Box<Expr>>),
    Env(String),
    RegexMatch {
        regex: String,
        haystack: Box<Expr>,
    },
    Await(Box<Expr>),
    Call {
        name: String,
        args: Vec<(Option<String>, Expr)>,
    },
    /// A method call on a non-identifier receiver, with its arguments.
    ///
    /// `MethodChain` carries names only, which is enough for field access and
    /// for zero-argument methods such as `.trim()`. A call that passes
    /// arguments needs them kept, so `rop.solve(goal)` parses as a
    /// `MethodCall` rather than losing the operand list.
    MethodCall {
        base: Box<Expr>,
        method: String,
        args: Vec<(Option<String>, Expr)>,
    },
    MacroCall {
        name: String,
        args: Vec<Expr>,
    },
    Index {
        base: Box<Expr>,
        index: Box<Expr>,
    },
    Slice {
        base: Box<Expr>,
        start: Box<Expr>,
        end: Box<Expr>,
    },
    Pack {
        size: u8,
        value: Box<Expr>,
    },
    Unpack {
        size: u8,
        data: Box<Expr>,
    },
    Spread(Box<Expr>),
    Pipe {
        stages: Vec<Expr>,
    },
}

// Primitive Literals 

#[derive(Debug, Clone)]
pub enum Literal {
    Number(i64),
    String(String),
    Boolean(bool),
    Null,
    ByteArray(String),
    /// A literal the parser could not represent, with the reason.
    ///
    /// A 64-bit value that does not fit is not silently turned into zero: it
    /// arrives here and evaluation reports it, so a wrong payload cannot come
    /// from a literal that was quietly dropped.
    Invalid(String),
}

// Subsystems 

#[derive(Debug, Clone)]
pub enum HashTarget {
    File(String),
    StringLiteral(String),
}

#[derive(Debug, Clone)]
pub struct ShellcodeSpec {
    pub os: String,
    pub payload_type: String,
    pub lhost: Option<String>,
    pub lport: Option<u16>,
}

#[derive(Debug, Clone)]
pub enum RECommand {
    AnalyzePE(String),
    Disassemble(String),
    ScanStrings(String),
    BinaryDiff { file1: String, file2: String },
    ImportHash { file: String },
    YaraMatch { file: String, rule: String },
    EntropyScan { file: String },
    ImphashReal { file: String },
    DLLInjectTrace { binary: String },
    GhidraBridgeTrace { project: String },
    DetectHollowing { binary: String },
    DetectVM { binary: String },
    PatternScan { binary: String, pattern: String },
    DisassembleDotNet { assembly: String },
    BridgeIDA { script: String, binary: String },
}

#[derive(Debug, Clone)]
pub enum OffensiveCommand {
    AssembleSyscall { code: String, os: String },
    ResolveROP { binary: String },
    ResolveELFROP { binary: String },
    AssembleInlineSyscall { code: String },
    BuildShellcode { asm: String, os: String },
    BuildFormatStringExploit { format: String },
    ProcessHollowing { target: String, payload: String },
    DLLInject { dll: String, target: String },
    TemplateRansomware { logic: String },
    DropEXE { path: String },
    ParsePE { path: String },
    DisassembleDotNet { assembly: String },
    BridgeIDA { script: String, binary: String },
    BridgeGhidra { script: String, binary: String },
    UAFExploit { binary: String },
}

#[derive(Debug, Clone)]
pub enum BlockchainCommand {
    ParseABI {
        json: String,
    },
    EthCall {
        node: String,
        data: String,
    },
    EVMDisassemble {
        bytecode: String,
    },
    FetchContract {
        address: String,
        api_key: String,
    },
    ScanReentrancy {
        contract: String,
    },
    DetectDelegatecall {
        contract: String,
    },
    CheckOracleIntegrity {
        oracle: String,
    },
    ParseSolidity {
        code: String,
    },
    SourcifyContract {
        address: String,
    },
    ParseEvents {
        logs: String,
    },
    TraceTx {
        tx_hash: String,
    },
    SimulateWalletDrain {
        target: String,
        token: String,
        amount: u64,
    },
    DetectMEV {
        logs: String,
    },
    ScrapeEtherscan {
        address: String,
    },
    DecodeTxInput {
        input: String,
    },
    FuzzEVM {
        bytecode: String,
        cycles: u32,
    },
}

#[derive(Debug, Clone)]
pub enum CryptoCommand {
    GenerateECCKeypair {
        curve: String,
    },
    ECDSASign {
        message: String,
        priv_key: String,
        curve: String,
    },
    AESGCMEncrypt {
        data: String,
        key: String,
        nonce: String,
    },
}

#[derive(Debug, Clone)]
pub enum ToolchainCommand {
    Build { target: String, file: String },
    InstallStdlib,
    RunSandbox { script: String },
    TranspileRust { file: String },
    VisualizeAST { file: String },
    RecordSession { file: String },
    RunTests { file: String },
    FormatCode { file: String },
    GenerateDocs { file: String },
}

#[derive(Debug, Clone)]
pub enum CTFCommand {
    NewSession {
        name: String,
    },
    AddChallenge {
        id: String,
        name: String,
        category: String,
        points: u32,
    },
    SetConnection {
        challenge_id: String,
        host: String,
        port: u16,
        protocol: String,
    },
    AddNote {
        challenge_id: String,
        note: String,
    },
    SetStatus {
        challenge_id: String,
        status: String,
    },
    SubmitFlag {
        challenge_id: String,
        flag: String,
    },
    SaveSession {
        path: String,
    },
    LoadSession {
        path: String,
    },
    ShowStats,
    ListChallenges,
}

// Advanced Feature Specs 

#[derive(Debug, Clone)]
pub struct SymbolicSpec {
    pub var_name: String,
    pub var_type: String,
    pub size: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct AutoExploitSpec {
    pub binary: String,
    pub target_type: String,
    pub constraints: Vec<String>,
    pub objective: String,
}

#[derive(Debug, Clone)]
pub struct DebugSpec {
    pub binary: String,
    pub breakpoints: Vec<DebugBreakpoint>,
    pub watches: Vec<DebugWatch>,
    pub on_break: Vec<Command>,
}

#[derive(Debug, Clone)]
pub struct DebugBreakpoint {
    pub location: BreakLocation,
    pub condition: Option<Expr>,
}

#[derive(Debug, Clone)]
pub enum BreakLocation {
    Address(u64),
    Function(String),
    Condition(Expr),
}

#[derive(Debug, Clone)]
pub struct DebugWatch {
    pub address: Expr,
    pub size: usize,
}

#[derive(Debug, Clone)]
pub struct FuzzProtocolSpec {
    pub protocol: String,
    pub grammar: HashMap<String, Vec<String>>,
    pub coverage_guided: bool,
    pub max_iterations: u64,
    pub crash_triage: bool,
}

#[derive(Debug, Clone)]
pub struct HeapGroomSpec {
    pub target_addr: u64,
    pub spray_size: Option<usize>,
    pub spray_count: Option<u32>,
    pub free_indices: Vec<usize>,
    pub allocate_size: Option<usize>,
    pub allocate_data: Option<Expr>,
}

#[derive(Debug, Clone)]
pub struct KernelExploitSpec {
    pub auto_detect: bool,
    pub target_cve: Option<String>,
    pub bypass_kaslr: bool,
    pub bypass_smep: bool,
    pub bypass_smap: bool,
    pub disable_selinux: bool,
    pub container_escape: bool,
}

#[derive(Debug, Clone)]
pub struct SolidityAuditSpec {
    pub contract_path: String,
    pub detect: Vec<String>,
    pub auto_exploit: bool,
}

#[derive(Debug, Clone)]
pub struct FlashloanSpec {
    pub borrow_amount: u64,
    pub token: String,
    pub attack_target: String,
    pub attack_method: String,
}

#[derive(Debug, Clone)]
pub struct DistributeSpec {
    pub target_range: String,
    pub threads: u32,
    pub exploit_type: String,
    pub callback: Option<Vec<Command>>,
}

#[derive(Debug, Clone)]
pub struct TimeTravelSpec {
    pub binary: String,
    pub record_replay: String,
    pub actions: Vec<TimeTravelAction>,
}

#[derive(Debug, Clone)]
pub enum TimeTravelAction {
    ReverseContinue,
    StepBack(u32),
    FindCorruptionSource,
}

#[derive(Debug, Clone)]
pub struct ASLRBypassSpec {
    pub binary: String,
    pub method: String,
    pub leak_gadgets: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct BinaryDiffSpec {
    pub file1: String,
    pub file2: String,
    pub find_patches: bool,
    pub identify_ndays: bool,
}

#[derive(Debug, Clone)]
pub struct WasmAnalysisSpec {
    pub wasm_path: String,
    pub decompile: bool,
    pub find_vulns: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ContainerEscapeSpec {
    pub method: Vec<String>,
    pub pivot_target: String,
}

#[derive(Debug, Clone)]
pub struct CloudExploitSpec {
    pub provider: String,
    pub ssrf_target: Option<String>,
    pub extract_creds: bool,
    pub escalate_role: bool,
}

#[derive(Debug, Clone)]
pub struct TranslationSpec {
    pub shellcode: Vec<u8>,
    pub from_arch: String,
    pub to_arch: String,
    pub optimize: bool,
}

#[derive(Debug, Clone)]
pub struct DecompileSpec {
    pub target: DecompileTarget,
    pub output_lang: String,
    pub annotate: bool,
}

#[derive(Debug, Clone)]
pub enum DecompileTarget {
    Address(u64),
    Function(String),
    Binary(String),
}

#[derive(Debug, Clone)]
pub struct AutoPatchSpec {
    pub file: String,
    pub function: Option<String>,
    pub fix_type: String,
    pub verify_method: String,
}

#[derive(Debug, Clone)]
pub struct DiffFuzzSpec {
    pub target_old: String,
    pub target_new: String,
    pub corpus: String,
    pub iterations: Option<u64>,
    pub timeout_ms: Option<u64>,
    pub detect_modes: Vec<String>,
    pub auto_exploit: bool,
}

#[derive(Debug, Clone)]
pub struct TaintAnalysisSpec {
    pub binary: String,
    pub source: String,
    pub track_to: Vec<String>,
    pub alert_on: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AutoROPSpec {
    pub binary: String,
    pub goal: String,
    pub libc_path: Option<String>,
    pub libc_base: Option<u64>,
    pub constraints: Vec<String>,
    pub prefer: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct HeapExploitSpec {
    pub binary: String,
    pub glibc_version: String,
    pub technique: String,
    pub bypass: Option<String>,
    pub target: String,
    pub overwrite_with: String,
    pub heap_base: Option<u64>,
    pub libc_base: Option<u64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CVEScanSpec {
    pub target: String,
    pub cve_list: Vec<String>,
    pub suggest_exploit: bool,
    pub generate_poc: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BinarySimilaritySpec {
    pub reference: String,
    pub search_in: Vec<String>,
    pub threshold: f64,
    pub output: String,
}
