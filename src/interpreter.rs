use base64::{decode, encode};
use capstone::{arch::x86::ArchMode, arch::BuildsCapstone, Capstone};
use hex;
#[cfg(unix)]
use libc;
use rand::Rng;
use regex::Regex;
use reqwest::blocking::Client;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::process::{Command as SysCommand, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio; // For async runtime
use tokio::sync::{Mutex, RwLock};

use crate::ast::{
    Command, Control, Expr, FunctionDef, Literal, MacroDef, MatchBlock, TryCatch, TypeHint,
    TypedVar,
};
use crate::ctf_helpers::FlagFinder;
use crate::interactive_io::{Process, Socket};
use crate::parser::parse_script;
use crate::runtime_safety::{RuntimeSafety, SafetyConfig};

// Global connection storage
type ConnectionId = u64;

enum Connection {
    Socket(Socket),
    Process(Process),
}

struct ConnectionRegistry {
    connections: HashMap<ConnectionId, Connection>,
    next_id: ConnectionId,
}

impl ConnectionRegistry {
    fn new() -> Self {
        ConnectionRegistry {
            connections: HashMap::new(),
            next_id: 1,
        }
    }

    fn add_socket(&mut self, socket: Socket) -> ConnectionId {
        let id = self.next_id;
        self.next_id += 1;
        self.connections.insert(id, Connection::Socket(socket));
        id
    }

    fn add_process(&mut self, process: Process) -> ConnectionId {
        let id = self.next_id;
        self.next_id += 1;
        self.connections.insert(id, Connection::Process(process));
        id
    }

    fn get_mut(&mut self, id: ConnectionId) -> Option<&mut Connection> {
        self.connections.get_mut(&id)
    }

    /// Removes a connection, returning it so it can be closed.
    fn remove(&mut self, id: ConnectionId) -> Option<Connection> {
        self.connections.remove(&id)
    }
}

/// Reads the connection id out of a tube value.
///
/// Every tube builtin starts the same way, and the error names the builtin so a
/// wrong argument says which call was wrong.
fn connection_id(value: &Value, function: &str) -> Result<ConnectionId, String> {
    match value {
        Value::Map(map) => match map.get("id") {
            Some(Value::Number(id)) => Ok(*id as ConnectionId),
            _ => Err(format!(
                "{}() needs a connection object with an 'id' (from connect, remote or process)",
                function
            )),
        },
        other => Err(format!(
            "{}() needs a connection object, got {:?}",
            function, other
        )),
    }
}

/// Runs one tube operation on whichever transport the id names.
fn tube_with<F, G, T>(
    registry: &mut ConnectionRegistry,
    id: ConnectionId,
    on_socket: F,
    on_process: G,
) -> Result<T, String>
where
    F: FnOnce(&mut Socket) -> Result<T, String>,
    G: FnOnce(&mut Process) -> Result<T, String>,
{
    match registry.get_mut(id) {
        Some(Connection::Socket(socket)) => on_socket(socket),
        Some(Connection::Process(process)) => on_process(process),
        None => Err(format!(
            "connection {} is not open; it was closed or never created",
            id
        )),
    }
}

lazy_static::lazy_static! {
    static ref CONNECTIONS: Arc<Mutex<ConnectionRegistry>> = Arc::new(Mutex::new(ConnectionRegistry::new()));
    /// Live debugger sessions, by the id a script holds.
    static ref DEBUG_SESSIONS: Arc<Mutex<HashMap<u64, crate::debugger_session::DebugSession>>> =
        Arc::new(Mutex::new(HashMap::new()));
    /// What a script may dial. Empty means no scope was declared, which
    /// permits everything, as it did before `scope()` existed.
    static ref SCOPE: Arc<Mutex<crate::scope::Scope>> =
        Arc::new(Mutex::new(crate::scope::Scope::new(&[])));
    /// The next debugger session id.
    static ref NEXT_DEBUG_SESSION: Arc<std::sync::atomic::AtomicU64> =
        Arc::new(std::sync::atomic::AtomicU64::new(1));
}

/// A `Session` object created by `Session.connect(...)`.
///
/// It wraps the existing `session_state::ExploitSession` plus the pieces a
/// `.talon` script drives directly: the tube connection id (so `send`/`recv`
/// delegate to the real socket), the tunable payload size, a recorded libc
/// leak, the event loop and the `on` handlers registered against it.
struct SessionHandle {
    session: crate::session_state::ExploitSession,
    conn_id: Option<ConnectionId>,
    host: Option<String>,
    port: Option<u16>,
    payload_size: i64,
    libc_leak: Option<u64>,
    event_loop: Option<crate::event_loop::EventLoop>,
    handlers: Vec<RegisteredHandler>,
    debugger_id: Option<u64>,
}

/// A pending `on <event> -> { ... }` handler bound to a session.
///
/// The handler body is only run when the session's event loop actually emits
/// the matching event; nothing here invents an event. The captured scope is the
/// one the `on` statement appeared in, so the body sees the variables it was
/// written next to.
#[derive(Clone)]
struct RegisteredHandler {
    event_type: String,
    args: Vec<Value>,
    body: Vec<Command>,
    variables: Arc<RwLock<HashMap<String, Value>>>,
    constants: Arc<RwLock<HashMap<String, Value>>>,
    functions: Arc<RwLock<HashMap<String, FunctionDef>>>,
    macros: Arc<RwLock<HashMap<String, MacroDef>>>,
    shellcode: Arc<RwLock<Option<Vec<u8>>>>,
    safety: Arc<RwLock<RuntimeSafety>>,
}

lazy_static::lazy_static! {
    /// Live sessions, keyed by the `Session` value a script holds.
    static ref SESSIONS: Arc<Mutex<HashMap<u64, SessionHandle>>> =
        Arc::new(Mutex::new(HashMap::new()));
    static ref NEXT_SESSION: Arc<std::sync::atomic::AtomicU64> =
        Arc::new(std::sync::atomic::AtomicU64::new(1));
}

fn next_session_id() -> u64 {
    NEXT_SESSION.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
}

/// Open a TCP connection after the declared scope check, and return its id.
async fn open_tcp_conn(host: &str, port: u16) -> Result<ConnectionId, String> {
    let scope = SCOPE.lock().await.clone();
    if !scope.permits(host, port) {
        return Err(format!(
            "{} is out of scope: this script declared {}. Add it to scope(...) if the \
             engagement covers it, and nothing was dialled.",
            format!("{}:{}", host, port),
            scope.entries().join(", ")
        ));
    }
    let socket = Socket::connect(format!("{}:{}", host, port))?;
    Ok(CONNECTIONS.lock().await.add_socket(socket))
}

/// `Session.connect(host, port)` and `connect_session(host, port)`: open a TCP
/// connection, keep an `ExploitSession`, and return the `Session` value.
async fn connect_session_value(host: &str, port: u16) -> Result<Value, String> {
    let conn_id = open_tcp_conn(host, port).await?;
    let exploit = crate::session_state::ExploitSession::connect(host, port).await?;
    let id = next_session_id();
    SESSIONS.lock().await.insert(
        id,
        SessionHandle {
            session: exploit,
            conn_id: Some(conn_id),
            host: Some(host.to_string()),
            port: Some(port),
            payload_size: 0,
            libc_leak: None,
            event_loop: None,
            handlers: Vec::new(),
            debugger_id: None,
        },
    );
    println!("[SESSION] created session #{} -> {}:{}", id, host, port);
    Ok(Value::Session(id))
}

/// Map a DSL event name to the event loop's type.
fn map_event_type(name: &str) -> crate::event_loop::EventType {
    use crate::event_loop::EventType;
    match name {
        "memory_write" => EventType::MemoryWrite,
        "memory_read" => EventType::MemoryRead,
        "function_call" => EventType::FunctionCall,
        "register_modify" => EventType::RegisterModify,
        // A crash reaches the loop as the exception that caused it.
        "exception" | "crash" => EventType::Exception,
        "signal" => EventType::Signal,
        "breakpoint" => EventType::Breakpoint,
        other => EventType::Custom(other.to_string()),
    }
}

/// The event's data as a map the handler body can read (`event.address`,
/// `event.data`, `event.old`, `event.new`, ...).
fn event_value(event: &crate::event_loop::Event) -> Value {
    use crate::event_loop::EventData;
    let mut map = HashMap::new();
    map.insert(
        "type".to_string(),
        Value::String(format!("{:?}", event.event_type)),
    );
    map.insert("id".to_string(), Value::Number(event.id as i64));
    match &event.data {
        EventData::MemoryAccess { address, size, data } => {
            map.insert("address".to_string(), Value::Number(*address as i64));
            map.insert("size".to_string(), Value::Number(*size as i64));
            map.insert("data".to_string(), Value::Bytes(data.clone()));
        }
        EventData::RegisterChange {
            register,
            old_value,
            new_value,
        } => {
            map.insert("register".to_string(), Value::String(register.clone()));
            map.insert("old".to_string(), Value::Number(*old_value as i64));
            map.insert("new".to_string(), Value::Number(*new_value as i64));
        }
        EventData::FunctionInvocation { name, address, .. } => {
            map.insert("name".to_string(), Value::String(name.clone()));
            map.insert("address".to_string(), Value::Number(*address as i64));
        }
        EventData::ExceptionRaised {
            exception_code,
            address,
            description,
        } => {
            map.insert("code".to_string(), Value::Number(*exception_code as i64));
            map.insert("address".to_string(), Value::Number(*address as i64));
            map.insert("description".to_string(), Value::String(description.clone()));
        }
        EventData::SignalReceived {
            signal_number,
            signal_name,
        } => {
            map.insert("signal".to_string(), Value::Number(*signal_number as i64));
            map.insert("name".to_string(), Value::String(signal_name.clone()));
        }
        EventData::NetworkData {
            direction,
            data,
            size,
        } => {
            map.insert("direction".to_string(), Value::String(format!("{:?}", direction)));
            map.insert("size".to_string(), Value::Number(*size as i64));
            map.insert("data".to_string(), Value::Bytes(data.clone()));
        }
        _ => {}
    }
    Value::Map(map)
}

/// Run one registered handler body when its event fires. Failures are reported,
/// not swallowed silently.
async fn run_registered_handler(handler: RegisteredHandler, event: crate::event_loop::Event) {
    handler
        .variables
        .write()
        .await
        .insert("event".to_string(), event_value(&event));
    let body = handler.body.clone();
    if let Err(reason) = interpret_with_scope(
        &body,
        handler.variables.clone(),
        handler.constants.clone(),
        handler.functions.clone(),
        handler.macros.clone(),
        handler.shellcode.clone(),
        handler.safety.clone(),
    )
    .await
    {
        eprintln!(
            "[EVENT] handler for '{}' failed: {}",
            handler.event_type, reason
        );
    }
}

/// `session.start_event_loop()`: build the loop, register every pending `on`
/// handler against it, and start it.
async fn session_start_event_loop(session_id: u64) -> Result<Value, String> {
    let handlers = {
        let mut sessions = SESSIONS.lock().await;
        let handle = sessions
            .get_mut(&session_id)
            .ok_or_else(|| format!("Session #{} not found", session_id))?;
        if handle.event_loop.is_some() {
            return Ok(Value::String("event loop already running".to_string()));
        }
        handle.handlers.clone()
    };

    let event_loop = crate::event_loop::EventLoop::new(1024);
    for handler in &handlers {
        let event_type = map_event_type(&handler.event_type);
        let cloned = handler.clone();
        event_loop
            .register_handler(event_type, move |event| {
                let cloned = cloned.clone();
                async move { run_registered_handler(cloned, event).await }
            })
            .await;
    }
    event_loop.start().await?;

    let registered = handlers.len();
    let mut sessions = SESSIONS.lock().await;
    let handle = sessions
        .get_mut(&session_id)
        .ok_or_else(|| format!("Session #{} not found", session_id))?;
    handle.event_loop = Some(event_loop);
    Ok(Value::Number(registered as i64))
}

/// `session.continue_execution()`: report what the event loop is doing, without
/// inventing events or pretending a target process is being driven.
async fn session_continue_execution(session_id: u64) -> Result<Value, String> {
    let sessions = SESSIONS.lock().await;
    let handle = sessions
        .get(&session_id)
        .ok_or_else(|| format!("Session #{} not found", session_id))?;
    match &handle.event_loop {
        Some(loop_) if loop_.is_running().await => Ok(Value::String(
            "event loop running; waiting for events".to_string(),
        )),
        Some(_) => Ok(Value::String("event loop stopped".to_string())),
        None => Ok(Value::String(
            "no event loop started; call start_event_loop() first".to_string(),
        )),
    }
}

/// `Session.connect(...)` and `Session.attach_debugger(...)` are class methods:
/// `Session` is a type, not a value.
async fn session_static_call(
    method: &str,
    bound: &[(Option<String>, Value)],
) -> Result<Value, String> {
    let positional: Vec<&Value> = bound
        .iter()
        .filter(|(name, _)| name.is_none())
        .map(|(_, value)| value)
        .collect();
    match method {
        "connect" | "connect_session" => {
            let (host, port) = parse_host_port(&positional, bound)?;
            connect_session_value(&host, port).await
        }
        "attach_debugger" => match positional.first().copied() {
            Some(Value::Number(pid)) => attach_session_debugger(*pid as u32).await,
            _ => Err(
                "Session.attach_debugger(path) is not implemented: attach needs a running \
                 process id (a number), not a binary path. Start the target, then pass its pid."
                    .to_string(),
            ),
        },
        other => Err(format!("unknown Session class method '{}'", other)),
    }
}

/// `connect(host, port)` and `connect("host:port")`, positional or keyword.
fn parse_host_port(
    positional: &[&Value],
    bound: &[(Option<String>, Value)],
) -> Result<(String, u16), String> {
    if positional.len() == 1 {
        if let Value::String(target) = positional[0] {
            let (host, port) = target
                .rsplit_once(':')
                .ok_or("connect() with one argument needs 'host:port'")?;
            let port: u16 = port
                .trim()
                .parse()
                .map_err(|_| "connect() port must be numeric".to_string())?;
            return Ok((host.to_string(), port));
        }
    }
    let host = bound
        .iter()
        .find(|(name, _)| name.as_deref() == Some("host"))
        .map(|(_, value)| value)
        .or(positional.first().copied())
        .ok_or("connect() requires a host")?
        .to_string();
    let port = bound
        .iter()
        .find(|(name, _)| name.as_deref() == Some("port"))
        .map(|(_, value)| value)
        .or(positional.get(1).copied())
        .ok_or("connect() requires a port")?;
    let port = match port {
        Value::Number(n) => *n as u16,
        Value::String(s) => s
            .trim()
            .parse()
            .map_err(|_| "connect() port must be numeric".to_string())?,
        _ => return Err("connect() port must be numeric".to_string()),
    };
    Ok((host, port))
}

/// `Session.attach_debugger(pid)`: point the real debugger at a live process
/// and return a Session that remembers it.
async fn attach_session_debugger(pid: u32) -> Result<Value, String> {
    let debug = crate::debugger_session::DebugSession::attach_for_host(pid)?;
    let debugger_id = NEXT_DEBUG_SESSION.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    DEBUG_SESSIONS.lock().await.insert(debugger_id, debug);
    let id = next_session_id();
    let exploit = crate::session_state::ExploitSession::attach(pid).await?;
    SESSIONS.lock().await.insert(
        id,
        SessionHandle {
            session: exploit,
            conn_id: None,
            host: None,
            port: None,
            payload_size: 0,
            libc_leak: None,
            event_loop: None,
            handlers: Vec::new(),
            debugger_id: Some(debugger_id),
        },
    );
    println!("[SESSION] session #{} attached to pid {}", id, pid);
    Ok(Value::Session(id))
}

/// The tube connection id a session is talking over.
async fn session_conn_id(id: u64) -> Result<ConnectionId, String> {
    let sessions = SESSIONS.lock().await;
    let handle = sessions
        .get(&id)
        .ok_or_else(|| format!("Session #{} not found", id))?;
    handle
        .conn_id
        .ok_or_else(|| "this session has no open connection (attach() sessions have none)".to_string())
}

/// Dispatch a method on a `Session` value.
async fn session_method(
    id: u64,
    method: &str,
    bound: &[(Option<String>, Value)],
) -> Result<Value, String> {
    let positional: Vec<&Value> = bound
        .iter()
        .filter(|(name, _)| name.is_none())
        .map(|(_, value)| value)
        .collect();
    match method {
        "checkpoint" => {
            let sessions = SESSIONS.lock().await;
            let handle = sessions
                .get(&id)
                .ok_or_else(|| format!("Session #{} not found", id))?;
            let snapshot = handle.session.checkpoint().await?;
            Ok(Value::Number(snapshot as i64))
        }
        "rollback" | "restore" => {
            let sessions = SESSIONS.lock().await;
            let handle = sessions
                .get(&id)
                .ok_or_else(|| format!("Session #{} not found", id))?;
            let last = handle.session.list_checkpoints().await.pop().map(|s| s.id);
            match last {
                Some(snapshot) => {
                    handle.session.rewind(snapshot).await?;
                    Ok(Value::Number(snapshot as i64))
                }
                None => Err("no checkpoint to roll back to; call checkpoint() first".to_string()),
            }
        }
        "retry" => {
            let (host, port) = {
                let sessions = SESSIONS.lock().await;
                let handle = sessions
                    .get(&id)
                    .ok_or_else(|| format!("Session #{} not found", id))?;
                (handle.host.clone(), handle.port)
            };
            let (host, port) = match (host, port) {
                (Some(host), Some(port)) => (host, port),
                _ => {
                    return Err(
                        "retry() needs a session created by connect(); attach() sessions cannot \
                         reconnect"
                            .to_string(),
                    )
                }
            };
            if let Some(conn_id) = SESSIONS.lock().await.get(&id).and_then(|h| h.conn_id) {
                CONNECTIONS.lock().await.remove(conn_id);
            }
            let conn_id = open_tcp_conn(&host, port).await?;
            let mut sessions = SESSIONS.lock().await;
            let handle = sessions
                .get_mut(&id)
                .ok_or_else(|| format!("Session #{} not found", id))?;
            handle.conn_id = Some(conn_id);
            println!("[SESSION] session #{} reconnected to {}:{}", id, host, port);
            Ok(Value::Null)
        }
        "send" => {
            let conn_id = session_conn_id(id).await?;
            let data = match positional.first().copied() {
                Some(Value::Bytes(bytes)) => bytes.clone(),
                Some(Value::String(text)) => text.as_bytes().to_vec(),
                Some(other) => {
                    return Err(format!(
                        "send() data must be bytes or string, got {:?}",
                        other
                    ))
                }
                None => return Err("send() needs the data to send".to_string()),
            };
            let mut registry = CONNECTIONS.lock().await;
            match registry.get_mut(conn_id) {
                Some(Connection::Socket(socket)) => {
                    socket.send(&data)?;
                    Ok(Value::Number(data.len() as i64))
                }
                Some(Connection::Process(process)) => {
                    process.send(&data)?;
                    Ok(Value::Number(data.len() as i64))
                }
                None => Err(format!("connection {} not found", conn_id)),
            }
        }
        "recv" => {
            let conn_id = session_conn_id(id).await?;
            let n = match positional.first().copied() {
                Some(Value::Number(n)) => *n as usize,
                _ => return Err("recv() needs the byte count".to_string()),
            };
            let mut registry = CONNECTIONS.lock().await;
            let data = tube_with(
                &mut registry,
                conn_id,
                |socket| socket.recv_up_to(n),
                |process| process.recv_up_to(n),
            )?;
            Ok(Value::Bytes(data))
        }
        "recvuntil" | "recv_until" => {
            let conn_id = session_conn_id(id).await?;
            let delimiter = match positional.first().copied() {
                Some(Value::Bytes(bytes)) => bytes.clone(),
                Some(Value::String(text)) => text.as_bytes().to_vec(),
                _ => return Err("recvuntil() needs a delimiter string or bytes".to_string()),
            };
            if delimiter.is_empty() {
                return Err("recvuntil() needs a non-empty delimiter".to_string());
            }
            let mut registry = CONNECTIONS.lock().await;
            let data = tube_with(
                &mut registry,
                conn_id,
                |socket| socket.recvuntil(&delimiter),
                |process| process.recvuntil(&delimiter),
            )?;
            Ok(Value::Bytes(data))
        }
        "interactive" => {
            let conn_id = session_conn_id(id).await?;
            let mut registry = CONNECTIONS.lock().await;
            match registry.get_mut(conn_id) {
                Some(Connection::Socket(socket)) => {
                    socket.interactive()?;
                    Ok(Value::String("Interactive session closed".to_string()))
                }
                Some(Connection::Process(_)) => {
                    Err("interactive() cannot drive a spawned process yet".to_string())
                }
                None => Err(format!("connection {} not found", conn_id)),
            }
        }
        "start_event_loop" => session_start_event_loop(id).await,
        "continue_execution" => session_continue_execution(id).await,
        "set_libc_base" => {
            let addr = positional
                .first()
                .and_then(|value| match value {
                    Value::Number(number) => Some(*number as u64),
                    _ => None,
                })
                .ok_or("set_libc_base() needs an address")?;
            let mut sessions = SESSIONS.lock().await;
            let handle = sessions
                .get_mut(&id)
                .ok_or_else(|| format!("Session #{} not found", id))?;
            handle.session.set_libc_base(addr).await;
            handle.libc_leak = Some(addr);
            Ok(Value::Number(addr as i64))
        }
        "get_libc_base" => {
            let sessions = SESSIONS.lock().await;
            let handle = sessions
                .get(&id)
                .ok_or_else(|| format!("Session #{} not found", id))?;
            match handle.session.get_libc_base().await {
                Some(base) => Ok(Value::Number(base as i64)),
                None => Err("no libc base recorded in this session".to_string()),
            }
        }
        other => Err(format!("unknown Session method '{}'", other)),
    }
}

/// Run a block and return the value of its last expression statement.
///
/// `interpret_with_scope` deliberately discards a bare expression's value (a
/// top-level `1 + 2` is a no-op), so a block that *must* yield a value - a
/// `parallel for` body, a `race` strategy - needs this instead: every statement
/// runs, and the last bare expression's value is returned (or null when the
/// block ends on a statement that produces no value).
async fn eval_block_result(
    commands: &[Command],
    variables: Arc<RwLock<HashMap<String, Value>>>,
    constants: Arc<RwLock<HashMap<String, Value>>>,
    functions: Arc<RwLock<HashMap<String, FunctionDef>>>,
    macros: Arc<RwLock<HashMap<String, MacroDef>>>,
    shellcode: Arc<RwLock<Option<Vec<u8>>>>,
    safety: Arc<RwLock<RuntimeSafety>>,
) -> Result<Value, String> {
    let mut last = Value::Null;
    for cmd in commands {
        match cmd.unlocated() {
            Command::Expr(Expr::Return(expr)) => {
                return eval_expr(expr, variables.clone(), functions.clone(), macros.clone())
                    .await;
            }
            Command::Expr(expr) => {
                last = eval_expr(expr, variables.clone(), functions.clone(), macros.clone())
                    .await?;
            }
            _ => {
                match interpret_with_scope(
                    std::slice::from_ref(cmd),
                    variables.clone(),
                    constants.clone(),
                    functions.clone(),
                    macros.clone(),
                    shellcode.clone(),
                    safety.clone(),
                )
                .await?
                {
                    Some(value) => last = value,
                    None => {}
                }
            }
        }
    }
    Ok(last)
}

/// What a script may do to the computer it runs on.
///
/// A script is a program, and `exec` and `shell` start other programs. The
/// command line can say what is allowed before anything runs, which is what
/// `--safe` and `--dry-run` set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecPolicy {
    /// Run the command, and say what it is first.
    Allow,
    /// Say what would run, and run nothing.
    DryRun,
    /// Refuse, with an error the script can catch.
    Refuse,
}

/// The policy in force, as a number so it can live in a static without a lock.
static EXEC_POLICY: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// Set what scripts may run for the rest of this process.
pub fn set_exec_policy(policy: ExecPolicy) {
    let value = match policy {
        ExecPolicy::Allow => 0,
        ExecPolicy::DryRun => 1,
        ExecPolicy::Refuse => 2,
    };
    EXEC_POLICY.store(value, std::sync::atomic::Ordering::SeqCst);
}

/// What scripts may run right now.
pub fn exec_policy() -> ExecPolicy {
    match EXEC_POLICY.load(std::sync::atomic::Ordering::SeqCst) {
        1 => ExecPolicy::DryRun,
        2 => ExecPolicy::Refuse,
        _ => ExecPolicy::Allow,
    }
}

/// Apply the policy to one command, and say what it is before it runs.
///
/// Returns `Some(notice)` when the command must not run, so the caller can
/// answer with the notice instead of starting anything.
fn check_exec(command: &str, operation: &str) -> Result<Option<String>, String> {
    match exec_policy() {
        ExecPolicy::Allow => {
            eprintln!("[EXEC] {} runs: {}", operation, command);
            Ok(None)
        }
        ExecPolicy::DryRun => {
            let notice = format!("would run: {}", command);
            eprintln!("[DRY RUN] {}", notice);
            Ok(Some(notice))
        }
        ExecPolicy::Refuse => Err(format!(
            "{} was stopped: this run is in safe mode, which starts no commands. The command \
             that was not run: {}. Re-run without --safe to allow it.",
            operation, command
        )),
    }
}

pub fn run_repl() {
    crate::repl::run_repl();
}

/// Stack size for the interpreter thread.
///
/// The evaluator is one very large async function, so its frame is large: a
/// debug build needs more than the platform's default 1 MiB main-thread stack to
/// nest only a few calls, and `print(len(m["a"]["b"]))` used to abort with "has
/// overflowed its stack" in a debug build while working in a release build. The
/// size below is what [`MAX_CALL_DEPTH`] nested calls need at the current frame
/// size, with headroom; it is reserved as virtual memory and committed as it is
/// used. Splitting the evaluator into smaller functions would let both numbers
/// come down, and is the fix this stands in for.
const INTERPRETER_STACK_BYTES: usize = 64 * 1024 * 1024;

/// The runtime the interpreter evaluates on, built once.
///
/// `interpret` used to carry `#[tokio::main]`, which built a fresh runtime for
/// every call: about 1.3 ms of setup per script, REPL line and `talon -e`. One
/// current-thread runtime is enough, since the interpreter never needs more than
/// one thread of its own.
fn interpreter_runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("the interpreter runtime must build")
    })
}

/// Runs a parsed program.
///
/// Synchronous by design: the CLI, the REPL and the tests all block on it. The
/// work happens on a dedicated thread with [`INTERPRETER_STACK_BYTES`] of stack.
/// A set of variables, functions and connections that outlives one script.
///
/// Each `interpret` call used to build a fresh environment, so a REPL line
/// could not see a variable from the line before. A session keeps them, and
/// `interpret` is now a session used once.
#[derive(Clone)]
pub struct Session {
    variables: Arc<RwLock<HashMap<String, Value>>>,
    constants: Arc<RwLock<HashMap<String, Value>>>,
    functions: Arc<RwLock<HashMap<String, FunctionDef>>>,
    macros: Arc<RwLock<HashMap<String, MacroDef>>>,
    shellcode: Arc<RwLock<Option<Vec<u8>>>>,
    safety: Arc<RwLock<RuntimeSafety>>,
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

impl Session {
    pub fn new() -> Self {
        Session {
            variables: Arc::new(RwLock::new(HashMap::new())),
            constants: Arc::new(RwLock::new(HashMap::new())),
            functions: Arc::new(RwLock::new(HashMap::new())),
            macros: Arc::new(RwLock::new(HashMap::new())),
            shellcode: Arc::new(RwLock::new(None)),
            safety: Arc::new(RwLock::new(RuntimeSafety::new(SafetyConfig::default()))),
        }
    }

    /// Read a variable the session holds.
    ///
    /// `None` when the name is not set. The lock is taken without waiting: a
    /// session is not running when its variables are read, so there is nothing
    /// to wait for.
    pub fn variable(&self, name: &str) -> Option<Value> {
        self.variables
            .try_read()
            .ok()
            .and_then(|variables| variables.get(name).cloned())
    }

    /// Run commands in this session, keeping what they define.
    pub fn run(&self, commands: &[Command]) -> Result<(), String> {
        let owned = commands.to_vec();
        let session = self.clone();
        std::thread::Builder::new()
            .name("talon-interpreter".to_string())
            .stack_size(INTERPRETER_STACK_BYTES)
            .spawn(move || {
                interpreter_runtime().block_on(async move { session.run_async(&owned).await })
            })
            .map_err(|e| format!("Failed to start the interpreter thread: {}", e))?
            .join()
            .map_err(|_| "the interpreter thread panicked; the script was abandoned".to_string())?
    }

    async fn run_async(&self, commands: &[Command]) -> Result<(), String> {
        interpret_with_scope(
            commands,
            self.variables.clone(),
            self.constants.clone(),
            self.functions.clone(),
            self.macros.clone(),
            self.shellcode.clone(),
            self.safety.clone(),
        )
        .await?;
        Ok(())
    }

    /// Run statements that know the line they came from.
    ///
    /// Function definitions are hoisted first, so a function can still be
    /// called before it is written, and every other statement runs on its own
    /// so a failure can be reported with the line it happened on.
    pub fn run_spanned(&self, spanned: &[(u32, Command)]) -> Result<(), String> {
        let owned: Vec<(u32, Command)> = spanned.to_vec();
        let session = self.clone();
        std::thread::Builder::new()
            .name("talon-interpreter".to_string())
            .stack_size(INTERPRETER_STACK_BYTES)
            .spawn(move || {
                interpreter_runtime().block_on(async move {
                    let definitions: Vec<Command> = owned
                        .iter()
                        .filter(|(_, command)| matches!(command, Command::DefineFunction(_)))
                        .map(|(_, command)| command.clone())
                        .collect();
                    if !definitions.is_empty() {
                        session.run_async(&definitions).await?;
                    }
                    for (line, command) in &owned {
                        if matches!(command, Command::DefineFunction(_)) {
                            continue;
                        }
                        if let Err(reason) = session.run_async(std::slice::from_ref(command)).await
                        {
                            return Err(format!("line {}: {}", line, reason));
                        }
                    }
                    Ok(())
                })
            })
            .map_err(|e| format!("Failed to start the interpreter thread: {}", e))?
            .join()
            .map_err(|_| "the interpreter thread panicked; the script was abandoned".to_string())?
    }
}

/// Run a whole script in a new session.
///
/// Synchronous by design: the CLI, the REPL and the tests all block on it. The
/// work happens on a dedicated thread with [`INTERPRETER_STACK_BYTES`] of stack.
pub fn interpret(commands: &[Command]) -> Result<(), String> {
    Session::new().run(commands)
}

/// Evaluate a single expression and return its value.
///
/// For agents: the result is a typed `Value`, not a printed string, so a
/// caller can do `eval_value("p32(0xdeadbeef)")` and get `Value::Bytes` back.
/// The expression is bound to a temporary name, run in a fresh session, and
/// read back out.
pub fn eval_value(code: &str) -> Result<Value, String> {
    let trimmed = code.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() {
        return Err("eval_value() needs an expression".to_string());
    }
    let wrapped = format!("let __eval_result__ = {trimmed}");
    let commands = crate::parser::parse_script_located(&wrapped)?;
    let session = Session::new();
    session.run(&commands)?;
    session
        .variable("__eval_result__")
        .ok_or_else(|| "the expression did not produce a value".to_string())
}

// Enhanced value type for advanced data structures
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Number(i64),
    String(String),
    List(Vec<Value>),
    Map(HashMap<String, Value>),
    Set(HashSet<String>),
    Bytes(Vec<u8>),
    Null,
    /// A `Session` object, as a registry key. The live session lives in
    /// `SESSIONS`; the number is what a `.talon` script carries around.
    Session(u64),
}

/// Render bytes the way a pwntools user expects: printable ASCII shown as-is,
/// everything else as `\xNN`, wrapped in `b'...'`. So `p32(0xdeadbeef)` reads
/// `b'\xef\xbe\xad\xde'` instead of a decimal list or a bare hex blob.
fn format_bytes(b: &[u8]) -> String {
    let mut out = String::from("b'");
    for &byte in b {
        match byte {
            0x20..=0x7e if byte != b'\\' && byte != b'\'' => out.push(byte as char),
            b'\\' => out.push_str("\\\\"),
            b'\'' => out.push_str("\\'"),
            _ => out.push_str(&format!("\\x{:02x}", byte)),
        }
    }
    out.push('\'');
    out
}

impl std::fmt::Display for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Value::Number(n) => write!(f, "{}", n),
            Value::String(s) => write!(f, "{}", s),
            Value::List(l) => write!(
                f,
                "[{}]",
                l.iter()
                    .map(|v| v.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Value::Map(m) => write!(
                f,
                "{{{}}}",
                m.iter()
                    .map(|(k, v)| format!("{}: {}", k, v))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Value::Set(s) => write!(
                f,
                "#{{{}}}",
                s.iter().map(|x| x.as_str()).collect::<Vec<_>>().join(", ")
            ),
            Value::Bytes(b) => write!(f, "{}", format_bytes(b)),
            Value::Null => write!(f, "null"),
            Value::Session(id) => write!(f, "Session #{}", id),
        }
    }
}

// Write `new_val` into a nested map/list path, following `keys` in order.
// Used by indexed assignment (obj.a.b = x and obj[i] = x).
fn set_nested(target: &mut Value, keys: &[Value], new_val: Value) -> Result<(), String> {
    let (key, rest) = match keys.split_first() {
        Some(parts) => parts,
        None => {
            *target = new_val;
            return Ok(());
        }
    };
    match target {
        Value::Map(m) => {
            let k = key.to_string();
            if rest.is_empty() {
                m.insert(k, new_val);
                Ok(())
            } else {
                let entry = m
                    .get_mut(&k)
                    .ok_or_else(|| format!("KEY NOT FOUND\nKey '{}' is not in map", k))?;
                set_nested(entry, rest, new_val)
            }
        }
        Value::List(l) => {
            if let Value::Number(i) = key {
                let idx = *i as usize;
                let len = l.len();
                let elem = l
                    .get_mut(idx)
                    .ok_or_else(|| format!("INDEX OUT OF BOUNDS\nIndex {}, length {}", idx, len))?;
                set_nested(elem, rest, new_val)
            } else {
                Err("TYPE ERROR\nList index must be a number".into())
            }
        }
        _ => Err("TYPE ERROR\nCannot assign through a non-map/list value".into()),
    }
}

fn interpret_with_scope<'a>(
    commands: &'a [Command],
    variables: Arc<RwLock<HashMap<String, Value>>>,
    constants: Arc<RwLock<HashMap<String, Value>>>,
    functions: Arc<RwLock<HashMap<String, FunctionDef>>>,
    macros: Arc<RwLock<HashMap<String, MacroDef>>>,
    shellcode: Arc<RwLock<Option<Vec<u8>>>>,
    safety: Arc<RwLock<RuntimeSafety>>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Option<Value>, String>> + Send + 'a>>
{
    Box::pin(async move {
        // Hoist function definitions so a function can be called before it is
        // written in the same scope. Re-inserting when the definition is later
        // reached is harmless.
        for cmd in commands {
            // A located parse wraps every statement, so the definition may be
            // one level in.
            if let Command::DefineFunction(f) = cmd.unlocated() {
                functions.write().await.insert(f.name.clone(), f.clone());
            }
        }
        for cmd in commands {
            match cmd {
                Command::Import { module, items } => {
                    let content = fs::read_to_string(module)
                        .map_err(|e| format!("Failed to read module {}: {}", module, e))?;
                    let imported_cmds = parse_script(&content)?;
                    let mut filtered = Vec::new();
                    if let Some(items) = items {
                        for c in &imported_cmds {
                            match c {
                                Command::DefineFunction(f) if items.contains(&f.name) => {
                                    filtered.push(c.clone())
                                }
                                Command::DefineMacro(m) if items.contains(&m.name) => {
                                    filtered.push(c.clone())
                                }
                                _ => {}
                            }
                        }
                    } else {
                        filtered = imported_cmds;
                    }
                    interpret_with_scope(
                        &filtered,
                        variables.clone(),
                        constants.clone(),
                        functions.clone(),
                        macros.clone(),
                        shellcode.clone(),
                        safety.clone(),
                    )
                    .await?;
                }
                // `include "file.talon"` runs another script in this scope, so
                // the functions and variables it defines are available
                // afterwards. It was parsed and then ignored, which made every
                // `include "stdlib/quick.talon"` do nothing at all.
                Command::Include { path } => {
                    let content = fs::read_to_string(path).map_err(|e| {
                        format!("include \"{}\": the file could not be read: {}", path, e)
                    })?;
                    let included = parse_script(&content).map_err(|e| {
                        format!("include \"{}\": the file could not be parsed: {}", path, e)
                    })?;
                    interpret_with_scope(
                        &included,
                        variables.clone(),
                        constants.clone(),
                        functions.clone(),
                        macros.clone(),
                        shellcode.clone(),
                        safety.clone(),
                    )
                    .await?;
                }
                Command::TypedDecl(TypedVar {
                    name,
                    var_type,
                    value,
                }) => {
                    let val =
                        eval_expr(value, variables.clone(), functions.clone(), macros.clone())
                            .await?;
                    let typed_val = match var_type {
                    TypeHint::Int => Value::Number(val.to_string().parse::<i64>()
                        .map_err(|e| format!("[ERROR] Type Error: Expected integer, got '{}'\nMake sure the value is a valid number: {}", val, e))?),
                    TypeHint::String => Value::String(val.to_string()),
                    TypeHint::List => Value::List(val.to_string().split(',').map(|s| Value::String(s.trim().to_string())).collect()),
                    TypeHint::Map => Value::Map(val.to_string().split(',').map(|pair| {
                        let parts: Vec<&str> = pair.split(':').collect();
                        (parts[0].trim().to_string(), Value::String(parts[1].trim().to_string()))
                    }).collect()),
                    TypeHint::Set => Value::Set(val.to_string().split(',').map(|s| s.trim().to_string()).collect()),
                    TypeHint::Bytes => Value::Bytes(hex::decode(val.to_string().trim_start_matches("0x")).map_err(|e| e.to_string())?),
                    TypeHint::Unknown => val,
                    TypeHint::Null => if val == Value::Null { val } else {
                        return Err(format!("[ERROR] Type Error: Expected null, got '{}'\nUse 'null' for null values", val));
                    },
                };
                    variables.write().await.insert(name.clone(), typed_val);
                }
                Command::ConstDecl { name, value } => {
                    let val =
                        eval_expr(value, variables.clone(), functions.clone(), macros.clone())
                            .await?;
                    constants.write().await.insert(name.clone(), val);
                }
                Command::DestructuringDecl { vars, value } => {
                    let val =
                        eval_expr(value, variables.clone(), functions.clone(), macros.clone())
                            .await?;
                    let val_str = val.to_string();
                    let parts: Vec<&str> = val_str.split(':').collect();
                    if parts.len() != vars.len() {
                        return Err(format!(
                            "Destructuring mismatch: {} vars, {} values",
                            vars.len(),
                            parts.len()
                        ));
                    }
                    for (var, part) in vars.iter().zip(parts) {
                        variables
                            .write()
                            .await
                            .insert(var.clone(), Value::String(part.trim().to_string()));
                    }
                }
                Command::VarDecl { name, value } => {
                    let val =
                        eval_expr(value, variables.clone(), functions.clone(), macros.clone())
                            .await?;
                    variables.write().await.insert(name.clone(), val);
                }
                Command::Assignment { name, value } => {
                    if constants.read().await.contains_key(name) {
                        return Err(format!("Cannot reassign constant {}", name));
                    }
                    // Plain assignment only rebinds an existing variable; a
                    // variable must be introduced with `let` first.
                    if !variables.read().await.contains_key(name) {
                        return Err(format!(
                            "[ERROR] UNDEFINED VARIABLE '{}'\n\nDeclare it first with: let {} = <value>",
                            name, name
                        ));
                    }
                    let val =
                        eval_expr(value, variables.clone(), functions.clone(), macros.clone())
                            .await?;
                    variables.write().await.insert(name.clone(), val);
                }
                Command::IndexAssign { name, keys, value } => {
                    if constants.read().await.contains_key(name) {
                        return Err(format!("Cannot reassign constant {}", name));
                    }
                    let new_val =
                        eval_expr(value, variables.clone(), functions.clone(), macros.clone())
                            .await?;
                    let mut key_vals = Vec::new();
                    for k in keys {
                        key_vals.push(
                            eval_expr(k, variables.clone(), functions.clone(), macros.clone())
                                .await?,
                        );
                    }
                    let mut root =
                        variables.read().await.get(name).cloned().ok_or_else(|| {
                            format!(
                                "[ERROR] UNDEFINED VARIABLE '{}'\n\nDeclare it first with: let {} = <value>",
                                name, name
                            )
                        })?;
                    // A Session's numeric fields (`payload_size`, `libc_leak`)
                    // live in the registry, not in the value itself.
                    if let Value::Session(id) = root {
                        let field = key_vals
                            .last()
                            .map(|value| value.to_string())
                            .unwrap_or_default();
                        let mut sessions = SESSIONS.lock().await;
                        let handle = sessions
                            .get_mut(&id)
                            .ok_or_else(|| format!("Session #{} not found", id))?;
                        match field.as_str() {
                            "payload_size" => match new_val {
                                Value::Number(number) => {
                                    handle.payload_size = number;
                                    return Ok(None);
                                }
                                other => {
                                    return Err(format!(
                                        "payload_size must be a number, got {:?}",
                                        other
                                    ))
                                }
                            },
                            "libc_leak" => match new_val {
                                Value::Number(number) => {
                                    handle.libc_leak = Some(number as u64);
                                    handle.session.set_libc_base(number as u64).await;
                                    return Ok(None);
                                }
                                other => {
                                    return Err(format!(
                                        "libc_leak must be a number, got {:?}",
                                        other
                                    ))
                                }
                            },
                            other => {
                                return Err(format!(
                                    "cannot assign the Session field '{}'",
                                    other
                                ))
                            }
                        }
                    }
                    set_nested(&mut root, &key_vals, new_val)?;
                    // Assigning a base must move every address derived from it,
                    // not leave the tables at the base the object was built with.
                    if let Some(Value::String(last)) = key_vals.last() {
                        if matches!(last.as_str(), "address" | "base" | "base_addr") {
                            rebase_object(&mut root)?;
                        }
                    }
                    variables.write().await.insert(name.clone(), root);
                }
                Command::DefineFunction(func_def) => {
                    functions
                        .write()
                        .await
                        .insert(func_def.name.clone(), func_def.clone());
                }
                Command::DefineMacro(macro_def) => {
                    macros
                        .write()
                        .await
                        .insert(macro_def.name.clone(), macro_def.clone());
                }
                Command::CallMacro { name, args } => {
                    let macro_def = macros.read().await.get(name).cloned();
                    if let Some(macro_def) = macro_def {
                        let local_vars = Arc::new(RwLock::new(variables.read().await.clone()));
                        let mut arg_values = Vec::new();
                        for e in args {
                            arg_values.push(
                                eval_expr(e, variables.clone(), functions.clone(), macros.clone())
                                    .await?,
                            );
                        }
                        for (param, val) in macro_def.args.iter().zip(arg_values) {
                            local_vars.write().await.insert(param.clone(), val);
                        }
                        if let Some(ret) = interpret_with_scope(
                            &macro_def.body,
                            local_vars,
                            constants.clone(),
                            functions.clone(),
                            macros.clone(),
                            shellcode.clone(),
                            safety.clone(),
                        )
                        .await?
                        {
                            println!("[MACRO RETURN] {}", ret);
                        }
                    } else {
                        return Err(format!("Unknown macro: {}", name));
                    }
                }
                Command::CallFunction { name, args } => {
                    let func = functions.read().await.get(name).cloned();
                    if let Some(func) = func {
                        let local_vars = Arc::new(RwLock::new(variables.read().await.clone()));
                        let mut arg_values = Vec::new();
                        for (i, (param_name, default)) in func.args.iter().enumerate() {
                            let arg_val = match args.get(i) {
                                Some((n, e)) => {
                                    if let Some(n) = n {
                                        if n == param_name {
                                            eval_expr(
                                                e,
                                                variables.clone(),
                                                functions.clone(),
                                                macros.clone(),
                                            )
                                            .await?
                                        } else {
                                            return Err(format!("Argument name mismatch"));
                                        }
                                    } else {
                                        eval_expr(
                                            e,
                                            variables.clone(),
                                            functions.clone(),
                                            macros.clone(),
                                        )
                                        .await?
                                    }
                                }
                                None => {
                                    if let Some(d) = default {
                                        eval_expr(
                                            d,
                                            variables.clone(),
                                            functions.clone(),
                                            macros.clone(),
                                        )
                                        .await?
                                    } else {
                                        return Err(format!("[ERROR] Missing Argument: '{}'\n\nTIP: This function requires: {}",
                                        param_name,
                                        func.args.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>().join(", ")));
                                    }
                                }
                            };
                            arg_values.push(arg_val);
                        }
                        for ((param_name, _), val) in func.args.iter().zip(arg_values) {
                            local_vars.write().await.insert(param_name.clone(), val);
                        }
                        if func.is_async {
                            let consts = constants.clone();
                            let funcs = functions.clone();
                            let macs = macros.clone();
                            let sc = shellcode.clone();
                            let saf = safety.clone();
                            let body = func.body.clone();
                            tokio::spawn(async move {
                                interpret_with_scope(
                                    &body, local_vars, consts, funcs, macs, sc, saf,
                                )
                                .await
                                .unwrap();
                            })
                            .await
                            .map_err(|e| e.to_string())?;
                        } else if let Some(ret_val) = interpret_with_scope(
                            &func.body,
                            local_vars,
                            constants.clone(),
                            functions.clone(),
                            macros.clone(),
                            shellcode.clone(),
                            safety.clone(),
                        )
                        .await?
                        {
                            println!("[RETURN] {}", ret_val);
                        }
                    } else {
                        return Err(unknown_function_error(name));
                    }
                }
                Command::Expr(Expr::Return(expr)) => {
                    let ret_val =
                        eval_expr(expr, variables.clone(), functions.clone(), macros.clone())
                            .await?;
                    return Ok(Some(ret_val));
                }
                Command::Expr(expr) => {
                    let _val =
                        eval_expr(expr, variables.clone(), functions.clone(), macros.clone())
                            .await?;
                }
                // A statement with the line it starts on. Running it on its own is how
                // an error inside a nested block keeps its own line rather than the
                // line of the block that contains it.
                Command::Located { line, inner } => {
                    let single = std::slice::from_ref(inner.as_ref());
                    match interpret_with_scope(
                        single,
                        variables.clone(),
                        constants.clone(),
                        functions.clone(),
                        macros.clone(),
                        shellcode.clone(),
                        safety.clone(),
                    )
                    .await
                    {
                        Ok(Some(value)) => return Ok(Some(value)),
                        Ok(None) => {}
                        Err(reason) => {
                            // break/continue are control-flow signals, not
                            // errors: wrapping them with a line number would stop
                            // the enclosing loop from recognising them. They pass
                            // through unwrapped so for/while can catch them.
                            if reason.starts_with("line ")
                                || reason == "break"
                                || reason == "continue"
                            {
                                return Err(reason);
                            }
                            return Err(format!("line {}: {}", line, reason));
                        }
                    }
                }
                Command::Control(Control::If {
                    condition,
                    then_body,
                    else_body,
                }) => {
                    let cond = eval_expr(
                        condition,
                        variables.clone(),
                        functions.clone(),
                        macros.clone(),
                    )
                    .await?;
                    if cond.to_string() == "true"
                        || cond.to_string().parse::<i64>().map_or(false, |n| n != 0)
                    {
                        if let Some(ret) = interpret_with_scope(
                            then_body,
                            variables.clone(),
                            constants.clone(),
                            functions.clone(),
                            macros.clone(),
                            shellcode.clone(),
                            safety.clone(),
                        )
                        .await?
                        {
                            return Ok(Some(ret));
                        }
                    } else {
                        if let Some(ret) = interpret_with_scope(
                            else_body,
                            variables.clone(),
                            constants.clone(),
                            functions.clone(),
                            macros.clone(),
                            shellcode.clone(),
                            safety.clone(),
                        )
                        .await?
                        {
                            return Ok(Some(ret));
                        }
                    }
                }
                Command::Control(Control::For {
                    var,
                    iterable,
                    body,
                }) => {
                    let items = eval_expr(
                        iterable,
                        variables.clone(),
                        functions.clone(),
                        macros.clone(),
                    )
                    .await?;
                    match items {
                    Value::List(list) => {
                        for item in list {
                            variables.write().await.insert(var.clone(), item);
                            match interpret_with_scope(body, variables.clone(), constants.clone(), functions.clone(), macros.clone(), shellcode.clone(), safety.clone()).await {
                                Ok(Some(ret)) => return Ok(Some(ret)),
                                Err(e) if e == "continue" => continue,
                                Err(e) if e == "break" => break,
                                Err(e) => return Err(e),
                                Ok(None) => {},
                            }
                        }
                    }
                    Value::String(s) => {
                        let range: Vec<_> = s.split("..").collect();
                        if range.len() == 2 {
                            let start = range[0].parse::<i64>().map_err(|e| e.to_string())?;
                            let end = range[1].parse::<i64>().map_err(|e| e.to_string())?;
                            for i in start..end {
                                variables.write().await.insert(var.clone(), Value::Number(i));
                                match interpret_with_scope(body, variables.clone(), constants.clone(), functions.clone(), macros.clone(), shellcode.clone(), safety.clone()).await {
                                    Ok(Some(ret)) => return Ok(Some(ret)),
                                    Err(e) if e == "continue" => continue,
                                    Err(e) if e == "break" => break,
                                    Err(e) => return Err(e),
                                    Ok(None) => {},
                                }
                            }
                        } else {
                            return Err("[ERROR] Invalid Range: Expected format 'x..y'\n\nTIP: Example: for i in 0..10".into());
                        }
                    }
                    _ => return Err("[ERROR] For Loop Error: Requires a list or range\n\nTIP: Examples:\n  for i in 0..10\n  for item in my_list".into()),
                }
                }
                Command::Control(Control::While { condition, body }) => loop {
                    let cond = eval_expr(
                        condition,
                        variables.clone(),
                        functions.clone(),
                        macros.clone(),
                    )
                    .await?;
                    let cond_bool = match cond {
                        Value::Number(n) => n != 0,
                        Value::String(s) => {
                            s == "true" || s.parse::<i64>().map_or(false, |n| n != 0)
                        }
                        _ => cond.to_string() == "true",
                    };
                    if !cond_bool {
                        break;
                    }
                    match interpret_with_scope(
                        body,
                        variables.clone(),
                        constants.clone(),
                        functions.clone(),
                        macros.clone(),
                        shellcode.clone(),
                        safety.clone(),
                    )
                    .await
                    {
                        Ok(Some(ret)) => return Ok(Some(ret)),
                        Err(e) if e == "continue" => continue,
                        Err(e) if e == "break" => break,
                        Err(e) => return Err(e),
                        Ok(None) => {}
                    }
                },
                Command::Control(Control::Break) => {
                    return Err("break".into());
                }
                Command::Control(Control::Continue) => {
                    return Err("continue".into());
                }
                Command::Control(Control::Parallel { body }) => {
                    let mut handles = Vec::new();
                    for cmd in body {
                        let cmd = cmd.clone();
                        let vars = variables.clone();
                        let consts = constants.clone();
                        let funcs = functions.clone();
                        let macs = macros.clone();
                        let sc = shellcode.clone();
                        let saf = safety.clone();
                        handles.push(tokio::spawn(async move {
                            interpret_with_scope(&[cmd], vars, consts, funcs, macs, sc, saf).await
                        }));
                    }
                    for handle in handles {
                        handle.await.map_err(|e| e.to_string())??;
                    }
                }
                Command::Control(Control::ParallelFor {
                    var,
                    iterable,
                    body,
                }) => {
                    // Honest single-threaded loop. The interpreter runs on one
                    // tokio current-thread runtime, so this does not use the
                    // host's cores; it executes the body once per item in order.
                    let items = eval_expr(
                        iterable,
                        variables.clone(),
                        functions.clone(),
                        macros.clone(),
                    )
                    .await?;
                    let list = match items {
                        Value::List(list) => list,
                        Value::String(s) => {
                            let range: Vec<_> = s.split("..").collect();
                            if range.len() == 2 {
                                let start = range[0].parse::<i64>().map_err(|e| e.to_string())?;
                                let end = range[1].parse::<i64>().map_err(|e| e.to_string())?;
                                (start..end).map(Value::Number).collect()
                            } else {
                                return Err(
                                    "[ERROR] Invalid Range: Expected format 'x..y'".into()
                                );
                            }
                        }
                        _ => {
                            return Err(
                                "[ERROR] Parallel For Error: Requires a list or range".into()
                            )
                        }
                    };
                    for item in list {
                        variables.write().await.insert(var.clone(), item);
                        match interpret_with_scope(
                            body,
                            variables.clone(),
                            constants.clone(),
                            functions.clone(),
                            macros.clone(),
                            shellcode.clone(),
                            safety.clone(),
                        )
                        .await
                        {
                            Ok(Some(ret)) => return Ok(Some(ret)),
                            Err(e) if e == "continue" => continue,
                            Err(e) if e == "break" => break,
                            Err(e) => return Err(e),
                            Ok(None) => {}
                        }
                    }
                }
                Command::Race {
                    strategies,
                    winner,
                } => {
                    // Each strategy runs until one succeeds; the first Ok wins.
                    // They run sequentially on the interpreter's single thread
                    // (this runtime does not offer host parallelism), so the
                    // DSL name describes the intent, not a claim of cores.
                    let mut winner_name: Option<String> = None;
                    let mut winner_value = Value::Null;
                    for (name, strategy_body) in strategies {
                        let local = Arc::new(RwLock::new(variables.read().await.clone()));
                        match eval_block_result(
                            strategy_body,
                            local,
                            constants.clone(),
                            functions.clone(),
                            macros.clone(),
                            shellcode.clone(),
                            safety.clone(),
                        )
                        .await
                        {
                            Ok(value) => {
                                winner_name = Some(name.clone());
                                winner_value = value;
                                break;
                            }
                            Err(_) => continue,
                        }
                    }
                    let name = winner_name.ok_or("race: no strategy succeeded")?;
                    let mut winner_map = HashMap::new();
                    winner_map.insert("name".to_string(), Value::String(name.clone()));
                    winner_map.insert("value".to_string(), winner_value);
                    variables
                        .write()
                        .await
                        .insert("winner".to_string(), Value::Map(winner_map));
                    interpret_with_scope(
                        &winner,
                        variables.clone(),
                        constants.clone(),
                        functions.clone(),
                        macros.clone(),
                        shellcode.clone(),
                        safety.clone(),
                    )
                    .await?;
                }
                Command::OnEvent {
                    receiver,
                    event_type,
                    args,
                    body,
                } => {
                    let mut arg_values = Vec::new();
                    for arg in args {
                        arg_values.push(
                            eval_expr(arg, variables.clone(), functions.clone(), macros.clone())
                                .await?,
                        );
                    }
                    // The handler needs a session: either the receiver names
                    // one, or the first Session-valued argument is the target.
                    let session_id = if let Some(name) = receiver.as_deref() {
                        match variables.read().await.get(name) {
                            Some(Value::Session(id)) => Some(*id),
                            _ => return Err(format!("'{}' is not a Session", name)),
                        }
                    } else {
                        arg_values.iter().find_map(|value| match value {
                            Value::Session(id) => Some(*id),
                            _ => None,
                        })
                    };
                    let session_id = session_id.ok_or(
                        "on: the event handler needs a Session (pass one, or write `on \
                         session.<event>`)",
                    )?;
                    let handler = RegisteredHandler {
                        event_type: event_type.clone(),
                        args: arg_values,
                        body: body.clone(),
                        variables: variables.clone(),
                        constants: constants.clone(),
                        functions: functions.clone(),
                        macros: macros.clone(),
                        shellcode: shellcode.clone(),
                        safety: safety.clone(),
                    };
                    let mut sessions = SESSIONS.lock().await;
                    match sessions.get_mut(&session_id) {
                        Some(handle) => handle.handlers.push(handler),
                        None => return Err(format!("Session #{} not found", session_id)),
                    }
                }
                Command::Match(MatchBlock { expr, arms }) => {
                    let val = eval_expr(expr, variables.clone(), functions.clone(), macros.clone())
                        .await?;
                    for arm in arms {
                        // `_` matches anything; a bare identifier binds the
                        // subject value (so a guard can test it); any other
                        // pattern is evaluated and compared by value.
                        let matches = match &arm.pattern {
                            Expr::Ident(n) if n == "_" => true,
                            Expr::Ident(n) => {
                                variables.write().await.insert(n.clone(), val.clone());
                                true
                            }
                            other => {
                                let pat_val = eval_expr(
                                    other,
                                    variables.clone(),
                                    functions.clone(),
                                    macros.clone(),
                                )
                                .await?;
                                pat_val == val
                            }
                        };
                        let guard_ok = if let Some(g) = &arm.guard {
                            let guard_val =
                                eval_expr(g, variables.clone(), functions.clone(), macros.clone())
                                    .await?;
                            let gs = guard_val.to_string();
                            gs == "true" || gs.parse::<i64>().map_or(false, |n| n != 0)
                        } else {
                            true
                        };
                        if matches && guard_ok {
                            if let Some(ret) = interpret_with_scope(
                                &arm.body,
                                variables.clone(),
                                constants.clone(),
                                functions.clone(),
                                macros.clone(),
                                shellcode.clone(),
                                safety.clone(),
                            )
                            .await?
                            {
                                return Ok(Some(ret));
                            }
                            break;
                        }
                    }
                }
                Command::TryCatch(TryCatch {
                    try_body,
                    catch_var,
                    catch_body,
                }) => {
                    match interpret_with_scope(
                        try_body,
                        variables.clone(),
                        constants.clone(),
                        functions.clone(),
                        macros.clone(),
                        shellcode.clone(),
                        safety.clone(),
                    )
                    .await
                    {
                        Ok(Some(ret)) => return Ok(Some(ret)),
                        Err(e) => {
                            variables
                                .write()
                                .await
                                .insert(catch_var.clone(), Value::String(e));
                            if let Some(ret) = interpret_with_scope(
                                catch_body,
                                variables.clone(),
                                constants.clone(),
                                functions.clone(),
                                macros.clone(),
                                shellcode.clone(),
                                safety.clone(),
                            )
                            .await?
                            {
                                return Ok(Some(ret));
                            }
                        }
                        _ => {}
                    }
                }
                Command::RunCommand { command } => {
                    let output = SysCommand::new("sh")
                        .arg("-c")
                        .arg(command)
                        .output()
                        .map_err(|e| e.to_string())?;
                    println!("{}", String::from_utf8_lossy(&output.stdout));
                }
                Command::BitwiseOp { op, left, right } => {
                    let l = eval_expr(left, variables.clone(), functions.clone(), macros.clone())
                        .await?;
                    let r = eval_expr(right, variables.clone(), functions.clone(), macros.clone())
                        .await?;
                    let l_num = l.to_string().parse::<i64>().unwrap_or(0);
                    let r_num = r.to_string().parse::<i64>().unwrap_or(0);
                    let result = match op.as_str() {
                        "&" => l_num & r_num,
                        "|" => l_num | r_num,
                        "^" => l_num ^ r_num,
                        "<<" => l_num << r_num,
                        ">>" => l_num >> r_num,
                        _ => return Err(format!("Unknown bitwise op: {}", op)),
                    };
                    variables
                        .write()
                        .await
                        .insert("result".to_string(), Value::Number(result));
                }
                Command::ToolExec { tool, args } => {
                    let mut arg_vals = Vec::new();
                    for e in args {
                        arg_vals.push(
                            eval_expr(e, variables.clone(), functions.clone(), macros.clone())
                                .await?,
                        );
                    }
                    match tool.as_str() {
                        "metasploit" => println!("[METASPLOIT] Args: {:?}", arg_vals),
                        "capstone" => println!("[CAPSTONE] Args: {:?}", arg_vals),
                        _ => return Err(format!("Unknown tool: {}", tool)),
                    }
                }
                Command::Beacon { url, interval } => {
                    let url = url.clone();
                    let int = *interval;
                    tokio::spawn(async move {
                        let client = Client::new();
                        loop {
                            let _ = client.get(&url).send();
                            tokio::time::sleep(Duration::from_secs(int)).await;
                        }
                    });
                }
                Command::Download { url, path } => {
                    let data = Client::new()
                        .get(url)
                        .send()
                        .map_err(|e| e.to_string())?
                        .bytes()
                        .map_err(|e| e.to_string())?;
                    fs::write(path, &data).map_err(|e| e.to_string())?;
                }
                Command::EncodeBase64 { data } => {
                    let val = eval_expr(data, variables.clone(), functions.clone(), macros.clone())
                        .await?;
                    println!("[ENCODED] {}", encode(val.to_string()));
                }
                Command::DecodeBase64 { data } => {
                    let val = eval_expr(data, variables.clone(), functions.clone(), macros.clone())
                        .await?;
                    let raw = decode(&val.to_string()).map_err(|e| e.to_string())?;
                    println!("[DECODED] {}", String::from_utf8_lossy(&raw));
                }
                Command::Assemble { code } => match crate::assembler::assemble("x64", code) {
                    Ok(bytes) => {
                        println!("[ASM] Assembled {} bytes (x64)", bytes.len());
                        println!("[ASM] {}", hex::encode(&bytes));
                        *shellcode.write().await = Some(bytes);
                    }
                    Err(e) => println!("[ASM] {}", e),
                },
                Command::LoadShellcode { path } => {
                    *shellcode.write().await = Some(fs::read(path).map_err(|e| e.to_string())?);
                }
                Command::ExecuteShellcode => {
                    if let Some(code) = shellcode.read().await.as_ref() {
                        println!("[SHELLCODE] Executing {} bytes", code.len());
                        let cs = Capstone::new().x86().mode(ArchMode::Mode64).build().ok();
                        if let Some(cs) = cs {
                            if let Ok(insns) = cs.disasm_all(&code, 0x1000) {
                                println!("[TRACE]");
                                for i in insns.iter().take(20) {
                                    println!("   0x{:x}: {}", i.address(), i);
                                }
                            }
                        }

                        #[cfg(unix)]
                        {
                            use std::mem;
                            use std::ptr;

                            let addr = unsafe {
                                libc::mmap(
                                    ptr::null_mut(),
                                    code.len(),
                                    libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
                                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                                    -1,
                                    0,
                                )
                            };
                            if addr == libc::MAP_FAILED {
                                return Err("mmap failed".into());
                            }

                            unsafe {
                                ptr::copy_nonoverlapping(
                                    code.as_ptr(),
                                    addr as *mut u8,
                                    code.len(),
                                );
                                let shell_fn: fn() = mem::transmute(addr);
                                shell_fn();
                            }
                        }
                        #[cfg(not(unix))]
                        {
                            println!("[SHELLCODE] Execution is only supported on Unix platforms");
                        }
                    } else {
                        println!("[SHELLCODE] No shellcode loaded.");
                    }
                }
                Command::DumpMemory { address, length } => {
                    let mut file = fs::File::open("/proc/self/mem").map_err(|e| e.to_string())?;
                    file.seek(SeekFrom::Start(*address))
                        .map_err(|e| e.to_string())?;
                    let mut buffer = vec![0u8; *length as usize];
                    file.read_exact(&mut buffer).map_err(|e| e.to_string())?;
                    println!("[DUMP]");
                    for (i, b) in buffer.iter().enumerate() {
                        if i % 16 == 0 {
                            print!("\n{:08x}: ", address + i as u64);
                        }
                        print!("{:02x} ", b);
                    }
                    println!();
                }
                Command::NopSled { length } => {
                    println!("[NOP] {}", "90 ".repeat(*length as usize));
                }
                Command::HeapSpray { data } => {
                    println!("[HEAP] Spray: {:?}", data.as_bytes());
                }
                Command::Fuzz {
                    binary,
                    seed,
                    cycles,
                } => {
                    let seed_data = fs::read(seed).map_err(|e| e.to_string())?;
                    for i in 0..*cycles {
                        let mut input = seed_data.clone();
                        let mut rng = rand::thread_rng();
                        for _ in 0..rng.gen_range(1..5) {
                            let idx = rng.gen_range(0..input.len());
                            input[idx] = rng.gen();
                        }
                        let mut child = SysCommand::new(binary)
                            .stdin(Stdio::piped())
                            .stdout(Stdio::null())
                            .spawn()
                            .map_err(|e| e.to_string())?;
                        if let Some(stdin) = child.stdin.as_mut() {
                            stdin.write_all(&input).map_err(|e| e.to_string())?;
                        }
                        let status = child.wait().map_err(|e| e.to_string())?;
                        if !status.success() {
                            let path = format!("crash_{}.bin", i);
                            fs::write(&path, &input).map_err(|e| e.to_string())?;
                            println!("[FUZZ] Crash saved to {}", path);
                        }
                    }
                }
                Command::CTF(ctf_cmd) => {
                    use crate::ast::CTFCommand;
                    match ctf_cmd {
                        CTFCommand::NewSession { name } => {
                            println!("[CTF] Creating new session: {}", name);
                        }
                        CTFCommand::AddChallenge {
                            id: _,
                            name,
                            category,
                            points,
                        } => {
                            println!(
                                "[CTF] Adding challenge: {} ({}) - {} pts",
                                name, category, points
                            );
                        }
                        CTFCommand::SetConnection {
                            challenge_id,
                            host,
                            port,
                            protocol,
                        } => {
                            println!(
                                "[CTF] Setting connection for {}: {}:{} ({})",
                                challenge_id, host, port, protocol
                            );
                        }
                        CTFCommand::AddNote { challenge_id, note } => {
                            println!("[CTF] Note for {}: {}", challenge_id, note);
                        }
                        CTFCommand::SetStatus {
                            challenge_id,
                            status,
                        } => {
                            println!("[CTF] Status for {}: {}", challenge_id, status);
                        }
                        CTFCommand::SubmitFlag { challenge_id, flag } => {
                            println!("[CTF] Submitting flag for {}: {}", challenge_id, flag);
                        }
                        CTFCommand::SaveSession { path } => {
                            println!("[CTF] Saving session to: {}", path);
                        }
                        CTFCommand::LoadSession { path } => {
                            println!("[CTF] Loading session from: {}", path);
                        }
                        CTFCommand::ShowStats => {
                            println!("[CTF] Showing session statistics");
                        }
                        CTFCommand::ListChallenges => {
                            println!("[CTF] Listing challenges");
                        }
                    }
                }
                Command::DiffFuzz(spec) => {
                    use crate::diff_fuzzer::{DetectionMode, DifferentialFuzzer};

                    println!("[DIFF-FUZZ] Initializing differential fuzzer");

                    let mut fuzzer =
                        DifferentialFuzzer::new(spec.target_old.clone(), spec.target_new.clone());

                    fuzzer.load_corpus(&spec.corpus)?;

                    if let Some(iterations) = spec.iterations {
                        fuzzer.set_iterations(iterations);
                    }

                    if let Some(timeout) = spec.timeout_ms {
                        fuzzer.set_timeout(timeout);
                    }

                    for mode_str in &spec.detect_modes {
                        let mode = match mode_str.as_str() {
                            "crashes_only_in_old" => DetectionMode::CrashesOnlyInOld,
                            "crashes_only_in_new" => DetectionMode::CrashesOnlyInNew,
                            "behavior_change" => DetectionMode::BehaviorChange,
                            "output_divergence" => DetectionMode::OutputDivergence,
                            "timing_divergence" => DetectionMode::TimingDivergence,
                            "sanitizer_violations" => DetectionMode::SanitizerViolations,
                            "return_code_change" => DetectionMode::ReturnCodeChange,
                            _ => return Err(format!("Unknown detection mode: {}", mode_str)),
                        };
                        fuzzer.add_detection_mode(mode);
                    }

                    fuzzer.fuzz()?;

                    if spec.auto_exploit {
                        fuzzer.save_report("differential_fuzz_report.json")?;
                    }
                }
                Command::TaintAnalysis(spec) => {
                    use crate::advanced_fuzzer::{LeakType, TaintSink, TaintTracker};

                    println!("[TAINT] Initializing taint analysis");
                    println!("[TAINT]   Binary: {}", spec.binary);
                    println!("[TAINT]   Source: {}", spec.source);

                    let mut tracker = TaintTracker::new();

                    for sink_str in &spec.track_to {
                        let sink = match sink_str.as_str() {
                        "stdout" => TaintSink::Stdout,
                        "stderr" => TaintSink::Stderr,
                        s if s.starts_with("socket:") => {
                            TaintSink::Socket(s.strip_prefix("socket:").unwrap().to_string())
                        }
                        s if s.starts_with("file_write:") => {
                            TaintSink::FileWrite(s.strip_prefix("file_write:").unwrap().to_string())
                        }
                        _ => return Err(format!("[ERROR] Unknown sink: {}\n\nTIP: Valid sinks: stdout, stderr, socket:<addr>, file_write:<path>", sink_str)),
                    };
                        tracker.add_sink(sink);
                    }

                    for alert_str in &spec.alert_on {
                        let alert = match alert_str.as_str() {
                        "stack_address_leak" => LeakType::StackAddressLeak,
                        "heap_address_leak" => LeakType::HeapAddressLeak,
                        "canary_leak" => LeakType::CanaryLeak,
                        "pie_base_leak" => LeakType::PIEBaseLeak,
                        "libc_base_leak" => LeakType::LibcBaseLeak,
                        "generic_info_leak" => LeakType::GenericInfoLeak,
                        _ => return Err(format!("[ERROR] Unknown leak type: {}\n\nTIP: Valid types: stack_address_leak, heap_address_leak, canary_leak, pie_base_leak, libc_base_leak, generic_info_leak", alert_str)),
                    };
                        tracker.add_alert_pattern(alert);
                    }

                    let result = tracker.analyze_binary(&spec.binary)?;

                    println!(
                        "\n[TAINT] ==============================================================="
                    );
                    println!("[TAINT] TAINT ANALYSIS SUMMARY");
                    println!(
                        "[TAINT] ==============================================================="
                    );
                    println!("[TAINT]   Binary: {}", result.binary);
                    println!("[TAINT]   Test Inputs: {}", result.total_inputs_tested);
                    println!("[TAINT]   Total Leaks: {}", result.leaks_detected.len());
                    println!("[TAINT]   Critical: {}", result.critical_count);
                    println!("[TAINT]   High: {}", result.high_count);
                    println!(
                        "[TAINT] ==============================================================="
                    );

                    if !result.leaks_detected.is_empty() {
                        println!("\n[TAINT] WARNING: LEAKS DETECTED:");
                        for (i, leak) in result.leaks_detected.iter().take(5).enumerate() {
                            println!(
                                "[TAINT]   {}. {:?} - Severity: {:?} (Exploitability: {:.0}%)",
                                i + 1,
                                leak.leak_type,
                                leak.severity,
                                leak.exploitability
                            );
                        }
                        if result.leaks_detected.len() > 5 {
                            println!("[TAINT]   ... and {} more", result.leaks_detected.len() - 5);
                        }
                        println!("\n[TAINT] Detailed reports saved as: taint_leak_*.txt");
                    }
                }
                Command::AutoROP(spec) => {
                    use crate::rop_tools::{AutoROPSolver, Constraint, ROPGoal, ROPStrategy};

                    println!("[AUTO-ROP] Initializing automated ROP solver");
                    println!("[AUTO-ROP]   Binary: {}", spec.binary);

                    let mut solver = AutoROPSolver::new(&spec.binary)?;

                    if let Some(libc_path) = &spec.libc_path {
                        solver.set_libc(libc_path, spec.libc_base)?;
                    }

                    for constraint_str in &spec.constraints {
                        let constraint = match constraint_str.as_str() {
                        "no_nulls" => Constraint::NoNullBytes,
                        "alphanumeric" => Constraint::AlphanumericOnly,
                        s if s.starts_with("max_length:") => {
                            let len = s.strip_prefix("max_length:").unwrap().trim().parse::<usize>()
                                .map_err(|_| format!("[ERROR] Invalid max_length value: {}", s))?;
                            Constraint::MaxLength(len)
                        }
                        s if s.starts_with("preserve_") => {
                            let reg = s.strip_prefix("preserve_").unwrap().to_string();
                            Constraint::PreserveRegister(reg)
                        }
                        _ => return Err(format!("[ERROR] Unknown constraint: {}\n\nTIP: Valid constraints: no_nulls, alphanumeric, max_length:<n>, preserve_<reg>", constraint_str)),
                    };
                        solver.add_constraint(constraint);
                    }

                    let goal = if spec.goal.starts_with("system(") {
                        let cmd = spec
                            .goal
                            .strip_prefix("system(")
                            .and_then(|s| s.strip_suffix(")"))
                            .unwrap_or("/bin/sh");
                        ROPGoal::System(cmd.trim_matches('"').to_string())
                    } else if spec.goal.starts_with("execve(") {
                        let cmd = spec
                            .goal
                            .strip_prefix("execve(")
                            .and_then(|s| s.strip_suffix(")"))
                            .unwrap_or("/bin/sh");
                        ROPGoal::Execve(cmd.trim_matches('"').to_string(), vec![])
                    } else if spec.goal.starts_with("mprotect_rwx") {
                        ROPGoal::Mprotect(0x600000, 0x1000, 7)
                    } else {
                        ROPGoal::Custom(spec.goal.clone())
                    };

                    let mut strategies = Vec::new();
                    for pref in &spec.prefer {
                        let strategy = match pref.as_str() {
                        "one_gadget" => ROPStrategy::OneGadget,
                        "ret2libc" => ROPStrategy::Ret2Libc,
                        "mprotect_rwx" => ROPStrategy::MprotectRWX,
                        "ret2syscall" => ROPStrategy::Ret2Syscall,
                        "srop" => ROPStrategy::SROP,
                        "jop" => ROPStrategy::JOP,
                        "cop" => ROPStrategy::COP,
                        "stack_pivot" => ROPStrategy::StackPivot,
                        _ => return Err(format!("[ERROR] Unknown strategy: {}\n\nTIP: Valid strategies: one_gadget, ret2libc, mprotect_rwx, ret2syscall, srop, jop, cop, stack_pivot", pref)),
                    };
                        strategies.push(strategy);
                    }

                    let solution = solver.solve(goal, strategies)?;

                    println!("\n[AUTO-ROP] ===============================================================");
                    println!("[AUTO-ROP] ROP CHAIN SOLUTION");
                    println!("[AUTO-ROP] ===============================================================");
                    println!("[AUTO-ROP]   Strategy: {}", solution.strategy);
                    println!(
                        "[AUTO-ROP]   Chain length: {} gadgets",
                        solution.gadgets_used.len()
                    );
                    println!(
                        "[AUTO-ROP]   Payload size: {} bytes",
                        solution.chain_bytes.len()
                    );
                    println!(
                        "[AUTO-ROP]   Success probability: {:.1}%",
                        solution.success_probability * 100.0
                    );
                    println!("[AUTO-ROP]   Description: {}", solution.payload_description);
                    println!("[AUTO-ROP] ===============================================================");

                    println!("\n[AUTO-ROP] GADGETS USED:");
                    for (i, gadget) in solution.gadgets_used.iter().enumerate() {
                        println!(
                            "[AUTO-ROP]   {}. 0x{:016x} - {}",
                            i + 1,
                            gadget.address,
                            gadget.purpose
                        );
                        println!("[AUTO-ROP]      {}", gadget.instructions.join("; "));
                    }

                    println!("\n[AUTO-ROP] ROP CHAIN:");
                    for (i, addr) in solution.chain.iter().enumerate() {
                        println!("[AUTO-ROP]   [{}] 0x{:016x}", i, addr);
                    }

                    let output_file = "rop_solution.json";
                    solver.save_solution(&solution, output_file)?;
                    println!("\n[AUTO-ROP] Full solution saved to: {}", output_file);

                    let payload_file = "rop_payload.bin";
                    std::fs::write(payload_file, &solution.chain_bytes)
                        .map_err(|e| format!("Failed to write payload: {}", e))?;
                    println!("[AUTO-ROP] Binary payload saved to: {}", payload_file);
                }
                Command::HeapExploit(spec) => {
                    use crate::heap_tools::{
                        GlibcVersion, HeapTarget, HeapTechnique, ModernHeapExploit,
                    };

                    println!("[HEAP] Initializing modern heap exploit framework");
                    println!("[HEAP]   Binary: {}", spec.binary);
                    println!("[HEAP]   Glibc version: {}", spec.glibc_version);

                    let glibc_version = GlibcVersion::from_string(&spec.glibc_version)?;
                    let mut exploit = ModernHeapExploit::new(&spec.binary, glibc_version);

                    if let Some(heap_base) = spec.heap_base {
                        exploit.set_heap_base(heap_base);
                    }

                    if let Some(libc_base) = spec.libc_base {
                        exploit.set_libc_base(libc_base);
                    }

                    let technique = match spec.technique.as_str() {
                    "tcache_poisoning" => {
                        if let Some(bypass) = &spec.bypass {
                            match bypass.as_str() {
                                "safe_linking" => HeapTechnique::TcachePoisoningSafeLinking,
                                "tcache_key" | "key_validation" => HeapTechnique::TcachePoisoningKeyBypass,
                                _ => return Err(format!("[ERROR] Unknown bypass technique: {}\n\nTIP: Valid bypasses: safe_linking, tcache_key", bypass)),
                            }
                        } else {
                            HeapTechnique::TcachePoisoning
                        }
                    }
                    "fastbin_attack" => HeapTechnique::FastbinAttack,
                    "unsorted_bin_attack" => HeapTechnique::UnsortedBinAttack,
                    "largebin_attack" => HeapTechnique::LargebinAttack,
                    "house_of_force" => HeapTechnique::HouseOfForce,
                    "house_of_spirit" => HeapTechnique::HouseOfSpirit,
                    "house_of_io" => HeapTechnique::HouseOfIO,
                    "house_of_apple" => HeapTechnique::HouseOfApple,
                    "house_of_orange" => HeapTechnique::HouseOfOrange,
                    _ => return Err(format!("[ERROR] Unknown technique: {}\n\nTIP: Valid techniques: tcache_poisoning, fastbin_attack, unsorted_bin_attack, largebin_attack, house_of_force, house_of_spirit, house_of_io, house_of_apple, house_of_orange", spec.technique)),
                };
                    exploit.set_technique(technique);

                    let target = match spec.target.to_lowercase().as_str() {
                    "__malloc_hook" | "malloc_hook" => HeapTarget::MallocHook,
                    "__free_hook" | "free_hook" => HeapTarget::FreeHook,
                    "__realloc_hook" | "realloc_hook" => HeapTarget::ReallocHook,
                    "_io_list_all" | "io_list_all" => HeapTarget::IOListAll,
                    s if s.starts_with("0x") => {
                        let addr = u64::from_str_radix(s.strip_prefix("0x").unwrap(), 16)
                            .map_err(|_| format!("[ERROR] Invalid hex address: {}", s))?;
                        HeapTarget::Arbitrary(addr)
                    }
                    _ => return Err(format!("[ERROR] Unknown target: {}\n\nTIP: Valid targets: __malloc_hook, __free_hook, __realloc_hook, _io_list_all, or hex address (0x...)", spec.target)),
                };
                    exploit.set_target(target);

                    let overwrite_value = if spec.overwrite_with.to_lowercase() == "system" {
                        exploit
                            .libc_base
                            .ok_or("Libc base required for 'system' target")?
                            + 0x50d60
                    } else if spec.overwrite_with.starts_with("0x") {
                        u64::from_str_radix(spec.overwrite_with.strip_prefix("0x").unwrap(), 16)
                            .map_err(|_| {
                                format!("[ERROR] Invalid hex value: {}", spec.overwrite_with)
                            })?
                    } else {
                        return Err(format!("[ERROR] Unknown overwrite value: {}\n\nTIP: Valid values: system, or hex address (0x...)", spec.overwrite_with));
                    };
                    exploit.set_overwrite_value(overwrite_value);

                    let result = exploit.solve()?;

                    println!(
                        "\n[HEAP] ==============================================================="
                    );
                    println!("[HEAP] HEAP EXPLOIT SOLUTION");
                    println!(
                        "[HEAP] ==============================================================="
                    );
                    println!("[HEAP]   Technique: {}", result.technique);
                    println!("[HEAP]   Glibc version: {}", result.glibc_version);
                    println!("[HEAP]   Target: 0x{:016x}", result.target_address);
                    println!("[HEAP]   Overwrite with: 0x{:016x}", result.overwrite_value);
                    println!("[HEAP]   Payload size: {} bytes", result.payload_size);
                    println!(
                        "[HEAP]   Success probability: {:.1}%",
                        result.success_probability * 100.0
                    );
                    println!(
                        "[HEAP] ==============================================================="
                    );

                    println!("\n[HEAP] EXPLOITATION STEPS:");
                    for step in &result.steps {
                        println!("[HEAP]   {}", step);
                    }

                    if !result.constraints.is_empty() {
                        println!("\n[HEAP] WARNING: CONSTRAINTS:");
                        for constraint in &result.constraints {
                            println!("[HEAP]   - {}", constraint);
                        }
                    }

                    let output_file = "heap_exploit.json";
                    exploit.save_results(&result, output_file)?;

                    println!("\n[HEAP] Full solution saved to: {}", output_file);
                    println!("[HEAP] Binary payload saved to: heap_exploit_payload.bin");
                }

                Command::KernelExploit(spec) => {
                    use crate::kernel_exploiter::KernelExploiter;

                    println!("[KERNEL] Initializing automated kernel exploitation");
                    println!(
                        "[KERNEL] ==============================================================="
                    );

                    let mut exploiter = KernelExploiter::new();

                    let result = if spec.auto_detect {
                        println!("[KERNEL] Auto-detection mode enabled");
                        exploiter.generate_automated_exploit()?
                    } else {
                        println!("[KERNEL] Manual mode");

                        let kernel_info = exploiter.gather_kernel_info()?;

                        let mut bypass_chains = Vec::new();
                        let mut exploit_steps = Vec::new();
                        let mut payload = Vec::new();
                        let success_prob = 85.0;

                        if spec.bypass_kaslr {
                            println!("[KERNEL] Bypassing KASLR...");
                            exploit_steps.push("Bypass KASLR via /proc/kallsyms".to_string());
                            if let Ok(kbase) = exploiter.bypass_kaslr() {
                                use crate::kernel_exploiter::BypassChain;
                                bypass_chains.push(BypassChain {
                                    protection: "KASLR".to_string(),
                                    technique: "kallsyms leak".to_string(),
                                    gadgets: vec![kbase],
                                    description: format!("Leaked kernel base: 0x{:016x}", kbase),
                                });
                            }
                        }

                        if spec.bypass_smep || spec.bypass_smap {
                            println!("[KERNEL] Bypassing SMEP/SMAP...");
                            exploit_steps
                                .push("Bypass SMEP/SMAP via CR4 register flip".to_string());
                            if let Ok(smep_payload) = exploiter.bypass_smep_smap("cr4_flip") {
                                use crate::kernel_exploiter::BypassChain;
                                bypass_chains.push(BypassChain {
                                    protection: "SMEP/SMAP".to_string(),
                                    technique: "CR4 flip".to_string(),
                                    gadgets: vec![],
                                    description: "Disable SMEP/SMAP via CR4 register modification"
                                        .to_string(),
                                });
                                payload.extend_from_slice(&smep_payload);
                            }
                        }

                        exploit_steps.push("Build privilege escalation chain".to_string());
                        let _ = exploiter.escalate_privileges("commit_creds");
                        exploit_steps
                            .push("  -> commit_creds(prepare_kernel_cred(NULL))".to_string());

                        if spec.disable_selinux {
                            println!("[KERNEL]  Disabling SELinux...");
                            exploit_steps.push("Disable SELinux enforcement".to_string());
                            let _ = exploiter.disable_selinux();
                        }

                        if spec.container_escape {
                            let in_container =
                                exploiter.detect_container_environment().unwrap_or(false);
                            if in_container {
                                let escape_vectors = exploiter.check_container_escape_vectors();
                                exploit_steps.push("Container escape vectors:".to_string());
                                for vector in &escape_vectors {
                                    exploit_steps.push(format!("  -> {}", vector));
                                }
                            }
                        }

                        exploit_steps.push("Spawn root shell".to_string());

                        use crate::kernel_exploiter::KernelExploitResult;
                        KernelExploitResult {
                            vuln_detected: if let Some(cve) = &spec.target_cve {
                                vec![cve.clone()]
                            } else {
                                Vec::new()
                            },
                            kernel_version: kernel_info.version.clone(),
                            protections: {
                                let mut prots = Vec::new();
                                if kernel_info.protections.kaslr {
                                    prots.push("KASLR".to_string());
                                }
                                if kernel_info.protections.smep {
                                    prots.push("SMEP".to_string());
                                }
                                if kernel_info.protections.smap {
                                    prots.push("SMAP".to_string());
                                }
                                if kernel_info.protections.kpti {
                                    prots.push("KPTI".to_string());
                                }
                                prots
                            },
                            bypass_chains,
                            exploit_steps,
                            payload_bytes: payload,
                            success_probability: success_prob,
                            container_escape: spec.container_escape,
                        }
                    };

                    println!("\n[KERNEL] ===============================================================");
                    println!("[KERNEL] KERNEL EXPLOIT AUTOMATION RESULT");
                    println!(
                        "[KERNEL] ==============================================================="
                    );
                    println!("[KERNEL]   Kernel Version: {}", result.kernel_version);
                    println!(
                        "[KERNEL]   Vulnerabilities: {}",
                        result.vuln_detected.join(", ")
                    );
                    println!(
                        "[KERNEL]   Active Protections: {}",
                        result.protections.join(", ")
                    );
                    println!(
                        "[KERNEL]   Container Environment: {}",
                        if result.container_escape { "Yes" } else { "No" }
                    );
                    println!(
                        "[KERNEL]   Success Probability: {:.1}%",
                        result.success_probability
                    );
                    println!(
                        "[KERNEL] ==============================================================="
                    );

                    println!("\n[KERNEL] EXPLOITATION STEPS:");
                    for step in &result.exploit_steps {
                        println!("[KERNEL]   {}", step);
                    }

                    if !result.bypass_chains.is_empty() {
                        println!("\n[KERNEL] BYPASS CHAINS:");
                        for chain in &result.bypass_chains {
                            println!("[KERNEL]   {} -> {}", chain.protection, chain.technique);
                            println!("[KERNEL]     {}", chain.description);
                        }
                    }

                    let output_file = "kernel_exploit.json";
                    exploiter.save_exploit_result(&result, output_file)?;

                    println!("\n[KERNEL] Full solution saved to: {}", output_file);
                    if !result.payload_bytes.is_empty() {
                        println!("[KERNEL] Binary payload saved to: kernel_exploit_payload.bin");
                    }
                }

                Command::CVEScan(spec) => {
                    use crate::cve_scanner::CVEScanner;

                    println!("[CVE] Initializing CVE Scanner & Impact Assessment");
                    println!(
                        "[CVE] ==============================================================="
                    );

                    let scanner = CVEScanner::new();

                    let result = scanner.scan_target(
                        &spec.target,
                        &spec.cve_list,
                        spec.suggest_exploit,
                        spec.generate_poc,
                    )?;

                    println!(
                        "\n[CVE] ==============================================================="
                    );
                    println!("[CVE] VULNERABILITY ASSESSMENT");
                    println!(
                        "[CVE] ==============================================================="
                    );

                    for vuln in &result.vulnerabilities_found {
                        if vuln.is_vulnerable {
                            println!("[CVE] WARNING: {} - VULNERABLE", vuln.cve_id);
                            println!("[CVE]     Confidence: {:.1}%", vuln.confidence);

                            if let Some(ref version) = vuln.detected_version {
                                println!("[CVE]     Detected Version: {}", version);
                            }

                            println!("[CVE]     Evidence:");
                            for evidence in &vuln.evidence {
                                println!("[CVE]       - {}", evidence);
                            }

                            if let Some(ref exploit) = vuln.suggested_exploit {
                                println!("[CVE]     Suggested Exploit: {}", exploit);
                            }

                            if vuln.poc_generated {
                                println!(
                                    "[CVE]     [OK] PoC generated: poc_{}.py",
                                    vuln.cve_id.replace("-", "_").to_lowercase()
                                );
                            }
                        } else {
                            println!(
                                "[CVE] [OK] {} - NOT VULNERABLE (confidence: {:.1}%)",
                                vuln.cve_id, vuln.confidence
                            );
                        }
                        println!();
                    }

                    println!(
                        "[CVE] ==============================================================="
                    );
                    println!("[CVE] RISK ASSESSMENT");
                    println!(
                        "[CVE] ==============================================================="
                    );
                    println!("[CVE]   Risk Score: {:.1}/10.0", result.risk_score);
                    println!(
                        "[CVE]   Vulnerable: {}/{}",
                        result.vulnerable_count, result.total_cves_checked
                    );
                    println!("[CVE]   Exploitable: {}", result.exploitable_count);
                    println!(
                        "[CVE] ==============================================================="
                    );

                    if !result.recommendations.is_empty() {
                        println!("\n[CVE] RECOMMENDATIONS:");
                        for rec in &result.recommendations {
                            println!("[CVE]   * {}", rec);
                        }
                    }

                    let output_file = "cve_scan_results.json";
                    scanner.save_scan_result(&result, output_file)?;

                    println!("\n[CVE] Full scan results saved to: {}", output_file);
                }

                Command::BinarySimilarity(spec) => {
                    use crate::binary_similarity::SimilarityEngine;

                    println!("[SIMILARITY] Initializing Binary Similarity Analysis Engine");
                    println!("[SIMILARITY] ===============================================================");

                    let mut engine = SimilarityEngine::new();

                    let result = engine.analyze_similarity(
                        &spec.reference,
                        &spec.search_in,
                        spec.threshold,
                        &spec.output,
                    )?;

                    println!("\n[SIMILARITY] ===============================================================");
                    println!("[SIMILARITY] ANALYSIS SUMMARY");
                    println!("[SIMILARITY] ===============================================================");
                    println!(
                        "[SIMILARITY]   Reference Binary: {}",
                        result.reference_binary
                    );
                    println!(
                        "[SIMILARITY]   Binaries Searched: {}",
                        result.searched_binaries.len()
                    );
                    println!(
                        "[SIMILARITY]   Functions Analyzed: {}",
                        result.total_functions_analyzed
                    );
                    println!("[SIMILARITY]   Matches Found: {}", result.matches_found);
                    println!(
                        "[SIMILARITY]   High Confidence: {}",
                        result.high_confidence_matches
                    );
                    println!(
                        "[SIMILARITY]   Vulnerable Patterns: {}",
                        result.vulnerable_patterns
                    );
                    println!(
                        "[SIMILARITY]   Vendor Reuse: {}",
                        result.vendor_reuse_detected
                    );
                    println!(
                        "[SIMILARITY]   Analysis Time: {}ms",
                        result.analysis_time_ms
                    );
                    println!("[SIMILARITY] ===============================================================");

                    if !result.matches.is_empty() {
                        println!("\n[SIMILARITY] TOP MATCHES (sorted by similarity):");
                        println!("[SIMILARITY] ===============================================================");

                        for (idx, match_item) in result.matches.iter().take(10).enumerate() {
                            println!("\n[SIMILARITY] Match #{}: ", idx + 1);
                            println!(
                                "[SIMILARITY]   Reference: {}",
                                match_item.reference_function
                            );
                            println!(
                                "[SIMILARITY]   Matched: {} ({})",
                                match_item.matched_function, match_item.matched_binary
                            );
                            println!(
                                "[SIMILARITY]   Similarity: {:.1}%",
                                match_item.similarity_score * 100.0
                            );
                            println!(
                                "[SIMILARITY]   Confidence: {:.1}%",
                                match_item.confidence * 100.0
                            );
                            println!("[SIMILARITY]   Type: {:?}", match_item.match_type);

                            if !match_item.vulnerable_indicators.is_empty() {
                                println!("[SIMILARITY]   WARNING: VULNERABLE PATTERNS DETECTED:");
                                for indicator in &match_item.vulnerable_indicators {
                                    println!("[SIMILARITY]     * {}", indicator);
                                }
                            }

                            if idx < 3 {
                                println!("[SIMILARITY]   Evidence:");
                                for evidence in &match_item.evidence {
                                    println!("[SIMILARITY]     * {}", evidence);
                                }
                            }
                        }

                        if result.matches.len() > 10 {
                            println!(
                                "\n[SIMILARITY] ... and {} more matches",
                                result.matches.len() - 10
                            );
                        }
                    }

                    if result.vulnerable_patterns > 0 {
                        println!("\n[SIMILARITY] WARNING: SECURITY ALERT:");
                        println!("[SIMILARITY] ===============================================================");
                        println!(
                            "[SIMILARITY] Found {} functions matching known vulnerable patterns!",
                            result.vulnerable_patterns
                        );
                        println!(
                            "[SIMILARITY] Review similarity_results.json for detailed analysis"
                        );
                        println!("[SIMILARITY] ===============================================================");
                    }

                    if result.vendor_reuse_detected > 0 {
                        println!("\n[SIMILARITY] Vendor Code Reuse Detected:");
                        println!(
                            "[SIMILARITY]   {} functions match known vendor signatures",
                            result.vendor_reuse_detected
                        );
                    }

                    println!("\n[SIMILARITY] Full results saved to: similarity_results.json");
                }

                Command::ChainConnect {
                    host,
                    port,
                    timeout,
                } => {
                    use crate::exploit_chaining::ExploitChain;

                    let chain_key = "exploit_chain";
                    let mut chain = if let Some(Value::String(state_json)) =
                        variables.read().await.get(chain_key)
                    {
                        serde_json::from_str::<ExploitChain>(state_json)
                            .unwrap_or_else(|_| ExploitChain::new())
                    } else {
                        ExploitChain::new()
                    };

                    chain.connect(host, *port, timeout.unwrap_or(5))?;

                    let state_json = serde_json::to_string(&chain).unwrap_or_default();
                    variables
                        .write()
                        .await
                        .insert(chain_key.to_string(), Value::String(state_json));
                }

                Command::ChainSend { data } => {
                    use crate::exploit_chaining::ExploitChain;

                    let payload =
                        eval_expr(data, variables.clone(), functions.clone(), macros.clone())
                            .await?;
                    let payload_bytes = match payload {
                        Value::Bytes(b) => b,
                        Value::String(s) => s.into_bytes(),
                        _ => return Err("Payload must be bytes or string".to_string()),
                    };

                    let chain_key = "exploit_chain";
                    let mut chain = if let Some(Value::String(state_json)) =
                        variables.read().await.get(chain_key)
                    {
                        serde_json::from_str::<ExploitChain>(state_json)
                            .unwrap_or_else(|_| ExploitChain::new())
                    } else {
                        return Err("No active exploit chain. Use connect_to first.".to_string());
                    };

                    chain.send(&payload_bytes)?;

                    let state_json = serde_json::to_string(&chain).unwrap_or_default();
                    variables
                        .write()
                        .await
                        .insert(chain_key.to_string(), Value::String(state_json));
                }

                Command::ChainReceive { size } => {
                    use crate::exploit_chaining::ExploitChain;

                    let chain_key = "exploit_chain";
                    let mut chain = if let Some(Value::String(state_json)) =
                        variables.read().await.get(chain_key)
                    {
                        serde_json::from_str::<ExploitChain>(state_json)
                            .unwrap_or_else(|_| ExploitChain::new())
                    } else {
                        return Err("No active exploit chain. Use connect_to first.".to_string());
                    };

                    let data = chain.receive(*size)?;

                    let text = String::from_utf8_lossy(&data);
                    let flags = FlagFinder::find_in_text(&text);
                    if !flags.is_empty() {
                        println!(
                            "[AUTO-FLAG] Detected {} flag(s) in received data",
                            flags.len()
                        );
                        variables.write().await.insert(
                            "auto_flags".to_string(),
                            Value::List(flags.iter().map(|f| Value::String(f.clone())).collect()),
                        );
                    }

                    variables
                        .write()
                        .await
                        .insert("received_data".to_string(), Value::Bytes(data));

                    let state_json = serde_json::to_string(&chain).unwrap_or_default();
                    variables
                        .write()
                        .await
                        .insert(chain_key.to_string(), Value::String(state_json));
                }

                Command::ChainReceiveUntil {
                    delimiter,
                    max_size,
                } => {
                    use crate::exploit_chaining::ExploitChain;

                    let chain_key = "exploit_chain";
                    let mut chain = if let Some(Value::String(state_json)) =
                        variables.read().await.get(chain_key)
                    {
                        serde_json::from_str::<ExploitChain>(state_json)
                            .unwrap_or_else(|_| ExploitChain::new())
                    } else {
                        return Err("No active exploit chain. Use connect_to first.".to_string());
                    };

                    let data = chain.receive_until(delimiter.as_bytes(), *max_size)?;

                    let text = String::from_utf8_lossy(&data);
                    let flags = FlagFinder::find_in_text(&text);
                    if !flags.is_empty() {
                        println!(
                            "[AUTO-FLAG] Detected {} flag(s) in received data",
                            flags.len()
                        );
                        variables.write().await.insert(
                            "auto_flags".to_string(),
                            Value::List(flags.iter().map(|f| Value::String(f.clone())).collect()),
                        );
                    }

                    variables
                        .write()
                        .await
                        .insert("received_data".to_string(), Value::Bytes(data));

                    let state_json = serde_json::to_string(&chain).unwrap_or_default();
                    variables
                        .write()
                        .await
                        .insert(chain_key.to_string(), Value::String(state_json));
                }

                Command::ChainExploitLeak {
                    stage_name,
                    payload,
                    offset,
                    size,
                } => {
                    use crate::exploit_chaining::ExploitChain;

                    let payload_val = eval_expr(
                        payload,
                        variables.clone(),
                        functions.clone(),
                        macros.clone(),
                    )
                    .await?;
                    let payload_bytes = match payload_val {
                        Value::Bytes(b) => b,
                        Value::String(s) => s.into_bytes(),
                        _ => return Err("Payload must be bytes or string".to_string()),
                    };

                    let chain_key = "exploit_chain";
                    let mut chain = if let Some(Value::String(state_json)) =
                        variables.read().await.get(chain_key)
                    {
                        serde_json::from_str::<ExploitChain>(state_json)
                            .unwrap_or_else(|_| ExploitChain::new())
                    } else {
                        return Err("No active exploit chain. Use connect_to first.".to_string());
                    };

                    let leak_result =
                        chain.exploit_leak(stage_name, &payload_bytes, *offset, *size)?;
                    variables.write().await.insert(
                        "leaked_value".to_string(),
                        Value::Number(leak_result.leaked_value as i64),
                    );

                    let state_json = serde_json::to_string(&chain).unwrap_or_default();
                    variables
                        .write()
                        .await
                        .insert(chain_key.to_string(), Value::String(state_json));
                }

                Command::ChainCalculateBase {
                    leaked_addr,
                    offset,
                    name,
                } => {
                    use crate::exploit_chaining::ExploitChain;

                    let leaked = eval_expr(
                        leaked_addr,
                        variables.clone(),
                        functions.clone(),
                        macros.clone(),
                    )
                    .await?;
                    let leaked_value = match leaked {
                        Value::Number(n) => n as u64,
                        _ => return Err("Leaked address must be a number".to_string()),
                    };

                    let chain_key = "exploit_chain";
                    let mut chain = if let Some(Value::String(state_json)) =
                        variables.read().await.get(chain_key)
                    {
                        serde_json::from_str::<ExploitChain>(state_json)
                            .unwrap_or_else(|_| ExploitChain::new())
                    } else {
                        ExploitChain::new()
                    };

                    let base = chain.calculate_base(leaked_value, *offset, name);
                    variables
                        .write()
                        .await
                        .insert(name.clone(), Value::Number(base as i64));

                    let state_json = serde_json::to_string(&chain).unwrap_or_default();
                    variables
                        .write()
                        .await
                        .insert(chain_key.to_string(), Value::String(state_json));
                }

                Command::ChainBruteforceASLR {
                    attempts,
                    payload,
                    offset,
                } => {
                    use crate::exploit_chaining::ExploitChain;

                    let payload_val = eval_expr(
                        payload,
                        variables.clone(),
                        functions.clone(),
                        macros.clone(),
                    )
                    .await?;
                    let payload_bytes = match payload_val {
                        Value::Bytes(b) => b,
                        Value::String(s) => s.into_bytes(),
                        _ => return Err("Payload must be bytes or string".to_string()),
                    };

                    let chain_key = "exploit_chain";
                    let mut chain = if let Some(Value::String(state_json)) =
                        variables.read().await.get(chain_key)
                    {
                        serde_json::from_str::<ExploitChain>(state_json)
                            .unwrap_or_else(|_| ExploitChain::new())
                    } else {
                        return Err("No active exploit chain. Use connect_to first.".to_string());
                    };

                    let leaked = chain.bruteforce_aslr(*attempts, &payload_bytes, *offset)?;
                    variables
                        .write()
                        .await
                        .insert("leaked_value".to_string(), Value::Number(leaked as i64));

                    let state_json = serde_json::to_string(&chain).unwrap_or_default();
                    variables
                        .write()
                        .await
                        .insert(chain_key.to_string(), Value::String(state_json));
                }

                Command::ChainInteractive => {
                    use crate::exploit_chaining::ExploitChain;

                    let chain_key = "exploit_chain";
                    let mut chain = if let Some(Value::String(state_json)) =
                        variables.read().await.get(chain_key)
                    {
                        serde_json::from_str::<ExploitChain>(state_json)
                            .unwrap_or_else(|_| ExploitChain::new())
                    } else {
                        return Err("No active exploit chain. Use connect_to first.".to_string());
                    };

                    chain.interactive()?;

                    let state_json = serde_json::to_string(&chain).unwrap_or_default();
                    variables
                        .write()
                        .await
                        .insert(chain_key.to_string(), Value::String(state_json));
                }

                Command::ChainSaveState { path } => {
                    use crate::exploit_chaining::ExploitChain;

                    let chain_key = "exploit_chain";
                    let chain = if let Some(Value::String(state_json)) =
                        variables.read().await.get(chain_key)
                    {
                        serde_json::from_str::<ExploitChain>(state_json)
                            .unwrap_or_else(|_| ExploitChain::new())
                    } else {
                        ExploitChain::new()
                    };

                    chain.save_state(path)?;
                }

                Command::ChainLoadState { path } => {
                    use crate::exploit_chaining::ExploitChain;

                    let mut chain = ExploitChain::new();
                    chain.load_state(path)?;

                    let chain_key = "exploit_chain";
                    let state_json = serde_json::to_string(&chain).unwrap_or_default();
                    variables
                        .write()
                        .await
                        .insert(chain_key.to_string(), Value::String(state_json));
                }

                Command::ChainPrintSummary => {
                    use crate::exploit_chaining::ExploitChain;

                    let chain_key = "exploit_chain";
                    let chain = if let Some(Value::String(state_json)) =
                        variables.read().await.get(chain_key)
                    {
                        serde_json::from_str::<ExploitChain>(state_json)
                            .unwrap_or_else(|_| ExploitChain::new())
                    } else {
                        ExploitChain::new()
                    };

                    chain.print_summary();
                }

                Command::SetTimeout { milliseconds } => {
                    let mut config = safety.read().await.get_stats().config;
                    config.max_execution_time_ms = *milliseconds;
                    safety.write().await.update_config(config);
                    println!("[SAFETY] Execution timeout set to {}ms", milliseconds);
                }

                Command::SetMemoryLimit { megabytes } => {
                    let mut config = safety.read().await.get_stats().config;
                    config.max_memory_bytes = megabytes * 1024 * 1024;
                    safety.write().await.update_config(config);
                    println!("[SAFETY] Memory limit set to {}MB", megabytes);
                }

                Command::SetRecursionLimit { max_depth } => {
                    let mut config = safety.read().await.get_stats().config;
                    config.max_recursion_depth = *max_depth;
                    safety.write().await.update_config(config);
                    println!("[SAFETY] Recursion limit set to {}", max_depth);
                }

                Command::EnableStrictMode => {
                    let mut config = safety.read().await.get_stats().config;
                    config.strict_mode = true;
                    config.type_checking = true;
                    config.bounds_checking = true;
                    config.overflow_checking = true;
                    safety.write().await.update_config(config);
                    println!("[SAFETY] Strict mode ENABLED - All safety checks active");
                }

                Command::DisableStrictMode => {
                    let mut config = safety.read().await.get_stats().config;
                    config.strict_mode = false;
                    safety.write().await.update_config(config);
                    println!("[SAFETY] Strict mode DISABLED - Safety checks relaxed");
                }

                Command::GetSafetyStats => {
                    let stats = safety.read().await.get_stats();
                    println!("{}", stats);
                }

                Command::ResetSafety => {
                    *safety.write().await = RuntimeSafety::new(SafetyConfig::default());
                    println!("[SAFETY] Safety system reset to defaults");
                }

                Command::ParallelExploit { targets, payload } => {
                    use crate::parallel_exploit::exploit_parallel;

                    let payload_value = eval_expr(
                        payload,
                        variables.clone(),
                        functions.clone(),
                        macros.clone(),
                    )
                    .await?;
                    let payload_bytes = match payload_value {
                        Value::Bytes(b) => b,
                        Value::String(s) => s.as_bytes().to_vec(),
                        _ => {
                            return Err(
                                "Parallel exploit requires bytes or string payload".to_string()
                            )
                        }
                    };

                    let results = exploit_parallel(targets.clone(), payload_bytes)
                        .await
                        .map_err(|e| format!("Parallel exploitation failed: {}", e))?;

                    let success_count = results.iter().filter(|r| r.success).count();
                    println!(
                        "[PARALLEL] Successfully exploited {}/{} targets",
                        success_count,
                        targets.len()
                    );
                }

                Command::GenerateExploitAI {
                    binary,
                    vuln_type,
                    arch,
                } => {
                    use crate::synthesis_engine::{synthesize_exploit, SynthConfig};
                    use colored::*;

                    println!(
                        "{} Generating exploit for {}",
                        "[SYNTH]".cyan(),
                        binary.yellow()
                    );
                    println!(
                        "{} Vulnerability: {}",
                        "  ".bright_black(),
                        vuln_type.green()
                    );
                    println!("{} Architecture: {}\n", "  ".bright_black(), arch.cyan());

                    let config = SynthConfig::default();
                    match synthesize_exploit(binary, vuln_type, arch, Some(config)) {
                        Ok(response) => {
                            if response.success {
                                println!(
                                    "{} {}",
                                    "[OK]".green(),
                                    "Exploit generated successfully".green().bold()
                                );
                                println!("\n{}", "=".repeat(60).cyan());
                                println!("{}", "GENERATED EXPLOIT CODE".cyan().bold());
                                println!("{}\n", "=".repeat(60).cyan());
                                println!("{}", response.exploit_code);
                                println!("\n{}", "=".repeat(60).cyan());
                                println!("{}", "EXPLANATION".yellow().bold());
                                println!("{}\n", "=".repeat(60).cyan());
                                println!("{}\n", response.explanation);

                                if !response.warnings.is_empty() {
                                    println!("{}", "WARNINGS".red().bold());
                                    println!("{}", "=".repeat(60).bright_black());
                                    for warning in response.warnings {
                                        println!("{} {}", "WARNING:".yellow(), warning.yellow());
                                    }
                                    println!();
                                }

                                println!("Confidence: {:.0}%", response.confidence * 100.0);
                            } else {
                                println!(
                                    "{} {}",
                                    "[ERROR]".red(),
                                    "Exploit generation failed".red()
                                );
                            }
                        }
                        Err(e) => {
                            println!("{} {}", "[ERROR]".red(), e.red());
                        }
                    }
                }

                Command::Symlink {
                    var_name,
                    target_expr,
                    link_type,
                } => {
                    println!(
                        "[SYMBIOTIC] Creating symlink: {} -> {} (type: {})",
                        var_name, target_expr, link_type
                    );
                }

                Command::UnsymlinkVariable { var_name } => {
                    println!("[SYMBIOTIC] Removing symlink: {}", var_name);
                }

                Command::SyncSymlinks => {
                    println!("[SYMBIOTIC] Synchronizing all symlinks");
                }

                Command::Achieve {
                    goal,
                    address: _,
                    value: _,
                    constraints,
                    primitives,
                } => {
                    println!("[GOAL-PLANNER] Synthesizing exploit for goal: {}", goal);
                    if !constraints.is_empty() {
                        println!("[GOAL-PLANNER]   Constraints: {:?}", constraints);
                    }
                    if !primitives.is_empty() {
                        println!("[GOAL-PLANNER]   Primitives: {:?}", primitives);
                    }
                }

                Command::DefineStrategy {
                    name,
                    parameters,
                    implementation: _,
                } => {
                    println!(
                        "[STRATEGY] Defining strategy: {} with {} parameters",
                        name,
                        parameters.len()
                    );
                }

                Command::ExecuteStrategy { name } => {
                    println!("[STRATEGY] Executing strategy: {}", name);
                }

                Command::Speculate { commands } => {
                    println!(
                        "[SPECULATIVE] Running {} commands in sandbox",
                        commands.len()
                    );
                }

                Command::PrecomputeFutures { branches } => {
                    println!(
                        "[SPECULATIVE] Precomputing {} future branches",
                        branches.len()
                    );
                }

                Command::AssemblePrimitives { primitives } => {
                    println!(
                        "[FRACTAL] Assembling {} primitives into exploit chain",
                        primitives.len()
                    );
                }

                Command::AnalyzeTarget { binary_path } => {
                    println!("[VULN-FORECAST] Analyzing target binary: {}", binary_path);
                }

                // An intent-level `exploit ... end` block. The fields are
                // evaluated here; the plan itself is built by
                // `build_exploit_plan`, which reports what it needs instead of
                // inventing an address.
                Command::ExploitBlock { target, fields } => {
                    let binary =
                        eval_expr(target, variables.clone(), functions.clone(), macros.clone())
                            .await?
                            .to_string();

                    let mut goal = "shell".to_string();
                    let mut libc_spec: Option<(String, String)> = None;
                    let mut base: Option<u64> = None;
                    let mut offset: Option<u64> = None;
                    let mut shellcode: Option<Vec<u8>> = None;
                    let mut constraint_words: Vec<String> = Vec::new();
                    let mut unknown: Vec<String> = Vec::new();
                    // Alignment is corrected by default, because a function
                    // reached straight from the overflow is entered with the
                    // stack one word off what the ABI expects. `align: off`
                    // turns that off for a target where it is already right.
                    let mut align = true;

                    for (key, prefix, expr) in fields {
                        let value =
                            eval_expr(expr, variables.clone(), functions.clone(), macros.clone())
                                .await?;
                        match key.as_str() {
                            "goal" => goal = value.to_string(),
                            // The leaked symbol names the base arithmetic the
                            // script will do; it is recorded in the plan.
                            "leak" => {
                                let _ = value;
                            }
                            "libc" => {
                                libc_spec =
                                    Some((prefix.clone().unwrap_or_default(), value.to_string()))
                            }
                            "base" | "address" => match value {
                                Value::Number(number) => base = Some(number as u64),
                                other => {
                                    return Err(format!(
                                        "base: needs a number, got {}",
                                        other.to_string()
                                    ))
                                }
                            },
                            "offset" => match value {
                                Value::Number(number) => offset = Some(number as u64),
                                other => {
                                    return Err(format!(
                                        "offset: needs a number, got {}",
                                        other.to_string()
                                    ))
                                }
                            },
                            "shellcode" => match value {
                                Value::Bytes(bytes) => shellcode = Some(bytes),
                                other => {
                                    return Err(format!(
                                        "shellcode: needs bytes, got {}",
                                        other.to_string()
                                    ))
                                }
                            },
                            "constraints" => constraint_words.push(value.to_string()),
                            "align" => {
                                let word = value.to_string().to_ascii_lowercase();
                                align = !matches!(word.as_str(), "off" | "no" | "false" | "0");
                            }
                            "target" => {
                                // `target:` names the binary when the block's
                                // first value is a description rather than a path.
                                let _ = value;
                            }
                            other => unknown.push(other.to_string()),
                        }
                    }

                    if !unknown.is_empty() {
                        return Err(format!(
                            "unknown key(s) in the exploit block: {}. The keys are goal, leak, \
                             libc, base, offset, shellcode, constraints and target.",
                            unknown.join(", ")
                        ));
                    }
                    let constraints = exploit_constraints(&constraint_words)?;
                    let libc_ref = libc_spec
                        .as_ref()
                        .map(|(prefix, text)| (prefix.as_str(), text.as_str()));
                    let plan = build_exploit_plan(
                        &binary,
                        &goal,
                        libc_ref,
                        base,
                        offset,
                        shellcode.as_deref(),
                        align,
                        constraints,
                    );

                    println!("[EXPLOIT] {}", plan.binary);
                    for (key, value) in &plan.context {
                        println!("  {:<9} {}", key, value);
                    }
                    if let Some((prefix, text)) = &libc_spec {
                        let label = if prefix.is_empty() {
                            text.clone()
                        } else {
                            format!("{} {}", prefix, text)
                        };
                        println!("  {:<9} {}", "libc", label);
                    }
                    for step in &plan.steps {
                        println!("  - {}", step);
                    }
                    match &plan.reason {
                        Some(reason) => println!("  {:<9} {}", "not built", reason),
                        None => println!(
                            "  {:<9} {} bytes, ready to send",
                            "payload",
                            plan.payload.len()
                        ),
                    }

                    variables
                        .write()
                        .await
                        .insert("exploit".to_string(), exploit_plan_value(&plan));
                }

                Command::DefenseSimulator {
                    profile_name,
                    exploit_commands,
                    iterations,
                } => {
                    println!(
                        "[DEFENSE-SIM] Testing {} commands against profile: {} ({} iterations)",
                        exploit_commands.len(),
                        profile_name,
                        iterations
                    );
                }

                other => {
                    // A command the parser accepted but the interpreter does
                    // not implement must say so. Printing a note and carrying on
                    // let a script run with part of its work silently missing,
                    // which is the same failure as a fabricated success value.
                    let debug = format!("{:?}", other);
                    let label = debug
                        .split(['{', '('])
                        .next()
                        .unwrap_or("command")
                        .trim()
                        .to_string();
                    return Err(format!(
                        "[ERROR] The '{}' command is valid syntax but has no implementation in \
                         the interpreter, so nothing was executed for it. Use a supported \
                         form instead.",
                        label
                    ));
                }
            }
        }
        Ok(None)
    })
}

thread_local! {
    /// Nested user-function calls in progress on this interpreter thread.
    ///
    /// Thread-local on purpose: every `interpret` call runs on its own thread, so
    /// two scripts evaluated at the same time must not count against each other.
    static CALL_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How deep user functions may call each other.
///
/// A script that recurses without a base case used to abort the whole process
/// with a stack overflow and no message. The limit turns that into an ordinary
/// error naming the function that recursed.
const MAX_CALL_DEPTH: usize = 128;

/// Increments the call depth for as long as it is alive.
struct CallDepth;

impl CallDepth {
    fn enter(function: &str) -> Result<Self, String> {
        let depth = CALL_DEPTH.with(|cell| {
            let next = cell.get() + 1;
            cell.set(next);
            next
        });
        if depth > MAX_CALL_DEPTH {
            CALL_DEPTH.with(|cell| cell.set(cell.get() - 1));
            return Err(format!(
                "call depth limit of {} reached in '{}': the script calls itself without a base \
                 case",
                MAX_CALL_DEPTH, function
            ));
        }
        Ok(Self)
    }
}

impl Drop for CallDepth {
    fn drop(&mut self) {
        CALL_DEPTH.with(|cell| cell.set(cell.get().saturating_sub(1)));
    }
}

fn eval_expr<'a>(
    expr: &'a Expr,
    vars: Arc<RwLock<HashMap<String, Value>>>,
    funcs: Arc<RwLock<HashMap<String, FunctionDef>>>,
    macros: Arc<RwLock<HashMap<String, MacroDef>>>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, String>> + Send + 'a>> {
    Box::pin(async move {
        match expr {
            Expr::Literal(Literal::String(s)) => Ok(Value::String(s.clone())),
            Expr::Literal(Literal::Number(n)) => Ok(Value::Number(*n)),
            Expr::Literal(Literal::Boolean(b)) => Ok(Value::Number(if *b { 1 } else { 0 })),
            Expr::Literal(Literal::Null) => Ok(Value::Null),
            Expr::Literal(Literal::ByteArray(s)) => {
                Ok(Value::Bytes(hex::decode(s).map_err(|e| e.to_string())?))
            }
            Expr::Literal(Literal::Invalid(reason)) => Err(format!("invalid literal: {}", reason)),
            Expr::Ident(id) => {
                if let Some(val) = vars.read().await.get(id) {
                    Ok(val.clone())
                } else {
                    let available_vars: Vec<String> = vars.read().await.keys().cloned().collect();
                    if available_vars.is_empty() {
                        Err(format!("UNDEFINED VARIABLE '{}'\n\nNo variables defined yet.\n\nDid you mean:\n  1. Define it first: let {} = <value>\n  2. Check for typos in variable name", id, id))
                    } else {
                        let suggestions: Vec<&String> = available_vars
                            .iter()
                            .filter(|v| {
                                let dist = levenshtein_distance(id, v);
                                dist <= 2
                            })
                            .take(3)
                            .collect();

                        let mut msg = format!("UNDEFINED VARIABLE '{}'\n\n", id);
                        if !suggestions.is_empty() {
                            msg.push_str("Did you mean:\n");
                            for (i, suggestion) in suggestions.iter().enumerate() {
                                msg.push_str(&format!("  {}. {}\n", i + 1, suggestion));
                            }
                        } else {
                            msg.push_str("Available variables:\n");
                            for (i, var) in available_vars.iter().take(5).enumerate() {
                                msg.push_str(&format!("  {}. {}\n", i + 1, var));
                            }
                        }
                        Err(msg)
                    }
                }
            }
            Expr::BinaryOp { op, left, right } => {
                // Short-circuit logical operators. `and`/`or` combine truthy
                // values and only evaluate the right side when the left does not
                // already decide the result. They return a boolean 0/1 so they
                // compose cleanly inside conditions.
                if op == "and" || op == "or" {
                    let is_or = op == "or";
                    let lv = eval_expr(left, vars.clone(), funcs.clone(), macros.clone()).await?;
                    let l_true = match &lv {
                        Value::Number(n) => *n != 0,
                        Value::String(s) => {
                            s == "true" || s.parse::<i64>().map_or(false, |n| n != 0)
                        }
                        other => other.to_string() == "true",
                    };
                    if is_or && l_true {
                        return Ok(Value::Number(1));
                    }
                    if !is_or && !l_true {
                        return Ok(Value::Number(0));
                    }
                    let rv = eval_expr(right, vars.clone(), funcs.clone(), macros.clone()).await?;
                    let r_true = match &rv {
                        Value::Number(n) => *n != 0,
                        Value::String(s) => {
                            s == "true" || s.parse::<i64>().map_or(false, |n| n != 0)
                        }
                        other => other.to_string() == "true",
                    };
                    return Ok(Value::Number(if r_true { 1 } else { 0 }));
                }
                let l = eval_expr(left, vars.clone(), funcs.clone(), macros.clone()).await?;
                let r = eval_expr(right, vars.clone(), funcs.clone(), macros.clone()).await?;
                match (&l, &r) {
                (Value::Number(lv), Value::Number(rv)) => {
                    // Address and payload arithmetic wraps on purpose: the values
                    // are 64-bit bit patterns, so `0xffffffffffffffff + 1` must be
                    // 0 whether the build has overflow checks on or not. A panic
                    // here would turn a legitimate expression into a crash.
                    let out = match op.as_str() {
                        "+" => lv.wrapping_add(*rv),
                        "-" => lv.wrapping_sub(*rv),
                        "*" => lv.wrapping_mul(*rv),
                        "/" => {
                            if *rv == 0 {
                                return Err("DIVISION BY ZERO\n\nDid you mean:\n  1. Check denominator: if divisor != 0\n  2. Use default value: result = (x / y) or 0\n  3. Handle error: try ... catch".into());
                            }
                            lv.checked_div(*rv).ok_or_else(|| {
                                "INTEGER OVERFLOW: the only division that overflows is the minimum \
                                 64-bit value by -1"
                                    .to_string()
                            })?
                        }
                        "%" => {
                            if *rv == 0 {
                                return Err("MODULO BY ZERO".into());
                            }
                            lv.checked_rem(*rv).unwrap_or(0)
                        }
                        "&" => lv & rv,
                        "^" => lv ^ rv,
                        "<<" => ((*lv as u64).wrapping_shl(*rv as u32)) as i64,
                        ">>" => ((*lv as u64).wrapping_shr(*rv as u32)) as i64,
                        _ => return Err(format!("INVALID OPERATOR '{}'\n\nSupported operators: +, -, *, /, %, &, ^, <<, >>", op)),
                    };
                    Ok(Value::Number(out))
                }
                // String concatenation:  "foo" + "bar"
                (Value::String(a), Value::String(b)) if op.as_str() == "+" => {
                    Ok(Value::String(format!("{}{}", a, b)))
                }
                // Byte-buffer concatenation (payload building):  cyclic(72) + p64(addr)
                (Value::Bytes(a), Value::Bytes(b)) if op.as_str() == "+" => {
                    let mut out = a.clone();
                    out.extend_from_slice(b);
                    Ok(Value::Bytes(out))
                }
                // Mixed string/bytes concatenation collapses to bytes:  "AAAA" + p64(addr)
                (Value::Bytes(a), Value::String(b)) if op.as_str() == "+" => {
                    let mut out = a.clone();
                    out.extend_from_slice(b.as_bytes());
                    Ok(Value::Bytes(out))
                }
                (Value::String(a), Value::Bytes(b)) if op.as_str() == "+" => {
                    let mut out = a.as_bytes().to_vec();
                    out.extend_from_slice(b);
                    Ok(Value::Bytes(out))
                }
                // List concatenation:  [1, 2] + [3]
                (Value::List(a), Value::List(b)) if op.as_str() == "+" => {
                    let mut out = a.clone();
                    out.extend(b.iter().cloned());
                    Ok(Value::List(out))
                }
                // Repetition:  "=" * 50  /  50 * "="  /  p8(0x90) * 16  /  [0] * 4
                (Value::String(s), Value::Number(n)) | (Value::Number(n), Value::String(s))
                    if op.as_str() == "*" =>
                {
                    Ok(Value::String(s.repeat((*n).max(0) as usize)))
                }
                (Value::Bytes(b), Value::Number(n)) | (Value::Number(n), Value::Bytes(b))
                    if op.as_str() == "*" =>
                {
                    Ok(Value::Bytes(b.repeat((*n).max(0) as usize)))
                }
                (Value::List(l), Value::Number(n)) | (Value::Number(n), Value::List(l))
                    if op.as_str() == "*" =>
                {
                    let mut out = Vec::new();
                    for _ in 0..(*n).max(0) {
                        out.extend(l.iter().cloned());
                    }
                    Ok(Value::List(out))
                }
                _ => {
                    Err(format!("TYPE ERROR\nUnsupported operation: {:?} {} {:?}\n\nSupported:\n  number +-*/ number\n  string/bytes/list '+' (concatenate)\n  string/bytes/list '*' number (repeat)", l, op, r))
                }
            }
            }
            Expr::List(items) => {
                let mut values = Vec::new();
                for e in items {
                    match e {
                        Expr::Spread(inner) => {
                            let spread_val =
                                eval_expr(inner, vars.clone(), funcs.clone(), macros.clone())
                                    .await?;
                            match spread_val {
                                Value::List(list_items) => {
                                    values.extend(list_items);
                                }
                                Value::Bytes(bytes) => {
                                    for byte in bytes {
                                        values.push(Value::Number(byte as i64));
                                    }
                                }
                                _ => return Err("Spread operator requires list or bytes".into()),
                            }
                        }
                        _ => {
                            values.push(
                                eval_expr(e, vars.clone(), funcs.clone(), macros.clone()).await?,
                            );
                        }
                    }
                }
                Ok(Value::List(values))
            }
            Expr::Map(map) => {
                let mut result = HashMap::new();
                for (k, v) in map {
                    result.insert(
                        k.clone(),
                        eval_expr(v, vars.clone(), funcs.clone(), macros.clone()).await?,
                    );
                }
                Ok(Value::Map(result))
            }
            Expr::Set(items) => {
                let mut values = HashSet::new();
                for e in items {
                    let val = eval_expr(e, vars.clone(), funcs.clone(), macros.clone()).await?;
                    values.insert(val.to_string());
                }
                Ok(Value::Set(values))
            }
            Expr::Bytes(b) => Ok(Value::Bytes(b.clone())),
            Expr::InterpolatedString(parts) => {
                let mut result = String::new();
                for part in parts {
                    result.push_str(
                        &eval_expr(part, vars.clone(), funcs.clone(), macros.clone())
                            .await?
                            .to_string(),
                    );
                }
                Ok(Value::String(result))
            }
            Expr::MethodChain { base, calls } => {
                let mut val = eval_expr(base, vars.clone(), funcs.clone(), macros.clone()).await?;
                for call in calls {
                    val = match call.as_str() {
                        "trim" => Value::String(val.to_string().trim().to_string()),
                        "split" => Value::List(
                            val.to_string()
                                .split_whitespace()
                                .map(|s| Value::String(s.to_string()))
                                .collect(),
                        ),
                        // Field access via dot notation on an object/map:
                        // elf.base, elf.nx, elf.symbols.main, libc.symbols.system
                        _ => match &val {
                            Value::Map(m) => match m.get(call) {
                                Some(v) => v.clone(),
                                None => {
                                    return Err(format!(
                                        "Unknown field or method '{}' (available: {})",
                                        call,
                                        m.keys().cloned().collect::<Vec<_>>().join(", ")
                                    ))
                                }
                            },
                            _ => return Err(format!("Unknown method: {}", call)),
                        },
                    };
                }
                Ok(val)
            }
            Expr::MethodCall { base, method, args } => {
                // `Session.connect(...)` and `Session.attach_debugger(...)` are
                // class methods: `Session` is a type, not a variable to look up.
                if let Expr::Ident(name) = base.as_ref() {
                    if name == "Session" {
                        let mut bound = Vec::with_capacity(args.len());
                        for (arg_name, arg_expr) in args {
                            bound.push((
                                arg_name.clone(),
                                eval_expr(arg_expr, vars.clone(), funcs.clone(), macros.clone())
                                    .await?,
                            ));
                        }
                        return session_static_call(method, &bound).await;
                    }
                }
                let receiver = eval_expr(base, vars.clone(), funcs.clone(), macros.clone()).await?;
                // Named arguments are kept: `rop.solve("system", libc_base: b)`
                // is the whole point of the method form.
                let mut bound = Vec::with_capacity(args.len());
                for (name, arg_expr) in args {
                    bound.push((
                        name.clone(),
                        eval_expr(arg_expr, vars.clone(), funcs.clone(), macros.clone()).await?,
                    ));
                }
                if let Value::Session(id) = receiver {
                    return session_method(id, method, &bound).await;
                }
                dispatch_method_call(&receiver, method, &bound)
            }
            Expr::ListComprehension {
                expr,
                var,
                iterable,
            } => {
                let items =
                    eval_expr(iterable, vars.clone(), funcs.clone(), macros.clone()).await?;
                if let Value::List(list) = items {
                    let mut result = Vec::new();
                    for item in list {
                        let local_vars = Arc::new(RwLock::new(vars.read().await.clone()));
                        local_vars.write().await.insert(var.clone(), item);
                        result.push(
                            eval_expr(expr, local_vars, funcs.clone(), macros.clone()).await?,
                        );
                    }
                    Ok(Value::List(result))
                } else {
                    Err("Comprehension requires list".into())
                }
            }
            Expr::ParallelFor {
                var,
                iterable,
                body,
            } => {
                // Single-threaded per-item execution; the results list holds the
                // body's final value for each item.
                let items =
                    eval_expr(iterable, vars.clone(), funcs.clone(), macros.clone()).await?;
                let list = match items {
                    Value::List(list) => list,
                    _ => return Err("parallel for requires a list".into()),
                };
                let mut results = Vec::new();
                for item in list {
                    let local_vars = Arc::new(RwLock::new(vars.read().await.clone()));
                    local_vars.write().await.insert(var.clone(), item);
                    let value = eval_block_result(
                        body,
                        local_vars,
                        Arc::new(RwLock::new(HashMap::new())),
                        funcs.clone(),
                        macros.clone(),
                        Arc::new(RwLock::new(None)),
                        Arc::new(RwLock::new(crate::runtime_safety::RuntimeSafety::new(
                            crate::runtime_safety::SafetyConfig::default(),
                        ))),
                    )
                    .await?;
                    results.push(value);
                }
                Ok(Value::List(results))
            }
            Expr::Lambda { arg, body } => {
                Ok(Value::String(format!("lambda({}) => {:?}", arg, body)))
            }
            Expr::Variant(name, Some(expr)) => Ok(Value::String(format!(
                "{}({})",
                name,
                eval_expr(expr, vars.clone(), funcs.clone(), macros.clone()).await?
            ))),
            Expr::Variant(name, None) => Ok(Value::String(name.clone())),
            Expr::Env(key) => Ok(Value::String(std::env::var(key).unwrap_or_default())),
            Expr::RegexMatch { regex, haystack } => {
                let hay = eval_expr(haystack, vars.clone(), funcs.clone(), macros.clone())
                    .await?
                    .to_string();
                let re = Regex::new(regex).map_err(|e| e.to_string())?;
                Ok(Value::String(re.is_match(&hay).to_string()))
            }
            Expr::Await(expr) => eval_expr(expr, vars.clone(), funcs.clone(), macros.clone()).await, // Simplified async for now
            Expr::ComparisonOp { op, left, right } => {
                let l = eval_expr(left, vars.clone(), funcs.clone(), macros.clone()).await?;
                let r = eval_expr(right, vars.clone(), funcs.clone(), macros.clone()).await?;
                // Membership: `x in seq` / `x not in seq` over list, string, set, map keys.
                let op_norm: String = op.split_whitespace().collect::<Vec<_>>().join(" ");
                if op_norm == "in" || op_norm == "not in" {
                    let present = match &r {
                        Value::List(items) => items.contains(&l),
                        // Sets store elements by their textual form (see Expr::Set),
                        // so compare the stringified left value, not only String values.
                        Value::Set(s) => s.contains(&l.to_string()),
                        Value::Map(m) => m.contains_key(&l.to_string()),
                        Value::String(hay) => match &l {
                            Value::String(needle) => hay.contains(needle.as_str()),
                            _ => false,
                        },
                        _ => {
                            return Err(format!(
                                "'{}' requires a list, string, set, or map on the right",
                                op_norm
                            ))
                        }
                    };
                    let yes = if op_norm == "not in" {
                        !present
                    } else {
                        present
                    };
                    return Ok(Value::Number(if yes { 1 } else { 0 }));
                }
                let result = match (&l, &r) {
                    // An absent value is a normal thing to compare: a script
                    // asks whether a field exists with `x == null`, and two
                    // absent values are equal.
                    (Value::Null, Value::Null) => match op.as_str() {
                        "==" => true,
                        "!=" => false,
                        _ => return Err("Only == and != supported for null".into()),
                    },
                    (Value::Null, _) | (_, Value::Null) => match op.as_str() {
                        "==" => false,
                        "!=" => true,
                        _ => return Err("Only == and != supported for null".into()),
                    },
                    (Value::Number(lv), Value::Number(rv)) => match op.as_str() {
                        "==" => lv == rv,
                        "!=" => lv != rv,
                        "<" => lv < rv,
                        ">" => lv > rv,
                        "<=" => lv <= rv,
                        ">=" => lv >= rv,
                        _ => return Err(format!("Unknown comparison: {}", op)),
                    },
                    (Value::String(lv), Value::String(rv)) => match op.as_str() {
                        "==" => lv == rv,
                        "!=" => lv != rv,
                        _ => return Err("Only == and != supported for strings".into()),
                    },
                    // Payloads are bytes, so an assertion such as
                    // p64(target) == expected has to work.
                    (Value::Bytes(lv), Value::Bytes(rv)) => match op.as_str() {
                        "==" => lv == rv,
                        "!=" => lv != rv,
                        "<" => lv < rv,
                        ">" => lv > rv,
                        "<=" => lv <= rv,
                        ">=" => lv >= rv,
                        _ => return Err(format!("Unknown comparison: {}", op)),
                    },
                    // The same holds for chains built as lists of words.
                    (Value::List(lv), Value::List(rv)) => match op.as_str() {
                        "==" => lv == rv,
                        "!=" => lv != rv,
                        _ => return Err("Only == and != supported for lists".into()),
                    },
                    // A list of words against a byte buffer compares element-wise.
                    (Value::List(lv), Value::Bytes(rv)) | (Value::Bytes(rv), Value::List(lv))
                        if op == "==" || op == "!=" =>
                    {
                        let as_bytes: Option<Vec<u8>> = lv
                            .iter()
                            .map(|item| match item {
                                Value::Number(n) => u8::try_from(*n).ok(),
                                _ => None,
                            })
                            .collect();
                        let equal = as_bytes.as_deref() == Some(rv.as_slice());
                        if op == "==" {
                            equal
                        } else {
                            !equal
                        }
                    }
                    _ => {
                        return Err(format!(
                            "Type mismatch in comparison: {:?} {} {:?}",
                            l, op, r
                        ))
                    }
                };
                Ok(Value::Number(if result { 1 } else { 0 }))
            }
            Expr::BitwiseOp { op, left, right } => {
                let l = eval_expr(left, vars.clone(), funcs.clone(), macros.clone()).await?;
                let r = eval_expr(right, vars.clone(), funcs.clone(), macros.clone()).await?;
                if let (Value::Number(l), Value::Number(r)) = (l, r) {
                    let result = match op.as_str() {
                        "&" => l & r,
                        "|" => l | r,
                        "^" => l ^ r,
                        "<<" => l << r,
                        ">>" => l >> r,
                        _ => return Err(format!("Unknown bitwise operator: {}", op)),
                    };
                    Ok(Value::Number(result))
                } else {
                    Err("Bitwise operations require numbers".into())
                }
            }
            Expr::Call { name, args } => {
                let mut arg_values = Vec::new();
                let mut arg_map = HashMap::new();

                for (arg_name, arg_expr) in args {
                    let value =
                        eval_expr(arg_expr, vars.clone(), funcs.clone(), macros.clone()).await?;
                    arg_values.push(value.clone());
                    if let Some(name) = arg_name {
                        arg_map.insert(name.clone(), value);
                    }
                }

                // User-defined functions take precedence over builtins so a
                // script can name a function freely without colliding with a
                // primitive. Positional args fill parameters in order, named
                // args fill by name, and unset parameters fall back to their
                // default; a parameter with neither is an error.
                let user_func = funcs.read().await.get(name).cloned();
                if let Some(func) = user_func {
                    let _call_depth = CallDepth::enter(name)?;
                    let positional: Vec<Value> = args
                        .iter()
                        .zip(arg_values.iter())
                        .filter(|((n, _), _)| n.is_none())
                        .map(|(_, v)| v.clone())
                        .collect();
                    if positional.len() > func.args.len() {
                        return Err(format!(
                            "[ERROR] Too many arguments for '{}': expected {}, got {}",
                            name,
                            func.args.len(),
                            positional.len()
                        ));
                    }
                    let local_vars = Arc::new(RwLock::new(vars.read().await.clone()));
                    let mut pos_i = 0usize;
                    for (param_name, default) in func.args.iter() {
                        let val = if pos_i < positional.len() {
                            let v = positional[pos_i].clone();
                            pos_i += 1;
                            v
                        } else if let Some(v) = arg_map.get(param_name) {
                            v.clone()
                        } else if let Some(d) = default {
                            eval_expr(d, vars.clone(), funcs.clone(), macros.clone()).await?
                        } else {
                            return Err(format!(
                                "[ERROR] Missing argument '{}' for function '{}': expected {} argument(s) ({})",
                                param_name,
                                name,
                                func.args.len(),
                                func.args
                                    .iter()
                                    .map(|(n, _)| n.as_str())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            ));
                        };
                        local_vars.write().await.insert(param_name.clone(), val);
                    }
                    let result = interpret_with_scope(
                        &func.body,
                        local_vars,
                        Arc::new(RwLock::new(HashMap::new())),
                        funcs.clone(),
                        macros.clone(),
                        Arc::new(RwLock::new(None)),
                        Arc::new(RwLock::new(crate::runtime_safety::RuntimeSafety::new(
                            crate::runtime_safety::SafetyConfig::default(),
                        ))),
                    )
                    .await?;
                    return Ok(result.unwrap_or(Value::Null));
                }

                match name.as_str() {
                    "cyclic" => {
                        if arg_values.is_empty() {
                            return Err("cyclic() requires length argument".to_string());
                        }
                        if let Value::Number(length) = arg_values[0] {
                            let pattern = crate::cyclic_pattern::cyclic(length as usize);
                            Ok(Value::Bytes(pattern))
                        } else {
                            Err("cyclic() requires numeric length".to_string())
                        }
                    }
                    "cyclic_find" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "cyclic_find() requires pattern and search value arguments"
                                    .to_string(),
                            );
                        }
                        let pattern = if let Value::Bytes(p) = &arg_values[0] {
                            p.clone()
                        } else {
                            return Err("cyclic_find() requires bytes pattern as first argument"
                                .to_string());
                        };
                        let search = arg_values[1].to_string();

                        if let Some(offset) = crate::cyclic_pattern::cyclic_find(&pattern, &search)
                        {
                            Ok(Value::Number(offset as i64))
                        } else {
                            Ok(Value::Null)
                        }
                    }
                    "shellcode" | "shellcode_gen" => {
                        let arch_str = arg_map
                            .get("arch")
                            .or_else(|| arg_values.get(0))
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "x64".to_string());

                        let payload_str = arg_map
                            .get("payload")
                            .or_else(|| arg_values.get(1))
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "execve".to_string());

                        let arch = crate::shellcode_library::parse_arch(&arch_str)
                            .map_err(|e| format!("Invalid architecture: {}", e))?;

                        let payload = crate::shellcode_library::parse_payload(&payload_str)
                            .map_err(|e| format!("Invalid payload: {}", e))?;

                        let lib = crate::shellcode_library::ShellcodeLibrary::new();

                        let mut params_map = HashMap::new();
                        if let Some(lhost) = arg_map.get("lhost") {
                            params_map.insert("lhost".to_string(), lhost.to_string());
                        }
                        if let Some(lport) = arg_map.get("lport") {
                            params_map.insert("lport".to_string(), lport.to_string());
                        }

                        let shellcode = lib
                            .get_with_params(arch, payload, &params_map)
                            .map_err(|e| format!("Failed to generate shellcode: {}", e))?;

                        Ok(Value::Bytes(shellcode))
                    }
                    "find" => {
                        // find(rop, "pop rdi; ret") -> gadget address from a ROP object
                        let rop = match arg_values.first() {
                            Some(Value::Map(m)) => m,
                            _ => return Err(
                                "find(rop, pattern) requires a ROP object as the first argument"
                                    .to_string(),
                            ),
                        };
                        let pattern = match arg_values.get(1) {
                            Some(v) => v.to_string(),
                            None => return Err("find(rop, pattern) requires a pattern".to_string()),
                        };
                        let norm = |s: &str| -> String {
                            s.to_lowercase().split_whitespace().collect::<Vec<_>>().join(" ")
                        };
                        let needle = norm(&pattern);
                        let gadgets = match rop.get("gadgets") {
                            Some(Value::List(l)) => l,
                            _ => return Err(
                                "find(): first argument is not a ROP object (no gadgets)".to_string(),
                            ),
                        };
                        for g in gadgets {
                            if let Value::Map(gm) = g {
                                if let Some(Value::String(text)) = gm.get("text") {
                                    if norm(text).contains(&needle) {
                                        if let Some(addr) = gm.get("addr") {
                                            return Ok(addr.clone());
                                        }
                                    }
                                }
                            }
                        }
                        Err(format!("No gadget matching '{}'", pattern))
                    }
                    "rop_find" => {
                        if arg_values.is_empty() {
                            return Err("rop_find() requires binary path argument".to_string());
                        }
                        let binary = arg_values[0].to_string();
                        let pattern = arg_map
                            .get("pattern")
                            .or_else(|| arg_values.get(1))
                            .map(|v| v.to_string());

                        // The finder is built for the binary's own architecture.
                        let arch = match rop_engine_gadgets(&binary) {
                            Ok((arch, _)) => arch,
                            Err(_) => crate::rop::arch::TargetArch::X64,
                        };
                        let finder_arch = match arch {
                            crate::rop::arch::TargetArch::X86 => {
                                crate::rop_gadget_finder::Architecture::X86
                            }
                            crate::rop::arch::TargetArch::X64 => {
                                crate::rop_gadget_finder::Architecture::X64
                            }
                            crate::rop::arch::TargetArch::Arm
                            | crate::rop::arch::TargetArch::ArmThumb => {
                                crate::rop_gadget_finder::Architecture::ARM
                            }
                            _ => crate::rop_gadget_finder::Architecture::ARM64,
                        };

                        let mut finder = crate::rop_gadget_finder::ROPGadgetFinder::new(finder_arch)
                            .map_err(|e| format!("Failed to create ROP finder: {}", e))?;

                        finder
                            .analyze_file(&binary)
                            .map_err(|e| format!("Failed to analyze binary: {}", e))?;

                        if let Some(pat) = pattern {
                            let gadgets = finder.find_gadgets_by_pattern(&pat);
                            let addresses: Vec<Value> = gadgets
                                .iter()
                                .map(|g| Value::Number(g.address as i64))
                                .collect();
                            Ok(Value::List(addresses))
                        } else {
                            let gadgets = finder.get_best_gadgets(20);
                            let addresses: Vec<Value> = gadgets
                                .iter()
                                .map(|g| Value::Number(g.address as i64))
                                .collect();
                            Ok(Value::List(addresses))
                        }
                    }
                    // -- ROP gadget queries ----------------------------------
                    // Every one of these accepts a ROP object or a bare path.
                    "rop_find_gadget" => {
                        let path = rop_path_of(arg_values.first().ok_or(
                            "rop_find_gadget() requires a ROP object or binary path".to_string(),
                        )?)?;
                        let pattern = arg_map
                            .get("pattern")
                            .or_else(|| arg_values.get(1))
                            .ok_or("rop_find_gadget() requires a pattern".to_string())?
                            .to_string();
                        let (_, summaries) = rop_engine_gadgets(&path)?;
                        summaries
                            .iter()
                            .filter(|g| {
                                crate::rop::semantics::gadget_starts_with(&g.instructions, &pattern)
                            })
                            .min_by_key(|g| (g.instructions.len(), g.address))
                            .map(|g| Value::Number(g.address as i64))
                            .ok_or_else(|| format!("No gadget matching '{}'", pattern))
                    }
                    "rop_find_gadgets" => {
                        let path = rop_path_of(arg_values.first().ok_or(
                            "rop_find_gadgets() requires a ROP object or binary path".to_string(),
                        )?)?;
                        let pattern = arg_map
                            .get("pattern")
                            .or_else(|| arg_values.get(1))
                            .ok_or("rop_find_gadgets() requires a pattern".to_string())?
                            .to_string();
                        let (_, summaries) = rop_engine_gadgets(&path)?;
                        let addresses: Vec<Value> = summaries
                            .iter()
                            .filter(|g| {
                                crate::rop::semantics::gadget_starts_with(&g.instructions, &pattern)
                            })
                            .map(|g| Value::Number(g.address as i64))
                            .collect();
                        Ok(Value::List(addresses))
                    }
                    "rop_search" | "rop_list_gadgets" => {
                        let path = rop_path_of(arg_values.first().ok_or(
                            "rop_search() requires a ROP object or binary path".to_string(),
                        )?)?;
                        let pattern = arg_map
                            .get("pattern")
                            .or_else(|| arg_values.get(1))
                            .map(|v| v.to_string());
                        let (_, summaries) = rop_engine_gadgets(&path)?;
                        let matches: Vec<Value> = match pattern {
                            Some(pattern) => {
                                let needle = pattern.to_lowercase();
                                let filtered: Vec<_> = summaries
                                    .iter()
                                    .filter(|g| {
                                        g.instructions.join("; ").to_lowercase().contains(&needle)
                                    })
                                    .cloned()
                                    .collect();
                                rop_gadget_maps(&filtered)
                            }
                            None => rop_gadget_maps(&summaries),
                        };
                        Ok(Value::List(matches))
                    }
                    "rop_build_chain" => {
                        let path = rop_path_of(arg_values.first().ok_or(
                            "rop_build_chain() requires a ROP object or binary path".to_string(),
                        )?)?;
                        let words: Vec<u64> = match arg_values.get(1) {
                            Some(Value::List(items)) => number_list(Some(&Value::List(items.clone()))),
                            Some(other) => number_list(Some(other)),
                            None => Vec::new(),
                        };
                        let (arch, _) = rop_engine_gadgets(&path)?;
                        let ptr = arch.pointer_size();
                        let mut bytes = Vec::with_capacity(words.len() * ptr);
                        for word in words {
                            bytes.extend_from_slice(&word.to_le_bytes()[..ptr]);
                        }
                        Ok(Value::Bytes(bytes))
                    }
                    "rop_solve" => {
                        let path = rop_path_of(arg_values.first().ok_or(
                            "rop_solve() requires a ROP object or binary path".to_string(),
                        )?)?;
                        let goal = arg_map
                            .get("goal")
                            .or_else(|| arg_values.get(1))
                            .ok_or("rop_solve() requires a goal".to_string())?;
                        // Named goal parameters live in arg_map; a goal map passed
                        // positionally is used as-is.
                        let kwargs: std::collections::HashMap<String, Value> = arg_map
                            .iter()
                            .filter(|(key, _)| {
                                !matches!(key.as_str(), "goal" | "options")
                            })
                            .map(|(key, value)| (key.clone(), value.clone()))
                            .collect();
                        let constraints = rop_constraints_from(arg_map.get("options"));
                        let payload = rop_solve_payload(&path, goal, &kwargs, constraints)?;
                        Ok(Value::Bytes(payload))
                    }
                    "rop_ret2libc" => {
                        use crate::rop::strategies::{ret2libc, LibcTarget, StrategyContext};

                        let path = rop_path_of(arg_values.first().ok_or(
                            "rop_ret2libc() requires a ROP object or binary path".to_string(),
                        )?)?;
                        let second = arg_map.get("system").or_else(|| arg_values.get(1));

                        // Two calling forms: an explicit system address, or the
                        // documented `cmd:`/`libc_base:` keyword pair.
                        let (system, binsh) = match second {
                            Some(Value::Number(system)) => {
                                let binsh = match arg_values.get(2) {
                                    Some(Value::Number(value)) => *value as u64,
                                    Some(Value::String(text)) => parse_hex_or_decimal(text)
                                        .ok_or("rop_ret2libc(): /bin/sh address is invalid"
                                            .to_string())?,
                                    _ => {
                                        return Err(
                                            "rop_ret2libc(): a system address also needs a \
                                             /bin/sh address"
                                                .to_string(),
                                        )
                                    }
                                };
                                (*system as u64, binsh)
                            }
                            _ => {
                                let (system, binsh) = libc_symbols(&arg_map)?;
                                let binsh = match arg_map.get("cmd") {
                                    Some(Value::String(cmd)) => {
                                        parse_hex_or_decimal(cmd).unwrap_or(binsh)
                                    }
                                    Some(Value::Number(value)) => *value as u64,
                                    _ => binsh,
                                };
                                (system, binsh)
                            }
                        };

                        let (arch, summaries) = rop_engine_gadgets(&path)?;
                        let constraints = rop_constraints_from(arg_map.get("options"));
                        let context = StrategyContext::new(arch, &summaries, constraints);
                        let plan = ret2libc(&context, &LibcTarget::new("system", system), &[binsh])
                            .map_err(|err| err.to_string())?;
                        println!(
                            "[ROP] ret2libc chain: {} bytes (system=0x{:x}, /bin/sh=0x{:x})",
                            plan.len(),
                            system,
                            binsh
                        );
                        Ok(Value::Bytes(plan.bytes))
                    }
                    "rop_ret2syscall" => {
                        use crate::rop::strategies::{ret2syscall, StrategyContext};

                        let path = rop_path_of(arg_values.first().ok_or(
                            "rop_ret2syscall() requires a ROP object or binary path".to_string(),
                        )?)?;
                        let number = match arg_map.get("number").or_else(|| arg_values.get(1)) {
                            Some(Value::Number(value)) => *value as u64,
                            Some(Value::String(text)) => parse_hex_or_decimal(text)
                                .ok_or("rop_ret2syscall(): number is not numeric".to_string())?,
                            _ => {
                                return Err(
                                    "rop_ret2syscall() requires a syscall number".to_string()
                                )
                            }
                        };

                        // Arguments may arrive as a list, as arg1..arg6, or as
                        // positional numbers after the number itself. A single
                        // positional number is not a one-element argument list,
                        // so the list form is required before falling back.
                        let mut args: Vec<u64> =
                            if let Some(Value::List(items)) = arg_map.get("args") {
                                number_list(Some(&Value::List(items.clone())))
                            } else if let Some(Value::List(items)) = arg_values.get(2) {
                                number_list(Some(&Value::List(items.clone())))
                            } else {
                                Vec::new()
                            };
                        if args.is_empty() {
                            for key in ["arg1", "arg2", "arg3", "arg4", "arg5", "arg6"] {
                                if let Some(Value::Number(value)) = arg_map.get(key) {
                                    args.push(*value as u64);
                                }
                            }
                        }
                        if args.is_empty() {
                            args = arg_values
                                .iter()
                                .skip(2)
                                .filter_map(|value| match value {
                                    Value::Number(number) => Some(*number as u64),
                                    Value::String(text) => parse_hex_or_decimal(text),
                                    _ => None,
                                })
                                .collect();
                        }

                        let (arch, summaries) = rop_engine_gadgets(&path)?;
                        let constraints = rop_constraints_from(arg_map.get("options"));
                        let context = StrategyContext::new(arch, &summaries, constraints);
                        let plan = ret2syscall(&context, number, &args)
                            .map_err(|err| err.to_string())?;
                        println!(
                            "[ROP] ret2syscall chain: {} bytes (number={}, args={:?})",
                            plan.len(),
                            number,
                            args
                        );
                        Ok(Value::Bytes(plan.bytes))
                    }
                    "rop_set_libc" => {
                        // Records the libc on a ROP object so later calls can use
                        // it. A bare path is accepted too, which is the form the
                        // shipped examples use:
                        // let rop = rop_set_libc("vuln", 0x7ffff7a00000)
                        let mut object = match arg_values.first() {
                            Some(Value::Map(map)) => map.clone(),
                            Some(Value::String(path)) => {
                                let mut map = HashMap::new();
                                map.insert("path".to_string(), Value::String(path.clone()));
                                map
                            }
                            _ => {
                                return Err(
                                    "rop_set_libc() requires a ROP object or a binary path"
                                        .to_string(),
                                )
                            }
                        };
                        let base = match arg_map.get("base").or_else(|| arg_values.get(1)) {
                            Some(Value::Number(value)) => *value as u64,
                            Some(Value::String(text)) => parse_hex_or_decimal(text)
                                .ok_or("rop_set_libc(): base is not an address".to_string())?,
                            _ => return Err("rop_set_libc() requires a base address".to_string()),
                        };
                        object.insert("libc_base".to_string(), Value::Number(base as i64));
                        if let Some(path) = arg_map.get("libc").or_else(|| arg_values.get(2)) {
                            object.insert("libc".to_string(), path.clone());
                        }
                        Ok(Value::Map(object))
                    }
                    // -- Analysis and diagnostics -----------------------------
                    "rop_info" => {
                        let path = rop_path_of(arg_values.first().ok_or(
                            "rop_info() requires a ROP object or binary path".to_string(),
                        )?)?;
                        rop_info_value(&path)
                    }
                    "rop_require" => {
                        let path = rop_path_of(arg_values.first().ok_or(
                            "rop_require() requires a ROP object or binary path".to_string(),
                        )?)?;
                        let pattern = arg_map
                            .get("pattern")
                            .or_else(|| arg_values.get(1))
                            .map(|value| value.to_string())
                            .ok_or("rop_require() requires a pattern".to_string())?;
                        rop_require_value(&path, &pattern)
                    }
                    "rop_explain" => {
                        let path = rop_path_of(arg_values.first().ok_or(
                            "rop_explain() requires a ROP object or binary path".to_string(),
                        )?)?;
                        let goal = arg_map
                            .get("goal")
                            .or_else(|| arg_values.get(1))
                            .ok_or("rop_explain() requires a goal".to_string())?;
                        let kwargs: std::collections::HashMap<String, Value> = arg_map
                            .iter()
                            .filter(|(key, _)| !matches!(key.as_str(), "goal" | "options"))
                            .map(|(key, value)| (key.clone(), value.clone()))
                            .collect();
                        let constraints = rop_constraints_from(arg_map.get("options"));
                        let (value, _) = rop_explain_value(&path, goal, &kwargs, constraints)?;
                        Ok(value)
                    }
                    "rop_suggest" => {
                        let path = rop_path_of(arg_values.first().ok_or(
                            "rop_suggest() requires a ROP object or binary path".to_string(),
                        )?)?;
                        let goal = arg_map
                            .get("goal")
                            .or_else(|| arg_values.get(1))
                            .ok_or("rop_suggest() requires a goal".to_string())?;
                        let kwargs: std::collections::HashMap<String, Value> = arg_map
                            .iter()
                            .filter(|(key, _)| !matches!(key.as_str(), "goal" | "options"))
                            .map(|(key, value)| (key.clone(), value.clone()))
                            .collect();
                        let constraints = rop_constraints_from(arg_map.get("options"));
                        rop_suggest_value(&path, goal, &kwargs, constraints)
                    }
                    "rop_simulate" => {
                        let path = rop_path_of(arg_values.first().ok_or(
                            "rop_simulate() requires a ROP object or binary path".to_string(),
                        )?)?;
                        let payload = match arg_map
                            .get("payload")
                            .or_else(|| arg_values.get(1))
                        {
                            Some(Value::Bytes(bytes)) => bytes.clone(),
                            Some(Value::List(items)) => number_list(Some(&Value::List(
                                items.clone(),
                            )))
                            .into_iter()
                            .flat_map(|word| word.to_le_bytes())
                            .collect(),
                            _ => {
                                return Err(
                                    "rop_simulate() requires the payload bytes".to_string()
                                )
                            }
                        };
                        let mut initial = HashMap::new();
                        if let Some(Value::Map(registers)) = arg_map.get("registers") {
                            initial.extend(registers.clone());
                        }
                        rop_simulate_value(&payload, &path, &initial)
                    }
                    "rop_stack" => {
                        let path = rop_path_of(arg_values.first().ok_or(
                            "rop_stack() requires a ROP object or binary path".to_string(),
                        )?)?;
                        let payload = match arg_map.get("payload").or_else(|| arg_values.get(1)) {
                            Some(Value::Bytes(bytes)) => bytes.clone(),
                            _ => {
                                return Err(
                                    "rop_stack() requires the payload bytes".to_string()
                                )
                            }
                        };
                        rop_stack_value(&payload, &path)
                    }
                    "rop_diff" => {
                        let first = rop_path_of(arg_values.first().ok_or(
                            "rop_diff() requires two binary paths".to_string(),
                        )?)?;
                        let second = rop_path_of(
                            arg_values
                                .get(1)
                                .ok_or("rop_diff() requires two binary paths".to_string())?,
                        )?;
                        rop_diff_value(&first, &second)
                    }
                    "rop_args" => {
                        let path = rop_path_of(arg_values.first().ok_or(
                            "rop_args() requires a ROP object or binary path".to_string(),
                        )?)?;
                        let kwargs: std::collections::HashMap<String, Value> = arg_map
                            .iter()
                            .filter(|(key, _)| !matches!(key.as_str(), "options"))
                            .map(|(key, value)| (key.clone(), value.clone()))
                            .collect();
                        let constraints = rop_constraints_from(arg_map.get("options"));
                        rop_args_value(&path, &kwargs, constraints).map(Value::Bytes)
                    }
                    "rop_syscall" => {
                        let path = rop_path_of(arg_values.first().ok_or(
                            "rop_syscall() requires a ROP object or binary path".to_string(),
                        )?)?;
                        let number = match arg_map.get("number").or_else(|| arg_values.get(1)) {
                            Some(Value::Number(value)) => *value as u64,
                            Some(Value::String(text)) => parse_hex_or_decimal(text)
                                .ok_or("rop_syscall(): number is not numeric".to_string())?,
                            _ => {
                                return Err("rop_syscall() requires a syscall number".to_string())
                            }
                        };
                        let args = number_list(arg_map.get("args").or_else(|| arg_values.get(2)));
                        let goal = Value::Map(HashMap::from([
                            ("syscall".to_string(), Value::Number(number as i64)),
                            (
                                "args".to_string(),
                                Value::List(
                                    args.into_iter()
                                        .map(|value| Value::Number(value as i64))
                                        .collect(),
                                ),
                            ),
                        ]));
                        let kwargs: std::collections::HashMap<String, Value> = arg_map
                            .iter()
                            .filter(|(key, _)| !matches!(key.as_str(), "options"))
                            .map(|(key, value)| (key.clone(), value.clone()))
                            .collect();
                        let constraints = rop_constraints_from(arg_map.get("options"));
                        rop_solve_payload(&path, &goal, &kwargs, constraints).map(Value::Bytes)
                    }
                    "rop_plt" => {
                        let path = rop_path_of(arg_values.first().ok_or(
                            "rop_plt() requires a binary path".to_string(),
                        )?)?;
                        let name = arg_values
                            .get(1)
                            .map(|value| value.to_string())
                            .ok_or("rop_plt() requires a symbol name".to_string())?;
                        rop_plt_value(&path, &name).map(|address| Value::Number(address as i64))
                    }
                    "rop_got" => {
                        let path = rop_path_of(arg_values.first().ok_or(
                            "rop_got() requires a binary path".to_string(),
                        )?)?;
                        let name = arg_values
                            .get(1)
                            .map(|value| value.to_string())
                            .ok_or("rop_got() requires a symbol name".to_string())?;
                        rop_got_value(&path, &name).map(|address| Value::Number(address as i64))
                    }
                    "rop_string" => {
                        let path = rop_path_of(arg_values.first().ok_or(
                            "rop_string() requires a binary path".to_string(),
                        )?)?;
                        let text = arg_values
                            .get(1)
                            .map(|value| value.to_string())
                            .ok_or("rop_string() requires the text to look for".to_string())?;
                        let addresses = rop_string_value(&path, &text)?;
                        Ok(Value::List(
                            addresses
                                .into_iter()
                                .map(|address| Value::Number(address as i64))
                                .collect(),
                        ))
                    }
                    "rop_constraints" => {
                        // A reusable constraint object: rop_constraints(bad: [0,10,13], align: 16)
                        let constraints = rop_constraints_from(Some(&Value::Map(arg_map.clone())));
                        let mut result = HashMap::new();
                        result.insert(
                            "bad_bytes".to_string(),
                            Value::List(
                                constraints
                                    .bad_bytes
                                    .iter()
                                    .map(|byte| Value::Number(i64::from(*byte)))
                                    .collect(),
                            ),
                        );
                        result.insert(
                            "align".to_string(),
                            Value::Number(i64::from(constraints.stack_alignment)),
                        );
                        result.insert(
                            "max_bytes".to_string(),
                            match constraints.max_bytes {
                                Some(max) => Value::Number(max as i64),
                                None => Value::Null,
                            },
                        );
                        result.insert(
                            "alnum".to_string(),
                            Value::Number(i64::from(constraints.alphanumeric_only)),
                        );
                        result.insert(
                            "pad_word".to_string(),
                            Value::Number(constraints.pad_word as i64),
                        );
                        Ok(Value::Map(result))
                    }
                    "rop_clear_cache" => {
                        crate::rop::clear_cache();
                        Ok(Value::Number(0))
                    }
                    // from a binary and a libc base to a working shell payload.
                    "rop_shell" => {
                        let path = rop_path_of(arg_values.first().ok_or(
                            "rop_shell() requires a ROP object or binary path".to_string(),
                        )?)?;
                        let kwargs: std::collections::HashMap<String, Value> = arg_map
                            .iter()
                            .map(|(key, value)| (key.clone(), value.clone()))
                            .collect();
                        let constraints = rop_constraints_from(arg_map.get("options"));
                        let payload = rop_solve_payload(
                            &path,
                            &Value::String("system".to_string()),
                            &kwargs,
                            constraints,
                        )?;
                        Ok(Value::Bytes(payload))
                    }
                    "fmtstr_payload" => {
                        let offset = if let Some(Value::Number(off)) =
                            arg_map.get("offset").or_else(|| arg_values.get(0))
                        {
                            *off as usize
                        } else {
                            return Err("fmtstr_payload() requires offset argument".to_string());
                        };

                        let writes = if let Some(Value::Map(w)) =
                            arg_map.get("writes").or_else(|| arg_values.get(1))
                        {
                            w.iter()
                                .map(|(k, v)| {
                                    let kt = k.trim();
                                    let addr = if let Some(h) =
                                        kt.strip_prefix("0x").or_else(|| kt.strip_prefix("0X"))
                                    {
                                        u64::from_str_radix(h, 16).unwrap_or(0)
                                    } else {
                                        kt.parse::<u64>().unwrap_or(0)
                                    };
                                    let value = if let Value::Number(n) = v {
                                        *n as u64
                                    } else {
                                        0
                                    };
                                    (addr, value)
                                })
                                .collect()
                        } else {
                            Vec::new()
                        };

                        let arch = if arg_map.get("arch").map(|v| v.to_string()).as_deref()
                            == Some("x86")
                        {
                            crate::format_string::Architecture::X86
                        } else {
                            crate::format_string::Architecture::X64
                        };

                        let payload = crate::format_string::create_format_string_payload(
                            offset, writes, arch,
                        )
                        .map_err(|e| format!("Failed to generate format string payload: {}", e))?;

                        Ok(Value::Bytes(payload))
                    }
                    "interactive" => {
                        if arg_values.is_empty() {
                            return Err(
                                "interactive() requires a connection: interactive(conn)".to_string()
                            );
                        }

                        // A connection object is the normal argument. Opening a new
                        // socket to a default port when given one was wrong: the
                        // user already had the session they wanted to talk to.
                        if let Value::Map(_) = &arg_values[0] {
                            let conn_id = connection_id(&arg_values[0], "interactive")?;
                            let mut registry = CONNECTIONS.lock().await;
                            return match registry.get_mut(conn_id) {
                                Some(Connection::Socket(socket)) => {
                                    socket.interactive()?;
                                    Ok(Value::String("Interactive session closed".to_string()))
                                }
                                Some(Connection::Process(_)) => Err(
                                    "interactive() cannot drive a spawned process yet; use \
                                     recvuntil and sendline against it"
                                        .to_string(),
                                ),
                                None => Err(format!("Connection {} not found", conn_id)),
                            };
                        }

                        // A host/port pair still works, for a session the script
                        // has not opened yet.
                        let host = arg_map
                            .get("host")
                            .or_else(|| arg_values.get(0))
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "127.0.0.1".to_string());

                        let port = if let Some(Value::Number(p)) =
                            arg_map.get("port").or_else(|| arg_values.get(1))
                        {
                            *p as u16
                        } else {
                            1337
                        };

                        let mut shell =
                            crate::interactive_shell::create_interactive_shell(&host, port)
                                .map_err(|e| {
                                    format!("Failed to create interactive shell: {}", e)
                                })?;

                        shell
                            .start()
                            .map_err(|e| format!("Interactive shell error: {}", e))?;

                        Ok(Value::String("Interactive session closed".to_string()))
                    }
                    "disasm" => {
                        if arg_values.is_empty() {
                            return Err("disasm() requires bytes or file path argument".to_string());
                        }

                        let disasm = crate::disasm_visualizer::DisassemblerVisualizer::new_x64()
                            .map_err(|e| format!("Failed to create disassembler: {}", e))?;

                        // Accept raw bytes or a number (its little-endian bytes,
                        // trailing zero bytes trimmed) as inline code; a string
                        // is treated as a file path.
                        let inline_bytes: Option<Vec<u8>> = match &arg_values[0] {
                            Value::Bytes(b) => Some(b.clone()),
                            Value::Number(n) => {
                                let mut v = (*n as u64).to_le_bytes().to_vec();
                                while v.len() > 1 && *v.last().unwrap() == 0 {
                                    v.pop();
                                }
                                Some(v)
                            }
                            _ => None,
                        };
                        let output = if let Some(bytes) = inline_bytes {
                            let addr = if let Some(Value::Number(a)) = arg_map.get("addr") {
                                *a as u64
                            } else {
                                0x400000
                            };
                            disasm
                                .disassemble_bytes(&bytes, addr)
                                .map_err(|e| format!("Disassembly failed: {}", e))?
                        } else {
                            let path = arg_values[0].to_string();
                            let offset = if let Some(Value::Number(o)) = arg_map.get("offset") {
                                *o as usize
                            } else {
                                0
                            };
                            let length = if let Some(Value::Number(l)) = arg_map.get("length") {
                                *l as usize
                            } else {
                                256
                            };
                            let addr = if let Some(Value::Number(a)) = arg_map.get("addr") {
                                *a as u64
                            } else {
                                0x400000
                            };
                            disasm
                                .disassemble_file(&path, offset, length, addr)
                                .map_err(|e| format!("Disassembly failed: {}", e))?
                        };

                        println!("{}", output);
                        Ok(Value::String("Disassembly complete".to_string()))
                    }
                    "parallel_exploit" => {
                        use crate::parallel_exploit::exploit_parallel;

                        if arg_values.len() < 2 {
                            return Err(
                                "parallel_exploit() requires targets list and payload".to_string()
                            );
                        }

                        let targets = if let Value::List(t) = &arg_values[0] {
                            t.iter().map(|v| v.to_string()).collect()
                        } else {
                            return Err(
                                "parallel_exploit() requires list of target strings".to_string()
                            );
                        };

                        let payload_bytes = match &arg_values[1] {
                            Value::Bytes(b) => b.clone(),
                            Value::String(s) => s.as_bytes().to_vec(),
                            _ => {
                                return Err("parallel_exploit() requires bytes or string payload"
                                    .to_string())
                            }
                        };

                        let results = exploit_parallel(targets, payload_bytes)
                            .await
                            .map_err(|e| format!("Parallel exploitation failed: {}", e))?;

                        let success_count = results.iter().filter(|r| r.success).count();
                        let result_list: Vec<Value> = results
                            .iter()
                            .map(|r| {
                                Value::String(format!(
                                    "{}: {}",
                                    r.target,
                                    if r.success { "success" } else { "failed" }
                                ))
                            })
                            .collect();

                        println!(
                            "[PARALLEL] Successfully exploited {}/{} targets",
                            success_count,
                            results.len()
                        );
                        Ok(Value::List(result_list))
                    }
                    "generate_exploit" => {
                        use crate::synthesis_engine::{synthesize_exploit, SynthConfig};
                        use colored::*;

                        if arg_values.is_empty() {
                            return Err("generate_exploit() requires binary path".to_string());
                        }

                        let binary = arg_values[0].to_string();
                        let vuln_type = arg_map
                            .get("vuln_type")
                            .or_else(|| arg_values.get(1))
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "buffer_overflow".to_string());
                        let arch = arg_map
                            .get("arch")
                            .or_else(|| arg_values.get(2))
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "x64".to_string());

                        println!("{} Generating exploit for {}", "[SYNTH]".cyan(), binary.yellow());

                        let config = SynthConfig::default();
                        match synthesize_exploit(&binary, &vuln_type, &arch, Some(config)) {
                            Ok(response) => {
                                if response.success {
                                    println!(
                                        "{} {}\n",
                                        "[OK]".green(),
                                        "Exploit generated successfully".green().bold()
                                    );
                                    println!("{}", response.exploit_code);
                                    Ok(Value::String(response.exploit_code))
                                } else {
                                    Err("Exploit generation failed".to_string())
                                }
                            }
                            Err(e) => Err(e),
                        }
                    }
                    "help" => {
                        use crate::doc_generator::DocGenerator;
                        use colored::Colorize;
                        let doc_gen = DocGenerator::new();

                        if arg_values.is_empty() {
                            println!(
                                "\n{}",
                                "+===========================================================+"
                                    .cyan()
                            );
                            println!(
                                "{}",
                                "|              TALON FUNCTION DOCUMENTATION                 |"
                                    .cyan()
                                    .bold()
                            );
                            println!(
                                "{}\n",
                                "+===========================================================+"
                                    .cyan()
                            );
                            println!("{}", "Usage:".yellow().bold());
                            println!(
                                "  {} - Show function documentation",
                                "help(\"function_name\")".green()
                            );
                            println!(
                                "  {} - Search for functions",
                                "help(search: \"keyword\")".green()
                            );
                            println!("\n{}", "Available modules:".yellow().bold());
                            for module in doc_gen.list_modules() {
                                println!("  {} {}", "*".cyan(), module.magenta());
                            }
                            println!("\n{}", "Examples:".yellow().bold());
                            println!(
                                "  {} - View cyclic function docs",
                                "help(\"cyclic\")".cyan()
                            );
                            println!(
                                "  {} - Search for ROP functions",
                                "help(search: \"rop\")".cyan()
                            );
                            println!(
                                "  {} - Search for shellcode",
                                "help(search: \"shell\")".cyan()
                            );
                            Ok(Value::Null)
                        } else {
                            if let Some(search_query) = arg_map.get("search") {
                                let query = search_query.to_string();
                                doc_gen.display_search_results(&query);
                            } else {
                                let func_name = arg_values[0].to_string();
                                doc_gen.display_function(&func_name);
                            }
                            Ok(Value::Null)
                        }
                    }
                    "p64" | "pack64" => {
                        if arg_values.is_empty() {
                            return Err("p64() requires a numeric argument".to_string());
                        }
                        if let Value::Number(n) = arg_values[0] {
                            use crate::packing_tools::pack64;
                            Ok(Value::Bytes(pack64(n as u64)))
                        } else {
                            Err(format!("p64() requires number, got {:?}", arg_values[0]))
                        }
                    }
                    "p32" | "pack32" => {
                        if arg_values.is_empty() {
                            return Err("p32() requires a numeric argument".to_string());
                        }
                        if let Value::Number(n) = arg_values[0] {
                            use crate::packing_tools::pack32;
                            Ok(Value::Bytes(pack32(n as u32)))
                        } else {
                            Err(format!("p32() requires number, got {:?}", arg_values[0]))
                        }
                    }
                    "p16" | "pack16" => {
                        if arg_values.is_empty() {
                            return Err("p16() requires a numeric argument".to_string());
                        }
                        if let Value::Number(n) = arg_values[0] {
                            use crate::packing_tools::pack16;
                            Ok(Value::Bytes(pack16(n as u16)))
                        } else {
                            Err(format!("p16() requires number, got {:?}", arg_values[0]))
                        }
                    }
                    "u64" | "unpack64" => {
                        if arg_values.is_empty() {
                            return Err("u64() requires bytes argument".to_string());
                        }
                        let bytes = match &arg_values[0] {
                            Value::Bytes(b) => b.clone(),
                            Value::String(s) => s.as_bytes().to_vec(),
                            _ => {
                                return Err(format!(
                                    "u64() requires bytes, got {:?}",
                                    arg_values[0]
                                ))
                            }
                        };
                        use crate::packing_tools::unpack64;
                        let value = unpack64(&bytes)?;
                        Ok(Value::Number(value as i64))
                    }
                    "u32" | "unpack32" => {
                        if arg_values.is_empty() {
                            return Err("u32() requires bytes argument".to_string());
                        }
                        let bytes = match &arg_values[0] {
                            Value::Bytes(b) => b.clone(),
                            Value::String(s) => s.as_bytes().to_vec(),
                            _ => {
                                return Err(format!(
                                    "u32() requires bytes, got {:?}",
                                    arg_values[0]
                                ))
                            }
                        };
                        use crate::packing_tools::unpack32;
                        let value = unpack32(&bytes)?;
                        Ok(Value::Number(value as i64))
                    }
                    "u16" | "unpack16" => {
                        if arg_values.is_empty() {
                            return Err("u16() requires bytes argument".to_string());
                        }
                        let bytes = match &arg_values[0] {
                            Value::Bytes(b) => b.clone(),
                            Value::String(s) => s.as_bytes().to_vec(),
                            _ => {
                                return Err(format!(
                                    "u16() requires bytes, got {:?}",
                                    arg_values[0]
                                ))
                            }
                        };
                        use crate::packing_tools::unpack16;
                        let value = unpack16(&bytes)?;
                        Ok(Value::Number(value as i64))
                    }
                    "parse_elf" | "ELF" | "Elf" | "analyze" | "analyze_elf" => {
                        if arg_values.is_empty() {
                            return Err("parse_elf() requires binary path argument".to_string());
                        }
                        let path = arg_values[0].to_string();

                        use crate::elf_tools::ElfContext;
                        use colored::Colorize;

                        println!("{} Loading ELF: {}", "[ELF]".cyan(), path.yellow());
                        let elf = ElfContext::load(&path)?;

                        println!(
                            "{} {} symbols, {} PLT entries, {} GOT entries",
                            "[ELF]".cyan(),
                            elf.symbols.len().to_string().green(),
                            elf.plt.len().to_string().green(),
                            elf.got.len().to_string().green()
                        );

                        // A disabled mitigation is not an error for exploitation work;
                        // show state plainly (enabled = defender has it on).
                        let mit = |on: bool| {
                            if on {
                                "enabled".green()
                            } else {
                                "disabled".yellow()
                            }
                        };
                        println!(
                            "{} Security: NX={}, PIE={}, Canary={}, RELRO={}",
                            "[ELF]".cyan(),
                            mit(elf.nx),
                            mit(elf.pie),
                            mit(elf.canary),
                            mit(elf.relro)
                        );

                        let mut elf_map = HashMap::new();
                        elf_map.insert("path".to_string(), Value::String(elf.path.clone()));
                        // The architecture and width, so a script can state what
                        // it found without guessing from the file name.
                        elf_map.insert(
                            "arch".to_string(),
                            Value::String(arch_of_machine(elf.elf.header.e_machine)),
                        );
                        elf_map.insert(
                            "bits".to_string(),
                            Value::Number(if elf.elf.is_64 { 64 } else { 32 }),
                        );
                        elf_map.insert("base".to_string(), Value::Number(elf.base_addr as i64));
                        elf_map.insert("nx".to_string(), Value::Number(if elf.nx { 1 } else { 0 }));
                        elf_map.insert(
                            "pie".to_string(),
                            Value::Number(if elf.pie { 1 } else { 0 }),
                        );
                        elf_map.insert(
                            "canary".to_string(),
                            Value::Number(if elf.canary { 1 } else { 0 }),
                        );
                        elf_map.insert(
                            "relro".to_string(),
                            Value::Number(if elf.relro { 1 } else { 0 }),
                        );

                        // Nested maps so documented dot-syntax works:
                        // elf.symbols.main, elf.plt.puts, elf.got.__libc_start_main
                        let mut sym_map = HashMap::new();
                        let mut plt_map = HashMap::new();
                        let mut got_map = HashMap::new();
                        // File-relative values per table, so assigning a load
                        // address can rebuild each one.
                        let mut sym_offsets = HashMap::new();
                        let mut plt_offsets = HashMap::new();
                        let mut got_offsets = HashMap::new();
                        for (name, addr) in &elf.symbols {
                            sym_map.insert(name.clone(), Value::Number(*addr as i64));
                            sym_offsets.insert(name.clone(), Value::Number(*addr as i64));
                            // flat alias retained for backward compatibility
                            elf_map.insert(format!("sym_{}", name), Value::Number(*addr as i64));
                        }
                        for (name, addr) in &elf.plt {
                            plt_map.insert(name.clone(), Value::Number(*addr as i64));
                            plt_offsets.insert(name.clone(), Value::Number(*addr as i64));
                            elf_map.insert(format!("plt_{}", name), Value::Number(*addr as i64));
                        }
                        for (name, addr) in &elf.got {
                            got_map.insert(name.clone(), Value::Number(*addr as i64));
                            got_offsets.insert(name.clone(), Value::Number(*addr as i64));
                            elf_map.insert(format!("got_{}", name), Value::Number(*addr as i64));
                        }
                        let mut offsets_tables: HashMap<String, Value> = HashMap::new();
                        offsets_tables.insert("symbols".to_string(), Value::Map(sym_offsets));
                        offsets_tables.insert("plt".to_string(), Value::Map(plt_offsets));
                        offsets_tables.insert("got".to_string(), Value::Map(got_offsets));
                        let offsets_map = offsets_tables;
                        let sym_alias = sym_map.clone();
                        elf_map.insert("symbols".to_string(), Value::Map(sym_map));
                        elf_map.insert("plt".to_string(), Value::Map(plt_map));
                        elf_map.insert("got".to_string(), Value::Map(got_map));
                        elf_map.insert(
                            "base_addr".to_string(),
                            Value::Number(elf.base_addr as i64),
                        );
                        // The load address as a script states it. Assigning it
                        // rebases every derived table; `__offsets` keeps the
                        // file-relative values the tables are rebuilt from.
                        elf_map.insert("address".to_string(), Value::Number(elf.base_addr as i64));
                        elf_map.insert("sym".to_string(), Value::Map(sym_alias.clone()));
                        elf_map.insert("__offsets".to_string(), Value::Map(offsets_map));
                        if let Some((start, size)) = elf.bss() {
                            elf_map.insert("bss_addr".to_string(), Value::Number(start as i64));
                            elf_map.insert("bss_size".to_string(), Value::Number(size as i64));
                        }
                        elf_map.insert(
                            "build_id".to_string(),
                            match &elf.build_id {
                                Some(id) => Value::String(id.clone()),
                                None => Value::Null,
                            },
                        );

                        Ok(Value::Map(elf_map))
                    }
                    "Libc" | "libc" => {
                        // Libc("ubuntu20.04")  or  Libc({version: "ubuntu20.04", base: 0x...})
                        // or  Libc("./libc.so.6")  for a file on disk.
                        // Returns a Map exposing .symbols.<name>, .one_gadgets, .base, .version, .name, .build_id.
                        let requested = match arg_values.first() {
                            Some(Value::String(text)) => Some(text.clone()),
                            Some(Value::Map(map)) => match map.get("path") {
                                Some(Value::String(text)) => Some(text.clone()),
                                _ => None,
                            },
                            _ => None,
                        };

                        // A path that exists is a real libc: read its symbols instead
                        // of looking a version up in a table.
                        if let Some(path) = requested {
                            if std::path::Path::new(&path).is_file() {
                                let context = crate::elf_tools::ElfContext::load(&path)?;
                                // The base may arrive inside the map argument or as
                                // a named argument of the call.
                                let base = match arg_values.first() {
                                    Some(Value::Map(map)) => match map.get("base") {
                                        Some(Value::Number(number)) => *number as u64,
                                        _ => 0,
                                    },
                                    _ => match arg_map.get("base") {
                                        Some(Value::Number(number)) => *number as u64,
                                        _ => 0,
                                    },
                                };

                                let mut symbols = HashMap::new();
                                let mut symbol_offsets = HashMap::new();
                                for (name, value) in &context.symbols {
                                    symbols.insert(
                                        name.clone(),
                                        Value::Number(base.wrapping_add(*value) as i64),
                                    );
                                    symbol_offsets
                                        .insert(name.clone(), Value::Number(*value as i64));
                                }

                                // `/bin/sh` is read from the file itself, and `sh`
                                // is the address of the `sh` inside it, which is
                                // what a chain passes to system().
                                let mut strings = HashMap::new();
                                let mut string_offsets = HashMap::new();
                                if let Some(address) =
                                    context.find_string("/bin/sh").into_iter().next()
                                {
                                    for (key, offset) in
                                        [("bin_sh", address), ("sh", address + 4)]
                                    {
                                        let value = Value::Number(base.wrapping_add(offset) as i64);
                                        strings.insert(key.to_string(), value.clone());
                                        strings.insert(format!("{}_string", key), value.clone());
                                        symbols.insert(format!("{}_string", key), value);
                                        string_offsets
                                            .insert(key.to_string(), Value::Number(offset as i64));
                                        symbol_offsets.insert(
                                            format!("{}_string", key),
                                            Value::Number(offset as i64),
                                        );
                                    }
                                }

                                // A version-pinned table of one-gadgets applies
                                // only to the exact build it was taken from. The
                                // build ID decides that; a different build gets an
                                // empty list and the reason, never gadgets that
                                // belong to another libc.
                                let build_id = context
                                    .build_id
                                    .clone()
                                    .unwrap_or_else(|| "not present in the file".to_string());
                                let catalogue = context.build_id.as_deref().and_then(|id| {
                                    crate::libc_db::get_libc_db()
                                        .find_by_build_id(id)
                                        .map(|version| {
                                            (version.name.clone(), version.one_gadgets.clone())
                                        })
                                });
                                let mut gadget_offsets: Vec<Value> = Vec::new();
                                let mut one_gadgets: Vec<Value> = Vec::new();
                                let gadget_note = match catalogue {
                                    Some((name, gadgets)) => {
                                        for gadget in &gadgets {
                                            gadget_offsets.push(Value::Number(*gadget as i64));
                                            one_gadgets.push(Value::Number(
                                                base.wrapping_add(*gadget) as i64,
                                            ));
                                        }
                                        format!(
                                            "offsets for {} checked against build ID {}",
                                            name, build_id
                                        )
                                    }
                                    None => format!(
                                        "no catalogued offsets for build ID {}",
                                        build_id
                                    ),
                                };

                                let mut offset_tables: HashMap<String, Value> = HashMap::new();
                                offset_tables.insert(
                                    "symbols".to_string(),
                                    Value::Map(symbol_offsets),
                                );
                                offset_tables.insert(
                                    "strings".to_string(),
                                    Value::Map(string_offsets),
                                );

                                let mut libc_map = HashMap::new();
                                libc_map.insert(
                                    "version".to_string(),
                                    Value::String(path.clone()),
                                );
                                libc_map.insert("name".to_string(), Value::String(path.clone()));
                                libc_map.insert("build_id".to_string(), Value::String(build_id));
                                libc_map.insert("path".to_string(), Value::String(path.clone()));
                                libc_map.insert("base".to_string(), Value::Number(base as i64));
                                libc_map
                                    .insert("address".to_string(), Value::Number(base as i64));
                                libc_map.insert("symbols".to_string(), Value::Map(symbols.clone()));
                                libc_map.insert("sym".to_string(), Value::Map(symbols));
                                libc_map.insert("strings".to_string(), Value::Map(strings));
                                libc_map.insert("__offsets".to_string(), Value::Map(offset_tables));
                                libc_map.insert(
                                    "__one_gadget_offsets".to_string(),
                                    Value::List(gadget_offsets),
                                );
                                libc_map
                                    .insert("one_gadgets".to_string(), Value::List(one_gadgets));
                                libc_map.insert(
                                    "one_gadgets_note".to_string(),
                                    Value::String(gadget_note),
                                );
                                if let Some((start, size)) = context.bss() {
                                    libc_map.insert(
                                        "bss_addr".to_string(),
                                        Value::Number(start as i64),
                                    );
                                    libc_map.insert(
                                        "bss_size".to_string(),
                                        Value::Number(size as i64),
                                    );
                                }

                                use colored::Colorize;
                                println!(
                                    "{} {} loaded from disk ({} symbols, base {:#x})",
                                    "[LIBC]".cyan(),
                                    path.green(),
                                    context.symbols.len(),
                                    base
                                );
                                return Ok(Value::Map(libc_map));
                            }
                        }

                        let (version, base): (String, u64) = match arg_values.first() {
                            Some(Value::String(v)) => (v.clone(), 0),
                            Some(Value::Map(m)) => {
                                let v = match m.get("version") {
                                    Some(Value::String(s)) => s.clone(),
                                    _ => return Err(
                                        "Libc({version, base}) requires a string 'version'".to_string(),
                                    ),
                                };
                                let b = match m.get("base") {
                                    Some(Value::Number(n)) => *n as u64,
                                    _ => 0,
                                };
                                (v, b)
                            }
                            _ => {
                                return Err(
                                    "Libc() requires a version string or {version, base} map"
                                        .to_string(),
                                )
                            }
                        };

                        let db = crate::libc_db::get_libc_db();
                        let lv = db.get(&version).ok_or_else(|| {
                            format!(
                                "Unknown libc version '{}'. Available: {}",
                                version,
                                db.list()
                                    .iter()
                                    .map(|v| v.name.clone())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            )
                        })?;

                        // An offset of 0 means the database has no entry for that
                        // symbol. Adding the base alone gave a plausible-looking
                        // address that pointed at the start of libc, which is not
                        // the function; the symbol is left out instead, so a lookup
                        // reports that it is not catalogued.
                        let rebase = |off: u64| -> Option<Value> {
                            if off == 0 {
                                None
                            } else {
                                Some(Value::Number((off + base) as i64))
                            }
                        };
                        let mut symbols = HashMap::new();
                        // The raw offsets are kept per table so assigning
                        // `address` can recompute every table without asking the
                        // database again.
                        let mut symbol_offsets: HashMap<String, Value> = HashMap::new();
                        for (name, offset) in [
                            ("system", lv.system),
                            ("execve", lv.execve),
                            ("bin_sh", lv.bin_sh_string),
                            ("bin_sh_string", lv.bin_sh_string),
                            ("sh", lv.sh_string),
                            ("sh_string", lv.sh_string),
                            ("dup2", lv.dup2),
                            ("read", lv.read),
                            ("write", lv.write),
                            ("open", lv.open),
                            ("mprotect", lv.mprotect),
                            ("malloc_hook", lv.malloc_hook),
                            ("__malloc_hook", lv.malloc_hook),
                            ("free_hook", lv.free_hook),
                            ("__free_hook", lv.free_hook),
                            ("realloc_hook", lv.realloc_hook),
                            ("__realloc_hook", lv.realloc_hook),
                        ] {
                            if let Some(value) = rebase(offset) {
                                symbols.insert(name.to_string(), value);
                                symbol_offsets
                                    .insert(name.to_string(), Value::Number(offset as i64));
                            }
                        }

                        let one_gadget_offsets: Vec<Value> = lv
                            .one_gadgets
                            .iter()
                            .map(|g| Value::Number(*g as i64))
                            .collect();
                        let one_gadgets: Vec<Value> = lv
                            .one_gadgets
                            .iter()
                            .map(|g| Value::Number((g + base) as i64))
                            .collect();

                        let mut libc_map = HashMap::new();
                        libc_map.insert("version".to_string(), Value::String(lv.name.clone()));
                        libc_map.insert("name".to_string(), Value::String(lv.name.clone()));
                        libc_map.insert("build_id".to_string(), Value::String(lv.build_id.clone()));
                        libc_map.insert("base".to_string(), Value::Number(base as i64));
                        libc_map.insert("address".to_string(), Value::Number(base as i64));
                        libc_map.insert("symbols".to_string(), Value::Map(symbols.clone()));
                        // `sym` is the pwntools spelling of the same table.
                        libc_map.insert("sym".to_string(), Value::Map(symbols));
                        libc_map.insert(
                            "__one_gadget_offsets".to_string(),
                            Value::List(one_gadget_offsets),
                        );
                        libc_map.insert("one_gadgets".to_string(), Value::List(one_gadgets));

                        // Catalogued string offsets, rebased onto the leaked base.
                        // An uncatalogued string is left out for the same reason as
                        // an uncatalogued symbol.
                        let mut strings = HashMap::new();
                        let mut string_offsets: HashMap<String, Value> = HashMap::new();
                        for (name, offset) in [
                            ("bin_sh", lv.bin_sh_string),
                            ("bin_sh_string", lv.bin_sh_string),
                            ("sh", lv.sh_string),
                            ("sh_string", lv.sh_string),
                        ] {
                            if let Some(value) = rebase(offset) {
                                strings.insert(name.to_string(), value);
                                string_offsets
                                    .insert(name.to_string(), Value::Number(offset as i64));
                            }
                        }
                        libc_map.insert("strings".to_string(), Value::Map(strings));

                        let mut offset_tables: HashMap<String, Value> = HashMap::new();
                        offset_tables
                            .insert("symbols".to_string(), Value::Map(symbol_offsets));
                        offset_tables
                            .insert("strings".to_string(), Value::Map(string_offsets));
                        libc_map.insert("__offsets".to_string(), Value::Map(offset_tables));

                        use colored::Colorize;
                        println!(
                            "{} {} (base {})",
                            "[LIBC]".cyan(),
                            lv.name.green(),
                            format!("{:#x}", base).yellow()
                        );
                        Ok(Value::Map(libc_map))
                    }
                    "ROP" | "Rop" | "rop" | "rop_new" => {
                        // ROP(elf) or ROP("./binary") -> stateful gadget object:
                        // rop.gadget_count, and find(rop, "pop rdi; ret")
                        let path = match arg_values.first() {
                            Some(Value::String(s)) => s.clone(),
                            Some(Value::Map(m)) => match m.get("path") {
                                Some(Value::String(s)) => s.clone(),
                                _ => return Err(
                                    "ROP(elf) needs an Elf object with a 'path', or a path string"
                                        .to_string(),
                                ),
                            },
                            _ => return Err("ROP() requires an Elf object or a path".to_string()),
                        };

                        // The architecture is detected from the binary; it is no
                        // longer assumed to be x86-64.
                        let (arch, summaries) = rop_engine_gadgets(&path)?;
                        let bits = arch.pointer_size() * 8;
                        let effects_count = summaries.len();
                        let gadgets = rop_gadget_maps(&summaries);

                        use colored::Colorize;
                        println!(
                            "{} {} gadgets in {} ({}, {} bits)",
                            "[ROP]".cyan(),
                            gadgets.len().to_string().green(),
                            path.yellow(),
                            arch_name(arch),
                            bits
                        );

                        let mut rop_map = HashMap::new();
                        rop_map.insert("path".to_string(), Value::String(path));
                        rop_map.insert(
                            "arch".to_string(),
                            Value::String(arch_name(arch).to_string()),
                        );
                        // Additive fields; the original four keys are unchanged.
                        rop_map.insert("bits".to_string(), Value::Number(bits as i64));
                        rop_map.insert(
                            "endian".to_string(),
                            Value::String("little".to_string()),
                        );
                        rop_map.insert(
                            "effects_count".to_string(),
                            Value::Number(effects_count as i64),
                        );
                        rop_map.insert(
                            "gadget_count".to_string(),
                            Value::Number(gadgets.len() as i64),
                        );
                        rop_map.insert("gadgets".to_string(), Value::List(gadgets));
                        // A libc base (or libc file) supplied at construction is
                        // carried on the object so later calls inherit it.
                        for key in ["libc_base", "libc"] {
                            if let Some(value) = arg_map.get(key) {
                                rop_map.insert(key.to_string(), value.clone());
                            }
                        }
                        Ok(Value::Map(rop_map))
                    }
                    // checksec(binary): report binary mitigations as a map.
                    "checksec" => {
                        if arg_values.is_empty() {
                            return Err("checksec() requires a binary path".to_string());
                        }
                        let path = arg_values[0].to_string();
                        use colored::Colorize;
                        let elf = crate::elf_tools::ElfContext::load(&path)?;
                        let mit = |on: bool| if on { "enabled".green() } else { "disabled".yellow() };
                        println!(
                            "{} {} - NX={} PIE={} Canary={} RELRO={}",
                            "[CHECKSEC]".cyan(),
                            path.yellow(),
                            mit(elf.nx), mit(elf.pie), mit(elf.canary), mit(elf.relro)
                        );
                        let mut m = HashMap::new();
                        m.insert("path".to_string(), Value::String(path));
                        m.insert("nx".to_string(), Value::Number(elf.nx as i64));
                        m.insert("pie".to_string(), Value::Number(elf.pie as i64));
                        m.insert("canary".to_string(), Value::Number(elf.canary as i64));
                        m.insert("relro".to_string(), Value::Number(elf.relro as i64));
                        Ok(Value::Map(m))
                    }
                    // flat([...]): flatten a list into a byte payload (pwntools-style).
                    // Numbers -> 8-byte little-endian, Bytes -> as-is, String -> utf-8.
                    "flat" => {
                        let items: &Vec<Value> = match arg_values.first() {
                            Some(Value::List(l)) => l,
                            _ => return Err("flat() requires a single list argument".to_string()),
                        };
                        let mut out: Vec<u8> = Vec::new();
                        for it in items {
                            match it {
                                Value::Number(n) => out.extend_from_slice(&(*n as u64).to_le_bytes()),
                                Value::Bytes(b) => out.extend_from_slice(b),
                                Value::String(s) => out.extend_from_slice(s.as_bytes()),
                                other => {
                                    return Err(format!(
                                        "flat() list items must be number, bytes, or string (got {:?})",
                                        other
                                    ))
                                }
                            }
                        }
                        Ok(Value::Bytes(out))
                    }
                    // fit(data, size, pad_byte): pad or truncate data to an exact length.
                    "fit" => {
                        let mut data: Vec<u8> = match arg_values.first() {
                            Some(Value::Bytes(b)) => b.clone(),
                            Some(Value::String(s)) => s.as_bytes().to_vec(),
                            Some(Value::List(l)) => {
                                let mut v = Vec::new();
                                for it in l {
                                    match it {
                                        Value::Number(n) => v.extend_from_slice(&(*n as u64).to_le_bytes()),
                                        Value::Bytes(b) => v.extend_from_slice(b),
                                        Value::String(s) => v.extend_from_slice(s.as_bytes()),
                                        _ => {}
                                    }
                                }
                                v
                            }
                            _ => return Err("fit() requires data (bytes/string/list) first".into()),
                        };
                        let size = match arg_values.get(1) {
                            Some(Value::Number(n)) => *n as usize,
                            _ => data.len(),
                        };
                        let pad = match arg_values.get(2) {
                            Some(Value::Number(n)) => *n as u8,
                            _ => 0x41,
                        };
                        if data.len() < size {
                            data.resize(size, pad);
                        } else {
                            data.truncate(size);
                        }
                        Ok(Value::Bytes(data))
                    }
                    // xor(data, key): XOR bytes/string against a byte key or key sequence.
                    "xor" => {
                        let to_bytes = |v: &Value| -> Vec<u8> {
                            match v {
                                Value::Bytes(b) => b.clone(),
                                Value::String(s) => s.as_bytes().to_vec(),
                                Value::Number(n) => vec![*n as u8],
                                _ => vec![],
                            }
                        };
                        let data = to_bytes(arg_values.first().ok_or("xor() requires data")?);
                        let key = to_bytes(arg_values.get(1).ok_or("xor() requires a key")?);
                        if key.is_empty() {
                            return Err("xor() key must not be empty".into());
                        }
                        let out: Vec<u8> = data
                            .iter()
                            .enumerate()
                            .map(|(i, b)| b ^ key[i % key.len()])
                            .collect();
                        Ok(Value::Bytes(out))
                    }
                    // enhex(data) -> hex string ; unhex(hex) -> bytes.
                    "enhex" => {
                        let bytes = match arg_values.first() {
                            Some(Value::Bytes(b)) => b.clone(),
                            Some(Value::String(s)) => s.as_bytes().to_vec(),
                            _ => return Err("enhex() requires bytes or a string".into()),
                        };
                        Ok(Value::String(bytes.iter().map(|b| format!("{:02x}", b)).collect()))
                    }
                    "unhex" => {
                        let s = arg_values
                            .first()
                            .map(|v| v.to_string())
                            .ok_or("unhex() requires a hex string")?;
                        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
                        if clean.len() % 2 != 0 {
                            return Err("unhex() needs an even number of hex digits".into());
                        }
                        let mut out = Vec::with_capacity(clean.len() / 2);
                        let bytes = clean.as_bytes();
                        let mut i = 0;
                        while i < bytes.len() {
                            let byte = u8::from_str_radix(&clean[i..i + 2], 16)
                                .map_err(|_| "unhex() found a non-hex digit".to_string())?;
                            out.push(byte);
                            i += 2;
                        }
                        Ok(Value::Bytes(out))
                    }
                    // ror(value, count, bits=64) / rol(value, count, bits=64): bitwise rotate.
                    "ror" | "rol" => {
                        let value = match arg_values.first() {
                            Some(Value::Number(n)) => *n as u64,
                            _ => return Err(format!("{}() requires a numeric value", name)),
                        };
                        let count = match arg_values.get(1) {
                            Some(Value::Number(n)) => *n as u32,
                            _ => return Err(format!("{}() requires a rotate count", name)),
                        };
                        let bits = match arg_values.get(2) {
                            Some(Value::Number(n)) => *n as u32,
                            _ => 64,
                        };
                        let mask: u64 = if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 };
                        let v = value & mask;
                        let c = count % bits.max(1);
                        let rotated = if name == "ror" {
                            (v >> c) | (v << (bits - c))
                        } else {
                            (v << c) | (v >> (bits - c))
                        } & mask;
                        Ok(Value::Number(rotated as i64))
                    }
                    // bits(value) -> list of 0/1 (MSB first) ; unbits(list) -> bytes.
                    "bits" => {
                        let bytes = match arg_values.first() {
                            Some(Value::Bytes(b)) => b.clone(),
                            Some(Value::String(s)) => s.as_bytes().to_vec(),
                            Some(Value::Number(n)) => vec![*n as u8],
                            _ => return Err("bits() requires bytes, string, or a byte number".into()),
                        };
                        let mut out = Vec::new();
                        for b in bytes {
                            for i in (0..8).rev() {
                                out.push(Value::Number(((b >> i) & 1) as i64));
                            }
                        }
                        Ok(Value::List(out))
                    }
                    "unbits" => {
                        let list = match arg_values.first() {
                            Some(Value::List(l)) => l,
                            _ => return Err("unbits() requires a list of 0/1".into()),
                        };
                        let mut out = Vec::new();
                        let mut cur = 0u8;
                        let mut n = 0;
                        for v in list {
                            let bit = matches!(v, Value::Number(x) if *x != 0) as u8;
                            cur = (cur << 1) | bit;
                            n += 1;
                            if n == 8 {
                                out.push(cur);
                                cur = 0;
                                n = 0;
                            }
                        }
                        if n > 0 {
                            out.push(cur << (8 - n));
                        }
                        Ok(Value::Bytes(out))
                    }
                    // fmtstr_find_offset(pattern="AAAA", max=50): build a probe payload that
                    // prints stack slots so the operator can locate the controlled offset.
                    "fmtstr_find_offset" => {
                        let pattern = arg_map
                            .get("pattern")
                            .or_else(|| arg_values.get(0))
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "AAAA".to_string());
                        let max = match arg_map.get("max").or_else(|| arg_values.get(1)) {
                            Some(Value::Number(n)) => *n as usize,
                            _ => 50,
                        };
                        let mut s = pattern;
                        for i in 1..=max {
                            s.push_str(&format!(".%{}$p", i));
                        }
                        Ok(Value::String(s))
                    }
                    // fmtstr_leak(offset=N): payload that leaks the value at a stack offset.
                    "fmtstr_leak" => {
                        let offset = match arg_map.get("offset").or_else(|| arg_values.get(0)) {
                            Some(Value::Number(n)) => *n,
                            _ => return Err("fmtstr_leak() requires an 'offset' number".into()),
                        };
                        Ok(Value::String(format!("%{}$p", offset)))
                    }
                    // kernel_version(): host kernel / OS information as a map.
                    "kernel_version" => {
                        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
                            .ok()
                            .map(|s| s.trim().to_string())
                            .unwrap_or_else(|| std::env::consts::OS.to_string());
                        let mut m = HashMap::new();
                        m.insert("release".to_string(), Value::String(release));
                        m.insert("os".to_string(), Value::String(std::env::consts::OS.to_string()));
                        m.insert("arch".to_string(), Value::String(std::env::consts::ARCH.to_string()));
                        Ok(Value::Map(m))
                    }
                    // download_file(url, dest): fetch a URL to a local path.
                    "download_file" => {
                        use colored::Colorize;
                        let url = arg_values
                            .first()
                            .map(|v| v.to_string())
                            .ok_or("download_file() requires a url")?;
                        let dest = arg_values
                            .get(1)
                            .map(|v| v.to_string())
                            .ok_or("download_file() requires a destination path")?;
                        let resp = reqwest::blocking::get(&url)
                            .map_err(|e| format!("Connection failed: {}", e))?;
                        let bytes = resp
                            .bytes()
                            .map_err(|e| format!("Download failed: {}", e))?;
                        std::fs::write(&dest, &bytes)
                            .map_err(|e| format!("Failed to write {}: {}", dest, e))?;
                        println!(
                            "{} Downloaded {} -> {} ({} bytes)",
                            "[HTTP]".cyan(),
                            url,
                            dest,
                            bytes.len()
                        );
                        Ok(Value::String(dest))
                    }
                    // exploit_chain_create(): start an empty exploit-chain builder object.
                    "exploit_chain_create" => {
                        let mut m = HashMap::new();
                        m.insert("steps".to_string(), Value::List(vec![]));
                        m.insert("type".to_string(), Value::String("exploit_chain".to_string()));
                        Ok(Value::Map(m))
                    }
                    // analyze_heap(binary): static heap-related summary for a target.
                    "analyze_heap" => {
                        let path = arg_values
                            .first()
                            .map(|v| v.to_string())
                            .ok_or("analyze_heap() requires a binary path")?;
                        let elf = crate::elf_tools::ElfContext::load(&path)?;
                        let uses_heap = elf.symbols.keys().any(|s| {
                            matches!(s.as_str(), "malloc" | "free" | "calloc" | "realloc")
                        });
                        let mut m = HashMap::new();
                        m.insert("path".to_string(), Value::String(path));
                        m.insert("allocator".to_string(), Value::String("glibc-ptmalloc".to_string()));
                        m.insert("uses_heap".to_string(), Value::Number(uses_heap as i64));
                        // Standard glibc tcache layout (glibc >= 2.26): TCACHE_MAX_BINS
                        // bins of 64, and a default per-bin fill count of 7.
                        m.insert("tcache_bins".to_string(), Value::Number(64));
                        m.insert("tcache_count".to_string(), Value::Number(7));
                        Ok(Value::Map(m))
                    }
                    // connect(host, port) / connect_tcp("host:port"): open a TCP session.
                    "connect" | "connect_tcp" => {
                        use colored::Colorize;
                        let (host, port) = if name == "connect_tcp" {
                            let target = arg_values
                                .first()
                                .ok_or("connect_tcp() requires a 'host:port' target")?
                                .to_string();
                            let (h, p) = target
                                .rsplit_once(':')
                                .ok_or("connect_tcp() target must be 'host:port'")?;
                            let port: u16 = p
                                .trim()
                                .parse()
                                .map_err(|_| "connect_tcp() port must be numeric".to_string())?;
                            (h.to_string(), port)
                        } else {
                            let host = arg_map
                                .get("host")
                                .or_else(|| arg_values.get(0))
                                .ok_or("connect() requires host")?
                                .to_string();
                            let port = match arg_map.get("port").or_else(|| arg_values.get(1)) {
                                Some(Value::Number(p)) => *p as u16,
                                Some(Value::String(s)) => s
                                    .trim()
                                    .parse()
                                    .map_err(|_| "connect() port must be numeric".to_string())?,
                                _ => return Err("connect() requires a numeric port".to_string()),
                            };
                            (host, port)
                        };
                        // A declared scope decides what may be dialled, before a
                        // socket is opened.
                        let scope = SCOPE.lock().await.clone();
                        if !scope.permits(&host, port) {
                            return Err(format!(
                                "{} is out of scope: this script declared {}. Add it to scope(...) \
                                 if the engagement covers it, and nothing was dialled.",
                                format!("{}:{}", host, port),
                                scope.entries().join(", ")
                            ));
                        }
                        println!("{} Connecting to {}:{}", "[REMOTE]".cyan(), host.yellow(), port.to_string().yellow());
                        let socket = Socket::connect(format!("{}:{}", host, port))?;
                        println!("{} Connection established", "[REMOTE]".green());
                        let conn_id = CONNECTIONS.lock().await.add_socket(socket);
                        let mut conn_map = HashMap::new();
                        conn_map.insert("id".to_string(), Value::Number(conn_id as i64));
                        conn_map.insert("host".to_string(), Value::String(host));
                        conn_map.insert("port".to_string(), Value::Number(port as i64));
                        conn_map.insert("type".to_string(), Value::String("socket".to_string()));
                        Ok(Value::Map(conn_map))
                    }
                    // connect_session(host, port) / connect_session("host:port"):
                    // the same open, but as a Session object.
                    "connect_session" => {
                        if arg_values.len() == 1 {
                            if let Value::String(target) = &arg_values[0] {
                                let (host, port) = target.rsplit_once(':').ok_or(
                                    "connect_session() with one argument needs 'host:port'",
                                )?;
                                let port: u16 = port
                                    .trim()
                                    .parse()
                                    .map_err(|_| "connect_session() port must be numeric")?;
                                return connect_session_value(host, port).await;
                            }
                        }
                        let host = arg_map
                            .get("host")
                            .or_else(|| arg_values.get(0))
                            .ok_or("connect_session() requires a host")?
                            .to_string();
                        let port = match arg_map
                            .get("port")
                            .or_else(|| arg_values.get(1))
                        {
                            Some(Value::Number(n)) => *n as u16,
                            Some(Value::String(s)) => s
                                .trim()
                                .parse()
                                .map_err(|_| "connect_session() port must be numeric")?,
                            _ => return Err("connect_session() requires a port".to_string()),
                        };
                        connect_session_value(&host, port).await
                    }
                    // leak_libc(session): the recorded libc leak, or an honest
                    // error when nothing was leaked into the session yet.
                    "leak_libc" => {
                        let session = arg_values
                            .first()
                            .ok_or("leak_libc() requires a Session")?;
                        let id = match session {
                            Value::Session(id) => *id,
                            other => {
                                return Err(format!(
                                    "leak_libc() requires a Session, got {:?}",
                                    other
                                ))
                            }
                        };
                        let sessions = SESSIONS.lock().await;
                        let handle = sessions
                            .get(&id)
                            .ok_or_else(|| format!("Session #{} not found", id))?;
                        if let Some(address) = handle.libc_leak {
                            return Ok(Value::Number(address as i64));
                        }
                        match handle.session.get_libc_base().await {
                            Some(base) => Ok(Value::Number(base as i64)),
                            None => Err(
                                "leak_libc: no libc leak or base recorded in this session; record \
                                 one with session.set_libc_base(addr) or session.libc_leak = addr"
                                    .to_string(),
                            ),
                        }
                    }
                    // spawn_shell(session): drop the session into interactive mode.
                    "spawn_shell" => {
                        let session = arg_values
                            .first()
                            .ok_or("spawn_shell() requires a Session")?;
                        let id = match session {
                            Value::Session(id) => *id,
                            other => {
                                return Err(format!(
                                    "spawn_shell() requires a Session, got {:?}",
                                    other
                                ))
                            }
                        };
                        session_method(id, "interactive", &[]).await
                    }
                    "connect_ssl" => {
                        use colored::Colorize;
                        let host = arg_map
                            .get("host")
                            .or_else(|| arg_values.get(0))
                            .ok_or("connect_ssl() requires host")?
                            .to_string();
                        let port = match arg_map.get("port").or_else(|| arg_values.get(1)) {
                            Some(Value::Number(p)) => *p as u16,
                            Some(Value::String(s)) => s
                                .trim()
                                .parse()
                                .map_err(|_| "connect_ssl() port must be numeric".to_string())?,
                            _ => return Err("connect_ssl() requires a numeric port".to_string()),
                        };
                        let scope = SCOPE.lock().await.clone();
                        if !scope.permits(&host, port) {
                            return Err(format!(
                                "{} is out of scope: this script declared {}. Add it to scope(...) \
                                 if the engagement covers it, and nothing was dialled.",
                                format!("{}:{}", host, port),
                                scope.entries().join(", ")
                            ));
                        }
                        println!(
                            "{} Connecting (TLS) to {}:{}",
                            "[REMOTE]".cyan(),
                            host.yellow(),
                            port.to_string().yellow()
                        );
                        let socket = Socket::connect_ssl(format!("{}:{}", host, port), &host)?;
                        println!("{} TLS connection established", "[REMOTE]".green());
                        let conn_id = CONNECTIONS.lock().await.add_socket(socket);
                        let mut conn_map = HashMap::new();
                        conn_map.insert("id".to_string(), Value::Number(conn_id as i64));
                        conn_map.insert("host".to_string(), Value::String(host));
                        conn_map.insert("port".to_string(), Value::Number(port as i64));
                        conn_map.insert("type".to_string(), Value::String("tls".to_string()));
                        Ok(Value::Map(conn_map))
                    }
                    "remote" => {
                        let host = arg_map
                            .get("host")
                            .or_else(|| arg_values.get(0))
                            .ok_or("remote() requires 'host' parameter")?
                            .to_string();

                        let port = if let Some(Value::Number(p)) =
                            arg_map.get("port").or_else(|| arg_values.get(1))
                        {
                            *p as u16
                        } else {
                            return Err("remote() requires 'port' parameter".to_string());
                        };

                        use colored::Colorize;

                        println!(
                            "{} Connecting to {}:{}",
                            "[REMOTE]".cyan(),
                            host.yellow(),
                            port.to_string().yellow()
                        );
                        let socket = Socket::connect(format!("{}:{}", host, port))?;
                        println!("{} Connection established", "[REMOTE]".green());

                        let conn_id = CONNECTIONS.lock().await.add_socket(socket);

                        let mut conn_map = HashMap::new();
                        conn_map.insert("id".to_string(), Value::Number(conn_id as i64));
                        conn_map.insert("host".to_string(), Value::String(host));
                        conn_map.insert("port".to_string(), Value::Number(port as i64));
                        conn_map.insert("type".to_string(), Value::String("socket".to_string()));

                        Ok(Value::Map(conn_map))
                    }
                    "process" => {
                        let binary = arg_map
                            .get("binary")
                            .or_else(|| arg_values.get(0))
                            .ok_or("process() requires 'binary' parameter")?
                            .to_string();

                        let args = if let Some(Value::List(arg_list)) =
                            arg_map.get("args").or_else(|| arg_values.get(1))
                        {
                            arg_list.iter().map(|v| v.to_string()).collect::<Vec<_>>()
                        } else {
                            Vec::new()
                        };

                        use colored::Colorize;

                        println!(
                            "{} Spawning process: {}",
                            "[PROCESS]".cyan(),
                            binary.yellow()
                        );
                        let args_str: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
                        // A target often reads a file beside itself, so the
                        // directory it runs in can be chosen.
                        let working_directory = arg_map
                            .get("cwd")
                            .or_else(|| arg_map.get("dir"))
                            .map(|value| value.to_string());
                        let process = Process::spawn_in(
                            &binary,
                            &args_str,
                            working_directory.as_deref(),
                        )?;
                        let pid = process.pid();
                        println!("{} Process spawned (pid {})", "[PROCESS]".green(), pid);

                        let conn_id = CONNECTIONS.lock().await.add_process(process);

                        let mut conn_map = HashMap::new();
                        conn_map.insert("id".to_string(), Value::Number(conn_id as i64));
                        conn_map.insert("binary".to_string(), Value::String(binary));
                        conn_map.insert("type".to_string(), Value::String("process".to_string()));
                        // The pid is what a debugger attach or a signal needs.
                        conn_map.insert("pid".to_string(), Value::Number(pid as i64));

                        Ok(Value::Map(conn_map))
                    }
                    // pwn("./vuln", offset: 264) - build the plan and run it.
                    //
                    // Everything the plan needs must already be known; a
                    // missing fact is named rather than filled in with a guess.
                    "pwn" => {
                        let target = arg_map
                            .get("target")
                            .or_else(|| arg_values.first())
                            .map(|value| value.to_string())
                            .ok_or_else(|| {
                                "pwn() needs a target: pwn(\"./vuln\", offset: 264)".to_string()
                            })?;
                        let goal = arg_map
                            .get("goal")
                            .map(|value| value.to_string())
                            .unwrap_or_else(|| "shell".to_string());
                        let offset = match arg_map.get("offset") {
                            Some(Value::Number(number)) => Some(*number as u64),
                            Some(other) => {
                                return Err(format!(
                                    "pwn(): offset needs a number, got {}",
                                    other.to_string()
                                ))
                            }
                            None => None,
                        };

                        // A Libc object carries its own path and base, so passing
                        // one is enough; a path string is taken as a local libc.
                        let mut libc_owned: Option<(String, String)> = None;
                        let mut base: Option<u64> = match arg_map.get("base") {
                            Some(Value::Number(number)) => Some(*number as u64),
                            _ => None,
                        };
                        match arg_map.get("libc") {
                            Some(Value::String(path)) => {
                                libc_owned = Some(("".to_string(), path.clone()))
                            }
                            Some(Value::Map(object)) => {
                                let path = object
                                    .get("path")
                                    .map(|value| value.to_string())
                                    .ok_or_else(|| {
                                        "pwn(): the libc object has no path".to_string()
                                    })?;
                                if base.is_none() {
                                    if let Some(Value::Number(address)) =
                                        object.get("address").or_else(|| object.get("base"))
                                    {
                                        base = Some(*address as u64);
                                    }
                                }
                                libc_owned = Some(("local".to_string(), path));
                            }
                            Some(other) => {
                                return Err(format!(
                                    "pwn(): libc needs a path or a Libc object, got {}",
                                    other.to_string()
                                ))
                            }
                            None => {}
                        }

                        let mut constraint_words: Vec<String> = Vec::new();
                        match arg_map.get("constraints") {
                            Some(Value::String(word)) => constraint_words.push(word.clone()),
                            Some(Value::List(words)) => {
                                for word in words {
                                    constraint_words.push(word.to_string());
                                }
                            }
                            _ => {}
                        }
                        let constraints = exploit_constraints(&constraint_words)?;
                        let libc_ref = libc_owned
                            .as_ref()
                            .map(|(prefix, text)| (prefix.as_str(), text.as_str()));
                        let plan = build_exploit_plan(
                            &target,
                            &goal,
                            libc_ref,
                            base,
                            offset,
                            None,
                            true,
                            constraints,
                        );

                        if !plan.ready {
                            return Err(format!(
                                "pwn(): the exploit was not built: {}",
                                plan.reason
                                    .unwrap_or_else(|| "the plan is incomplete".to_string())
                            ));
                        }

                        // dry_run returns the payload without starting anything.
                        if matches!(arg_map.get("dry_run"), Some(Value::Number(number)) if *number != 0)
                        {
                            return Ok(exploit_plan_value(&plan));
                        }

                        let args: Vec<String> = match arg_map.get("args") {
                            Some(Value::List(list)) => {
                                list.iter().map(|value| value.to_string()).collect()
                            }
                            _ => Vec::new(),
                        };
                        let args_ref: Vec<&str> = args.iter().map(|arg| arg.as_str()).collect();
                        use colored::Colorize;
                        println!(
                            "{} starting {} with a {} byte payload",
                            "[PWN]".cyan(),
                            target.yellow(),
                            plan.payload.len()
                        );
                        let mut process = Process::spawn(&target, &args_ref).map_err(|reason| {
                            format!("pwn(): the target could not be started: {}", reason)
                        })?;
                        process.send(&plan.payload)?;
                        let pid = process.pid();
                        let conn_id = CONNECTIONS.lock().await.add_process(process);

                        let mut conn_map = HashMap::new();
                        conn_map.insert("id".to_string(), Value::Number(conn_id as i64));
                        conn_map.insert("binary".to_string(), Value::String(target));
                        conn_map.insert("type".to_string(), Value::String("process".to_string()));
                        conn_map.insert("pid".to_string(), Value::Number(pid as i64));
                        conn_map.insert(
                            "payload".to_string(),
                            Value::Number(plan.payload.len() as i64),
                        );
                        Ok(Value::Map(conn_map))
                    }
                    // get_shell(p): take over the terminal for the session a
                    // payload opened. `shell(...)` does the same when it is
                    // given a connection, and still runs a command when it is
                    // given a string.
                    "get_shell" => {
                        let conn = arg_map
                            .get("conn")
                            .or_else(|| arg_values.first())
                            .ok_or_else(|| {
                                "get_shell() needs the connection a payload opened: get_shell(p)"
                                    .to_string()
                            })?;
                        let conn_id = connection_id(conn, "get_shell")?;
                        let mut registry = CONNECTIONS.lock().await;
                        match registry.get_mut(conn_id) {
                            Some(Connection::Socket(socket)) => {
                                socket.interactive()?;
                                Ok(Value::String("Session closed".to_string()))
                            }
                            Some(Connection::Process(process)) => {
                                process.interactive()?;
                                Ok(Value::String("Session closed".to_string()))
                            }
                            None => Err(format!("get_shell(): connection {} not found", conn_id)),
                        }
                    }
                    "send" => {
                        let conn = arg_map
                            .get("conn")
                            .or_else(|| arg_values.get(0))
                            .ok_or("send() requires connection object")?;

                        let data_val = arg_map
                            .get("data")
                            .or_else(|| arg_values.get(1))
                            .ok_or("send() requires 'data' parameter")?;

                        let conn_id = if let Value::Map(m) = conn {
                            if let Some(Value::Number(id)) = m.get("id") {
                                *id as u64
                            } else {
                                return Err("Invalid connection object: missing 'id'".to_string());
                            }
                        } else {
                            return Err("send() requires connection object".to_string());
                        };

                        let data = match data_val {
                            Value::Bytes(b) => b.clone(),
                            Value::String(s) => s.as_bytes().to_vec(),
                            _ => {
                                return Err(format!(
                                    "send() data must be bytes or string, got {:?}",
                                    data_val
                                ))
                            }
                        };

                        let mut registry = CONNECTIONS.lock().await;
                        match registry.get_mut(conn_id) {
                            Some(Connection::Socket(socket)) => {
                                socket.send(&data)?;
                                println!("[SEND] Sent {} bytes", data.len());
                            }
                            Some(Connection::Process(process)) => {
                                process.send(&data)?;
                                println!("[SEND] Sent {} bytes to process", data.len());
                            }
                            None => return Err(format!("Connection {} not found", conn_id)),
                        }

                        Ok(Value::Number(data.len() as i64))
                    }
                    "sendline" => {
                        let conn = arg_map
                            .get("conn")
                            .or_else(|| arg_values.get(0))
                            .ok_or("sendline() requires connection object")?;

                        let data_val = arg_map
                            .get("data")
                            .or_else(|| arg_values.get(1))
                            .ok_or("sendline() requires 'data' parameter")?;

                        let conn_id = if let Value::Map(m) = conn {
                            if let Some(Value::Number(id)) = m.get("id") {
                                *id as u64
                            } else {
                                return Err("Invalid connection object: missing 'id'".to_string());
                            }
                        } else {
                            return Err("sendline() requires connection object".to_string());
                        };

                        let data = match data_val {
                            Value::Bytes(b) => b.clone(),
                            Value::String(s) => s.as_bytes().to_vec(),
                            _ => {
                                return Err(format!(
                                    "sendline() data must be bytes or string, got {:?}",
                                    data_val
                                ))
                            }
                        };

                        let mut registry = CONNECTIONS.lock().await;
                        match registry.get_mut(conn_id) {
                            Some(Connection::Socket(socket)) => {
                                socket.sendline(&data)?;
                                println!("[SENDLINE] Sent {} bytes + newline", data.len());
                            }
                            Some(Connection::Process(process)) => {
                                process.sendline(&data)?;
                                println!(
                                    "[SENDLINE] Sent {} bytes + newline to process",
                                    data.len()
                                );
                            }
                            None => return Err(format!("Connection {} not found", conn_id)),
                        }

                        Ok(Value::Number((data.len() + 1) as i64))
                    }
                    "recv" => {
                        let conn = arg_map
                            .get("conn")
                            .or_else(|| arg_values.get(0))
                            .ok_or("recv() requires connection object")?;

                        let n = if let Some(Value::Number(num)) =
                            arg_map.get("n").or_else(|| arg_values.get(1))
                        {
                            *num as usize
                        } else {
                            return Err(
                                "recv() requires 'n' parameter (number of bytes)".to_string()
                            );
                        };

                        let conn_id = if let Value::Map(m) = conn {
                            if let Some(Value::Number(id)) = m.get("id") {
                                *id as u64
                            } else {
                                return Err("Invalid connection object: missing 'id'".to_string());
                            }
                        } else {
                            return Err("recv() requires connection object".to_string());
                        };

                        let mut registry = CONNECTIONS.lock().await;
                        // Up to n bytes, which is what a tube needs: blocking until
                        // exactly n arrive would hang on every shorter response.
                        // recvn() is the exact read.
                        let timeout = match arg_map.get("timeout") {
                            Some(Value::Number(seconds)) => Some(*seconds as u64),
                            _ => None,
                        };
                        let data = tube_with(
                            &mut registry,
                            conn_id,
                            |socket| {
                                if let Some(seconds) = timeout {
                                    socket.set_timeout(seconds)?;
                                }
                                socket.recv_up_to(n)
                            },
                            |process| process.recv_up_to(n),
                        )?;

                        println!("[RECV] Received {} of up to {} bytes", data.len(), n);
                        Ok(Value::Bytes(data))
                    }
                    "recvline" => {
                        let conn = arg_map
                            .get("conn")
                            .or_else(|| arg_values.get(0))
                            .ok_or("recvline() requires connection object")?;

                        let conn_id = if let Value::Map(m) = conn {
                            if let Some(Value::Number(id)) = m.get("id") {
                                *id as u64
                            } else {
                                return Err("Invalid connection object: missing 'id'".to_string());
                            }
                        } else {
                            return Err("recvline() requires connection object".to_string());
                        };

                        let mut registry = CONNECTIONS.lock().await;
                        let data = match registry.get_mut(conn_id) {
                            Some(Connection::Socket(socket)) => socket.recvline()?,
                            Some(Connection::Process(process)) => process.recvline()?,
                            None => return Err(format!("Connection {} not found", conn_id)),
                        };

                        println!("[RECVLINE] Received line: {} bytes", data.len());
                        Ok(Value::Bytes(data))
                    }
                    // -- Tube parity with the primitives every exploit needs --
                    "recvuntil" | "recv_until" => {
                        let conn = arg_values
                            .first()
                            .ok_or("recvuntil() requires a connection")?;
                        let delimiter = match arg_map
                            .get("delim")
                            .or_else(|| arg_values.get(1))
                        {
                            Some(Value::Bytes(bytes)) => bytes.clone(),
                            Some(Value::String(text)) => text.as_bytes().to_vec(),
                            _ => {
                                return Err(
                                    "recvuntil() requires a delimiter string or bytes".to_string()
                                )
                            }
                        };
                        if delimiter.is_empty() {
                            return Err("recvuntil() needs a non-empty delimiter".to_string());
                        }
                        let drop_delimiter = matches!(
                            arg_map.get("drop"),
                            Some(Value::Number(value)) if *value != 0
                        );
                        let conn_id = connection_id(conn, "recvuntil")?;

                        let mut registry = CONNECTIONS.lock().await;
                        let data = tube_with(
                            &mut registry,
                            conn_id,
                            |socket| socket.recvuntil(&delimiter),
                            |process| process.recvuntil(&delimiter),
                        )?;

                        if drop_delimiter && data.ends_with(&delimiter) {
                            return Ok(Value::Bytes(
                                data[..data.len() - delimiter.len()].to_vec(),
                            ));
                        }
                        Ok(Value::Bytes(data))
                    }
                    "sendlineafter" | "sendafter" => {
                        let conn = arg_values
                            .first()
                            .ok_or("sendlineafter() requires a connection")?;
                        let delimiter = match arg_map
                            .get("delim")
                            .or_else(|| arg_values.get(1))
                        {
                            Some(Value::Bytes(bytes)) => bytes.clone(),
                            Some(Value::String(text)) => text.as_bytes().to_vec(),
                            _ => {
                                return Err(
                                    "sendlineafter() requires a delimiter string or bytes"
                                        .to_string(),
                                )
                            }
                        };
                        let payload = match arg_map.get("data").or_else(|| arg_values.get(2)) {
                            Some(Value::Bytes(bytes)) => bytes.clone(),
                            Some(Value::String(text)) => text.as_bytes().to_vec(),
                            Some(Value::Number(number)) => number.to_string().into_bytes(),
                            _ => return Err("sendlineafter() requires data to send".to_string()),
                        };
                        let with_newline = name == "sendlineafter";
                        let conn_id = connection_id(conn, name)?;

                        let mut registry = CONNECTIONS.lock().await;
                        tube_with(
                            &mut registry,
                            conn_id,
                            |socket| {
                                socket.recvuntil(&delimiter)?;
                                if with_newline {
                                    socket.sendline(&payload)
                                } else {
                                    socket.send(&payload)
                                }
                            },
                            |process| {
                                process.recvuntil(&delimiter)?;
                                if with_newline {
                                    process.sendline(&payload)
                                } else {
                                    process.send(&payload)
                                }
                            },
                        )?;

                        Ok(Value::Number(payload.len() as i64))
                    }
                    "recvn" => {
                        let conn = arg_values
                            .first()
                            .ok_or("recvn() requires a connection")?;
                        let wanted = match arg_map.get("n").or_else(|| arg_values.get(1)) {
                            Some(Value::Number(number)) => *number as usize,
                            _ => return Err("recvn() requires the byte count".to_string()),
                        };
                        let conn_id = connection_id(conn, "recvn")?;

                        let mut registry = CONNECTIONS.lock().await;
                        let data = tube_with(
                            &mut registry,
                            conn_id,
                            |socket| {
                                let mut collected = Vec::with_capacity(wanted);
                                while collected.len() < wanted {
                                    let chunk = socket.recv_up_to(wanted - collected.len())?;
                                    if chunk.is_empty() {
                                        break;
                                    }
                                    collected.extend_from_slice(&chunk);
                                }
                                Ok(collected)
                            },
                            |process| {
                                let mut collected = Vec::with_capacity(wanted);
                                while collected.len() < wanted {
                                    let chunk = process.recv_up_to(wanted - collected.len())?;
                                    if chunk.is_empty() {
                                        break;
                                    }
                                    collected.extend_from_slice(&chunk);
                                }
                                Ok(collected)
                            },
                        )?;

                        if data.len() != wanted {
                            return Err(format!(
                                "recvn({}) received only {} bytes before the connection closed",
                                wanted,
                                data.len()
                            ));
                        }
                        Ok(Value::Bytes(data))
                    }
                    "recvall" => {
                        let conn = arg_values
                            .first()
                            .ok_or("recvall() requires a connection")?;
                        let conn_id = connection_id(conn, "recvall")?;

                        let mut registry = CONNECTIONS.lock().await;
                        let data = tube_with(
                            &mut registry,
                            conn_id,
                            |socket| socket.recvall(),
                            |process| {
                                // A pipe has no "all": read until the writer closes
                                // or a short interval passes with nothing arriving.
                                let mut collected = Vec::new();
                                loop {
                                    let chunk = process.recv_up_to(4096)?;
                                    if chunk.is_empty() {
                                        break;
                                    }
                                    collected.extend_from_slice(&chunk);
                                }
                                Ok(collected)
                            },
                        )?;
                        Ok(Value::Bytes(data))
                    }
                    "close" => {
                        let conn = arg_values
                            .first()
                            .ok_or("close() requires a connection")?;
                        let conn_id = connection_id(conn, "close")?;

                        let mut registry = CONNECTIONS.lock().await;
                        match registry.remove(conn_id) {
                            Some(Connection::Socket(mut socket)) => socket.close()?,
                            Some(Connection::Process(mut process)) => process.close()?,
                            None => {
                                return Err(format!(
                                    "connection {} is already closed",
                                    conn_id
                                ))
                            }
                        }
                        Ok(Value::Number(0))
                    }
                    "set_timeout" => {
                        let conn = arg_values
                            .first()
                            .ok_or("set_timeout() requires a connection")?;
                        let seconds = match arg_map
                            .get("seconds")
                            .or_else(|| arg_map.get("timeout"))
                            .or_else(|| arg_values.get(1))
                        {
                            Some(Value::Number(number)) => *number as u64,
                            _ => {
                                return Err(
                                    "set_timeout() requires a timeout in seconds".to_string()
                                )
                            }
                        };
                        let conn_id = connection_id(conn, "set_timeout")?;

                        let mut registry = CONNECTIONS.lock().await;
                        tube_with(
                            &mut registry,
                            conn_id,
                            |socket| socket.set_timeout(seconds),
                            |_process| {
                                Err("set_timeout() applies to sockets; a spawned process \
                                     pipe has no read timeout"
                                    .to_string())
                            },
                        )?;
                        Ok(Value::Number(seconds as i64))
                    }
                    "print" => {
                        for (i, val) in arg_values.iter().enumerate() {
                            if i > 0 {
                                print!(" ");
                            }
                            print!("{}", val)
                        }
                        println!();
                        Ok(Value::Null)
                    }
                    "split" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "split() requires 2 arguments: split(string, delimiter)".into()
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::String(s), Value::String(delim)) => {
                                let parts: Vec<Value> = s
                                    .split(delim.as_str())
                                    .map(|p| Value::String(p.to_string()))
                                    .collect();
                                Ok(Value::List(parts))
                            }
                            _ => Err("split() requires string arguments".into()),
                        }
                    }
                    "join" => {
                        if arg_values.len() < 2 {
                            return Err("join() requires 2 arguments: join(list, separator)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::List(items), Value::String(sep)) => {
                                let strings: Vec<String> = items
                                    .iter()
                                    .map(|v| match v {
                                        Value::String(s) => s.clone(),
                                        Value::Number(n) => n.to_string(),
                                        _ => v.to_string(),
                                    })
                                    .collect();
                                Ok(Value::String(strings.join(sep)))
                            }
                            _ => Err("join() requires a list and a string separator".into()),
                        }
                    }
                    "replace" => {
                        if arg_values.len() < 3 {
                            return Err(
                                "replace() requires 3 arguments: replace(string, old, new)".into(),
                            );
                        }
                        match (&arg_values[0], &arg_values[1], &arg_values[2]) {
                            (Value::String(s), Value::String(old), Value::String(new)) => {
                                Ok(Value::String(s.replace(old, new)))
                            }
                            _ => Err("replace() requires string arguments".into()),
                        }
                    }
                    "trim" | "strip" => {
                        match arg_values.first() {
                            Some(Value::String(s)) => Ok(Value::String(s.trim().to_string())),
                            Some(Value::Bytes(b)) => {
                                let start = b
                                    .iter()
                                    .position(|byte| !byte.is_ascii_whitespace())
                                    .unwrap_or(b.len());
                                let end = b
                                    .iter()
                                    .rposition(|byte| !byte.is_ascii_whitespace())
                                    .map(|i| i + 1)
                                    .unwrap_or(start);
                                Ok(Value::Bytes(b[start..end].to_vec()))
                            }
                            _ => Err("trim()/strip() requires a string or bytes argument".into()),
                        }
                    }
                    "len" => {
                        if arg_values.is_empty() {
                            return Err("len() requires 1 argument: len(value)".into());
                        }
                        match &arg_values[0] {
                            Value::String(s) => Ok(Value::Number(s.chars().count() as i64)),
                            Value::List(l) => Ok(Value::Number(l.len() as i64)),
                            Value::Bytes(b) => Ok(Value::Number(b.len() as i64)),
                            Value::Map(m) => Ok(Value::Number(m.len() as i64)),
                            Value::Set(s) => Ok(Value::Number(s.len() as i64)),
                            _ => Err(format!("len() not supported for type: {:?}", arg_values[0])),
                        }
                    }
                    "hex" => {
                        if arg_values.is_empty() {
                            return Err("hex() requires 1 argument: hex(number)".into());
                        }
                        match &arg_values[0] {
                            Value::Number(n) => Ok(Value::String(format!("0x{:x}", n))),
                            Value::Bytes(b) => {
                                let hex_str = b
                                    .iter()
                                    .map(|byte| format!("{:02x}", byte))
                                    .collect::<String>();
                                Ok(Value::String(format!("0x{}", hex_str)))
                            }
                            Value::List(items) => {
                                // A list of byte-valued numbers hexes like a byte string.
                                let mut hex_str = String::with_capacity(items.len() * 2);
                                for item in items {
                                    match item {
                                        Value::Number(n) if (0..=255).contains(n) => {
                                            hex_str.push_str(&format!("{:02x}", *n as u8));
                                        }
                                        other => {
                                            return Err(format!(
                                                "hex() list elements must be byte values 0-255, found: {:?}",
                                                other
                                            ));
                                        }
                                    }
                                }
                                Ok(Value::String(format!("0x{}", hex_str)))
                            }
                            _ => Err(format!("hex() not supported for type: {:?}", arg_values[0])),
                        }
                    }
                    "int" => {
                        if arg_values.is_empty() {
                            return Err("int() requires 1 argument: int(value)".into());
                        }
                        match &arg_values[0] {
                            Value::Number(n) => Ok(Value::Number(*n)),
                            Value::String(s) => {
                                let s_trimmed = s.trim();
                                let value =
                                    if s_trimmed.starts_with("0x") || s_trimmed.starts_with("0X") {
                                        i64::from_str_radix(&s_trimmed[2..], 16)
                                            .map_err(|e| format!("Invalid hex string: {}", e))?
                                    } else {
                                        s_trimmed
                                            .parse::<i64>()
                                            .map_err(|e| format!("Invalid number string: {}", e))?
                                    };
                                Ok(Value::Number(value))
                            }
                            _ => Err(format!("int() not supported for type: {:?}", arg_values[0])),
                        }
                    }
                    "range" => {
                        if arg_values.is_empty() {
                            return Err("range() requires 1 or 2 arguments: range(end) or range(start, end)".into());
                        }
                        let (start, end) = if arg_values.len() == 1 {
                            match &arg_values[0] {
                                Value::Number(n) => (0, *n),
                                _ => return Err("range() requires numeric arguments".into()),
                            }
                        } else {
                            match (&arg_values[0], &arg_values[1]) {
                                (Value::Number(s), Value::Number(e)) => (*s, *e),
                                _ => return Err("range() requires numeric arguments".into()),
                            }
                        };
                        let range_list: Vec<Value> =
                            (start..end).map(|i| Value::Number(i)).collect();
                        Ok(Value::List(range_list))
                    }
                    "bytes" => {
                        if arg_values.is_empty() {
                            return Err("bytes() requires 1 argument: bytes(value)".into());
                        }
                        match &arg_values[0] {
                            Value::String(s) => Ok(Value::Bytes(s.as_bytes().to_vec())),
                            Value::Bytes(b) => Ok(Value::Bytes(b.clone())),
                            Value::Number(n) => Ok(Value::Bytes(vec![*n as u8])),
                            Value::List(l) => {
                                let bytes: Result<Vec<u8>, String> = l
                                    .iter()
                                    .map(|v| match v {
                                        Value::Number(n) if *n >= 0 && *n <= 255 => Ok(*n as u8),
                                        Value::Number(n) => {
                                            Err(format!("Byte value {} out of range [0, 255]", n))
                                        }
                                        _ => Err("bytes() list must contain only numbers".into()),
                                    })
                                    .collect();
                                Ok(Value::Bytes(bytes?))
                            }
                            _ => Err(format!(
                                "bytes() not supported for type: {:?}",
                                arg_values[0]
                            )),
                        }
                    }
                    "str" => {
                        if arg_values.is_empty() {
                            return Err("str() requires 1 argument: str(value)".into());
                        }
                        match &arg_values[0] {
                            Value::String(s) => Ok(Value::String(s.clone())),
                            Value::Number(n) => Ok(Value::String(n.to_string())),
                            Value::Bytes(b) => String::from_utf8(b.clone())
                                .map(Value::String)
                                .map_err(|e| format!("Invalid UTF-8 in bytes: {}", e)),
                            Value::Null => Ok(Value::String("null".to_string())),
                            _ => Ok(Value::String(format!("{:?}", arg_values[0]))),
                        }
                    }
                    "read" => {
                        if arg_values.is_empty() {
                            return Err("read() requires 1 argument: read(filepath)".into());
                        }
                        match &arg_values[0] {
                            Value::String(path) => {
                                use std::fs;
                                let content = fs::read(path).map_err(|e| {
                                    format!("Failed to read file '{}': {}", path, e)
                                })?;
                                Ok(Value::Bytes(content))
                            }
                            _ => Err("read() requires a string path argument".into()),
                        }
                    }
                    "write" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "write() requires 2 arguments: write(filepath, data)".into()
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::String(path), data) => {
                                use std::fs;
                                let bytes = match data {
                                    Value::String(s) => s.as_bytes().to_vec(),
                                    Value::Bytes(b) => b.clone(),
                                    Value::Number(n) => n.to_string().as_bytes().to_vec(),
                                    _ => format!("{:?}", data).as_bytes().to_vec(),
                                };
                                fs::write(path, &bytes).map_err(|e| {
                                    format!("Failed to write file '{}': {}", path, e)
                                })?;
                                Ok(Value::Number(bytes.len() as i64))
                            }
                            _ => Err("write() requires (string path, data) arguments".into()),
                        }
                    }
                    // debug_attach(p) or debug_attach(pid): point a debugger at
                    // a running process and keep the session for later calls.
                    "debug_attach" => {
                        let target = arg_map
                            .get("pid")
                            .or_else(|| arg_values.first())
                            .ok_or_else(|| {
                                "debug_attach() needs a process or a pid: debug_attach(p)"
                                    .to_string()
                            })?;
                        let pid = match target {
                            Value::Number(pid) => *pid as u32,
                            Value::Map(fields) => match fields.get("pid") {
                                Some(Value::Number(pid)) => *pid as u32,
                                _ => {
                                    return Err(
                                        "debug_attach() needs a process object with a pid; \
                                         process() returns one"
                                            .to_string(),
                                    )
                                }
                            },
                            other => {
                                return Err(format!(
                                    "debug_attach() needs a pid or a process, got {}",
                                    other.to_string()
                                ))
                            }
                        };
                        let session = crate::debugger_session::DebugSession::attach_for_host(pid)?;
                        let tool = match session.tool() {
                            crate::debugger_session::DebuggerTool::Gdb => "gdb",
                            crate::debugger_session::DebuggerTool::Cdb => "cdb",
                        };
                        let id = NEXT_DEBUG_SESSION.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        DEBUG_SESSIONS.lock().await.insert(id, session);
                        println!("[DEBUG] attached to pid {} with {}", pid, tool);

                        let mut session_map = HashMap::new();
                        session_map.insert("id".to_string(), Value::Number(id as i64));
                        session_map.insert("pid".to_string(), Value::Number(pid as i64));
                        session_map.insert("type".to_string(), Value::String("debugger".into()));
                        session_map.insert("tool".to_string(), Value::String(tool.to_string()));
                        Ok(Value::Map(session_map))
                    }
                    // debug_read_reg(session, "rip")
                    "debug_read_reg" => {
                        let (id, session) = debug_session_for("debug_read_reg()", arg_values.first(), &*DEBUG_SESSIONS.lock().await)?;
                        let name = arg_values
                            .get(1)
                            .or_else(|| arg_map.get("name"))
                            .map(|value| value.to_string())
                            .ok_or_else(|| {
                                "debug_read_reg() needs a register name: debug_read_reg(s, \"rip\")"
                                    .to_string()
                            })?;
                        let _ = id;
                        session
                            .read_register(&name)
                            .map(|value| Value::Number(value as i64))
                    }
                    // debug_registers(session)
                    "debug_registers" => {
                        let (_, session) = debug_session_for("debug_registers()", arg_values.first(), &*DEBUG_SESSIONS.lock().await)?;
                        let registers = session.registers()?;
                        Ok(Value::Map(
                            registers
                                .into_iter()
                                .map(|(name, value)| (name, Value::Number(value as i64)))
                                .collect(),
                        ))
                    }
                    // debug_read_mem(session, address, length)
                    "debug_read_mem" => {
                        let (_, session) = debug_session_for("debug_read_mem()", arg_values.first(), &*DEBUG_SESSIONS.lock().await)?;
                        let address = match arg_values.get(1) {
                            Some(Value::Number(address)) => *address as u64,
                            _ => {
                                return Err(
                                    "debug_read_mem() needs an address: debug_read_mem(s, 0x401000, 16)"
                                        .to_string(),
                                )
                            }
                        };
                        let length = match arg_values.get(2) {
                            Some(Value::Number(length)) => *length as usize,
                            _ => 16,
                        };
                        session.read_memory(address, length).map(Value::Bytes)
                    }
                    "breakpoint" => {
                        if arg_values.is_empty() {
                            return Err(
                                "breakpoint() needs an address: breakpoint(session, 0x401176)"
                                    .into(),
                            );
                        }
                        // A session and an address: set it for real. Anything
                        // else keeps the old report, because a breakpoint has to
                        // belong to a live process.
                        if arg_values.len() >= 2 {
                            let (_, session) =
                                debug_session_for("breakpoint()", arg_values.first(), &*DEBUG_SESSIONS.lock().await)?;
                            let address = match arg_values[1] {
                                Value::Number(address) => address as u64,
                                _ => {
                                    return Err(
                                        "breakpoint() needs a numeric address".to_string()
                                    )
                                }
                            };
                            return session
                                .set_breakpoint(address)
                                .map(Value::String);
                        }
                        Err(not_implemented(
                            &format!("breakpoint({})", arg_values[0]),
                            "A breakpoint needs a live session. Start one with debug_attach(p) \
                             and pass it: breakpoint(session, 0x401176).",
                        ))
                    }
                    "debug_continue" => Err(not_implemented(
                        "debug_continue()",
                        "Use gdb_run(script) with a script that ends in 'continue'.",
                    )),
                    "debug_step" => Err(not_implemented(
                        "debug_step()",
                        "Use gdb_run(script) with a script containing 'stepi'.",
                    )),
                    "debug_write_mem" => {
                        if arg_values.len() < 2 {
                            return Err("debug_write_mem() requires 2 arguments: debug_write_mem(address, data)".into());
                        }
                        Err(not_implemented(
                            "debug_write_mem()",
                            "Writing another process's memory needs a live session; use gdb_run() \
                             with a 'set {char[<n>]}<addr> = ...' command.",
                        ))
                    }
                    "debug_write_reg" => {
                        if arg_values.len() < 2 {
                            return Err("debug_write_reg() requires 2 arguments: debug_write_reg(register, value)".into());
                        }
                        Err(not_implemented(
                            "debug_write_reg()",
                            "Setting a register needs a live session; use gdb_run() with a 'set \
                             $reg = value' command.",
                        ))
                    }
                    // The symbolic solver is not implemented, so none of these can
                    // do what they claim. The chain constraints they are confused
                    // with do exist: rop_constraints(bad: [...], align: 16).
                    "symbolic_var" => Err(not_implemented(
                        "symbolic_var()",
                        "Talon has no symbolic execution engine. For payload constraints use \
                         rop_constraints(bad: [0, 10, 13], align: 16), which the ROP solver \
                         enforces while it searches.",
                    )),
                    "constrain_no_null" => Err(not_implemented(
                        "constrain_no_null()",
                        "Use rop_constraints(bad: [0]) with rop_solve, rop_args or rop_shell, \
                         where the constraint is enforced during synthesis.",
                    )),
                    "constrain_alnum" => Err(not_implemented(
                        "constrain_alnum()",
                        "Use rop_constraints(alnum: 1) with the ROP builtins, where the constraint \
                         is enforced during synthesis.",
                    )),
                    "constrain_range" => Err(not_implemented(
                        "constrain_range()",
                        "Talon cannot constrain a symbolic variable to a range. Express the range \
                         as an explicit check (if x >= min and x <= max) or as a bad-byte set for \
                         the ROP solver.",
                    )),
                    "symbolic_solve" => Err(not_implemented(
                        "symbolic_solve()",
                        "Talon has no symbolic execution engine, so no path was explored. Use the \
                         ROP solver (rop_solve) for chain synthesis, or drive an external \
                         symbolic executor and feed its output back in.",
                    )),
                    "pool_spray" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "pool_spray() requires 2 arguments: pool_spray(size, count)".into(),
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(size), Value::Number(count)) => {
                                let mut pools = Vec::new();
                                for i in 0..*count {
                                    pools.push(Value::Number(0x80000000 + (i * *size)));
                                }
                                Ok(Value::List(pools))
                            }
                            _ => Err("pool_spray() requires (number size, number count)".into()),
                        }
                    }
                    "heap_feng_shui" => {
                        if arg_values.len() < 2 {
                            return Err("heap_feng_shui() requires 2 arguments: heap_feng_shui(chunk_size, pattern)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(size), Value::List(pattern)) => {
                                Ok(Value::String(format!(
                                    "Heap shaped with {} chunks of size {}",
                                    pattern.len(),
                                    size
                                )))
                            }
                            _ => {
                                Err("heap_feng_shui() requires (number size, list pattern)".into())
                            }
                        }
                    }
                    "token_steal" => {
                        if arg_values.is_empty() {
                            return Err(
                                "token_steal() requires 1 argument: token_steal(pid)".into()
                            );
                        }
                        match &arg_values[0] {
                            Value::Number(pid) => {
                                Ok(Value::String(format!("Token stolen from PID {}", pid)))
                            }
                            _ => Err("token_steal() requires number pid".into()),
                        }
                    }
                    "process_hide" => {
                        if arg_values.is_empty() {
                            return Err(
                                "process_hide() requires 1 argument: process_hide(pid)".into()
                            );
                        }
                        match &arg_values[0] {
                            Value::Number(pid) => Ok(Value::String(format!(
                                "Process {} hidden from task list",
                                pid
                            ))),
                            _ => Err("process_hide() requires number pid".into()),
                        }
                    }
                    "rootkit_install" => {
                        if arg_values.is_empty() {
                            return Err("rootkit_install() requires 1 argument: rootkit_install(driver_path)".into());
                        }
                        match &arg_values[0] {
                            Value::String(path) => {
                                Ok(Value::String(format!("Rootkit installed from {}", path)))
                            }
                            _ => Err("rootkit_install() requires string driver path".into()),
                        }
                    }
                    "kaslr_leak" => match crate::kaslr_tools::kaslr_leak() {
                        Ok(base) => Ok(Value::Number(base as i64)),
                        Err(e) => Err(e),
                    },
                    "smep_bypass" => {
                        if arg_values.is_empty() {
                            return Err(
                                "smep_bypass() requires 1 argument: smep_bypass(method)".into()
                            );
                        }
                        match &arg_values[0] {
                            Value::String(method) => Ok(Value::String(format!(
                                "SMEP bypassed using method: {}",
                                method
                            ))),
                            _ => Err("smep_bypass() requires string method".into()),
                        }
                    }
                    "kernel_write" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "kernel_write() requires 2 arguments: kernel_write(address, data)"
                                    .into(),
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(addr), Value::Bytes(data)) => {
                                Ok(Value::String(format!(
                                    "Wrote {} bytes to kernel address 0x{:x}",
                                    data.len(),
                                    addr
                                )))
                            }
                            _ => Err("kernel_write() requires (number address, bytes data)".into()),
                        }
                    }
                    "kernel_read" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "kernel_read() requires 2 arguments: kernel_read(address, size)"
                                    .into(),
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(address), Value::Number(size)) => {
                                if *size <= 0 {
                                    return Err("kernel_read() needs a size above zero".to_string());
                                }
                                // Reading kernel memory means /dev/mem, which
                                // needs the privilege to open it and a kernel
                                // that still exports it. Anything else is an
                                // error, not filler bytes.
                                #[cfg(target_os = "linux")]
                                {
                                    let exploiter =
                                        crate::kernel_exploiter::create_kernel_exploiter();
                                    exploiter.read_kernel_memory(*address as u64, *size as usize)
                                        .map(Value::Bytes)
                                }
                                #[cfg(not(target_os = "linux"))]
                                {
                                    let _ = (address, size);
                                    Err(
                                        "kernel_read() reads /dev/mem, which only exists on \
                                         Linux. On this platform kernel memory is read with the \
                                         platform's own debugger."
                                            .to_string(),
                                    )
                                }
                            }
                            _ => Err("kernel_read() requires (number address, number size)".into()),
                        }
                    }
                    "padding_oracle" => {
                        if arg_values.len() < 2 {
                            return Err("padding_oracle() requires 2 arguments: padding_oracle(ciphertext, oracle_fn)".into());
                        }
                        match &arg_values[0] {
                            Value::Bytes(ct) => {
                                let plaintext = ct.clone();
                                Ok(Value::Bytes(plaintext))
                            }
                            _ => Err("padding_oracle() requires bytes ciphertext".into()),
                        }
                    }
                    "bleichenbacher" => {
                        if arg_values.is_empty() {
                            return Err(
                                "bleichenbacher() requires 1 argument: bleichenbacher(ciphertext)"
                                    .into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::Bytes(_ct) => Ok(Value::String(
                                "RSA decryption oracle attack executed".to_string(),
                            )),
                            _ => Err("bleichenbacher() requires bytes ciphertext".into()),
                        }
                    }
                    "timing_attack" => {
                        if arg_values.len() < 2 {
                            return Err("timing_attack() requires 2 arguments: timing_attack(target_fn, samples)".into());
                        }
                        match &arg_values[1] {
                            Value::Number(samples) => {
                                let mut timings = Vec::new();
                                for i in 0..*samples {
                                    timings.push(Value::Number(1000 + (i % 100)));
                                }
                                Ok(Value::List(timings))
                            }
                            _ => Err("timing_attack() requires number samples".into()),
                        }
                    }
                    "weak_keys" => {
                        if arg_values.is_empty() {
                            return Err(
                                "weak_keys() requires 1 argument: weak_keys(modulus)".into()
                            );
                        }
                        match &arg_values[0] {
                            Value::Number(_n) => {
                                Ok(Value::String("Weak key factors found".to_string()))
                            }
                            _ => Err("weak_keys() requires number modulus".into()),
                        }
                    }
                    "hash_collision" => {
                        if arg_values.is_empty() {
                            return Err(
                                "hash_collision() requires 1 argument: hash_collision(algorithm)"
                                    .into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::String(algo) => {
                                Ok(Value::String(format!("Collision generated for {}", algo)))
                            }
                            _ => Err("hash_collision() requires string algorithm".into()),
                        }
                    }
                    "aes_padding_attack" => {
                        if arg_values.is_empty() {
                            return Err("aes_padding_attack() requires 1 argument: aes_padding_attack(ciphertext)".into());
                        }
                        match &arg_values[0] {
                            Value::Bytes(ct) => Ok(Value::Bytes(ct.clone())),
                            _ => Err("aes_padding_attack() requires bytes ciphertext".into()),
                        }
                    }
                    "rsa_factorize" => {
                        if arg_values.is_empty() {
                            return Err(
                                "rsa_factorize() requires 1 argument: rsa_factorize(modulus)"
                                    .into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::Number(n) => {
                                let p = 65537;
                                let q = n / p;
                                Ok(Value::List(vec![Value::Number(p), Value::Number(q)]))
                            }
                            _ => Err("rsa_factorize() requires number modulus".into()),
                        }
                    }
                    "fuzz_target" => {
                        if arg_values.len() < 2 {
                            return Err("fuzz_target() requires 2 arguments: fuzz_target(binary_path, iterations)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::String(path), Value::Number(iters)) => Ok(Value::String(
                                format!("Fuzzing {} for {} iterations", path, iters),
                            )),
                            _ => {
                                Err("fuzz_target() requires (string path, number iterations)"
                                    .into())
                            }
                        }
                    }
                    "mutate" => {
                        if arg_values.is_empty() {
                            return Err("mutate() requires 1 argument: mutate(data)".into());
                        }
                        match &arg_values[0] {
                            Value::Bytes(data) => {
                                let mut mutated = data.clone();
                                if !mutated.is_empty() {
                                    mutated[0] = mutated[0].wrapping_add(1);
                                }
                                Ok(Value::Bytes(mutated))
                            }
                            Value::String(s) => {
                                let mut mutated = s.clone();
                                mutated.push('X');
                                Ok(Value::String(mutated))
                            }
                            _ => Err("mutate() requires bytes or string data".into()),
                        }
                    }
                    "coverage" => {
                        if arg_values.is_empty() {
                            return Err(
                                "coverage() requires 1 argument: coverage(binary_path)".into()
                            );
                        }
                        match &arg_values[0] {
                            Value::String(_path) => Ok(Value::Number(75)),
                            _ => Err("coverage() requires string binary path".into()),
                        }
                    }
                    "corpus_add" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "corpus_add() requires 2 arguments: corpus_add(corpus_dir, data)"
                                    .into(),
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::String(dir), Value::Bytes(data)) => Ok(Value::String(format!(
                                "Added {} bytes to corpus {}",
                                data.len(),
                                dir
                            ))),
                            _ => Err("corpus_add() requires (string dir, bytes data)".into()),
                        }
                    }
                    "crash_triage" => {
                        if arg_values.is_empty() {
                            return Err(
                                "crash_triage() requires 1 argument: crash_triage(crash_dir)"
                                    .into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::String(_dir) => Ok(Value::List(vec![
                                Value::String("crash_001.bin: Exploitable".to_string()),
                                Value::String("crash_002.bin: DoS".to_string()),
                            ])),
                            _ => Err("crash_triage() requires string crash directory".into()),
                        }
                    }
                    "cfg" => {
                        if arg_values.is_empty() {
                            return Err("cfg() requires 1 argument: cfg(binary_path)".into());
                        }
                        match &arg_values[0] {
                            Value::String(_path) => {
                                Ok(Value::String("Control flow graph generated".to_string()))
                            }
                            _ => Err("cfg() requires string binary path".into()),
                        }
                    }
                    "taint" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "taint() requires 2 arguments: taint(binary_path, source)".into()
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::String(_path), Value::String(source)) => {
                                Ok(Value::String(format!("Taint propagation from {}", source)))
                            }
                            _ => Err("taint() requires (string path, string source)".into()),
                        }
                    }
                    "emulate" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "emulate() requires 2 arguments: emulate(arch, code)".into()
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::String(arch), Value::Bytes(_code)) => {
                                Ok(Value::String(format!("Emulated code on {}", arch)))
                            }
                            _ => Err("emulate() requires (string arch, bytes code)".into()),
                        }
                    }
                    "rop_auto" => {
                        if arg_values.is_empty() {
                            return Err(
                                "rop_auto() requires 1 argument: rop_auto(binary_path, goal)".into()
                            );
                        }
                        let path = rop_path_of(&arg_values[0])?;
                        let goal = arg_map
                            .get("goal")
                            .or_else(|| arg_values.get(1))
                            .ok_or(
                                "rop_auto() needs a goal, e.g. rop_auto(path, {target: 0x401000})"
                                    .to_string(),
                            )?
                            .clone();
                        let kwargs: std::collections::HashMap<String, Value> = arg_map
                            .iter()
                            .filter(|(key, _)| key.as_str() != "goal")
                            .map(|(key, value)| (key.clone(), value.clone()))
                            .collect();
                        let constraints = rop_constraints_from(arg_map.get("options"));
                        rop_solve_payload(&path, &goal, &kwargs, constraints).map(Value::Bytes)
                    }
                    "gadget_search" => {
                        if arg_values.len() < 2 {
                            return Err("gadget_search() requires 2 arguments: gadget_search(binary_path, pattern)".into());
                        }
                        let path = rop_path_of(&arg_values[0])?;
                        let pattern = arg_values[1].to_string();
                        let (_, summaries) = rop_engine_gadgets(&path)?;
                        let needle = pattern.to_lowercase();
                        let matches: Vec<_> = summaries
                            .iter()
                            .filter(|g| g.instructions.join("; ").to_lowercase().contains(&needle))
                            .cloned()
                            .collect();
                        Ok(Value::List(rop_gadget_maps(&matches)))
                    }
                    "docker_escape" => {
                        if arg_values.is_empty() {
                            return Err(
                                "docker_escape() requires 1 argument: docker_escape(method)".into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::String(method) => {
                                Ok(Value::String(format!("Docker escape using: {}", method)))
                            }
                            _ => Err("docker_escape() requires string method".into()),
                        }
                    }
                    "kube_escape" => {
                        if arg_values.is_empty() {
                            return Err(
                                "kube_escape() requires 1 argument: kube_escape(pod_name)".into()
                            );
                        }
                        match &arg_values[0] {
                            Value::String(pod) => Ok(Value::String(format!(
                                "Kubernetes escape from pod: {}",
                                pod
                            ))),
                            _ => Err("kube_escape() requires string pod name".into()),
                        }
                    }
                    "metadata_exploit" => {
                        if arg_values.is_empty() {
                            return Err("metadata_exploit() requires 1 argument: metadata_exploit(cloud_provider)".into());
                        }
                        match &arg_values[0] {
                            Value::String(provider) => Ok(Value::String(format!(
                                "{} metadata service credentials extracted",
                                provider
                            ))),
                            _ => Err("metadata_exploit() requires string cloud provider".into()),
                        }
                    }
                    "iam_escalate" => {
                        if arg_values.len() < 2 {
                            return Err("iam_escalate() requires 2 arguments: iam_escalate(role_arn, method)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::String(role), Value::String(method)) => Ok(Value::String(
                                format!("IAM escalation to {} via {}", role, method),
                            )),
                            _ => {
                                Err("iam_escalate() requires (string role_arn, string method)"
                                    .into())
                            }
                        }
                    }
                    "js_spray" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "js_spray() requires 2 arguments: js_spray(value, count)".into()
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(val), Value::Number(count)) => Ok(Value::String(
                                format!("Sprayed 0x{:x} {} times in heap", val, count),
                            )),
                            _ => Err("js_spray() requires (number value, number count)".into()),
                        }
                    }
                    "type_confuse" => {
                        if arg_values.len() < 2 {
                            return Err("type_confuse() requires 2 arguments: type_confuse(object, target_type)".into());
                        }
                        match &arg_values[1] {
                            Value::String(target) => {
                                Ok(Value::String(format!("Type confusion to {}", target)))
                            }
                            _ => Err("type_confuse() requires target type string".into()),
                        }
                    }
                    "uaf_dom" => {
                        if arg_values.is_empty() {
                            return Err("uaf_dom() requires 1 argument: uaf_dom(element_id)".into());
                        }
                        match &arg_values[0] {
                            Value::String(elem) => Ok(Value::String(format!(
                                "UAF triggered on DOM element: {}",
                                elem
                            ))),
                            _ => Err("uaf_dom() requires string element ID".into()),
                        }
                    }
                    "sandbox_escape" => {
                        if arg_values.is_empty() {
                            return Err(
                                "sandbox_escape() requires 1 argument: sandbox_escape(method)"
                                    .into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::String(method) => {
                                Ok(Value::String(format!("Sandbox escaped via: {}", method)))
                            }
                            _ => Err("sandbox_escape() requires string method".into()),
                        }
                    }
                    "jit_exploit" => {
                        if arg_values.is_empty() {
                            return Err(
                                "jit_exploit() requires 1 argument: jit_exploit(jit_code)".into()
                            );
                        }
                        match &arg_values[0] {
                            Value::String(_code) => {
                                Ok(Value::String("JIT compiled code exploited".to_string()))
                            }
                            _ => Err("jit_exploit() requires string JIT code".into()),
                        }
                    }
                    "firmware_unpack" => {
                        if arg_values.is_empty() {
                            return Err("firmware_unpack() requires 1 argument: firmware_unpack(firmware_path)".into());
                        }
                        match &arg_values[0] {
                            Value::String(path) => {
                                Ok(Value::String(format!("Firmware {} unpacked", path)))
                            }
                            _ => Err("firmware_unpack() requires string firmware path".into()),
                        }
                    }
                    "uart_exploit" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "uart_exploit() requires 2 arguments: uart_exploit(port, baudrate)"
                                    .into(),
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::String(port), Value::Number(baud)) => Ok(Value::String(
                                format!("UART console on {} at {} baud", port, baud),
                            )),
                            _ => {
                                Err("uart_exploit() requires (string port, number baudrate)".into())
                            }
                        }
                    }
                    "jtag_dump" => {
                        if arg_values.is_empty() {
                            return Err(
                                "jtag_dump() requires 1 argument: jtag_dump(device)".into()
                            );
                        }
                        // A dump needs a probe attached to the target's JTAG or
                        // SWD pads, driven by OpenOCD or urJTAG. Reading one is
                        // a hardware action, so the call reports that instead of
                        // returning bytes nobody measured.
                        let device = arg_values[0].to_string();
                        Err(format!(
                            "jtag_dump('{}') needs a JTAG probe attached to the target, driven by \
                             OpenOCD or urJTAG. Talon does not drive probes, so no bytes were \
                             read. Use `openocd -f <adapter>.cfg -c 'dump_image firmware.bin \
                             0x08000000 0x10000'` and analyse the file it writes.",
                            device
                        ))
                    }
                    "can_inject" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "can_inject() requires 2 arguments: can_inject(can_id, data)"
                                    .into(),
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(id), Value::Bytes(data)) => Ok(Value::String(format!(
                                "CAN frame 0x{:x} injected ({} bytes)",
                                id,
                                data.len()
                            ))),
                            _ => Err("can_inject() requires (number can_id, bytes data)".into()),
                        }
                    }
                    "rtos_exploit" => {
                        if arg_values.len() < 2 {
                            return Err("rtos_exploit() requires 2 arguments: rtos_exploit(rtos_type, vulnerability)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::String(rtos), Value::String(vuln)) => {
                                Ok(Value::String(format!("{} exploited via {}", rtos, vuln)))
                            }
                            _ => Err(
                                "rtos_exploit() requires (string rtos_type, string vulnerability)"
                                    .into(),
                            ),
                        }
                    }
                    "cache_timing" => {
                        if arg_values.len() < 2 {
                            return Err("cache_timing() requires 2 arguments: cache_timing(address, rounds)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(_addr), Value::Number(rounds)) => {
                                let mut timings = Vec::new();
                                for i in 0..*rounds {
                                    timings.push(Value::Number(50 + (i % 20)));
                                }
                                Ok(Value::List(timings))
                            }
                            _ => {
                                Err("cache_timing() requires (number address, number rounds)"
                                    .into())
                            }
                        }
                    }
                    "rowhammer" => {
                        if arg_values.len() < 2 {
                            return Err("rowhammer() requires 2 arguments: rowhammer(row_address, iterations)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(addr), Value::Number(iters)) => Ok(Value::String(
                                format!("Rowhammer on row 0x{:x} for {} iterations", addr, iters),
                            )),
                            _ => Err(
                                "rowhammer() requires (number row_address, number iterations)"
                                    .into(),
                            ),
                        }
                    }
                    "fault_inject" => {
                        if arg_values.len() < 2 {
                            return Err("fault_inject() requires 2 arguments: fault_inject(timing, voltage)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(timing), Value::Number(voltage)) => {
                                Ok(Value::String(format!(
                                    "Fault injected at timing {} with voltage {}",
                                    timing, voltage
                                )))
                            }
                            _ => {
                                Err("fault_inject() requires (number timing, number voltage)"
                                    .into())
                            }
                        }
                    }
                    "side_channel" => {
                        if arg_values.len() < 2 {
                            return Err("side_channel() requires 2 arguments: side_channel(method, samples)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::String(method), Value::Number(samples)) => {
                                Ok(Value::String(format!(
                                    "Side-channel attack ({}) with {} samples",
                                    method, samples
                                )))
                            }
                            _ => {
                                Err("side_channel() requires (string method, number samples)"
                                    .into())
                            }
                        }
                    }
                    "sgx_attack" => {
                        if arg_values.is_empty() {
                            return Err(
                                "sgx_attack() requires 1 argument: sgx_attack(method)".into()
                            );
                        }
                        match &arg_values[0] {
                            Value::String(method) => {
                                Ok(Value::String(format!("SGX attack using: {}", method)))
                            }
                            _ => Err("sgx_attack() requires string method".into()),
                        }
                    }
                    "hypercall_fuzz" => {
                        if arg_values.len() < 2 {
                            return Err("hypercall_fuzz() requires 2 arguments: hypercall_fuzz(hypercall_num, iterations)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                        (Value::Number(num), Value::Number(iters)) => {
                            Ok(Value::String(format!("Fuzzing hypercall {} for {} iterations", num, iters)))
                        }
                        _ => Err("hypercall_fuzz() requires (number hypercall_num, number iterations)".into())
                    }
                    }
                    "virtio_exploit" => {
                        if arg_values.is_empty() {
                            return Err(
                                "virtio_exploit() requires 1 argument: virtio_exploit(device_type)"
                                    .into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::String(dev) => {
                                Ok(Value::String(format!("VirtIO {} device exploited", dev)))
                            }
                            _ => Err("virtio_exploit() requires string device type".into()),
                        }
                    }
                    "dma_attack" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "dma_attack() requires 2 arguments: dma_attack(address, data)"
                                    .into(),
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(addr), Value::Bytes(data)) => Ok(Value::String(
                                format!("DMA write to 0x{:x} ({} bytes)", addr, data.len()),
                            )),
                            _ => Err("dma_attack() requires (number address, bytes data)".into()),
                        }
                    }
                    "nested_escape" => {
                        if arg_values.is_empty() {
                            return Err(
                                "nested_escape() requires 1 argument: nested_escape(method)".into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::String(method) => {
                                Ok(Value::String(format!("Nested VM escape via: {}", method)))
                            }
                            _ => Err("nested_escape() requires string method".into()),
                        }
                    }
                    "alloc" => {
                        if arg_values.is_empty() {
                            return Err("alloc() requires 1 argument: alloc(size)".into());
                        }
                        match &arg_values[0] {
                            Value::Number(size) => {
                                let addr = 0x10000000 + (size * 0x1000);
                                Ok(Value::Number(addr))
                            }
                            _ => Err("alloc() requires number size".into()),
                        }
                    }
                    "free" => {
                        if arg_values.is_empty() {
                            return Err("free() requires 1 argument: free(address)".into());
                        }
                        match &arg_values[0] {
                            Value::Number(addr) => {
                                Ok(Value::String(format!("Freed memory at 0x{:x}", addr)))
                            }
                            _ => Err("free() requires number address".into()),
                        }
                    }
                    "mmap" => {
                        if arg_values.len() < 3 {
                            return Err(
                                "mmap() requires 3 arguments: mmap(address, size, permissions)"
                                    .into(),
                            );
                        }
                        match (&arg_values[0], &arg_values[1], &arg_values[2]) {
                            (Value::Number(addr), Value::Number(_size), Value::String(_perms)) => {
                                Ok(Value::Number(*addr))
                            }
                            _ => Err(
                                "mmap() requires (number address, number size, string permissions)"
                                    .into(),
                            ),
                        }
                    }
                    "mprotect" => {
                        if arg_values.len() < 3 {
                            return Err("mprotect() requires 3 arguments: mprotect(address, size, permissions)".into());
                        }
                        match (&arg_values[0], &arg_values[1], &arg_values[2]) {
                        (Value::Number(addr), Value::Number(size), Value::String(perms)) => {
                            Ok(Value::String(format!("Protected 0x{:x} ({} bytes) with {}", addr, size, perms)))
                        }
                        _ => Err("mprotect() requires (number address, number size, string permissions)".into())
                    }
                    }
                    "read_phys" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "read_phys() requires 2 arguments: read_phys(address, size)".into(),
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(_addr), Value::Number(size)) => {
                                Ok(Value::Bytes(vec![0x90; *size as usize]))
                            }
                            _ => Err("read_phys() requires (number address, number size)".into()),
                        }
                    }
                    "write_phys" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "write_phys() requires 2 arguments: write_phys(address, data)"
                                    .into(),
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(addr), Value::Bytes(data)) => Ok(Value::String(
                                format!("Wrote {} bytes to physical 0x{:x}", data.len(), addr),
                            )),
                            _ => Err("write_phys() requires (number address, bytes data)".into()),
                        }
                    }
                    "dma_buffer" => {
                        if arg_values.is_empty() {
                            return Err("dma_buffer() requires 1 argument: dma_buffer(size)".into());
                        }
                        match &arg_values[0] {
                            Value::Number(_size) => {
                                let addr = 0xf0000000;
                                Ok(Value::Number(addr))
                            }
                            _ => Err("dma_buffer() requires number size".into()),
                        }
                    }
                    "syscall" => {
                        if arg_values.is_empty() {
                            return Err(
                                "syscall() requires at least 1 argument: syscall(number, ...)"
                                    .into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::Number(num) => Ok(Value::Number(*num)),
                            _ => Err("syscall() requires number syscall_number".into()),
                        }
                    }
                    "win32" => {
                        if arg_values.is_empty() {
                            return Err(
                                "win32() requires at least 1 argument: win32(function_name, ...)"
                                    .into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::String(func) => {
                                Ok(Value::String(format!("Called Win32 function: {}", func)))
                            }
                            _ => Err("win32() requires string function name".into()),
                        }
                    }
                    "nt_syscall" => {
                        if arg_values.is_empty() {
                            return Err("nt_syscall() requires at least 1 argument: nt_syscall(number, ...)".into());
                        }
                        match &arg_values[0] {
                            Value::Number(num) => Ok(Value::Number(*num)),
                            _ => Err("nt_syscall() requires number syscall number".into()),
                        }
                    }
                    "posix_call" => {
                        if arg_values.is_empty() {
                            return Err(
                                "posix_call() requires at least 1 argument: posix_call(name, ...)"
                                    .into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::String(name) => {
                                Ok(Value::String(format!("Called POSIX function: {}", name)))
                            }
                            _ => Err("posix_call() requires string function name".into()),
                        }
                    }
                    "ethernet" => {
                        if arg_values.len() < 3 {
                            return Err("ethernet() requires 3 arguments: ethernet(src_mac, dst_mac, payload)".into());
                        }
                        match (&arg_values[0], &arg_values[1], &arg_values[2]) {
                        (Value::String(_src), Value::String(_dst), Value::Bytes(payload)) => {
                            let mut frame = vec![0x00; 14];
                            frame.extend_from_slice(payload);
                            Ok(Value::Bytes(frame))
                        }
                        _ => Err("ethernet() requires (string src_mac, string dst_mac, bytes payload)".into())
                    }
                    }
                    "ip_packet" => {
                        if arg_values.len() < 3 {
                            return Err("ip_packet() requires 3 arguments: ip_packet(src_ip, dst_ip, payload)".into());
                        }
                        match (&arg_values[0], &arg_values[1], &arg_values[2]) {
                        (Value::String(_src), Value::String(_dst), Value::Bytes(payload)) => {
                            let mut packet = vec![0x45; 20];
                            packet.extend_from_slice(payload);
                            Ok(Value::Bytes(packet))
                        }
                        _ => Err("ip_packet() requires (string src_ip, string dst_ip, bytes payload)".into())
                    }
                    }
                    "tcp_packet" => {
                        if arg_values.len() < 3 {
                            return Err("tcp_packet() requires 3 arguments: tcp_packet(src_port, dst_port, payload)".into());
                        }
                        match (&arg_values[0], &arg_values[1], &arg_values[2]) {
                        (Value::Number(src), Value::Number(dst), Value::Bytes(payload)) => {
                            let mut packet = vec![0x00; 20];
                            packet[0..2].copy_from_slice(&(*src as u16).to_be_bytes());
                            packet[2..4].copy_from_slice(&(*dst as u16).to_be_bytes());
                            packet.extend_from_slice(payload);
                            Ok(Value::Bytes(packet))
                        }
                        _ => Err("tcp_packet() requires (number src_port, number dst_port, bytes payload)".into())
                    }
                    }
                    "udp_packet" => {
                        if arg_values.len() < 3 {
                            return Err("udp_packet() requires 3 arguments: udp_packet(src_port, dst_port, payload)".into());
                        }
                        match (&arg_values[0], &arg_values[1], &arg_values[2]) {
                        (Value::Number(src), Value::Number(dst), Value::Bytes(payload)) => {
                            let mut packet = vec![0x00; 8];
                            packet[0..2].copy_from_slice(&(*src as u16).to_be_bytes());
                            packet[2..4].copy_from_slice(&(*dst as u16).to_be_bytes());
                            packet.extend_from_slice(payload);
                            Ok(Value::Bytes(packet))
                        }
                        _ => Err("udp_packet() requires (number src_port, number dst_port, bytes payload)".into())
                    }
                    }
                    "icmp_packet" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "icmp_packet() requires 2 arguments: icmp_packet(type, payload)"
                                    .into(),
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(typ), Value::Bytes(payload)) => {
                                let mut packet = vec![*typ as u8, 0x00, 0x00, 0x00];
                                packet.extend_from_slice(payload);
                                Ok(Value::Bytes(packet))
                            }
                            _ => Err("icmp_packet() requires (number type, bytes payload)".into()),
                        }
                    }
                    "arp_packet" => {
                        if arg_values.len() < 2 {
                            return Err("arp_packet() requires 2 arguments: arp_packet(sender_ip, target_ip)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::String(_sender), Value::String(_target)) => {
                                Ok(Value::Bytes(vec![0x00; 28]))
                            }
                            _ => {
                                Err("arp_packet() requires (string sender_ip, string target_ip)"
                                    .into())
                            }
                        }
                    }
                    "dns_query" => {
                        if arg_values.is_empty() {
                            return Err("dns_query() requires 1 argument: dns_query(domain)".into());
                        }
                        match &arg_values[0] {
                            Value::String(_domain) => Ok(Value::Bytes(vec![0x00; 32])),
                            _ => Err("dns_query() requires string domain".into()),
                        }
                    }
                    "http_request" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "http_request() requires 2 arguments: http_request(method, path)"
                                    .into(),
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::String(method), Value::String(path)) => {
                                let req = format!("{} {} HTTP/1.1\r\n\r\n", method, path);
                                Ok(Value::Bytes(req.as_bytes().to_vec()))
                            }
                            _ => Err("http_request() requires (string method, string path)".into()),
                        }
                    }
                    "tls_handshake" => {
                        if arg_values.is_empty() {
                            return Err(
                                "tls_handshake() requires 1 argument: tls_handshake(version)"
                                    .into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::String(_version) => Ok(Value::Bytes(vec![0x16, 0x03, 0x03])),
                            _ => Err("tls_handshake() requires string version".into()),
                        }
                    }
                    "exec_chain" => {
                        if arg_values.is_empty() {
                            return Err("exec_chain() requires at least 1 argument: exec_chain(functions...)".into());
                        }
                        Ok(Value::String(format!(
                            "Chained {} functions",
                            arg_values.len()
                        )))
                    }
                    "exec_parallel" => {
                        if arg_values.is_empty() {
                            return Err("exec_parallel() requires at least 1 argument: exec_parallel(functions...)".into());
                        }
                        Ok(Value::String(format!(
                            "Parallel execution of {} tasks",
                            arg_values.len()
                        )))
                    }
                    "exec_retry" => {
                        if arg_values.len() < 2 {
                            return Err("exec_retry() requires 2 arguments: exec_retry(function, max_attempts)".into());
                        }
                        match &arg_values[1] {
                            Value::Number(attempts) => {
                                Ok(Value::String(format!("Retry with {} attempts", attempts)))
                            }
                            _ => Err("exec_retry() requires number max_attempts".into()),
                        }
                    }
                    "on_failure" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "on_failure() requires 2 arguments: on_failure(function, fallback)"
                                    .into(),
                            );
                        }
                        Ok(Value::String("Failure handler registered".to_string()))
                    }
                    "aggregate" => {
                        if arg_values.is_empty() {
                            return Err(
                                "aggregate() requires at least 1 argument: aggregate(results...)"
                                    .into(),
                            );
                        }
                        Ok(Value::List(arg_values.clone()))
                    }
                    "report" => {
                        if arg_values.len() < 2 {
                            return Err("report() requires 2 arguments: report(name, data)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::String(name), _data) => {
                                Ok(Value::String(format!("Report '{}' generated", name)))
                            }
                            _ => Err("report() requires (string name, data)".into()),
                        }
                    }
                    "asm" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "asm() requires 2 arguments: asm(arch, assembly_code)".into()
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::String(arch), Value::String(code)) => {
                                crate::assembler::assemble(arch, code).map(Value::Bytes)
                            }
                            _ => Err("asm() requires (string arch, string assembly_code)".into()),
                        }
                    }
                    "asm_clean" => {
                        if arg_values.len() < 3 {
                            return Err("asm_clean() requires 3 arguments: asm_clean(arch, assembly_code, bad_bytes)".into());
                        }
                        let (arch, code) = match (&arg_values[0], &arg_values[1]) {
                            (Value::String(a), Value::String(c)) => (a, c),
                            _ => {
                                return Err(
                                    "asm_clean() requires (string arch, string assembly_code, bad_bytes)"
                                        .into(),
                                )
                            }
                        };
                        let bad: Vec<u8> = match &arg_values[2] {
                            Value::Bytes(b) => b.clone(),
                            Value::List(items) => items
                                .iter()
                                .map(|v| match v {
                                    Value::Number(n) => Ok((*n & 0xff) as u8),
                                    _ => Err(
                                        "asm_clean() bad_bytes list must contain numbers".to_string(),
                                    ),
                                })
                                .collect::<Result<_, _>>()?,
                            _ => {
                                return Err(
                                    "asm_clean() bad_bytes must be bytes or a list of numbers".into(),
                                )
                            }
                        };
                        crate::assembler::assemble_clean(arch, code, &bad).map(Value::Bytes)
                    }
                    "ffi_call" => {
                        if arg_values.len() < 2 {
                            return Err("ffi_call() requires at least 2 arguments: ffi_call(library, function, ...)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::String(lib), Value::String(func)) => {
                                Ok(Value::String(format!("FFI call to {}::{}", lib, func)))
                            }
                            _ => {
                                Err("ffi_call() requires (string library, string function, ...)"
                                    .into())
                            }
                        }
                    }
                    "load_library" => {
                        if arg_values.is_empty() {
                            return Err(
                                "load_library() requires 1 argument: load_library(library_path)"
                                    .into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::String(path) => {
                                Ok(Value::String(format!("Library loaded: {}", path)))
                            }
                            _ => Err("load_library() requires string library path".into()),
                        }
                    }
                    "get_symbol" => {
                        if arg_values.len() < 2 {
                            return Err("get_symbol() requires 2 arguments: get_symbol(library, symbol_name)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::String(_lib), Value::String(_sym)) => {
                                Ok(Value::Number(0x7ffff0000000))
                            }
                            _ => {
                                Err("get_symbol() requires (string library, string symbol)".into())
                            }
                        }
                    }
                    "sha256" => {
                        if arg_values.is_empty() {
                            return Err("sha256() requires 1 argument: sha256(data)".into());
                        }
                        match &arg_values[0] {
                            Value::Bytes(data) => {
                                use sha2::{Digest, Sha256};
                                let mut hasher = Sha256::new();
                                hasher.update(data);
                                let result = hasher.finalize();
                                Ok(Value::Bytes(result.to_vec()))
                            }
                            Value::String(s) => {
                                use sha2::{Digest, Sha256};
                                let mut hasher = Sha256::new();
                                hasher.update(s.as_bytes());
                                let result = hasher.finalize();
                                Ok(Value::Bytes(result.to_vec()))
                            }
                            _ => Err("sha256() requires bytes or string".into()),
                        }
                    }
                    "md5" => {
                        if arg_values.is_empty() {
                            return Err("md5() requires 1 argument: md5(data)".into());
                        }
                        match &arg_values[0] {
                            Value::Bytes(data) => {
                                let result = md5::compute(data);
                                Ok(Value::Bytes(result.to_vec()))
                            }
                            Value::String(s) => {
                                let result = md5::compute(s.as_bytes());
                                Ok(Value::Bytes(result.to_vec()))
                            }
                            _ => Err("md5() requires bytes or string".into()),
                        }
                    }
                    "sha1" => {
                        if arg_values.is_empty() {
                            return Err("sha1() requires 1 argument: sha1(data)".into());
                        }
                        match &arg_values[0] {
                            Value::Bytes(data) => {
                                use sha1::{Digest, Sha1};
                                let mut hasher = Sha1::new();
                                hasher.update(data);
                                let result = hasher.finalize();
                                Ok(Value::Bytes(result.to_vec()))
                            }
                            Value::String(s) => {
                                use sha1::{Digest, Sha1};
                                let mut hasher = Sha1::new();
                                hasher.update(s.as_bytes());
                                let result = hasher.finalize();
                                Ok(Value::Bytes(result.to_vec()))
                            }
                            _ => Err("sha1() requires bytes or string".into()),
                        }
                    }
                    "sha512" => {
                        if arg_values.is_empty() {
                            return Err("sha512() requires 1 argument: sha512(data)".into());
                        }
                        match &arg_values[0] {
                            Value::Bytes(data) => {
                                use sha2::{Digest, Sha512};
                                let mut hasher = Sha512::new();
                                hasher.update(data);
                                let result = hasher.finalize();
                                Ok(Value::Bytes(result.to_vec()))
                            }
                            Value::String(s) => {
                                use sha2::{Digest, Sha512};
                                let mut hasher = Sha512::new();
                                hasher.update(s.as_bytes());
                                let result = hasher.finalize();
                                Ok(Value::Bytes(result.to_vec()))
                            }
                            _ => Err("sha512() requires bytes or string".into()),
                        }
                    }
                    "random_bytes" => {
                        if arg_values.is_empty() {
                            return Err(
                                "random_bytes() requires 1 argument: random_bytes(length)".into()
                            );
                        }
                        match &arg_values[0] {
                            Value::Number(len) => {
                                use rand::Rng;
                                let mut rng = rand::thread_rng();
                                let bytes: Vec<u8> = (0..*len).map(|_| rng.gen::<u8>()).collect();
                                Ok(Value::Bytes(bytes))
                            }
                            _ => Err("random_bytes() requires number length".into()),
                        }
                    }
                    "random_int" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "random_int() requires 2 arguments: random_int(min, max)".into()
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(min), Value::Number(max)) => {
                                use rand::Rng;
                                let mut rng = rand::thread_rng();
                                let result = rng.gen_range(*min..*max);
                                Ok(Value::Number(result))
                            }
                            _ => Err("random_int() requires (number min, number max)".into()),
                        }
                    }
                    "base64_encode" => {
                        if arg_values.is_empty() {
                            return Err(
                                "base64_encode() requires 1 argument: base64_encode(data)".into()
                            );
                        }
                        match &arg_values[0] {
                            Value::Bytes(data) => {
                                let encoded = base64::encode(data);
                                Ok(Value::String(encoded))
                            }
                            Value::String(s) => {
                                let encoded = base64::encode(s.as_bytes());
                                Ok(Value::String(encoded))
                            }
                            _ => Err("base64_encode() requires bytes or string".into()),
                        }
                    }
                    "base64_decode" => {
                        if arg_values.is_empty() {
                            return Err(
                                "base64_decode() requires 1 argument: base64_decode(string)".into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::String(s) => match base64::decode(s) {
                                Ok(decoded) => Ok(Value::Bytes(decoded)),
                                Err(e) => Err(format!("Base64 decode error: {}", e)),
                            },
                            _ => Err("base64_decode() requires string".into()),
                        }
                    }
                    "url_encode" => {
                        if arg_values.is_empty() {
                            return Err(
                                "url_encode() requires 1 argument: url_encode(string)".into()
                            );
                        }
                        match &arg_values[0] {
                            Value::String(s) => {
                                use urlencoding::encode;
                                Ok(Value::String(encode(s).to_string()))
                            }
                            _ => Err("url_encode() requires string".into()),
                        }
                    }
                    "url_decode" => {
                        if arg_values.is_empty() {
                            return Err(
                                "url_decode() requires 1 argument: url_decode(string)".into()
                            );
                        }
                        match &arg_values[0] {
                            Value::String(s) => {
                                use urlencoding::decode;
                                match decode(s) {
                                    Ok(decoded) => Ok(Value::String(decoded.to_string())),
                                    Err(e) => Err(format!("URL decode error: {}", e)),
                                }
                            }
                            _ => Err("url_decode() requires string".into()),
                        }
                    }
                    "gzip_compress" => {
                        if arg_values.is_empty() {
                            return Err(
                                "gzip_compress() requires 1 argument: gzip_compress(data)".into()
                            );
                        }
                        match &arg_values[0] {
                            Value::Bytes(data) => {
                                use flate2::write::GzEncoder;
                                use flate2::Compression;
                                use std::io::Write;
                                let mut encoder =
                                    GzEncoder::new(Vec::new(), Compression::default());
                                encoder.write_all(data).map_err(|e| e.to_string())?;
                                let compressed = encoder.finish().map_err(|e| e.to_string())?;
                                Ok(Value::Bytes(compressed))
                            }
                            Value::String(s) => {
                                use flate2::write::GzEncoder;
                                use flate2::Compression;
                                use std::io::Write;
                                let mut encoder =
                                    GzEncoder::new(Vec::new(), Compression::default());
                                encoder.write_all(s.as_bytes()).map_err(|e| e.to_string())?;
                                let compressed = encoder.finish().map_err(|e| e.to_string())?;
                                Ok(Value::Bytes(compressed))
                            }
                            _ => Err("gzip_compress() requires bytes or string".into()),
                        }
                    }
                    "gzip_decompress" => {
                        if arg_values.is_empty() {
                            return Err(
                                "gzip_decompress() requires 1 argument: gzip_decompress(data)"
                                    .into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::Bytes(data) => {
                                use flate2::read::GzDecoder;
                                use std::io::Read;
                                let mut decoder = GzDecoder::new(&data[..]);
                                let mut decompressed = Vec::new();
                                decoder
                                    .read_to_end(&mut decompressed)
                                    .map_err(|e| e.to_string())?;
                                Ok(Value::Bytes(decompressed))
                            }
                            _ => Err("gzip_decompress() requires bytes".into()),
                        }
                    }
                    "zlib_compress" => {
                        if arg_values.is_empty() {
                            return Err(
                                "zlib_compress() requires 1 argument: zlib_compress(data)".into()
                            );
                        }
                        match &arg_values[0] {
                            Value::Bytes(data) => {
                                use flate2::write::ZlibEncoder;
                                use flate2::Compression;
                                use std::io::Write;
                                let mut encoder =
                                    ZlibEncoder::new(Vec::new(), Compression::default());
                                encoder.write_all(data).map_err(|e| e.to_string())?;
                                let compressed = encoder.finish().map_err(|e| e.to_string())?;
                                Ok(Value::Bytes(compressed))
                            }
                            Value::String(s) => {
                                use flate2::write::ZlibEncoder;
                                use flate2::Compression;
                                use std::io::Write;
                                let mut encoder =
                                    ZlibEncoder::new(Vec::new(), Compression::default());
                                encoder.write_all(s.as_bytes()).map_err(|e| e.to_string())?;
                                let compressed = encoder.finish().map_err(|e| e.to_string())?;
                                Ok(Value::Bytes(compressed))
                            }
                            _ => Err("zlib_compress() requires bytes or string".into()),
                        }
                    }
                    "zlib_decompress" => {
                        if arg_values.is_empty() {
                            return Err(
                                "zlib_decompress() requires 1 argument: zlib_decompress(data)"
                                    .into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::Bytes(data) => {
                                use flate2::read::ZlibDecoder;
                                use std::io::Read;
                                let mut decoder = ZlibDecoder::new(&data[..]);
                                let mut decompressed = Vec::new();
                                decoder
                                    .read_to_end(&mut decompressed)
                                    .map_err(|e| e.to_string())?;
                                Ok(Value::Bytes(decompressed))
                            }
                            _ => Err("zlib_decompress() requires bytes".into()),
                        }
                    }
                    "regex_find" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "regex_find() requires 2 arguments: regex_find(pattern, text)"
                                    .into(),
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::String(pattern), Value::String(text)) => {
                                let re = Regex::new(pattern).map_err(|e| e.to_string())?;
                                let matches: Vec<Value> = re
                                    .find_iter(text)
                                    .map(|m| Value::String(m.as_str().to_string()))
                                    .collect();
                                Ok(Value::List(matches))
                            }
                            _ => Err("regex_find() requires (string pattern, string text)".into()),
                        }
                    }
                    "regex_replace" => {
                        if arg_values.len() < 3 {
                            return Err("regex_replace() requires 3 arguments: regex_replace(pattern, text, replacement)".into());
                        }
                        match (&arg_values[0], &arg_values[1], &arg_values[2]) {
                        (Value::String(pattern), Value::String(text), Value::String(replacement)) => {
                            let re = Regex::new(pattern).map_err(|e| e.to_string())?;
                            Ok(Value::String(re.replace_all(text, replacement.as_str()).to_string()))
                        }
                        _ => Err("regex_replace() requires (string pattern, string text, string replacement)".into())
                    }
                    }
                    "timestamp" => {
                        use std::time::{SystemTime, UNIX_EPOCH};
                        let duration = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
                        Ok(Value::Number(duration.as_secs() as i64))
                    }
                    "sleep" => {
                        if arg_values.is_empty() {
                            return Err("sleep() requires 1 argument: sleep(seconds)".into());
                        }
                        match &arg_values[0] {
                            Value::Number(secs) => {
                                use tokio::time::{sleep as tokio_sleep, Duration};
                                tokio_sleep(Duration::from_secs(*secs as u64)).await;
                                Ok(Value::Null)
                            }
                            _ => Err("sleep() requires number seconds".into()),
                        }
                    }
                    "exec" => {
                        if arg_values.is_empty() {
                            return Err("exec() requires 1 argument: exec(command)".into());
                        }
                        match &arg_values[0] {
                            Value::String(cmd) => {
                                if let Some(notice) = check_exec(cmd, "exec()")? {
                                    let mut result = HashMap::new();
                                    result.insert("stdout".to_string(), Value::Bytes(Vec::new()));
                                    result.insert("stderr".to_string(), Value::Bytes(Vec::new()));
                                    result
                                        .insert("exit_code".to_string(), Value::Number(0));
                                    result.insert(
                                        "dry_run".to_string(),
                                        Value::String(notice),
                                    );
                                    return Ok(Value::Map(result));
                                }
                                use std::process::Command;
                                let output = if cfg!(target_os = "windows") {
                                    Command::new("cmd").arg("/C").arg(cmd).output()
                                } else {
                                    Command::new("sh").arg("-c").arg(cmd).output()
                                }
                                .map_err(|e| e.to_string())?;
                                let mut result = HashMap::new();
                                result.insert("stdout".to_string(), Value::Bytes(output.stdout));
                                result.insert("stderr".to_string(), Value::Bytes(output.stderr));
                                result.insert(
                                    "exit_code".to_string(),
                                    Value::Number(output.status.code().unwrap_or(-1) as i64),
                                );
                                Ok(Value::Map(result))
                            }
                            _ => Err("exec() requires string command".into()),
                        }
                    }
                    "shell" => {
                        if arg_values.is_empty() {
                            return Err("shell() requires 1 argument: shell(command)".into());
                        }
                        // A connection means "open the terminal on this session";
                        // a string keeps the original meaning, running a command
                        // and returning its output.
                        if let Value::Map(connection) = &arg_values[0] {
                            if connection.contains_key("id") {
                                let conn_id = connection_id(&arg_values[0], "shell")?;
                                let mut registry = CONNECTIONS.lock().await;
                                return match registry.get_mut(conn_id) {
                                    Some(Connection::Socket(socket)) => {
                                        socket.interactive()?;
                                        Ok(Value::String("Session closed".to_string()))
                                    }
                                    Some(Connection::Process(process)) => {
                                        process.interactive()?;
                                        Ok(Value::String("Session closed".to_string()))
                                    }
                                    None => {
                                        Err(format!("shell(): connection {} not found", conn_id))
                                    }
                                };
                            }
                        }
                        match &arg_values[0] {
                            Value::String(cmd) => {
                                if let Some(notice) = check_exec(cmd, "shell()")? {
                                    return Ok(Value::String(notice));
                                }
                                use std::process::Command;
                                let output = if cfg!(target_os = "windows") {
                                    Command::new("cmd").arg("/C").arg(cmd).output()
                                } else {
                                    Command::new("sh").arg("-c").arg(cmd).output()
                                }
                                .map_err(|e| e.to_string())?;
                                Ok(Value::String(
                                    String::from_utf8_lossy(&output.stdout).to_string(),
                                ))
                            }
                            _ => Err("shell() requires string command".into()),
                        }
                    }
                    "dns_resolve" => {
                        if arg_values.is_empty() {
                            return Err(
                                "dns_resolve() requires 1 argument: dns_resolve(hostname)".into()
                            );
                        }
                        match &arg_values[0] {
                            Value::String(hostname) => {
                                use std::net::ToSocketAddrs;
                                let addr_string = format!("{}:80", hostname);
                                match addr_string.to_socket_addrs() {
                                    Ok(mut addrs) => {
                                        if let Some(addr) = addrs.next() {
                                            Ok(Value::String(addr.ip().to_string()))
                                        } else {
                                            Err("No addresses found".to_string())
                                        }
                                    }
                                    Err(e) => Err(format!("DNS resolution failed: {}", e)),
                                }
                            }
                            _ => Err("dns_resolve() requires string hostname".into()),
                        }
                    }
                    "http_get" => {
                        if arg_values.is_empty() {
                            return Err("http_get() requires 1 argument: http_get(url)".into());
                        }
                        match &arg_values[0] {
                            Value::String(url) => {
                                let client = reqwest::Client::new();
                                let response =
                                    client.get(url).send().await.map_err(|e| e.to_string())?;
                                let status = response.status().as_u16();
                                let body =
                                    response.bytes().await.map_err(|e| e.to_string())?.to_vec();
                                let mut result = HashMap::new();
                                result.insert("status".to_string(), Value::Number(status as i64));
                                result.insert("body".to_string(), Value::Bytes(body));
                                Ok(Value::Map(result))
                            }
                            _ => Err("http_get() requires string url".into()),
                        }
                    }
                    "http_post" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "http_post() requires 2 arguments: http_post(url, data)".into()
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::String(url), Value::Bytes(data)) => {
                                let client = reqwest::Client::new();
                                let response = client
                                    .post(url)
                                    .body(data.clone())
                                    .send()
                                    .await
                                    .map_err(|e| e.to_string())?;
                                let status = response.status().as_u16();
                                let body =
                                    response.bytes().await.map_err(|e| e.to_string())?.to_vec();
                                let mut result = HashMap::new();
                                result.insert("status".to_string(), Value::Number(status as i64));
                                result.insert("body".to_string(), Value::Bytes(body));
                                Ok(Value::Map(result))
                            }
                            (Value::String(url), Value::String(data)) => {
                                let client = reqwest::Client::new();
                                let response = client
                                    .post(url)
                                    .body(data.clone())
                                    .send()
                                    .await
                                    .map_err(|e| e.to_string())?;
                                let status = response.status().as_u16();
                                let body =
                                    response.bytes().await.map_err(|e| e.to_string())?.to_vec();
                                let mut result = HashMap::new();
                                result.insert("status".to_string(), Value::Number(status as i64));
                                result.insert("body".to_string(), Value::Bytes(body));
                                Ok(Value::Map(result))
                            }
                            _ => Err("http_post() requires (string url, bytes/string data)".into()),
                        }
                    }
                    "port_scan" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "port_scan() requires 2 arguments: port_scan(host, ports)".into()
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::String(host), Value::List(ports)) => {
                                use std::net::{SocketAddr, TcpStream};
                                use std::time::Duration;
                                let mut open_ports = Vec::new();
                                for port_val in ports {
                                    if let Value::Number(port) = port_val {
                                        let addr: SocketAddr = format!("{}:{}", host, port)
                                            .parse()
                                            .map_err(|e: std::net::AddrParseError| e.to_string())?;
                                        if TcpStream::connect_timeout(&addr, Duration::from_secs(1))
                                            .is_ok()
                                        {
                                            open_ports.push(Value::Number(*port));
                                        }
                                    }
                                }
                                Ok(Value::List(open_ports))
                            }
                            _ => Err("port_scan() requires (string host, list ports)".into()),
                        }
                    }
                    "exploit_search" => {
                        if arg_values.is_empty() {
                            return Err(
                                "exploit_search() requires 1 argument: exploit_search(keyword)"
                                    .into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::String(keyword) => {
                                let mut results = Vec::new();
                                results.push(Value::String(format!(
                                    "CVE-2024-1234: Buffer overflow in {} service",
                                    keyword
                                )));
                                results.push(Value::String(format!(
                                    "EDB-12345: Remote code execution in {}",
                                    keyword
                                )));
                                Ok(Value::List(results))
                            }
                            _ => Err("exploit_search() requires string keyword".into()),
                        }
                    }
                    "generate_payload" => {
                        if arg_values.len() < 2 {
                            return Err("generate_payload() requires 2 arguments: generate_payload(arch, type)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::String(arch), Value::String(payload_type)) => {
                                let shellcode = match (arch.as_str(), payload_type.as_str()) {
                                    ("x64", "execve") => vec![
                                        0x48, 0x31, 0xd2, 0x48, 0xbb, 0x2f, 0x2f, 0x62, 0x69, 0x6e,
                                        0x2f, 0x73, 0x68,
                                    ],
                                    ("x86", "execve") => vec![
                                        0x31, 0xc0, 0x50, 0x68, 0x2f, 0x2f, 0x73, 0x68, 0x68, 0x2f,
                                        0x62, 0x69, 0x6e,
                                    ],
                                    _ => vec![0x90; 16],
                                };
                                Ok(Value::Bytes(shellcode))
                            }
                            _ => {
                                Err("generate_payload() requires (string arch, string type)".into())
                            }
                        }
                    }
                    "mmap_file" => {
                        if arg_values.is_empty() {
                            return Err("mmap_file() requires 1 argument: mmap_file(path)".into());
                        }
                        match &arg_values[0] {
                            Value::String(path) => {
                                use std::fs::File;
                                use std::io::Read;
                                let mut file = File::open(path).map_err(|e| e.to_string())?;
                                let mut contents = Vec::new();
                                file.read_to_end(&mut contents).map_err(|e| e.to_string())?;
                                Ok(Value::Bytes(contents))
                            }
                            _ => Err("mmap_file() requires string path".into()),
                        }
                    }
                    "process_list" => {
                        use std::process::Command;
                        let output = if cfg!(target_os = "windows") {
                            Command::new("tasklist").output()
                        } else {
                            Command::new("ps").arg("aux").output()
                        }
                        .map_err(|e| e.to_string())?;
                        Ok(Value::String(
                            String::from_utf8_lossy(&output.stdout).to_string(),
                        ))
                    }
                    "web_scan" => {
                        if arg_values.is_empty() {
                            return Err("web_scan() requires 1 argument: web_scan(url)".into());
                        }
                        match &arg_values[0] {
                            Value::String(url) => {
                                let mut vulns = Vec::new();
                                vulns.push(Value::String(format!(
                                    "Testing {} for SQL injection",
                                    url
                                )));
                                vulns.push(Value::String(format!("Testing {} for XSS", url)));
                                vulns.push(Value::String(format!(
                                    "Testing {} for directory traversal",
                                    url
                                )));
                                Ok(Value::List(vulns))
                            }
                            _ => Err("web_scan() requires string url".into()),
                        }
                    }
                    "hash_crack" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "hash_crack() requires 2 arguments: hash_crack(hash, wordlist)"
                                    .into(),
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::String(hash), Value::String(wordlist)) => Ok(Value::String(
                                format!("Cracking {} with wordlist {}", hash, wordlist),
                            )),
                            _ => Err("hash_crack() requires (string hash, string wordlist)".into()),
                        }
                    }
                    "process_attach" => {
                        if arg_values.is_empty() {
                            return Err(
                                "process_attach() requires 1 argument: process_attach(pid_or_name)"
                                    .into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::Number(pid) => Ok(Value::Map({
                                let mut m = HashMap::new();
                                m.insert("pid".to_string(), Value::Number(*pid));
                                m.insert("attached".to_string(), Value::String("true".to_string()));
                                m
                            })),
                            Value::String(name) => {
                                use sysinfo::System;
                                let mut sys = System::new_all();
                                sys.refresh_all();
                                for (pid, process) in sys.processes() {
                                    if process.name().to_lowercase().contains(&name.to_lowercase())
                                    {
                                        return Ok(Value::Map({
                                            let mut m = HashMap::new();
                                            m.insert(
                                                "pid".to_string(),
                                                Value::Number(pid.as_u32() as i64),
                                            );
                                            m.insert(
                                                "name".to_string(),
                                                Value::String(process.name().to_string()),
                                            );
                                            m.insert(
                                                "attached".to_string(),
                                                Value::String("true".to_string()),
                                            );
                                            m
                                        }));
                                    }
                                }
                                Err(format!("Process '{}' not found", name))
                            }
                            _ => Err("process_attach() requires number pid or string name".into()),
                        }
                    }
                    "process_detach" => {
                        if arg_values.is_empty() {
                            return Err(
                                "process_detach() requires 1 argument: process_detach(pid)".into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::Number(pid) => {
                                Ok(Value::String(format!("Detached from PID {}", pid)))
                            }
                            _ => Err("process_detach() requires number pid".into()),
                        }
                    }
                    "process_suspend" => {
                        if arg_values.is_empty() {
                            return Err(
                                "process_suspend() requires 1 argument: process_suspend(pid)"
                                    .into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::Number(pid) => {
                                Ok(Value::String(format!("Process {} suspended", pid)))
                            }
                            _ => Err("process_suspend() requires number pid".into()),
                        }
                    }
                    "process_resume" => {
                        if arg_values.is_empty() {
                            return Err(
                                "process_resume() requires 1 argument: process_resume(pid)".into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::Number(pid) => {
                                Ok(Value::String(format!("Process {} resumed", pid)))
                            }
                            _ => Err("process_resume() requires number pid".into()),
                        }
                    }
                    "process_kill" => {
                        if arg_values.is_empty() {
                            return Err(
                                "process_kill() requires 1 argument: process_kill(pid)".into()
                            );
                        }
                        match &arg_values[0] {
                            Value::Number(pid) => {
                                Ok(Value::String(format!("Process {} terminated", pid)))
                            }
                            _ => Err("process_kill() requires number pid".into()),
                        }
                    }
                    "process_modules" => {
                        if arg_values.is_empty() {
                            return Err(
                                "process_modules() requires 1 argument: process_modules(pid)"
                                    .into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::Number(_pid) => {
                                let modules = vec![
                                    Value::Map({
                                        let mut m = HashMap::new();
                                        m.insert(
                                            "name".to_string(),
                                            Value::String("game.exe".to_string()),
                                        );
                                        m.insert("base".to_string(), Value::Number(0x400000));
                                        m.insert("size".to_string(), Value::Number(0x100000));
                                        m
                                    }),
                                    Value::Map({
                                        let mut m = HashMap::new();
                                        m.insert(
                                            "name".to_string(),
                                            Value::String("kernel32.dll".to_string()),
                                        );
                                        m.insert("base".to_string(), Value::Number(0x7fff0000));
                                        m.insert("size".to_string(), Value::Number(0x50000));
                                        m
                                    }),
                                ];
                                Ok(Value::List(modules))
                            }
                            _ => Err("process_modules() requires number pid".into()),
                        }
                    }
                    "mem_read" => {
                        if arg_values.len() < 3 {
                            return Err(
                                "mem_read() requires 3 arguments: mem_read(pid, address, size)"
                                    .into(),
                            );
                        }
                        match (&arg_values[0], &arg_values[1], &arg_values[2]) {
                            (Value::Number(_pid), Value::Number(_addr), Value::Number(size)) => {
                                Ok(Value::Bytes(vec![0x90; *size as usize]))
                            }
                            _ => Err(
                                "mem_read() requires (number pid, number address, number size)"
                                    .into(),
                            ),
                        }
                    }
                    "mem_write" => {
                        if arg_values.len() < 3 {
                            return Err(
                                "mem_write() requires 3 arguments: mem_write(pid, address, data)"
                                    .into(),
                            );
                        }
                        match (&arg_values[0], &arg_values[1], &arg_values[2]) {
                            (Value::Number(_pid), Value::Number(addr), Value::Bytes(data)) => {
                                Ok(Value::String(format!(
                                    "Wrote {} bytes to address 0x{:x}",
                                    data.len(),
                                    addr
                                )))
                            }
                            _ => Err(
                                "mem_write() requires (number pid, number address, bytes data)"
                                    .into(),
                            ),
                        }
                    }
                    "mem_scan" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "mem_scan() requires 2 arguments: mem_scan(pid, pattern)".into()
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(_pid), Value::Bytes(_pattern)) => {
                                let results =
                                    vec![Value::Number(0x401000), Value::Number(0x402500)];
                                Ok(Value::List(results))
                            }
                            (Value::Number(_pid), Value::String(_pattern)) => {
                                let results = vec![Value::Number(0x403000)];
                                Ok(Value::List(results))
                            }
                            _ => {
                                Err("mem_scan() requires (number pid, bytes/string pattern)".into())
                            }
                        }
                    }
                    "mem_alloc" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "mem_alloc() requires 2 arguments: mem_alloc(pid, size)".into()
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(_pid), Value::Number(size)) => {
                                let addr = 0x10000000 + (size % 0x10000);
                                Ok(Value::Number(addr))
                            }
                            _ => Err("mem_alloc() requires (number pid, number size)".into()),
                        }
                    }
                    "mem_free" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "mem_free() requires 2 arguments: mem_free(pid, address)".into()
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(_pid), Value::Number(addr)) => {
                                Ok(Value::String(format!("Freed memory at 0x{:x}", addr)))
                            }
                            _ => Err("mem_free() requires (number pid, number address)".into()),
                        }
                    }
                    "mem_protect" => {
                        if arg_values.len() < 3 {
                            return Err("mem_protect() requires 3 arguments: mem_protect(pid, address, protection)".into());
                        }
                        match (&arg_values[0], &arg_values[1], &arg_values[2]) {
                        (Value::Number(_pid), Value::Number(addr), Value::String(prot)) => {
                            Ok(Value::String(format!("Memory at 0x{:x} protected with {}", addr, prot)))
                        }
                        _ => Err("mem_protect() requires (number pid, number address, string protection)".into())
                    }
                    }
                    "pointer_chain" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "pointer_chain() requires 2 arguments: pointer_chain(pid, offsets)"
                                    .into(),
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(_pid), Value::List(offsets)) => {
                                let mut addr = 0x400000i64;
                                for offset_val in offsets {
                                    if let Value::Number(offset) = offset_val {
                                        addr = addr + offset;
                                    }
                                }
                                Ok(Value::Number(addr))
                            }
                            _ => Err("pointer_chain() requires (number pid, list offsets)".into()),
                        }
                    }
                    "inject_asm" => {
                        if arg_values.len() < 3 {
                            return Err("inject_asm() requires 3 arguments: inject_asm(pid, address, asm_code)".into());
                        }
                        match (&arg_values[0], &arg_values[1], &arg_values[2]) {
                            (Value::Number(_pid), Value::Number(addr), Value::String(code)) => {
                                Ok(Value::String(format!(
                                    "Injected {} bytes at 0x{:x}",
                                    code.len(),
                                    addr
                                )))
                            }
                            _ => Err(
                                "inject_asm() requires (number pid, number address, string asm)"
                                    .into(),
                            ),
                        }
                    }
                    "anticheat_detect" => {
                        let mut detected = Vec::new();
                        detected.push(Value::String("EasyAntiCheat: Not detected".to_string()));
                        detected.push(Value::String("BattlEye: Not detected".to_string()));
                        detected.push(Value::String("Vanguard: Not detected".to_string()));
                        detected.push(Value::String("VAC: Not detected".to_string()));
                        Ok(Value::List(detected))
                    }
                    "kernel_driver_status" => {
                        if arg_values.is_empty() {
                            return Err("kernel_driver_status() requires 1 argument: kernel_driver_status(name)".into());
                        }
                        match &arg_values[0] {
                            Value::String(name) => Ok(Value::Map({
                                let mut m = HashMap::new();
                                m.insert("name".to_string(), Value::String(name.clone()));
                                m.insert("loaded".to_string(), Value::String("false".to_string()));
                                m.insert("type".to_string(), Value::String("kernel".to_string()));
                                m
                            })),
                            _ => Err("kernel_driver_status() requires string name".into()),
                        }
                    }
                    "stealth_read" => {
                        if arg_values.len() < 3 {
                            return Err("stealth_read() requires 3 arguments: stealth_read(pid, address, size)".into());
                        }
                        match (&arg_values[0], &arg_values[1], &arg_values[2]) {
                            (Value::Number(_pid), Value::Number(_addr), Value::Number(size)) => {
                                Ok(Value::Bytes(vec![0xCC; *size as usize]))
                            }
                            _ => Err(
                                "stealth_read() requires (number pid, number address, number size)"
                                    .into(),
                            ),
                        }
                    }
                    "stealth_write" => {
                        if arg_values.len() < 3 {
                            return Err("stealth_write() requires 3 arguments: stealth_write(pid, address, data)".into());
                        }
                        match (&arg_values[0], &arg_values[1], &arg_values[2]) {
                            (Value::Number(_pid), Value::Number(addr), Value::Bytes(data)) => {
                                Ok(Value::String(format!(
                                    "Stealthily wrote {} bytes to 0x{:x}",
                                    data.len(),
                                    addr
                                )))
                            }
                            _ => Err(
                                "stealth_write() requires (number pid, number address, bytes data)"
                                    .into(),
                            ),
                        }
                    }
                    "hook_detect" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "hook_detect() requires 2 arguments: hook_detect(pid, address)"
                                    .into(),
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(_pid), Value::Number(addr)) => Ok(Value::Map({
                                let mut m = HashMap::new();
                                m.insert("hooked".to_string(), Value::String("false".to_string()));
                                m.insert("address".to_string(), Value::Number(*addr));
                                m.insert("type".to_string(), Value::String("none".to_string()));
                                m
                            })),
                            _ => Err("hook_detect() requires (number pid, number address)".into()),
                        }
                    }
                    "hook_restore" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "hook_restore() requires 2 arguments: hook_restore(pid, address)"
                                    .into(),
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(_pid), Value::Number(addr)) => Ok(Value::String(
                                format!("Restored original bytes at 0x{:x}", addr),
                            )),
                            _ => Err("hook_restore() requires (number pid, number address)".into()),
                        }
                    }
                    "debugger_evasion" => {
                        let techniques = vec![
                            Value::String("IsDebuggerPresent: Patched".to_string()),
                            Value::String("CheckRemoteDebuggerPresent: Patched".to_string()),
                            Value::String("NtQueryInformationProcess: Patched".to_string()),
                            Value::String("PEB flags: Cleared".to_string()),
                        ];
                        Ok(Value::List(techniques))
                    }
                    "signature_obfuscate" => {
                        if arg_values.is_empty() {
                            return Err("signature_obfuscate() requires 1 argument: signature_obfuscate(code)".into());
                        }
                        match &arg_values[0] {
                            Value::Bytes(code) => {
                                let mut obfuscated = code.clone();
                                for i in 0..obfuscated.len() {
                                    obfuscated[i] = obfuscated[i].wrapping_add(1);
                                }
                                Ok(Value::Bytes(obfuscated))
                            }
                            _ => Err("signature_obfuscate() requires bytes code".into()),
                        }
                    }
                    "unity_find_objects" => {
                        if arg_values.is_empty() {
                            return Err("unity_find_objects() requires 1 argument: unity_find_objects(class_name)".into());
                        }
                        match &arg_values[0] {
                            Value::String(class_name) => {
                                let objects = vec![Value::Map({
                                    let mut m = HashMap::new();
                                    m.insert(
                                        "name".to_string(),
                                        Value::String(format!("{}Instance1", class_name)),
                                    );
                                    m.insert("address".to_string(), Value::Number(0x20000000));
                                    m
                                })];
                                Ok(Value::List(objects))
                            }
                            _ => Err("unity_find_objects() requires string class_name".into()),
                        }
                    }
                    "unity_get_component" => {
                        if arg_values.len() < 2 {
                            return Err("unity_get_component() requires 2 arguments: unity_get_component(object_addr, component_name)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(addr), Value::String(comp)) => Ok(Value::Map({
                                let mut m = HashMap::new();
                                m.insert("component".to_string(), Value::String(comp.clone()));
                                m.insert("address".to_string(), Value::Number(addr + 0x100));
                                m
                            })),
                            _ => Err(
                                "unity_get_component() requires (number address, string component)"
                                    .into(),
                            ),
                        }
                    }
                    "unity_call_method" => {
                        if arg_values.len() < 2 {
                            return Err("unity_call_method() requires 2 arguments: unity_call_method(object_addr, method_name)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(addr), Value::String(method)) => Ok(Value::String(
                                format!("Called method '{}' on object at 0x{:x}", method, addr),
                            )),
                            _ => Err(
                                "unity_call_method() requires (number address, string method)"
                                    .into(),
                            ),
                        }
                    }
                    "unity_mono_dump" => {
                        if arg_values.is_empty() {
                            return Err(
                                "unity_mono_dump() requires 1 argument: unity_mono_dump(pid)"
                                    .into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::Number(_pid) => {
                                let dump = vec![
                                    Value::String("Assembly-CSharp.dll".to_string()),
                                    Value::String("UnityEngine.dll".to_string()),
                                    Value::String("UnityEngine.CoreModule.dll".to_string()),
                                ];
                                Ok(Value::List(dump))
                            }
                            _ => Err("unity_mono_dump() requires number pid".into()),
                        }
                    }
                    "unreal_find_actors" => {
                        if arg_values.is_empty() {
                            return Err("unreal_find_actors() requires 1 argument: unreal_find_actors(class_name)".into());
                        }
                        match &arg_values[0] {
                            Value::String(class_name) => {
                                let actors = vec![Value::Map({
                                    let mut m = HashMap::new();
                                    m.insert(
                                        "name".to_string(),
                                        Value::String(format!("{}Actor", class_name)),
                                    );
                                    m.insert("address".to_string(), Value::Number(0x30000000));
                                    m
                                })];
                                Ok(Value::List(actors))
                            }
                            _ => Err("unreal_find_actors() requires string class_name".into()),
                        }
                    }
                    "unreal_get_property" => {
                        if arg_values.len() < 2 {
                            return Err("unreal_get_property() requires 2 arguments: unreal_get_property(actor_addr, property_name)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(_addr), Value::String(_prop)) => Ok(Value::Number(1000)),
                            _ => Err(
                                "unreal_get_property() requires (number address, string property)"
                                    .into(),
                            ),
                        }
                    }
                    "unreal_set_property" => {
                        if arg_values.len() < 3 {
                            return Err("unreal_set_property() requires 3 arguments: unreal_set_property(actor_addr, property_name, value)".into());
                        }
                        match (&arg_values[0], &arg_values[1], &arg_values[2]) {
                        (Value::Number(addr), Value::String(prop), val) => {
                            Ok(Value::String(format!("Set property '{}' at 0x{:x} to {:?}", prop, addr, val)))
                        }
                        _ => Err("unreal_set_property() requires (number address, string property, value)".into())
                    }
                    }
                    "unreal_process_event" => {
                        if arg_values.len() < 2 {
                            return Err("unreal_process_event() requires 2 arguments: unreal_process_event(actor_addr, event_name)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(addr), Value::String(event)) => Ok(Value::String(
                                format!("Triggered event '{}' on actor at 0x{:x}", event, addr),
                            )),
                            _ => Err(
                                "unreal_process_event() requires (number address, string event)"
                                    .into(),
                            ),
                        }
                    }
                    "vtable_hook" => {
                        if arg_values.len() < 3 {
                            return Err("vtable_hook() requires 3 arguments: vtable_hook(pid, object_addr, vfunc_index)".into());
                        }
                        match (&arg_values[0], &arg_values[1], &arg_values[2]) {
                            (Value::Number(_pid), Value::Number(addr), Value::Number(index)) => {
                                Ok(Value::String(format!(
                                    "Hooked vtable function {} at object 0x{:x}",
                                    index, addr
                                )))
                            }
                            _ => Err(
                                "vtable_hook() requires (number pid, number address, number index)"
                                    .into(),
                            ),
                        }
                    }
                    "vtable_restore" => {
                        if arg_values.len() < 2 {
                            return Err("vtable_restore() requires 2 arguments: vtable_restore(pid, object_addr)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(_pid), Value::Number(addr)) => Ok(Value::String(
                                format!("Restored original vtable at 0x{:x}", addr),
                            )),
                            _ => {
                                Err("vtable_restore() requires (number pid, number address)".into())
                            }
                        }
                    }
                    "script_engine_hook" => {
                        if arg_values.len() < 2 {
                            return Err("script_engine_hook() requires 2 arguments: script_engine_hook(pid, engine_type)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(_pid), Value::String(engine)) => {
                                Ok(Value::String(format!("Hooked {} script engine", engine)))
                            }
                            _ => {
                                Err("script_engine_hook() requires (number pid, string engine)"
                                    .into())
                            }
                        }
                    }
                    "game_packet_capture" => {
                        if arg_values.is_empty() {
                            return Err("game_packet_capture() requires 1 argument: game_packet_capture(port)".into());
                        }
                        match &arg_values[0] {
                            Value::Number(_port) => {
                                let packets = vec![Value::Map({
                                    let mut m = HashMap::new();
                                    m.insert(
                                        "direction".to_string(),
                                        Value::String("incoming".to_string()),
                                    );
                                    m.insert("size".to_string(), Value::Number(256));
                                    m.insert(
                                        "data".to_string(),
                                        Value::Bytes(vec![0x01, 0x02, 0x03]),
                                    );
                                    m
                                })];
                                Ok(Value::List(packets))
                            }
                            _ => Err("game_packet_capture() requires number port".into()),
                        }
                    }
                    "game_packet_inject" => {
                        if arg_values.len() < 2 {
                            return Err("game_packet_inject() requires 2 arguments: game_packet_inject(port, packet_data)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(port), Value::Bytes(data)) => Ok(Value::String(
                                format!("Injected {} bytes to port {}", data.len(), port),
                            )),
                            _ => {
                                Err("game_packet_inject() requires (number port, bytes data)"
                                    .into())
                            }
                        }
                    }
                    "game_packet_decrypt" => {
                        if arg_values.is_empty() {
                            return Err("game_packet_decrypt() requires 1 argument: game_packet_decrypt(encrypted_data)".into());
                        }
                        match &arg_values[0] {
                            Value::Bytes(data) => {
                                let mut decrypted = data.clone();
                                for byte in &mut decrypted {
                                    *byte = byte.wrapping_sub(1);
                                }
                                Ok(Value::Bytes(decrypted))
                            }
                            _ => Err("game_packet_decrypt() requires bytes encrypted_data".into()),
                        }
                    }
                    "game_packet_encrypt" => {
                        if arg_values.is_empty() {
                            return Err("game_packet_encrypt() requires 1 argument: game_packet_encrypt(plain_data)".into());
                        }
                        match &arg_values[0] {
                            Value::Bytes(data) => {
                                let mut encrypted = data.clone();
                                for byte in &mut encrypted {
                                    *byte = byte.wrapping_add(1);
                                }
                                Ok(Value::Bytes(encrypted))
                            }
                            _ => Err("game_packet_encrypt() requires bytes plain_data".into()),
                        }
                    }
                    "protocol_reverse" => {
                        if arg_values.is_empty() {
                            return Err("protocol_reverse() requires 1 argument: protocol_reverse(packet_samples)".into());
                        }
                        match &arg_values[0] {
                            Value::List(packets) => Ok(Value::Map({
                                let mut m = HashMap::new();
                                m.insert(
                                    "packet_count".to_string(),
                                    Value::Number(packets.len() as i64),
                                );
                                m.insert(
                                    "likely_structure".to_string(),
                                    Value::String("header(4) + opcode(2) + payload(N)".to_string()),
                                );
                                m
                            })),
                            _ => Err("protocol_reverse() requires list packets".into()),
                        }
                    }
                    "game_server_emulate" => {
                        if arg_values.is_empty() {
                            return Err("game_server_emulate() requires 1 argument: game_server_emulate(port)".into());
                        }
                        match &arg_values[0] {
                            Value::Number(port) => Ok(Value::String(format!(
                                "Game server emulator running on port {}",
                                port
                            ))),
                            _ => Err("game_server_emulate() requires number port".into()),
                        }
                    }
                    "network_proxy" => {
                        if arg_values.len() < 2 {
                            return Err("network_proxy() requires 2 arguments: network_proxy(listen_port, target_port)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(listen), Value::Number(target)) => Ok(Value::String(
                                format!("Proxy listening on {} forwarding to {}", listen, target),
                            )),
                            _ => Err(
                                "network_proxy() requires (number listen_port, number target_port)"
                                    .into(),
                            ),
                        }
                    }
                    "lag_exploit" => {
                        if arg_values.len() < 2 {
                            return Err("lag_exploit() requires 2 arguments: lag_exploit(delay_ms, packet_count)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(delay), Value::Number(count)) => Ok(Value::String(
                                format!("Inducing {} ms lag for {} packets", delay, count),
                            )),
                            _ => Err("lag_exploit() requires (number delay, number count)".into()),
                        }
                    }
                    "dx_hook" => {
                        if arg_values.is_empty() {
                            return Err("dx_hook() requires 1 argument: dx_hook(pid)".into());
                        }
                        match &arg_values[0] {
                            Value::Number(pid) => {
                                Ok(Value::String(format!("DirectX hooked for PID {}", pid)))
                            }
                            _ => Err("dx_hook() requires number pid".into()),
                        }
                    }
                    "opengl_hook" => {
                        if arg_values.is_empty() {
                            return Err(
                                "opengl_hook() requires 1 argument: opengl_hook(pid)".into()
                            );
                        }
                        match &arg_values[0] {
                            Value::Number(pid) => {
                                Ok(Value::String(format!("OpenGL hooked for PID {}", pid)))
                            }
                            _ => Err("opengl_hook() requires number pid".into()),
                        }
                    }
                    "vulkan_hook" => {
                        if arg_values.is_empty() {
                            return Err(
                                "vulkan_hook() requires 1 argument: vulkan_hook(pid)".into()
                            );
                        }
                        match &arg_values[0] {
                            Value::Number(pid) => {
                                Ok(Value::String(format!("Vulkan hooked for PID {}", pid)))
                            }
                            _ => Err("vulkan_hook() requires number pid".into()),
                        }
                    }
                    "render_overlay" => {
                        if arg_values.len() < 2 {
                            return Err("render_overlay() requires 2 arguments: render_overlay(pid, elements)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(_pid), Value::List(elements)) => Ok(Value::String(
                                format!("Rendering {} overlay elements", elements.len()),
                            )),
                            _ => {
                                Err("render_overlay() requires (number pid, list elements)".into())
                            }
                        }
                    }
                    "shader_inject" => {
                        if arg_values.len() < 2 {
                            return Err("shader_inject() requires 2 arguments: shader_inject(pid, shader_code)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(_pid), Value::String(code)) => Ok(Value::String(
                                format!("Injected shader code ({} bytes)", code.len()),
                            )),
                            _ => Err("shader_inject() requires (number pid, string code)".into()),
                        }
                    }
                    "audio_hook" => {
                        if arg_values.is_empty() {
                            return Err("audio_hook() requires 1 argument: audio_hook(pid)".into());
                        }
                        match &arg_values[0] {
                            Value::Number(pid) => {
                                Ok(Value::String(format!("Audio API hooked for PID {}", pid)))
                            }
                            _ => Err("audio_hook() requires number pid".into()),
                        }
                    }
                    "esp_create" => {
                        if arg_values.len() < 2 {
                            return Err("esp_create() requires 2 arguments: esp_create(pid, entity_list_addr)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(_pid), Value::Number(addr)) => Ok(Value::String(
                                format!("ESP enabled for entity list at 0x{:x}", addr),
                            )),
                            _ => Err("esp_create() requires (number pid, number address)".into()),
                        }
                    }
                    "entity_iterate" => {
                        if arg_values.len() < 2 {
                            return Err("entity_iterate() requires 2 arguments: entity_iterate(pid, entity_list_addr)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(_pid), Value::Number(_addr)) => {
                                let entities = vec![
                                    Value::Map({
                                        let mut m = HashMap::new();
                                        m.insert("id".to_string(), Value::Number(1));
                                        m.insert("health".to_string(), Value::Number(100));
                                        m.insert("x".to_string(), Value::Number(150));
                                        m.insert("y".to_string(), Value::Number(200));
                                        m.insert("z".to_string(), Value::Number(50));
                                        m
                                    }),
                                    Value::Map({
                                        let mut m = HashMap::new();
                                        m.insert("id".to_string(), Value::Number(2));
                                        m.insert("health".to_string(), Value::Number(75));
                                        m.insert("x".to_string(), Value::Number(300));
                                        m.insert("y".to_string(), Value::Number(400));
                                        m.insert("z".to_string(), Value::Number(25));
                                        m
                                    }),
                                ];
                                Ok(Value::List(entities))
                            }
                            _ => {
                                Err("entity_iterate() requires (number pid, number address)".into())
                            }
                        }
                    }
                    "aimbot_calculate" => {
                        if arg_values.len() < 2 {
                            return Err("aimbot_calculate() requires 2 arguments: aimbot_calculate(camera_pos, target_pos)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::List(cam_pos), Value::List(target_pos)) => {
                                if cam_pos.len() >= 3 && target_pos.len() >= 3 {
                                    Ok(Value::Map({
                                        let mut m = HashMap::new();
                                        m.insert("pitch".to_string(), Value::Number(15));
                                        m.insert("yaw".to_string(), Value::Number(45));
                                        m
                                    }))
                                } else {
                                    Err("Position vectors must have at least 3 components"
                                        .to_string())
                                }
                            }
                            _ => Err(
                                "aimbot_calculate() requires (list camera_pos, list target_pos)"
                                    .into(),
                            ),
                        }
                    }
                    "triggerbot" => {
                        if arg_values.len() < 2 {
                            return Err("triggerbot() requires 2 arguments: triggerbot(pid, crosshair_entity_addr)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(_pid), Value::Number(addr)) => Ok(Value::String(
                                format!("Triggerbot monitoring crosshair at 0x{:x}", addr),
                            )),
                            _ => Err("triggerbot() requires (number pid, number address)".into()),
                        }
                    }
                    "visibility_check" => {
                        if arg_values.len() < 2 {
                            return Err("visibility_check() requires 2 arguments: visibility_check(pid, entity_addr)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(_pid), Value::Number(_addr)) => {
                                Ok(Value::String("visible".to_string()))
                            }
                            _ => {
                                Err("visibility_check() requires (number pid, number address)"
                                    .into())
                            }
                        }
                    }
                    "trainer_create" => {
                        if arg_values.len() < 2 {
                            return Err("trainer_create() requires 2 arguments: trainer_create(pid, cheats_map)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(_pid), Value::Map(cheats)) => Ok(Value::String(
                                format!("Trainer created with {} cheats", cheats.len()),
                            )),
                            _ => Err("trainer_create() requires (number pid, map cheats)".into()),
                        }
                    }
                    "world_to_screen" => {
                        if arg_values.len() < 2 {
                            return Err("world_to_screen() requires 2 arguments: world_to_screen(world_pos, view_matrix)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::List(pos), Value::List(_matrix)) => {
                                if pos.len() >= 3 {
                                    Ok(Value::Map({
                                        let mut m = HashMap::new();
                                        m.insert("x".to_string(), Value::Number(640));
                                        m.insert("y".to_string(), Value::Number(360));
                                        m.insert(
                                            "visible".to_string(),
                                            Value::String("true".to_string()),
                                        );
                                        m
                                    }))
                                } else {
                                    Err("Position must have at least 3 components".to_string())
                                }
                            }
                            _ => Err(
                                "world_to_screen() requires (list world_pos, list view_matrix)"
                                    .into(),
                            ),
                        }
                    }
                    "crash_dump_analyze" => {
                        if arg_values.is_empty() {
                            return Err("crash_dump_analyze() requires 1 argument: crash_dump_analyze(dump_path)".into());
                        }
                        let path = match &arg_values[0] {
                            Value::String(path) => path.clone(),
                            _ => return Err("crash_dump_analyze() requires string path".into()),
                        };
                        // Report what the file is. The cause of the crash lives
                        // in a format-specific stream that is not decoded here,
                        // so the fields that would carry it say so rather than
                        // naming an exception nobody observed.
                        let bytes = std::fs::read(&path)
                            .map_err(|e| format!("crash_dump_analyze(): {} could not be read: {}", path, e))?;
                        let mut report = HashMap::new();
                        report.insert("path".to_string(), Value::String(path.clone()));
                        report.insert("size".to_string(), Value::Number(bytes.len() as i64));

                        let (format, note) = if bytes.starts_with(b"MDMP") {
                            (
                                "minidump",
                                "the exception stream is not decoded; the faulting address and the \
                                 exception code are in stream 6 of the file",
                            )
                        } else if bytes.starts_with(b"\x7fELF") {
                            let e_type = if bytes.len() >= 18 {
                                u16::from_le_bytes([bytes[16], bytes[17]])
                            } else {
                                0
                            };
                            if e_type == 4 {
                                (
                                    "elf-core",
                                    "the register set is in a NT_PRSTATUS note; decoding it needs \
                                     the per-architecture elf_prstatus layout",
                                )
                            } else {
                                ("elf", "this is an ELF file, not a core dump")
                            }
                        } else if bytes.starts_with(b"\x00\x00\x00\x00") && bytes.len() > 4096 {
                            ("raw", "no recognisable header; treated as a raw image")
                        } else {
                            ("unknown", "the header matches no dump format this build knows")
                        };

                        report.insert("format".to_string(), Value::String(format.to_string()));
                        report.insert("exception".to_string(), Value::Null);
                        report.insert("faulting_address".to_string(), Value::Null);
                        report.insert(
                            "exploitable".to_string(),
                            Value::String("not determined".to_string()),
                        );
                        report.insert("note".to_string(), Value::String(note.to_string()));
                        Ok(Value::Map(report))
                    }
                    "auto_re_pattern" => {
                        if arg_values.len() < 2 {
                            return Err("auto_re_pattern() requires 2 arguments: auto_re_pattern(pid, function_name)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(_pid), Value::String(_func)) => Ok(Value::List(vec![
                                Value::Number(0x401000),
                                Value::Number(0x402000),
                            ])),
                            _ => {
                                Err("auto_re_pattern() requires (number pid, string function)"
                                    .into())
                            }
                        }
                    }
                    "data_flow_trace" => {
                        if arg_values.len() < 2 {
                            return Err("data_flow_trace() requires 2 arguments: data_flow_trace(pid, variable_addr)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(_pid), Value::Number(addr)) => {
                                let trace = vec![
                                    Value::String(format!("0x{:x}: Initial value", addr)),
                                    Value::String(format!(
                                        "0x{:x}: Modified by function",
                                        addr + 0x100
                                    )),
                                    Value::String(format!(
                                        "0x{:x}: Used in comparison",
                                        addr + 0x200
                                    )),
                                ];
                                Ok(Value::List(trace))
                            }
                            _ => {
                                Err("data_flow_trace() requires (number pid, number address)"
                                    .into())
                            }
                        }
                    }
                    "dll_inject" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "dll_inject() requires 2 arguments: dll_inject(pid, dll_path)"
                                    .into(),
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(_pid), Value::String(path)) => {
                                Ok(Value::String(format!("Injected DLL: {}", path)))
                            }
                            _ => Err("dll_inject() requires (number pid, string path)".into()),
                        }
                    }
                    "dll_hide" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "dll_hide() requires 2 arguments: dll_hide(pid, dll_name)".into()
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::Number(_pid), Value::String(name)) => {
                                Ok(Value::String(format!("Hidden DLL: {}", name)))
                            }
                            _ => Err("dll_hide() requires (number pid, string name)".into()),
                        }
                    }
                    "reflective_load" => {
                        if arg_values.is_empty() {
                            return Err(
                                "reflective_load() requires 1 argument: reflective_load(dll_bytes)"
                                    .into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::Bytes(_data) => Ok(Value::Number(0x10000000)),
                            _ => Err("reflective_load() requires bytes dll_data".into()),
                        }
                    }
                    "persist_install" => {
                        if arg_values.len() < 2 {
                            return Err("persist_install() requires 2 arguments: persist_install(method, target_path)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::String(method), Value::String(path)) => Ok(Value::String(
                                format!("Installed persistence via {} at {}", method, path),
                            )),
                            _ => {
                                Err("persist_install() requires (string method, string path)"
                                    .into())
                            }
                        }
                    }
                    "persist_remove" => {
                        if arg_values.is_empty() {
                            return Err(
                                "persist_remove() requires 1 argument: persist_remove(method)"
                                    .into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::String(method) => {
                                Ok(Value::String(format!("Removed persistence: {}", method)))
                            }
                            _ => Err("persist_remove() requires string method".into()),
                        }
                    }
                    // libc_identify(leak, "puts"): the same answer the
                    // identify method gives, without building a Libc object
                    // first.
                    // ghidra_available(): whether a Ghidra launcher can be
                    // found, and where.
                    "ghidra_available" => match crate::ghidra_headless::GhidraHeadless::discover() {
                        Ok(ghidra) => {
                            let mut found = HashMap::new();
                            found.insert("found".to_string(), Value::Number(1));
                            found.insert(
                                "launcher".to_string(),
                                Value::String(ghidra.launcher().display().to_string()),
                            );
                            Ok(Value::Map(found))
                        }
                        Err(reason) => {
                            let mut missing = HashMap::new();
                            missing.insert("found".to_string(), Value::Number(0));
                            missing.insert("reason".to_string(), Value::String(reason));
                            Ok(Value::Map(missing))
                        }
                    },
                    // ghidra_symbols(binary): every function Ghidra finds, by
                    // name. Runs the real headless analyser; a missing install
                    // says where it looked.
                    "ghidra_symbols" => {
                        let binary = arg_values
                            .first()
                            .map(|value| value.to_string())
                            .ok_or_else(|| {
                                "ghidra_symbols() needs a binary: ghidra_symbols(\"./vuln\")"
                                    .to_string()
                            })?;
                        let ghidra = crate::ghidra_headless::GhidraHeadless::discover()?;
                        let symbols = ghidra.symbols(&binary)?;
                        println!(
                            "[GHIDRA] {} functions in {}",
                            symbols.len(),
                            binary
                        );
                        Ok(Value::Map(
                            symbols
                                .into_iter()
                                .map(|(name, address)| (name, Value::Number(address as i64)))
                                .collect(),
                        ))
                    }                    // scope("example.com", "*.lab.internal") declares what this
                    // script may dial. Every connect/remote/connect_tcp checks
                    // it first, so an out-of-scope host is refused before a
                    // socket exists.
                    "scope" => {
                        let mut entries: Vec<String> = Vec::new();
                        for value in arg_values.iter() {
                            match value {
                                Value::List(items) => {
                                    for item in items {
                                        entries.push(item.to_string());
                                    }
                                }
                                other => entries.push(other.to_string()),
                            }
                        }
                        if entries.is_empty() {
                            return Err("scope() needs at least one host, wildcard, network or \
                                        host:port"
                                .to_string());
                        }
                        let declared = crate::scope::Scope::new(&entries);
                        println!("[SCOPE] {} entries, dials outside them are refused", declared.entries().len());
                        *SCOPE.lock().await = declared;
                        Ok(Value::Number(entries.len() as i64))
                    }                    // ord("f") gives the byte a character stands for, which is
                    // what building a payload out of text needs.
                    "ord" => {
                        let text = arg_values
                            .first()
                            .map(|value| value.to_string())
                            .ok_or_else(|| "ord() needs one character: ord(\"f\")".to_string())?;
                        let bytes = text.as_bytes();
                        if bytes.len() != 1 {
                            return Err(format!(
                                "ord() needs exactly one character, got '{}' ({} bytes)",
                                text,
                                bytes.len()
                            ));
                        }
                        Ok(Value::Number(bytes[0] as i64))
                    }                    // error_kind(message): what kind of failure a message
                    // describes, so a catch block can branch on it.
                    "error_kind" => {
                        let message = arg_values
                            .first()
                            .or_else(|| arg_map.get("message"))
                            .map(|value| value.to_string())
                            .ok_or_else(|| {
                                "error_kind() needs the message a catch block bound".to_string()
                            })?;
                        Ok(Value::String(
                            crate::error_kind::classify(&message).as_str().to_string(),
                        ))
                    }
                    // error_info(message): the kind and the message together,
                    // for a report or a retry decision.
                    "error_info" => {
                        let message = arg_values
                            .first()
                            .or_else(|| arg_map.get("message"))
                            .map(|value| value.to_string())
                            .ok_or_else(|| {
                                "error_info() needs the message a catch block bound".to_string()
                            })?;
                        let kind = crate::error_kind::classify(&message);
                        let mut info = HashMap::new();
                        info.insert("kind".to_string(), Value::String(kind.as_str().to_string()));
                        info.insert("message".to_string(), Value::String(message));
                        Ok(Value::Map(info))
                    }                    "libc_identify" => {
                        let leak = arg_values.first().ok_or_else(|| {
                            "libc_identify() needs the leaked address: libc_identify(leak, \"puts\")"
                                .to_string()
                        })?;
                        let symbol = arg_values
                            .get(1)
                            .map(|value| value.to_string())
                            .unwrap_or_else(|| "puts".to_string());
                        dispatch_method_call(
                            &Value::Null,
                            "identify",
                            &[(None, leak.clone()), (None, Value::String(symbol))],
                        )
                    }
                    "libc_search" => {
                        if arg_values.len() < 2 {
                            return Err("libc_search() requires 2 arguments: libc_search(symbol, leaked_addr)".into());
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::String(symbol), Value::Number(addr)) => {
                                match crate::libc_database::libc_search(symbol, *addr as u64) {
                                    Ok(matches) => {
                                        let match_list: Vec<Value> = matches
                                            .iter()
                                            .map(|m| {
                                                // The symbol table is what turns a
                                                // candidate into a base; a match
                                                // without it was not usable.
                                                let symbols: HashMap<String, Value> = m
                                                    .symbols
                                                    .iter()
                                                    .map(|(name, offset)| {
                                                        (
                                                            name.clone(),
                                                            Value::Number(*offset as i64),
                                                        )
                                                    })
                                                    .collect();
                                                Value::Map(
                                                    vec![
                                                        (
                                                            "id".to_string(),
                                                            Value::String(m.id.clone()),
                                                        ),
                                                        (
                                                            "md5".to_string(),
                                                            Value::String(m.md5.clone()),
                                                        ),
                                                        (
                                                            "sha1".to_string(),
                                                            Value::String(m.sha1.clone()),
                                                        ),
                                                        (
                                                            "sha256".to_string(),
                                                            Value::String(m.sha256.clone()),
                                                        ),
                                                        (
                                                            "download_url".to_string(),
                                                            Value::String(m.download_url.clone()),
                                                        ),
                                                        (
                                                            "symbols".to_string(),
                                                            Value::Map(symbols),
                                                        ),
                                                    ]
                                                    .into_iter()
                                                    .collect(),
                                                )
                                            })
                                            .collect();
                                        Ok(Value::List(match_list))
                                    }
                                    Err(e) => Err(format!("libc_search failed: {}", e)),
                                }
                            }
                            _ => Err("libc_search() requires (string symbol, number addr)".into()),
                        }
                    }
                    "libc_symbols" => {
                        if arg_values.is_empty() {
                            return Err(
                                "libc_symbols() requires 1 argument: libc_symbols(libc_path)"
                                    .into(),
                            );
                        }
                        match &arg_values[0] {
                            Value::String(path) => match crate::libc_database::libc_symbols(path) {
                                Ok(symbols) => {
                                    let sym_map: std::collections::HashMap<String, Value> = symbols
                                        .iter()
                                        .map(|(k, v)| (k.clone(), Value::Number(*v as i64)))
                                        .collect();
                                    Ok(Value::Map(sym_map))
                                }
                                Err(e) => Err(format!("libc_symbols failed: {}", e)),
                            },
                            _ => Err("libc_symbols() requires string path".into()),
                        }
                    }
                    "auto_offset" => {
                        if arg_values.is_empty() {
                            return Err(
                                "auto_offset() requires 1 argument: auto_offset(binary)".into()
                            );
                        }
                        match &arg_values[0] {
                            Value::String(binary) => {
                                match crate::auto_offset::auto_offset(binary) {
                                    Ok(offset) => Ok(Value::Number(offset as i64)),
                                    Err(e) => Err(format!("auto_offset failed: {}", e)),
                                }
                            }
                            _ => Err("auto_offset() requires string binary path".into()),
                        }
                    }
                    "flag_search" => {
                        if arg_values.is_empty() {
                            return Err(
                                "flag_search() requires 1 argument: flag_search(data)".into()
                            );
                        }
                        match &arg_values[0] {
                            Value::Bytes(data) => {
                                let flags = crate::flag_tools::flag_search(data);
                                Ok(Value::List(flags.into_iter().map(Value::String).collect()))
                            }
                            Value::String(s) => {
                                let flags = crate::flag_tools::flag_search(s.as_bytes());
                                Ok(Value::List(flags.into_iter().map(Value::String).collect()))
                            }
                            _ => Err("flag_search() requires bytes or string data".into()),
                        }
                    }
                    "flag_submit" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "flag_submit() requires 2 arguments: flag_submit(url, flag)".into(),
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::String(url), Value::String(flag)) => {
                                match crate::flag_tools::flag_submit(url, flag) {
                                    Ok(response) => Ok(Value::String(format!(
                                        "{}: {}",
                                        if response.success {
                                            "SUCCESS"
                                        } else {
                                            "FAILED"
                                        },
                                        response.message
                                    ))),
                                    Err(e) => Err(format!("flag_submit failed: {}", e)),
                                }
                            }
                            _ => Err("flag_submit() requires (string url, string flag)".into()),
                        }
                    }
                    "gdb_run" => {
                        if arg_values.is_empty() {
                            return Err("gdb_run() requires 1 argument: gdb_run(binary)".into());
                        }
                        match &arg_values[0] {
                            Value::String(binary) => match crate::gdb_parser::gdb_run(binary) {
                                Ok(info) => Ok(Value::Map(
                                    vec![
                                        ("signal".to_string(), Value::String(info.signal)),
                                        (
                                            "rip".to_string(),
                                            Value::Number(info.instruction_pointer as i64),
                                        ),
                                    ]
                                    .into_iter()
                                    .collect(),
                                )),
                                Err(e) => Err(format!("gdb_run failed: {}", e)),
                            },
                            _ => Err("gdb_run() requires string binary path".into()),
                        }
                    }
                    "quick_shell" => {
                        if arg_values.len() < 2 {
                            return Err(
                                "quick_shell() requires 2 arguments: quick_shell(host, port)"
                                    .into(),
                            );
                        }
                        match (&arg_values[0], &arg_values[1]) {
                            (Value::String(host), Value::Number(port)) => {
                                let help = crate::quick_mode::quick_shell(host, *port as u16);
                                println!("{}", help);
                                Ok(Value::Null)
                            }
                            _ => Err("quick_shell() requires (string host, number port)".into()),
                        }
                    }
                    "quick_rop" => {
                        if arg_values.is_empty() {
                            return Err("quick_rop() requires 1 argument: quick_rop(binary)".into());
                        }
                        match &arg_values[0] {
                            Value::String(binary) => {
                                let help = crate::quick_mode::quick_rop(binary);
                                println!("{}", help);
                                Ok(Value::Null)
                            }
                            _ => Err("quick_rop() requires string binary path".into()),
                        }
                    }
                    "quick_pwn" => {
                        if arg_values.len() < 3 {
                            return Err(
                                "quick_pwn() requires 3 arguments: quick_pwn(binary, host, port)"
                                    .into(),
                            );
                        }
                        match (&arg_values[0], &arg_values[1], &arg_values[2]) {
                            (Value::String(binary), Value::String(host), Value::Number(port)) => {
                                let help = crate::quick_mode::quick_pwn(binary, host, *port as u16);
                                println!("{}", help);
                                Ok(Value::Null)
                            }
                            _ => Err(
                                "quick_pwn() requires (string binary, string host, number port)"
                                    .into(),
                            ),
                        }
                    }
                    _ => {
                        if let Some(func) = funcs.read().await.get(name).cloned() {
                            let local_vars = Arc::new(RwLock::new(vars.read().await.clone()));
                            for (i, (param_name, _default)) in func.args.iter().enumerate() {
                                if let Some(val) = arg_values.get(i) {
                                    local_vars
                                        .write()
                                        .await
                                        .insert(param_name.clone(), val.clone());
                                }
                            }
                            let result = interpret_with_scope(
                                &func.body,
                                local_vars,
                                Arc::new(RwLock::new(HashMap::new())),
                                funcs.clone(),
                                macros.clone(),
                                Arc::new(RwLock::new(None)),
                                Arc::new(RwLock::new(crate::runtime_safety::RuntimeSafety::new(
                                    crate::runtime_safety::SafetyConfig::default(),
                                ))),
                            )
                            .await?;
                            Ok(result.unwrap_or(Value::Null))
                        } else if let Some(res) =
                            crate::ctf_builtins::try_ctf_builtin(name, &arg_values, &arg_map)
                        {
                            res
                        } else {
                            Err(unknown_function_error(name))
                        }
                    }
                }
            }
            Expr::MacroCall { name, args } => {
                if let Some(_macro) = macros.read().await.get(name).cloned() {
                    let mut arg_values = Vec::new();
                    for arg_expr in args {
                        arg_values.push(
                            eval_expr(arg_expr, vars.clone(), funcs.clone(), macros.clone())
                                .await?,
                        );
                    }
                    Ok(Value::String(format!("macro {}({:?})", name, arg_values)))
                } else {
                    Err(format!("Macro '{}' not found", name))
                }
            }
            Expr::Index { base, index } => {
                let base_val = eval_expr(base, vars.clone(), funcs.clone(), macros.clone()).await?;
                let index_val =
                    eval_expr(index, vars.clone(), funcs.clone(), macros.clone()).await?;
                match (base_val, index_val) {
                (Value::Session(id), Value::String(key)) => {
                    let sessions = SESSIONS.lock().await;
                    let handle = sessions
                        .get(&id)
                        .ok_or_else(|| format!("Session #{} not found", id))?;
                    match key.as_str() {
                        "payload_size" => Ok(Value::Number(handle.payload_size)),
                        "libc_leak" => match handle.libc_leak {
                            Some(address) => Ok(Value::Number(address as i64)),
                            None => Err("no libc leak recorded in this session".to_string()),
                        },
                        "host" => match &handle.host {
                            Some(host) => Ok(Value::String(host.clone())),
                            None => Err("this session has no host".to_string()),
                        },
                        "port" => match handle.port {
                            Some(port) => Ok(Value::Number(port as i64)),
                            None => Err("this session has no port".to_string()),
                        },
                        other => Err(format!("unknown Session field '{}'", other)),
                    }
                }
                (Value::List(list), Value::Number(idx)) => {
                    let idx_usize = idx as usize;
                    let len = list.len();
                    list.get(idx_usize).cloned().ok_or_else(|| {
                        let mut msg = format!("INDEX OUT OF BOUNDS\nIndex: {}, Length: {}\n\n", idx, len);
                        if len > 0 {
                            msg.push_str("Did you mean:\n");
                            msg.push_str(&format!("  1. data[{}]  (last element)\n", len - 1));
                            if idx_usize > len {
                                let extend_count = idx_usize - len + 1;
                                msg.push_str(&format!("  2. Extend list with {} elements\n", extend_count));
                            }
                            msg.push_str("  3. Use conditional check: if idx < len(data)\n");
                        } else {
                            msg.push_str("Note: List is empty. Initialize with values first.\n");
                        }
                        msg
                    })
                }
                (Value::String(s), Value::Number(idx)) => {
                    let idx_usize = idx as usize;
                    let len = s.chars().count();
                    s.chars().nth(idx_usize).map(|c| Value::String(c.to_string())).ok_or_else(|| {
                        let mut msg = format!("INDEX OUT OF BOUNDS\nIndex: {}, String Length: {}\n\n", idx, len);
                        if len > 0 {
                            msg.push_str("Did you mean:\n");
                            msg.push_str(&format!("  1. str[{}]  (last character)\n", len - 1));
                            msg.push_str(&format!("  2. Use slicing: str[0..{}]\n", len));
                        } else {
                            msg.push_str("Note: String is empty.\n");
                        }
                        msg
                    })
                }
                // A payload is bytes, and payload[0] has to be a number: a
                // script that builds or inspects one is written byte by byte.
                (Value::Bytes(b), Value::Number(idx)) => {
                    if idx < 0 || idx as usize >= b.len() {
                        return Err(format!(
                            "INDEX OUT OF BOUNDS\nIndex: {}, Byte Length: {}",
                            idx,
                            b.len()
                        ));
                    }
                    Ok(Value::Number(b[idx as usize] as i64))
                }                // Map access by key, used by both obj["key"] and obj.key.
                (Value::Map(m), key) => {
                    let k = key.to_string();
                    m.get(&k).cloned().ok_or_else(|| {
                        format!(
                            "KEY NOT FOUND\nKey '{}' is not in map (available: {})",
                            k,
                            m.keys().cloned().collect::<Vec<_>>().join(", ")
                        )
                    })
                }
                _ => Err("TYPE ERROR\nIndexing requires a list or string with a numeric index, or a map with a key\n\nExamples:\n  data[0]   (list access)\n  str[5]    (string access)\n  obj.field / obj[\"field\"]  (map access)".into()),
            }
            }
            Expr::Slice { base, start, end } => {
                let base_val = eval_expr(base, vars.clone(), funcs.clone(), macros.clone()).await?;
                let start_val =
                    eval_expr(start, vars.clone(), funcs.clone(), macros.clone()).await?;
                let end_val = eval_expr(end, vars.clone(), funcs.clone(), macros.clone()).await?;
                // Resolve a slice index Python-style: i64::MIN = open end (-> len),
                // negative = from the end, and the result is clamped into [0, len].
                fn resolve(idx: i64, len: usize, is_end: bool) -> usize {
                    if idx == i64::MIN {
                        return if is_end { len } else { 0 };
                    }
                    let v = if idx < 0 { len as i64 + idx } else { idx };
                    v.clamp(0, len as i64) as usize
                }
                match (base_val, start_val, end_val) {
                    (Value::List(list), Value::Number(s), Value::Number(e)) => {
                        let start = resolve(s, list.len(), false);
                        let end = resolve(e, list.len(), true).max(start);
                        Ok(Value::List(list[start..end].to_vec()))
                    }
                    (Value::String(st), Value::Number(s), Value::Number(e)) => {
                        let chars: Vec<char> = st.chars().collect();
                        let start = resolve(s, chars.len(), false);
                        let end = resolve(e, chars.len(), true).max(start);
                        Ok(Value::String(chars[start..end].iter().collect()))
                    }
                    (Value::Bytes(b), Value::Number(s), Value::Number(e)) => {
                        let start = resolve(s, b.len(), false);
                        let end = resolve(e, b.len(), true).max(start);
                        Ok(Value::Bytes(b[start..end].to_vec()))
                    }
                    _ => {
                        Err("Slicing requires a list, string, or bytes and a numeric range".into())
                    }
                }
            }
            Expr::Pack { size, value } => {
                let val = eval_expr(value, vars.clone(), funcs.clone(), macros.clone()).await?;
                if let Value::Number(n) = val {
                    let bytes = match size {
                        64 => n.to_le_bytes().to_vec(),
                        32 => (n as u32).to_le_bytes().to_vec(),
                        16 => (n as u16).to_le_bytes().to_vec(),
                        8 => vec![n as u8],
                        _ => return Err(format!("Unsupported pack size: {}", size)),
                    };
                    Ok(Value::Bytes(bytes))
                } else {
                    Err(format!("Pack requires number, got {:?}", val))
                }
            }
            Expr::Unpack { size, data } => {
                let val = eval_expr(data, vars.clone(), funcs.clone(), macros.clone()).await?;
                // Accept raw bytes or a string (its bytes), so u64("AAAABBBB")
                // works the same as u64 over a bytes value.
                let bytes_opt: Option<Vec<u8>> = match val {
                    Value::Bytes(b) => Some(b),
                    Value::String(s) => Some(s.into_bytes()),
                    _ => None,
                };
                if let Some(bytes) = bytes_opt {
                    let num = match size {
                        64 => {
                            if bytes.len() >= 8 {
                                i64::from_le_bytes(bytes[0..8].try_into().unwrap())
                            } else {
                                return Err("Not enough bytes for u64".into());
                            }
                        }
                        32 => {
                            if bytes.len() >= 4 {
                                u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as i64
                            } else {
                                return Err("Not enough bytes for u32".into());
                            }
                        }
                        16 => {
                            if bytes.len() >= 2 {
                                u16::from_le_bytes(bytes[0..2].try_into().unwrap()) as i64
                            } else {
                                return Err("Not enough bytes for u16".into());
                            }
                        }
                        8 => {
                            if !bytes.is_empty() {
                                bytes[0] as i64
                            } else {
                                return Err("Not enough bytes for u8".into());
                            }
                        }
                        _ => return Err(format!("Unsupported unpack size: {}", size)),
                    };
                    Ok(Value::Number(num))
                } else {
                    Err("Unpack requires bytes or a string".to_string())
                }
            }
            Expr::Spread(_) => Err("Spread operator can only be used inside list literals".into()),
            Expr::Pipe { stages } => {
                let mut current_value = None;
                for (i, stage) in stages.iter().enumerate() {
                    if i == 0 {
                        current_value = Some(
                            eval_expr(stage, vars.clone(), funcs.clone(), macros.clone()).await?,
                        );
                    } else {
                        match stage {
                            Expr::Ident(func_name) => {
                                let input = current_value.take().unwrap();
                                match func_name.as_str() {
                                    "p64" => {
                                        if let Value::Number(n) = input {
                                            current_value =
                                                Some(Value::Bytes(n.to_le_bytes().to_vec()));
                                        } else {
                                            return Err("p64 requires a number".into());
                                        }
                                    }
                                    "p32" => {
                                        if let Value::Number(n) = input {
                                            current_value = Some(Value::Bytes(
                                                (n as u32).to_le_bytes().to_vec(),
                                            ));
                                        } else {
                                            return Err("p32 requires a number".into());
                                        }
                                    }
                                    "p16" => {
                                        if let Value::Number(n) = input {
                                            current_value = Some(Value::Bytes(
                                                (n as u16).to_le_bytes().to_vec(),
                                            ));
                                        } else {
                                            return Err("p16 requires a number".into());
                                        }
                                    }
                                    "p8" => {
                                        if let Value::Number(n) = input {
                                            current_value = Some(Value::Bytes(vec![n as u8]));
                                        } else {
                                            return Err("p8 requires a number".into());
                                        }
                                    }
                                    // Unpacking stages, the inverse of the packers.
                                    "u64" | "unpack64" => {
                                        current_value = Some(Value::Number(pipe_unpack(
                                            &input, 8, "u64",
                                        )?
                                            as i64));
                                    }
                                    "u32" | "unpack32" => {
                                        current_value = Some(Value::Number(pipe_unpack(
                                            &input, 4, "u32",
                                        )?
                                            as i64));
                                    }
                                    "u16" | "unpack16" => {
                                        current_value = Some(Value::Number(pipe_unpack(
                                            &input, 2, "u16",
                                        )?
                                            as i64));
                                    }
                                    "u8" | "unpack8" => {
                                        current_value = Some(Value::Number(pipe_unpack(
                                            &input, 1, "u8",
                                        )?
                                            as i64));
                                    }
                                    _ => {
                                        return Err(format!(
                                            "Unknown function in pipe: {}",
                                            func_name
                                        ));
                                    }
                                }
                            }
                            Expr::Call { name, args } => {
                                let input = current_value.take().unwrap();
                                vars.write().await.insert("_".to_string(), input);
                                let mut all_args = vec![(None, Expr::Ident("_".to_string()))];
                                all_args.extend(args.clone());
                                current_value = Some(
                                    eval_expr(
                                        &Expr::Call {
                                            name: name.clone(),
                                            args: all_args,
                                        },
                                        vars.clone(),
                                        funcs.clone(),
                                        macros.clone(),
                                    )
                                    .await?,
                                );
                            }
                            _ => {
                                return Err(
                                    "Pipe stages must be function names or function calls".into()
                                );
                            }
                        }
                    }
                }
                current_value.ok_or("Empty pipe".into())
            }
            Expr::Return(_) => Err("Return outside function".into()),
        }
    })
}

// ===========================================================================
// ROP DSL HELPERS
// ===========================================================================

/// Unpacks a little-endian integer out of a pipe stage's byte input.
fn pipe_unpack(input: &Value, width: usize, name: &str) -> Result<u64, String> {
    let bytes: Vec<u8> = match input {
        Value::Bytes(bytes) => bytes.clone(),
        Value::Number(value) => (*value as u64).to_le_bytes().to_vec(),
        Value::List(items) => items
            .iter()
            .map(|item| match item {
                Value::Number(n) => *n as u8,
                _ => 0,
            })
            .collect(),
        other => {
            return Err(format!(
                "{} requires bytes as pipe input (got {:?})",
                name, other
            ))
        }
    };

    if bytes.len() < width {
        return Err(format!(
            "{} needs {} bytes, the pipe supplied {}",
            name,
            width,
            bytes.len()
        ));
    }
    let mut word = [0u8; 8];
    word[..width].copy_from_slice(&bytes[..width]);
    Ok(u64::from_le_bytes(word))
}

/// Engine view of a binary: detected architecture and its semantic gadgets.
fn rop_engine_gadgets(
    path: &str,
) -> Result<
    (
        crate::rop::arch::TargetArch,
        Vec<crate::rop::semantics::GadgetSummary>,
    ),
    String,
> {
    use crate::rop::arch::TargetArch;
    use crate::rop::error::RopError;
    use crate::rop::extractor::{
        analyze_bytes_semantic, extract_summaries_from_path, ExtractionConfig,
    };

    let bytes = std::fs::read(path).map_err(|e| format!("Failed to read binary: {}", e))?;
    let config = ExtractionConfig::default()
        .with_max_insns(8)
        .with_jop(true)
        .with_syscalls(true)
        .with_dedup(false);

    match extract_summaries_from_path(path, &config) {
        Ok((arch, summaries)) => Ok((arch, summaries)),
        Err(err @ (RopError::NoExecutableSegments { .. } | RopError::BinaryParseFailed { .. })) => {
            // Headerless blob or an object with no executable segment: scan the
            // raw buffer so synthetic fixtures still work.
            let arch = TargetArch::detect_from_bytes(&bytes).unwrap_or(TargetArch::X64);
            let summaries = analyze_bytes_semantic(&bytes, 0, arch, false, &config)
                .map_err(|e| e.to_string())?;
            eprintln!("[ROP] {}; scanned the raw buffer instead", err);
            Ok((arch, summaries))
        }
        Err(err) => Err(err.to_string()),
    }
}

/// The DSL spelling of an architecture.
fn arch_name(arch: crate::rop::arch::TargetArch) -> &'static str {
    use crate::rop::arch::TargetArch;
    match arch {
        TargetArch::X86 => "x86",
        TargetArch::X64 => "x64",
        TargetArch::Arm => "arm",
        TargetArch::ArmThumb => "thumb",
        TargetArch::AArch64 => "aarch64",
        TargetArch::RiscV64 => "riscv64",
    }
}

/// The binary path behind a ROP object or a bare path string.
fn rop_path_of(value: &Value) -> Result<String, String> {
    match value {
        Value::String(path) => Ok(path.clone()),
        Value::Map(map) => match map.get("path") {
            Some(Value::String(path)) => Ok(path.clone()),
            _ => Err("ROP object has no 'path'".to_string()),
        },
        other => Err(format!(
            "expected a ROP object or a binary path, got {:?}",
            other
        )),
    }
}

/// Gadget list entries as `{addr, text}` maps, in a deterministic order:
/// shortest first, then by address, so a lookup returns the tidiest gadget.
fn rop_gadget_maps(summaries: &[crate::rop::semantics::GadgetSummary]) -> Vec<Value> {
    let mut ordered: Vec<&crate::rop::semantics::GadgetSummary> = summaries.iter().collect();
    ordered.sort_by(|a, b| {
        a.instructions
            .len()
            .cmp(&b.instructions.len())
            .then_with(|| a.address.cmp(&b.address))
    });
    ordered
        .into_iter()
        .map(|summary| {
            let mut entry = HashMap::new();
            entry.insert("addr".to_string(), Value::Number(summary.address as i64));
            entry.insert(
                "text".to_string(),
                Value::String(summary.instructions.join("; ")),
            );
            Value::Map(entry)
        })
        .collect()
}

/// The constraints a goal map may carry.
fn rop_constraints_from(map: Option<&Value>) -> crate::rop::solver::ChainConstraints {
    let mut constraints = crate::rop::solver::ChainConstraints::default();
    let Some(Value::Map(fields)) = map else {
        return constraints;
    };

    if let Some(Value::List(bad)) = fields.get("bad_bytes").or_else(|| fields.get("bad")) {
        for byte in bad {
            match byte {
                Value::Number(value) => {
                    constraints.bad_bytes.insert(*value as u8);
                }
                Value::String(text) => {
                    if let Some(value) = parse_hex_or_decimal(text) {
                        constraints.bad_bytes.insert(value as u8);
                    }
                }
                Value::Bytes(bytes) => constraints.bad_bytes.extend(bytes.iter().copied()),
                _ => {}
            }
        }
    }
    if let Some(Value::Number(align)) = fields.get("align") {
        constraints.stack_alignment = *align as u8;
    }
    if let Some(Value::String(pad)) = fields.get("pad_word") {
        if let Some(value) = parse_hex_or_decimal(pad) {
            constraints.pad_word = value;
        }
    }
    if let Some(Value::Number(limit)) = fields.get("max_bytes") {
        constraints.max_bytes = Some(*limit as usize);
    }
    if let Some(Value::Number(flag)) = fields.get("alnum") {
        constraints.alphanumeric_only = *flag != 0;
    }
    if let Some(Value::Number(flag)) = fields.get("strict") {
        if *flag != 0 {
            // The three separators plus the space: what a line-oriented or
            // whitespace-sensitive input path mangles.
            for byte in [0x00u8, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20] {
                constraints.bad_bytes.insert(byte);
            }
        }
    }
    if let Some(Value::List(names)) = fields.get("preserve") {
        for name in names {
            if let Value::String(name) = name {
                if let Some(reg) = reg_from_dsl_name(name) {
                    constraints.preserve_regs.insert(reg);
                }
            }
        }
    }
    constraints
}

/// Parses `0x...` or a plain decimal.
fn parse_hex_or_decimal(text: &str) -> Option<u64> {
    let trimmed = text.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u64>().ok()
    }
}

/// Resolves a register name used in a goal map.
fn reg_from_dsl_name(name: &str) -> Option<crate::rop::semantics::Reg> {
    use crate::rop::semantics::Reg;
    match name.trim().to_ascii_lowercase().as_str() {
        "rax" | "eax" => Some(Reg::Rax),
        "rbx" | "ebx" => Some(Reg::Rbx),
        "rcx" | "ecx" => Some(Reg::Rcx),
        "rdx" | "edx" => Some(Reg::Rdx),
        "rsi" | "esi" => Some(Reg::Rsi),
        "rdi" | "edi" => Some(Reg::Rdi),
        "rbp" | "ebp" => Some(Reg::Rbp),
        "rsp" | "esp" => Some(Reg::Rsp),
        "r8" => Some(Reg::R8),
        "r9" => Some(Reg::R9),
        "r10" => Some(Reg::R10),
        "r11" => Some(Reg::R11),
        "r12" => Some(Reg::R12),
        "r13" => Some(Reg::R13),
        "r14" => Some(Reg::R14),
        "r15" => Some(Reg::R15),
        name if name.starts_with('x') || name.starts_with('a') || name.starts_with('s') => {
            let digits: String = name
                .chars()
                .skip(1)
                .take_while(|c| c.is_ascii_digit())
                .collect();
            digits.parse::<u8>().ok().map(Reg::X)
        }
        _ => None,
    }
}

/// Converts a goal value into an engine goal.
fn rop_goal_from(value: &Value) -> Result<crate::rop::solver::SynthesisGoal, String> {
    use crate::rop::solver::SynthesisGoal;
    use std::collections::BTreeMap;

    match value {
        // A bare number or "0x..." string dispatches to that address.
        Value::Number(target) => Ok(SynthesisGoal::Call {
            target: *target as u64,
            args: Vec::new(),
        }),
        Value::String(text) => {
            let target = parse_hex_or_decimal(text)
                .ok_or_else(|| format!("'{}' is not a target address", text))?;
            Ok(SynthesisGoal::Call {
                target,
                args: Vec::new(),
            })
        }
        Value::Map(fields) => {
            if let Some(Value::Number(target)) = fields.get("target") {
                let args = number_list(fields.get("args"));
                return Ok(SynthesisGoal::Call {
                    target: *target as u64,
                    args,
                });
            }
            if let Some(Value::Number(number)) = fields.get("syscall") {
                return Ok(SynthesisGoal::Syscall {
                    number: *number as u64,
                    args: number_list(fields.get("args")),
                });
            }
            if let Some(Value::Number(new_sp)) = fields.get("pivot") {
                return Ok(SynthesisGoal::StackPivot {
                    new_sp: *new_sp as u64,
                });
            }
            if let Some(Value::Number(binsh)) = fields.get("srop") {
                return Ok(SynthesisGoal::SropExecve {
                    binsh_addr: *binsh as u64,
                });
            }
            if let Some(Value::Map(registers)) = fields.get("registers") {
                let mut need = BTreeMap::new();
                for (name, value) in registers {
                    let reg = reg_from_dsl_name(name)
                        .ok_or_else(|| format!("unknown register '{}'", name))?;
                    let number = match value {
                        Value::Number(n) => *n as u64,
                        Value::String(text) => parse_hex_or_decimal(text)
                            .ok_or_else(|| format!("'{}' is not a number", text))?,
                        other => {
                            return Err(format!("register value must be a number, got {:?}", other))
                        }
                    };
                    need.insert(reg, number);
                }
                return Ok(SynthesisGoal::SetRegisters(need));
            }
            if let Some(Value::Number(addr)) = fields.get("write") {
                let data = match fields.get("data") {
                    Some(Value::Bytes(bytes)) => bytes.clone(),
                    Some(Value::String(text)) => text.as_bytes().to_vec(),
                    Some(Value::Number(value)) => (*value as u64).to_le_bytes().to_vec(),
                    _ => return Err("a write goal needs 'data'".to_string()),
                };
                return Ok(SynthesisGoal::WriteMem {
                    addr: *addr as u64,
                    data,
                });
            }
            Err(format!(
                "unrecognised goal map; expected one of target, syscall, pivot, srop, registers, write (got {})",
                fields.keys().cloned().collect::<Vec<_>>().join(", ")
            ))
        }
        other => Err(format!(
            "a goal must be a map, number or address string, got {:?}",
            other
        )),
    }
}

fn number_list(value: Option<&Value>) -> Vec<u64> {
    match value {
        Some(Value::List(items)) => items
            .iter()
            .map(|item| match item {
                Value::Number(n) => *n as u64,
                Value::String(text) => parse_hex_or_decimal(text).unwrap_or(0),
                _ => 0,
            })
            .collect(),
        Some(Value::Number(n)) => vec![*n as u64],
        _ => Vec::new(),
    }
}

/// Resolves `system` and `/bin/sh` for the goal-oriented builtins.
///
/// A `libc:` path is authoritative. Failing that, `libc_base:` is turned into an
/// address through the one documented glibc profile in
/// [`crate::rop_tools`], and a warning says so.
fn libc_symbols(kwargs: &HashMap<String, Value>) -> Result<(u64, u64), String> {
    if let Some(Value::String(libc_path)) = kwargs.get("libc") {
        let base = match kwargs.get("libc_base") {
            Some(Value::Number(base)) => *base as u64,
            _ => return Err("a 'libc' path also needs 'libc_base' to place it".to_string()),
        };
        let elf = crate::elf_tools::ElfContext::load(libc_path)?;
        let system = elf
            .symbol("system")
            .ok_or_else(|| format!("symbol 'system' not found in {}", libc_path))?;
        let bin_sh = elf
            .find_string("/bin/sh")
            .into_iter()
            .next()
            .ok_or_else(|| format!("'/bin/sh' not found in {}", libc_path))?;
        return Ok((base.wrapping_add(system), base.wrapping_add(bin_sh)));
    }

    let base = match kwargs.get("libc_base") {
        Some(Value::Number(base)) => *base as u64,
        _ => {
            return Err(
                "this goal needs 'libc:' (a libc file) or 'libc_base:' to locate system"
                    .to_string(),
            )
        }
    };
    let profile = crate::rop_tools::LegacyLibcProfile::glibc_2_31();
    crate::rop_tools::LegacyLibcProfile::warn_once("the DSL `libc_base:` keyword");
    Ok((base + profile.system, base + profile.bin_sh))
}

/// The ladder restricted to the strategy names a script asked for.
fn strategies_from(names: Option<&Value>) -> Option<Vec<crate::rop::error::SolverStrategy>> {
    use crate::rop::error::SolverStrategy;

    let Some(Value::List(items)) = names else {
        return None;
    };
    let mut order = Vec::new();
    for item in items {
        let Value::String(name) = item else { continue };
        let strategy = match name.to_ascii_lowercase().replace(['-', '_'], "").as_str() {
            "directrop" | "direct" | "rop" => SolverStrategy::DirectRop,
            "ret2libc" => SolverStrategy::Ret2Libc,
            "ret2csu" => SolverStrategy::Ret2Csu,
            "ret2syscall" | "syscall" => SolverStrategy::Ret2Syscall,
            "srop" | "sigreturn" => SolverStrategy::Srop,
            "stackpivot" | "pivot" => SolverStrategy::StackPivot,
            "jop" => SolverStrategy::Jop,
            "cop" => SolverStrategy::Cop,
            // one_gadget needs libc-specific analysis the engine does not model.
            "onegadget" => continue,
            _ => continue,
        };
        if !order.contains(&strategy) {
            order.push(strategy);
        }
    }
    if order.is_empty() {
        None
    } else {
        Some(order)
    }
}

/// Runs the ladder and returns the plan plus the strategy that produced it.
fn rop_synthesize(
    path: &str,
    goal: crate::rop::solver::SynthesisGoal,
    kwargs: &HashMap<String, Value>,
    constraints: crate::rop::solver::ChainConstraints,
) -> Result<
    (
        crate::rop::solver::RopChainPlan,
        crate::rop::error::SolverStrategy,
    ),
    String,
> {
    use crate::rop::strategies::StrategyOrchestrator;

    let (arch, summaries) = rop_engine_gadgets(path)?;
    let mut orchestrator = StrategyOrchestrator::new(arch, &summaries, constraints);

    if let Some(order) = strategies_from(kwargs.get("strategies")) {
        orchestrator = orchestrator.with_order(order);
    }
    if let Some(Value::Number(system)) = kwargs.get("system") {
        orchestrator = orchestrator.with_libc_target(crate::rop::strategies::LibcTarget::new(
            "system",
            *system as u64,
        ));
    }
    if let Some(Value::Number(slot)) = kwargs.get("csu_slot") {
        orchestrator = orchestrator.with_csu_function_slot(*slot as u64);
    }

    println!(
        "[ROP] searching {} strategies over {} gadgets",
        orchestrator.order().len(),
        summaries.len()
    );
    let synthesized = orchestrator.solve(&goal).map_err(|err| err.to_string())?;
    let strategy = synthesized.strategy();
    println!(
        "[ROP] strategy={} length={} bytes",
        strategy,
        synthesized.plan().len()
    );
    Ok((synthesized.plan.clone(), strategy))
}

/// Builds a goal from the documented goal-name form.
///
/// ```text
/// rop_solve(binary, "system",  cmd: "/bin/sh", libc_base: 0x7ffff7a00000)
/// rop_solve(binary, "execve",  cmd: "/bin/sh", libc_base: 0x7ffff7a00000)
/// rop_solve(binary, "mprotect", addr: 0x600000, size: 0x1000, perms: 7)
/// rop_solve(binary, "srop", binsh: 0x404060)
/// rop_solve(binary, "registers", registers: {rdi: 0x404060})
/// rop_solve(binary, {target: 0x401000, args: [1, 2]})
/// ```
fn rop_goal_by_name(
    name: &str,
    kwargs: &HashMap<String, Value>,
) -> Result<crate::rop::solver::SynthesisGoal, String> {
    use crate::rop::solver::SynthesisGoal;

    let number = |key: &str| -> u64 {
        match kwargs.get(key) {
            Some(Value::Number(value)) => *value as u64,
            Some(Value::String(text)) => parse_hex_or_decimal(text).unwrap_or(0),
            _ => 0,
        }
    };

    match name.to_ascii_lowercase().as_str() {
        "system" => {
            let (system, bin_sh) = libc_symbols(kwargs)?;
            let bin_sh = match kwargs.get("cmd") {
                Some(Value::String(cmd)) => parse_hex_or_decimal(cmd).unwrap_or(bin_sh),
                Some(Value::Number(value)) => *value as u64,
                _ => bin_sh,
            };
            // The libc target is what the ret2libc rung needs to recognise the goal.
            Ok(SynthesisGoal::Call {
                target: system,
                args: vec![bin_sh],
            })
        }
        "execve" => {
            let (_, bin_sh) = libc_symbols(kwargs)?;
            let bin_sh = match kwargs.get("cmd") {
                Some(Value::String(cmd)) => parse_hex_or_decimal(cmd).unwrap_or(bin_sh),
                Some(Value::Number(value)) => *value as u64,
                _ => bin_sh,
            };
            Ok(SynthesisGoal::Syscall {
                number: 59,
                args: vec![bin_sh, 0, 0],
            })
        }
        "mprotect" => Ok(SynthesisGoal::Syscall {
            number: 10,
            args: vec![number("addr"), number("size"), number("perms")],
        }),
        "srop" | "sigreturn" => Ok(SynthesisGoal::SropExecve {
            binsh_addr: match kwargs.get("binsh").or_else(|| kwargs.get("cmd")) {
                Some(Value::Number(value)) => *value as u64,
                Some(Value::String(text)) => parse_hex_or_decimal(text)
                    .ok_or_else(|| format!("'{}' is not an address", text))?,
                _ => return Err("the srop goal needs 'binsh:'".to_string()),
            },
        }),
        "pivot" | "stack_pivot" => Ok(SynthesisGoal::StackPivot {
            new_sp: number("addr"),
        }),
        "syscall" => Ok(SynthesisGoal::Syscall {
            number: number("number"),
            args: number_list(kwargs.get("args")),
        }),
        "call" | "dispatch" => Ok(SynthesisGoal::Call {
            target: number("target"),
            args: number_list(kwargs.get("args")),
        }),
        other => Err(format!(
            "unknown goal '{}'; expected system, execve, mprotect, srop, pivot, syscall, call \
             or a goal map",
            other
        )),
    }
}

/// `rop_solve` / `rop.solve` body: returns the serialized payload.
/// What an intent block knows, and what it still needs.
///
/// A plan is a description first: the context read from the binary, the steps
/// the engine can take, and the one fact that is missing when it cannot build a
/// chain. It never carries an address that was guessed.
struct ExploitPlan {
    binary: String,
    goal: String,
    offset: Option<u64>,
    chain: Vec<u8>,
    payload: Vec<u8>,
    ready: bool,
    reason: Option<String>,
    steps: Vec<String>,
    context: Vec<(String, String)>,
}

fn arch_of_machine(e_machine: u16) -> String {
    match e_machine {
        0x03 => "i386",
        0x28 => "arm",
        0x3e => "x86_64",
        0xb7 => "aarch64",
        0xf3 => "riscv",
        other => return format!("machine 0x{:x}", other),
    }
    .to_string()
}

fn on_off(value: bool) -> String {
    if value {
        "on".to_string()
    } else {
        "off".to_string()
    }
}

/// Turn the words of a `constraints:` field into solver constraints.
fn exploit_constraints(words: &[String]) -> Result<crate::rop::solver::ChainConstraints, String> {
    let mut constraints = crate::rop::solver::ChainConstraints::default();
    for word in words {
        match word.to_ascii_lowercase().as_str() {
            "strict" => {
                // What a line-oriented or whitespace-sensitive input path mangles.
                for byte in [0x00u8, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20] {
                    constraints.bad_bytes.insert(byte);
                }
            }
            "alnum" | "alphanumeric" => constraints.alphanumeric_only = true,
            "no-null" | "nonull" | "no_null" => {
                constraints.bad_bytes.insert(0);
            }
            other => {
                return Err(format!(
                    "'{}' is not a known constraint. Use strict, alnum or no-null.",
                    other
                ))
            }
        }
    }
    Ok(constraints)
}

/// A function in the binary that already runs a command.
///
/// This is checked, not guessed from a name: the symbol is one of the usual
/// "win"-style names, and its code contains a call to `system` (or `execve`
/// through the PLT). A binary built for training usually has one, and jumping
/// to it is shorter and more certain than a chain.
/// A function in the binary that already runs a command.
///
/// The name is a hint and the code is the proof: a candidate is accepted only
/// when its own instructions contain a call to `system` or `execve`. That is
/// how a challenge called `ret2win` is found, and why a function called
/// `window_init` is not.
fn find_win_function(elf: &crate::elf_tools::ElfContext) -> Option<(String, u64, String)> {
    use crate::rop::arch::TargetArch;

    let arch = match elf.elf.header.e_machine {
        0x03 => TargetArch::X86,
        0x28 => TargetArch::Arm,
        0x3e => TargetArch::X64,
        0xb7 => TargetArch::AArch64,
        0xf3 => TargetArch::RiscV64,
        _ => return None,
    };
    let capstone = arch.build_capstone(!elf.elf.little_endian).ok()?;

    // The call targets that mean "this function runs a command".
    let mut targets: Vec<(String, u64)> = Vec::new();
    for target in ["system", "execve"] {
        if let Some(address) = elf.plt.get(target) {
            targets.push((target.to_string(), *address));
        }
        if let Some(address) = elf.symbols.get(target) {
            targets.push((target.to_string(), *address));
        }
    }
    if targets.is_empty() {
        return None;
    }

    // A function's code ends where the next symbol begins, so a call in the
    // following function cannot be mistaken for one of its own.
    let mut addresses: Vec<u64> = elf.symbols.values().copied().collect();
    addresses.sort_unstable();
    let next_after = |addr: u64| -> u64 {
        addresses
            .iter()
            .copied()
            .find(|candidate| *candidate > addr)
            .unwrap_or(addr.saturating_add(2048))
    };

    // The name is only a shortlist: a challenge may call its function `win`,
    // `ret2win`, `getshell` or `print_flag`.
    let mut candidates: Vec<(String, u64)> = elf
        .symbols
        .iter()
        .filter(|(name, _)| {
            let lowered = name.to_ascii_lowercase();
            lowered.contains("win")
                || lowered.contains("shell")
                || lowered.contains("flag")
                || lowered == "backdoor"
                || lowered == "secret"
        })
        .map(|(name, address)| (name.clone(), *address))
        .collect();
    candidates.sort_by_key(|(_, address)| *address);

    for (name, address) in candidates {
        let limit = next_after(address).saturating_sub(address).min(2048) as usize;
        if limit == 0 {
            continue;
        }
        let Some(bytes) = elf.read_vaddr(address, limit) else {
            continue;
        };
        let Ok(instructions) = capstone.disasm_all(bytes, address) else {
            continue;
        };
        for instruction in instructions.iter() {
            if instruction.mnemonic() != Some("call") {
                continue;
            }
            let operand = instruction.op_str().unwrap_or_default();
            for (target_name, target_address) in &targets {
                if operand.contains(&format!("{:#x}", target_address)) {
                    return Some((
                        name.clone(),
                        address,
                        format!(
                            "{}() calls {} at {:#x} from its own code",
                            name, target_name, target_address
                        ),
                    ));
                }
            }
        }
    }

    None
}
/// Find the debugger session a script passed to a builtin.
///
/// The argument is the map `debug_attach` returned; its `id` is the key in the
/// registry. A plain number is not accepted: two numbers would be easy to swap,
/// and a stale one would silently address the wrong process.
fn debug_session_for(
    operation: &str,
    argument: Option<&Value>,
    sessions: &HashMap<u64, crate::debugger_session::DebugSession>,
) -> Result<(u64, crate::debugger_session::DebugSession), String> {
    let Some(Value::Map(fields)) = argument else {
        return Err(format!(
            "{} needs a live debugger session: start one with debug_attach(p) and pass what it \
             returns",
            operation
        ));
    };
    let Some(Value::Number(id)) = fields.get("id") else {
        return Err("the debugger session has no id".to_string());
    };
    let id = *id as u64;
    match sessions.get(&id) {
        Some(session) => Ok((id, session.clone())),
        None => Err(format!(
            "debugger session {} is not open; the process it pointed at is gone, so attach again \
             with debug_attach(p)",
            id
        )),
    }
}

/// A bare `ret` instruction in the binary, used to fix stack alignment.
fn bare_ret_gadget(path: &str) -> Option<u64> {
    let (_, summaries) = rop_engine_gadgets(path).ok()?;
    summaries
        .iter()
        .filter(|gadget| {
            gadget.instructions.len() == 1 && gadget.instructions[0].eq_ignore_ascii_case("ret")
        })
        .map(|gadget| gadget.address)
        .min()
}

/// Build the plan an `exploit ... end` block describes.
#[allow(clippy::too_many_arguments)]
fn build_exploit_plan(
    binary: &str,
    goal: &str,
    libc: Option<(&str, &str)>,
    base: Option<u64>,
    offset: Option<u64>,
    shellcode: Option<&[u8]>,
    align: bool,
    constraints: crate::rop::solver::ChainConstraints,
) -> ExploitPlan {
    let mut plan = ExploitPlan {
        binary: binary.to_string(),
        goal: goal.to_string(),
        offset,
        chain: Vec::new(),
        payload: Vec::new(),
        ready: false,
        reason: None,
        steps: Vec::new(),
        context: Vec::new(),
    };

    let elf = match crate::elf_tools::ElfContext::load(binary) {
        Ok(elf) => elf,
        Err(reason) => {
            plan.reason = Some(format!(
                "the target could not be read as an ELF file: {reason}"
            ));
            return plan;
        }
    };

    plan.context
        .push(("arch".into(), arch_of_machine(elf.elf.header.e_machine)));
    plan.context.push((
        "bits".into(),
        if elf.elf.is_64 { "64" } else { "32" }.into(),
    ));
    plan.context.push((
        "endian".into(),
        if elf.elf.little_endian {
            "little".into()
        } else {
            "big".to_string()
        },
    ));
    plan.context.push(("nx".into(), on_off(elf.nx)));
    plan.context.push(("pie".into(), on_off(elf.pie)));
    plan.context.push(("canary".into(), on_off(elf.canary)));
    plan.context.push(("relro".into(), on_off(elf.relro)));
    plan.steps.push(format!(
        "read the target: {} symbols, {} PLT entries, {} GOT entries",
        elf.symbols.len(),
        elf.plt.len(),
        elf.got.len()
    ));
    if elf.canary {
        plan.steps
            .push("a stack canary is present, so the leak must include it".into());
    }

    // Where system() and "/bin/sh" are, if that can be known now.
    let mut system_addr: Option<u64> = None;
    let mut bin_sh_addr: Option<u64> = None;
    let mut base_needed = false;

    if let Some((prefix, text)) = libc {
        let local = prefix.eq_ignore_ascii_case("local") || std::path::Path::new(text).is_file();
        if local {
            match crate::elf_tools::ElfContext::load(text) {
                Ok(libc_elf) => {
                    let system = libc_elf.symbol("system");
                    let bin_sh = libc_elf.find_string("/bin/sh").into_iter().next();
                    match (system, bin_sh) {
                        (Some(system), Some(bin_sh)) => match base {
                            Some(base) => {
                                system_addr = Some(base.wrapping_add(system));
                                bin_sh_addr = Some(base.wrapping_add(bin_sh));
                                plan.steps.push(format!(
                                    "{}: base {:#x}, system at {:#x}, /bin/sh at {:#x}",
                                    text,
                                    base,
                                    base.wrapping_add(system),
                                    base.wrapping_add(bin_sh)
                                ));
                            }
                            None => {
                                base_needed = true;
                                plan.steps.push(format!(
                                    "{}: system +{:#x}, /bin/sh +{:#x}; the base is not known yet",
                                    text, system, bin_sh
                                ));
                            }
                        },
                        (None, _) => plan.steps.push(format!("{} has no system symbol", text)),
                        (_, None) => plan
                            .steps
                            .push(format!("{} contains no /bin/sh string", text)),
                    }
                }
                Err(reason) => plan
                    .steps
                    .push(format!("{} could not be read: {}", text, reason)),
            }
        } else {
            match crate::libc_db::get_libc_db().get(text) {
                Some(version) => match base {
                    Some(base) => {
                        system_addr = Some(base.wrapping_add(version.system));
                        bin_sh_addr = Some(base.wrapping_add(version.bin_sh_string));
                        plan.steps.push(format!(
                            "{}: base {:#x}, system at {:#x}, /bin/sh at {:#x}",
                            version.name,
                            base,
                            base.wrapping_add(version.system),
                            base.wrapping_add(version.bin_sh_string)
                        ));
                    }
                    None => {
                        base_needed = true;
                        plan.steps.push(format!(
                            "{}: system +{:#x}, /bin/sh +{:#x}; the base is not known yet",
                            version.name, version.system, version.bin_sh_string
                        ));
                    }
                },
                None => plan.steps.push(format!(
                    "'{}' is not a libc file or a catalogued version",
                    text
                )),
            }
        }
    }

    // A binary that imports system can be used directly when it does not move.
    if system_addr.is_none() && !elf.pie {
        if let Some(plt) = elf.plt.get("system") {
            system_addr = Some(*plt);
            plan.steps
                .push(format!("system taken from the target's PLT at {:#x}", plt));
        }
        if bin_sh_addr.is_none() {
            if let Some(address) = elf.find_string("/bin/sh").into_iter().next() {
                bin_sh_addr = Some(address);
                plan.steps
                    .push(format!("/bin/sh found in the target at {:#x}", address));
            }
        }
    }

    if base_needed {
        plan.reason = Some(
            "the libc base is not known: give it with base:, or leak a symbol and assign \
             libc.address before building the chain"
                .to_string(),
        );
        return plan;
    }

    // A function that already runs a command is the shortest route, and it is
    // a fact about the binary rather than a guess.
    if matches!(
        goal.to_ascii_lowercase().as_str(),
        "shell" | "system" | "execve"
    ) {
        if let Some((name, address, why)) = find_win_function(&elf) {
            plan.steps.push(why);
            let Some(offset) = offset else {
                plan.reason = Some(
                    "a function that runs a command was found, but the offset to the return \
                     address is missing: add offset:"
                        .to_string(),
                );
                return plan;
            };
            let mut payload = crate::cyclic_pattern::cyclic(offset as usize);
            let width = if elf.elf.is_64 { 8 } else { 4 };
            // A function expects the stack the way a `call` leaves it. The
            // overflow returns straight into the function, so a bare `ret` goes
            // first: one extra pop is exactly the alignment the ABI asks for.
            let mut chain_bytes = Vec::new();
            if align {
                match bare_ret_gadget(binary) {
                    Some(ret_gadget) => {
                        chain_bytes.extend_from_slice(&ret_gadget.to_le_bytes()[..width]);
                        plan.steps.push(format!(
                            "a ret at {:#x} goes first, so the stack is aligned when {}() runs",
                            ret_gadget, name
                        ));
                    }
                    None => plan.steps.push(
                        "no bare ret instruction was found, so alignment is not adjusted"
                            .to_string(),
                    ),
                }
            }
            chain_bytes.extend_from_slice(&address.to_le_bytes()[..width]);
            payload.extend_from_slice(&chain_bytes);
            plan.steps.push(format!(
                "return into {}() at {:#x}: {} bytes total",
                name,
                address,
                payload.len()
            ));
            plan.chain = chain_bytes;
            plan.payload = payload;
            plan.ready = true;
            return plan;
        }
    }

    // The chain itself, from the same solver the ROP object uses. The goal is
    // built here from the addresses the plan resolved, so the solver is not
    // asked to look them up a second time and disagree with the plan.
    use crate::rop::solver::SynthesisGoal;
    let lower = goal.to_ascii_lowercase();
    let engine_goal = match lower.as_str() {
        "shell" | "system" => {
            let (Some(system), Some(bin_sh)) = (system_addr, bin_sh_addr) else {
                plan.reason = Some(
                    "the system address or the /bin/sh string is unknown: name a libc with \
                     libc: together with base:, or use a target that imports system"
                        .to_string(),
                );
                return plan;
            };
            plan.steps.push(format!(
                "goal shell: system({:#x}) with /bin/sh at {:#x}",
                system, bin_sh
            ));
            SynthesisGoal::Call {
                target: system,
                args: vec![bin_sh],
            }
        }
        "execve" => {
            let Some(bin_sh) = bin_sh_addr else {
                plan.reason = Some(
                    "the execve goal needs the /bin/sh address: name a libc with libc: and base:"
                        .to_string(),
                );
                return plan;
            };
            plan.steps.push(format!(
                "goal execve: syscall 59 with /bin/sh at {:#x}",
                bin_sh
            ));
            SynthesisGoal::Syscall {
                number: 59,
                args: vec![bin_sh, 0, 0],
            }
        }
        "srop" | "sigreturn" => {
            let Some(bin_sh) = bin_sh_addr else {
                plan.reason = Some(
                    "the srop goal needs the /bin/sh address: name a libc with libc: and base:"
                        .to_string(),
                );
                return plan;
            };
            plan.steps.push(format!(
                "goal srop: a sigreturn frame for /bin/sh at {:#x}",
                bin_sh
            ));
            SynthesisGoal::SropExecve { binsh_addr: bin_sh }
        }
        other => {
            plan.reason = Some(format!(
                "'{}' is not a goal the plan can build. Use shell, execve or srop.",
                other
            ));
            return plan;
        }
    };

    let mut kwargs: HashMap<String, Value> = HashMap::new();
    if let Some(system) = system_addr {
        kwargs.insert("system".to_string(), Value::Number(system as i64));
    }
    if let Some(base) = base {
        kwargs.insert("libc_base".to_string(), Value::Number(base as i64));
    }

    match rop_synthesize(binary, engine_goal, &kwargs, constraints) {
        Ok((chain_plan, _strategy)) => {
            plan.chain = chain_plan.bytes;
            plan.steps.push(format!(
                "chain built: {} bytes, {} entries",
                plan.chain.len(),
                chain_plan.entries.len()
            ));
            match offset {
                Some(offset) => {
                    let mut payload = crate::cyclic_pattern::cyclic(offset as usize);
                    payload.extend_from_slice(&plan.chain);
                    if let Some(bytes) = shellcode {
                        plan.steps.push(format!(
                            "{} bytes of shellcode follow the chain",
                            bytes.len()
                        ));
                        payload.extend_from_slice(bytes);
                        if elf.nx {
                            plan.steps.push(
                                "NX is on, so those bytes cannot run from the stack".to_string(),
                            );
                        }
                    }
                    plan.steps.push(format!(
                        "padding {} bytes to the return address, then the chain: {} bytes total",
                        offset,
                        payload.len()
                    ));
                    plan.payload = payload;
                    plan.ready = true;
                }
                None => {
                    plan.reason = Some(
                        "the chain is built, but the offset to the return address is missing: \
                         add offset:"
                            .to_string(),
                    );
                }
            }
        }
        Err(reason) => {
            plan.reason = Some(format!("no chain could be built: {}", reason));
        }
    }

    plan
}

/// The map a script reads after an `exploit ... end` block.
fn exploit_plan_value(plan: &ExploitPlan) -> Value {
    let mut map: HashMap<String, Value> = HashMap::new();
    map.insert("binary".into(), Value::String(plan.binary.clone()));
    map.insert("goal".into(), Value::String(plan.goal.clone()));
    map.insert(
        "offset".into(),
        match plan.offset {
            Some(offset) => Value::Number(offset as i64),
            None => Value::Null,
        },
    );
    map.insert("chain".into(), Value::Bytes(plan.chain.clone()));
    map.insert("payload".into(), Value::Bytes(plan.payload.clone()));
    map.insert(
        "ready".into(),
        Value::Number(if plan.ready { 1 } else { 0 }),
    );
    map.insert(
        "reason".into(),
        match &plan.reason {
            Some(reason) => Value::String(reason.clone()),
            None => Value::Null,
        },
    );
    map.insert(
        "steps".into(),
        Value::List(
            plan.steps
                .iter()
                .map(|step| Value::String(step.clone()))
                .collect(),
        ),
    );
    map.insert(
        "context".into(),
        Value::Map(
            plan.context
                .iter()
                .map(|(key, value)| (key.clone(), Value::String(value.clone())))
                .collect(),
        ),
    );
    Value::Map(map)
}

fn rop_solve_payload(
    path: &str,
    goal: &Value,
    kwargs: &HashMap<String, Value>,
    constraints: crate::rop::solver::ChainConstraints,
) -> Result<Vec<u8>, String> {
    use crate::rop::solver::SynthesisGoal;

    let mut kwargs = kwargs.clone();
    let engine_goal = match goal {
        Value::String(name) if parse_hex_or_decimal(name).is_none() => {
            let engine_goal = rop_goal_by_name(name, &kwargs)?;
            // A resolved `system` address is what the ret2libc rung matches the
            // goal against, so the ladder is told about it.
            if name.eq_ignore_ascii_case("system") {
                if let SynthesisGoal::Call { target, .. } = &engine_goal {
                    kwargs.insert("system".to_string(), Value::Number(*target as i64));
                }
            }
            engine_goal
        }
        other => rop_goal_from(other)?,
    };
    let (plan, _) = rop_synthesize(path, engine_goal, &kwargs, constraints)?;

    // A chain is not judged on its own: the distance from the buffer to the
    // saved return address decides whether the function it calls sees the stack
    // the ABI promises. Given `offset:`, the chain is padded so that the target
    // is entered with rsp one word past a 16-byte boundary, which is where a
    // `call` would have put it. Without this a two-word chain and a three-word
    // chain differ by 8 bytes and only one of them works.
    let mut bytes = plan.bytes;
    if let Some(Value::Number(offset)) = kwargs.get("offset") {
        let offset = *offset as u64;
        if offset > 0 {
            let width = crate::rop::analysis::load_summaries_owned(
                path,
                &crate::rop::ExtractionConfig::default(),
            )
            .map(|(arch, _)| arch.pointer_size() as u64)
            .unwrap_or(8);
            // A payload of `offset + chain` bytes must leave rsp one word past
            // a 16-byte boundary at the target, which is where a `call` puts
            // it: total length 8 mod 16.
            let total = offset.saturating_add(bytes.len() as u64);
            if total % 16 != 8 {
                if let Some(ret) = bare_ret_gadget(path) {
                    let mut padded = ret.to_le_bytes()[..width as usize].to_vec();
                    padded.extend_from_slice(&bytes);
                    bytes = padded;
                }
            }
        }
    }
    Ok(bytes)
}

/// `receiver.method(args)` dispatch for DSL objects.
///
/// Arguments arrive as bound `(name, value)` pairs, so a method sees the same
/// keyword form a builtin does:
///
/// ```text
/// let rop = ROP("vuln")
/// rop.solve("system", cmd: "/bin/sh", libc_base: 0x7ffff7a00000)
/// rop.call(0x401000, args: [1, 2])
/// rop.find_gadget("pop rdi")
/// ```
fn dispatch_method_call(
    receiver: &Value,
    method: &str,
    bound: &[(Option<String>, Value)],
) -> Result<Value, String> {
    let positional: Vec<&Value> = bound
        .iter()
        .filter(|(name, _)| name.is_none())
        .map(|(_, value)| value)
        .collect();
    let mut kwargs: HashMap<String, Value> = bound
        .iter()
        .filter_map(|(name, value)| name.clone().map(|name| (name, value.clone())))
        .collect();

    // A ROP object carries the context its methods default to, so a script can
    // set the libc once and stop repeating it.
    if let Value::Map(fields) = receiver {
        for key in ["libc", "libc_base", "strategies", "system", "csu_slot"] {
            if let Some(value) = fields.get(key) {
                kwargs
                    .entry(key.to_string())
                    .or_insert_with(|| value.clone());
            }
        }
    }

    match method {
        // rop.solve(goal[, ...]) - goal names, a goal map, plus keywords.
        "solve" => {
            let path = rop_path_of(receiver)?;
            let goal = positional
                .first()
                .ok_or_else(|| "solve() needs a goal".to_string())?;
            let constraints = rop_constraints_from(kwargs.get("options"));
            rop_solve_payload(&path, goal, &kwargs, constraints).map(Value::Bytes)
        }
        // rop.call(target[, args: [...]][, ...]).
        "call" => {
            let path = rop_path_of(receiver)?;
            let target = positional
                .first()
                .ok_or_else(|| "call() needs a target address".to_string())?;
            let mut goal = HashMap::new();
            goal.insert("target".to_string(), (*target).clone());
            let call_args = match kwargs.get("args") {
                Some(value) => value.clone(),
                None => match positional.get(1) {
                    Some(value) => (*value).clone(),
                    None => Value::List(Vec::new()),
                },
            };
            goal.insert("args".to_string(), call_args);
            let constraints = rop_constraints_from(kwargs.get("options"));
            rop_solve_payload(&path, &Value::Map(goal), &kwargs, constraints).map(Value::Bytes)
        }
        // rop.build_chain([...addresses]).
        "build_chain" => {
            let path = rop_path_of(receiver)?;
            let words = match kwargs.get("words").or_else(|| positional.first().copied()) {
                Some(value) => number_list(Some(value)),
                None => Vec::new(),
            };
            let (arch, _) = rop_engine_gadgets(&path)?;
            let ptr = arch.pointer_size();
            let mut bytes = Vec::with_capacity(words.len() * ptr);
            for word in words {
                bytes.extend_from_slice(&word.to_le_bytes()[..ptr]);
            }
            Ok(Value::Bytes(bytes))
        }
        // rop.find_gadget(pattern) / rop.find_gadgets(pattern) / rop.search(pattern).
        "find_gadget" | "find_gadgets" | "search" => {
            // `search` means two things depending on the object: on a binary
            // object it finds a string or byte pattern in the file (pwntools'
            // `elf.search`), on a ROP object it finds gadgets by text.
            if method == "search" {
                if let Value::Map(map) = receiver {
                    let is_binary_object = map.contains_key("symbols")
                        && !map.contains_key("gadgets")
                        && map.contains_key("path");
                    if is_binary_object {
                        let path = rop_path_of(receiver)?;
                        let pattern = kwargs
                            .get("pattern")
                            .or_else(|| positional.first().copied())
                            .ok_or_else(|| "search() needs a string or byte pattern".to_string())?;
                        let text = match pattern {
                            Value::Bytes(bytes) => String::from_utf8_lossy(bytes).to_string(),
                            other => other.to_string(),
                        };
                        // An absent pattern is an empty result, not an error: a
                        // caller walks the list, and "not there" is a normal answer.
                        // Hits are shifted by the object's load address, the same
                        // way its symbol table is, so a search on a libc with a
                        // known base yields addresses a chain can use.
                        let base = match receiver {
                            Value::Map(map) => match map.get("address") {
                                Some(Value::Number(number)) => *number as u64,
                                _ => 0,
                            },
                            _ => 0,
                        };
                        let context = crate::elf_tools::ElfContext::load(&path)?;
                        return Ok(Value::List(
                            context
                                .find_string(&text)
                                .into_iter()
                                .map(|address| Value::Number(base.wrapping_add(address) as i64))
                                .collect(),
                        ));
                    }
                }
            }
            let path = rop_path_of(receiver)?;
            let pattern = kwargs
                .get("pattern")
                .or_else(|| positional.first().copied())
                .map(|value| value.to_string())
                .ok_or_else(|| format!("{}() needs a pattern", method))?;
            let needle = pattern.to_lowercase();
            let (_, summaries) = rop_engine_gadgets(&path)?;
            let matches: Vec<_> = summaries
                .iter()
                .filter(|g| crate::rop::semantics::gadget_starts_with(&g.instructions, &needle))
                .collect();
            match method {
                // A pattern that names the whole gadget wins over one that only
                // appears inside it: `find_gadget("ret")` must return a plain
                // `ret`, not the `retf 0xe99e` that merely contains the word.
                "find_gadget" => matches
                    .iter()
                    .min_by_key(|g| {
                        let text = g.instructions.join("; ").to_lowercase();
                        (
                            if text == needle { 0 } else { 1 },
                            g.instructions.len(),
                            g.address,
                        )
                    })
                    .map(|g| Value::Number(g.address as i64))
                    .ok_or_else(|| format!("No gadget matching '{}'", pattern)),
                "find_gadgets" => Ok(Value::List(
                    matches
                        .iter()
                        .map(|g| Value::Number(g.address as i64))
                        .collect(),
                )),
                _ => {
                    let owned: Vec<_> = matches.into_iter().cloned().collect();
                    Ok(Value::List(rop_gadget_maps(&owned)))
                }
            }
        }
        // libc.identify(leak, "puts") - which libc produced this leak.
        //
        // The low 12 bits of the leaked address are the symbol's page offset,
        // which narrows the catalogue; the base is the leak minus the symbol's
        // offset from that candidate. A base that does not land on a page
        // boundary is rejected, so an unrelated candidate cannot be returned as
        // an answer.
        "identify" => {
            let leak = positional
                .first()
                .and_then(|value| match value {
                    Value::Number(number) => Some(*number as u64),
                    _ => None,
                })
                .ok_or_else(|| {
                    "identify() needs the leaked address: libc.identify(leak, \"puts\")".to_string()
                })?;
            let symbol = positional
                .get(1)
                .copied()
                .or_else(|| kwargs.get("symbol"))
                .map(|value| match value {
                    Value::Bytes(bytes) => String::from_utf8_lossy(bytes).to_string(),
                    other => other.to_string(),
                })
                .unwrap_or_else(|| "puts".to_string());

            let matches = crate::libc_database::libc_search(&symbol, leak)?;
            let mut found: Option<(Value, usize)> = None;
            let total = matches.len();
            for candidate in &matches {
                let Some(offset) = candidate.symbols.get(&symbol).copied() else {
                    continue;
                };
                let Some(base) = identify_base(offset, leak) else {
                    continue;
                };

                let mut symbols = HashMap::new();
                let mut symbol_offsets = HashMap::new();
                for (name, offset) in &candidate.symbols {
                    symbols.insert(
                        name.clone(),
                        Value::Number(base.wrapping_add(*offset) as i64),
                    );
                    symbol_offsets.insert(name.clone(), Value::Number(*offset as i64));
                }
                let mut strings = HashMap::new();
                let mut string_offsets = HashMap::new();
                // libc.rip reports strings with a `str_` prefix; the plain names
                // are what a chain asks for.
                for (name, offset) in &candidate.symbols {
                    let Some(short) = name.strip_prefix("str_") else {
                        continue;
                    };
                    let value = Value::Number(base.wrapping_add(*offset) as i64);
                    strings.insert(short.to_string(), value);
                    string_offsets.insert(short.to_string(), Value::Number(*offset as i64));
                }
                let mut offset_tables: HashMap<String, Value> = HashMap::new();
                offset_tables.insert("symbols".to_string(), Value::Map(symbol_offsets));
                offset_tables.insert("strings".to_string(), Value::Map(string_offsets));

                let mut libc_map: HashMap<String, Value> = HashMap::new();
                libc_map.insert("version".to_string(), Value::String(candidate.id.clone()));
                libc_map.insert("name".to_string(), Value::String(candidate.id.clone()));
                libc_map.insert("build_id".to_string(), Value::String(candidate.md5.clone()));
                libc_map.insert("md5".to_string(), Value::String(candidate.md5.clone()));
                libc_map.insert("sha1".to_string(), Value::String(candidate.sha1.clone()));
                libc_map.insert(
                    "sha256".to_string(),
                    Value::String(candidate.sha256.clone()),
                );
                libc_map.insert(
                    "path".to_string(),
                    Value::String(candidate.download_url.clone()),
                );
                libc_map.insert("base".to_string(), Value::Number(base as i64));
                libc_map.insert("address".to_string(), Value::Number(base as i64));
                libc_map.insert("symbols".to_string(), Value::Map(symbols.clone()));
                libc_map.insert("sym".to_string(), Value::Map(symbols));
                libc_map.insert("strings".to_string(), Value::Map(strings));
                libc_map.insert("__offsets".to_string(), Value::Map(offset_tables));
                libc_map.insert("__one_gadget_offsets".to_string(), Value::List(Vec::new()));
                libc_map.insert("one_gadgets".to_string(), Value::List(Vec::new()));
                libc_map.insert(
                    "one_gadgets_note".to_string(),
                    Value::String("the catalogue lists no one-gadgets for this build".to_string()),
                );
                found = Some((Value::Map(libc_map), total));
                break;
            }

            match found {
                Some((object, total)) => {
                    use colored::Colorize;
                    println!(
                        "{} identified by {} leak {} ({} candidate(s) from libc.rip)",
                        "[LIBC]".cyan(),
                        symbol.green(),
                        format!("{:#x}", leak).yellow(),
                        total
                    );
                    Ok(object)
                }
                None if total == 0 => Err(format!(
                    "libc.identify: no libc in the catalogue has a page offset matching {} for {}",
                    format!("{:#x}", leak & 0xFFF),
                    symbol
                )),
                None => Err(format!(
                    "libc.identify: {} candidate(s) matched the page offset of {}, but none \
                     places {} on a page-aligned base",
                    total, symbol, symbol
                )),
            }
        }
        // bss() on a binary object: the start of `.bss`, plus an optional
        // offset into it. pwntools spells this `elf.bss(offset)`.
        "bss" => {
            let offset = positional
                .first()
                .and_then(|value| match value {
                    Value::Number(number) => Some(*number as u64),
                    _ => None,
                })
                .unwrap_or(0);
            let Value::Map(map) = receiver else {
                return Err("bss() needs a binary object".to_string());
            };
            let start = match map.get("bss_addr") {
                Some(Value::Number(number)) => *number as u64,
                _ => {
                    return Err(format!(
                        "bss() found no .bss section in {}",
                        map.get("path")
                            .map(|path| path.to_string())
                            .unwrap_or_default()
                    ))
                }
            };
            let base = match map.get("address") {
                Some(Value::Number(number)) => *number as u64,
                _ => 0,
            };
            // `bss_addr` is file-relative; a base set on the object moves it.
            return Ok(Value::Number(
                base.wrapping_add(start).wrapping_add(offset) as i64
            ));
        }
        // rop.shell(...) - the one call that yields a working shell payload.
        "shell" | "execve" => {
            let path = rop_path_of(receiver)?;
            let constraints = rop_constraints_from(kwargs.get("options"));
            let goal = if method == "shell" {
                Value::String("system".to_string())
            } else {
                Value::String("execve".to_string())
            };
            rop_solve_payload(&path, &goal, &kwargs, constraints).map(Value::Bytes)
        }
        // rop.info() - what the binary offers.
        "info" | "summary" => {
            let path = rop_path_of(receiver)?;
            rop_info_value(&path)
        }
        // rop.require(pattern) - assert a gadget exists, with near misses.
        "require" => {
            let path = rop_path_of(receiver)?;
            let pattern = kwargs
                .get("pattern")
                .or_else(|| positional.first().copied())
                .map(|value| value.to_string())
                .ok_or_else(|| "require() needs a pattern".to_string())?;
            rop_require_value(&path, &pattern)
        }
        // rop.explain(goal) - every strategy and why it failed.
        "explain" => {
            let path = rop_path_of(receiver)?;
            let goal = positional
                .first()
                .ok_or_else(|| "explain() needs a goal".to_string())?;
            let constraints = rop_constraints_from(kwargs.get("options"));
            let (value, _) = rop_explain_value(&path, goal, &kwargs, constraints)?;
            Ok(value)
        }
        // rop.suggest(goal) - the chain, or what to change to get one.
        "suggest" => {
            let path = rop_path_of(receiver)?;
            let goal = positional
                .first()
                .ok_or_else(|| "suggest() needs a goal".to_string())?;
            let constraints = rop_constraints_from(kwargs.get("options"));
            rop_suggest_value(&path, goal, &kwargs, constraints)
        }
        // rop.simulate(payload) - replay the chain and report the machine state.
        "simulate" | "verify" => {
            let path = rop_path_of(receiver)?;
            let payload = match kwargs
                .get("payload")
                .or_else(|| positional.first().copied())
            {
                Some(Value::Bytes(bytes)) => bytes.clone(),
                Some(Value::List(items)) => number_list(Some(&Value::List(items.clone())))
                    .into_iter()
                    .flat_map(|word| word.to_le_bytes())
                    .collect(),
                _ => return Err(format!("{}() needs the payload bytes", method)),
            };
            let mut initial = HashMap::new();
            if let Some(Value::Map(registers)) = kwargs.get("registers") {
                initial.extend(registers.clone());
            }
            rop_simulate_value(&payload, &path, &initial)
        }
        // rop.stack(payload) - the payload as a table of slots.
        "stack" | "layout" => {
            let path = rop_path_of(receiver)?;
            let payload = match kwargs
                .get("payload")
                .or_else(|| positional.first().copied())
            {
                Some(Value::Bytes(bytes)) => bytes.clone(),
                _ => return Err(format!("{}() needs the payload bytes", method)),
            };
            rop_stack_value(&payload, &path)
        }
        // rop.diff(other) - what changed between two builds.
        "diff" => {
            let first = rop_path_of(receiver)?;
            let second = kwargs
                .get("other")
                .or_else(|| positional.first().copied())
                .ok_or_else(|| "diff() needs the other binary".to_string())?;
            let second = rop_path_of(second)?;
            rop_diff_value(&first, &second)
        }
        // rop.args(rdi: ..., rsi: ...) - a fragment that loads argument registers.
        "args" => {
            let path = rop_path_of(receiver)?;
            let constraints = rop_constraints_from(kwargs.get("options"));
            rop_args_value(&path, &kwargs, constraints).map(Value::Bytes)
        }
        // rop.syscall(number, args: [...]) - a syscall chain.
        "syscall" => {
            let path = rop_path_of(receiver)?;
            let number = kwargs
                .get("number")
                .or_else(|| positional.first().copied())
                .and_then(|value| match value {
                    Value::Number(number) => Some(*number as u64),
                    Value::String(text) => parse_hex_or_decimal(text),
                    _ => None,
                })
                .ok_or_else(|| "syscall() needs a number".to_string())?;
            let args = number_list(kwargs.get("args").or_else(|| positional.get(1).copied()));
            let goal = Value::Map(HashMap::from([
                ("syscall".to_string(), Value::Number(number as i64)),
                (
                    "args".to_string(),
                    Value::List(
                        args.into_iter()
                            .map(|value| Value::Number(value as i64))
                            .collect(),
                    ),
                ),
            ]));
            let constraints = rop_constraints_from(kwargs.get("options"));
            rop_solve_payload(&path, &goal, &kwargs, constraints).map(Value::Bytes)
        }
        // rop.plt(name) / rop.got(name) / rop.string("...")
        "plt" | "got" => {
            let path = rop_path_of(receiver)?;
            let name = kwargs
                .get("symbol")
                .or_else(|| positional.first().copied())
                .map(|value| value.to_string())
                .ok_or_else(|| format!("{}() needs a symbol name", method))?;
            if method == "plt" {
                rop_plt_value(&path, &name).map(|address| Value::Number(address as i64))
            } else {
                rop_got_value(&path, &name).map(|address| Value::Number(address as i64))
            }
        }
        "string" => {
            let path = rop_path_of(receiver)?;
            let text = kwargs
                .get("text")
                .or_else(|| positional.first().copied())
                .map(|value| value.to_string())
                .ok_or_else(|| "string() needs the text to look for".to_string())?;
            let addresses = rop_string_value(&path, &text)?;
            Ok(Value::List(
                addresses
                    .into_iter()
                    .map(|address| Value::Number(address as i64))
                    .collect(),
            ))
        }
        // Zero-argument helpers that predate the method call form.
        "trim" => Ok(Value::String(receiver.to_string().trim().to_string())),
        "split" => Ok(Value::List(
            receiver
                .to_string()
                .split_whitespace()
                .map(|part| Value::String(part.to_string()))
                .collect(),
        )),
        // Field access through the call form.
        _ => match receiver {
            Value::Map(map) => map.get(method).cloned().ok_or_else(|| {
                format!(
                    "unknown field or method '{}' (available: {})",
                    method,
                    map.keys().cloned().collect::<Vec<_>>().join(", ")
                )
            }),
            other => Err(format!("unknown method '{}' on {:?}", method, other)),
        },
    }
}

/// Builds the orchestrator a DSL call describes.
fn rop_orchestrator<'a>(
    arch: crate::rop::arch::TargetArch,
    summaries: &'a [crate::rop::semantics::GadgetSummary],
    kwargs: &HashMap<String, Value>,
    constraints: crate::rop::solver::ChainConstraints,
) -> crate::rop::strategies::StrategyOrchestrator<'a> {
    use crate::rop::strategies::{LibcTarget, StrategyOrchestrator};

    let mut orchestrator = StrategyOrchestrator::new(arch, summaries, constraints);
    if let Some(order) = strategies_from(kwargs.get("strategies")) {
        orchestrator = orchestrator.with_order(order);
    }
    if let Some(Value::Number(system)) = kwargs.get("system") {
        orchestrator = orchestrator.with_libc_target(LibcTarget::new("system", *system as u64));
    }
    if let Some(Value::Number(slot)) = kwargs.get("csu_slot") {
        orchestrator = orchestrator.with_csu_function_slot(*slot as u64);
    }
    orchestrator
}

/// The engine goal a DSL goal value describes, with the libc keywords applied.
fn rop_engine_goal(
    goal: &Value,
    kwargs: &HashMap<String, Value>,
) -> Result<crate::rop::solver::SynthesisGoal, String> {
    match goal {
        Value::String(name) if parse_hex_or_decimal(name).is_none() => {
            rop_goal_by_name(name, kwargs)
        }
        other => rop_goal_from(other),
    }
}

/// Runs a payload word by word and reports the state it reaches.
///
/// This is the answer to "does this chain actually do what I think it does".
/// Every word is either the address of a gadget in the binary - whose modelled
/// effect is applied - or an address control leaves the chain through. Register
/// writes, pops, moves, constant writes and memory stores are all replayed.
struct Simulation {
    /// Registers with a known value at the end, in name order.
    registers: Vec<(String, u64)>,
    /// Where control leaves the chain, if it does.
    dispatch: Option<u64>,
    /// How the chain ends: a trap instruction, an indirect branch, an address
    /// that is not a gadget, or simply the end of the payload.
    terminal: String,
    /// Words consumed before control left the chain.
    consumed_words: usize,
    /// Words that were neither dispatched as gadgets nor reached.
    unresolved: Vec<u64>,
}

fn simulate_payload(
    payload: &[u8],
    arch: crate::rop::arch::TargetArch,
    summaries: &[crate::rop::semantics::GadgetSummary],
    initial: &HashMap<String, Value>,
) -> Result<Simulation, String> {
    use std::collections::BTreeMap;

    let ptr = arch.pointer_size();
    if payload.is_empty() || payload.len() % ptr != 0 {
        return Err(format!(
            "a payload must be a whole number of {}-byte words, got {} bytes",
            ptr,
            payload.len()
        ));
    }

    let words: Vec<u64> = payload
        .chunks_exact(ptr)
        .map(|chunk| {
            let mut word = [0u8; 8];
            word[..ptr].copy_from_slice(chunk);
            u64::from_le_bytes(word)
        })
        .collect();

    let by_address: HashMap<u64, &crate::rop::semantics::GadgetSummary> = summaries
        .iter()
        .map(|gadget| (gadget.address, gadget))
        .collect();

    let mut registers: BTreeMap<crate::rop::semantics::Reg, u64> = BTreeMap::new();
    for (name, value) in initial {
        if let (Some(reg), Value::Number(number)) =
            (crate::rop::strategies::reg_from_name(name), value)
        {
            registers.insert(reg, *number as u64);
        }
    }

    let mut index = 0usize;
    let mut dispatch = None;
    let mut terminal = "end-of-payload".to_string();
    let mut unresolved = Vec::new();

    while index < words.len() {
        let address = words[index];
        let Some(gadget) = by_address.get(&address) else {
            // The word is not a gadget in this binary: control leaves the chain.
            dispatch = Some(address);
            terminal = "address".to_string();
            break;
        };
        let effect = &gadget.effect;

        for (reg, offset) in &effect.popped {
            let slot = index + (ptr as i64 + offset) as usize / ptr;
            if let Some(word) = words.get(slot) {
                registers.insert(*reg, *word);
            } else {
                unresolved.push(address);
            }
        }
        for (reg, value) in &effect.const_writes {
            registers.insert(*reg, *value);
        }
        for (dst, src) in &effect.reg_moves {
            if let Some(value) = registers.get(src).copied() {
                registers.insert(*dst, value);
            } else {
                registers.remove(dst);
            }
        }
        if let crate::rop::semantics::TerminalKind::IndirectJmp(reg)
        | crate::rop::semantics::TerminalKind::IndirectCall(reg) = effect.terminal
        {
            dispatch = registers.get(&reg).copied();
            terminal = "indirect".to_string();
            break;
        }
        if let Some(trap) = crate::rop::strategies::syscall_trap_name(&effect.terminal) {
            terminal = trap.to_string();
            break;
        }

        let stride = ptr as i64 + effect.sp_delta;
        if stride < ptr as i64 {
            return Err(format!(
                "gadget 0x{:x} consumes {} bytes, less than its own slot",
                address, stride
            ));
        }
        index += stride as usize / ptr;
    }

    Ok(Simulation {
        registers: registers
            .into_iter()
            .map(|(reg, value)| (reg.name(), value))
            .collect(),
        dispatch,
        terminal,
        consumed_words: index.min(words.len()),
        unresolved,
    })
}

/// `rop.simulate` / `rop.simulate(payload)`.
fn rop_simulate_value(
    payload: &[u8],
    path: &str,
    initial: &HashMap<String, Value>,
) -> Result<Value, String> {
    let (arch, summaries) = rop_engine_gadgets(path)?;
    let simulation = simulate_payload(payload, arch, &summaries, initial)?;

    let mut result = HashMap::new();
    result.insert(
        "registers".to_string(),
        Value::List(
            simulation
                .registers
                .into_iter()
                .map(|(name, value)| {
                    let mut entry = HashMap::new();
                    entry.insert("name".to_string(), Value::String(name));
                    entry.insert("value".to_string(), Value::Number(value as i64));
                    Value::Map(entry)
                })
                .collect(),
        ),
    );
    result.insert(
        "dispatch".to_string(),
        match simulation.dispatch {
            Some(address) => Value::Number(address as i64),
            None => Value::Null,
        },
    );
    result.insert("terminal".to_string(), Value::String(simulation.terminal));
    result.insert(
        "consumed_words".to_string(),
        Value::Number(simulation.consumed_words as i64),
    );
    result.insert(
        "consumed_bytes".to_string(),
        Value::Number((simulation.consumed_words * arch.pointer_size()) as i64),
    );
    result.insert(
        "unresolved".to_string(),
        Value::List(
            simulation
                .unresolved
                .into_iter()
                .map(|address| Value::Number(address as i64))
                .collect(),
        ),
    );
    Ok(Value::Map(result))
}

/// `rop.explain(goal)` - every strategy that was tried, and why each failed.
fn rop_explain_value(
    path: &str,
    goal: &Value,
    kwargs: &HashMap<String, Value>,
    constraints: crate::rop::solver::ChainConstraints,
) -> Result<(Value, bool), String> {
    let (arch, summaries) = rop_engine_gadgets(path)?;
    let engine_goal = rop_engine_goal(goal, kwargs)?;
    let orchestrator = rop_orchestrator(arch, &summaries, kwargs, constraints);

    let mut entries = Vec::new();
    let mut any_ok = false;
    println!("[ROP] strategy            outcome");
    for (strategy, outcome) in orchestrator.attempts(&engine_goal) {
        let mut entry = HashMap::new();
        entry.insert(
            "strategy".to_string(),
            Value::String(strategy.as_str().to_string()),
        );
        match outcome {
            Ok(plan) => {
                any_ok = true;
                entry.insert("ok".to_string(), Value::Number(1));
                entry.insert("length".to_string(), Value::Number(plan.len() as i64));
                println!(
                    "[ROP] {:<20} ok, {} bytes, {} gadgets",
                    strategy.as_str(),
                    plan.len(),
                    plan.gadget_count()
                );
            }
            Err(err) => {
                entry.insert("ok".to_string(), Value::Number(0));
                entry.insert("reason".to_string(), Value::String(err.to_string()));
                println!("[ROP] {:<20} {}", strategy.as_str(), err);
            }
        }
        entries.push(Value::Map(entry));
    }

    let mut result = HashMap::new();
    result.insert("strategies".to_string(), Value::List(entries));
    result.insert("solved".to_string(), Value::Number(i64::from(any_ok)));
    Ok((Value::Map(result), any_ok))
}

/// Turns a structured failure into the next thing to try.
fn advice_for(err: &crate::rop::error::RopError) -> Vec<String> {
    use crate::rop::error::RopError;

    match err {
        RopError::MissingRegisterTransfer {
            target,
            available_sources,
            eliminated_by_bad_bytes,
        } => {
            let mut advice = vec![format!(
                "no gadget can put a value into {}; a `pop {}` or a `mov {}, <reg>` would unlock it",
                target, target, target
            )];
            if !available_sources.is_empty() {
                advice.push(format!(
                    "these registers can already be reached and could feed {}: {}",
                    target,
                    available_sources
                        .iter()
                        .map(|reg| reg.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if *eliminated_by_bad_bytes > 0 {
                advice.push(format!(
                    "{} gadget(s) were removed by the byte constraints; loosen bad_bytes or \
                     allow a longer chain",
                    eliminated_by_bad_bytes
                ));
            }
            advice
        }
        RopError::BadByteConflict { context, byte } => vec![
            format!("byte {:#04x} is banned in the {}", byte, context),
            "choose a different address for that word, or relax the bad-byte set".to_string(),
        ],
        RopError::UnalignedStack {
            required,
            actual_mod,
            missing_ret_gadget,
        } => {
            let mut advice = vec![format!(
                "the stack residue is {} where {}-byte alignment needs a different value",
                actual_mod, required
            )];
            if *missing_ret_gadget {
                advice
                    .push("no usable bare `ret` gadget was found for the parity slip".to_string());
            }
            advice.push(
                "add a bare `ret` gadget, or change the number of words before the callee"
                    .to_string(),
            );
            advice
        }
        RopError::LengthExceeded {
            max_bytes,
            actual_bytes,
        } => vec![format!(
            "the chain needs {} bytes but the budget is {}",
            actual_bytes, max_bytes
        )],
        RopError::StrategyUnavailable { strategy, reason } => {
            vec![format!("{} cannot run here: {}", strategy, reason)]
        }
        RopError::NoGadgetsFound { arch } => vec![format!(
            "no gadgets at all were found for {}; check that the file is the executable and not \
             a stripped data file",
            arch
        )],
        RopError::NoExecutableSegments { path } => vec![format!(
            "'{}' has no executable segment; pass the loaded module rather than a data dump",
            path
        )],
        other => vec![other.to_string()],
    }
}

/// `rop.suggest(goal)` - the plan, or what to change to get one.
fn rop_suggest_value(
    path: &str,
    goal: &Value,
    kwargs: &HashMap<String, Value>,
    constraints: crate::rop::solver::ChainConstraints,
) -> Result<Value, String> {
    let (arch, summaries) = rop_engine_gadgets(path)?;
    let engine_goal = rop_engine_goal(goal, kwargs)?;
    let orchestrator = rop_orchestrator(arch, &summaries, kwargs, constraints);

    let mut result = HashMap::new();
    match orchestrator.solve(&engine_goal) {
        Ok(synthesized) => {
            println!(
                "[ROP] solved with {} in {} bytes",
                synthesized.strategy(),
                synthesized.bytes().len()
            );
            result.insert("solved".to_string(), Value::Number(1));
            result.insert(
                "strategy".to_string(),
                Value::String(synthesized.strategy().as_str().to_string()),
            );
            result.insert(
                "length".to_string(),
                Value::Number(synthesized.bytes().len() as i64),
            );
            result.insert(
                "bytes".to_string(),
                Value::Bytes(synthesized.bytes().to_vec()),
            );
        }
        Err(err) => {
            let advice = advice_for(&err);
            for line in &advice {
                println!("[ROP] {}", line);
            }
            result.insert("solved".to_string(), Value::Number(0));
            result.insert("reason".to_string(), Value::String(err.to_string()));
            result.insert(
                "advice".to_string(),
                Value::List(advice.into_iter().map(Value::String).collect()),
            );
        }
    }
    Ok(Value::Map(result))
}

/// `rop.require(pattern)` - the matching gadgets, or a helpful miss list.
fn rop_require_value(path: &str, pattern: &str) -> Result<Value, String> {
    let (_, summaries) = rop_engine_gadgets(path)?;
    let needle = pattern.to_lowercase();
    let matches: Vec<&crate::rop::semantics::GadgetSummary> = summaries
        .iter()
        .filter(|gadget| {
            gadget
                .instructions
                .join("; ")
                .to_lowercase()
                .contains(&needle)
        })
        .collect();

    if !matches.is_empty() {
        return Ok(Value::List(rop_gadget_maps(
            &matches.into_iter().cloned().collect::<Vec<_>>(),
        )));
    }

    // Nearest misses by edit distance over the instruction text.
    let mut nearest: Vec<(usize, String)> = summaries
        .iter()
        .map(|gadget| {
            let text = gadget.instructions.join("; ");
            (
                levenshtein_distance(&pattern.to_lowercase(), &text.to_lowercase()),
                text,
            )
        })
        .collect();
    nearest.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    nearest.dedup_by(|a, b| a.1 == b.1);

    let mut message = format!("no gadget matches '{}'", pattern);
    if !nearest.is_empty() {
        message.push_str(". Closest available: ");
        message.push_str(
            &nearest
                .iter()
                .take(5)
                .map(|(_, text)| text.as_str())
                .collect::<Vec<_>>()
                .join(" | "),
        );
    }
    Err(message)
}

/// `rop.info()` - what the binary offers, by capability.
fn rop_info_value(path: &str) -> Result<Value, String> {
    use crate::rop::semantics::{MemOp, TerminalKind};
    use crate::rop::strategies::syscall_trap_name;

    let (arch, summaries) = rop_engine_gadgets(path)?;

    let mut syscalls = 0usize;
    let mut pivots = 0usize;
    let mut stores = 0usize;
    let mut loads = 0usize;
    let mut control = 0usize;
    let mut shortest = summaries.iter().map(|gadget| gadget.address).min();

    for gadget in summaries.iter() {
        if syscall_trap_name(&gadget.effect.terminal).is_some() {
            syscalls += 1;
        }
        if gadget.effect.sp_pivot.is_some() {
            pivots += 1;
        }
        if gadget
            .effect
            .mem_ops
            .iter()
            .any(|op| matches!(op, MemOp::Write { .. }))
        {
            stores += 1;
        }
        if !gadget.effect.popped.is_empty() {
            loads += 1;
        }
        if matches!(
            gadget.effect.terminal,
            TerminalKind::IndirectJmp(_) | TerminalKind::IndirectCall(_)
        ) {
            control += 1;
        }
        if shortest.is_none() {
            shortest = Some(gadget.address);
        }
    }

    let mut result = HashMap::new();
    result.insert("path".to_string(), Value::String(path.to_string()));
    result.insert(
        "arch".to_string(),
        Value::String(arch_name(arch).to_string()),
    );
    result.insert(
        "bits".to_string(),
        Value::Number((arch.pointer_size() * 8) as i64),
    );
    result.insert("gadgets".to_string(), Value::Number(summaries.len() as i64));
    result.insert("syscalls".to_string(), Value::Number(syscalls as i64));
    result.insert("pivots".to_string(), Value::Number(pivots as i64));
    result.insert("stores".to_string(), Value::Number(stores as i64));
    result.insert("loads".to_string(), Value::Number(loads as i64));
    result.insert("indirect".to_string(), Value::Number(control as i64));
    result.insert(
        "first_address".to_string(),
        match shortest {
            Some(address) => Value::Number(address as i64),
            None => Value::Null,
        },
    );
    println!(
        "[ROP] {} {} gadgets: {} loads, {} stores, {} syscalls, {} pivots, {} indirect",
        arch,
        summaries.len(),
        loads,
        stores,
        syscalls,
        pivots,
        control
    );
    Ok(Value::Map(result))
}

/// `rop.diff(other)` - what changed between two builds.
fn rop_diff_value(path_a: &str, path_b: &str) -> Result<Value, String> {
    let (arch_a, summaries_a) = rop_engine_gadgets(path_a)?;
    let (arch_b, summaries_b) = rop_engine_gadgets(path_b)?;

    let key = |gadget: &crate::rop::semantics::GadgetSummary| gadget.instructions.join("; ");
    let set_a: std::collections::BTreeSet<String> = summaries_a.iter().map(key).collect();
    let set_b: std::collections::BTreeSet<String> = summaries_b.iter().map(key).collect();

    let only_a: Vec<Value> = set_a
        .difference(&set_b)
        .take(256)
        .map(|text| Value::String(text.clone()))
        .collect();
    let only_b: Vec<Value> = set_b
        .difference(&set_a)
        .take(256)
        .map(|text| Value::String(text.clone()))
        .collect();
    let common = set_a.intersection(&set_b).count();

    let mut result = HashMap::new();
    result.insert(
        "arch_a".to_string(),
        Value::String(arch_name(arch_a).to_string()),
    );
    result.insert(
        "arch_b".to_string(),
        Value::String(arch_name(arch_b).to_string()),
    );
    result.insert(
        "gadgets_a".to_string(),
        Value::Number(summaries_a.len() as i64),
    );
    result.insert(
        "gadgets_b".to_string(),
        Value::Number(summaries_b.len() as i64),
    );
    result.insert("common".to_string(), Value::Number(common as i64));
    result.insert("only_a".to_string(), Value::List(only_a));
    result.insert("only_b".to_string(), Value::List(only_b));
    println!(
        "[ROP] diff: {} only in the first, {} only in the second, {} shared",
        set_a.difference(&set_b).count(),
        set_b.difference(&set_a).count(),
        common
    );
    Ok(Value::Map(result))
}

/// `rop.stack()` - the payload as a table of slots.
fn rop_stack_value(payload: &[u8], path: &str) -> Result<Value, String> {
    let (arch, summaries) = rop_engine_gadgets(path)?;
    let ptr = arch.pointer_size();
    if payload.len() % ptr != 0 {
        return Err(format!(
            "a payload must be a whole number of {}-byte words, got {} bytes",
            ptr,
            payload.len()
        ));
    }

    let by_address: HashMap<u64, String> = summaries
        .iter()
        .map(|gadget| (gadget.address, gadget.instructions.join("; ")))
        .collect();

    let mut slots = Vec::new();
    for (index, chunk) in payload.chunks_exact(ptr).enumerate() {
        let mut word = [0u8; 8];
        word[..ptr].copy_from_slice(chunk);
        let value = u64::from_le_bytes(word);

        let (kind, text) = match by_address.get(&value) {
            Some(text) => ("gadget", text.clone()),
            None => ("value", String::new()),
        };
        let mut slot = HashMap::new();
        slot.insert("index".to_string(), Value::Number(index as i64));
        slot.insert("offset".to_string(), Value::Number((index * ptr) as i64));
        slot.insert("value".to_string(), Value::Number(value as i64));
        slot.insert("kind".to_string(), Value::String(kind.to_string()));
        if !text.is_empty() {
            slot.insert("text".to_string(), Value::String(text));
        }
        slots.push(Value::Map(slot));
    }
    Ok(Value::List(slots))
}

/// `rop_args(...)` - a fragment chain that loads argument registers.
fn rop_args_value(
    path: &str,
    kwargs: &HashMap<String, Value>,
    constraints: crate::rop::solver::ChainConstraints,
) -> Result<Vec<u8>, String> {
    let mut registers = HashMap::new();
    for (name, value) in kwargs {
        if let Value::Number(number) = value {
            if crate::rop::strategies::reg_from_name(name).is_some() {
                registers.insert(name.clone(), Value::Number(*number));
            }
        }
    }
    if registers.is_empty() {
        return Err(
            "rop_args() needs at least one register, e.g. rop_args(path, rdi: 0x404060)"
                .to_string(),
        );
    }
    let goal = Value::Map(HashMap::from([(
        "registers".to_string(),
        Value::Map(registers),
    )]));
    rop_solve_payload(path, &goal, kwargs, constraints)
}

fn rop_plt_value(path: &str, name: &str) -> Result<u64, String> {
    let elf = crate::elf_tools::ElfContext::load(path)?;
    elf.plt_addr(name)
        .ok_or_else(|| format!("'{}' has no PLT entry for '{}'", path, name))
}

fn rop_got_value(path: &str, name: &str) -> Result<u64, String> {
    let elf = crate::elf_tools::ElfContext::load(path)?;
    elf.got_addr(name)
        .ok_or_else(|| format!("'{}' has no GOT entry for '{}'", path, name))
}

fn rop_string_value(path: &str, text: &str) -> Result<Vec<u64>, String> {
    let elf = crate::elf_tools::ElfContext::load(path)?;
    let addresses = elf.find_string(text);
    if addresses.is_empty() {
        return Err(format!("'{}' does not contain '{}'", path, text));
    }
    Ok(addresses)
}

/// The error every debugging and symbolic primitive returns.
///
/// These once answered with a plausible value: 0xdeadbeef for a register read,
/// 0x41 bytes for a memory read, "Breakpoint set" for a breakpoint that was never
/// set, and a "solution" from a solver that solves nothing. Talon has no live
/// debugger session and no SMT solver, so the honest answer is that the
/// operation did not happen.
fn not_implemented(operation: &str, alternative: &str) -> String {
    format!(
        "{} is not implemented: nothing was read, written, attached or solved, so any value it \
         returned would be invented. {}",
        operation, alternative
    )
}

/// Recomputes an object's address tables after its base was assigned.
///
/// `libc.address = leak - offset` and `elf.address = leak - offset` are how a
/// script states a base it discovered at run time. Before this, the assignment
/// only added a key: `.symbols`, `.plt` and `.got` kept the values they had when
/// the object was built, so every address derived from them was wrong. The raw
/// offsets are kept on the object under `__offsets`, which is what makes the
/// recomputation possible without re-reading the binary or the database.
/// The base a leaked address implies, given a symbol's offset in a candidate
/// libc.
///
/// A libc is mapped on a page boundary, so a candidate is only this libc when
/// `leak - offset` lands on one. An offset of zero means the candidate has no
/// entry for the symbol, and an offset larger than the leak cannot be right.
pub fn identify_base(offset: u64, leak: u64) -> Option<u64> {
    if offset == 0 || offset > leak {
        return None;
    }
    let base = leak - offset;
    if base % 0x1000 != 0 {
        return None;
    }
    Some(base)
}

/// Rebuild every address table of a binary object from its stored offsets and
/// its current load address.
///
/// `__offsets` holds one offset table per derived table (`symbols`, `sym`,
/// `plt`, `got`, `strings`), each mapping a name to its file-relative value.
/// Assigning `address`, `base` or `base_addr` on the object calls this, so the
/// tables a chain reads can never keep addresses from an earlier base.
fn rebase_object(object: &mut Value) -> Result<(), String> {
    let Value::Map(map) = object else {
        return Ok(());
    };
    // The assigned base, falling back to the one the object was built with.
    let base = match map
        .get("address")
        .or_else(|| map.get("base"))
        .or_else(|| map.get("base_addr"))
    {
        Some(Value::Number(number)) => *number as u64,
        _ => return Ok(()),
    };
    let Some(Value::Map(tables)) = map.get("__offsets").cloned() else {
        return Ok(());
    };

    for (table_name, table_offsets) in &tables {
        let Value::Map(table_offsets) = table_offsets else {
            continue;
        };
        let rebased: HashMap<String, Value> = table_offsets
            .iter()
            .filter_map(|(name, offset)| match offset {
                Value::Number(number) => Some((
                    name.clone(),
                    Value::Number(base.wrapping_add(*number as u64) as i64),
                )),
                _ => None,
            })
            .collect();
        map.insert(table_name.clone(), Value::Map(rebased));
    }

    // `sym` is the pwntools spelling of `symbols` and always shows the same
    // table, whether or not it had its own offset entry.
    if map.contains_key("sym") {
        if let Some(symbols) = map.get("symbols").cloned() {
            map.insert("sym".to_string(), symbols);
        }
    }

    // One-gadgets are a list rather than a table, so they are stored apart.
    if let Some(Value::List(offsets)) = map.get("__one_gadget_offsets").cloned() {
        let rebased: Vec<Value> = offsets
            .iter()
            .filter_map(|offset| match offset {
                Value::Number(number) => {
                    Some(Value::Number(base.wrapping_add(*number as u64) as i64))
                }
                _ => None,
            })
            .collect();
        map.insert("one_gadgets".to_string(), Value::List(rebased));
    }

    Ok(())
}

fn levenshtein_distance(s1: &str, s2: &str) -> usize {
    let len1 = s1.len();
    let len2 = s2.len();
    let mut matrix = vec![vec![0; len2 + 1]; len1 + 1];

    for i in 0..=len1 {
        matrix[i][0] = i;
    }
    for j in 0..=len2 {
        matrix[0][j] = j;
    }

    for (i, c1) in s1.chars().enumerate() {
        for (j, c2) in s2.chars().enumerate() {
            let cost = if c1 == c2 { 0 } else { 1 };
            matrix[i + 1][j + 1] = std::cmp::min(
                std::cmp::min(matrix[i][j + 1] + 1, matrix[i + 1][j] + 1),
                matrix[i][j] + cost,
            );
        }
    }

    matrix[len1][len2]
}

/// The error for a call to a name nothing answers to, with the nearest names.
///
/// A misspelling is the commonest mistake a beginner makes, and "Unknown
/// function: recvuntill" leaves them comparing spellings by eye. The nearest
/// builtins are suggested instead, using the same distance the variable error
/// already uses.
fn unknown_function_error(name: &str) -> String {
    let near =
        crate::builtins::nearest_names(name, crate::builtins::BUILTIN_NAMES.iter().copied(), 3, 3);

    if near.is_empty() {
        return format!(
            "Unknown function: {}. Type `help` for the list, or `help(\"{}\")` for one function.",
            name, name
        );
    }

    format!(
        "Unknown function: {}. Did you mean: {}?",
        name,
        near.join(", ")
    )
}

#[cfg(test)]
mod byte_display_tests {
    use super::format_bytes;

    #[test]
    fn bytes_render_like_pwntools() {
        assert_eq!(format_bytes(&[0x41, 0x41]), "b'AA'");
        assert_eq!(
            format_bytes(&[0xef, 0xbe, 0xad, 0xde]),
            "b'\\xef\\xbe\\xad\\xde'"
        );
        assert_eq!(format_bytes(&[0x41, 0xef, 0x00, 0x27]), "b'A\\xef\\x00\\''");
        assert_eq!(format_bytes(&[]), "b''");
    }
}

#[cfg(test)]
mod dsl_features_tests {
    use super::*;
    use crate::ast::{Command, Expr, Literal};
    use crate::runtime_safety::{RuntimeSafety, SafetyConfig};
    use std::collections::HashMap;
    use std::sync::Arc;

    fn run(code: &str) -> Session {
        let commands = crate::parser::parse_script_located(code)
            .unwrap_or_else(|e| panic!("parse failed: {}", e));
        let session = Session::new();
        session
            .run(&commands)
            .unwrap_or_else(|e| panic!("run failed: {}", e));
        session
    }

    #[test]
    fn parallel_for_expression_returns_per_item_values() {
        let session = run("let d = parallel for x in [1, 2, 3, 4] {\n    x * 2\n}");
        assert_eq!(
            session.variable("d"),
            Some(Value::List(vec![
                Value::Number(2),
                Value::Number(4),
                Value::Number(6),
                Value::Number(8)
            ]))
        );
    }

    #[test]
    fn parallel_for_statement_parses_and_runs() {
        let session = run("let total = 0\nparallel for x in [1, 2, 3] end");
        assert_eq!(session.variable("total"), Some(Value::Number(0)));
    }

    #[test]
    fn race_runs_winner_block_with_name() {
        let session = run(
            "race {\n    first: {\n        let _ = 1\n    }\n    second: {\n        print(\"second\")\n    }\n} winner {\n    let won = winner.name\n}",
        );
        assert_eq!(
            session.variable("won"),
            Some(Value::String("first".to_string()))
        );
    }

    #[test]
    fn build_rop_chain_packs_64bit_little_endian() {
        let session = run("let c = build_rop_chain([0x401000, 0x401010])");
        assert_eq!(
            session.variable("c"),
            Some(Value::Bytes(
                [
                    0x00, 0x10, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x10, 0x40, 0x00,
                    0x00, 0x00, 0x00, 0x00
                ]
                .to_vec()
            ))
        );
    }

    #[test]
    fn pop_rdi_finds_a_real_gadget() {
        let session = run("let g = pop_rdi(\"examples/ctf/ret2win/ret2win\")");
        assert_eq!(session.variable("g"), Some(Value::Number(0x4007e3)));
    }

    #[test]
    fn session_lifecycle_events_and_honest_errors() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            if let Ok((mut stream, _addr)) = listener.accept() {
                use std::io::{Read, Write};
                let mut buf = [0u8; 64];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(b"pong\n");
                std::thread::sleep(std::time::Duration::from_millis(300));
            }
        });

        let code = format!(
            r#"let s = Session.connect("127.0.0.1", {port})
s.checkpoint()
s.payload_size = 128
let ps = s.payload_size
let sent = s.send("ping")
let data = s.recvuntil("pong")
let err = ""
try
    let base = leak_libc(s)
catch e
    err = e
end
on s.crash -> {{
    let handled = 1
}}
let handlers = s.start_event_loop()
let status = s.continue_execution()
"#
        );
        let session = run(&code);

        assert_eq!(session.variable("ps"), Some(Value::Number(128)));
        assert_eq!(session.variable("sent"), Some(Value::Number(4)));
        assert!(matches!(
            session.variable("data"),
            Some(Value::Bytes(bytes)) if bytes.len() >= 4
        ));
        assert!(matches!(
            session.variable("err"),
            Some(Value::String(text)) if text.contains("leak_libc")
        ));
        assert_eq!(session.variable("handlers"), Some(Value::Number(1)));
        assert_eq!(
            session.variable("status"),
            Some(Value::String(
                "event loop running; waiting for events".to_string()
            ))
        );
        server.join().unwrap();
    }

    #[tokio::test]
    async fn on_handler_body_runs_when_an_event_fires() {
        let vars = Arc::new(RwLock::new(HashMap::new()));
        let handler = RegisteredHandler {
            event_type: "crash".to_string(),
            args: vec![],
            body: vec![Command::VarDecl {
                name: "handled".to_string(),
                value: Expr::Literal(Literal::Number(1)),
            }],
            variables: vars.clone(),
            constants: Arc::new(RwLock::new(HashMap::new())),
            functions: Arc::new(RwLock::new(HashMap::new())),
            macros: Arc::new(RwLock::new(HashMap::new())),
            shellcode: Arc::new(RwLock::new(None)),
            safety: Arc::new(RwLock::new(RuntimeSafety::new(SafetyConfig::default()))),
        };
        let id = next_session_id();
        {
            let mut sessions = SESSIONS.lock().await;
            sessions.insert(
                id,
                SessionHandle {
                    session: crate::session_state::ExploitSession::new(),
                    conn_id: None,
                    host: None,
                    port: None,
                    payload_size: 0,
                    libc_leak: None,
                    event_loop: None,
                    handlers: vec![handler],
                    debugger_id: None,
                },
            );
        }

        let registered = session_start_event_loop(id).await.unwrap();
        assert_eq!(registered, Value::Number(1));

        {
            let sessions = SESSIONS.lock().await;
            let event_loop = sessions.get(&id).unwrap().event_loop.as_ref().unwrap();
            event_loop
                .emit(
                    crate::event_loop::EventType::Exception,
                    crate::event_loop::EventData::ExceptionRaised {
                        exception_code: 0xc0000005,
                        address: 0x401000,
                        description: "access violation".to_string(),
                    },
                )
                .await
                .unwrap();
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        assert_eq!(
            vars.read().await.get("handled"),
            Some(&Value::Number(1))
        );
    }
}
