//! Easy SSH: a pwntools-style SSH client for remote wargames and CTFs.
//!
//! The goal is the same ergonomics as `ssh(host, user, password)` plus
//! `conn.exec(...)`: one line to connect, one line to run a command. Password
//! authentication is the common case for platforms like OverTheWire.
//!
//! The interpreter runs scripts inside a tokio runtime, so the SSH runtime is
//! kept on a dedicated thread and every operation is marshalled to it over a
//! channel. That avoids "Cannot start a runtime from within a runtime".

use std::sync::mpsc;
use std::sync::Arc;

use russh::client::{self, Handle};
use russh::keys::PublicKeyOrCertificate;
use russh::{ChannelMsg, Disconnect};
use tokio::runtime::Runtime;

/// A connected, authenticated SSH session. Cheap to clone.
pub struct SshSession {
    tx: mpsc::Sender<Command>,
    _thread: Option<std::thread::JoinHandle<()>>,
}

impl Clone for SshSession {
    fn clone(&self) -> Self {
        SshSession {
            tx: self.tx.clone(),
            _thread: None,
        }
    }
}

enum Command {
    Exec {
        command: String,
        reply: mpsc::Sender<Result<(u32, String, String), String>>,
    },
    Upload {
        local: String,
        remote: String,
        reply: mpsc::Sender<Result<(), String>>,
    },
    Download {
        remote: String,
        local: String,
        reply: mpsc::Sender<Result<(), String>>,
    },
    Shell {
        command: String,
        reply: mpsc::Sender<Result<(u32, String), String>>,
    },
    Interact {
        interactions: Vec<(String, String)>,
        timeout_ms: u64,
        reply: mpsc::Sender<Result<String, String>>,
    },
    Close {
        reply: mpsc::Sender<Result<(), String>>,
    },
}

struct Client;

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // Trust-on-first-use. Host-key pinning can be layered on later.
        Ok(true)
    }
}

async fn run_exec(
    handle: &Handle<Client>,
    command: &str,
) -> Result<(u32, String, String), String> {
    let mut channel = handle
        .channel_open_session()
        .await
        .map_err(|e| format!("open session: {e}"))?;
    channel
        .exec(true, command)
        .await
        .map_err(|e| format!("exec: {e}"))?;

    let mut exit = 0u32;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
            ChannelMsg::ExtendedData { data, ext } if ext == 1 => stderr.extend_from_slice(&data),
            ChannelMsg::ExitStatus { exit_status } => exit = exit_status,
            _ => {}
        }
    }
    Ok((
        exit,
        String::from_utf8_lossy(&stdout).into_owned(),
        String::from_utf8_lossy(&stderr).into_owned(),
    ))
}

async fn run_upload(handle: &Handle<Client>, local: &str, remote: &str) -> Result<(), String> {
    let data = std::fs::read(local).map_err(|e| format!("reading {local}: {e}"))?;
    let mut channel = handle
        .channel_open_session()
        .await
        .map_err(|e| format!("open session: {e}"))?;
    channel
        .exec(true, format!("cat > {}", sh_quote(remote)))
        .await
        .map_err(|e| format!("exec: {e}"))?;
    channel
        .data_bytes(data)
        .await
        .map_err(|e| format!("send: {e}"))?;
    channel.eof().await.map_err(|e| format!("eof: {e}"))?;

    let mut exit = 0u32;
    let mut stderr = Vec::new();
    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::ExtendedData { data, ext } if ext == 1 => stderr.extend_from_slice(&data),
            ChannelMsg::ExitStatus { exit_status } => exit = exit_status,
            _ => {}
        }
    }
    if exit != 0 {
        return Err(format!(
            "upload failed (exit {exit}): {}",
            String::from_utf8_lossy(&stderr)
        ));
    }
    Ok(())
}

async fn run_download(handle: &Handle<Client>, remote: &str, local: &str) -> Result<(), String> {
    let mut channel = handle
        .channel_open_session()
        .await
        .map_err(|e| format!("open session: {e}"))?;
    channel
        .exec(true, format!("cat {}", sh_quote(remote)))
        .await
        .map_err(|e| format!("exec: {e}"))?;

    let mut data = Vec::new();
    let mut stderr = Vec::new();
    let mut exit = 0u32;
    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { data: d } => data.extend_from_slice(&d),
            ChannelMsg::ExtendedData { data: d, ext } if ext == 1 => stderr.extend_from_slice(&d),
            ChannelMsg::ExitStatus { exit_status } => exit = exit_status,
            _ => {}
        }
    }
    if exit != 0 {
        return Err(format!(
            "download failed (exit {exit}): {}",
            String::from_utf8_lossy(&stderr)
        ));
    }
    std::fs::write(local, &data).map_err(|e| format!("writing {local}: {e}"))
}

async fn run_shell(handle: &Handle<Client>, command: &str) -> Result<(u32, String), String> {
    let mut channel = handle
        .channel_open_session()
        .await
        .map_err(|e| format!("open session: {e}"))?;
    channel
        .request_pty(true, "xterm-256color", 80, 24, 0, 0, &[])
        .await
        .map_err(|e| format!("pty: {e}"))?;
    channel
        .request_shell(true)
        .await
        .map_err(|e| format!("shell: {e}"))?;

    let marker = format!("__TALON_DONE_{}__", shell_marker());
    channel
        .data_bytes(format!("{command}; echo \"{marker}$?\"\n"))
        .await
        .map_err(|e| format!("send: {e}"))?;

    let mut out = Vec::new();
    let mut exit = 0u32;
    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { data } => {
                out.extend_from_slice(&data);
                let text = String::from_utf8_lossy(&out);
                if let Some(pos) = text.find(&marker) {
                    let after = &text[pos + marker.len()..];
                    exit = after.trim().parse().unwrap_or(0);
                    break;
                }
            }
            ChannelMsg::ExitStatus { exit_status } => {
                exit = exit_status;
            }
            _ => {}
        }
    }
    let _ = channel.close().await;
    Ok((exit, String::from_utf8_lossy(&out).into_owned()))
}

/// Drive an interactive remote shell: for each `(pattern, response)` pair,
/// wait for the pattern to appear in the output, then send the response. The
/// accumulated output is returned. Each pattern waits up to `timeout_ms`.
async fn run_interact(
    handle: &Handle<Client>,
    interactions: &[(String, String)],
    timeout_ms: u64,
) -> Result<String, String> {
    let mut channel = handle
        .channel_open_session()
        .await
        .map_err(|e| format!("open session: {e}"))?;
    channel
        .request_pty(true, "xterm-256color", 80, 24, 0, 0, &[])
        .await
        .map_err(|e| format!("pty: {e}"))?;
    channel
        .request_shell(true)
        .await
        .map_err(|e| format!("shell: {e}"))?;

    let mut out = Vec::new();
    let timeout = std::time::Duration::from_millis(timeout_ms);
    for (pattern, response) in interactions {
        loop {
            let text = String::from_utf8_lossy(&out).into_owned();
            if text.contains(pattern.as_str()) {
                break;
            }
            match tokio::time::timeout(timeout, channel.wait()).await {
                Ok(Some(ChannelMsg::Data { data })) => out.extend_from_slice(&data),
                Ok(Some(ChannelMsg::ExitStatus { .. })) | Ok(None) => break,
                Ok(Some(_)) => {}
                Err(_) => break, // this pattern timed out; stop waiting for it
            }
        }
        channel
            .data_bytes(format!("{response}\n"))
            .await
            .map_err(|e| format!("send response: {e}"))?;
    }

    let _ = channel.close().await;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Serve the session's command loop: each incoming command is executed on the
/// tokio runtime that owns the SSH handle. Shared by password and key logins.
fn serve_commands(rt: &Runtime, handle: Handle<Client>, cmd_rx: mpsc::Receiver<Command>) {
    while let Ok(cmd) = cmd_rx.recv() {
        match cmd {
            Command::Exec { command, reply } => {
                let r = rt.block_on(run_exec(&handle, &command));
                let _ = reply.send(r);
            }
            Command::Upload {
                local,
                remote,
                reply,
            } => {
                let r = rt.block_on(run_upload(&handle, &local, &remote));
                let _ = reply.send(r);
            }
            Command::Download {
                remote,
                local,
                reply,
            } => {
                let r = rt.block_on(run_download(&handle, &remote, &local));
                let _ = reply.send(r);
            }
            Command::Shell { command, reply } => {
                let r = rt.block_on(run_shell(&handle, &command));
                let _ = reply.send(r);
            }
            Command::Interact {
                interactions,
                timeout_ms,
                reply,
            } => {
                let r = rt.block_on(run_interact(&handle, &interactions, timeout_ms));
                let _ = reply.send(r);
            }
            Command::Close { reply } => {
                let r = rt
                    .block_on(handle.disconnect(Disconnect::ByApplication, "", "English"))
                    .map_err(|e| e.to_string());
                let _ = reply.send(r);
                break;
            }
        }
    }
}

impl SshSession {
    /// Connect over TCP and authenticate with a password.
    pub fn connect(host: &str, port: u16, user: &str, password: &str) -> Result<Self, String> {
        let (conn_tx, conn_rx) = mpsc::channel::<Result<(), String>>();
        let (cmd_tx, cmd_rx) = mpsc::channel::<Command>();
        let host = host.to_string();
        let user = user.to_string();
        let password = password.to_string();

        let thread = std::thread::Builder::new()
            .name("talon-ssh".to_string())
            .spawn(move || {
                let rt = match Runtime::new() {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = conn_tx.send(Err(format!("tokio runtime: {e}")));
                        return;
                    }
                };

                let connected: Result<Handle<Client>, String> = rt.block_on(async {
                    let config = Arc::new(client::Config::default());
                    let mut handle = client::connect(config, (host.as_str(), port), Client)
                        .await
                        .map_err(|e| format!("SSH connect: {e}"))?;
                    let ok = handle
                        .authenticate_password(&user, &password)
                        .await
                        .map_err(|e| format!("SSH auth: {e}"))?;
                    if !ok.success() {
                        return Err("SSH authentication failed".to_string());
                    }
                    Ok(handle)
                });

                let handle = match connected {
                    Ok(h) => h,
                    Err(e) => {
                        let _ = conn_tx.send(Err(e));
                        return;
                    }
                };
                if conn_tx.send(Ok(())).is_err() {
                    return;
                }

                serve_commands(&rt, handle, cmd_rx);
            })
            .map_err(|e| format!("spawn ssh thread: {e}"))?;

        conn_rx
            .recv()
            .map_err(|_| "SSH session thread died before connecting".to_string())??;

        Ok(SshSession {
            tx: cmd_tx,
            _thread: Some(thread),
        })
    }

    /// Connect over TCP and authenticate with a private key file.
    ///
    /// The key is loaded on the calling thread, so a missing file or a wrong
    /// passphrase fails immediately rather than after a thread is spawned.
    pub fn connect_with_key(
        host: &str,
        port: u16,
        user: &str,
        key_path: &str,
        passphrase: Option<&str>,
    ) -> Result<Self, String> {
        let private_key = russh::keys::load_secret_key(key_path, passphrase)
            .map_err(|e| format!("loading SSH key {key_path}: {e}"))?;
        let key = Arc::new(private_key);

        let (conn_tx, conn_rx) = mpsc::channel::<Result<(), String>>();
        let (cmd_tx, cmd_rx) = mpsc::channel::<Command>();
        let host = host.to_string();
        let user = user.to_string();

        let thread = std::thread::Builder::new()
            .name("talon-ssh".to_string())
            .spawn(move || {
                let rt = match Runtime::new() {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = conn_tx.send(Err(format!("tokio runtime: {e}")));
                        return;
                    }
                };

                let connected: Result<Handle<Client>, String> = rt.block_on(async {
                    let config = Arc::new(client::Config::default());
                    let mut handle = client::connect(config, (host.as_str(), port), Client)
                        .await
                        .map_err(|e| format!("SSH connect: {e}"))?;
                    let hash = handle
                        .best_supported_rsa_hash()
                        .await
                        .map_err(|e| format!("SSH key hash: {e}"))?
                        .flatten();
                    let ok = handle
                        .authenticate_publickey(
                            &user,
                            russh::keys::PrivateKeyWithHashAlg::new(key, hash),
                        )
                        .await
                        .map_err(|e| format!("SSH key auth: {e}"))?;
                    if !ok.success() {
                        return Err("SSH key authentication failed".to_string());
                    }
                    Ok(handle)
                });

                let handle = match connected {
                    Ok(h) => h,
                    Err(e) => {
                        let _ = conn_tx.send(Err(e));
                        return;
                    }
                };
                if conn_tx.send(Ok(())).is_err() {
                    return;
                }

                serve_commands(&rt, handle, cmd_rx);
            })
            .map_err(|e| format!("spawn ssh thread: {e}"))?;

        conn_rx
            .recv()
            .map_err(|_| "SSH session thread died before connecting".to_string())??;

        Ok(SshSession {
            tx: cmd_tx,
            _thread: Some(thread),
        })
    }

    /// Run a single command and return `(exit_code, stdout, stderr)`.
    pub fn exec(&self, command: &str) -> Result<(u32, String, String), String> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.tx
            .send(Command::Exec {
                command: command.to_string(),
                reply: reply_tx,
            })
            .map_err(|_| "SSH session is closed".to_string())?;
        reply_rx
            .recv()
            .map_err(|_| "SSH session is closed".to_string())?
    }

    /// Upload a local file to the remote host (binary safe, no SFTP required).
    pub fn upload(&self, local: &str, remote: &str) -> Result<(), String> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.tx
            .send(Command::Upload {
                local: local.to_string(),
                remote: remote.to_string(),
                reply: reply_tx,
            })
            .map_err(|_| "SSH session is closed".to_string())?;
        reply_rx
            .recv()
            .map_err(|_| "SSH session is closed".to_string())?
    }

    /// Download a remote file to the local host (binary safe, no SFTP required).
    pub fn download(&self, remote: &str, local: &str) -> Result<(), String> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.tx
            .send(Command::Download {
                remote: remote.to_string(),
                local: local.to_string(),
                reply: reply_tx,
            })
            .map_err(|_| "SSH session is closed".to_string())?;
        reply_rx
            .recv()
            .map_err(|_| "SSH session is closed".to_string())?
    }

    /// Run a command in a remote pseudo-terminal and return `(exit, output)`.
    ///
    /// A PTY matters for programs that behave differently without a terminal
    /// (sudo, su, interactive CTF binaries). The output includes terminal
    /// control sequences, so prefer `exec` for plain command automation.
    pub fn shell(&self, command: &str) -> Result<(u32, String), String> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.tx
            .send(Command::Shell {
                command: command.to_string(),
                reply: reply_tx,
            })
            .map_err(|_| "SSH session is closed".to_string())?;
        reply_rx
            .recv()
            .map_err(|_| "SSH session is closed".to_string())?
    }

    /// Drive an interactive remote shell: for each `(pattern, response)` pair,
    /// wait for the pattern in the output, then send the response. Returns the
    /// accumulated output. Each pattern waits up to `timeout_ms`.
    pub fn interact(
        &self,
        interactions: &[(String, String)],
        timeout_ms: u64,
    ) -> Result<String, String> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.tx
            .send(Command::Interact {
                interactions: interactions.to_vec(),
                timeout_ms,
                reply: reply_tx,
            })
            .map_err(|_| "SSH session is closed".to_string())?;
        reply_rx
            .recv()
            .map_err(|_| "SSH session is closed".to_string())?
    }

    /// Close the session.
    pub fn close(&self) -> Result<(), String> {
        let (reply_tx, reply_rx) = mpsc::channel();
        if self.tx.send(Command::Close { reply: reply_tx }).is_err() {
            return Ok(());
        }
        reply_rx.recv().map_err(|_| "SSH session is closed".to_string())?
    }
}

impl Drop for SshSession {
    fn drop(&mut self) {
        // Best-effort: tell the dedicated thread to disconnect so it does not
        // outlive the session. Ignore failures; the thread exits on its own.
        let (reply_tx, _reply_rx) = mpsc::channel();
        let _ = self.tx.send(Command::Close { reply: reply_tx });
    }
}

/// Quote a path or argument for a POSIX shell.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// A unique marker used to detect the end of a PTY command's output.
fn shell_marker() -> String {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{nanos}_{n}")
}

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

static SESSIONS: Mutex<Option<HashMap<u64, SshSession>>> = Mutex::new(None);
static NEXT_SSH_ID: AtomicU64 = AtomicU64::new(1);

/// Connect, register the session, and return its handle id.
pub fn ssh_connect(host: &str, port: u16, user: &str, password: &str) -> Result<u64, String> {
    let session = SshSession::connect(host, port, user, password)?;
    let id = NEXT_SSH_ID.fetch_add(1, Ordering::SeqCst);
    let mut guard = SESSIONS.lock().unwrap();
    guard.get_or_insert_with(HashMap::new).insert(id, session);
    Ok(id)
}

/// Connect with a private key, register the session, and return its handle id.
pub fn ssh_connect_key(
    host: &str,
    port: u16,
    user: &str,
    key_path: &str,
    passphrase: Option<&str>,
) -> Result<u64, String> {
    let session = SshSession::connect_with_key(host, port, user, key_path, passphrase)?;
    let id = NEXT_SSH_ID.fetch_add(1, Ordering::SeqCst);
    let mut guard = SESSIONS.lock().unwrap();
    guard.get_or_insert_with(HashMap::new).insert(id, session);
    Ok(id)
}

/// Run a command over the registered session `id`.
pub fn ssh_exec(id: u64, command: &str) -> Result<(u32, String, String), String> {
    let guard = SESSIONS.lock().unwrap();
    let session = guard
        .as_ref()
        .and_then(|m| m.get(&id))
        .ok_or_else(|| format!("no SSH session with id {id}"))?;
    session.exec(command)
}

/// Run a command over the registered session `id` in a pseudo-terminal,
/// returning `(exit_code, output)`.
pub fn ssh_shell(id: u64, command: &str) -> Result<(u32, String), String> {
    let guard = SESSIONS.lock().unwrap();
    let session = guard
        .as_ref()
        .and_then(|m| m.get(&id))
        .ok_or_else(|| format!("no SSH session with id {id}"))?;
    session.shell(command)
}

/// Drive an interactive remote shell over the registered session `id`.
pub fn ssh_interact(
    id: u64,
    interactions: &[(String, String)],
    timeout_ms: u64,
) -> Result<String, String> {
    let guard = SESSIONS.lock().unwrap();
    let session = guard
        .as_ref()
        .and_then(|m| m.get(&id))
        .ok_or_else(|| format!("no SSH session with id {id}"))?;
    session.interact(interactions, timeout_ms)
}

/// Upload a local file over the registered session `id`.
pub fn ssh_upload(id: u64, local: &str, remote: &str) -> Result<(), String> {
    let guard = SESSIONS.lock().unwrap();
    let session = guard
        .as_ref()
        .and_then(|m| m.get(&id))
        .ok_or_else(|| format!("no SSH session with id {id}"))?;
    session.upload(local, remote)
}

/// Download a remote file over the registered session `id`.
pub fn ssh_download(id: u64, remote: &str, local: &str) -> Result<(), String> {
    let guard = SESSIONS.lock().unwrap();
    let session = guard
        .as_ref()
        .and_then(|m| m.get(&id))
        .ok_or_else(|| format!("no SSH session with id {id}"))?;
    session.download(remote, local)
}

/// Close and forget the session `id`.
pub fn ssh_close(id: u64) -> Result<(), String> {
    let mut guard = SESSIONS.lock().unwrap();
    if let Some(map) = guard.as_mut() {
        if let Some(session) = map.remove(&id) {
            return session.close();
        }
    }
    Err(format!("no SSH session with id {id}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_to_a_closed_port_fails_cleanly() {
        // 127.0.0.1:1 has nothing listening; this must be an Err, not a panic.
        let err = ssh_connect("127.0.0.1", 1, "user", "password").unwrap_err();
        assert!(!err.is_empty());
    }

    #[test]
    fn connect_with_a_missing_key_fails_before_connecting() {
        // A missing key file must fail cleanly (no panic, no thread spawn).
        let err = ssh_connect_key("127.0.0.1", 1, "user", "/nonexistent/id_rsa", None)
            .unwrap_err();
        assert!(!err.is_empty());
    }

    #[test]
    fn exec_and_close_on_an_unknown_id_fail_cleanly() {
        assert!(ssh_exec(999_999, "true").is_err());
        assert!(ssh_close(999_999).is_err());
    }

    #[test]
    fn shell_upload_download_on_an_unknown_id_fail_cleanly() {
        assert!(ssh_shell(999_999, "id").is_err());
        assert!(ssh_upload(999_999, "a", "b").is_err());
        assert!(ssh_download(999_999, "a", "b").is_err());
        assert!(ssh_interact(999_999, &[], 100).is_err());
    }

    #[test]
    fn sh_quote_wraps_and_escapes() {
        assert_eq!(sh_quote("a.txt"), "'a.txt'");
        assert_eq!(sh_quote("a'b.txt"), "'a'\\''b.txt'");
    }
}
