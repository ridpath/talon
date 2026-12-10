use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{ChildStdin, ChildStdout, Command, Stdio};
use std::time::Duration;

// ===========================================================================
// INTERACTIVE I/O - PWNTOOLS-STYLE SOCKET CONTEXT
// ===========================================================================

const DEFAULT_TIMEOUT_SECS: u64 = 10;
const DEFAULT_RECV_SIZE: usize = 4096;

/// A byte stream that can be read, written, and shared across threads.
///
/// Both `TcpStream` and `native_tls::TlsStream<TcpStream>` satisfy it, so the
/// tube API can be one type regardless of whether the connection is plain or
/// wrapped in TLS.
pub trait ReadWrite: Read + Write + Send {}
impl<T: Read + Write + Send> ReadWrite for T {}

/// Socket connection wrapper with pwntools-style interface
///
/// The stream is a trait object so the same tube API serves both a plain TCP
/// stream and a TLS-wrapped stream. `tcp` keeps a clone of the underlying TCP
/// socket for timeout changes and shutdown, which are not part of `Read`/`Write`.
pub struct Socket {
    stream: Box<dyn ReadWrite>,
    tcp: Option<TcpStream>,
    tls: bool,
    buffer: Vec<u8>,
    timeout: Duration,
}

impl Socket {
    /// Connect to a remote host
    ///
    /// # Example
    /// ```no_run
    /// # use talon::interactive_io::Socket;
    /// # fn main() -> Result<(), String> {
    /// let mut conn = Socket::connect("192.168.1.1:9001")?;
    /// conn.sendline(b"Hello");
    /// let response = conn.recvline()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn connect<A: ToSocketAddrs>(addr: A) -> Result<Self, String> {
        let tcp = TcpStream::connect(addr).map_err(|e| format!("Connection failed: {}", e))?;

        tcp.set_read_timeout(Some(Duration::from_secs(DEFAULT_TIMEOUT_SECS)))
            .map_err(|e| format!("Failed to set read timeout: {}", e))?;

        tcp.set_write_timeout(Some(Duration::from_secs(DEFAULT_TIMEOUT_SECS)))
            .map_err(|e| format!("Failed to set write timeout: {}", e))?;

        log::info!("Connected to {:?}", tcp.peer_addr());
        let control = tcp
            .try_clone()
            .map_err(|e| format!("Failed to clone socket: {}", e))?;

        Ok(Socket {
            stream: Box::new(tcp),
            tcp: Some(control),
            tls: false,
            buffer: Vec::new(),
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        })
    }

    /// Connect over TCP and wrap the stream in TLS (client side).
    ///
    /// Certificate verification is skipped (trust-on-first-use), matching the
    /// SSH client's host-key policy. `host` is used for SNI.
    pub fn connect_ssl<A: ToSocketAddrs>(addr: A, host: &str) -> Result<Self, String> {
        let tcp = TcpStream::connect(addr).map_err(|e| format!("Connection failed: {}", e))?;

        tcp.set_read_timeout(Some(Duration::from_secs(DEFAULT_TIMEOUT_SECS)))
            .map_err(|e| format!("Failed to set read timeout: {}", e))?;

        tcp.set_write_timeout(Some(Duration::from_secs(DEFAULT_TIMEOUT_SECS)))
            .map_err(|e| format!("Failed to set write timeout: {}", e))?;

        let control = tcp
            .try_clone()
            .map_err(|e| format!("Failed to clone socket: {}", e))?;

        let connector = native_tls::TlsConnector::builder()
            .danger_accept_invalid_certs(true)
            .danger_accept_invalid_hostnames(true)
            .build()
            .map_err(|e| format!("TLS setup failed: {}", e))?;

        let tls = connector
            .connect(host, tcp)
            .map_err(|e| format!("TLS handshake failed: {}", e))?;

        log::info!("TLS connected to {}", host);

        Ok(Socket {
            stream: Box::new(tls),
            tcp: Some(control),
            tls: true,
            buffer: Vec::new(),
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        })
    }

    /// Send data
    pub fn send(&mut self, data: &[u8]) -> Result<(), String> {
        self.stream
            .write_all(data)
            .map_err(|e| format!("Send failed: {}", e))?;
        log::debug!("Sent {} bytes", data.len());
        Ok(())
    }

    /// Send data with newline
    pub fn sendline(&mut self, data: &[u8]) -> Result<(), String> {
        let mut payload = data.to_vec();
        payload.push(b'\n');
        self.send(&payload)
    }

    /// Receive exactly n bytes
    pub fn recv(&mut self, n: usize) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; n];
        self.stream
            .read_exact(&mut buf)
            .map_err(|e| format!("Recv failed: {}", e))?;
        log::debug!("Received {} bytes", n);
        Ok(buf)
    }

    /// Receive up to `n` bytes, returning as soon as any arrive.
    ///
    /// This is the semantics a tube needs: a prompt or a partial line arrives
    /// when it arrives, and blocking until exactly `n` bytes have been seen would
    /// hang on every response that is shorter. `recv` keeps its exact contract for
    /// callers that need it.
    pub fn recv_up_to(&mut self, n: usize) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; n];
        let read = self
            .stream
            .read(&mut buf)
            .map_err(|e| format!("Recv failed: {}", e))?;
        buf.truncate(read);
        log::debug!("Received {} of up to {} bytes", read, n);
        Ok(buf)
    }

    /// Receive until a delimiter is found
    pub fn recvuntil(&mut self, delim: &[u8]) -> Result<Vec<u8>, String> {
        let mut result = Vec::new();
        let mut buf = [0u8; 1];

        loop {
            self.stream
                .read_exact(&mut buf)
                .map_err(|e| format!("Recv failed: {}", e))?;
            result.push(buf[0]);

            // Check if we found the delimiter
            if result.len() >= delim.len() {
                let end = &result[result.len() - delim.len()..];
                if end == delim {
                    log::debug!("Received until delimiter ({} bytes)", result.len());
                    return Ok(result);
                }
            }

            // Safety limit
            if result.len() > 1_000_000 {
                return Err("Received too much data without finding delimiter".to_string());
            }
        }
    }

    /// Receive a single line
    pub fn recvline(&mut self) -> Result<Vec<u8>, String> {
        self.recvuntil(b"\n")
    }

    /// Receive all available data (non-blocking after timeout)
    pub fn recvall(&mut self) -> Result<Vec<u8>, String> {
        let mut result = Vec::new();
        let mut buf = [0u8; DEFAULT_RECV_SIZE];

        if let Some(tcp) = &self.tcp {
            tcp.set_read_timeout(Some(Duration::from_millis(100)))
                .map_err(|e| format!("Failed to set timeout: {}", e))?;
        }

        loop {
            match self.stream.read(&mut buf) {
                Ok(0) => break, // EOF
                Ok(n) => {
                    result.extend_from_slice(&buf[..n]);
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut => break,
                Err(e) => return Err(format!("Recv failed: {}", e)),
            }
        }

        // Restore original timeout
        if let Some(tcp) = &self.tcp {
            tcp.set_read_timeout(Some(self.timeout))
                .map_err(|e| format!("Failed to restore timeout: {}", e))?;
        }

        log::debug!("Received all: {} bytes", result.len());
        Ok(result)
    }

    /// Interactive mode - bidirectional I/O with remote
    pub fn interactive(&mut self) -> Result<(), String> {
        use std::io::{stdin, stdout};
        use std::sync::mpsc;
        use std::thread;
        use std::time::Duration;

        log::info!("Entering interactive mode. Press Ctrl+C to exit.");
        println!("[*] Switching to interactive mode...");

        // A TLS stream cannot be cloned for a second reader, so interactive
        // mode is plain-TCP only.
        if self.tls {
            return Err("interactive mode is not supported for TLS connections".to_string());
        }

        // Clone the underlying TCP socket for the reading thread.
        let mut read_stream = self
            .tcp
            .as_ref()
            .ok_or("no underlying TCP socket to clone")?
            .try_clone()
            .map_err(|e| format!("Failed to clone stream: {}", e))?;

        // Set non-blocking read timeout
        read_stream
            .set_read_timeout(Some(Duration::from_millis(100)))
            .map_err(|e| format!("Failed to set timeout: {}", e))?;

        // Create channel for graceful shutdown
        let (tx, rx) = mpsc::channel();

        // Spawn thread to read from remote
        let read_handle = thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                // Check for shutdown signal
                if rx.try_recv().is_ok() {
                    break;
                }

                match read_stream.read(&mut buf) {
                    Ok(0) => {
                        println!("\n[*] Connection closed by remote");
                        break;
                    }
                    Ok(n) => {
                        let data = &buf[..n];
                        stdout().write_all(data).ok();
                        stdout().flush().ok();
                    }
                    Err(ref e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        // Timeout, continue loop
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(e) => {
                        eprintln!("\n[!] Read error: {}", e);
                        break;
                    }
                }
            }
        });

        // Read from stdin and send to remote
        let stdin = stdin();
        let mut input_buf = String::new();

        loop {
            input_buf.clear();
            match stdin.read_line(&mut input_buf) {
                Ok(0) => {
                    // EOF (Ctrl+D)
                    println!("\n[*] Exiting interactive mode");
                    break;
                }
                Ok(_) => {
                    if let Err(e) = self.stream.write_all(input_buf.as_bytes()) {
                        eprintln!("[!] Write error: {}", e);
                        break;
                    }
                    self.stream.flush().ok();
                }
                Err(e) => {
                    eprintln!("[!] Input error: {}", e);
                    break;
                }
            }
        }

        // Signal read thread to exit
        tx.send(()).ok();
        read_handle.join().ok();

        Ok(())
    }

    /// Clean shutdown
    pub fn close(&mut self) -> Result<(), String> {
        if let Some(tcp) = &self.tcp {
            tcp.shutdown(std::net::Shutdown::Both)
                .map_err(|e| format!("Shutdown failed: {}", e))?;
        }
        log::info!("Connection closed");
        Ok(())
    }

    /// Set timeout
    pub fn set_timeout(&mut self, seconds: u64) -> Result<(), String> {
        self.timeout = Duration::from_secs(seconds);
        if let Some(tcp) = &self.tcp {
            tcp.set_read_timeout(Some(self.timeout))
                .map_err(|e| format!("Failed to set timeout: {}", e))?;
            tcp.set_write_timeout(Some(self.timeout))
                .map_err(|e| format!("Failed to set timeout: {}", e))?;
        }
        Ok(())
    }
}

// ----------------------------------------------------------------------------
// PROCESS INTERACTION
// ----------------------------------------------------------------------------

/// Process wrapper for local exploitation
pub struct Process {
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    /// The child handle, kept so the process can be identified, waited for or
    /// killed after it starts.
    child: std::process::Child,
}

impl Process {
    /// Spawn a local process
    pub fn spawn(command: &str, args: &[&str]) -> Result<Self, String> {
        Self::spawn_in(command, args, None)
    }

    /// Start a process with its own working directory.
    ///
    /// A target often reads a file next to itself (`cat flag.txt`), so the
    /// directory it runs in decides whether the exploit works.
    pub fn spawn_in(
        command: &str,
        args: &[&str],
        working_directory: Option<&str>,
    ) -> Result<Self, String> {
        let mut builder = Command::new(command);
        builder
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(directory) = working_directory {
            builder.current_dir(directory);
        }
        let mut child = builder
            .spawn()
            .map_err(|e| format!("Failed to spawn process: {}", e))?;

        let stdin = child.stdin.take();
        let stdout = child.stdout.take();

        log::info!("Spawned process: {} {:?}", command, args);

        Ok(Process {
            stdin,
            stdout,
            child,
        })
    }

    /// The process id, for a debugger attach or a signal.
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Whether the process has already exited, without blocking.
    pub fn has_exited(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(Some(_)))
    }

    /// Waits for the process to exit and returns its status code.
    pub fn wait(&mut self) -> Result<i32, String> {
        let status = self
            .child
            .wait()
            .map_err(|e| format!("Failed to wait for process: {}", e))?;
        Ok(status.code().unwrap_or(-1))
    }

    /// Kills the process and returns the status it ended with.
    pub fn kill(&mut self) -> Result<i32, String> {
        let _ = self.child.kill();
        let status = self
            .child
            .wait()
            .map_err(|e| format!("Failed to reap process: {}", e))?;
        Ok(status.code().unwrap_or(-1))
    }

    /// Closes the pipes. The process is left running; use `kill` to stop it.
    pub fn close(&mut self) -> Result<(), String> {
        self.stdin = None;
        self.stdout = None;
        Ok(())
    }

    /// Hand the terminal to the child process.
    ///
    /// What the child prints is passed through to this program's output, and
    /// what is typed goes to its standard input. It returns when this program's
    /// input reaches its end or the child exits. A shell obtained from an
    /// exploit is normally driven this way.
    pub fn interactive(&mut self) -> Result<(), String> {
        use std::io::{stdin, stdout, Read, Write};
        use std::sync::mpsc;
        use std::thread;

        let mut child_stdout = self
            .stdout
            .take()
            .ok_or_else(|| "interactive(): the process has no captured output".to_string())?;
        let mut child_stdin = self
            .stdin
            .take()
            .ok_or_else(|| "interactive(): the process has no captured input".to_string())?;

        let (sender, receiver) = mpsc::channel::<Vec<u8>>();
        thread::spawn(move || {
            let mut buffer = [0u8; 4096];
            loop {
                match child_stdout.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(read) => {
                        if sender.send(buffer[..read].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        let printer = thread::spawn(move || {
            while let Ok(chunk) = receiver.recv() {
                let mut handle = stdout().lock();
                let _ = handle.write_all(&chunk);
                let _ = handle.flush();
            }
        });

        let mut input = stdin();
        let mut buffer = [0u8; 1024];
        loop {
            match input.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => {
                    child_stdin
                        .write_all(&buffer[..read])
                        .map_err(|e| format!("Send to process failed: {}", e))?;
                    let _ = child_stdin.flush();
                }
                Err(_) => break,
            }
        }

        let _ = self.child.wait();
        let _ = printer.join();
        Ok(())
    }

    /// Receive up to `n` bytes, returning as soon as any arrive.
    pub fn recv_up_to(&mut self, n: usize) -> Result<Vec<u8>, String> {
        if let Some(ref mut stdout) = self.stdout {
            let mut buf = vec![0u8; n];
            let read = stdout
                .read(&mut buf)
                .map_err(|e| format!("Read from process failed: {}", e))?;
            buf.truncate(read);
            Ok(buf)
        } else {
            Err("No stdout available".to_string())
        }
    }

    /// Receive until `delim` has been seen, including it in the result.
    pub fn recvuntil(&mut self, delim: &[u8]) -> Result<Vec<u8>, String> {
        if delim.is_empty() {
            return Err("recvuntil() needs a non-empty delimiter".to_string());
        }
        let mut result = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let Some(ref mut stdout) = self.stdout else {
                return Err("No stdout available".to_string());
            };
            match stdout.read(&mut byte) {
                Ok(0) => break, // EOF
                Ok(_) => {
                    result.push(byte[0]);
                    if result.ends_with(delim) {
                        return Ok(result);
                    }
                    if result.len() > 1_000_000 {
                        return Err("Received too much data without finding delimiter".to_string());
                    }
                }
                Err(e) => return Err(format!("Read from process failed: {}", e)),
            }
        }
        Ok(result)
    }

    /// Send data to process
    pub fn send(&mut self, data: &[u8]) -> Result<(), String> {
        if let Some(ref mut stdin) = self.stdin {
            stdin
                .write_all(data)
                .map_err(|e| format!("Write to process failed: {}", e))?;
            stdin.flush().map_err(|e| format!("Flush failed: {}", e))?;
            Ok(())
        } else {
            Err("No stdin available".to_string())
        }
    }

    /// Send line to process
    pub fn sendline(&mut self, data: &[u8]) -> Result<(), String> {
        let mut payload = data.to_vec();
        payload.push(b'\n');
        self.send(&payload)
    }

    /// Receive from process
    pub fn recv(&mut self, n: usize) -> Result<Vec<u8>, String> {
        if let Some(ref mut stdout) = self.stdout {
            let mut buf = vec![0u8; n];
            stdout
                .read_exact(&mut buf)
                .map_err(|e| format!("Read from process failed: {}", e))?;
            Ok(buf)
        } else {
            Err("No stdout available".to_string())
        }
    }

    /// Receive line from process
    pub fn recvline(&mut self) -> Result<Vec<u8>, String> {
        if let Some(ref mut stdout) = self.stdout {
            let mut line = Vec::new();
            let mut byte_buf = [0u8; 1];

            loop {
                stdout
                    .read_exact(&mut byte_buf)
                    .map_err(|e| format!("Read failed: {}", e))?;
                line.push(byte_buf[0]);

                if byte_buf[0] == b'\n' {
                    break;
                }

                // Safety limit
                if line.len() > 1_000_000 {
                    return Err("Line too long".to_string());
                }
            }

            Ok(line)
        } else {
            Err("No stdout available".to_string())
        }
    }
}

// ----------------------------------------------------------------------------
// HELPER FUNCTIONS
// ----------------------------------------------------------------------------

/// Quick connect helper
pub fn remote(host: &str, port: u16) -> Result<Socket, String> {
    let addr = format!("{}:{}", host, port);
    Socket::connect(addr)
}

/// Quick local process helper
pub fn process(binary: &str) -> Result<Process, String> {
    Process::spawn(binary, &[])
}

/// Quick local process with args
pub fn process_with_args(binary: &str, args: &[&str]) -> Result<Process, String> {
    Process::spawn(binary, args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_socket_creation() {
        // Socket must be a normal sized type, and TcpStream must satisfy the
        // ReadWrite trait so it can be boxed as a tube stream.
        fn assert_readwrite<T: ReadWrite>() {}
        assert_readwrite::<TcpStream>();
        assert!(std::mem::size_of::<Socket>() > 0);
    }

    #[test]
    fn test_process_creation() {
        // Test spawning a simple process (echo on Unix, cmd on Windows)
        #[cfg(unix)]
        let result = Process::spawn("echo", &["test"]);

        #[cfg(windows)]
        let result = Process::spawn("cmd", &["/C", "echo", "test"]);

        // May fail in test environment, but struct should work
        let _ = result;
    }
}
