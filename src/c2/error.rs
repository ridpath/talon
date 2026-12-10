//! Error type shared by the C2 subsystem.
//!
//! Every error names what failed and what is missing, so a caller never gets a
//! silent or fabricated result in place of a real failure.

use std::fmt;

#[derive(Debug)]
pub enum C2Error {
    /// A recognised feature is declared but not implemented; `missing` names what is absent.
    NotImplemented { feature: String, missing: String },
    /// A transport name could not be parsed into a known transport.
    TransportUnsupported(String),
    /// The implant binary could not be produced.
    Build(String),
    /// Configuration was missing or invalid.
    Config(String),
    /// A TLS setup step failed.
    Tls(String),
    /// An I/O error.
    Io(String),
    /// The wire protocol was violated.
    Protocol(String),
    /// A target was outside the declared scope.
    Scope(String),
    /// Simulation mode refused to emit or act.
    Simulation(String),
    /// A wait timed out.
    TimedOut(String),
    /// The operation requires a live session.
    NotConnected(String),
}

impl fmt::Display for C2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            C2Error::NotImplemented { feature, missing } => {
                write!(f, "{feature} is not implemented: missing {missing}")
            }
            C2Error::TransportUnsupported(s) => write!(f, "unsupported transport {s:?}"),
            C2Error::Build(s) => write!(f, "implant build failed: {s}"),
            C2Error::Config(s) => write!(f, "invalid C2 configuration: {s}"),
            C2Error::Tls(s) => write!(f, "TLS setup failed: {s}"),
            C2Error::Io(s) => write!(f, "I/O error: {s}"),
            C2Error::Protocol(s) => write!(f, "protocol error: {s}"),
            C2Error::Scope(s) => write!(f, "out of scope: {s}"),
            C2Error::Simulation(s) => write!(f, "simulation refused: {s}"),
            C2Error::TimedOut(s) => write!(f, "timed out: {s}"),
            C2Error::NotConnected(s) => write!(f, "not connected: {s}"),
        }
    }
}

impl std::error::Error for C2Error {}

impl From<std::io::Error> for C2Error {
    fn from(e: std::io::Error) -> Self {
        C2Error::Io(e.to_string())
    }
}

impl From<serde_json::Error> for C2Error {
    fn from(e: serde_json::Error) -> Self {
        C2Error::Config(e.to_string())
    }
}

impl From<rcgen::Error> for C2Error {
    fn from(e: rcgen::Error) -> Self {
        C2Error::Tls(e.to_string())
    }
}

impl From<rustls::Error> for C2Error {
    fn from(e: rustls::Error) -> Self {
        C2Error::Tls(e.to_string())
    }
}

impl From<secp256k1::Error> for C2Error {
    fn from(e: secp256k1::Error) -> Self {
        C2Error::Config(e.to_string())
    }
}
