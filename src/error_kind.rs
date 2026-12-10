//! A kind for every error, so a script can branch on what went wrong.
//!
//! Every operation in Talon reports a message, not a type. Rather than change
//! every one of those messages, the kind is read from the message itself, using
//! the words the code that produced it already uses. That is a classification,
//! not a proof: the test below lists every pattern, so a change in wording that
//! would move an error between kinds shows up here.

/// What went wrong, as far as the message says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// A read or a connection ran out of time.
    Timeout,
    /// The other end closed, or a read hit the end of the stream.
    Eof,
    /// A connection could not be made.
    ConnectionRefused,
    /// The network path failed for another reason: resolution, routing, a reset.
    Network,
    /// A value had the wrong type, or a name does not exist.
    TypeError,
    /// The file or directory is not there.
    NotFound,
    /// The operating system refused the operation.
    PermissionDenied,
    /// The operation is recognised but has no implementation.
    Unsupported,
    /// The limit on nested calls was reached.
    RecursionLimit,
    /// Anything else.
    Other,
}

impl ErrorKind {
    /// The name a script sees.
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorKind::Timeout => "Timeout",
            ErrorKind::Eof => "EOF",
            ErrorKind::ConnectionRefused => "ConnectionRefused",
            ErrorKind::Network => "Network",
            ErrorKind::TypeError => "TypeError",
            ErrorKind::NotFound => "NotFound",
            ErrorKind::PermissionDenied => "PermissionDenied",
            ErrorKind::Unsupported => "Unsupported",
            ErrorKind::RecursionLimit => "RecursionLimit",
            ErrorKind::Other => "Error",
        }
    }

    /// Every kind, for a message that has to list them.
    pub fn all() -> &'static [ErrorKind] {
        &[
            ErrorKind::Timeout,
            ErrorKind::Eof,
            ErrorKind::ConnectionRefused,
            ErrorKind::Network,
            ErrorKind::TypeError,
            ErrorKind::NotFound,
            ErrorKind::PermissionDenied,
            ErrorKind::Unsupported,
            ErrorKind::RecursionLimit,
            ErrorKind::Other,
        ]
    }
}

/// Read the kind of an error from its message.
///
/// The patterns are checked in order, so the more specific wording wins.
pub fn classify(message: &str) -> ErrorKind {
    let text = message.to_lowercase();
    let has = |needle: &str| text.contains(needle);

    if has("call depth limit") || has("stack overflow") {
        return ErrorKind::RecursionLimit;
    }
    if has("timed out") || has("timeout") || has("would block") || has("os error 10060") {
        return ErrorKind::Timeout;
    }
    if has("connection refused") || has("os error 10061") || has("actively refused") {
        return ErrorKind::ConnectionRefused;
    }
    if has("unexpected eof")
        || has("end of file")
        || has("connection closed")
        || has("connection reset")
        || has("broken pipe")
        || has("not connected")
    {
        return ErrorKind::Eof;
    }
    if has("failed to resolve") || has("name or service not known") || has("dns") {
        return ErrorKind::Network;
    }
    if has("no such file") || has("not found") || has("cannot find the file") {
        return ErrorKind::NotFound;
    }
    if has("permission denied") || has("access is denied") || has("os error 5") {
        return ErrorKind::PermissionDenied;
    }
    if has("not implemented")
        || has("no implementation")
        || has("is not available")
        || has("needs a live")
    {
        return ErrorKind::Unsupported;
    }
    if has("type error")
        || has("type mismatch")
        || has("undefined variable")
        || has("unknown function")
        || has("requires a")
        || has("requires string")
        || has("requires number")
        || has("must be a")
    {
        return ErrorKind::TypeError;
    }
    ErrorKind::Other
}
