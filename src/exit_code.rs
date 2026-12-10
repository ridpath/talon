//! What the program's exit status means.
//!
//! A script that fails while running and a script that never parsed are
//! different problems, and a shell can only tell them apart if the status
//! differs. The numbers are stable: they are part of what a caller sees.

/// The script ran to the end.
pub const OK: i32 = 0;

/// The script parsed and started, and then failed.
///
/// This is the ordinary failure: an undefined variable, a refused connection, a
/// function that reported an error.
pub const RUNTIME: i32 = 1;

/// The command line was wrong: a missing argument, an unreadable file, a flag
/// with nothing after it.
pub const USAGE: i32 = 2;

/// The script did not parse, so nothing ran.
///
/// A syntax error, or a construct the parser does not accept. The message names
/// the line and column of the first problem.
pub const PARSE: i32 = 3;

/// One line describing a code, for a message that has to explain itself.
pub fn describe(code: i32) -> &'static str {
    match code {
        OK => "the script ran to the end",
        RUNTIME => "the script failed while running",
        USAGE => "the command line was wrong",
        PARSE => "the script did not parse, so nothing ran",
        _ => "unknown status",
    }
}
