// Collaborative session.
//
// A shared workspace for a multi-participant exploitation session: who is in
// the session, what has been posted, and a small set of shared notes so
// participants can hand state to one another. This is a plain in-process data
// structure; a network transport is not part of this module.

use std::collections::HashMap;

/// A real-time collaborative exploitation session.
///
/// Holds the participant list, a message log, and shared notes. Methods are
/// fallible where the request does not make sense (joining twice, leaving a
/// name that is not present) so callers can tell the difference.
#[derive(Debug, Default)]
pub struct CollaborativeSession {
    participants: Vec<String>,
    messages: Vec<(String, String)>,
    notes: HashMap<String, String>,
}

impl CollaborativeSession {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a participant. Returns `false` when the name is already present.
    pub fn join(&mut self, name: impl Into<String>) -> bool {
        let name = name.into();
        if self.participants.contains(&name) {
            return false;
        }
        self.participants.push(name);
        true
    }

    /// Remove a participant. Returns `false` when the name is not present.
    pub fn leave(&mut self, name: &str) -> bool {
        if let Some(index) = self.participants.iter().position(|n| n == name) {
            self.participants.remove(index);
            true
        } else {
            false
        }
    }

    /// The current participants, in join order.
    pub fn participants(&self) -> &[String] {
        &self.participants
    }

    /// Post a message from a participant. The author need not have joined
    /// first; messages are stored as given.
    pub fn post(&mut self, author: impl Into<String>, message: impl Into<String>) {
        self.messages.push((author.into(), message.into()));
    }

    /// The message log as `(author, message)` pairs, in post order.
    pub fn messages(&self) -> &[(String, String)] {
        &self.messages
    }

    /// Store a shared note.
    pub fn set_note(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.notes.insert(key.into(), value.into());
    }

    /// Read a shared note.
    pub fn get_note(&self, key: &str) -> Option<&str> {
        self.notes.get(key).map(|s| s.as_str())
    }

    /// Remove and return a shared note.
    pub fn remove_note(&mut self, key: &str) -> Option<String> {
        self.notes.remove(key)
    }

    /// All shared notes as `(key, value)` pairs.
    pub fn notes(&self) -> impl Iterator<Item = (&String, &String)> {
        self.notes.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_starts_empty() {
        let s = CollaborativeSession::new();
        assert!(s.participants().is_empty());
        assert!(s.messages().is_empty());
        assert!(s.get_note("x").is_none());
    }

    #[test]
    fn join_and_leave_track_participants() {
        let mut s = CollaborativeSession::new();
        assert!(s.join("alice"));
        assert!(s.join("bob"));
        assert!(!s.join("alice"), "joining twice must be refused");
        assert_eq!(s.participants(), &["alice", "bob"]);
        assert!(s.leave("alice"));
        assert!(!s.leave("alice"), "leaving twice must be refused");
        assert_eq!(s.participants(), &["bob"]);
    }

    #[test]
    fn messages_are_logged_in_order() {
        let mut s = CollaborativeSession::new();
        s.post("alice", "found a leak");
        s.post("bob", "base at 0x7f00");
        assert_eq!(s.messages().len(), 2);
        assert_eq!(s.messages()[0], ("alice".to_string(), "found a leak".to_string()));
        assert_eq!(s.messages()[1], ("bob".to_string(), "base at 0x7f00".to_string()));
    }

    #[test]
    fn notes_store_shared_state() {
        let mut s = CollaborativeSession::new();
        s.set_note("libc_base", "0x7f000000");
        assert_eq!(s.get_note("libc_base"), Some("0x7f000000"));
        assert_eq!(s.remove_note("libc_base"), Some("0x7f000000".to_string()));
        assert!(s.get_note("libc_base").is_none());
    }
}
