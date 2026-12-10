//! The single source of truth for builtin metadata.
//!
//! The name list lives in `builtins::BUILTIN_NAMES`; this module holds the
//! detailed data behind each name: signature, description, parameter hints,
//! return kind, examples and category. `help`, LSP completion, hover and
//! signature help, and the MCP `list_builtins` tool all read this one table,
//! so the copies cannot drift apart.
//!
//! The table is split by area so each file stays readable. `all()` joins them
//! once and returns the whole slice.

use std::sync::OnceLock;

/// name, signature, description, parameters, return kind, examples, category.
pub type Entry = (
    &'static str,
    &'static str,
    &'static str,
    &'static [&'static str],
    &'static str,
    &'static [&'static str],
    &'static str,
);

pub mod binary;
pub mod blockchain;
pub mod exploit;
pub mod legacy;
pub mod misc;
pub mod platform;
pub mod reverse;
pub mod tube;

/// The entries that existed before the table was split by area.
///
/// Kept for callers that read this one list; `all()` is the complete catalog.
pub const BUILTIN_ENTRIES: &[Entry] = legacy::ENTRIES;

/// Every catalog entry, in file order.
pub fn all() -> &'static [Entry] {
    static ALL: OnceLock<Vec<Entry>> = OnceLock::new();
    ALL.get_or_init(|| {
        let parts: [&[Entry]; 8] = [
            legacy::ENTRIES,
            tube::ENTRIES,
            exploit::ENTRIES,
            binary::ENTRIES,
            blockchain::ENTRIES,
            reverse::ENTRIES,
            platform::ENTRIES,
            misc::ENTRIES,
        ];
        let mut all = Vec::new();
        for part in parts {
            all.extend_from_slice(part);
        }
        all
    })
}

/// The catalog entry for a builtin, if it has one.
pub fn entry(name: &str) -> Option<&'static Entry> {
    all().iter().find(|row| row.0 == name)
}

/// Every category named by the catalog, in order of first appearance.
pub fn categories() -> Vec<&'static str> {
    let mut seen: Vec<&'static str> = Vec::new();
    for row in all() {
        if !seen.contains(&row.6) {
            seen.push(row.6);
        }
    }
    seen
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_lookup_returns_the_row_with_its_name() {
        let row = entry("cyclic").expect("cyclic is in the catalog");
        assert_eq!(row.0, "cyclic");
        assert!(!row.1.is_empty(), "cyclic has a signature");
    }

    #[test]
    fn entry_lookup_is_none_for_a_name_that_is_not_there() {
        assert!(entry("no_such_builtin_at_all").is_none());
    }

    #[test]
    fn all_is_not_empty_and_holds_the_legacy_rows() {
        assert!(all().len() >= BUILTIN_ENTRIES.len());
        assert!(all().iter().any(|row| row.0 == "cyclic"));
    }
}
