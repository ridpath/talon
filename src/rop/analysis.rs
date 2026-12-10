//! Shared, cached binary analysis.
//!
//! Every consumer of the ROP engine needs the same thing first: the gadget
//! summaries of a binary, or a raw-buffer scan when the file has no usable
//! executable segment. Doing that per call is expensive - a full disassembly
//! pass with instruction detail - and the DSL happily calls it several times
//! per script while the strategy ladder asks for it once per strategy.
//!
//! This module owns that work once:
//!
//! * it applies the raw-buffer fallback in exactly one place, so a facade never
//!   has to reimplement it;
//! * it memoizes the result per `(path, file identity, extraction settings)`,
//!   so a second call is a pointer copy rather than a disassembly;
//! * it returns [`Arc`] so callers share the summary list instead of cloning
//!   thousands of gadgets.
//!
//! The cache is keyed on the file's modification time and length, so replacing a
//! binary between calls invalidates its entry. It holds at most
//! [`MAX_CACHED_BINARIES`] entries, evicting the least recently used.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::SystemTime;

use crate::rop::arch::TargetArch;
use crate::rop::error::RopError;
use crate::rop::extractor::{
    analyze_bytes_semantic, extract_summaries_from_path, ExtractionConfig,
};
use crate::rop::semantics::GadgetSummary;

/// How many binaries stay cached.
const MAX_CACHED_BINARIES: usize = 8;

/// Identity of one analysis request.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    path: String,
    modified: Option<u128>,
    len: u64,
    max_insns: usize,
    include_jop: bool,
    include_syscalls: bool,
    dedup: bool,
}

/// One cached analysis, tagged with the order it was last used.
struct Cached {
    arch: TargetArch,
    summaries: Arc<Vec<GadgetSummary>>,
    last_used: u64,
}

fn cache() -> &'static Mutex<HashMap<CacheKey, Cached>> {
    static CACHE: OnceLock<Mutex<HashMap<CacheKey, Cached>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn use_counter() -> &'static Mutex<u64> {
    static COUNTER: OnceLock<Mutex<u64>> = OnceLock::new();
    COUNTER.get_or_init(|| Mutex::new(0))
}

fn next_tick() -> u64 {
    let mut counter = match use_counter().lock() {
        Ok(counter) => counter,
        // A poisoned counter only costs cache ordering, never correctness.
        Err(poisoned) => poisoned.into_inner(),
    };
    *counter += 1;
    *counter
}

/// File identity used to invalidate a cached analysis.
fn file_identity(path: &str) -> (Option<u128>, u64) {
    let Ok(metadata) = std::fs::metadata(path) else {
        return (None, 0);
    };
    let modified = metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|elapsed| elapsed.as_nanos());
    (modified, metadata.len())
}

/// Whether `bytes` looks like an object-file container.
///
/// The raw-buffer fallback is for headerless blobs. A file that *is* an ELF or
/// PE image but whose machine or segments this build cannot use must be
/// reported, not silently reinterpreted as machine code.
fn looks_like_object(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x7fELF") || bytes.starts_with(b"MZ")
}

/// Extracts the summaries of `path` with the raw-buffer fallback, caching the
/// result.
///
/// The raw-buffer fallback keeps the historic file-offset addresses for blobs
/// and for objects whose program headers carry no executable segment, which is
/// what synthetic fixtures need.
pub fn load_summaries(
    path: &str,
    config: &ExtractionConfig,
) -> Result<(TargetArch, Arc<Vec<GadgetSummary>>), String> {
    let (modified, len) = file_identity(path);
    let key = CacheKey {
        path: path.to_string(),
        modified,
        len,
        max_insns: config.max_insns,
        include_jop: config.include_jop,
        include_syscalls: config.include_syscalls,
        dedup: config.dedup,
    };

    if let Ok(mut entries) = cache().lock() {
        let tick = next_tick();
        if let Some(entry) = entries.get_mut(&key) {
            entry.last_used = tick;
            return Ok((entry.arch, Arc::clone(&entry.summaries)));
        }
    }

    let bytes = std::fs::read(path).map_err(|e| format!("Failed to read binary: {}", e))?;

    // A blob, or an object whose program headers carry no executable segment,
    // is scanned in place; anything else reports its own error.
    let fall_back = match extract_summaries_from_path(path, config) {
        Ok((arch, summaries)) => {
            let summaries = Arc::new(summaries);
            if let Ok(mut entries) = cache().lock() {
                evict_oldest(&mut entries);
                entries.insert(
                    key,
                    Cached {
                        arch,
                        summaries: Arc::clone(&summaries),
                        last_used: next_tick(),
                    },
                );
            }
            return Ok((arch, summaries));
        }
        Err(RopError::NoExecutableSegments { .. } | RopError::BinaryParseFailed { .. }) => true,
        Err(err @ RopError::UnsupportedArch(_)) => {
            if looks_like_object(&bytes) {
                return Err(err.to_string());
            }
            true
        }
        Err(err) => return Err(err.to_string()),
    };
    debug_assert!(fall_back);

    log::warn!(
        "'{}' is not a usable ELF/PE object; scanning the raw buffer at file-offset addresses",
        path
    );
    let arch = TargetArch::detect_from_bytes(&bytes).unwrap_or(TargetArch::X64);
    let summaries =
        analyze_bytes_semantic(&bytes, 0, arch, false, config).map_err(|e| e.to_string())?;

    let summaries = Arc::new(summaries);
    if let Ok(mut entries) = cache().lock() {
        evict_oldest(&mut entries);
        entries.insert(
            key,
            Cached {
                arch,
                summaries: Arc::clone(&summaries),
                last_used: next_tick(),
            },
        );
    }

    Ok((arch, summaries))
}

/// Drops the least recently used entry once the cache is full.
fn evict_oldest(entries: &mut HashMap<CacheKey, Cached>) {
    if entries.len() < MAX_CACHED_BINARIES {
        return;
    }
    if let Some(oldest) = entries
        .iter()
        .min_by_key(|(_, entry)| entry.last_used)
        .map(|(key, _)| key.clone())
    {
        entries.remove(&oldest);
    }
}

/// [`load_summaries`] with an owned list, for callers that need to consume it.
pub fn load_summaries_owned(
    path: &str,
    config: &ExtractionConfig,
) -> Result<(TargetArch, Vec<GadgetSummary>), String> {
    let (arch, summaries) = load_summaries(path, config)?;
    Ok((arch, summaries.as_ref().clone()))
}

/// Drops every cached analysis.
///
/// Useful for a long-lived process that knows a file changed without the
/// modification time moving, and for tests.
pub fn clear_cache() {
    if let Ok(mut entries) = cache().lock() {
        entries.clear();
    }
}

/// Number of analyses currently cached.
pub fn cached_count() -> usize {
    cache().lock().map(|entries| entries.len()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const CONFIG_LEN: usize = 8;

    fn fixture(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "talon_analysis_cache_{}_{}_{}.elf",
            tag,
            std::process::id(),
            nanos
        ));

        let mut code = vec![0x90u8; 0x100];
        code[0..2].copy_from_slice(&[0x5f, 0xc3]);
        code[2..4].copy_from_slice(&[0x0f, 0x05]);

        let mut elf = Vec::new();
        elf.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        elf.extend_from_slice(&2u16.to_le_bytes());
        elf.extend_from_slice(&0x3eu16.to_le_bytes());
        elf.extend_from_slice(&1u32.to_le_bytes());
        elf.extend_from_slice(&0x401000u64.to_le_bytes());
        elf.extend_from_slice(&64u64.to_le_bytes());
        elf.extend_from_slice(&0u64.to_le_bytes());
        elf.extend_from_slice(&0u32.to_le_bytes());
        elf.extend_from_slice(&64u16.to_le_bytes());
        elf.extend_from_slice(&56u16.to_le_bytes());
        elf.extend_from_slice(&1u16.to_le_bytes());
        elf.extend_from_slice(&0u16.to_le_bytes());
        elf.extend_from_slice(&0u16.to_le_bytes());
        elf.extend_from_slice(&0u16.to_le_bytes());
        elf.extend_from_slice(&1u32.to_le_bytes());
        elf.extend_from_slice(&5u32.to_le_bytes());
        elf.extend_from_slice(&0x200u64.to_le_bytes());
        elf.extend_from_slice(&0x401000u64.to_le_bytes());
        elf.extend_from_slice(&0x401000u64.to_le_bytes());
        elf.extend_from_slice(&0x100u64.to_le_bytes());
        elf.extend_from_slice(&0x100u64.to_le_bytes());
        elf.extend_from_slice(&0x1000u64.to_le_bytes());
        elf.resize(0x200, 0);
        elf.extend_from_slice(&code);

        let mut file = std::fs::File::create(&path).expect("create fixture");
        file.write_all(&elf).expect("write fixture");
        file.flush().expect("flush fixture");
        path
    }

    fn config() -> ExtractionConfig {
        ExtractionConfig::default()
            .with_max_insns(CONFIG_LEN)
            .with_jop(false)
            .with_syscalls(true)
            .with_dedup(false)
    }

    /// The cache is process-wide, so tests that inspect it must not overlap.
    fn serial() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[test]
    fn summaries_are_extracted_once_per_file() {
        let _guard = serial();
        clear_cache();
        let path = fixture("hit");
        let path_str = path.to_str().expect("utf-8 path");

        let (arch, first) = load_summaries(path_str, &config()).expect("first load");
        assert_eq!(arch, TargetArch::X64);
        assert!(!first.is_empty());

        let (_, second) = load_summaries(path_str, &config()).expect("second load");
        assert!(
            Arc::ptr_eq(&first, &second),
            "a repeat call must reuse the cached analysis, not re-disassemble"
        );

        std::fs::remove_file(&path).expect("remove fixture");
        clear_cache();
    }

    #[test]
    fn a_changed_file_invalidates_its_entry() {
        let _guard = serial();
        clear_cache();
        let path = fixture("invalidate");
        let path_str = path.to_str().expect("utf-8 path");

        let (_, first) = load_summaries(path_str, &config()).expect("first load");

        // Append a byte: the length changes, so the key changes.
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("reopen fixture");
        file.write_all(&[0x90]).expect("extend fixture");
        file.flush().expect("flush");

        let (_, second) = load_summaries(path_str, &config()).expect("reload");
        assert!(
            !Arc::ptr_eq(&first, &second),
            "a modified binary must be re-analysed"
        );

        std::fs::remove_file(&path).expect("remove fixture");
        clear_cache();
    }

    #[test]
    fn different_settings_are_cached_separately() {
        let _guard = serial();
        clear_cache();
        let path = fixture("config");
        let path_str = path.to_str().expect("utf-8 path");

        let (_, wide) = load_summaries(path_str, &config()).expect("wide");
        let narrow = ExtractionConfig::default()
            .with_max_insns(2)
            .with_jop(false)
            .with_syscalls(true)
            .with_dedup(false);
        let (_, short) = load_summaries(path_str, &narrow).expect("narrow");

        assert!(
            !Arc::ptr_eq(&wide, &short),
            "different extraction settings are different analyses"
        );
        assert!(cached_count() >= 2);

        std::fs::remove_file(&path).expect("remove fixture");
        clear_cache();
    }

    #[test]
    fn a_headerless_blob_falls_back_to_raw_offsets() {
        let _guard = serial();
        clear_cache();
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "talon_analysis_cache_blob_{}_{}.bin",
            std::process::id(),
            nanos
        ));
        let mut blob = vec![0x90u8; 64];
        blob[8] = 0x0f;
        blob[9] = 0x05;
        std::fs::write(&path, &blob).expect("write blob");

        let (_, summaries) =
            load_summaries(path.to_str().expect("utf-8 path"), &config()).expect("raw load");
        assert!(
            summaries.iter().any(|gadget| gadget.address == 8),
            "the raw scan reports file offsets"
        );

        std::fs::remove_file(&path).expect("remove blob");
        clear_cache();
    }
}
