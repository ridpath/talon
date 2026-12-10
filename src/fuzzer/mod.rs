//! A target-agnostic mutational fuzzer.
//!
//! [`Fuzzer`] starts from a caller-supplied seed corpus, applies simple
//! byte-level mutations, and feeds each candidate input to a caller-supplied
//! target. It offers two modes:
//!
//! * [`Fuzzer::fuzz`] is the crash-signature path: the target reports
//!   `Err(reason)` when an input crashes, and the fuzzer keeps inputs whose
//!   crash identity has not been seen before.
//! * [`Fuzzer::fuzz_with_coverage`] is the coverage-guided path: a cooperative
//!   target reports the edge IDs it executed alongside its crash result, and
//!   the fuzzer also keeps inputs that reach edges it has not seen before.
//!
//! [`Fuzzer::minimize`] shrinks a crashing input to a 1-minimal reproducer
//! with delta debugging, preserving the crash signature.
//!
//! # Honesty about coverage
//!
//! Coverage guidance exists only for cooperative targets that report their own
//! edge IDs. An uninstrumented external binary cannot report edges, so running
//! one through [`Fuzzer::fuzz`] yields crash-signature guidance and nothing
//! more. This fuzzer does not instrument binaries, does not attach a
//! sanitizer, and does not read branch or edge bitmaps out of a process it
//! launches: any such measurement has to be supplied by the target itself.

use std::collections::HashSet;

/// Number of mutation strategies: bit flip, byte overwrite, byte insert,
/// byte delete, and splice.
const STRATEGY_COUNT: usize = 5;

/// Upper bound on the corpus size. A target that returns a unique crash or a
/// new edge for every input could otherwise grow the corpus without limit;
/// once the cap is reached, new crashes are still recorded but their inputs
/// stop being added.
const MAX_CORPUS: usize = 8192;

/// How a crash manifested, for crash identity (deduplication).
///
/// Two crashes are the same fault when they share a [`CrashKind`] and either a
/// faulting location, or, when no location is known, the same reason string.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CrashKind {
    /// The target returned `Err(reason)`. This is the only kind the
    /// crash-signature and coverage paths can produce, because those targets
    /// do not expose a process to observe.
    TargetError,
    /// The target process was killed by a signal (Unix) or a fatal exception
    /// (Windows). The number is the signal or exception code.
    Signal(i32),
    /// The target process exited with a non-zero status code.
    Exit(i32),
    /// The target did not finish within the caller's time budget.
    Timeout,
}

/// A single crashing (or otherwise interesting) input found by the fuzzer.
#[derive(Debug, Clone)]
pub struct Crash {
    /// The input that triggered the crash.
    pub input: Vec<u8>,
    /// The target's description of the crash, kept for display. It is part of
    /// the crash identity only when [`Crash::location`] is `None`.
    pub reason: String,
    /// How the crash manifested.
    pub kind: CrashKind,
    /// The faulting address or program counter, when the target can report one.
    /// When present it takes part in the crash identity; when absent the
    /// `reason` string is used instead.
    pub location: Option<u64>,
}

impl Crash {
    /// Builds a crash record from its parts.
    ///
    /// `location`, when present, is the faulting address or program counter;
    /// two crashes of the same `kind` at the same `location` are deduplicated
    /// even if their `reason` strings differ.
    pub fn new(input: Vec<u8>, reason: String, kind: CrashKind, location: Option<u64>) -> Self {
        Crash {
            input,
            reason,
            kind,
            location,
        }
    }

    /// Builds a crash reported as a plain target error string (no signal, no
    /// faulting address). This is the shape the [`Fuzzer::fuzz`] and
    /// [`Fuzzer::fuzz_with_coverage`] paths produce.
    pub fn target_error(input: Vec<u8>, reason: String) -> Self {
        Crash {
            input,
            reason,
            kind: CrashKind::TargetError,
            location: None,
        }
    }

    /// The stable key two crashes are compared by for deduplication.
    fn identity(&self) -> CrashIdentity {
        match self.location {
            Some(addr) => CrashIdentity::Located {
                kind: self.kind.clone(),
                location: addr,
            },
            None => CrashIdentity::Reasoned {
                kind: self.kind.clone(),
                reason: self.reason.clone(),
            },
        }
    }
}

/// The stable key two crashes are compared by for deduplication.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum CrashIdentity {
    /// Two crashes of the same kind at the same faulting address or program
    /// counter are one fault, regardless of their reason strings.
    Located {
        kind: CrashKind,
        location: u64,
    },
    /// Without a location, the reason string stands in for the location.
    Reasoned {
        kind: CrashKind,
        reason: String,
    },
}

/// Measured outcome of one [`Fuzzer::fuzz_with_coverage`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoverageReport {
    /// Number of unique crashes found in this call.
    pub crashes: usize,
    /// Number of edges seen for the first time in this call.
    pub edges_discovered: usize,
    /// Corpus size after this call.
    pub corpus_size: usize,
}

/// A stateful mutational fuzzer. It holds the corpus, a deterministic PRNG,
/// the set of crash identities seen so far, and the set of coverage edges seen
/// so far. Corpus, signatures, and edges persist across [`Fuzzer::fuzz`] and
/// [`Fuzzer::fuzz_with_coverage`] calls, so one [`Fuzzer`] can be run in
/// stages.
pub struct Fuzzer {
    corpus: Vec<Vec<u8>>,
    rng: XorShift64,
    seen: HashSet<CrashIdentity>,
    covered_edges: HashSet<u32>,
}

impl Fuzzer {
    /// Builds a fuzzer from a seed corpus.
    ///
    /// The seed is used as-is; an empty seed is replaced with a single zero
    /// byte so there is always something to mutate. The PRNG is seeded
    /// deterministically from the contents of the seed, so two fuzzers built
    /// from the same seed produce the same mutation sequence.
    pub fn new(seed: Vec<Vec<u8>>) -> Self {
        let prng_seed = derive_seed(&seed);
        let mut corpus = seed;
        if corpus.is_empty() {
            corpus.push(vec![0u8]);
        }
        Fuzzer {
            corpus,
            rng: XorShift64::new(prng_seed),
            seen: HashSet::new(),
            covered_edges: HashSet::new(),
        }
    }

    /// Runs `iterations` rounds of mutation against `run_target`.
    ///
    /// Each round picks a corpus entry, applies one mutation (or a splice of
    /// two entries), and feeds the result to `run_target`. When the target
    /// returns an error whose crash identity has not been seen before, the
    /// crash is recorded in the returned list and its input is added to the
    /// corpus so later rounds can build on it. The corpus stops growing once
    /// it reaches `MAX_CORPUS` entries, but new crashes are still recorded.
    ///
    /// Returns the crashes discovered in this call. A crash whose identity was
    /// already seen in an earlier [`Fuzzer::fuzz`] call is not returned again.
    ///
    /// This is the crash-signature path: the target reports `Err(reason)`, and
    /// the fuzzer performs no coverage measurement of any kind.
    pub fn fuzz<F>(&mut self, iterations: usize, run_target: F) -> Vec<Crash>
    where
        F: Fn(&[u8]) -> Result<(), String>,
    {
        let mut crashes = Vec::new();

        for _ in 0..iterations {
            let input = self.mutate_one();
            if let Err(reason) = run_target(&input) {
                let crash = Crash::target_error(input.clone(), reason);
                if self.seen.insert(crash.identity()) {
                    crashes.push(crash);
                    if self.corpus.len() < MAX_CORPUS {
                        self.corpus.push(input);
                    }
                }
            }
        }

        crashes
    }

    /// Runs `iterations` rounds of mutation against a cooperative target that
    /// reports edge coverage.
    ///
    /// `run_target` returns the crash result (as in [`Fuzzer::fuzz`]) together
    /// with the IDs of the edges it executed. A candidate input is kept in the
    /// corpus when it reaches an edge not seen before, or when it produces a
    /// new crash. Inputs that neither crash nor reach a new edge are discarded.
    ///
    /// The returned [`CoverageReport`] carries the number of unique crashes
    /// found in this call, the number of edges seen for the first time in this
    /// call, and the corpus size afterwards. Crashes found here are counted
    /// and deduplicated but not returned; use [`Fuzzer::fuzz`] to collect crash
    /// inputs.
    ///
    /// Coverage is only as real as the target's edge reports. An uninstrumented
    /// external binary cannot report edges, and this fuzzer does not add any
    /// instrumentation to one.
    pub fn fuzz_with_coverage<F>(&mut self, iterations: usize, run_target: F) -> CoverageReport
    where
        F: Fn(&[u8]) -> (Result<(), String>, Vec<u32>),
    {
        let mut crashes = 0usize;
        let mut edges_discovered = 0usize;

        for _ in 0..iterations {
            let input = self.mutate_one();
            let (result, edges) = run_target(&input);

            let mut interesting = false;
            for edge in edges {
                if self.covered_edges.insert(edge) {
                    edges_discovered += 1;
                    interesting = true;
                }
            }

            if let Err(reason) = result {
                let crash = Crash::target_error(input.clone(), reason);
                if self.seen.insert(crash.identity()) {
                    crashes += 1;
                    interesting = true;
                }
            }

            if interesting && self.corpus.len() < MAX_CORPUS {
                self.corpus.push(input);
            }
        }

        CoverageReport {
            crashes,
            edges_discovered,
            corpus_size: self.corpus.len(),
        }
    }

    /// Shrinks `crash.input` to a 1-minimal reproducer with delta debugging.
    ///
    /// `run_target` is the same target used to find the crash. The result is
    /// the smallest input such that no single byte can be removed while still
    /// reproducing the crash signature; the signature preserved is the
    /// `crash.reason` string (the crash-signature path). The returned input is
    /// verified to still reproduce that signature.
    ///
    /// The algorithm is deterministic given the same `crash` and a
    /// deterministic target, and it terminates: each step either removes a
    /// chunk or increases the chunk granularity, which is bounded by the input
    /// length.
    ///
    /// If the target is non-deterministic and even `crash.input` no longer
    /// reproduces, `crash.input` is returned unchanged rather than a shrunken
    /// input that has stopped crashing.
    pub fn minimize<F>(&self, crash: &Crash, run_target: F) -> Vec<u8>
    where
        F: Fn(&[u8]) -> Result<(), String>,
    {
        let reproduces = |input: &[u8]| -> bool {
            matches!(run_target(input), Err(ref reason) if reason == &crash.reason)
        };

        if !reproduces(&crash.input) {
            return crash.input.clone();
        }

        let minimized = ddmin(&crash.input, &reproduces);

        // Never return an input that no longer reproduces the signature. If the
        // target is non-deterministic, fall back to the recorded input, which
        // reproduced at entry.
        if reproduces(&minimized) {
            minimized
        } else {
            crash.input.clone()
        }
    }

    /// Produces one mutated input from the corpus.
    fn mutate_one(&mut self) -> Vec<u8> {
        let strategy = self.rng.below(STRATEGY_COUNT);
        let base_idx = self.rng.below(self.corpus.len());
        let mut input = self.corpus[base_idx].clone();

        match strategy {
            0 => flip_bit(&mut input, &mut self.rng),
            1 => overwrite_byte(&mut input, &mut self.rng),
            2 => insert_byte(&mut input, &mut self.rng),
            3 => delete_byte(&mut input, &mut self.rng),
            _ => {
                if self.corpus.len() >= 2 {
                    let other_idx = self.rng.below(self.corpus.len());
                    input = splice(&self.corpus[base_idx], &self.corpus[other_idx], &mut self.rng);
                } else {
                    // Only one corpus entry: there is nothing to splice with,
                    // so fall back to a byte insertion to keep the run moving.
                    insert_byte(&mut input, &mut self.rng);
                }
            }
        }

        input
    }
}

/// Delta debugging (ddmin): shrink `data` to a 1-minimal input that still
/// satisfies `reproduces`, by repeatedly removing chunks.
///
/// Deterministic, and terminating: every pass either removes a chunk (strictly
/// shrinking the input) or raises the granularity `n`, which is capped by the
/// input length; once no single byte can be removed, the loop ends.
fn ddmin(data: &[u8], reproduces: &dyn Fn(&[u8]) -> bool) -> Vec<u8> {
    let mut current = data.to_vec();
    let mut n = 2usize;

    while current.len() >= 2 {
        let len = current.len();
        if n > len {
            n = len;
        }
        // Chunk size rounded up so the input is split into at most `n` chunks.
        let chunk_len = len.div_ceil(n);
        let mut reduced = false;

        let mut start = 0usize;
        while start < len {
            let end = (start + chunk_len).min(len);
            let mut candidate = Vec::with_capacity(len - (end - start));
            candidate.extend_from_slice(&current[..start]);
            candidate.extend_from_slice(&current[end..]);

            if reproduces(&candidate) {
                current = candidate;
                n = if n > 2 { n - 1 } else { 2 };
                reduced = true;
                break;
            }
            start = end;
        }

        if !reduced {
            if n >= current.len() {
                break;
            }
            n = (2 * n).min(current.len());
        }
    }

    current
}

/// Flips one random bit in `buf`. A no-op when `buf` is empty.
fn flip_bit(buf: &mut [u8], rng: &mut XorShift64) {
    if buf.is_empty() {
        return;
    }
    let idx = rng.below(buf.len());
    let bit = 1u8 << rng.below(8);
    buf[idx] ^= bit;
}

/// Overwrites one random byte with a random value. A no-op when `buf` is empty.
fn overwrite_byte(buf: &mut [u8], rng: &mut XorShift64) {
    if buf.is_empty() {
        return;
    }
    let idx = rng.below(buf.len());
    buf[idx] = rng.byte();
}

/// Inserts one random byte at a random position. Always grows `buf` by one.
fn insert_byte(buf: &mut Vec<u8>, rng: &mut XorShift64) {
    let idx = rng.below(buf.len() + 1);
    buf.insert(idx, rng.byte());
}

/// Deletes one random byte. A no-op when `buf` is empty.
fn delete_byte(buf: &mut Vec<u8>, rng: &mut XorShift64) {
    if buf.is_empty() {
        return;
    }
    let idx = rng.below(buf.len());
    buf.remove(idx);
}

/// Builds a new input by taking a prefix of `a` and appending a suffix of `b`.
fn splice(a: &[u8], b: &[u8], rng: &mut XorShift64) -> Vec<u8> {
    let cut_a = rng.below(a.len() + 1);
    let cut_b = rng.below(b.len() + 1);
    let mut out = Vec::with_capacity(cut_a + (b.len() - cut_b));
    out.extend_from_slice(&a[..cut_a]);
    out.extend_from_slice(&b[cut_b..]);
    out
}

/// A tiny xorshift64* PRNG. Deterministic and seedable, with no external
/// crates. The standard library's thread RNG cannot be seeded, so a fuzzer
/// that needs reproducibility has to carry its own.
struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    fn new(seed: u64) -> Self {
        // xorshift cannot leave the zero state, so a zero seed is remapped to
        // an arbitrary non-zero constant.
        let state = if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        };
        XorShift64 { state }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        // Multiply by an odd constant (the xorshift64* variant) to improve the
        // low bits, which plain xorshift distributes poorly.
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Uniform-ish value in `[0, n)`. `n` must be at least 1.
    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }

    /// One pseudorandom byte, taken from the high bits for better quality.
    fn byte(&mut self) -> u8 {
        (self.next_u64() >> 56) as u8
    }
}

/// FNV-1a 64-bit hash of the seed corpus, used as the PRNG seed so the
/// mutation sequence is reproducible from the seed inputs alone.
fn derive_seed(corpus: &[Vec<u8>]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for entry in corpus {
        for &b in entry {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash ^= 0xff; // separator between entries
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rng() -> XorShift64 {
        XorShift64::new(0x1234_5678_9abc_def0)
    }

    /// Crashes exactly when the 3-byte marker `0x41 0x42 0x43` ("ABC") is
    /// present, with a fixed reason string.
    fn marker_target(input: &[u8]) -> Result<(), String> {
        if input.windows(3).any(|w| w == [0x41, 0x42, 0x43]) {
            Err("marker ABC found".to_string())
        } else {
            Ok(())
        }
    }

    #[test]
    fn flip_bit_toggles_exactly_one_bit_and_keeps_length() {
        let original = vec![0u8; 16];
        let mut rng = rng();
        let mut buf = original.clone();
        flip_bit(&mut buf, &mut rng);

        assert_eq!(buf.len(), original.len());

        let differing: Vec<usize> = original
            .iter()
            .zip(buf.iter())
            .enumerate()
            .filter_map(|(i, (a, b))| if a != b { Some(i) } else { None })
            .collect();
        assert_eq!(differing.len(), 1, "exactly one byte should change");

        let delta = original[differing[0]] ^ buf[differing[0]];
        assert_eq!(delta.count_ones(), 1, "exactly one bit should change");
    }

    #[test]
    fn overwrite_byte_keeps_length() {
        let original = vec![0u8; 16];
        let mut rng = rng();
        let mut buf = original.clone();
        overwrite_byte(&mut buf, &mut rng);
        assert_eq!(buf.len(), original.len());
    }

    #[test]
    fn insert_byte_grows_by_one() {
        let original = vec![1u8, 2, 3];
        let mut rng = rng();
        let mut buf = original.clone();
        insert_byte(&mut buf, &mut rng);
        assert_eq!(buf.len(), original.len() + 1);
    }

    #[test]
    fn delete_byte_shrinks_by_one() {
        let original = vec![1u8, 2, 3];
        let mut rng = rng();
        let mut buf = original.clone();
        delete_byte(&mut buf, &mut rng);
        assert_eq!(buf.len(), original.len() - 1);
    }

    #[test]
    fn delete_byte_on_empty_is_a_noop() {
        let mut rng = rng();
        let mut buf: Vec<u8> = vec![];
        delete_byte(&mut buf, &mut rng);
        assert!(buf.is_empty());
    }

    #[test]
    fn flip_and_overwrite_on_empty_are_noops() {
        let mut rng = rng();
        let mut buf: Vec<u8> = vec![];
        flip_bit(&mut buf, &mut rng);
        overwrite_byte(&mut buf, &mut rng);
        assert!(buf.is_empty());
    }

    #[test]
    fn splice_is_prefix_of_a_plus_suffix_of_b() {
        // Distinct value ranges make the cut point unambiguous.
        let a = vec![1u8, 2, 3, 4];
        let b = vec![9u8, 8, 7];
        let mut rng = rng();

        for _ in 0..100 {
            let out = splice(&a, &b, &mut rng);

            // The leading bytes that match `a` must be a prefix of `a`.
            let mut i = 0;
            while i < out.len() && i < a.len() && out[i] == a[i] {
                i += 1;
            }
            // The remainder must be a suffix of `b`.
            assert!(
                b.ends_with(&out[i..]),
                "out = {:?} is not a[..i] ++ b[j..]",
                out
            );
        }
    }

    #[test]
    fn fuzz_finds_marker_sequence() {
        // The target "crashes" when its input contains 0x41 0x42 0x43 ("ABC").
        let target = |input: &[u8]| -> Result<(), String> {
            if input.windows(3).any(|w| w == [0x41, 0x42, 0x43]) {
                Err("marker ABC found".to_string())
            } else {
                Ok(())
            }
        };

        // Seed with "AB": a single byte insertion of 0x43 completes the marker,
        // which keeps the search honest while staying within reach of the
        // mutator. A plain zero buffer exercises the other strategies.
        let seed = vec![vec![0x41, 0x42], vec![0u8; 8]];

        let mut fuzzer = Fuzzer::new(seed);
        let crashes = fuzzer.fuzz(100_000, target);

        assert!(!crashes.is_empty(), "fuzzer should find the ABC marker");
        for crash in &crashes {
            assert!(
                crash.input.windows(3).any(|w| w == [0x41, 0x42, 0x43]),
                "crash input should contain the marker"
            );
            assert_eq!(crash.reason, "marker ABC found");
            assert_eq!(crash.kind, CrashKind::TargetError);
            assert_eq!(crash.location, None);
        }
    }

    #[test]
    fn fuzzer_is_deterministic_for_a_given_seed() {
        let target = |input: &[u8]| -> Result<(), String> {
            if input.contains(&0x41) {
                Err("has A".to_string())
            } else {
                Ok(())
            }
        };

        let mut a = Fuzzer::new(vec![vec![0u8; 16]]);
        let mut b = Fuzzer::new(vec![vec![0u8; 16]]);
        let crashes_a = a.fuzz(5_000, target);
        let crashes_b = b.fuzz(5_000, target);

        assert_eq!(crashes_a.len(), crashes_b.len());
        assert_eq!(crashes_a[0].input, crashes_b[0].input);
        assert_eq!(crashes_a[0].reason, crashes_b[0].reason);
    }

    #[test]
    fn fuzz_dedups_a_repeated_reason() {
        // Every input crashes with the same reason, so the fuzzer must report
        // exactly one crash regardless of how many mutations it runs.
        let target = |_input: &[u8]| -> Result<(), String> { Err("always".to_string()) };

        let mut fuzzer = Fuzzer::new(vec![vec![0u8; 4]]);
        let crashes = fuzzer.fuzz(500, target);

        assert_eq!(crashes.len(), 1);
        assert_eq!(crashes[0].reason, "always");
        assert_eq!(crashes[0].kind, CrashKind::TargetError);
    }

    #[test]
    fn crash_identity_dedups_on_kind_and_location() {
        let a = Crash::new(
            vec![1],
            "read at 0x4000".to_string(),
            CrashKind::Signal(11),
            Some(0x4000),
        );
        let b = Crash::new(
            vec![2],
            "a different message about the same fault".to_string(),
            CrashKind::Signal(11),
            Some(0x4000),
        );
        assert_eq!(
            a.identity(),
            b.identity(),
            "same kind and location must dedupe regardless of reason"
        );

        let c = Crash::new(
            vec![3],
            "read at 0x4000".to_string(),
            CrashKind::Signal(11),
            Some(0x4008),
        );
        assert_ne!(a.identity(), c.identity(), "different location must not dedupe");

        let d = Crash::new(
            vec![4],
            "read at 0x4000".to_string(),
            CrashKind::Signal(6),
            Some(0x4000),
        );
        assert_ne!(a.identity(), d.identity(), "different signal must not dedupe");
    }

    #[test]
    fn crash_identity_without_location_falls_back_to_reason() {
        let a = Crash::target_error(vec![1], "boom".to_string());
        let b = Crash::target_error(vec![2], "boom".to_string());
        assert_eq!(a.identity(), b.identity());

        let c = Crash::target_error(vec![3], "other".to_string());
        assert_ne!(a.identity(), c.identity());

        // Same reason but different kind must not dedupe.
        let d = Crash::new(
            vec![4],
            "boom".to_string(),
            CrashKind::Signal(11),
            None,
        );
        assert_ne!(a.identity(), d.identity());
    }

    #[test]
    fn minimize_reduces_to_the_marker() {
        let mut crashing = vec![0x00u8; 40];
        crashing.extend_from_slice(&[0x41, 0x42, 0x43]);
        crashing.extend_from_slice(&[0xffu8; 40]);
        let crash = Crash::target_error(crashing.clone(), "marker ABC found".to_string());

        let fuzzer = Fuzzer::new(vec![crashing.clone()]);
        let minimized = fuzzer.minimize(&crash, marker_target);

        // The 1-minimal crashing input is exactly the marker.
        assert_eq!(minimized, vec![0x41, 0x42, 0x43]);
        // And it must still crash.
        assert!(marker_target(&minimized).is_err());
    }

    #[test]
    fn minimize_preserves_the_crash_signature() {
        // Two distinct signatures: "ABC" crashes as "abc crash", "XYZ" as
        // "xyz crash". Minimizing an "abc crash" input must not drift to the
        // other signature.
        let target = |input: &[u8]| -> Result<(), String> {
            if input.windows(3).any(|w| w == [0x41, 0x42, 0x43]) {
                Err("abc crash".to_string())
            } else if input.windows(3).any(|w| w == [0x58, 0x59, 0x5a]) {
                Err("xyz crash".to_string())
            } else {
                Ok(())
            }
        };

        let mut crashing = vec![0x00u8; 20];
        crashing.extend_from_slice(&[0x41, 0x42, 0x43]);
        crashing.extend_from_slice(&[0xffu8; 20]);
        let crash = Crash::target_error(crashing.clone(), "abc crash".to_string());

        let fuzzer = Fuzzer::new(vec![crashing.clone()]);
        let minimized = fuzzer.minimize(&crash, target);

        assert_eq!(minimized, vec![0x41, 0x42, 0x43]);
        assert_eq!(target(&minimized), Err("abc crash".to_string()));
    }

    #[test]
    fn minimize_is_deterministic() {
        let mut crashing = vec![0x00u8; 30];
        crashing.extend_from_slice(&[0x41, 0x42, 0x43]);
        crashing.extend_from_slice(&[0xffu8; 30]);
        let crash = Crash::target_error(crashing.clone(), "marker ABC found".to_string());

        let fuzzer = Fuzzer::new(vec![crashing.clone()]);
        let a = fuzzer.minimize(&crash, marker_target);
        let b = fuzzer.minimize(&crash, marker_target);
        assert_eq!(a, b);
    }

    #[test]
    fn coverage_mode_discovers_all_reported_edges() {
        // A cooperative target that never crashes but reports an edge derived
        // from the first byte. Exactly five edges exist (input[0] % 5).
        let target = |input: &[u8]| -> (Result<(), String>, Vec<u32>) {
            let edge = if input.is_empty() {
                0u32
            } else {
                (input[0] % 5) as u32
            };
            (Ok(()), vec![edge])
        };

        let mut fuzzer = Fuzzer::new(vec![vec![0u8; 16]]);
        let report = fuzzer.fuzz_with_coverage(200_000, target);

        assert_eq!(report.crashes, 0);
        assert_eq!(
            report.edges_discovered, 5,
            "all five edges (0..=4) should be discovered"
        );
        assert!(report.corpus_size > 1);
    }

    #[test]
    fn coverage_mode_grows_corpus_without_crashes() {
        // A target that reports a length-derived edge and never crashes. The
        // corpus must still grow because insert/delete mutations reach new
        // lengths (new edges), proving coverage alone feeds the corpus.
        let target = |input: &[u8]| -> (Result<(), String>, Vec<u32>) {
            let edge = (input.len() % 4) as u32;
            (Ok(()), vec![edge])
        };

        let mut fuzzer = Fuzzer::new(vec![vec![0u8; 1]]);
        let report = fuzzer.fuzz_with_coverage(50_000, target);

        assert_eq!(report.crashes, 0, "target never crashes");
        assert!(
            report.corpus_size > 1,
            "corpus should grow on new edges even with no crashes, got {}",
            report.corpus_size
        );
        assert!(report.edges_discovered >= 1);
    }
}
