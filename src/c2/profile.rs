//! Profiles as data: a reusable, serialisable description of an implant build.
//!
//! A profile carries the transport, target platform/arch, endpoint, and two
//! traffic-shaping concerns: sleep jitter (the variance around the beacon
//! interval) and malleable HTTP shaping (rotated User-Agent strings, custom
//! headers, and request paths). The shaping is recorded here and carried into
//! the implant build; the methods that select among the configured values are
//! implemented and unit-tested, while applying them to a live HTTP channel is
//! the job of the HTTP-beaconing layer.

use rand::seq::SliceRandom;
use rand::Rng;
use serde::{Deserialize, Serialize};

use super::transport::Transport;

/// Malleable HTTP traffic shaping: candidate User-Agent strings, custom request
/// headers, and request URI paths that an HTTP beacon rotates through so its
/// traffic is less uniform.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MalleableHttp {
    /// Candidate User-Agent strings; one is chosen per request.
    pub user_agents: Vec<String>,
    /// Custom request headers as (name, value) pairs.
    pub headers: Vec<(String, String)>,
    /// Candidate request URI paths, e.g. "/api/v1/status".
    pub uris: Vec<String>,
}

impl MalleableHttp {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a candidate User-Agent string.
    pub fn user_agent(mut self, ua: impl Into<String>) -> Self {
        self.user_agents.push(ua.into());
        self
    }

    /// Add a custom request header.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Add a candidate request URI path.
    pub fn uri(mut self, uri: impl Into<String>) -> Self {
        self.uris.push(uri.into());
        self
    }

    /// Pick a User-Agent at random from the configured set, or `None` when none
    /// is configured.
    pub fn random_user_agent(&self) -> Option<&str> {
        self.user_agents.choose(&mut rand::thread_rng()).map(|s| s.as_str())
    }

    /// The configured headers, in insertion order.
    pub fn build_headers(&self) -> Vec<(String, String)> {
        self.headers.clone()
    }

    /// Pick a request URI at random from the configured set, or `None` when none
    /// is configured.
    pub fn random_uri(&self) -> Option<&str> {
        self.uris.choose(&mut rand::thread_rng()).map(|s| s.as_str())
    }

    /// True when no shaping is configured at all.
    pub fn is_empty(&self) -> bool {
        self.user_agents.is_empty() && self.headers.is_empty() && self.uris.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct C2Profile {
    pub transport: Transport,
    pub platform: String,
    pub arch: String,
    pub host: String,
    pub port: u16,
    /// Reversible encoder requested for the payload; recorded and carried into
    /// the build. Applying it is the job of the source-obfuscation layer.
    pub encoder: Option<String>,
    /// Obfuscation level requested; recorded and carried into the build.
    pub obfuscate: Option<String>,
    /// Optional kill date in YYYY-MM-DD form. Recorded; not yet enforced by the runtime.
    pub kill_date: Option<String>,
    /// Lower bound of the beacon sleep interval, in milliseconds.
    pub sleep_min_ms: u64,
    /// Upper bound of the beacon sleep interval, in milliseconds.
    pub sleep_max_ms: u64,
    /// Malleable HTTP shaping (User-Agent, headers, paths). `None` means no
    /// shaping, which keeps existing profiles byte-for-byte unchanged.
    #[serde(default)]
    pub http: Option<MalleableHttp>,
}

impl Default for C2Profile {
    fn default() -> Self {
        C2Profile {
            transport: Transport::Https,
            platform: "windows".to_string(),
            arch: "x86_64".to_string(),
            host: "127.0.0.1".to_string(),
            port: 443,
            encoder: None,
            obfuscate: None,
            kill_date: None,
            sleep_min_ms: 1000,
            sleep_max_ms: 5000,
            http: None,
        }
    }
}

impl C2Profile {
    /// Draw a jittered sleep duration uniformly from `[sleep_min_ms, sleep_max_ms]`.
    pub fn jittered_sleep_ms(&self) -> u64 {
        let (lo, hi) = if self.sleep_min_ms <= self.sleep_max_ms {
            (self.sleep_min_ms, self.sleep_max_ms)
        } else {
            (self.sleep_max_ms, self.sleep_min_ms)
        };
        if hi <= lo {
            lo
        } else {
            rand::thread_rng().gen_range(lo..=hi)
        }
    }
}

#[derive(Debug, Clone)]
pub struct C2ProfileBuilder {
    profile: C2Profile,
}

impl C2ProfileBuilder {
    pub fn new(transport: Transport) -> Self {
        C2ProfileBuilder {
            profile: C2Profile {
                transport,
                ..C2Profile::default()
            },
        }
    }

    pub fn platform(mut self, v: impl Into<String>) -> Self {
        self.profile.platform = v.into();
        self
    }

    pub fn arch(mut self, v: impl Into<String>) -> Self {
        self.profile.arch = v.into();
        self
    }

    pub fn host(mut self, v: impl Into<String>) -> Self {
        self.profile.host = v.into();
        self
    }

    pub fn port(mut self, v: u16) -> Self {
        self.profile.port = v;
        self
    }

    pub fn encoder(mut self, v: impl Into<String>) -> Self {
        self.profile.encoder = Some(v.into());
        self
    }

    pub fn obfuscate(mut self, v: impl Into<String>) -> Self {
        self.profile.obfuscate = Some(v.into());
        self
    }

    pub fn kill_date(mut self, v: impl Into<String>) -> Self {
        self.profile.kill_date = Some(v.into());
        self
    }

    pub fn sleep(mut self, min_ms: u64, max_ms: u64) -> Self {
        let (lo, hi) = if min_ms <= max_ms {
            (min_ms, max_ms)
        } else {
            (max_ms, min_ms)
        };
        self.profile.sleep_min_ms = lo;
        self.profile.sleep_max_ms = hi;
        self
    }

    /// Alias of `sleep`: configure the jitter (sleep variance) bounds.
    pub fn jitter(mut self, min_ms: u64, max_ms: u64) -> Self {
        let (lo, hi) = if min_ms <= max_ms {
            (min_ms, max_ms)
        } else {
            (max_ms, min_ms)
        };
        self.profile.sleep_min_ms = lo;
        self.profile.sleep_max_ms = hi;
        self
    }

    /// Add a candidate User-Agent string to the malleable HTTP shaping.
    pub fn user_agent(mut self, ua: impl Into<String>) -> Self {
        self.profile
            .http
            .get_or_insert_with(MalleableHttp::default)
            .user_agents
            .push(ua.into());
        self
    }

    /// Add a custom request header to the malleable HTTP shaping.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.profile
            .http
            .get_or_insert_with(MalleableHttp::default)
            .headers
            .push((name.into(), value.into()));
        self
    }

    /// Add a candidate request URI path to the malleable HTTP shaping.
    pub fn uri(mut self, uri: impl Into<String>) -> Self {
        self.profile
            .http
            .get_or_insert_with(MalleableHttp::default)
            .uris
            .push(uri.into());
        self
    }

    /// Set the full malleable HTTP shaping block.
    pub fn http(mut self, shaping: MalleableHttp) -> Self {
        self.profile.http = Some(shaping);
        self
    }

    pub fn build(self) -> C2Profile {
        self.profile
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_profile_has_no_http_shaping() {
        assert!(C2Profile::default().http.is_none());
    }

    #[test]
    fn builder_accumulates_http_shaping() {
        let p = C2ProfileBuilder::new(Transport::Https)
            .user_agent("UA-A")
            .user_agent("UA-B")
            .header("X-Custom", "1")
            .uri("/api/v1")
            .uri("/status")
            .build();
        let http = p.http.expect("http shaping is set");
        assert_eq!(http.user_agents, vec!["UA-A", "UA-B"]);
        assert_eq!(http.headers, vec![("X-Custom".to_string(), "1".to_string())]);
        assert_eq!(http.uris, vec!["/api/v1", "/status"]);
        assert!(!http.is_empty());
    }

    #[test]
    fn selection_stays_within_configured_sets() {
        let http = MalleableHttp::new()
            .user_agent("UA-A")
            .user_agent("UA-B")
            .uri("/a")
            .uri("/b")
            .uri("/c");
        for _ in 0..100 {
            assert!(matches!(http.random_user_agent(), Some("UA-A") | Some("UA-B")));
            assert!(matches!(http.random_uri(), Some("/a") | Some("/b") | Some("/c")));
        }
        assert_eq!(http.build_headers().len(), 0);
    }

    #[test]
    fn empty_shaping_selects_nothing() {
        let http = MalleableHttp::default();
        assert!(http.random_user_agent().is_none());
        assert!(http.random_uri().is_none());
        assert!(http.is_empty());
    }

    #[test]
    fn jittered_sleep_stays_within_bounds() {
        let p = C2ProfileBuilder::new(Transport::Https).sleep(100, 200).build();
        for _ in 0..500 {
            let s = p.jittered_sleep_ms();
            assert!((100..=200).contains(&s), "sleep {s} outside 100..=200");
        }
    }

    #[test]
    fn jitter_handles_reversed_and_equal_bounds() {
        let reversed = C2ProfileBuilder::new(Transport::Https).sleep(200, 100).build();
        assert_eq!(reversed.sleep_min_ms, 100);
        assert_eq!(reversed.sleep_max_ms, 200);
        let equal = C2ProfileBuilder::new(Transport::Https).jitter(50, 50).build();
        for _ in 0..20 {
            assert_eq!(equal.jittered_sleep_ms(), 50);
        }
    }

    #[test]
    fn malleable_http_serde_roundtrip() {
        let http = MalleableHttp::new()
            .user_agent("UA-A")
            .header("Accept", "application/json")
            .uri("/api/v1");
        let json = serde_json::to_string(&http).unwrap();
        let back: MalleableHttp = serde_json::from_str(&json).unwrap();
        assert_eq!(back.user_agents, http.user_agents);
        assert_eq!(back.headers, http.headers);
        assert_eq!(back.uris, http.uris);
    }

    #[test]
    fn profile_serde_backward_compatible_without_http_field() {
        let json = r#"{"transport":"https","platform":"windows","arch":"x86_64","host":"127.0.0.1","port":443,"encoder":null,"obfuscate":null,"kill_date":null,"sleep_min_ms":1000,"sleep_max_ms":5000}"#;
        let p: C2Profile = serde_json::from_str(json).unwrap();
        assert!(p.http.is_none());
    }
}
