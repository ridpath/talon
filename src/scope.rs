//! What a script is allowed to touch.
//!
//! A penetration test has a scope: the hosts the client agreed to. A script
//! that dials anything is a liability, so `scope(...)` declares the list and
//! every dial is checked against it before a socket is opened.
//!
//! With no scope declared, everything is allowed, because that is what every
//! existing script expects. Declaring a scope is the change, and it is one line.
//!
//! A scope entry is one of:
//!
//! - `example.com` - that host, any port
//! - `example.com:443` - that host and port
//! - `*.example.com` - any host under it, not `example.com` itself
//! - `10.0.0.0/8` - any address in that network
//! - `127.0.0.1` - that address

/// A declared list of what may be dialled.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    entries: Vec<String>,
}

impl Scope {
    /// Build a scope from the entries a script declared.
    pub fn new(entries: &[String]) -> Self {
        Scope {
            entries: entries
                .iter()
                .map(|entry| entry.trim().to_ascii_lowercase())
                .filter(|entry| !entry.is_empty())
                .collect(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> &[String] {
        &self.entries
    }

    /// Whether a dial to `host:port` is inside the scope.
    ///
    /// An empty scope permits everything, which is the behaviour a script that
    /// never called `scope()` had before this existed.
    pub fn permits(&self, host: &str, port: u16) -> bool {
        if self.entries.is_empty() {
            return true;
        }
        let host = host.trim().to_ascii_lowercase();
        self.entries
            .iter()
            .any(|entry| matches_entry(entry, &host, port))
    }
}

fn matches_entry(entry: &str, host: &str, port: u16) -> bool {
    // A network in CIDR form matches any address inside it.
    if let Some((network, bits)) = entry.split_once('/') {
        if let (Ok(network), Ok(bits)) = (network.parse::<std::net::IpAddr>(), bits.parse::<u8>()) {
            if let Ok(address) = host.parse::<std::net::IpAddr>() {
                return in_network(network, bits, address);
            }
        }
        return false;
    }

    // A host and port entry matches only that port.
    if let Some((entry_host, entry_port)) = entry.rsplit_once(':') {
        if let Ok(entry_port) = entry_port.parse::<u16>() {
            return entry_port == port && matches_host(entry_host, host);
        }
    }

    matches_host(entry, host)
}

fn matches_host(pattern: &str, host: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        // `*.example.com` covers a subdomain, not the domain itself.
        return host.len() > suffix.len() + 1
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.';
    }
    pattern == host
}

fn in_network(network: std::net::IpAddr, bits: u8, address: std::net::IpAddr) -> bool {
    match (network, address) {
        (std::net::IpAddr::V4(network), std::net::IpAddr::V4(address)) => {
            if bits > 32 {
                return false;
            }
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            (u32::from(network) & mask) == (u32::from(address) & mask)
        }
        (std::net::IpAddr::V6(network), std::net::IpAddr::V6(address)) => {
            if bits > 128 {
                return false;
            }
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            (u128::from(network) & mask) == (u128::from(address) & mask)
        }
        _ => false,
    }
}
