//! Transport names behind one interface. HTTPS and mTLS are implemented; DNS
//! and WireGuard are recognised and report an honest "not implemented" error.

use std::str::FromStr;

use serde::{Deserialize, Serialize};

use super::error::C2Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Https,
    Mtls,
    Dns,
    WireGuard,
}

impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Https => "https",
            Transport::Mtls => "mtls",
            Transport::Dns => "dns",
            Transport::WireGuard => "wireguard",
        }
    }

    /// Whether this transport has a working listener and implant behind it.
    pub fn is_supported(self) -> bool {
        matches!(self, Transport::Https | Transport::Mtls)
    }
}

impl FromStr for Transport {
    type Err = C2Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "https" | "tls" => Ok(Transport::Https),
            "mtls" => Ok(Transport::Mtls),
            "dns" => Ok(Transport::Dns),
            "wireguard" | "wire-guard" | "wg" => Ok(Transport::WireGuard),
            other => Err(C2Error::TransportUnsupported(other.to_string())),
        }
    }
}
