//! The serialised configuration embedded in an implant binary.

use serde::{Deserialize, Serialize};

use super::profile::MalleableHttp;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImplantConfig {
    pub transport: String,
    pub platform: String,
    pub arch: String,
    pub host: String,
    pub port: u16,
    /// The implant's own secp256k1 private key, hex encoded.
    pub private_key_hex: String,
    /// HTTPS: the exact server certificate to trust, base64 DER.
    pub server_cert_b64: Option<String>,
    /// mTLS: the CA certificate used to verify the server, base64 DER.
    pub ca_cert_b64: Option<String>,
    /// mTLS: the implant's client certificate, base64 DER.
    pub client_cert_b64: Option<String>,
    /// mTLS: the implant's client private key (PKCS#8), base64 DER.
    pub client_key_b64: Option<String>,
    pub kill_date: Option<String>,
    pub sleep_min_ms: u64,
    pub sleep_max_ms: u64,
    pub encoder: Option<String>,
    pub obfuscate: Option<String>,
    /// Malleable HTTP shaping, carried into the build for the beaconing layer.
    #[serde(default)]
    pub http: Option<MalleableHttp>,
    pub build_id: String,
}
