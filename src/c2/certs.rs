//! TLS identity material for the listener and the implants it builds.
//!
//! HTTPS uses a self-signed server certificate that the implant pins. mTLS uses
//! a CA plus server and client certificates so both ends verify the other.

use rcgen::{BasicConstraints, Certificate, CertificateParams, DnType, IsCa};
use sha2::{Digest, Sha256};

use super::error::C2Error;
use super::transport::Transport;

#[derive(Debug, Clone)]
pub struct ServerIdentity {
    pub transport: Transport,
    pub server_cert_der: Vec<u8>,
    pub server_key_der: Vec<u8>,
    pub server_cert_pem: String,
    pub server_key_pem: String,
    pub server_fingerprint: String,
    pub ca_cert_der: Option<Vec<u8>>,
    pub ca_cert_pem: Option<String>,
    pub client_cert_der: Option<Vec<u8>>,
    pub client_key_der: Option<Vec<u8>>,
    pub client_cert_pem: Option<String>,
    pub client_key_pem: Option<String>,
}

impl ServerIdentity {
    /// Generate fresh certificate material for the given transport.
    pub fn generate(transport: Transport) -> Result<Self, C2Error> {
        match transport {
            Transport::Https => {
                let server = leaf("talon-server", &["localhost", "127.0.0.1"])?;
                let server_cert_der = server.serialize_der()?;
                let server_key_der = server.serialize_private_key_der();
                let server_cert_pem = server.serialize_pem()?;
                let server_key_pem = server.serialize_private_key_pem();
                let server_fingerprint = sha256_hex(&server_cert_der);
                Ok(ServerIdentity {
                    transport,
                    server_cert_der,
                    server_key_der,
                    server_cert_pem,
                    server_key_pem,
                    server_fingerprint,
                    ca_cert_der: None,
                    ca_cert_pem: None,
                    client_cert_der: None,
                    client_key_der: None,
                    client_cert_pem: None,
                    client_key_pem: None,
                })
            }
            Transport::Mtls => {
                let ca = ca("talon-ca")?;
                let server = leaf("talon-server", &["localhost", "127.0.0.1"])?;
                let client = leaf("talon-implant", &["localhost"])?;
                let ca_cert_der = ca.serialize_der()?;
                let server_cert_der = server.serialize_der_with_signer(&ca)?;
                let client_cert_der = client.serialize_der_with_signer(&ca)?;
                let server_key_der = server.serialize_private_key_der();
                let client_key_der = client.serialize_private_key_der();
                let server_cert_pem = server.serialize_pem_with_signer(&ca)?;
                let client_cert_pem = client.serialize_pem_with_signer(&ca)?;
                let server_key_pem = server.serialize_private_key_pem();
                let client_key_pem = client.serialize_private_key_pem();
                let ca_cert_pem = ca.serialize_pem()?;
                let server_fingerprint = sha256_hex(&server_cert_der);
                Ok(ServerIdentity {
                    transport,
                    server_cert_der,
                    server_key_der,
                    server_cert_pem,
                    server_key_pem,
                    server_fingerprint,
                    ca_cert_der: Some(ca_cert_der),
                    ca_cert_pem: Some(ca_cert_pem),
                    client_cert_der: Some(client_cert_der),
                    client_key_der: Some(client_key_der),
                    client_cert_pem: Some(client_cert_pem),
                    client_key_pem: Some(client_key_pem),
                })
            }
            other => Err(C2Error::NotImplemented {
                feature: other.as_str().to_string(),
                missing: "a TLS listener (only https and mtls are implemented)".to_string(),
            }),
        }
    }
}

fn ca(name: &str) -> Result<Certificate, C2Error> {
    let mut params = CertificateParams::new(Vec::<String>::new());
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, name);
    Ok(Certificate::from_params(params)?)
}

fn leaf(name: &str, sans: &[&str]) -> Result<Certificate, C2Error> {
    let mut params = CertificateParams::new(sans.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    params.is_ca = IsCa::NoCa;
    params.distinguished_name.push(DnType::CommonName, name);
    Ok(Certificate::from_params(params)?)
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}
