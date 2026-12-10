//! rustls configuration for the listener (server) and the implant (client).

use std::sync::Arc;

use rustls::{Certificate, ClientConfig, PrivateKey, RootCertStore, ServerConfig};

use super::certs::ServerIdentity;
use super::config::ImplantConfig;
use super::error::C2Error;

pub(crate) fn server_config(identity: &ServerIdentity) -> Result<Arc<ServerConfig>, C2Error> {
    let certs = vec![Certificate(identity.server_cert_der.clone())];
    let key = PrivateKey(identity.server_key_der.clone());
    let builder = ServerConfig::builder().with_safe_defaults();
    let config = match &identity.ca_cert_der {
        Some(ca_der) => {
            let mut roots = RootCertStore::empty();
            roots.add(&Certificate(ca_der.clone()))?;
            let verifier = rustls::server::AllowAnyAuthenticatedClient::new(roots).boxed();
            builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)?
        }
        None => builder.with_no_client_auth().with_single_cert(certs, key)?,
    };
    Ok(Arc::new(config))
}

pub(crate) fn client_config(cfg: &ImplantConfig) -> Result<Arc<ClientConfig>, C2Error> {
    let builder = ClientConfig::builder().with_safe_defaults();
    match (&cfg.server_cert_b64, &cfg.ca_cert_b64) {
        (Some(server_b64), _) => {
            let mut roots = RootCertStore::empty();
            roots.add(&Certificate(b64_decode(server_b64, "server certificate")?))?;
            Ok(Arc::new(
                builder.with_root_certificates(roots).with_no_client_auth(),
            ))
        }
        (None, Some(ca_b64)) => {
            let mut roots = RootCertStore::empty();
            roots.add(&Certificate(b64_decode(ca_b64, "CA certificate")?))?;
            let client_cert_b64 = cfg
                .client_cert_b64
                .as_ref()
                .ok_or_else(|| C2Error::Config("mTLS requires a client certificate".to_string()))?;
            let client_key_b64 = cfg
                .client_key_b64
                .as_ref()
                .ok_or_else(|| C2Error::Config("mTLS requires a client private key".to_string()))?;
            let client_cert_der = b64_decode(client_cert_b64, "client certificate")?;
            let client_key_der = b64_decode(client_key_b64, "client private key")?;
            let config = builder
                .with_root_certificates(roots)
                .with_client_auth_cert(
                    vec![Certificate(client_cert_der)],
                    PrivateKey(client_key_der),
                )?;
            Ok(Arc::new(config))
        }
        _ => Err(C2Error::Config(
            "transport requires a server certificate or CA".to_string(),
        )),
    }
}

fn b64_decode(s: &str, what: &str) -> Result<Vec<u8>, C2Error> {
    base64::decode(s).map_err(|e| C2Error::Config(format!("{what}: {e}")))
}
