//! Unique per-build asymmetric keys and the challenge-response primitives the
//! listener and implant use to authenticate one another.

use rand::RngCore;
use secp256k1::{Message, PublicKey, Secp256k1, SecretKey};
use sha2::{Digest, Sha256};

use super::error::C2Error;

/// A freshly generated implant identity key (secp256k1, 32-byte private key).
#[derive(Debug, Clone)]
pub struct ImplantKey {
    /// 33-byte compressed public key.
    pub public_key_der: Vec<u8>,
    /// 64 hex characters.
    pub private_key_hex: String,
    /// SHA-256 of the public key, hex encoded.
    pub fingerprint: String,
}

/// Generate a fresh keypair. Every call draws a new secret from the OS RNG, so
/// two builds never share a key.
pub fn generate_implant_key() -> Result<ImplantKey, C2Error> {
    let secp = Secp256k1::new();
    let secret = generate_secret();
    let public = PublicKey::from_secret_key(&secp, &secret);
    let public_key_der = public.serialize().to_vec();
    let private_key_hex = hex::encode(secret.secret_bytes());
    let fingerprint = fingerprint_of_public(&public_key_der);
    Ok(ImplantKey {
        public_key_der,
        private_key_hex,
        fingerprint,
    })
}

/// Derive the public key and fingerprint from a stored private key hex string.
pub fn public_from_private(private_key_hex: &str) -> Result<(Vec<u8>, String), C2Error> {
    let bytes = hex::decode(private_key_hex).map_err(|e| C2Error::Config(e.to_string()))?;
    let secret = SecretKey::from_slice(&bytes)?;
    let secp = Secp256k1::new();
    let public = PublicKey::from_secret_key(&secp, &secret);
    let der = public.serialize().to_vec();
    let fingerprint = fingerprint_of_public(&der);
    Ok((der, fingerprint))
}

pub fn fingerprint_of_public(public_key_der: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(public_key_der);
    hex::encode(h.finalize())
}

/// Sign a 32-byte nonce with the given private key, returning the compact
/// signature as hex.
pub fn sign_nonce(private_key_hex: &str, nonce: &[u8; 32]) -> Result<String, C2Error> {
    let bytes = hex::decode(private_key_hex).map_err(|e| C2Error::Config(e.to_string()))?;
    let secret = SecretKey::from_slice(&bytes)?;
    let secp = Secp256k1::new();
    let msg = Message::from_slice(nonce)?;
    let sig = secp.sign_ecdsa(&msg, &secret);
    Ok(hex::encode(sig.serialize_compact()))
}

/// Verify a compact signature over a 32-byte nonce against a public key.
pub fn verify_nonce(public_key_der: &[u8], nonce: &[u8; 32], signature_hex: &str) -> bool {
    let public = match PublicKey::from_slice(public_key_der) {
        Ok(p) => p,
        Err(_) => return false,
    };
    let sig_bytes = match hex::decode(signature_hex) {
        Ok(b) => b,
        Err(_) => return false,
    };
    let sig = match secp256k1::ecdsa::Signature::from_compact(&sig_bytes) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let secp = Secp256k1::new();
    match Message::from_slice(nonce) {
        Ok(msg) => secp.verify_ecdsa(&msg, &sig, &public).is_ok(),
        Err(_) => false,
    }
}

/// Draw a uniformly random 32-byte nonce.
pub fn random_nonce() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes
}

/// Draw a random lowercase-hex identifier of `n_bytes` of entropy.
pub fn random_hex_id(n_bytes: usize) -> String {
    let mut bytes = vec![0u8; n_bytes];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn generate_secret() -> SecretKey {
    let mut rng = rand::thread_rng();
    loop {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        if let Ok(secret) = SecretKey::from_slice(&bytes) {
            return secret;
        }
    }
}
