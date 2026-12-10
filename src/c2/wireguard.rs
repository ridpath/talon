//! WireGuard transport primitives for the C2 subsystem.
//!
//! This module implements the parts of a WireGuard channel that can be built
//! and verified without a live tunnel:
//!
//!   - X25519 keypair generation (static and ephemeral keys);
//!   - the X25519 shared-secret derivation (RFC 7748);
//!   - WireGuard message framing (the 4-byte header, handshake-initiation and
//!     handshake-response messages, and transport-data messages).
//!
//! What is NOT implemented here, and is reported as an explicit error rather
//! than faked:
//!
//!   - a UDP socket and a TUN network interface, so there is no live tunnel;
//!   - the Noise IKpsk2 handshake transcript (chaining key, hash, MAC1/MAC2);
//!   - the ChaCha20-Poly1305 AEAD used to encrypt handshake and transport data
//!     (the `encrypted_*` fields are carried as opaque bytes).
//!
//! `WireGuardTransport::send` and `WireGuardTransport::receive` return an
//! honest error naming those missing pieces; they never fabricate a roundtrip.

use rand::RngCore;

use curve25519_dalek::montgomery::MontgomeryPoint;

/// Length in bytes of a Curve25519 (X25519) key or shared secret.
pub const KEY_LEN: usize = 32;

/// Length in bytes of the fixed message header: one type byte plus three
/// reserved zero bytes.
pub const MESSAGE_HEADER_LEN: usize = 4;

/// Length in bytes of a MAC1/MAC2 field (the first half of a keyed BLAKE2s).
pub const MAC_LEN: usize = 16;

/// Length in bytes of the encrypted-static field (32-byte static key + 16-byte
/// AEAD tag).
pub const ENCRYPTED_STATIC_LEN: usize = 48;

/// Length in bytes of the encrypted-timestamp field (12-byte timestamp + 16-byte
/// AEAD tag).
pub const ENCRYPTED_TIMESTAMP_LEN: usize = 28;

/// Length in bytes of the encrypted-empty field (no plaintext + 16-byte tag).
pub const ENCRYPTED_EMPTY_LEN: usize = 16;

/// Full length of a handshake-initiation message carrying both MACs.
pub const HANDSHAKE_INITIATION_LEN: usize = 148;

/// Full length of a handshake-response message carrying both MACs.
pub const HANDSHAKE_RESPONSE_LEN: usize = 92;

/// The four WireGuard message types, as the first byte of the header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageType {
    HandshakeInitiation = 1,
    HandshakeResponse = 2,
    CookieReply = 3,
    TransportData = 4,
}

impl MessageType {
    pub fn from_u8(v: u8) -> Result<Self, String> {
        match v {
            1 => Ok(MessageType::HandshakeInitiation),
            2 => Ok(MessageType::HandshakeResponse),
            3 => Ok(MessageType::CookieReply),
            4 => Ok(MessageType::TransportData),
            other => Err(format!("unknown WireGuard message type {other}")),
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// A freshly generated X25519 keypair. Static and ephemeral keys are the same
/// kind of object; the call site decides which role it plays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireGuardKeypair {
    /// 32-byte private scalar, stored raw. X25519 clamps it at use time.
    pub private_key: [u8; KEY_LEN],
    /// 32-byte public key (the X25519 basepoint multiplied by the clamped scalar).
    pub public_key: [u8; KEY_LEN],
}

impl WireGuardKeypair {
    /// Generate a fresh keypair from the OS RNG. Every call draws new bytes, so
    /// two calls never share a key.
    pub fn generate() -> Self {
        let mut private_key = [0u8; KEY_LEN];
        rand::thread_rng().fill_bytes(&mut private_key);
        Self::from_private(private_key)
    }

    /// Generate a static keypair; same operation as `generate`, named for the
    /// handshake role it fills.
    pub fn generate_static() -> Self {
        Self::generate()
    }

    /// Generate an ephemeral keypair; same operation as `generate`, named for
    /// the handshake role it fills.
    pub fn generate_ephemeral() -> Self {
        Self::generate()
    }

    /// Reconstruct a keypair from an existing 32-byte private key.
    pub fn from_private(private_key: [u8; KEY_LEN]) -> Self {
        let public_key = public_from_private(&private_key);
        WireGuardKeypair {
            private_key,
            public_key,
        }
    }

    /// Reconstruct a keypair from a 64-character lowercase hex private key.
    pub fn from_private_hex(s: &str) -> Result<Self, String> {
        let bytes = hex::decode(s).map_err(|e| format!("invalid private key hex: {e}"))?;
        if bytes.len() != KEY_LEN {
            return Err(format!(
                "private key must be {KEY_LEN} bytes, got {}",
                bytes.len()
            ));
        }
        let mut private_key = [0u8; KEY_LEN];
        private_key.copy_from_slice(&bytes);
        Ok(Self::from_private(private_key))
    }

    /// The private key as lowercase hex.
    pub fn private_hex(&self) -> String {
        hex::encode(self.private_key)
    }

    /// The public key as lowercase hex.
    pub fn public_hex(&self) -> String {
        hex::encode(self.public_key)
    }
}

/// Derive the X25519 public key for a raw private key (RFC 7748).
pub fn public_from_private(private_key: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    MontgomeryPoint::mul_base_clamped(*private_key).to_bytes()
}

/// Derive the X25519 shared secret from our private key and a peer public key.
///
/// Rejects the all-zero result, which a low-order peer public key would
/// otherwise force (a known X25519 pitfall).
pub fn shared_secret(
    private_key: &[u8; KEY_LEN],
    peer_public_key: &[u8; KEY_LEN],
) -> Result<[u8; KEY_LEN], String> {
    let secret = MontgomeryPoint(*peer_public_key)
        .mul_clamped(*private_key)
        .to_bytes();
    if secret.iter().all(|&b| b == 0) {
        return Err(
            "X25519 shared secret is all-zero; the peer public key is a low-order point"
                .to_string(),
        );
    }
    Ok(secret)
}

/// Frame the 4-byte header for a message type. The three reserved bytes are zero.
pub fn frame_header(message_type: MessageType) -> [u8; MESSAGE_HEADER_LEN] {
    [message_type.as_u8(), 0, 0, 0]
}

/// Parse a message header, enforcing the reserved-zero bytes and a known type.
pub fn parse_header(bytes: &[u8]) -> Result<MessageType, String> {
    if bytes.len() < MESSAGE_HEADER_LEN {
        return Err(format!(
            "message is {} bytes, shorter than the {MESSAGE_HEADER_LEN}-byte header",
            bytes.len()
        ));
    }
    if bytes[1] != 0 || bytes[2] != 0 || bytes[3] != 0 {
        return Err("WireGuard message reserved bytes must be zero".to_string());
    }
    MessageType::from_u8(bytes[0])
}

/// A transport-data message: the only message that moves encrypted C2 payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportData {
    /// The sender's receiver index, used by the peer to look up its keypair.
    pub receiver_index: u32,
    /// Monotonically increasing counter, the AEAD nonce input.
    pub counter: u64,
    /// The encrypted encapsulated packet. Opaque here: applying the
    /// ChaCha20-Poly1305 AEAD is part of the not-yet-built live tunnel.
    pub encrypted_payload: Vec<u8>,
}

impl TransportData {
    /// Serialize into header + receiver index + counter + encrypted payload.
    pub fn serialize(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(MESSAGE_HEADER_LEN + 4 + 8 + self.encrypted_payload.len());
        out.extend_from_slice(&frame_header(MessageType::TransportData));
        out.extend_from_slice(&self.receiver_index.to_le_bytes());
        out.extend_from_slice(&self.counter.to_le_bytes());
        out.extend_from_slice(&self.encrypted_payload);
        out
    }

    /// Parse a transport-data message, validating the header and minimum length.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let header = parse_header(bytes)?;
        if header != MessageType::TransportData {
            return Err(format!(
                "expected a transport-data message, got type {}",
                header.as_u8()
            ));
        }
        if bytes.len() < MESSAGE_HEADER_LEN + 4 + 8 {
            return Err(format!(
                "transport-data message is {} bytes, shorter than the {}-byte fixed prefix",
                bytes.len(),
                MESSAGE_HEADER_LEN + 4 + 8
            ));
        }
        let receiver_index = u32_at(bytes, MESSAGE_HEADER_LEN)?;
        let counter = u64_at(bytes, MESSAGE_HEADER_LEN + 4)?;
        let encrypted_payload = bytes[MESSAGE_HEADER_LEN + 4 + 8..].to_vec();
        Ok(TransportData {
            receiver_index,
            counter,
            encrypted_payload,
        })
    }
}

/// A handshake-initiation message (type 1), first message of the Noise IKpsk2
/// handshake. The `encrypted_*` fields are carried as opaque bytes because the
/// AEAD and the handshake key schedule are not implemented here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeInitiation {
    pub sender_index: u32,
    pub ephemeral: [u8; KEY_LEN],
    pub encrypted_static: [u8; ENCRYPTED_STATIC_LEN],
    pub encrypted_timestamp: [u8; ENCRYPTED_TIMESTAMP_LEN],
    pub mac1: [u8; MAC_LEN],
    /// Present only when the responder has a cookie for this initiator.
    pub mac2: Option<[u8; MAC_LEN]>,
}

impl HandshakeInitiation {
    /// Serialize; the trailing MAC2 is omitted when absent, so the message is
    /// 132 bytes without it and 148 bytes with it.
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HANDSHAKE_INITIATION_LEN);
        out.extend_from_slice(&frame_header(MessageType::HandshakeInitiation));
        out.extend_from_slice(&self.sender_index.to_le_bytes());
        out.extend_from_slice(&self.ephemeral);
        out.extend_from_slice(&self.encrypted_static);
        out.extend_from_slice(&self.encrypted_timestamp);
        out.extend_from_slice(&self.mac1);
        if let Some(mac2) = self.mac2 {
            out.extend_from_slice(&mac2);
        }
        out
    }

    /// Parse a handshake-initiation message, accepting 132 or 148 bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if parse_header(bytes)? != MessageType::HandshakeInitiation {
            return Err("expected a handshake-initiation message".to_string());
        }
        let mac2 = match bytes.len() {
            132 => None,
            148 => Some(arr::<MAC_LEN>(bytes, 132)?),
            n => {
                return Err(format!(
                    "handshake-initiation message is {n} bytes, expected 132 or 148"
                ))
            }
        };
        Ok(HandshakeInitiation {
            sender_index: u32_at(bytes, MESSAGE_HEADER_LEN)?,
            ephemeral: arr::<KEY_LEN>(bytes, MESSAGE_HEADER_LEN + 4)?,
            encrypted_static: arr::<ENCRYPTED_STATIC_LEN>(bytes, MESSAGE_HEADER_LEN + 4 + KEY_LEN)?,
            encrypted_timestamp: arr::<ENCRYPTED_TIMESTAMP_LEN>(
                bytes,
                MESSAGE_HEADER_LEN + 4 + KEY_LEN + ENCRYPTED_STATIC_LEN,
            )?,
            mac1: arr::<MAC_LEN>(
                bytes,
                MESSAGE_HEADER_LEN + 4 + KEY_LEN + ENCRYPTED_STATIC_LEN + ENCRYPTED_TIMESTAMP_LEN,
            )?,
            mac2,
        })
    }
}

/// A handshake-response message (type 2), second message of the Noise IKpsk2
/// handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeResponse {
    pub sender_index: u32,
    pub receiver_index: u32,
    pub ephemeral: [u8; KEY_LEN],
    pub encrypted_empty: [u8; ENCRYPTED_EMPTY_LEN],
    pub mac1: [u8; MAC_LEN],
    /// Present only when the initiator's first message carried a MAC2.
    pub mac2: Option<[u8; MAC_LEN]>,
}

impl HandshakeResponse {
    /// Serialize; the trailing MAC2 is omitted when absent, so the message is
    /// 76 bytes without it and 92 bytes with it.
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HANDSHAKE_RESPONSE_LEN);
        out.extend_from_slice(&frame_header(MessageType::HandshakeResponse));
        out.extend_from_slice(&self.sender_index.to_le_bytes());
        out.extend_from_slice(&self.receiver_index.to_le_bytes());
        out.extend_from_slice(&self.ephemeral);
        out.extend_from_slice(&self.encrypted_empty);
        out.extend_from_slice(&self.mac1);
        if let Some(mac2) = self.mac2 {
            out.extend_from_slice(&mac2);
        }
        out
    }

    /// Parse a handshake-response message, accepting 76 or 92 bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if parse_header(bytes)? != MessageType::HandshakeResponse {
            return Err("expected a handshake-response message".to_string());
        }
        let mac2 = match bytes.len() {
            76 => None,
            92 => Some(arr::<MAC_LEN>(bytes, 76)?),
            n => {
                return Err(format!(
                    "handshake-response message is {n} bytes, expected 76 or 92"
                ))
            }
        };
        Ok(HandshakeResponse {
            sender_index: u32_at(bytes, MESSAGE_HEADER_LEN)?,
            receiver_index: u32_at(bytes, MESSAGE_HEADER_LEN + 4)?,
            ephemeral: arr::<KEY_LEN>(bytes, MESSAGE_HEADER_LEN + 8)?,
            encrypted_empty: arr::<ENCRYPTED_EMPTY_LEN>(bytes, MESSAGE_HEADER_LEN + 8 + KEY_LEN)?,
            mac1: arr::<MAC_LEN>(
                bytes,
                MESSAGE_HEADER_LEN + 8 + KEY_LEN + ENCRYPTED_EMPTY_LEN,
            )?,
            mac2,
        })
    }
}

/// The missing-live-tunnel error shared by `send` and `receive`.
const NO_LIVE_TUNNEL: &str = "WireGuard transport requires a live tunnel: a UDP socket, a completed Noise IKpsk2 handshake (chaining key, MAC1/MAC2, ChaCha20-Poly1305 AEAD), and a TUN network interface are not implemented; only X25519 key generation, shared-secret derivation, and message framing are available";

/// Documents the WireGuard send/receive flow of a C2 channel.
///
/// The key generation, shared-secret derivation, and message framing in this
/// module are implemented; the methods that would move bytes over a tunnel
/// return an honest error naming what is missing, never a fake result.
#[derive(Debug, Clone)]
pub struct WireGuardTransport {
    /// Our static identity keypair.
    pub static_keypair: WireGuardKeypair,
    /// The peer's static public key, once configured out-of-band.
    pub peer_public_key: Option<[u8; KEY_LEN]>,
    /// The peer endpoint as "host:port". Recorded; unused without a UDP socket.
    pub endpoint: Option<String>,
}

impl Default for WireGuardTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl WireGuardTransport {
    /// Create a transport with a freshly generated static keypair and no peer.
    pub fn new() -> Self {
        WireGuardTransport {
            static_keypair: WireGuardKeypair::generate(),
            peer_public_key: None,
            endpoint: None,
        }
    }

    /// Create a transport around a specific static keypair (deterministic tests).
    pub fn with_keypair(static_keypair: WireGuardKeypair) -> Self {
        WireGuardTransport {
            static_keypair,
            peer_public_key: None,
            endpoint: None,
        }
    }

    /// Configure the peer's static public key and endpoint.
    pub fn set_peer(&mut self, public_key: [u8; KEY_LEN], endpoint: &str) {
        self.peer_public_key = Some(public_key);
        self.endpoint = Some(endpoint.to_string());
    }

    /// Derive the X25519 shared secret with the configured peer (implemented).
    pub fn shared_secret(&self) -> Result<[u8; KEY_LEN], String> {
        let peer = self
            .peer_public_key
            .ok_or_else(|| "no peer public key configured".to_string())?;
        shared_secret(&self.static_keypair.private_key, &peer)
    }

    /// Frame a transport-data message for this channel (implemented).
    pub fn frame_transport_data(
        &self,
        receiver_index: u32,
        counter: u64,
        encrypted_payload: &[u8],
    ) -> Vec<u8> {
        TransportData {
            receiver_index,
            counter,
            encrypted_payload: encrypted_payload.to_vec(),
        }
        .serialize()
    }

    /// Parse a received transport-data message (implemented).
    pub fn parse_transport_data(&self, bytes: &[u8]) -> Result<TransportData, String> {
        TransportData::parse(bytes)
    }

    /// Send `data` through the tunnel. Not implemented: there is no UDP socket
    /// and no completed handshake, so this reports what is missing.
    pub fn send(&self, _data: &[u8]) -> Result<(), String> {
        Err(NO_LIVE_TUNNEL.to_string())
    }

    /// Receive the next payload from the tunnel. Not implemented for the same
    /// reason as `send`.
    pub fn receive(&self) -> Result<Vec<u8>, String> {
        Err(NO_LIVE_TUNNEL.to_string())
    }
}

/// Read a little-endian `u32` from `bytes` at `start`.
fn u32_at(bytes: &[u8], start: usize) -> Result<u32, String> {
    Ok(u32::from_le_bytes(arr::<4>(bytes, start)?))
}

/// Read a little-endian `u64` from `bytes` at `start`.
fn u64_at(bytes: &[u8], start: usize) -> Result<u64, String> {
    Ok(u64::from_le_bytes(arr::<8>(bytes, start)?))
}

/// Copy an `N`-byte slice out of `bytes` at `start`, erroring on short input.
fn arr<const N: usize>(bytes: &[u8], start: usize) -> Result<[u8; N], String> {
    let end = start + N;
    if bytes.len() < end {
        return Err(format!(
            "message is {} bytes, but a field of {N} bytes was expected at offset {start}",
            bytes.len()
        ));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes[start..end]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hx(s: &str) -> [u8; 32] {
        let b = hex::decode(s).unwrap();
        let mut out = [0u8; 32];
        out.copy_from_slice(&b);
        out
    }

    #[test]
    fn rfc7748_public_key_derivation() {
        // RFC 7748 section 6.1, Alice.
        let alice_priv = hx("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_pub = hx("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        assert_eq!(public_from_private(&alice_priv), alice_pub);
    }

    #[test]
    fn rfc7748_shared_secret() {
        let alice_priv = hx("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let bob_priv = hx("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let alice_pub = public_from_private(&alice_priv);
        let bob_pub = public_from_private(&bob_priv);
        let expected = hx("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

        assert_eq!(shared_secret(&alice_priv, &bob_pub).unwrap(), expected);
        assert_eq!(shared_secret(&bob_priv, &alice_pub).unwrap(), expected);
    }

    #[test]
    fn keypair_derive_public_and_hex_roundtrip() {
        let kp = WireGuardKeypair::generate();
        assert_eq!(public_from_private(&kp.private_key), kp.public_key);
        let rebuilt = WireGuardKeypair::from_private_hex(&kp.private_hex()).unwrap();
        assert_eq!(rebuilt, kp);
        assert_eq!(kp.public_hex().len(), 64);
    }

    #[test]
    fn generated_keys_are_unique() {
        let a = WireGuardKeypair::generate();
        let b = WireGuardKeypair::generate();
        assert_ne!(a.private_key, b.private_key);
        assert_ne!(a.public_key, b.public_key);
    }

    #[test]
    fn low_order_peer_is_rejected() {
        // The X25519 basepoint has order l; the identity (all-zero) point and
        // other low-order points force an all-zero shared secret.
        let kp = WireGuardKeypair::generate();
        let zero = [0u8; KEY_LEN];
        assert!(shared_secret(&kp.private_key, &zero).is_err());
    }

    #[test]
    fn header_roundtrip_and_validation() {
        for t in [
            MessageType::HandshakeInitiation,
            MessageType::HandshakeResponse,
            MessageType::CookieReply,
            MessageType::TransportData,
        ] {
            let h = frame_header(t);
            assert_eq!(parse_header(&h).unwrap(), t);
        }
        assert!(parse_header(&[0, 0, 0, 0]).is_err());
        assert!(parse_header(&[1, 1, 0, 0]).is_err());
        assert!(parse_header(&[1]).is_err());
    }

    #[test]
    fn transport_data_framing_roundtrip() {
        let payload = vec![0xabu8; 1400];
        let t = WireGuardTransport::new();
        let framed = t.frame_transport_data(0x11223344, 0x0102030405060708, &payload);
        assert_eq!(framed.len(), MESSAGE_HEADER_LEN + 4 + 8 + payload.len());

        let parsed = t.parse_transport_data(&framed).unwrap();
        assert_eq!(parsed.receiver_index, 0x11223344);
        assert_eq!(parsed.counter, 0x0102030405060708);
        assert_eq!(parsed.encrypted_payload, payload);
    }

    #[test]
    fn transport_data_rejects_short_and_wrong_type() {
        let t = WireGuardTransport::new();
        let framed = t.frame_transport_data(1, 2, b"abc");
        assert!(TransportData::parse(&framed[..12]).is_err());
        // Corrupt the type byte to a handshake type and confirm it is rejected.
        let mut wrong = framed.clone();
        wrong[0] = MessageType::HandshakeInitiation.as_u8();
        assert!(t.parse_transport_data(&wrong).is_err());
    }

    #[test]
    fn handshake_initiation_framing_roundtrip() {
        let kp = WireGuardKeypair::generate_ephemeral();
        let with_mac2 = HandshakeInitiation {
            sender_index: 0xdeadbeef,
            ephemeral: kp.public_key,
            encrypted_static: [0x11; ENCRYPTED_STATIC_LEN],
            encrypted_timestamp: [0x22; ENCRYPTED_TIMESTAMP_LEN],
            mac1: [0x33; MAC_LEN],
            mac2: Some([0x44; MAC_LEN]),
        };
        let bytes = with_mac2.serialize();
        assert_eq!(bytes.len(), 148);
        assert_eq!(HandshakeInitiation::parse(&bytes).unwrap(), with_mac2);

        let mut without_mac2 = with_mac2.clone();
        without_mac2.mac2 = None;
        let bytes = without_mac2.serialize();
        assert_eq!(bytes.len(), 132);
        assert_eq!(HandshakeInitiation::parse(&bytes).unwrap(), without_mac2);
    }

    #[test]
    fn handshake_response_framing_roundtrip() {
        let kp = WireGuardKeypair::generate_ephemeral();
        let with_mac2 = HandshakeResponse {
            sender_index: 0x11111111,
            receiver_index: 0x22222222,
            ephemeral: kp.public_key,
            encrypted_empty: [0x55; ENCRYPTED_EMPTY_LEN],
            mac1: [0x66; MAC_LEN],
            mac2: Some([0x77; MAC_LEN]),
        };
        let bytes = with_mac2.serialize();
        assert_eq!(bytes.len(), 92);
        assert_eq!(HandshakeResponse::parse(&bytes).unwrap(), with_mac2);

        let mut without_mac2 = with_mac2.clone();
        without_mac2.mac2 = None;
        let bytes = without_mac2.serialize();
        assert_eq!(bytes.len(), 76);
        assert_eq!(HandshakeResponse::parse(&bytes).unwrap(), without_mac2);
    }

    #[test]
    fn handshake_bad_length_is_rejected() {
        let kp = WireGuardKeypair::generate_ephemeral();
        let init = HandshakeInitiation {
            sender_index: 1,
            ephemeral: kp.public_key,
            encrypted_static: [0; ENCRYPTED_STATIC_LEN],
            encrypted_timestamp: [0; ENCRYPTED_TIMESTAMP_LEN],
            mac1: [0; MAC_LEN],
            mac2: None,
        };
        let bytes = init.serialize();
        assert_eq!(bytes.len(), 132);
        // 133 bytes is neither the 132-byte (no MAC2) nor 148-byte (with MAC2) form.
        let mut wrong_len = bytes.clone();
        wrong_len.push(0);
        assert!(HandshakeInitiation::parse(&wrong_len).is_err());
    }

    #[test]
    fn send_receive_are_honest_not_fake() {
        let mut t = WireGuardTransport::new();
        t.set_peer([0x42; KEY_LEN], "127.0.0.1:51820");
        assert_eq!(t.shared_secret().unwrap().len(), KEY_LEN);
        let err = t.send(b"payload").unwrap_err();
        assert!(err.contains("live tunnel"), "{err}");
        assert!(err.contains("UDP socket"), "{err}");
        assert_eq!(t.receive().unwrap_err(), err);
    }

    #[test]
    fn shared_secret_requires_a_peer() {
        let t = WireGuardTransport::new();
        assert!(t.shared_secret().is_err());
    }
}
