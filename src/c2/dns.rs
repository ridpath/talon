//! DNS transport for the C2 subsystem.
//!
//! This module implements the wire half of a DNS tunnel: encoding a small C2
//! task/result payload into a DNS query label and decoding a response label
//! back into bytes, plus chunked framing for payloads that exceed one label.
//!
//! What is implemented here:
//!   - base32 (RFC 4648, unpadded, case-insensitive on decode) and hex codecs,
//!     both written against std only;
//!   - single-label encode/decode (`encode_dns_query`, `decode_dns_response`);
//!   - chunked message framing and reassembly for larger payloads.
//!
//! What is NOT implemented here, and is reported as an explicit error rather
//! than faked: a live DNS listener and a resolver client. `DnsTransport`
//! documents the full send/receive flow; the methods that would touch the
//! network return the honest error
//! "DNS transport requires a resolver; only encode/decode is implemented".

use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum length in octets of a single DNS label (RFC 1035). Base32 is ASCII,
/// so one octet is one character.
pub const DNS_LABEL_MAX_OCTETS: usize = 63;

/// Header bytes prepended to every framed chunk: one message id and one
/// sequence byte (high bit = last chunk, low 7 bits = chunk index).
pub const CHUNK_HEADER_LEN: usize = 2;

/// Bytes that fit in one label once base32-encoded: floor(63 * 5 / 8) = 39.
pub const MAX_CHUNK_RAW_LEN: usize = (DNS_LABEL_MAX_OCTETS * 5) / 8;

/// Payload bytes carried per framed chunk after the header.
pub const MAX_CHUNK_PAYLOAD: usize = MAX_CHUNK_RAW_LEN - CHUNK_HEADER_LEN;

/// Maximum number of chunks in one message (the sequence byte has 7 index bits).
pub const MAX_CHUNKS: usize = 128;

/// Payload bytes that fit in a single tagged base32 label: the "b" tag leaves
/// 62 characters, which decode to floor(62 * 5 / 8) = 38 bytes.
pub const SINGLE_LABEL_MAX_PAYLOAD: usize = 38;

/// Payload bytes that fit in a single tagged hex label: the "h" tag leaves 62
/// hex characters, which decode to 31 bytes.
pub const SINGLE_LABEL_MAX_PAYLOAD_HEX: usize = 31;

const B32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const HEX_ALPHABET: &[u8; 16] = b"0123456789abcdef";

/// Encode bytes as unpadded lowercase base32 (RFC 4648).
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in data {
        buffer = (buffer << 8) | byte as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32_ALPHABET[((buffer >> bits) & 0x1f) as usize] as char);
        }
        // Keep only the un-emitted bits in the low positions, so `buffer` never
        // grows past its width on long inputs.
        buffer &= (1u32 << bits) - 1;
    }
    if bits > 0 {
        out.push(B32_ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

/// Decode unpadded base32, accepting either letter case. Returns an error on a
/// character outside the alphabet or on non-zero trailing padding bits.
pub fn base32_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity((s.len() * 5) / 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for c in s.chars() {
        let v = base32_value(c)?;
        buffer = (buffer << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
        buffer &= (1u32 << bits) - 1;
    }
    if bits > 0 && buffer != 0 {
        return Err("invalid base32: non-zero trailing padding bits".to_string());
    }
    Ok(out)
}

fn base32_value(c: char) -> Result<u8, String> {
    match c {
        'A'..='Z' => Ok(c as u8 - b'A'),
        'a'..='z' => Ok(c as u8 - b'a'),
        '2'..='7' => Ok(c as u8 - b'2' + 26),
        _ => Err(format!("invalid base32 character {c:?}")),
    }
}

/// Encode bytes as lowercase hex.
pub fn hex_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push(HEX_ALPHABET[(b >> 4) as usize] as char);
        out.push(HEX_ALPHABET[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode hex, accepting either letter case. Returns an error on an odd length
/// or a character outside 0-9a-fA-F.
pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("invalid hex: odd length".to_string());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().chunks(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(c: u8) -> Result<u8, String> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(format!("invalid hex character {:?}", c as char)),
    }
}

/// Encode a small task/result payload into a single DNS query label.
///
/// The label is unpadded lowercase base32 prefixed with "b" so the decoder can
/// tell it apart from hex. The payload must fit in one label: at most 38 bytes.
/// Use `frame_message` for anything larger.
pub fn encode_dns_query(data: &[u8]) -> Result<String, String> {
    if data.len() > SINGLE_LABEL_MAX_PAYLOAD {
        return Err(format!(
            "payload of {} bytes does not fit a single DNS label (max {SINGLE_LABEL_MAX_PAYLOAD} bytes); use frame_message for larger payloads",
            data.len()
        ));
    }
    Ok(format!("b{}", base32_encode(data)))
}

/// Hex variant of [`encode_dns_query`]: returns "h" + hex. Hex is two characters
/// per byte, so a single label carries at most 31 bytes.
pub fn encode_dns_query_hex(data: &[u8]) -> Result<String, String> {
    if data.len() > SINGLE_LABEL_MAX_PAYLOAD_HEX {
        return Err(format!(
            "payload of {} bytes does not fit a single hex DNS label (max {SINGLE_LABEL_MAX_PAYLOAD_HEX} bytes)",
            data.len()
        ));
    }
    Ok(format!("h{}", hex_encode(data)))
}

/// Decode a DNS response label back into bytes.
///
/// A label may be tagged ("b" = base32, "h" = hex, as produced by the encode
/// functions) or bare. A bare string made only of hex digits with an even
/// length is read as hex; any other bare string is read as base32. Because a
/// base32 string that happens to be all hex digits is ambiguous, the tagged
/// form is the safe one; the encode functions always tag.
pub fn decode_dns_response(hex_or_b32: &str) -> Result<Vec<u8>, String> {
    if hex_or_b32.is_empty() {
        return Err("empty DNS label".to_string());
    }
    let first = hex_or_b32.as_bytes()[0];
    let (tag, rest) = match first {
        b'b' => (Some(b'b'), &hex_or_b32[1..]),
        b'h' => (Some(b'h'), &hex_or_b32[1..]),
        _ => (None, hex_or_b32),
    };
    if rest.is_empty() {
        return Err("DNS label has no payload after its tag".to_string());
    }
    match tag {
        Some(b'b') => base32_decode(rest),
        Some(b'h') => hex_decode(rest),
        _ => {
            if looks_like_hex(hex_or_b32) {
                hex_decode(hex_or_b32)
            } else {
                base32_decode(hex_or_b32)
            }
        }
    }
}

fn looks_like_hex(s: &str) -> bool {
    !s.is_empty() && s.len() % 2 == 0 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// One chunk of a framed DNS message, decoded into its parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsChunk {
    /// Identifies the message; identical across every chunk of one message.
    pub message_id: u8,
    /// True on the final chunk of the message.
    pub last: bool,
    /// Chunk index within the message, from 0.
    pub index: u8,
    /// The payload bytes carried by this chunk.
    pub payload: Vec<u8>,
}

impl DnsChunk {
    /// Parse one label (base32, no tag) into a chunk.
    pub fn from_label(label: &str) -> Result<DnsChunk, String> {
        let raw = base32_decode(label)?;
        if raw.len() < CHUNK_HEADER_LEN {
            return Err(format!(
                "label decodes to {} bytes, shorter than the {CHUNK_HEADER_LEN}-byte header",
                raw.len()
            ));
        }
        let seq = raw[1];
        Ok(DnsChunk {
            message_id: raw[0],
            last: seq & 0x80 != 0,
            index: seq & 0x7f,
            payload: raw[CHUNK_HEADER_LEN..].to_vec(),
        })
    }

    /// Encode this chunk back into a label (base32, no tag).
    pub fn to_label(&self) -> String {
        let seq = (if self.last { 0x80 } else { 0 }) | (self.index & 0x7f);
        let mut raw = Vec::with_capacity(CHUNK_HEADER_LEN + self.payload.len());
        raw.push(self.message_id);
        raw.push(seq);
        raw.extend_from_slice(&self.payload);
        base32_encode(&raw)
    }
}

/// Split a payload into framed chunks and base32-encode each into a DNS label.
///
/// Each label carries a two-byte header (message id + sequence) followed by up
/// to `MAX_CHUNK_PAYLOAD` payload bytes. Returns an error if the payload is too
/// large to be carried by one message.
pub fn frame_message(data: &[u8]) -> Result<Vec<String>, String> {
    frame_message_with_id(data, clock_message_id())
}

/// [`frame_message`] with an explicit message id, for deterministic callers.
pub fn frame_message_with_id(data: &[u8], message_id: u8) -> Result<Vec<String>, String> {
    let max = MAX_CHUNKS * MAX_CHUNK_PAYLOAD;
    if data.len() > max {
        return Err(format!(
            "payload of {} bytes exceeds the {max} byte DNS-message limit ({MAX_CHUNKS} chunks of {MAX_CHUNK_PAYLOAD} bytes each)",
            data.len()
        ));
    }
    let chunks: Vec<&[u8]> = if data.is_empty() {
        vec![&[][..]]
    } else {
        data.chunks(MAX_CHUNK_PAYLOAD).collect()
    };
    let n = chunks.len();
    let mut labels = Vec::with_capacity(n);
    for (i, chunk) in chunks.iter().enumerate() {
        let last = i + 1 == n;
        labels.push(
            DnsChunk {
                message_id,
                last,
                index: i as u8,
                payload: chunk.to_vec(),
            }
            .to_label(),
        );
    }
    Ok(labels)
}

/// Reassemble a list of framed labels back into the original payload.
///
/// Enforces that every label shares one message id, that chunk indices are
/// contiguous from zero, and that a final-chunk flag is seen before the list
/// ends. Labels must be untagged base32 (the form `frame_message` produces).
pub fn unframe_message(labels: &[String]) -> Result<Vec<u8>, String> {
    if labels.is_empty() {
        return Err("no DNS labels to decode".to_string());
    }
    let mut message_id: Option<u8> = None;
    let mut expect_index: u8 = 0;
    let mut out = Vec::new();
    for (pos, label) in labels.iter().enumerate() {
        let chunk = DnsChunk::from_label(label)?;
        match message_id {
            None => message_id = Some(chunk.message_id),
            Some(id) if id != chunk.message_id => {
                return Err(format!(
                    "label {pos} has message id {}, expected {id}",
                    chunk.message_id
                ));
            }
            _ => {}
        }
        if chunk.index != expect_index {
            return Err(format!(
                "label {pos} has chunk index {}, expected {expect_index}",
                chunk.index
            ));
        }
        out.extend_from_slice(&chunk.payload);
        expect_index += 1;
        if chunk.last {
            return Ok(out);
        }
    }
    Err("final-chunk flag not seen before the label list ended".to_string())
}

/// Documents the full DNS send/receive flow of a C2 channel.
///
/// The encode/decode and framing in this module are implemented; actually
/// resolving a name through a DNS server is not. The methods that would touch
/// the network return an explicit error naming what is missing, never a fake
/// result.
#[derive(Debug, Clone)]
pub struct DnsTransport {
    /// Domain the implant queries, e.g. "c2.example.com".
    pub domain: String,
    /// Resolver to send queries to, e.g. "8.8.8.8:53". Unused: no resolver
    /// client is implemented.
    pub resolver: String,
}

impl DnsTransport {
    pub fn new(domain: &str, resolver: &str) -> Self {
        DnsTransport {
            domain: domain.to_string(),
            resolver: resolver.to_string(),
        }
    }

    /// Encode and frame `data` into the labels of one DNS query (implemented).
    pub fn encode_query(&self, data: &[u8]) -> Result<Vec<String>, String> {
        frame_message(data)
    }

    /// Decode a single received response label back into bytes (implemented).
    pub fn decode_response(&self, label: &str) -> Result<Vec<u8>, String> {
        decode_dns_response(label)
    }

    /// Full send/receive: query the resolver with `data` and return the
    /// response payload. Not implemented: there is no resolver client.
    pub fn send_receive(&self, _data: &[u8]) -> Result<Vec<u8>, String> {
        Err("DNS transport requires a resolver; only encode/decode is implemented".to_string())
    }

    /// Resolve a single query label into a response. Not implemented: there is
    /// no resolver client.
    pub fn resolve(&self, _label: &str) -> Result<Vec<u8>, String> {
        Err("DNS transport requires a resolver; only encode/decode is implemented".to_string())
    }
}

/// A cheap per-message id drawn from the wall clock; enough to correlate the
/// chunks of one message, not meant to be secret or cryptographically random.
fn clock_message_id() -> u8 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| (d.as_secs() as u8) ^ (d.subsec_nanos() as u8))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_matches_rfc4648_vectors() {
        assert_eq!(base32_encode(b""), "");
        assert_eq!(base32_encode(b"f"), "my");
        assert_eq!(base32_encode(b"fo"), "mzxq");
        assert_eq!(base32_encode(b"foo"), "mzxw6");
        assert_eq!(base32_encode(b"foob"), "mzxw6yq");
        assert_eq!(base32_encode(b"fooba"), "mzxw6ytb");
        assert_eq!(base32_encode(b"foobar"), "mzxw6ytboi");
    }

    #[test]
    fn base32_roundtrip_is_case_insensitive() {
        for data in [&b""[..], b"f", b"foobar", b"hello, dns tunnel"] {
            let enc = base32_encode(data);
            assert_eq!(base32_decode(&enc).unwrap(), data);
            assert_eq!(base32_decode(&enc.to_ascii_uppercase()).unwrap(), data);
        }
    }

    #[test]
    fn hex_roundtrip() {
        let data = b"\x00\xff\x12\xab";
        assert_eq!(hex_encode(data), "00ff12ab");
        assert_eq!(hex_decode("00FF12AB").unwrap(), data);
        assert_eq!(hex_decode(&hex_encode(data)).unwrap(), data);
    }

    #[test]
    fn encode_then_decode_returns_original_bytes() {
        let data = b"task:whoami";
        let label = encode_dns_query(data).unwrap();
        assert!(label.starts_with('b'));
        assert!(label.len() <= DNS_LABEL_MAX_OCTETS);
        assert_eq!(decode_dns_response(&label).unwrap(), data);
    }

    #[test]
    fn encode_hex_then_decode_returns_original_bytes() {
        let data = b"result:uid=0";
        let label = encode_dns_query_hex(data).unwrap();
        assert!(label.starts_with('h'));
        assert_eq!(decode_dns_response(&label).unwrap(), data);
    }

    #[test]
    fn decode_accepts_bare_hex_and_bare_base32() {
        assert_eq!(decode_dns_response("00ff").unwrap(), vec![0x00, 0xff]);
        assert_eq!(decode_dns_response("mzxw6ytboi").unwrap(), b"foobar".to_vec());
    }

    #[test]
    fn oversize_single_label_is_rejected() {
        let data = vec![0xabu8; SINGLE_LABEL_MAX_PAYLOAD + 1];
        assert!(encode_dns_query(&data).is_err());
        let data_hex = vec![0xabu8; SINGLE_LABEL_MAX_PAYLOAD_HEX + 1];
        assert!(encode_dns_query_hex(&data_hex).is_err());
    }

    #[test]
    fn bad_input_returns_err() {
        assert!(base32_decode("0").is_err());
        assert!(base32_decode("!").is_err());
        assert!(base32_decode("mzxw6yq0").is_err());
        assert!(hex_decode("0").is_err());
        assert!(hex_decode("0g").is_err());
        assert!(decode_dns_response("").is_err());
        assert!(decode_dns_response("b").is_err());
    }

    #[test]
    fn framing_roundtrip_multiple_chunks() {
        let data = vec![0x42u8; 100];
        let labels = frame_message(&data).unwrap();
        assert_eq!(labels.len(), 3);
        for l in &labels {
            assert!(l.len() <= DNS_LABEL_MAX_OCTETS);
        }
        assert_eq!(unframe_message(&labels).unwrap(), data);
    }

    #[test]
    fn framing_roundtrip_empty_and_small() {
        let empty = frame_message(b"").unwrap();
        assert_eq!(empty.len(), 1);
        assert_eq!(unframe_message(&empty).unwrap(), b"");
        let small = frame_message(b"a").unwrap();
        assert_eq!(unframe_message(&small).unwrap(), b"a");
    }

    #[test]
    fn framing_rejects_bad_index_or_missing_last() {
        let mut labels = frame_message(b"a payload long enough to span more than one chunk").unwrap();
        assert!(labels.len() > 1);
        let mut raw = base32_decode(&labels[1]).unwrap();
        raw[1] = (raw[1] & 0x80) | 0x7f; // wrong chunk index
        labels[1] = base32_encode(&raw);
        assert!(unframe_message(&labels).is_err());

        let labels = frame_message(b"another multi-chunk payload for the last-flag check").unwrap();
        let without_last = &labels[..labels.len() - 1];
        assert!(unframe_message(&without_last.to_vec()).is_err());
    }

    #[test]
    fn resolver_paths_are_honest_not_fake() {
        let t = DnsTransport::new("c2.example.com", "8.8.8.8:53");
        let expected = "DNS transport requires a resolver; only encode/decode is implemented";
        assert_eq!(t.send_receive(b"x").unwrap_err(), expected);
        assert_eq!(t.resolve("babc").unwrap_err(), expected);
    }
}
