use hickory_proto::op::{Message, MessageType, OpCode};
use hickory_proto::rr::DNSClass;
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};

use crate::error::DecodeError;

pub const RCODE_NOERROR: u16 = 0;
pub const RCODE_NXDOMAIN: u16 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuery {
    pub id: u16,
    pub flags: u16,
    /// Labels are byte strings, not necessarily UTF-8. Root is an empty vector.
    pub labels: Vec<Vec<u8>>,
    pub query_type: u16,
    pub query_class: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsResponse {
    pub id: u16,
    pub flags: u16,
    /// DNS RCODE (lower 4 bits of header flags, or 12-bit extended RCODE when EDNS0 OPT is present).
    pub rcode: u16,
    /// Question labels if a question section was present.
    pub labels: Vec<Vec<u8>>,
    pub query_type: u16,
    pub query_class: u16,
    pub answer_count: u16,
    pub response_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsMessage {
    Query(DnsQuery),
    Response(DnsResponse),
}

pub(crate) fn escape_labels(labels: &[Vec<u8>]) -> String {
    let mut name = String::new();
    for label in labels {
        for &byte in label {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_') {
                name.push(char::from(byte));
            } else {
                use std::fmt::Write;
                // Writing to String cannot fail.
                let _ = write!(name, "\\{byte:03}");
            }
        }
        name.push('.');
    }
    if name.is_empty() {
        name.push('.');
    }
    name
}

impl DnsQuery {
    /// Escapes separators and non-printable bytes so input cannot control a terminal.
    pub fn escaped_name(&self) -> String {
        escape_labels(&self.labels)
    }
}

impl DnsResponse {
    /// Escapes separators and non-printable bytes so input cannot control a terminal.
    pub fn escaped_name(&self) -> String {
        escape_labels(&self.labels)
    }
}

pub fn decode_query(payload: &[u8]) -> Result<DnsQuery, DecodeError> {
    if !(12..=65535).contains(&payload.len()) {
        return Err(DecodeError::Malformed("DNS message length"));
    }
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    if flags & 0x8000 != 0 {
        return Err(DecodeError::Unsupported("DNS response"));
    }
    if flags & 0x7800 != 0 {
        return Err(DecodeError::Unsupported("DNS opcode"));
    }
    // Only Z remains reserved; AD/CD are assigned DNSSEC flags.
    if flags & 0x0040 != 0 {
        return Err(DecodeError::Malformed("DNS reserved Z flag"));
    }
    if u16::from_be_bytes([payload[4], payload[5]]) != 1 {
        return Err(DecodeError::Malformed("DNS question count must be one"));
    }
    // Even root-name RRs need 11 bytes. Reject impossible counts before parser allocation.
    let records: usize = [6, 8, 10]
        .into_iter()
        .map(|offset| usize::from(u16::from_be_bytes([payload[offset], payload[offset + 1]])))
        .sum();
    if 17 + records * 11 > payload.len() {
        return Err(DecodeError::Malformed("DNS section counts exceed message"));
    }
    let mut decoder = BinDecoder::new(payload);
    let message = Message::read(&mut decoder)
        .map_err(|_| DecodeError::Malformed("DNS structure or compressed name"))?;
    if decoder.index() != payload.len() {
        return Err(DecodeError::Malformed("trailing DNS bytes"));
    }
    if message.message_type != MessageType::Query || message.op_code != OpCode::Query {
        return Err(DecodeError::Unsupported("DNS message kind"));
    }
    let question = message
        .queries
        .first()
        .ok_or(DecodeError::Malformed("missing DNS question"))?;
    if question.query_class() != DNSClass::IN {
        return Err(DecodeError::Unsupported("DNS class is not IN"));
    }
    Ok(DnsQuery {
        id: message.id,
        flags,
        labels: question.name().iter().map(<[u8]>::to_vec).collect(),
        query_type: question.query_type().into(),
        query_class: question.query_class().into(),
    })
}

/// Decode a standard DNS response message (`QR == 1`, `OPCODE == 0`).
pub fn decode_response(payload: &[u8]) -> Result<DnsResponse, DecodeError> {
    if !(12..=65535).contains(&payload.len()) {
        return Err(DecodeError::Malformed("DNS message length"));
    }
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    if flags & 0x8000 == 0 {
        return Err(DecodeError::Unsupported("DNS query"));
    }
    if flags & 0x7800 != 0 {
        return Err(DecodeError::Unsupported("DNS opcode"));
    }
    if flags & 0x0040 != 0 {
        return Err(DecodeError::Malformed("DNS reserved Z flag"));
    }
    let qdcount = usize::from(u16::from_be_bytes([payload[4], payload[5]]));
    if qdcount > 1 {
        return Err(DecodeError::Malformed("DNS question count exceeds one"));
    }
    let ancount = u16::from_be_bytes([payload[6], payload[7]]);
    let records: usize = [6, 8, 10]
        .into_iter()
        .map(|offset| usize::from(u16::from_be_bytes([payload[offset], payload[offset + 1]])))
        .sum();
    let min_bytes = 12 + qdcount * 5 + records * 11;
    if min_bytes > payload.len() {
        return Err(DecodeError::Malformed("DNS section counts exceed message"));
    }
    let mut decoder = BinDecoder::new(payload);
    let message = Message::read(&mut decoder)
        .map_err(|_| DecodeError::Malformed("DNS structure or compressed name"))?;
    if decoder.index() != payload.len() {
        return Err(DecodeError::Malformed("trailing DNS bytes"));
    }
    if message.message_type != MessageType::Response || message.op_code != OpCode::Query {
        return Err(DecodeError::Unsupported("DNS message kind"));
    }
    let (labels, query_type, query_class) = if let Some(question) = message.queries.first() {
        (
            question.name().iter().map(<[u8]>::to_vec).collect(),
            u16::from(question.query_type()),
            u16::from(question.query_class()),
        )
    } else {
        (Vec::new(), 0, 0)
    };
    let rcode = u16::from(message.response_code);
    Ok(DnsResponse {
        id: message.id,
        flags,
        rcode,
        labels,
        query_type,
        query_class,
        answer_count: ancount,
        response_bytes: payload.len(),
    })
}

/// Decode either a DNS query (`QR == 0`) or DNS response (`QR == 1`).
pub fn decode_message(payload: &[u8]) -> Result<DnsMessage, DecodeError> {
    if payload.len() < 12 {
        return Err(DecodeError::Malformed("DNS message length"));
    }
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    if flags & 0x8000 != 0 {
        decode_response(payload).map(DnsMessage::Response)
    } else {
        decode_query(payload).map(DnsMessage::Query)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_response_wire(domain: &str, rcode: u16, txt_payload_len: usize) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&0x1234u16.to_be_bytes()); // id
        let flags: u16 = 0x8180 | (rcode & 0x000f);
        msg.extend_from_slice(&flags.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        let ancount: u16 = if txt_payload_len > 0 { 1 } else { 0 };
        msg.extend_from_slice(&ancount.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes()); // nscount
        let arcount: u16 = if rcode > 0x000f { 1 } else { 0 };
        msg.extend_from_slice(&arcount.to_be_bytes()); // arcount
        for label in domain.split('.').filter(|s| !s.is_empty()) {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
        msg.push(0); // root
        msg.extend_from_slice(&16u16.to_be_bytes()); // QTYPE=TXT
        msg.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN

        if txt_payload_len > 0 {
            msg.extend_from_slice(&[0xc0, 0x0c]); // pointer to question name
            msg.extend_from_slice(&16u16.to_be_bytes()); // TYPE=TXT
            msg.extend_from_slice(&1u16.to_be_bytes()); // CLASS=IN
            msg.extend_from_slice(&60u32.to_be_bytes()); // TTL
            // Encode TXT character-strings (max 255 bytes per chunk)
            let mut rdata = Vec::new();
            let mut rem = txt_payload_len;
            while rem > 0 {
                let chunk = rem.min(200);
                rdata.push(chunk as u8);
                rdata.extend(std::iter::repeat_n(b'a', chunk));
                rem -= chunk;
            }
            msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            msg.extend_from_slice(&rdata);
        }

        if rcode > 0x000f {
            // EDNS0 OPT pseudo-record carrying the upper 8 bits of the 12-bit extended RCODE.
            msg.push(0); // root name
            msg.extend_from_slice(&41u16.to_be_bytes()); // TYPE=OPT
            msg.extend_from_slice(&1232u16.to_be_bytes()); // CLASS=UDP payload size
            msg.push(((rcode >> 4) & 0xff) as u8); // EXTENDED-RCODE
            msg.push(0); // EDNS version 0
            msg.extend_from_slice(&0u16.to_be_bytes()); // Z flags
            msg.extend_from_slice(&0u16.to_be_bytes()); // RDLENGTH=0
        }
        msg
    }

    #[test]
    fn decodes_nxdomain_and_oversized_txt_responses() {
        let nx_wire = build_response_wire("missing.example.test", RCODE_NXDOMAIN, 0);
        let nx = decode_response(&nx_wire).unwrap();
        assert_eq!(nx.rcode, RCODE_NXDOMAIN);
        assert_eq!(nx.escaped_name(), "missing.example.test.");
        assert_eq!(nx.answer_count, 0);
        assert_eq!(nx.response_bytes, nx_wire.len());
        assert!(matches!(
            decode_message(&nx_wire).unwrap(),
            DnsMessage::Response(_)
        ));

        let big_wire = build_response_wire("big.example.test", RCODE_NOERROR, 1400);
        let big = decode_response(&big_wire).unwrap();
        assert_eq!(big.rcode, RCODE_NOERROR);
        assert_eq!(big.answer_count, 1);
        assert!(big.response_bytes > 1232);
    }

    #[test]
    fn decode_response_rejects_queries_and_reserved_z() {
        let mut q = build_response_wire("ok.example.test", RCODE_NOERROR, 0);
        q[2] &= 0x7f; // clear QR -> query
        assert!(matches!(
            decode_response(&q),
            Err(DecodeError::Unsupported(_))
        ));

        let mut bad_z = build_response_wire("ok.example.test", RCODE_NOERROR, 0);
        bad_z[3] |= 0x40; // set reserved Z flag
        assert!(matches!(
            decode_response(&bad_z),
            Err(DecodeError::Malformed(_))
        ));
    }

    #[test]
    fn decode_response_preserves_extended_edns0_rcode_above_255() {
        // Extended RCODE 259 = (16 << 4) | 3; lower 4 header bits equal 3 (NXDOMAIN),
        // so truncating or falling back to header flags would misclassify it as NXDOMAIN.
        let wire = build_response_wire("ext.example.test", 259, 0);
        let resp = decode_response(&wire).unwrap();
        assert_eq!(resp.rcode, 259);
        assert_ne!(resp.rcode, RCODE_NXDOMAIN);
    }
}
