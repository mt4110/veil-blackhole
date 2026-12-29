use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::anomaly::{DOH_HTTPS_PORT, DOT_PORT, EndpointFlow, TransportProtocol};
use crate::dns::{
    DnsMessage, DnsQuery, DnsResponse, decode_message, decode_query, decode_response,
};
use crate::error::DecodeError;

pub const DLT_EN10MB: u32 = 1;

#[derive(Debug, PartialEq, Eq)]
pub struct Checksums {
    pub ipv4_header: &'static str,
    pub udp: &'static str,
}

// Internet checksum: network-order words, odd trailing byte padded on the right.
// Fold after each word so the accumulator cannot overflow on bounded inputs.
fn sum(bytes: &[u8], mut acc: u32) -> u32 {
    for chunk in bytes.chunks(2) {
        acc += u32::from(u16::from_be_bytes([chunk[0], *chunk.get(1).unwrap_or(&0)]));
        acc = (acc & 0xffff) + (acc >> 16);
    }
    (acc & 0xffff) + (acc >> 16)
}

/// Offline only. Structural/DNS decoding succeeds before checksum slices are used.
/// IPv4 UDP zero means omitted; direct IPv6 UDP zero is rejected.
pub fn decode_frame_checked(
    dlt: u32,
    frame: &[u8],
) -> Result<(PacketQuery, Option<Checksums>), DecodeError> {
    let packet = decode_frame_offline(dlt, frame)?;
    let ip = &frame[14..];
    let (udp, pseudo_sum, ipv4_header) = if ip[0] >> 4 == 4 {
        let header_len = usize::from(ip[0] & 15) * 4;
        check_ipv4_checksum_options(&ip[20..header_len])?;
        if sum(&ip[..header_len], 0) != 0xffff {
            return Err(DecodeError::Malformed("IPv4 header checksum"));
        }
        let udp = &ip[header_len..usize::from(be16(ip, 2))];
        let acc = sum(&ip[12..20], 0);
        let acc = sum(&[0, 17], acc);
        (udp, sum(&(udp.len() as u16).to_be_bytes(), acc), "valid")
    } else {
        let udp = ipv6_udp(ip, true)?;
        let acc = sum(&ip[8..40], 0);
        let acc = sum(&(udp.len() as u32).to_be_bytes(), acc);
        (udp, sum(&[0, 0, 0, 17], acc), "not-applicable")
    };
    let udp_status = if be16(udp, 6) == 0 {
        if ipv4_header == "not-applicable" {
            return Err(DecodeError::Malformed("IPv6 UDP zero checksum"));
        }
        "omitted"
    } else if sum(udp, pseudo_sum) == 0xffff {
        "valid"
    } else {
        return Err(DecodeError::Malformed("UDP checksum"));
    };
    Ok((
        packet,
        Some(Checksums {
            ipv4_header,
            udp: udp_status,
        }),
    ))
}

// Bounds are already checked by decode_frame_offline; IHL limits this to 40 bytes.
// Source routing changes the UDP pseudo-header destination. Do not claim validity
// without implementing its semantics, even when the UDP checksum is omitted.
fn check_ipv4_checksum_options(options: &[u8]) -> Result<(), DecodeError> {
    let mut offset = 0;
    while offset < options.len() {
        match options[offset] {
            0 => break,       // End of option list; remaining bytes are padding.
            1 => offset += 1, // NOP has no length field.
            kind => {
                if options.len() - offset < 2 {
                    return Err(DecodeError::Malformed("short IPv4 option"));
                }
                let length = usize::from(options[offset + 1]);
                if length < 2 || length > options.len() - offset {
                    return Err(DecodeError::Malformed("IPv4 option length"));
                }
                if matches!(kind, 131 | 137) {
                    return Err(DecodeError::Unsupported("IPv4 source-route checksum"));
                }
                offset += length;
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketQuery {
    pub source_mac: [u8; 6],
    pub destination_mac: [u8; 6],
    pub source_ip: IpAddr,
    pub destination_ip: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
    pub dns: DnsQuery,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketResponse {
    pub source_mac: [u8; 6],
    pub destination_mac: [u8; 6],
    pub source_ip: IpAddr,
    pub destination_ip: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
    pub response: DnsResponse,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedPacket {
    DnsQuery(PacketQuery),
    DnsResponse(PacketResponse),
    TransportFlow(EndpointFlow),
}

fn be16(bytes: &[u8], offset: usize) -> u16 {
    // All callers have checked the enclosing header length.
    u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
}

pub fn decode_frame(dlt: u32, frame: &[u8]) -> Result<PacketQuery, DecodeError> {
    decode_frame_mode(dlt, frame, false)
}

/// Offline replay can walk bounded padding-only IPv6 options headers.
/// Live callers retain the direct-UDP-only decoder.
pub fn decode_frame_offline(dlt: u32, frame: &[u8]) -> Result<PacketQuery, DecodeError> {
    decode_frame_mode(dlt, frame, true)
}

fn decode_frame_mode(dlt: u32, frame: &[u8], extensions: bool) -> Result<PacketQuery, DecodeError> {
    if dlt != DLT_EN10MB {
        return Err(DecodeError::Unsupported("datalink type"));
    }
    if frame.len() < 14 {
        return Err(DecodeError::Malformed("short Ethernet header"));
    }
    match be16(frame, 12) {
        0x0800 => (),
        0x86dd => return decode_ipv6(frame, extensions),
        0x8100 | 0x88a8 => return Err(DecodeError::Unsupported("VLAN")),
        _ => return Err(DecodeError::Unsupported("EtherType is not IPv4 or IPv6")),
    }
    let ip = &frame[14..];
    if ip.len() < 20 {
        return Err(DecodeError::Malformed("short IPv4 header"));
    }
    if ip[0] >> 4 != 4 {
        return Err(DecodeError::Malformed("IPv4 version"));
    }
    let header_len = usize::from(ip[0] & 0x0f) * 4;
    if header_len < 20 || header_len > ip.len() {
        return Err(DecodeError::Malformed("IPv4 IHL"));
    }
    let total_len = usize::from(be16(ip, 2));
    if total_len < header_len || total_len > ip.len() {
        return Err(DecodeError::Malformed("IPv4 total length"));
    }
    let fragmentation = be16(ip, 6);
    if fragmentation & 0x8000 != 0 {
        return Err(DecodeError::Malformed("IPv4 reserved flag"));
    }
    if fragmentation & 0x3fff != 0 {
        return Err(DecodeError::Unsupported("IPv4 fragmentation"));
    }
    if ip[9] != 17 {
        return Err(DecodeError::Unsupported("IP protocol is not UDP"));
    }
    let udp = &ip[header_len..total_len];
    if udp.len() < 8 {
        return Err(DecodeError::Malformed("short UDP header"));
    }
    let dns = decode_udp(udp)?;
    Ok(PacketQuery {
        destination_mac: frame[..6].try_into().expect("checked Ethernet header"),
        source_mac: frame[6..12].try_into().expect("checked Ethernet header"),
        source_ip: Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]).into(),
        destination_ip: Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]).into(),
        source_port: be16(udp, 0),
        destination_port: be16(udp, 2),
        dns,
    })
}

fn decode_udp(udp: &[u8]) -> Result<DnsQuery, DecodeError> {
    if udp.len() < 8 {
        return Err(DecodeError::Malformed("short UDP header"));
    }
    let length = usize::from(be16(udp, 4));
    if length < 8 || length != udp.len() {
        return Err(DecodeError::Malformed("UDP length"));
    }
    if be16(udp, 2) != 53 {
        return Err(DecodeError::Unsupported("UDP destination port is not 53"));
    }
    decode_query(&udp[8..length])
}

// Limits bound both header traversal and TLV parsing. Not protocol maxima.
pub(crate) const MAX_EXTENSION_HEADERS: usize = 8;
pub(crate) const MAX_EXTENSION_BYTES: usize = 2048;

fn ipv6_udp(ip: &[u8], extensions: bool) -> Result<&[u8], DecodeError> {
    if ip.len() < 40 {
        return Err(DecodeError::Malformed("short IPv6 header"));
    }
    if ip[0] >> 4 != 6 {
        return Err(DecodeError::Malformed("IPv6 version"));
    }
    let length = usize::from(be16(ip, 4));
    if length == 0 {
        return Err(DecodeError::Unsupported("IPv6 jumbogram or empty payload"));
    }
    let end = 40 + length;
    if end > ip.len() {
        return Err(DecodeError::Malformed("IPv6 payload length"));
    }
    let mut next = ip[6];
    let mut offset = 40;
    let mut count = 0;
    while next != 17 {
        if !extensions {
            return Err(DecodeError::Unsupported(
                "IPv6 next header is not direct UDP",
            ));
        }
        if !matches!(next, 0 | 60) {
            // Routing can change the checksum destination; Home Address options
            // can change its source. Neither is silently skipped.
            return Err(DecodeError::Unsupported("IPv6 extension or transport"));
        }
        if next == 0 && offset != 40 {
            return Err(DecodeError::Malformed("Hop-by-Hop header must be first"));
        }
        if count == MAX_EXTENSION_HEADERS {
            return Err(DecodeError::Unsupported("IPv6 extension header limit"));
        }
        if end - offset < 2 {
            return Err(DecodeError::Malformed("short IPv6 extension header"));
        }
        let size = (usize::from(ip[offset + 1]) + 1) * 8;
        if size > end - offset {
            return Err(DecodeError::Malformed("IPv6 extension length"));
        }
        if offset + size - 40 > MAX_EXTENSION_BYTES {
            return Err(DecodeError::Unsupported("IPv6 extension byte limit"));
        }
        let mut option = offset + 2;
        while option < offset + size {
            if ip[option] == 0 {
                // Pad1
                option += 1;
                continue;
            }
            if offset + size - option < 2 {
                return Err(DecodeError::Malformed("short IPv6 option"));
            }
            let option_size = usize::from(ip[option + 1]) + 2;
            if option_size > offset + size - option {
                return Err(DecodeError::Malformed("IPv6 option length"));
            }
            if ip[option] != 1 {
                return Err(DecodeError::Unsupported("IPv6 option is not padding"));
            }
            if ip[option + 2..option + option_size]
                .iter()
                .any(|byte| *byte != 0)
            {
                return Err(DecodeError::Malformed("IPv6 PadN data"));
            }
            option += option_size;
        }
        next = ip[offset];
        offset += size;
        count += 1;
    }
    Ok(&ip[offset..end])
}

fn decode_ipv6(frame: &[u8], extensions: bool) -> Result<PacketQuery, DecodeError> {
    let ip = &frame[14..];
    let udp = ipv6_udp(ip, extensions)?;
    let dns = decode_udp(udp)?;
    Ok(PacketQuery {
        destination_mac: frame[..6].try_into().expect("checked Ethernet header"),
        source_mac: frame[6..12].try_into().expect("checked Ethernet header"),
        source_ip: Ipv6Addr::from(<[u8; 16]>::try_from(&ip[8..24]).expect("checked IPv6 header"))
            .into(),
        destination_ip: Ipv6Addr::from(
            <[u8; 16]>::try_from(&ip[24..40]).expect("checked IPv6 header"),
        )
        .into(),
        source_port: be16(udp, 0),
        destination_port: be16(udp, 2),
        dns,
    })
}

/// Bounds-checked pure-Rust TLS ClientHello SNI slice extractor (returns `None` on non-TLS or
/// malformed payloads without panicking or allocating).
pub(crate) fn extract_tls_sni_bytes(payload: &[u8]) -> Option<&[u8]> {
    // TLS record header (5B): ContentType=22 (Handshake), Version 3.x, length
    if payload.len() < 5 + 4 || payload[0] != 22 || payload[1] != 3 {
        return None;
    }
    let rec_len = usize::from(be16(payload, 3));
    let hs = payload.get(5..5usize.checked_add(rec_len)?)?;
    // HandshakeType=1 (ClientHello), 3-byte length
    if hs.len() < 4 + 34 || hs[0] != 1 {
        return None;
    }
    let hs_len = (usize::from(hs[1]) << 16) | (usize::from(hs[2]) << 8) | usize::from(hs[3]);
    let body = hs.get(4..4usize.checked_add(hs_len)?)?;
    if body.len() < 35 {
        return None;
    }
    let mut pos = 34; // client_version (2) + random (32)
    let sid_len = usize::from(*body.get(pos)?);
    pos = pos.checked_add(1)?.checked_add(sid_len)?;
    if pos.checked_add(2)? > body.len() {
        return None;
    }
    let cs_len = usize::from(be16(body, pos));
    pos = pos.checked_add(2)?.checked_add(cs_len)?;
    let comp_len = usize::from(*body.get(pos)?);
    pos = pos.checked_add(1)?.checked_add(comp_len)?;
    if pos.checked_add(2)? > body.len() {
        return None;
    }
    let ext_total = usize::from(be16(body, pos));
    pos += 2;
    let ext_end = pos.checked_add(ext_total)?;
    if ext_end > body.len() {
        return None;
    }
    while pos + 4 <= ext_end {
        let ext_type = be16(body, pos);
        let ext_len = usize::from(be16(body, pos + 2));
        pos += 4;
        if pos.checked_add(ext_len)? > ext_end {
            return None;
        }
        if ext_type == 0 {
            let ext = &body[pos..pos + ext_len];
            if ext.len() < 2 {
                return None;
            }
            let list_len = usize::from(be16(ext, 0));
            let list_end = 2usize.checked_add(list_len)?;
            if list_end > ext.len() {
                return None;
            }
            let mut epos = 2;
            while epos + 3 <= list_end {
                let name_type = ext[epos];
                let name_len = usize::from(be16(ext, epos + 1));
                epos += 3;
                if epos.checked_add(name_len)? > list_end {
                    return None;
                }
                if name_type == 0 && name_len > 0 && name_len <= 255 {
                    let raw = &ext[epos..epos + name_len];
                    let mut i = 0;
                    while i < raw.len() {
                        let b = raw[i];
                        if !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')) {
                            return None;
                        }
                        i += 1;
                    }
                    return Some(raw);
                }
                epos += name_len;
            }
            return None;
        }
        pos += ext_len;
    }
    None
}

/// Bounds-checked pure-Rust TLS ClientHello SNI extractor (returns `None` on non-TLS or
/// malformed payloads without panicking).
pub(crate) fn extract_tls_sni(payload: &[u8]) -> Option<String> {
    let raw = extract_tls_sni_bytes(payload)?;
    std::str::from_utf8(raw).ok().map(str::to_owned)
}

/// UDP port & direction routing classification for `decode_frame_extended`.
/// Checks encrypted DNS transport ports (`853` DoQ/DoT, `443` DoH3/QUIC) strictly BEFORE
/// `source_port == 53` so spoofed `sport = 53` traffic cannot bypass DoH3/DoQ detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UdpRoute {
    DoqOrDoh3,
    DnsQueryOnly,
    DnsResponseOnly,
    DnsBidirectional,
    Unsupported,
}

pub(crate) const fn classify_udp_port_direction(
    source_port: u16,
    destination_port: u16,
) -> UdpRoute {
    if destination_port == DOT_PORT || destination_port == DOH_HTTPS_PORT {
        UdpRoute::DoqOrDoh3
    } else if destination_port == 53 && source_port != 53 {
        UdpRoute::DnsQueryOnly
    } else if source_port == 53 && destination_port != 53 {
        UdpRoute::DnsResponseOnly
    } else if destination_port == 53 && source_port == 53 {
        UdpRoute::DnsBidirectional
    } else {
        UdpRoute::Unsupported
    }
}

/// Walk bounded IPv6 extension headers (Hop-by-Hop `0`, Routing `43`, Fragment `44`,
/// Destination Options `60`) for `decode_frame_extended` so extension headers cannot
/// bypass DoH/DoT/DNS response observation.
pub(crate) fn ipv6_transport_extended(ip: &[u8]) -> Result<(u8, &[u8]), DecodeError> {
    if ip.len() < 40 {
        return Err(DecodeError::Malformed("short IPv6 header"));
    }
    if ip[0] >> 4 != 6 {
        return Err(DecodeError::Malformed("IPv6 version"));
    }
    let length = usize::from(be16(ip, 4));
    if length == 0 {
        return Err(DecodeError::Unsupported("IPv6 jumbogram or empty payload"));
    }
    let end = 40 + length;
    if end > ip.len() {
        return Err(DecodeError::Malformed("IPv6 payload length"));
    }
    let mut next = ip[6];
    let mut offset = 40;
    let mut count = 0;
    while matches!(next, 0 | 43 | 44 | 60) {
        if next == 0 && offset != 40 {
            return Err(DecodeError::Malformed("Hop-by-Hop header must be first"));
        }
        if count == MAX_EXTENSION_HEADERS {
            return Err(DecodeError::Unsupported("IPv6 extension header limit"));
        }
        let size = if next == 44 {
            if end - offset < 8 {
                return Err(DecodeError::Malformed("short IPv6 fragment header"));
            }
            let frag_off_flags = be16(ip, offset + 2);
            // Only atomic fragments (offset == 0, M == 0) carry a complete L4 payload.
            if frag_off_flags & 0xfff9 != 0 {
                return Err(DecodeError::Unsupported("IPv6 fragmentation"));
            }
            8
        } else {
            if end - offset < 2 {
                return Err(DecodeError::Malformed("short IPv6 extension header"));
            }
            let ext_size = (usize::from(ip[offset + 1]) + 1) * 8;
            if ext_size > end - offset {
                return Err(DecodeError::Malformed("IPv6 extension length"));
            }
            ext_size
        };
        if offset + size - 40 > MAX_EXTENSION_BYTES {
            return Err(DecodeError::Unsupported("IPv6 extension byte limit"));
        }
        next = ip[offset];
        offset += size;
        count += 1;
    }
    Ok((next, &ip[offset..end]))
}

/// Extended offline/observation Ethernet frame decoder supporting:
/// - UDP port 853 (DoQ/DoT) and port 443 (DoH3/QUIC) flows (checked before `src_port == 53`)
/// - UDP port 53 DNS queries (`dst_port == 53`, `QR == 0`) AND DNS responses (`src_port == 53`, `QR == 1`)
/// - TCP port 53, 853 (DoT), and 443 (DoH) flows (with optional TLS ClientHello SNI extraction)
pub fn decode_frame_extended(dlt: u32, frame: &[u8]) -> Result<DecodedPacket, DecodeError> {
    if dlt != DLT_EN10MB {
        return Err(DecodeError::Unsupported("datalink type"));
    }
    if frame.len() < 14 {
        return Err(DecodeError::Malformed("short Ethernet header"));
    }
    let destination_mac: [u8; 6] = frame[..6].try_into().expect("checked Ethernet header");
    let source_mac: [u8; 6] = frame[6..12].try_into().expect("checked Ethernet header");

    let (source_ip, destination_ip, proto, transport) = match be16(frame, 12) {
        0x0800 => {
            let ip = &frame[14..];
            if ip.len() < 20 {
                return Err(DecodeError::Malformed("short IPv4 header"));
            }
            if ip[0] >> 4 != 4 {
                return Err(DecodeError::Malformed("IPv4 version"));
            }
            let header_len = usize::from(ip[0] & 0x0f) * 4;
            if header_len < 20 || header_len > ip.len() {
                return Err(DecodeError::Malformed("IPv4 IHL"));
            }
            let total_len = usize::from(be16(ip, 2));
            if total_len < header_len || total_len > ip.len() {
                return Err(DecodeError::Malformed("IPv4 total length"));
            }
            let fragmentation = be16(ip, 6);
            if fragmentation & 0x8000 != 0 {
                return Err(DecodeError::Malformed("IPv4 reserved flag"));
            }
            if fragmentation & 0x3fff != 0 {
                return Err(DecodeError::Unsupported("IPv4 fragmentation"));
            }
            (
                IpAddr::V4(Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15])),
                IpAddr::V4(Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19])),
                ip[9],
                &ip[header_len..total_len],
            )
        }
        0x86dd => {
            let ip = &frame[14..];
            let (proto, transport) = ipv6_transport_extended(ip)?;
            (
                IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(&ip[8..24]).expect("checked IPv6 header"),
                )),
                IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(&ip[24..40]).expect("checked IPv6 header"),
                )),
                proto,
                transport,
            )
        }
        0x8100 | 0x88a8 => return Err(DecodeError::Unsupported("VLAN")),
        _ => return Err(DecodeError::Unsupported("EtherType is not IPv4 or IPv6")),
    };

    match proto {
        17 => {
            if transport.len() < 8 {
                return Err(DecodeError::Malformed("short UDP header"));
            }
            let length = usize::from(be16(transport, 4));
            if length < 8 || length != transport.len() {
                return Err(DecodeError::Malformed("UDP length"));
            }
            let source_port = be16(transport, 0);
            let destination_port = be16(transport, 2);
            match classify_udp_port_direction(source_port, destination_port) {
                UdpRoute::DoqOrDoh3 => Ok(DecodedPacket::TransportFlow(EndpointFlow {
                    source_ip,
                    destination_ip,
                    source_port,
                    destination_port,
                    protocol: TransportProtocol::Udp,
                    server_name: None,
                })),
                UdpRoute::DnsQueryOnly => {
                    let dns = decode_query(&transport[8..length])?;
                    Ok(DecodedPacket::DnsQuery(PacketQuery {
                        source_mac,
                        destination_mac,
                        source_ip,
                        destination_ip,
                        source_port,
                        destination_port,
                        dns,
                    }))
                }
                UdpRoute::DnsResponseOnly => {
                    let response = decode_response(&transport[8..length])?;
                    Ok(DecodedPacket::DnsResponse(PacketResponse {
                        source_mac,
                        destination_mac,
                        source_ip,
                        destination_ip,
                        source_port,
                        destination_port,
                        response,
                    }))
                }
                UdpRoute::DnsBidirectional => match decode_message(&transport[8..length])? {
                    DnsMessage::Query(dns) => Ok(DecodedPacket::DnsQuery(PacketQuery {
                        source_mac,
                        destination_mac,
                        source_ip,
                        destination_ip,
                        source_port,
                        destination_port,
                        dns,
                    })),
                    DnsMessage::Response(response) => {
                        Ok(DecodedPacket::DnsResponse(PacketResponse {
                            source_mac,
                            destination_mac,
                            source_ip,
                            destination_ip,
                            source_port,
                            destination_port,
                            response,
                        }))
                    }
                },
                UdpRoute::Unsupported => {
                    Err(DecodeError::Unsupported("UDP port is not DNS/DoT/DoH"))
                }
            }
        }
        6 => {
            if transport.len() < 20 {
                return Err(DecodeError::Malformed("short TCP header"));
            }
            let data_offset = usize::from(transport[12] >> 4) * 4;
            if data_offset < 20 || data_offset > transport.len() {
                return Err(DecodeError::Malformed("TCP data offset"));
            }
            let source_port = be16(transport, 0);
            let destination_port = be16(transport, 2);
            if matches!(destination_port, 53 | DOT_PORT | DOH_HTTPS_PORT) {
                let server_name = extract_tls_sni(&transport[data_offset..]);
                Ok(DecodedPacket::TransportFlow(EndpointFlow {
                    source_ip,
                    destination_ip,
                    source_port,
                    destination_port,
                    protocol: TransportProtocol::Tcp,
                    server_name,
                }))
            } else {
                Err(DecodeError::Unsupported("TCP port is not DNS/DoT/DoH"))
            }
        }
        _ => Err(DecodeError::Unsupported("IP protocol is not UDP or TCP")),
    }
}

#[cfg(test)]
mod extended_tests {
    use super::*;
    use crate::dns::RCODE_NXDOMAIN;

    fn build_ipv4_tcp_frame(dst_ip: [u8; 4], dst_port: u16, tcp_payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0u8; 12]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        let total_len = (20 + 20 + tcp_payload.len()) as u16;
        frame.extend_from_slice(&[0x45, 0x00]);
        frame.extend_from_slice(&total_len.to_be_bytes());
        frame.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 64, 6, 0, 0]);
        frame.extend_from_slice(&[192, 0, 2, 10]);
        frame.extend_from_slice(&dst_ip);
        // 20-byte TCP header
        frame.extend_from_slice(&54321u16.to_be_bytes());
        frame.extend_from_slice(&dst_port.to_be_bytes());
        frame.extend_from_slice(&[0u8; 8]); // seq + ack
        frame.extend_from_slice(&[0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]); // data offset=5
        frame.extend_from_slice(tcp_payload);
        frame
    }

    fn build_tls_client_hello(sni: &str) -> Vec<u8> {
        let sni_bytes = sni.as_bytes();
        let mut sni_ext = Vec::new();
        let list_len = (1 + 2 + sni_bytes.len()) as u16;
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0); // host_name
        sni_ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni_bytes);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0u16.to_be_bytes()); // extension_type = server_name
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0xaa; 32]); // random
        body.push(0); // session_id_len
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(1); // compression_methods len
        body.push(0); // null
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(1); // ClientHello
        let hs_len = body.len();
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.push(22); // Handshake
        rec.extend_from_slice(&[0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn extended_decoder_parses_tcp_dot_doh_sni_and_udp_dns_response() {
        // TCP port 853 (DoT)
        let dot_frame = build_ipv4_tcp_frame([1, 1, 1, 1], DOT_PORT, &[]);
        let DecodedPacket::TransportFlow(dot_flow) =
            decode_frame_extended(DLT_EN10MB, &dot_frame).unwrap()
        else {
            panic!("expected TransportFlow for DoT");
        };
        assert_eq!(dot_flow.destination_port, DOT_PORT);
        assert_eq!(dot_flow.protocol, TransportProtocol::Tcp);
        assert_eq!(dot_flow.server_name, None);

        // TCP port 443 with TLS ClientHello SNI ("dns.google")
        let hello = build_tls_client_hello("dns.google");
        let doh_frame = build_ipv4_tcp_frame([8, 8, 8, 8], DOH_HTTPS_PORT, &hello);
        let DecodedPacket::TransportFlow(doh_flow) =
            decode_frame_extended(DLT_EN10MB, &doh_frame).unwrap()
        else {
            panic!("expected TransportFlow for DoH");
        };
        assert_eq!(doh_flow.destination_port, DOH_HTTPS_PORT);
        assert_eq!(doh_flow.server_name.as_deref(), Some("dns.google"));

        // UDP DNS response (src_port=53, QR=1, NXDOMAIN)
        let mut resp_frame =
            crate::fixture::decode_hex(include_bytes!("../tests/fixtures/query-a.hex")).unwrap();
        // Swap src/dst UDP ports (src=53, dst=53000) and set QR=1 + RCODE=3 (NXDOMAIN)
        resp_frame[34..36].copy_from_slice(&53u16.to_be_bytes());
        resp_frame[36..38].copy_from_slice(&53000u16.to_be_bytes());
        resp_frame[44] |= 0x80; // QR=1
        resp_frame[45] = (resp_frame[45] & 0xf0) | (RCODE_NXDOMAIN as u8);
        let DecodedPacket::DnsResponse(pkt_resp) =
            decode_frame_extended(DLT_EN10MB, &resp_frame).unwrap()
        else {
            panic!("expected DnsResponse");
        };
        assert_eq!(pkt_resp.response.rcode, RCODE_NXDOMAIN);
        assert_eq!(pkt_resp.source_port, 53);
    }

    fn build_ipv6_ext_frame(
        dst_ip: Ipv6Addr,
        first_next_header: u8,
        ext_headers: &[u8],
        transport: &[u8],
    ) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0u8; 12]);
        frame.extend_from_slice(&0x86ddu16.to_be_bytes());
        let payload_len = (ext_headers.len() + transport.len()) as u16;
        frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        frame.extend_from_slice(&payload_len.to_be_bytes());
        frame.push(first_next_header);
        frame.push(64); // hop limit
        let src_ip: Ipv6Addr = "2001:db8::10".parse().unwrap();
        frame.extend_from_slice(&src_ip.octets());
        frame.extend_from_slice(&dst_ip.octets());
        frame.extend_from_slice(ext_headers);
        frame.extend_from_slice(transport);
        frame
    }

    #[test]
    fn extended_decoder_walks_ipv6_extension_headers_for_dot_doh_and_responses() {
        // 1. IPv6 Hop-by-Hop (0) -> TCP port 853 (DoT)
        let mut tcp_dot = Vec::new();
        tcp_dot.extend_from_slice(&54321u16.to_be_bytes());
        tcp_dot.extend_from_slice(&DOT_PORT.to_be_bytes());
        tcp_dot.extend_from_slice(&[0u8; 8]);
        tcp_dot.extend_from_slice(&[0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
        let hbh_to_tcp = [6u8, 0, 1, 4, 0, 0, 0, 0]; // Next=TCP(6), HdrExtLen=0 (8B)
        let dot_dst: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let dot_frame = build_ipv6_ext_frame(dot_dst, 0, &hbh_to_tcp, &tcp_dot);
        let DecodedPacket::TransportFlow(flow) =
            decode_frame_extended(DLT_EN10MB, &dot_frame).unwrap()
        else {
            panic!("expected TransportFlow through IPv6 Hop-by-Hop header");
        };
        assert_eq!(flow.destination_ip, IpAddr::V6(dot_dst));
        assert_eq!(flow.destination_port, DOT_PORT);
        assert_eq!(flow.protocol, TransportProtocol::Tcp);

        // 2. IPv6 Hop-by-Hop (0) -> Routing (43) -> Atomic Fragment (44) -> DestOpts (60) -> TCP DoH w/ SNI
        let hello = build_tls_client_hello("dns.google");
        let mut tcp_doh = Vec::new();
        tcp_doh.extend_from_slice(&54322u16.to_be_bytes());
        tcp_doh.extend_from_slice(&DOH_HTTPS_PORT.to_be_bytes());
        tcp_doh.extend_from_slice(&[0u8; 8]);
        tcp_doh.extend_from_slice(&[0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
        tcp_doh.extend_from_slice(&hello);
        let mut chain = Vec::new();
        chain.extend_from_slice(&[43, 0, 0, 0, 0, 0, 0, 0]); // HBH -> Routing
        chain.extend_from_slice(&[44, 0, 0, 0, 0, 0, 0, 0]); // Routing -> Fragment
        chain.extend_from_slice(&[60, 0, 0, 0, 0, 0, 0, 1]); // Atomic Fragment -> DestOpts
        chain.extend_from_slice(&[6, 0, 1, 4, 0, 0, 0, 0]); // DestOpts -> TCP
        let doh_dst: Ipv6Addr = "2001:4860:4860::8888".parse().unwrap();
        let doh_frame = build_ipv6_ext_frame(doh_dst, 0, &chain, &tcp_doh);
        let DecodedPacket::TransportFlow(doh_flow) =
            decode_frame_extended(DLT_EN10MB, &doh_frame).unwrap()
        else {
            panic!("expected DoH TransportFlow through IPv6 extension chain");
        };
        assert_eq!(doh_flow.destination_port, DOH_HTTPS_PORT);
        assert_eq!(doh_flow.server_name.as_deref(), Some("dns.google"));

        // 3. IPv6 Hop-by-Hop (0) -> UDP DNS response (src_port=53, NXDOMAIN)
        let mut v6_resp =
            crate::fixture::decode_hex(include_bytes!("../tests/fixtures/query-v6.hex")).unwrap();
        // Extract UDP+DNS payload from query-v6.hex (Ethernet 14B + IPv6 40B = offset 54)
        let mut udp_dns = v6_resp.split_off(54);
        udp_dns[0..2].copy_from_slice(&53u16.to_be_bytes()); // src=53
        udp_dns[2..4].copy_from_slice(&53000u16.to_be_bytes()); // dst=53000
        udp_dns[10] |= 0x80; // QR=1
        udp_dns[11] = (udp_dns[11] & 0xf0) | (RCODE_NXDOMAIN as u8);
        let hbh_to_udp = [17u8, 0, 1, 4, 0, 0, 0, 0];
        let resp_frame =
            build_ipv6_ext_frame("2001:db8::53".parse().unwrap(), 0, &hbh_to_udp, &udp_dns);
        let DecodedPacket::DnsResponse(pkt_resp) =
            decode_frame_extended(DLT_EN10MB, &resp_frame).unwrap()
        else {
            panic!("expected DnsResponse through IPv6 Hop-by-Hop header");
        };
        assert_eq!(pkt_resp.response.rcode, RCODE_NXDOMAIN);

        // 4. Rejects non-atomic fragment, late Hop-by-Hop, and > MAX_EXTENSION_HEADERS
        let non_atomic_frag = [6u8, 0, 0x00, 0x01, 0, 0, 0, 1]; // M=1
        let frag_frame = build_ipv6_ext_frame(dot_dst, 44, &non_atomic_frag, &tcp_dot);
        assert!(matches!(
            decode_frame_extended(DLT_EN10MB, &frag_frame),
            Err(DecodeError::Unsupported("IPv6 fragmentation"))
        ));

        let late_hbh = [0u8, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0];
        let late_frame = build_ipv6_ext_frame(dot_dst, 60, &late_hbh, &tcp_dot);
        assert!(matches!(
            decode_frame_extended(DLT_EN10MB, &late_frame),
            Err(DecodeError::Malformed("Hop-by-Hop header must be first"))
        ));

        let mut too_many = vec![0u8; (MAX_EXTENSION_HEADERS + 1) * 8];
        for i in 0..=MAX_EXTENSION_HEADERS {
            too_many[i * 8] = if i == MAX_EXTENSION_HEADERS { 6 } else { 60 };
        }
        let deep_frame = build_ipv6_ext_frame(dot_dst, 60, &too_many, &tcp_dot);
        assert!(matches!(
            decode_frame_extended(DLT_EN10MB, &deep_frame),
            Err(DecodeError::Unsupported("IPv6 extension header limit"))
        ));
    }

    fn build_ipv4_udp_frame(
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        udp_payload: &[u8],
    ) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0u8; 12]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        let udp_len = (8 + udp_payload.len()) as u16;
        let total_len = 20 + udp_len;
        frame.extend_from_slice(&[0x45, 0x00]);
        frame.extend_from_slice(&total_len.to_be_bytes());
        frame.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 64, 17, 0, 0]);
        frame.extend_from_slice(&[192, 0, 2, 10]);
        frame.extend_from_slice(&dst_ip);
        frame.extend_from_slice(&src_port.to_be_bytes());
        frame.extend_from_slice(&dst_port.to_be_bytes());
        frame.extend_from_slice(&udp_len.to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.extend_from_slice(udp_payload);
        frame
    }

    #[test]
    fn extended_decoder_catches_sport_53_doh3_doq_and_enforces_dns_port_direction() {
        // 1. UDP DoH3 (dport=443) and DoQ (dport=853) with spoofed sport=53 MUST be caught as
        //    TransportFlow rather than falling into DNS parsing.
        let quic_like_payload = [0xc0, 0x00, 0x00, 0x00, 0x01, 0x08, 0xaa, 0xbb];
        for (dst_ip, dst_port) in [([8, 8, 8, 8], DOH_HTTPS_PORT), ([1, 1, 1, 1], DOT_PORT)] {
            let frame = build_ipv4_udp_frame(dst_ip, 53, dst_port, &quic_like_payload);
            let DecodedPacket::TransportFlow(flow) =
                decode_frame_extended(DLT_EN10MB, &frame).unwrap()
            else {
                panic!("expected TransportFlow for sport=53 -> dport={dst_port}");
            };
            assert_eq!(flow.source_port, 53);
            assert_eq!(flow.destination_port, dst_port);
            assert_eq!(flow.protocol, TransportProtocol::Udp);
        }

        // 2. Outbound UDP packet to dport=53 (sport=53000) with spoofed QR=1 MUST NOT be
        //    misclassified as DnsResponse.
        let mut spoofed_outbound =
            crate::fixture::decode_hex(include_bytes!("../tests/fixtures/query-a.hex")).unwrap();
        spoofed_outbound[34..36].copy_from_slice(&53000u16.to_be_bytes());
        spoofed_outbound[36..38].copy_from_slice(&53u16.to_be_bytes());
        spoofed_outbound[44] |= 0x80; // QR=1 on outbound port-53 packet
        spoofed_outbound[45] = (spoofed_outbound[45] & 0xf0) | (RCODE_NXDOMAIN as u8);
        assert!(
            matches!(
                decode_frame_extended(DLT_EN10MB, &spoofed_outbound),
                Err(DecodeError::Unsupported("DNS response"))
            ),
            "sport=53000 -> dport=53 with QR=1 must be rejected as unsupported DNS response"
        );

        // 3. Packet from sport=53 -> dport=53000 with QR=0 MUST NOT be misclassified as DnsQuery.
        let mut spoofed_inbound =
            crate::fixture::decode_hex(include_bytes!("../tests/fixtures/query-a.hex")).unwrap();
        spoofed_inbound[34..36].copy_from_slice(&53u16.to_be_bytes());
        spoofed_inbound[36..38].copy_from_slice(&53000u16.to_be_bytes());
        assert!(
            matches!(
                decode_frame_extended(DLT_EN10MB, &spoofed_inbound),
                Err(DecodeError::Unsupported("DNS query"))
            ),
            "sport=53 -> dport=53000 with QR=0 must be rejected as unsupported DNS query"
        );

        // 4. Symmetric sport=53 -> dport=53 dispatches cleanly by QR flag.
        let mut sym_query =
            crate::fixture::decode_hex(include_bytes!("../tests/fixtures/query-a.hex")).unwrap();
        sym_query[34..36].copy_from_slice(&53u16.to_be_bytes());
        sym_query[36..38].copy_from_slice(&53u16.to_be_bytes());
        assert!(matches!(
            decode_frame_extended(DLT_EN10MB, &sym_query),
            Ok(DecodedPacket::DnsQuery(_))
        ));

        let mut sym_resp = sym_query;
        sym_resp[44] |= 0x80;
        assert!(matches!(
            decode_frame_extended(DLT_EN10MB, &sym_resp),
            Ok(DecodedPacket::DnsResponse(_))
        ));
    }
}
