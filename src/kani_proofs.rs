//! Production-direct Kani formal verification harnesses for `veil-blackhole`.

use crate::anomaly::{DOH_HTTPS_PORT, DOT_PORT};
use crate::decode::{
    MAX_EXTENSION_BYTES, MAX_EXTENSION_HEADERS, UdpRoute, classify_udp_port_direction,
    extract_tls_sni_bytes, ipv6_transport_extended,
};
use crate::error::DecodeError;

#[kani::proof]
#[kani::unwind(10)]
fn kani_ipv6_transport_extended_bounds_and_invariants() {
    let buf: [u8; 96] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 96);

    let ip = &buf[..len];
    let res = ipv6_transport_extended(ip);

    if len < 40 {
        assert!(matches!(res, Err(DecodeError::Malformed(_))));
        return;
    }

    if (ip[0] >> 4) != 6 {
        assert!(matches!(res, Err(DecodeError::Malformed(_))));
        return;
    }

    let payload_len = usize::from(u16::from_be_bytes([ip[4], ip[5]]));
    if payload_len == 0 {
        assert!(matches!(res, Err(DecodeError::Unsupported(_))));
        return;
    }

    let end = 40 + payload_len;
    if end > len {
        assert!(matches!(res, Err(DecodeError::Malformed(_))));
        return;
    }

    let first_next = ip[6];

    // Non-atomic Fragment header at first extension slot is always rejected.
    if first_next == 44 && payload_len >= 8 {
        let frag_off_flags = u16::from_be_bytes([ip[42], ip[43]]);
        if (frag_off_flags & 0xfff9) != 0 {
            assert!(matches!(res, Err(DecodeError::Unsupported(_))));
            return;
        }
    }

    // Hop-by-Hop (0) appearing after any valid first extension header (offset > 40) is rejected.
    if matches!(first_next, 43 | 44 | 60) {
        let first_ext_size = if first_next == 44 {
            if payload_len >= 8 && (u16::from_be_bytes([ip[42], ip[43]]) & 0xfff9) == 0 {
                Some(8usize)
            } else {
                None
            }
        } else if payload_len >= 2 {
            let sz = (usize::from(ip[41]) + 1) * 8;
            if sz <= payload_len && sz <= MAX_EXTENSION_BYTES {
                Some(sz)
            } else {
                None
            }
        } else {
            None
        };
        if first_ext_size.is_some() && ip[40] == 0 {
            assert!(matches!(res, Err(DecodeError::Malformed(_))));
            return;
        }
    }

    if let Ok((proto, transport)) = res {
        assert!(!matches!(proto, 0 | 43 | 44 | 60));
        assert!(transport.len() <= payload_len);
        let ext_bytes = payload_len - transport.len();
        assert!(ext_bytes <= MAX_EXTENSION_BYTES);
        assert!((ext_bytes & 7) == 0);
        assert!(ext_bytes / 8 <= MAX_EXTENSION_HEADERS);

        let ip_base = ip.as_ptr() as usize;
        let tr_base = transport.as_ptr() as usize;
        assert!(tr_base >= ip_base + 40);
        assert!(tr_base + transport.len() == ip_base + end);
        assert!(ip_base + end <= ip_base + len);
    }
}

#[kani::proof]
#[kani::unwind(12)]
fn kani_ipv6_extension_header_depth_limit_enforced() {
    // 40-byte IPv6 base header + up to 10 8-byte extension headers (120 bytes total)
    // so count == MAX_EXTENSION_HEADERS (8) followed by a 9th extension header is symbolically covered.
    let mut buf = [0u8; 120];
    let chain_depth: usize = kani::any();
    kani::assume(chain_depth <= MAX_EXTENSION_HEADERS + 1);
    let terminal_proto: u8 = kani::any();
    kani::assume(!matches!(terminal_proto, 0 | 43 | 44 | 60));

    let payload_len = chain_depth * 8 + 8;
    buf[0] = 0x60;
    let plen_be = (payload_len as u16).to_be_bytes();
    buf[4] = plen_be[0];
    buf[5] = plen_be[1];
    buf[6] = if chain_depth == 0 { terminal_proto } else { 60 };

    let mut idx = 0;
    while idx < chain_depth {
        let off = 40 + idx * 8;
        buf[off] = if idx + 1 == chain_depth {
            terminal_proto
        } else {
            60
        };
        buf[off + 1] = 0; // HdrExtLen = 0 => 8 bytes
        idx += 1;
    }

    let total_len = 40 + payload_len;
    let res = ipv6_transport_extended(&buf[..total_len]);
    if chain_depth > MAX_EXTENSION_HEADERS {
        assert!(matches!(res, Err(DecodeError::Unsupported(_))));
    } else {
        let Ok((proto, transport)) = res else {
            panic!("valid bounded extension chain must succeed");
        };
        assert!(proto == terminal_proto);
        assert!(transport.len() == 8);
    }
}

#[kani::proof]
fn kani_udp_port_direction_no_sport53_bypass() {
    let sport: u16 = kani::any();
    let dport: u16 = kani::any();

    let route = classify_udp_port_direction(sport, dport);

    if dport == DOH_HTTPS_PORT || dport == DOT_PORT {
        // Even when sport == 53, packets to 443 (DoH3/QUIC) or 853 (DoQ) MUST classify as DoqOrDoh3.
        assert!(route == UdpRoute::DoqOrDoh3);
    } else if dport == 53 && sport != 53 {
        assert!(route == UdpRoute::DnsQueryOnly);
    } else if sport == 53 && dport != 53 {
        assert!(route == UdpRoute::DnsResponseOnly);
    } else if sport == 53 && dport == 53 {
        assert!(route == UdpRoute::DnsBidirectional);
    } else {
        assert!(route == UdpRoute::Unsupported);
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn kani_extract_tls_sni_header_offsets_never_panic() {
    // Fully symbolic record/handshake/variable-length header framing up to 48 bytes
    // (proves rec_len/hs_len/sid_len/cs_len/comp_len arithmetic never overflows or panics).
    let buf: [u8; 48] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 48);

    let slice = &buf[..len];
    assert!(extract_tls_sni_bytes(slice).is_none());
}

#[kani::proof]
#[kani::unwind(7)]
fn kani_extract_tls_sni_extensions_bounded_never_panic() {
    // Fixed minimal ClientHello prefix (47 B) + fully symbolic 14-byte extensions section
    // (2 B ext_total + arbitrary TLVs / SNI list / 1..=3 B hostnames) verifying 0 panics,
    // subslice bounds, and strict ASCII hostname invariant in O(1) CBMC unwind depth.
    let mut buf = [0u8; 61];
    let ext_len_bytes: usize = kani::any();
    kani::assume(ext_len_bytes <= 14);
    let total_len = 47 + ext_len_bytes;
    let rec_len = (total_len - 5) as u16;
    let hs_len = (total_len - 9) as u16;

    buf[0] = 22; // Handshake
    buf[1] = 3;
    buf[2] = 3;
    let rec_be = rec_len.to_be_bytes();
    buf[3] = rec_be[0];
    buf[4] = rec_be[1];
    buf[5] = 1; // ClientHello
    let hs_be = hs_len.to_be_bytes();
    buf[7] = hs_be[0];
    buf[8] = hs_be[1];
    buf[9] = 3;
    buf[10] = 3;
    // sid_len = 0 (buf[43]), cs_len = 0 (buf[44..46]), comp_len = 0 (buf[46])
    let sym_tail: [u8; 14] = kani::any();
    buf[47..61].copy_from_slice(&sym_tail);

    let slice = &buf[..total_len];
    if let Some(sni) = extract_tls_sni_bytes(slice) {
        assert!(!sni.is_empty());
        assert!(sni.len() <= 255);
        assert!(sni.len() <= total_len);

        let base = slice.as_ptr() as usize;
        let sni_ptr = sni.as_ptr() as usize;
        assert!(sni_ptr >= base);
        assert!(sni_ptr + sni.len() <= base + total_len);

        let mut i = 0;
        while i < sni.len() {
            let b = sni[i];
            assert!(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
            i += 1;
        }
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn kani_extract_tls_sni_concrete_non_vacuity() {
    // Concrete 62-byte minimal TLS ClientHello confirms non-vacuous reachability of `extract_tls_sni_bytes`.
    let mut hello = [0u8; 62];
    hello[0] = 22; // Handshake
    hello[1] = 3;
    hello[2] = 1;
    hello[3..5].copy_from_slice(&57u16.to_be_bytes());
    hello[5] = 1; // ClientHello
    hello[6..9].copy_from_slice(&[0, 0, 53]);
    hello[9..11].copy_from_slice(&[3, 3]); // TLS 1.2
    // hello[11..43] = 32-byte random (zeros)
    hello[43] = 0; // session_id len = 0
    hello[44..46].copy_from_slice(&0u16.to_be_bytes()); // cipher_suites len = 0
    hello[46] = 0; // compression_methods len = 0
    hello[47..49].copy_from_slice(&13u16.to_be_bytes()); // extensions len = 13
    hello[49..51].copy_from_slice(&0u16.to_be_bytes()); // ext_type = server_name (0)
    hello[51..53].copy_from_slice(&9u16.to_be_bytes()); // ext_len = 9
    hello[53..55].copy_from_slice(&7u16.to_be_bytes()); // list_len = 7
    hello[55] = 0; // host_name (0)
    hello[56..58].copy_from_slice(&4u16.to_be_bytes()); // name_len = 4
    hello[58..62].copy_from_slice(b"a.io");
    let Some(sni) = extract_tls_sni_bytes(&hello) else {
        panic!("minimal valid ClientHello must yield SNI");
    };
    assert!(sni.len() == 4);
    assert!(sni[0] == b'a' && sni[1] == b'.' && sni[2] == b'i' && sni[3] == b'o');
}
