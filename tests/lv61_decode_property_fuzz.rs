//! Lv 61 zero-dependency deterministic Property/Fuzz test suite for `veil-blackhole` packet decoders.

use std::net::Ipv6Addr;

use veil_blackhole::anomaly::{DOH_HTTPS_PORT, DOT_PORT, TransportProtocol};
use veil_blackhole::decode::{
    DLT_EN10MB, DecodedPacket, decode_frame, decode_frame_checked, decode_frame_extended,
    decode_frame_offline,
};
use veil_blackhole::error::DecodeError;

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_u16(&mut self) -> u16 {
        (self.next_u64() >> 48) as u16
    }

    fn next_u8(&mut self) -> u8 {
        (self.next_u64() >> 56) as u8
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        let mut i = 0;
        while i < out.len() {
            let word = self.next_u64().to_le_bytes();
            let take = (out.len() - i).min(8);
            out[i..i + take].copy_from_slice(&word[..take]);
            i += take;
        }
    }
}

fn build_dns_wire(rng: &mut SplitMix64, is_response: bool) -> Vec<u8> {
    let mut msg = Vec::with_capacity(48);
    msg.extend_from_slice(&rng.next_u16().to_be_bytes());
    let rcode = rng.next_u8() & 0x0f;
    let flags: u16 = if is_response {
        0x8180 | u16::from(rcode)
    } else {
        0x0100
    };
    msg.extend_from_slice(&flags.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    msg.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    msg.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    msg.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

    let label_len = ((rng.next_u8() % 12) + 1) as usize;
    msg.push(label_len as u8);
    for _ in 0..label_len {
        let ch = b'a' + (rng.next_u8() % 26);
        msg.push(ch);
    }
    msg.extend_from_slice(b"\x04test\x00");
    msg.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    msg.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    msg
}

fn build_ipv4_udp_frame(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 20 + udp_len;
    let mut frame = Vec::with_capacity(14 + usize::from(total_len));
    frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.extend_from_slice(&[0x45, 0x00]);
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&[0x12, 0x34, 0x40, 0x00, 64, 17, 0x00, 0x00]);
    frame.extend_from_slice(&src_ip);
    frame.extend_from_slice(&dst_ip);
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn build_ipv6_udp_frame(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    first_next_header: u8,
    ext_headers: &[u8],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let payload_len = (ext_headers.len() as u16) + udp_len;
    let mut frame = Vec::with_capacity(14 + 40 + usize::from(payload_len));
    frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
    frame.extend_from_slice(&0x86ddu16.to_be_bytes());
    frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    frame.extend_from_slice(&payload_len.to_be_bytes());
    frame.push(first_next_header);
    frame.push(64);
    frame.extend_from_slice(&src_ip.octets());
    frame.extend_from_slice(&dst_ip.octets());
    frame.extend_from_slice(ext_headers);
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&0xffffu16.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

#[test]
fn lv61_property_fuzz_all_decoders_never_panic_and_preserve_consistency() {
    let mut rng = SplitMix64::new(0x5645_494c_4248_0061);
    let mut buf = [0u8; 512];

    let base_v4 = veil_blackhole::fixture::decode_hex(include_bytes!("fixtures/query-a.hex"))
        .expect("valid query-a fixture");
    let base_v6 = veil_blackhole::fixture::decode_hex(include_bytes!("fixtures/query-v6.hex"))
        .expect("valid query-v6 fixture");

    // 1. 6,000 unstructured & semi-structured Ethernet/IPv4/IPv6/TCP/UDP/TLS fuzz frames
    for case_idx in 0..6_000usize {
        let len = (rng.next_u64() as usize) % (buf.len() + 1);
        rng.fill_bytes(&mut buf[..len]);

        // Bias half of cases toward realistic EtherTypes and protocols to reach deep parser paths
        if case_idx % 2 == 0 && len >= 14 {
            let ethertype: u16 = match case_idx % 5 {
                0 | 1 => 0x0800,
                2 | 3 => 0x86dd,
                _ => 0x8100,
            };
            buf[12..14].copy_from_slice(&ethertype.to_be_bytes());
            if ethertype == 0x0800 && len >= 34 {
                buf[14] = 0x40 | ((rng.next_u8() & 0x07).max(5));
                let ip_total = ((len - 14) as u16).to_be_bytes();
                buf[16..18].copy_from_slice(&ip_total);
                buf[20..22].copy_from_slice(&0x4000u16.to_be_bytes());
                buf[23] = if case_idx % 3 == 0 { 6 } else { 17 };
            } else if ethertype == 0x86dd && len >= 54 {
                buf[14] = 0x60;
                let plen = ((len - 54) as u16).to_be_bytes();
                buf[18..20].copy_from_slice(&plen);
                buf[20] = [0u8, 6, 17, 43, 44, 60][case_idx % 6];
            }
        }

        let dlt = if case_idx % 32 == 0 {
            rng.next_u64() as u32
        } else {
            DLT_EN10MB
        };
        let frame = &buf[..len];

        let live = decode_frame(dlt, frame);
        let offline = decode_frame_offline(dlt, frame);
        let checked = decode_frame_checked(dlt, frame);
        let _extended = decode_frame_extended(dlt, frame);

        // Live success implies offline success with identical PacketQuery.
        if let Ok(ref q_live) = live {
            let q_off = offline
                .as_ref()
                .expect("decode_frame_offline must succeed whenever decode_frame succeeds");
            assert_eq!(q_live, q_off);
        }
        // Checked success implies offline success with identical PacketQuery.
        if let Ok((ref q_chk, ref csum)) = checked {
            assert!(csum.is_some());
            let q_off = offline
                .as_ref()
                .expect("decode_frame_offline must succeed whenever decode_frame_checked succeeds");
            assert_eq!(q_chk, q_off);
        }
    }

    // 2. 3,000 differential bit/byte mutation fuzz cases seeded from valid IPv4 & IPv6 fixtures
    for case_idx in 0..3_000usize {
        let mut mutated = if case_idx % 2 == 0 {
            base_v4.clone()
        } else {
            base_v6.clone()
        };
        let mutations = ((rng.next_u8() % 4) + 1) as usize;
        for _ in 0..mutations {
            let pos = (rng.next_u64() as usize) % mutated.len();
            mutated[pos] ^= 1u8 << (rng.next_u8() & 7);
        }
        if case_idx % 7 == 0 {
            let trunc = (rng.next_u64() as usize) % mutated.len();
            mutated.truncate(trunc);
        }

        let live = decode_frame(DLT_EN10MB, &mutated);
        let offline = decode_frame_offline(DLT_EN10MB, &mutated);
        let checked = decode_frame_checked(DLT_EN10MB, &mutated);
        let extended = decode_frame_extended(DLT_EN10MB, &mutated);

        if let Ok(ref q_live) = live {
            assert_eq!(Some(q_live), offline.as_ref().ok());
        }
        if let Ok((ref q_chk, _)) = checked {
            assert_eq!(Some(q_chk), offline.as_ref().ok());
        }
        if let Ok(DecodedPacket::DnsQuery(ref q_ext)) = extended
            && q_ext.source_port != 53
        {
            assert_eq!(q_ext.destination_port, 53);
            assert_eq!(q_ext.dns.flags & 0x8000, 0);
        }
        if let Ok(DecodedPacket::DnsResponse(ref r_ext)) = extended {
            assert_eq!(r_ext.source_port, 53);
            assert_ne!(r_ext.response.flags & 0x8000, 0);
        }
    }
}

#[test]
fn lv61_property_fuzz_qr_direction_and_sport53_doh3_doq_non_bypass() {
    let mut rng = SplitMix64::new(0x5645_494c_444e_5361);
    let src_v6 = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x10);
    let dst_v6 = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);

    // 3,000 structured UDP port × QR × IPv4/IPv6-extension cases (total suite = 12,000 cases >= 10,000)
    for case_idx in 0..3_000usize {
        let is_response = (rng.next_u8() & 1) != 0;
        let dns_payload = build_dns_wire(&mut rng, is_response);

        let sport: u16 = match case_idx % 5 {
            0 | 1 => 53,
            2 => DOH_HTTPS_PORT,
            3 => DOT_PORT,
            _ => 1024 + (rng.next_u16() % 60_000),
        };
        let dport: u16 = match (case_idx / 5) % 6 {
            0 => DOH_HTTPS_PORT,
            1 => DOT_PORT,
            2 | 3 => 53,
            4 => 53000 + (rng.next_u16() % 1000),
            _ => rng.next_u16(),
        };

        let frame = if case_idx % 2 == 0 {
            build_ipv4_udp_frame([192, 0, 2, 10], [1, 1, 1, 1], sport, dport, &dns_payload)
        } else {
            // Exercise IPv6 with 0..=3 valid extension headers (Hop-by-Hop, Routing, Atomic Fragment)
            let ext_mode = (case_idx / 2) % 4;
            let (first_nh, chain): (u8, Vec<u8>) = match ext_mode {
                0 => (17, Vec::new()),
                1 => (0, vec![17, 0, 1, 4, 0, 0, 0, 0]),
                2 => (
                    0,
                    vec![
                        43, 0, 1, 4, 0, 0, 0, 0, // HBH -> Routing
                        17, 0, 0, 0, 0, 0, 0, 0, // Routing -> UDP
                    ],
                ),
                _ => (
                    0,
                    vec![
                        44, 0, 1, 4, 0, 0, 0, 0, // HBH -> Atomic Fragment
                        60, 0, 0, 0, 0, 0, 0, 1, // Atomic Fragment -> DestOpts
                        17, 0, 1, 4, 0, 0, 0, 0, // DestOpts -> UDP
                    ],
                ),
            };
            build_ipv6_udp_frame(src_v6, dst_v6, first_nh, &chain, sport, dport, &dns_payload)
        };

        let ext_res = decode_frame_extended(DLT_EN10MB, &frame);
        let live_res = decode_frame(DLT_EN10MB, &frame);
        let off_res = decode_frame_offline(DLT_EN10MB, &frame);

        if dport == DOH_HTTPS_PORT || dport == DOT_PORT {
            // Invariant 1: DoH3 (443) and DoQ (853) MUST ALWAYS be caught as TransportFlow(Udp),
            // even when sport == 53 and the UDP payload contains valid DNS response wire bytes.
            let Ok(DecodedPacket::TransportFlow(flow)) = ext_res else {
                panic!(
                    "sport={sport} -> dport={dport} must decode as TransportFlow, got {ext_res:?}"
                );
            };
            assert_eq!(flow.source_port, sport);
            assert_eq!(flow.destination_port, dport);
            assert_eq!(flow.protocol, TransportProtocol::Udp);
            assert!(live_res.is_err());
            assert!(off_res.is_err());
        } else if dport == 53 && sport != 53 {
            // Invariant 2: Outbound port 53 requires QR == 0 (never produces DnsResponse).
            if is_response {
                assert!(matches!(
                    ext_res,
                    Err(DecodeError::Unsupported("DNS response"))
                ));
                assert!(live_res.is_err());
                assert!(off_res.is_err());
            } else {
                assert!(matches!(ext_res, Ok(DecodedPacket::DnsQuery(_))));
            }
        } else if sport == 53 && dport != 53 {
            // Invariant 3: Inbound from sport == 53 requires QR == 1 (never produces DnsQuery).
            assert!(live_res.is_err());
            assert!(off_res.is_err());
            if is_response {
                assert!(matches!(ext_res, Ok(DecodedPacket::DnsResponse(_))));
            } else {
                assert!(matches!(
                    ext_res,
                    Err(DecodeError::Unsupported("DNS query"))
                ));
            }
        } else if sport == 53 && dport == 53 {
            // Invariant 4: Symmetric 53 <-> 53 dispatches strictly on QR bit.
            if is_response {
                assert!(matches!(ext_res, Ok(DecodedPacket::DnsResponse(_))));
                assert!(live_res.is_err());
                assert!(off_res.is_err());
            } else {
                assert!(matches!(ext_res, Ok(DecodedPacket::DnsQuery(_))));
            }
        } else {
            assert!(matches!(
                ext_res,
                Err(DecodeError::Unsupported("UDP port is not DNS/DoT/DoH"))
            ));
            assert!(live_res.is_err());
            assert!(off_res.is_err());
        }
    }
}

#[test]
fn lv61_property_fuzz_tcp_tls_sni_never_panics_and_preserves_ascii_invariant() {
    let mut rng = SplitMix64::new(0x5645_494c_534e_4961);

    let mut base_hello = [0u8; 62];
    base_hello[0] = 22;
    base_hello[1] = 3;
    base_hello[2] = 1;
    base_hello[3..5].copy_from_slice(&57u16.to_be_bytes());
    base_hello[5] = 1;
    base_hello[6..9].copy_from_slice(&[0, 0, 53]);
    base_hello[9..11].copy_from_slice(&[3, 3]);
    base_hello[43] = 0;
    base_hello[44..46].copy_from_slice(&0u16.to_be_bytes());
    base_hello[46] = 0;
    base_hello[47..49].copy_from_slice(&13u16.to_be_bytes());
    base_hello[49..51].copy_from_slice(&0u16.to_be_bytes());
    base_hello[51..53].copy_from_slice(&9u16.to_be_bytes());
    base_hello[53..55].copy_from_slice(&7u16.to_be_bytes());
    base_hello[55] = 0;
    base_hello[56..58].copy_from_slice(&4u16.to_be_bytes());
    base_hello[58..62].copy_from_slice(b"a.io");

    // 2,000 TCP DoH/DoT TLS ClientHello mutation cases (total suite = 14,000 cases >= 10,000)
    for case_idx in 0..2_000usize {
        let mut tls_payload = if case_idx == 0 {
            base_hello.to_vec()
        } else if case_idx % 2 == 0 {
            let mut v = base_hello.to_vec();
            let flips = ((rng.next_u8() % 4) + 1) as usize;
            for _ in 0..flips {
                let pos = (rng.next_u64() as usize) % v.len();
                v[pos] = rng.next_u8();
            }
            if case_idx % 6 == 0 {
                v.truncate((rng.next_u64() as usize) % v.len());
            }
            v
        } else {
            let len = (rng.next_u64() as usize) % 128;
            let mut v = vec![0u8; len];
            rng.fill_bytes(&mut v);
            v
        };

        let dport = if case_idx % 3 == 0 {
            DOT_PORT
        } else {
            DOH_HTTPS_PORT
        };
        let total_len = (20 + 20 + tls_payload.len()) as u16;
        let mut frame = Vec::with_capacity(14 + usize::from(total_len));
        frame.extend_from_slice(&[0u8; 12]);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.extend_from_slice(&[0x45, 0x00]);
        frame.extend_from_slice(&total_len.to_be_bytes());
        frame.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 64, 6, 0, 0]);
        frame.extend_from_slice(&[192, 0, 2, 10, 8, 8, 8, 8]);
        frame.extend_from_slice(&54321u16.to_be_bytes());
        frame.extend_from_slice(&dport.to_be_bytes());
        frame.extend_from_slice(&[0u8; 8]);
        frame.extend_from_slice(&[0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
        frame.append(&mut tls_payload);

        let res = decode_frame_extended(DLT_EN10MB, &frame);
        let Ok(DecodedPacket::TransportFlow(flow)) = res else {
            panic!("valid TCP header to {dport} must decode as TransportFlow: {res:?}");
        };
        assert_eq!(flow.protocol, TransportProtocol::Tcp);
        assert_eq!(flow.destination_port, dport);
        if case_idx == 0 {
            assert_eq!(flow.server_name.as_deref(), Some("a.io"));
        }
        if let Some(ref sni) = flow.server_name {
            assert!(!sni.is_empty() && sni.len() <= 255);
            assert!(
                sni.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            );
        }
    }
}
