//! L2/DNS anomaly & tunneling detector for read-only `/dev/bpf` observation (`Lv 35`, pure Rust).
//!
//! Evaluates decoded outbound `PacketQuery` records without mutating network state or
//! transmitting any packets:
//! - Long encoded labels (default `> 32` bytes for unbroken labels, `> 48` for hyphenated labels)
//! - High Shannon entropy unbroken label segments (default `>= 3.6` bits/char on segments `>= 18` bytes;
//!   hyphenated multi-word English hostnames are evaluated per hyphen-delimited segment so normal
//!   cloud/CDN names do not false-positive)
//! - Aggregate multi-label subdomain entropy / length (`>= 32` concatenated non-hyphenated subdomain
//!   bytes with entropy `>= 3.5`, catching split sub-18-byte Base32/Hex chunks)
//! - Numeric/octal-encoded exfiltration labels (`>= 24` bytes with `>= 80%` ASCII digits)
//! - Deep subdomain stacking (default `> 6` labels, exempting standard `.in-addr.arpa`/`.ip6.arpa`
//!   reverse PTR lookups) or excessive QNAME length (default `> 120` bytes)
//! - Unauthorized DNS resolver destinations when a resolver allowlist is configured (with
//!   IPv4-mapped IPv6 normalization)
//!
//! Boundary: single-packet stateless heuristics cannot detect arbitrarily low-alphabet or
//! ultra-low-rate covert channels without stateful multi-query rate tracking.

use crate::decode::PacketQuery;
use crate::dns::DnsQuery;
use std::net::IpAddr;

#[derive(Clone, Debug, PartialEq)]
pub struct DnsAnomalyPolicy {
    pub max_label_len: usize,
    pub max_hyphenated_label_len: usize,
    pub max_total_len: usize,
    pub max_label_count: usize,
    pub entropy_min_label_len: usize,
    pub max_label_entropy_bits: f64,
    pub aggregate_subdomain_min_len: usize,
    pub aggregate_subdomain_max_entropy_bits: f64,
    pub numeric_label_min_len: usize,
    pub allowed_resolvers: Vec<IpAddr>,
}

impl Default for DnsAnomalyPolicy {
    fn default() -> Self {
        Self {
            max_label_len: 32,
            max_hyphenated_label_len: 48,
            max_total_len: 120,
            max_label_count: 6,
            entropy_min_label_len: 18,
            max_label_entropy_bits: 3.6,
            aggregate_subdomain_min_len: 32,
            aggregate_subdomain_max_entropy_bits: 3.5,
            numeric_label_min_len: 24,
            allowed_resolvers: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnomalyReason {
    ExcessiveLabelLength { len: usize, max: usize },
    HighEntropyLabel { len: usize, entropy_milli: u32 },
    AggregateSubdomainEntropy { len: usize, entropy_milli: u32 },
    NumericEncodedLabel { len: usize, digit_pct: u8 },
    ExcessiveTotalLength { len: usize, max: usize },
    ExcessiveLabelDepth { count: usize, max: usize },
    UnauthorizedResolver { destination: IpAddr },
}

impl AnomalyReason {
    /// Format an anomaly reason while respecting `--show-endpoints` privacy rules.
    pub fn format_display(&self, show_endpoints: bool) -> String {
        match self {
            Self::UnauthorizedResolver { destination } if show_endpoints => {
                format!("UnauthorizedResolver({destination})")
            }
            Self::UnauthorizedResolver { .. } => "UnauthorizedResolver([redacted])".to_owned(),
            other => format!("{other:?}"),
        }
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

fn is_canonical_ipv4_octet(label: &[u8]) -> bool {
    if label.is_empty() || label.len() > 3 || !label.iter().all(u8::is_ascii_digit) {
        return false;
    }
    if label.len() > 1 && label[0] == b'0' {
        return false;
    }
    std::str::from_utf8(label)
        .ok()
        .and_then(|s| s.parse::<u8>().ok())
        .is_some()
}

pub(crate) fn is_strict_reverse_ptr_name(labels: &[Vec<u8>]) -> bool {
    let n = labels.len();
    if n == 6
        && labels[5].eq_ignore_ascii_case(b"arpa")
        && labels[4].eq_ignore_ascii_case(b"in-addr")
    {
        return labels[..4].iter().all(|l| is_canonical_ipv4_octet(l));
    }
    if n == 34
        && labels[33].eq_ignore_ascii_case(b"arpa")
        && labels[32].eq_ignore_ascii_case(b"ip6")
    {
        return labels[..32]
            .iter()
            .all(|l| l.len() == 1 && l[0].is_ascii_hexdigit());
    }
    false
}

fn is_reverse_ptr_domain(labels: &[Vec<u8>]) -> bool {
    is_strict_reverse_ptr_name(labels)
}

fn is_hyphenated_word_label(label: &[u8]) -> bool {
    if !label.contains(&b'-') {
        return false;
    }
    // Treat as a hyphenated multi-word hostname if split into >=2 non-empty segments
    // where each segment is short (<= 16 bytes) and ASCII alphanumeric.
    let mut count = 0usize;
    for seg in label.split(|&b| b == b'-') {
        if seg.is_empty() || seg.len() > 16 || !seg.iter().all(|b| b.is_ascii_alphanumeric()) {
            return false;
        }
        count += 1;
    }
    count >= 2
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsAnomalyVerdict {
    pub anomalous: bool,
    pub reasons: Vec<AnomalyReason>,
}

impl DnsAnomalyVerdict {
    pub fn format_reasons(&self, show_endpoints: bool) -> String {
        let parts: Vec<String> = self
            .reasons
            .iter()
            .map(|r| r.format_display(show_endpoints))
            .collect();
        format!("[{}]", parts.join(", "))
    }
}

/// Compute Shannon entropy (bits per byte) of a DNS label, normalized to ASCII lowercase.
pub fn label_shannon_entropy(label: &[u8]) -> f64 {
    if label.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in label {
        counts[b.to_ascii_lowercase() as usize] += 1;
    }
    let n = label.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / n;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Classify a decoded `DnsQuery` against tunneling/exfiltration heuristics.
pub fn inspect_dns_query(query: &DnsQuery, policy: &DnsAnomalyPolicy) -> DnsAnomalyVerdict {
    let mut reasons = Vec::new();
    let mut labels = query.labels.as_slice();
    while labels.last().is_some_and(Vec::is_empty) {
        labels = &labels[..labels.len() - 1];
    }
    let is_ptr = query.query_type == 12 && is_reverse_ptr_domain(labels);
    let total_len: usize = labels.iter().map(Vec::len).sum::<usize>() + labels.len();
    if !is_ptr && total_len > policy.max_total_len {
        reasons.push(AnomalyReason::ExcessiveTotalLength {
            len: total_len,
            max: policy.max_total_len,
        });
    }
    if !is_ptr && labels.len() > policy.max_label_count {
        reasons.push(AnomalyReason::ExcessiveLabelDepth {
            count: labels.len(),
            max: policy.max_label_count,
        });
    }
    for label in labels {
        let hyphenated_words = is_hyphenated_word_label(label);
        let max_len = if hyphenated_words {
            policy.max_hyphenated_label_len
        } else {
            policy.max_label_len
        };
        if label.len() > max_len {
            reasons.push(AnomalyReason::ExcessiveLabelLength {
                len: label.len(),
                max: max_len,
            });
        }
        // Check unbroken segments (split on `-`) so hyphenated multi-word cloud/CDN hostnames
        // do not trigger false positives while long unbroken encoded chunks are always caught.
        for seg in label.split(|&b| b == b'-') {
            if seg.len() >= policy.entropy_min_label_len {
                let ent = label_shannon_entropy(seg);
                if ent >= policy.max_label_entropy_bits {
                    reasons.push(AnomalyReason::HighEntropyLabel {
                        len: seg.len(),
                        entropy_milli: (ent * 1000.0).round() as u32,
                    });
                }
            }
        }
        if label.len() >= policy.numeric_label_min_len {
            let digits = label.iter().filter(|b| b.is_ascii_digit()).count();
            let pct = ((digits * 100) / label.len()) as u8;
            if pct >= 80 {
                reasons.push(AnomalyReason::NumericEncodedLabel {
                    len: label.len(),
                    digit_pct: pct,
                });
            }
        }
    }
    // Aggregate multi-label subdomain entropy check (catches split sub-18-byte encoded chunks
    // while ignoring normal hyphenated multi-word hostnames and PTR records).
    if !is_ptr && labels.len() > 2 {
        let sub_labels = &labels[..labels.len() - 2];
        let mut concat = Vec::new();
        for l in sub_labels {
            if !is_hyphenated_word_label(l) {
                concat.extend_from_slice(l);
            }
        }
        if concat.len() >= policy.aggregate_subdomain_min_len {
            let ent = label_shannon_entropy(&concat);
            if ent >= policy.aggregate_subdomain_max_entropy_bits {
                reasons.push(AnomalyReason::AggregateSubdomainEntropy {
                    len: concat.len(),
                    entropy_milli: (ent * 1000.0).round() as u32,
                });
            }
        }
    }
    DnsAnomalyVerdict {
        anomalous: !reasons.is_empty(),
        reasons,
    }
}

/// Classify a full BPF-decoded `PacketQuery`, including unauthorized DNS resolver egress checks
/// with IPv4-mapped IPv6 normalization.
pub fn inspect_packet_query(packet: &PacketQuery, policy: &DnsAnomalyPolicy) -> DnsAnomalyVerdict {
    let mut verdict = inspect_dns_query(&packet.dns, policy);
    let dest = normalize_ip(packet.destination_ip);
    if !policy.allowed_resolvers.is_empty()
        && !policy
            .allowed_resolvers
            .iter()
            .any(|allowed| normalize_ip(*allowed) == dest)
    {
        verdict.reasons.push(AnomalyReason::UnauthorizedResolver {
            destination: packet.destination_ip,
        });
        verdict.anomalous = true;
    }
    verdict
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::{DLT_EN10MB, decode_frame};
    use crate::records::decode_darwin_records;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn make_query(domain: &str) -> DnsQuery {
        DnsQuery {
            id: 1,
            flags: 0x0100,
            labels: domain
                .split('.')
                .filter(|s| !s.is_empty())
                .map(|s| s.as_bytes().to_vec())
                .collect(),
            query_type: 1,
            query_class: 1,
        }
    }

    #[test]
    fn benign_domains_have_zero_false_positives() {
        let policy = DnsAnomalyPolicy::default();
        for domain in [
            "api.github.com",
            "crates.io",
            "static.rust-lang.org",
            "api.anthropic.com",
            "updates.apple.com",
            "docs.rs",
            "registry.npmjs.org",
            "cloud.debian.org",
            "production-backend-api.example.com",
            "objects-githubusercontent.com",
            "github-production-release-asset.s3.amazonaws.com",
            "my-app-loadbalancer-1234567890.ap-northeast-1.elb.amazonaws.com",
            "550e8400-e29b-41d4-a716-446655440000.svc.example.com",
        ] {
            let v = inspect_dns_query(&make_query(domain), &policy);
            assert!(!v.anomalous, "false positive on {domain}: {:?}", v.reasons);
        }
        // Genuine PTR (QTYPE=12) IPv4 and IPv6 reverse lookups -> 0 FP
        for ptr_domain in [
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
            "1.113.0.203.in-addr.arpa",
        ] {
            let mut q = make_query(ptr_domain);
            q.query_type = 12;
            let v = inspect_dns_query(&q, &policy);
            assert!(
                !v.anomalous,
                "false positive on PTR {ptr_domain}: {:?}",
                v.reasons
            );
        }
    }

    #[test]
    fn catches_arbitrary_payload_ptr_tunneling_under_arpa() {
        let policy = DnsAnomalyPolicy::default();
        // R2A-10: QTYPE=PTR with non-canonical payload labels under .in-addr.arpa MUST be caught.
        let mut fake_ptr = make_query(
            "mzxw6ytboi2dqnzqg.e3tknrwgy4dsnjxge.4tgnjxgq2dmnzwg43.1.113.0.203.in-addr.arpa",
        );
        fake_ptr.query_type = 12;
        assert!(
            inspect_dns_query(&fake_ptr, &policy).anomalous,
            "PTR tunneling with extra payload labels under in-addr.arpa must be caught"
        );
        // Non-PTR QTYPE=A targeting valid 32-nibble ip6.arpa MUST NOT get PTR exemption.
        let non_ptr_ip6 =
            make_query("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa");
        assert!(
            inspect_dns_query(&non_ptr_ip6, &policy).anomalous,
            "non-PTR QTYPE=A on 34-label ip6.arpa must not bypass depth check"
        );
    }

    #[test]
    fn detects_base32_hex_tunneling_deep_labels_and_rogue_resolvers() {
        let mut policy = DnsAnomalyPolicy {
            allowed_resolvers: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))],
            ..Default::default()
        };

        // 1. Base32 exfiltration chunk (high entropy + long label)
        let b32 = make_query("mzxw6ytboi2dqnzqge3tknrwgy4dsnjx.exfil.example.test");
        let v1 = inspect_dns_query(&b32, &policy);
        assert!(v1.anomalous, "base32 exfil must be detected");

        // 2. Hex tunneling chunk
        let hex_q = make_query("4f7a9c1e8b3d6f205a8c4e1b9d7f3a602c5e.c2.example.test");
        let v2 = inspect_dns_query(&hex_q, &policy);
        assert!(v2.anomalous, "hex tunneling must be detected");

        // 3. Deep stacked labels
        let deep = make_query("a.b.c.d.e.f.g.example.test");
        let v3 = inspect_dns_query(&deep, &policy);
        assert!(v3.anomalous, "deep label stacking must be detected");

        // 3b. Split base32 across sub-18-byte labels (both 68-byte and 47-byte payloads)
        let split_b32 = make_query(
            "mzxw6ytboi2dqnzqg.e3tknrwgy4dsnjxge.4tgnjxgq2dmnzwg43.dknjxgq3tknrwgy4d.ex.co",
        );
        let v_split = inspect_dns_query(&split_b32, &policy);
        assert!(
            v_split.anomalous,
            "multi-label split base32 tunneling must be detected"
        );
        let split_47 = make_query("mzxw6ytboi2dqnzqg.e3tknrwgy4dsnjxge.4tgnjxgq2dmnz.a.b");
        let v_split47 = inspect_dns_query(&split_47, &policy);
        assert!(
            v_split47.anomalous,
            "47-byte split base32 tunneling must be detected"
        );

        let octal = make_query("01234567012345670123456701234567.c2.co");
        let v_octal = inspect_dns_query(&octal, &policy);
        assert!(v_octal.anomalous, "32-char octal label must be detected");

        // 4. Real Darwin BPF fixture with unauthorized resolver check
        let raw =
            crate::fixture::decode_hex(include_bytes!("../tests/fixtures/bpf-two-records.hex"))
                .unwrap();
        let records = decode_darwin_records(&raw).unwrap();
        let pkt = decode_frame(DLT_EN10MB, records[0].frame).unwrap();
        let v_rogue = inspect_packet_query(&pkt, &policy);
        assert!(
            v_rogue
                .reasons
                .iter()
                .any(|r| matches!(r, AnomalyReason::UnauthorizedResolver { .. })),
            "rogue DNS resolver destination must be flagged"
        );
        assert!(
            v_rogue.format_reasons(false).contains("[redacted]"),
            "resolver IP must be redacted when show_endpoints=false"
        );
        policy.allowed_resolvers.push(pkt.destination_ip);
        let v_ok = inspect_packet_query(&pkt, &policy);
        assert!(!v_ok.anomalous, "allowlisted fixture DNS must pass");
    }

    #[test]
    fn normalizes_ipv4_mapped_ipv6_and_matches_native_ipv6_resolvers() {
        let mut pkt_v4 = decode_frame(
            DLT_EN10MB,
            &crate::fixture::decode_hex(include_bytes!("../tests/fixtures/query-a.hex")).unwrap(),
        )
        .unwrap();
        let IpAddr::V4(v4) = pkt_v4.destination_ip else {
            panic!("expected IPv4 fixture");
        };
        let mapped_v6 = IpAddr::V6(v4.to_ipv6_mapped());
        let policy_mapped = DnsAnomalyPolicy {
            allowed_resolvers: vec![mapped_v6],
            ..Default::default()
        };
        assert!(!inspect_packet_query(&pkt_v4, &policy_mapped).anomalous);

        pkt_v4.destination_ip = mapped_v6;
        let policy_v4 = DnsAnomalyPolicy {
            allowed_resolvers: vec![IpAddr::V4(v4)],
            ..Default::default()
        };
        assert!(!inspect_packet_query(&pkt_v4, &policy_v4).anomalous);

        let pkt_v6 = decode_frame(
            DLT_EN10MB,
            &crate::fixture::decode_hex(include_bytes!("../tests/fixtures/query-v6.hex")).unwrap(),
        )
        .unwrap();
        let policy_v6_ok = DnsAnomalyPolicy {
            allowed_resolvers: vec![IpAddr::V6("2001:db8::53".parse::<Ipv6Addr>().unwrap())],
            ..Default::default()
        };
        assert!(!inspect_packet_query(&pkt_v6, &policy_v6_ok).anomalous);

        let policy_v6_bad = DnsAnomalyPolicy {
            allowed_resolvers: vec![IpAddr::V6("2001:db8::99".parse::<Ipv6Addr>().unwrap())],
            ..Default::default()
        };
        assert!(inspect_packet_query(&pkt_v6, &policy_v6_bad).anomalous);
    }

    #[test]
    fn handles_trailing_empty_label_safely() {
        let mut q = make_query("mzxw6ytboi2dqnzqg.e3tknrwgy4dsnjxge.4tgnjxgq2dmnz.a.b");
        q.labels.push(Vec::new());
        let v = inspect_dns_query(&q, &DnsAnomalyPolicy::default());
        assert!(v.anomalous);
    }
}
