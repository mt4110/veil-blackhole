//! L2/DNS anomaly & tunneling detector for read-only `/dev/bpf` observation (`Lv 35`, pure Rust).
//!
//! Evaluates decoded outbound `PacketQuery` records without mutating network state or
//! transmitting any packets:
//! - Long encoded labels (default `> 32` bytes)
//! - High Shannon entropy labels (default `>= 3.6` bits/char on labels `>= 18` bytes)
//! - Aggregate multi-label subdomain entropy / length (`>= 48` concatenated subdomain bytes with
//!   entropy `>= 3.5`, catching split sub-18-byte Base32/Hex chunks)
//! - Numeric/octal-encoded exfiltration labels (`>= 24` bytes with `>= 80%` ASCII digits)
//! - Deep subdomain stacking (default `> 6` labels) or excessive QNAME length (default `> 120` bytes)
//! - Unauthorized DNS resolver destinations when a resolver allowlist is configured (with
//!   IPv4-mapped IPv6 normalization)

use crate::decode::PacketQuery;
use crate::dns::DnsQuery;
use std::net::IpAddr;

#[derive(Clone, Debug, PartialEq)]
pub struct DnsAnomalyPolicy {
    pub max_label_len: usize,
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
            max_total_len: 120,
            max_label_count: 6,
            entropy_min_label_len: 18,
            max_label_entropy_bits: 3.6,
            aggregate_subdomain_min_len: 48,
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

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsAnomalyVerdict {
    pub anomalous: bool,
    pub reasons: Vec<AnomalyReason>,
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
    let total_len: usize = query.labels.iter().map(Vec::len).sum::<usize>() + query.labels.len();
    if total_len > policy.max_total_len {
        reasons.push(AnomalyReason::ExcessiveTotalLength {
            len: total_len,
            max: policy.max_total_len,
        });
    }
    if query.labels.len() > policy.max_label_count {
        reasons.push(AnomalyReason::ExcessiveLabelDepth {
            count: query.labels.len(),
            max: policy.max_label_count,
        });
    }
    for label in &query.labels {
        if label.len() > policy.max_label_len {
            reasons.push(AnomalyReason::ExcessiveLabelLength {
                len: label.len(),
                max: policy.max_label_len,
            });
        }
        if label.len() >= policy.entropy_min_label_len {
            let ent = label_shannon_entropy(label);
            if ent >= policy.max_label_entropy_bits {
                reasons.push(AnomalyReason::HighEntropyLabel {
                    len: label.len(),
                    entropy_milli: (ent * 1000.0).round() as u32,
                });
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
    // Aggregate multi-label subdomain entropy check (catches split sub-18-byte encoded chunks).
    if query.labels.len() > 2 {
        let sub_labels = &query.labels[..query.labels.len() - 2];
        let mut concat = Vec::new();
        for l in sub_labels {
            concat.extend_from_slice(l);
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
    use std::net::Ipv4Addr;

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
        ] {
            let v = inspect_dns_query(&make_query(domain), &policy);
            assert!(!v.anomalous, "false positive on {domain}: {:?}", v.reasons);
        }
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

        // 3b. R1-11 regression: 4x17-char base32 split across labels + 32-char octal label
        let split_b32 = make_query(
            "mzxw6ytboi2dqnzqg.e3tknrwgy4dsnjxge.4tgnjxgq2dmnzwg43.dknjxgq3tknrwgy4d.ex.co",
        );
        let v_split = inspect_dns_query(&split_b32, &policy);
        assert!(
            v_split.anomalous,
            "multi-label split base32 tunneling must be detected"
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
        policy.allowed_resolvers.push(pkt.destination_ip);
        let v_ok = inspect_packet_query(&pkt, &policy);
        assert!(!v_ok.anomalous, "allowlisted fixture DNS must pass");
    }
}
