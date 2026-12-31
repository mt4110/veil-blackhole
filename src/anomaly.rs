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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const DOT_PORT: u16 = 853;
pub const DOH_HTTPS_PORT: u16 = 443;
pub const MDNS_PORT: u16 = 5353;

/// Closed static allowlist of RFC 6763 / 8552 / 8555 underscore-prefixed DNS protocol, service,
/// and validation attribute labels. Carrying zero attacker-controlled payload bits, these fixed
/// labels do not inflate subdomain depth or aggregate entropy on legitimate SRV / DNS-SD / ACME
/// lookups while arbitrary `_payload` labels remain subject to all length/depth/entropy checks.
const KNOWN_RFC_UNDERSCORE_LABELS: &[&[u8]] = &[
    b"_tcp",
    b"_udp",
    b"_tls",
    b"_sctp",
    b"_quic",
    b"_http",
    b"_https",
    b"_dns",
    b"_acme-challenge",
    b"_dmarc",
    b"_domainkey",
    b"_mta-sts",
    b"_smtp",
    b"_imap",
    b"_caldav",
    b"_carddav",
    b"_airdrop",
    b"_adisk",
    b"_hap",
    b"_raop",
    b"_ipp",
    b"_ipps",
    b"_smb",
    b"_ssh",
    b"_sftp-ssh",
    b"_companion-link",
    b"_sleep-proxy",
    b"_homekit",
    b"_matter",
    b"_matterc",
    b"_meshcop",
    b"_googlecast",
    b"_spotify-connect",
    b"_printer",
    b"_scanner",
    b"_sub",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportProtocol {
    Udp,
    Tcp,
}

impl TransportProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }
}

/// L3/L4 flow metadata used to evaluate DoT (`port 853`), DoH (`port 443` to known resolver IPs
/// or DoH SNI), and unregistered public DNS resolvers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointFlow {
    pub source_ip: IpAddr,
    pub destination_ip: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
    pub protocol: TransportProtocol,
    pub server_name: Option<String>,
}

/// Known DoH/DoT resolver domain suffixes mapped to static provider identifiers (never leaks raw
/// queried subdomains in default redacted alerts).
const KNOWN_DOH_DOT_DOMAINS: &[(&str, &str)] = &[
    ("dns.google", "google"),
    ("dns.google.com", "google"),
    ("cloudflare-dns.com", "cloudflare"),
    ("one.one.one.one", "cloudflare"),
    ("dns.quad9.net", "quad9"),
    ("dns9.quad9.net", "quad9"),
    ("dns10.quad9.net", "quad9"),
    ("dns11.quad9.net", "quad9"),
    ("doh.opendns.com", "opendns"),
    ("dns.opendns.com", "opendns"),
    ("doh.familyshield.opendns.com", "opendns"),
    ("dns.nextdns.io", "nextdns"),
    ("dns.adguard-dns.com", "adguard"),
    ("dns.adguard.com", "adguard"),
    ("unfiltered.adguard-dns.com", "adguard"),
    ("family.adguard-dns.com", "adguard"),
    ("doh.cleanbrowsing.org", "cleanbrowsing"),
    ("dns.mullvad.net", "mullvad"),
    ("doh.mullvad.net", "mullvad"),
    ("dns.switch.ch", "switch"),
    ("doh.dns.sb", "dns-sb"),
    ("dns.controld.com", "controld"),
    ("freedns.controld.com", "controld"),
    ("doh.applied-privacy.net", "applied-privacy"),
];

const KNOWN_DOH_DOT_IPV4: &[(Ipv4Addr, &str)] = &[
    (Ipv4Addr::new(8, 8, 8, 8), "google"),
    (Ipv4Addr::new(8, 8, 4, 4), "google"),
    (Ipv4Addr::new(1, 1, 1, 1), "cloudflare"),
    (Ipv4Addr::new(1, 0, 0, 1), "cloudflare"),
    (Ipv4Addr::new(1, 1, 1, 2), "cloudflare"),
    (Ipv4Addr::new(1, 0, 0, 2), "cloudflare"),
    (Ipv4Addr::new(1, 1, 1, 3), "cloudflare"),
    (Ipv4Addr::new(1, 0, 0, 3), "cloudflare"),
    (Ipv4Addr::new(9, 9, 9, 9), "quad9"),
    (Ipv4Addr::new(149, 112, 112, 112), "quad9"),
    (Ipv4Addr::new(9, 9, 9, 10), "quad9"),
    (Ipv4Addr::new(149, 112, 112, 10), "quad9"),
    (Ipv4Addr::new(9, 9, 9, 11), "quad9"),
    (Ipv4Addr::new(149, 112, 112, 11), "quad9"),
    (Ipv4Addr::new(208, 67, 222, 222), "opendns"),
    (Ipv4Addr::new(208, 67, 220, 220), "opendns"),
    (Ipv4Addr::new(94, 140, 14, 14), "adguard"),
    (Ipv4Addr::new(94, 140, 15, 15), "adguard"),
    (Ipv4Addr::new(45, 90, 28, 0), "nextdns"),
    (Ipv4Addr::new(45, 90, 30, 0), "nextdns"),
];

const KNOWN_DOH_DOT_IPV6: &[(Ipv6Addr, &str)] = &[
    (
        Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
        "google",
    ),
    (
        Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8844),
        "google",
    ),
    (
        Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
        "cloudflare",
    ),
    (
        Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001),
        "cloudflare",
    ),
    (
        Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1112),
        "cloudflare",
    ),
    (
        Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1002),
        "cloudflare",
    ),
    (
        Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1113),
        "cloudflare",
    ),
    (
        Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1003),
        "cloudflare",
    ),
    (
        Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x00fe),
        "quad9",
    ),
    (
        Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x0009),
        "quad9",
    ),
    (
        Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x0010),
        "quad9",
    ),
    (
        Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x0011),
        "quad9",
    ),
    (
        Ipv6Addr::new(0x2620, 0x0119, 0x0035, 0, 0, 0, 0, 0x0035),
        "opendns",
    ),
    (
        Ipv6Addr::new(0x2620, 0x0119, 0x0053, 0, 0, 0, 0, 0x0053),
        "opendns",
    ),
    (
        Ipv6Addr::new(0x2a10, 0x50c0, 0, 0, 0, 0, 0x0ad1, 0x00ff),
        "adguard",
    ),
    (
        Ipv6Addr::new(0x2a10, 0x50c0, 0, 0, 0, 0, 0x0ad2, 0x00ff),
        "adguard",
    ),
    (Ipv6Addr::new(0x2a07, 0xa8c0, 0, 0, 0, 0, 0, 0), "nextdns"),
    (Ipv6Addr::new(0x2a07, 0xa8c1, 0, 0, 0, 0, 0, 0), "nextdns"),
];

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
    pub hyphenated_stripped_min_label_len: usize,
    pub hyphenated_aggregate_min_len: usize,
    pub hyphenated_max_entropy_bits: f64,
    pub numeric_label_min_len: usize,
    pub allowed_resolvers: Vec<IpAddr>,
    pub detect_doh_dot: bool,
    pub allowed_doh_domains: Vec<String>,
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
            hyphenated_stripped_min_label_len: 32,
            hyphenated_aggregate_min_len: 48,
            hyphenated_max_entropy_bits: 4.4,
            numeric_label_min_len: 24,
            allowed_resolvers: Vec::new(),
            detect_doh_dot: true,
            allowed_doh_domains: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnomalyReason {
    ExcessiveLabelLength {
        len: usize,
        max: usize,
    },
    HighEntropyLabel {
        len: usize,
        entropy_milli: u32,
    },
    AggregateSubdomainEntropy {
        len: usize,
        entropy_milli: u32,
    },
    NumericEncodedLabel {
        len: usize,
        digit_pct: u8,
    },
    ExcessiveTotalLength {
        len: usize,
        max: usize,
    },
    ExcessiveLabelDepth {
        count: usize,
        max: usize,
    },
    UnauthorizedResolver {
        destination: IpAddr,
    },
    DohDotBypassDomain {
        provider: &'static str,
    },
    DotEndpointBypass {
        destination: IpAddr,
        port: u16,
        protocol: TransportProtocol,
    },
    DohEndpointBypass {
        destination: IpAddr,
        port: u16,
        protocol: TransportProtocol,
        provider: &'static str,
    },
    UnregisteredPublicResolver {
        destination: IpAddr,
        provider: &'static str,
    },
}

impl AnomalyReason {
    /// Format an anomaly reason while respecting `--show-endpoints` privacy rules.
    pub fn format_display(&self, show_endpoints: bool) -> String {
        match self {
            Self::UnauthorizedResolver { destination } if show_endpoints => {
                format!("UnauthorizedResolver({destination})")
            }
            Self::UnauthorizedResolver { .. } => "UnauthorizedResolver([redacted])".to_owned(),
            Self::DohDotBypassDomain { provider } => {
                format!("DohDotBypassDomain(provider={provider})")
            }
            Self::DotEndpointBypass {
                destination,
                port,
                protocol,
            } if show_endpoints => {
                format!(
                    "DotEndpointBypass({destination}:{port}/{})",
                    protocol.as_str()
                )
            }
            Self::DotEndpointBypass { port, protocol, .. } => {
                format!("DotEndpointBypass([redacted]:{port}/{})", protocol.as_str())
            }
            Self::DohEndpointBypass {
                destination,
                port,
                protocol,
                provider,
            } if show_endpoints => {
                format!(
                    "DohEndpointBypass({destination}:{port}/{}, provider={provider})",
                    protocol.as_str()
                )
            }
            Self::DohEndpointBypass {
                port,
                protocol,
                provider,
                ..
            } => {
                format!(
                    "DohEndpointBypass([redacted]:{port}/{}, provider={provider})",
                    protocol.as_str()
                )
            }
            Self::UnregisteredPublicResolver {
                destination,
                provider,
            } if show_endpoints => {
                format!("UnregisteredPublicResolver({destination}, provider={provider})")
            }
            Self::UnregisteredPublicResolver { provider, .. } => {
                format!("UnregisteredPublicResolver([redacted], provider={provider})")
            }
            other => format!("{other:?}"),
        }
    }
}

pub(crate) fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

fn labels_match_domain_suffix(labels: &[Vec<u8>], pattern: &str) -> bool {
    let mut trimmed = labels;
    while trimmed.last().is_some_and(Vec::is_empty) {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    let pat_labels: Vec<&[u8]> = pattern
        .trim_end_matches('.')
        .split('.')
        .filter(|s| !s.is_empty())
        .map(str::as_bytes)
        .collect();
    if pat_labels.is_empty() || trimmed.len() < pat_labels.len() {
        return false;
    }
    let offset = trimmed.len() - pat_labels.len();
    trimmed[offset..]
        .iter()
        .zip(pat_labels.iter())
        .all(|(actual, expected)| actual.eq_ignore_ascii_case(expected))
}

/// Returns the static provider name if `labels` matches a known DoH/DoT endpoint domain
/// (case-insensitive exact or subdomain suffix match).
pub fn is_known_doh_dot_domain(labels: &[Vec<u8>]) -> Option<&'static str> {
    for &(suffix, provider) in KNOWN_DOH_DOT_DOMAINS {
        if labels_match_domain_suffix(labels, suffix) {
            return Some(provider);
        }
    }
    None
}

/// Convenience helper for checking a dot-separated domain or TLS SNI string against known
/// DoH/DoT resolver domains.
pub fn is_known_doh_dot_domain_str(domain: &str) -> Option<&'static str> {
    let labels: Vec<Vec<u8>> = domain
        .trim_end_matches('.')
        .split('.')
        .filter(|s| !s.is_empty())
        .map(|s| s.as_bytes().to_vec())
        .collect();
    is_known_doh_dot_domain(&labels)
}

/// Returns the static provider name if `ip` (after IPv4-mapped IPv6 normalization) matches a
/// known public DoH/DoT resolver endpoint IP.
pub fn is_known_doh_dot_resolver_ip(ip: IpAddr) -> Option<&'static str> {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => KNOWN_DOH_DOT_IPV4
            .iter()
            .find_map(|&(known, provider)| (known == v4).then_some(provider)),
        IpAddr::V6(v6) => KNOWN_DOH_DOT_IPV6
            .iter()
            .find_map(|&(known, provider)| (known == v6).then_some(provider)),
    }
}

fn is_allowed_doh_domain(labels: &[Vec<u8>], allowed_domains: &[String]) -> bool {
    allowed_domains
        .iter()
        .any(|allowed| labels_match_domain_suffix(labels, allowed))
}

fn is_allowed_resolver_ip(ip: IpAddr, allowed_resolvers: &[IpAddr]) -> bool {
    let norm = normalize_ip(ip);
    allowed_resolvers
        .iter()
        .any(|allowed| normalize_ip(*allowed) == norm)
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

const HYPHENATED_HEX_MAX_ENTROPY_BITS: f64 = 3.4;

fn is_canonical_uuid_label(label: &[u8]) -> bool {
    if label.len() != 36 {
        return false;
    }
    label.iter().enumerate().all(|(i, &b)| match i {
        8 | 13 | 18 | 23 => b == b'-',
        14 => matches!(b, b'1'..=b'8'),
        19 => matches!(b, b'8' | b'9' | b'a' | b'b' | b'A' | b'B'),
        _ => b.is_ascii_hexdigit(),
    })
}

pub(crate) fn is_known_rfc_underscore_label(label: &[u8]) -> bool {
    KNOWN_RFC_UNDERSCORE_LABELS
        .iter()
        .any(|known| label.eq_ignore_ascii_case(known))
}

fn is_k8s_svc_cluster_local(labels: &[Vec<u8>]) -> bool {
    let n = labels.len();
    n >= 4
        && labels[n - 3].eq_ignore_ascii_case(b"svc")
        && labels[n - 2].eq_ignore_ascii_case(b"cluster")
        && labels[n - 1].eq_ignore_ascii_case(b"local")
}

fn is_rfc6762_mdns_packet(packet: &PacketQuery) -> bool {
    if packet.destination_port != MDNS_PORT {
        return false;
    }
    let is_mdns_multicast = match normalize_ip(packet.destination_ip) {
        IpAddr::V4(v4) => v4 == Ipv4Addr::new(224, 0, 0, 251),
        IpAddr::V6(v6) => v6 == Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x00fb),
    };
    if !is_mdns_multicast {
        return false;
    }
    let mut labels = packet.dns.labels.as_slice();
    while labels.last().is_some_and(Vec::is_empty) {
        labels = &labels[..labels.len() - 1];
    }
    labels
        .last()
        .is_some_and(|last| last.eq_ignore_ascii_case(b"local"))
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
    let leading_rfc_attrs = labels
        .iter()
        .take(2)
        .take_while(|l| is_known_rfc_underscore_label(l))
        .count();
    let effective_label_count = labels.len().saturating_sub(leading_rfc_attrs);
    if !is_ptr && effective_label_count > policy.max_label_count {
        reasons.push(AnomalyReason::ExcessiveLabelDepth {
            count: labels.len(),
            max: policy.max_label_count,
        });
    }
    // Exempt at most ONE canonical RFC 4122 UUID label per query; 2+ stacked UUID-like labels
    // receive full entropy accounting (`R2A-05`).
    let canonical_uuid_count = labels.iter().filter(|l| is_canonical_uuid_label(l)).count();
    let exempt_single_uuid = canonical_uuid_count == 1;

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
        let mut label_high_entropy = false;
        for seg in label.split(|&b| b == b'-') {
            if seg.len() >= policy.entropy_min_label_len {
                let ent = label_shannon_entropy(seg);
                if ent >= policy.max_label_entropy_bits {
                    reasons.push(AnomalyReason::HighEntropyLabel {
                        len: seg.len(),
                        entropy_milli: (ent * 1000.0).round() as u32,
                    });
                    label_high_entropy = true;
                }
            }
        }
        // Close hyphen-padded Base32/Base36 AND pure-hex (`log2(16) = 4.0 < 4.4`) bypasses:
        // evaluate hyphen-stripped bytes while exempting at most one canonical RFC 4122 UUID.
        let is_exempt_uuid = exempt_single_uuid && is_canonical_uuid_label(label);
        if !label_high_entropy && label.contains(&b'-') && !is_exempt_uuid {
            let stripped: Vec<u8> = label.iter().copied().filter(|&b| b != b'-').collect();
            if stripped.len() >= policy.hyphenated_stripped_min_label_len {
                let ent = label_shannon_entropy(&stripped);
                let is_pure_hex = stripped.iter().all(u8::is_ascii_hexdigit);
                if ent >= policy.hyphenated_max_entropy_bits
                    || (is_pure_hex && ent >= HYPHENATED_HEX_MAX_ENTROPY_BITS)
                {
                    reasons.push(AnomalyReason::HighEntropyLabel {
                        len: stripped.len(),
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
    // as well as multi-label hyphen-padded Base32/Base36/hex ciphertext while exempting at most
    // one canonical RFC 4122 UUID, fixed RFC underscore service/validation attributes, and PTR).
    let apex_suffix_len = if is_k8s_svc_cluster_local(labels) {
        3
    } else {
        2
    };
    if !is_ptr && labels.len() > apex_suffix_len {
        let sub_labels = &labels[..labels.len() - apex_suffix_len];
        let trimmed_sub_labels = &sub_labels[leading_rfc_attrs.min(sub_labels.len())..];
        let mut concat = Vec::new();
        let mut stripped_concat = Vec::new();
        for l in trimmed_sub_labels {
            if !is_hyphenated_word_label(l) {
                concat.extend_from_slice(l);
            }
            if !(exempt_single_uuid && is_canonical_uuid_label(l)) {
                stripped_concat.extend(l.iter().copied().filter(|&b| b != b'-'));
            }
        }
        let mut aggregate_flagged = false;
        if concat.len() >= policy.aggregate_subdomain_min_len {
            let ent = label_shannon_entropy(&concat);
            if ent >= policy.aggregate_subdomain_max_entropy_bits {
                reasons.push(AnomalyReason::AggregateSubdomainEntropy {
                    len: concat.len(),
                    entropy_milli: (ent * 1000.0).round() as u32,
                });
                aggregate_flagged = true;
            }
        }
        if !aggregate_flagged && stripped_concat.len() >= policy.hyphenated_aggregate_min_len {
            let ent = label_shannon_entropy(&stripped_concat);
            let is_pure_hex = stripped_concat.iter().all(u8::is_ascii_hexdigit);
            if ent >= policy.hyphenated_max_entropy_bits
                || (is_pure_hex && ent >= HYPHENATED_HEX_MAX_ENTROPY_BITS)
            {
                reasons.push(AnomalyReason::AggregateSubdomainEntropy {
                    len: stripped_concat.len(),
                    entropy_milli: (ent * 1000.0).round() as u32,
                });
            }
        }
    }
    if policy.detect_doh_dot
        && let Some(provider) = is_known_doh_dot_domain(labels)
        && !is_allowed_doh_domain(labels, &policy.allowed_doh_domains)
    {
        reasons.push(AnomalyReason::DohDotBypassDomain { provider });
    }
    DnsAnomalyVerdict {
        anomalous: !reasons.is_empty(),
        reasons,
    }
}

/// Classify a full BPF-decoded `PacketQuery`, including unauthorized DNS resolver egress checks,
/// DoT (`port 853`), and unregistered known public DoH/DoT resolvers (with IPv4-mapped IPv6
/// normalization).
pub fn inspect_packet_query(packet: &PacketQuery, policy: &DnsAnomalyPolicy) -> DnsAnomalyVerdict {
    let mut verdict = inspect_dns_query(&packet.dns, policy);
    let allowlisted = is_allowed_resolver_ip(packet.destination_ip, &policy.allowed_resolvers);
    let is_mdns = is_rfc6762_mdns_packet(packet);
    if !policy.allowed_resolvers.is_empty() && !allowlisted && !is_mdns {
        verdict.reasons.push(AnomalyReason::UnauthorizedResolver {
            destination: packet.destination_ip,
        });
        verdict.anomalous = true;
    }
    if policy.detect_doh_dot && !allowlisted {
        if packet.destination_port == DOT_PORT {
            verdict.reasons.push(AnomalyReason::DotEndpointBypass {
                destination: packet.destination_ip,
                port: packet.destination_port,
                protocol: TransportProtocol::Udp,
            });
            verdict.anomalous = true;
        } else if let Some(provider) = is_known_doh_dot_resolver_ip(packet.destination_ip) {
            verdict
                .reasons
                .push(AnomalyReason::UnregisteredPublicResolver {
                    destination: packet.destination_ip,
                    provider,
                });
            verdict.anomalous = true;
        }
    }
    verdict
}

/// Classify an L3/L4 `EndpointFlow` (e.g., TCP/UDP port 853 DoT/DoQ, port 443 DoH to known
/// public resolver IPs or SNI, or plain port 53 to unregistered/unauthorized resolvers).
pub fn inspect_endpoint_flow(flow: &EndpointFlow, policy: &DnsAnomalyPolicy) -> DnsAnomalyVerdict {
    let mut reasons = Vec::new();
    let allowlisted = is_allowed_resolver_ip(flow.destination_ip, &policy.allowed_resolvers);

    if policy.detect_doh_dot {
        if flow.destination_port == DOT_PORT && !allowlisted {
            reasons.push(AnomalyReason::DotEndpointBypass {
                destination: flow.destination_ip,
                port: flow.destination_port,
                protocol: flow.protocol,
            });
        } else if flow.destination_port == DOH_HTTPS_PORT && !allowlisted {
            if let Some(provider) = is_known_doh_dot_resolver_ip(flow.destination_ip) {
                reasons.push(AnomalyReason::DohEndpointBypass {
                    destination: flow.destination_ip,
                    port: flow.destination_port,
                    protocol: flow.protocol,
                    provider,
                });
            }
        } else if flow.destination_port == 53 && !allowlisted {
            if !policy.allowed_resolvers.is_empty() {
                reasons.push(AnomalyReason::UnauthorizedResolver {
                    destination: flow.destination_ip,
                });
            }
            if let Some(provider) = is_known_doh_dot_resolver_ip(flow.destination_ip) {
                reasons.push(AnomalyReason::UnregisteredPublicResolver {
                    destination: flow.destination_ip,
                    provider,
                });
            }
        }
        if let Some(sni) = &flow.server_name {
            let labels: Vec<Vec<u8>> = sni
                .trim_end_matches('.')
                .split('.')
                .filter(|s| !s.is_empty())
                .map(|s| s.as_bytes().to_vec())
                .collect();
            if let Some(provider) = is_known_doh_dot_domain(&labels)
                && !is_allowed_doh_domain(&labels, &policy.allowed_doh_domains)
            {
                reasons.push(AnomalyReason::DohDotBypassDomain { provider });
            }
        }
    } else if flow.destination_port == 53 && !policy.allowed_resolvers.is_empty() && !allowlisted {
        reasons.push(AnomalyReason::UnauthorizedResolver {
            destination: flow.destination_ip,
        });
    }

    DnsAnomalyVerdict {
        anomalous: !reasons.is_empty(),
        reasons,
    }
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

    #[test]
    fn detects_doh_dot_domains_and_endpoints_and_honors_allowlists_and_redaction() {
        let policy = DnsAnomalyPolicy::default();

        // Known DoH/DoT domains (exact, subdomain, case-insensitive) -> detected
        for domain in [
            "dns.google",
            "DNS.GOOGLE.",
            "cloudflare-dns.com",
            "mozilla.cloudflare-dns.com",
            "dns.quad9.net",
            "doh.opendns.com",
            "abc123.dns.nextdns.io",
            "dns.adguard-dns.com",
        ] {
            let v = inspect_dns_query(&make_query(domain), &policy);
            assert!(
                v.reasons
                    .iter()
                    .any(|r| matches!(r, AnomalyReason::DohDotBypassDomain { .. })),
                "expected DoH/DoT domain bypass on {domain}: {:?}",
                v.reasons
            );
            // Default redaction never leaks queried subdomain (e.g. abc123)
            let formatted = v.format_reasons(false);
            assert!(!formatted.contains("abc123"));
        }

        // Lookalike non-DoH domains -> 0 FP
        for benign in [
            "not-cloudflare-dns.com",
            "mydns.google.example.com",
            "www.quad9.net",
            "api.github.com",
        ] {
            let v = inspect_dns_query(&make_query(benign), &policy);
            assert!(!v.anomalous, "unexpected FP on {benign}: {:?}", v.reasons);
        }

        // Explicit DoH domain allowlist suppresses FP
        let allow_dom_policy = DnsAnomalyPolicy {
            allowed_doh_domains: vec!["cloudflare-dns.com".to_owned()],
            ..Default::default()
        };
        assert!(
            !inspect_dns_query(&make_query("mozilla.cloudflare-dns.com"), &allow_dom_policy)
                .anomalous
        );

        // L3/L4 DoT port 853 & DoH port 443 to known IPv4/IPv6 resolvers -> detected & redacted
        let dot_v4 = EndpointFlow {
            source_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            destination_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            source_port: 54000,
            destination_port: DOT_PORT,
            protocol: TransportProtocol::Tcp,
            server_name: None,
        };
        let v_dot = inspect_endpoint_flow(&dot_v4, &policy);
        assert!(
            v_dot
                .reasons
                .iter()
                .any(|r| matches!(r, AnomalyReason::DotEndpointBypass { .. }))
        );
        assert!(v_dot.format_reasons(false).contains("[redacted]:853/tcp"));
        assert!(!v_dot.format_reasons(false).contains("1.1.1.1"));
        assert!(v_dot.format_reasons(true).contains("1.1.1.1:853/tcp"));

        let doh_v6 = EndpointFlow {
            source_ip: IpAddr::V6("2001:db8::10".parse().unwrap()),
            destination_ip: IpAddr::V6("2001:4860:4860::8888".parse().unwrap()),
            source_port: 54001,
            destination_port: DOH_HTTPS_PORT,
            protocol: TransportProtocol::Tcp,
            server_name: Some("dns.google".to_owned()),
        };
        let v_doh = inspect_endpoint_flow(&doh_v6, &policy);
        assert!(v_doh.reasons.iter().any(|r| matches!(
            r,
            AnomalyReason::DohEndpointBypass {
                provider: "google",
                ..
            }
        )));
        assert!(
            v_doh
                .reasons
                .iter()
                .any(|r| matches!(r, AnomalyReason::DohDotBypassDomain { provider: "google" }))
        );
        assert!(!v_doh.format_reasons(false).contains("2001:4860"));

        // IPv4-mapped IPv6 resolver (`::ffff:8.8.8.8`) normalized and detected
        let mapped_doh = EndpointFlow {
            source_ip: IpAddr::V6("2001:db8::10".parse().unwrap()),
            destination_ip: IpAddr::V6(Ipv4Addr::new(8, 8, 8, 8).to_ipv6_mapped()),
            source_port: 54002,
            destination_port: DOH_HTTPS_PORT,
            protocol: TransportProtocol::Udp,
            server_name: None,
        };
        assert!(inspect_endpoint_flow(&mapped_doh, &policy).anomalous);

        // Allowlisted resolver IP passes DoT/DoH/plain-DNS checks with 0 FP
        let allow_ip_policy = DnsAnomalyPolicy {
            allowed_resolvers: vec![
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V6("2620:fe::fe".parse().unwrap()),
            ],
            ..Default::default()
        };
        assert!(!inspect_endpoint_flow(&dot_v4, &allow_ip_policy).anomalous);

        // Benign HTTPS flow to non-resolver IP -> 0 FP
        let benign_https = EndpointFlow {
            source_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            destination_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44)),
            source_port: 54123,
            destination_port: DOH_HTTPS_PORT,
            protocol: TransportProtocol::Tcp,
            server_name: Some("api.github.com".to_owned()),
        };
        assert!(!inspect_endpoint_flow(&benign_https, &policy).anomalous);
    }

    #[test]
    fn catches_hyphen_padded_ciphertext_while_keeping_zero_fp_on_elb_github_and_uuid() {
        let policy = DnsAnomalyPolicy::default();

        // Single hyphen-padded 16-16-14 Base36 ciphertext label (len 48, stripped 46)
        let padded_b36 =
            make_query("a2b3c4d5e6f7g8h9-j2k3m4n5p6q7r8s9-t2u3v4w5x6y7z8.exfil.example.test");
        let v_b36 = inspect_dns_query(&padded_b36, &policy);
        assert!(
            v_b36
                .reasons
                .iter()
                .any(|r| matches!(r, AnomalyReason::HighEntropyLabel { .. })),
            "hyphen-padded 16-16-14 Base36 ciphertext must trigger HighEntropyLabel: {:?}",
            v_b36.reasons
        );

        // Single hyphen-padded 16-16-14 Base32 (a-z2-7) ciphertext label (len 48, stripped 46)
        let padded_b32 =
            make_query("k7m2p4q9r3s5t6u7-v2w3x4y5z6a7b2c3-d4e5f6g7h2j3k4.exfil.example.test");
        let v_b32 = inspect_dns_query(&padded_b32, &policy);
        assert!(
            v_b32
                .reasons
                .iter()
                .any(|r| matches!(r, AnomalyReason::HighEntropyLabel { .. })),
            "hyphen-padded 16-16-14 Base32 ciphertext must trigger HighEntropyLabel: {:?}",
            v_b32.reasons
        );

        // Multi-label hyphen-padded ciphertext where each label is < 32 stripped chars
        // (14-14 = 28 stripped each, aggregate = 56 >= 48)
        let padded_multi = make_query(
            "a2b3c4d5e6f7g8-h9j2k3m4n5p6q7.r8s9t2u3v4w5x6-y7z8019ab3cd5e.exfil.example.test",
        );
        let v_multi = inspect_dns_query(&padded_multi, &policy);
        assert!(
            v_multi
                .reasons
                .iter()
                .any(|r| matches!(r, AnomalyReason::AggregateSubdomainEntropy { .. })),
            "multi-label hyphen-padded ciphertext must trigger AggregateSubdomainEntropy: {:?}",
            v_multi.reasons
        );

        // Benign AWS ELB, GitHub release asset, and canonical 8-4-4-4-12 hex UUID hostnames -> 0 FP
        for benign in [
            "my-app-loadbalancer-1234567890.ap-northeast-1.elb.amazonaws.com",
            "prod-app-service-loadbalancer-1234567890.us-west-2.elb.amazonaws.com",
            "github-production-release-asset-2e65be.s3.amazonaws.com",
            "550e8400-e29b-41d4-a716-446655440000.svc.example.com",
            "550e8400-e29b-41d4-a716-446655440000.9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d.svc.example.com",
        ] {
            let v = inspect_dns_query(&make_query(benign), &policy);
            assert!(
                !v.anomalous,
                "unexpected FP on benign hyphenated/UUID host {benign}: {:?}",
                v.reasons
            );
        }
    }

    #[test]
    fn r2a_05_catches_hyphen_padded_hex_and_stacked_or_fake_uuid_ciphertext() {
        let policy = DnsAnomalyPolicy::default();

        // 1. Hyphen-padded 15-hex-segment ciphertext (len 47 <= 48, stripped 45 >= 32, ent ~4.0)
        let padded_hex_15 =
            make_query("0123456789abcde-f0123456789abcd-ef0123456789abc.exfil.example.test");
        let v_hex15 = inspect_dns_query(&padded_hex_15, &policy);
        assert!(
            v_hex15
                .reasons
                .iter()
                .any(|r| matches!(r, AnomalyReason::HighEntropyLabel { .. })),
            "hyphen-padded 15-hex-segment ciphertext must trigger HighEntropyLabel: {:?}",
            v_hex15.reasons
        );

        // 2. Multi-label hyphen-padded hex ciphertext (each stripped < 32, aggregate >= 48)
        let padded_hex_multi =
            make_query("0123456789ab-cdef01234567.89abcdef0123-456789abcdef.exfil.co");
        let v_hex_multi = inspect_dns_query(&padded_hex_multi, &policy);
        assert!(
            v_hex_multi
                .reasons
                .iter()
                .any(|r| matches!(r, AnomalyReason::AggregateSubdomainEntropy { .. })),
            "multi-label hyphen-padded hex ciphertext must trigger AggregateSubdomainEntropy: {:?}",
            v_hex_multi.reasons
        );

        // 3. Single fake-UUID with invalid RFC 4122 version (`f`) / variant (`0`) -> NOT exempted
        let fake_uuid_single =
            make_query("01234567-89ab-fdef-0123-456789abcdef.exfil.example.test");
        let v_fake_single = inspect_dns_query(&fake_uuid_single, &policy);
        assert!(
            v_fake_single.anomalous,
            "single fake-UUID with invalid RFC 4122 version/variant must be caught"
        );

        // 4. 3 stacked fake-UUID ciphertext labels -> 100% caught
        let stacked_fake_uuids = make_query(
            "01234567-89ab-cdef-0123-456789abcdef.fedcba98-7654-0210-3edc-ba9876543210.13579bdf-0246-9ace-5357-9bdf02468ace.ex.co",
        );
        let v_stacked_fake = inspect_dns_query(&stacked_fake_uuids, &policy);
        assert!(
            v_stacked_fake.anomalous,
            "3 stacked fake-UUID ciphertext labels must be caught"
        );

        // 5. 3 stacked RFC 4122 v4-formatted high-entropy ciphertext labels -> max 1 exemption
        //    means NONE of the 3 stacked UUIDs are exempted -> 100% caught
        let stacked_v4_cipher = make_query(
            "01234567-89ab-4def-8123-456789abcdef.fedcba98-7654-4210-9edc-ba9876543210.13579bdf-0246-4ace-a357-9bdf02468ace.ex.co",
        );
        let v_stacked_v4 = inspect_dns_query(&stacked_v4_cipher, &policy);
        assert!(
            v_stacked_v4.anomalous,
            "3 stacked RFC 4122 UUID ciphertext labels must be caught"
        );
    }
}
