//! Lv 64 Real Home & Developer Workload FP=0 Calibration Suite for `veil-blackhole`.
//!
//! Verifies 0.000% false-positive rate across >= 150 realistic developer + Apple/home DNS
//! queries, responses, mDNS multicast lookups, sleep/wake reconnection bursts, and normal
//! HTTPS/QUIC port-443 traffic while preserving 100.000% detection across all L2 DNS/DoH/DoT/DoQ
//! attack classes.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;

use veil_blackhole::anomaly::{
    DOH_HTTPS_PORT, DOT_PORT, DnsAnomalyPolicy, EndpointFlow, MDNS_PORT, TransportProtocol,
    inspect_endpoint_flow, inspect_packet_query,
};
use veil_blackhole::decode::{DLT_EN10MB, DecodedPacket, PacketQuery, decode_frame_extended};
use veil_blackhole::dns::{DnsQuery, RCODE_NOERROR, RCODE_NXDOMAIN};
use veil_blackhole::feed::{FeedEvent, parse_feed_bytes};
use veil_blackhole::stateful::{
    DnsResponseEvent, ResponseObservationPolicy, StatefulDnsPolicy, StatefulDnsTracker,
    StatefulResponseTracker, fnv1a_64_lowercase,
};

const HOME_IPV4_CLIENT: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 20);
const HOME_IPV4_RESOLVER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
const HOME_IPV6_CLIENT: Ipv6Addr = Ipv6Addr::new(0xfd52, 0, 0, 0x0050, 0, 0, 0, 0x0020);
const HOME_IPV6_RESOLVER: Ipv6Addr = Ipv6Addr::new(0xfd52, 0, 0, 0x0050, 0, 0, 0, 0x0001);

fn home_dev_anomaly_policy() -> DnsAnomalyPolicy {
    DnsAnomalyPolicy {
        allowed_resolvers: vec![
            IpAddr::V4(HOME_IPV4_RESOLVER),
            IpAddr::V6(HOME_IPV6_RESOLVER),
        ],
        ..Default::default()
    }
}

fn make_packet_query(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    dst_port: u16,
    domain: &str,
    qtype: u16,
) -> PacketQuery {
    PacketQuery {
        source_mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        destination_mac: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
        source_ip: src_ip,
        destination_ip: dst_ip,
        source_port: 53124,
        destination_port: dst_port,
        dns: DnsQuery {
            id: 0x4242,
            flags: 0x0100,
            labels: domain
                .trim_end_matches('.')
                .split('.')
                .filter(|s| !s.is_empty())
                .map(|s| s.as_bytes().to_vec())
                .collect(),
            query_type: qtype,
            query_class: 1,
        },
    }
}

fn build_home_dev_benign_feed() -> String {
    let mut feed = String::with_capacity(32 * 1024);
    feed.push_str("# Lv 64 Reproducible Home & Developer Benign Workload Corpus\n");

    let mut ts_ms = 1_000_000u64;

    // 1. Developer Toolchain DNS Queries (GitHub, Cargo, npm, Docker/OCI, Cloud, ACME, K8s, UUID SaaS)
    let dev_queries: &[(&str, u16)] = &[
        // GitHub
        ("github.com", 1),
        ("github.com", 28),
        ("api.github.com", 1),
        ("api.github.com", 28),
        ("objects.githubusercontent.com", 1),
        ("objects.githubusercontent.com", 28),
        ("codeload.github.com", 1),
        ("raw.githubusercontent.com", 1),
        ("pkg-containers.githubusercontent.com", 1),
        ("collector.github.com", 1),
        ("uploads.github.com", 1),
        ("alive.github.com", 1),
        // Cargo / Rust ecosystem
        ("crates.io", 1),
        ("index.crates.io", 1),
        ("index.crates.io", 28),
        ("static.crates.io", 1),
        ("static.crates.io", 28),
        ("static.rust-lang.org", 1),
        ("docs.rs", 1),
        ("sh.rustup.rs", 1),
        // npm / Node
        ("registry.npmjs.org", 1),
        ("registry.npmjs.org", 28),
        ("npmjs.com", 1),
        // Docker / OCI registries
        ("registry-1.docker.io", 1),
        ("registry-1.docker.io", 28),
        ("auth.docker.io", 1),
        ("ghcr.io", 1),
        ("ghcr.io", 28),
        ("production.cloudflare.docker.com", 1),
        ("quay.io", 1),
        ("cdn01.quay.io", 1),
        // AWS ELB / CloudFront / S3
        (
            "my-app-loadbalancer-1234567890.ap-northeast-1.elb.amazonaws.com",
            1,
        ),
        ("internal-api-alb-987654321.us-west-2.elb.amazonaws.com", 1),
        ("github-production-release-asset-2e65be.s3.amazonaws.com", 1),
        ("artifacts-build-cache.s3.ap-northeast-1.amazonaws.com", 1),
        ("s3.ap-northeast-1.amazonaws.com", 1),
        ("sts.ap-northeast-1.amazonaws.com", 1),
        ("ecr.ap-northeast-1.amazonaws.com", 1),
        ("logs.ap-northeast-1.amazonaws.com", 1),
        ("d111111abcdef8.cloudfront.net", 1),
        ("d111111abcdef8.cloudfront.net", 28),
        ("d2a3b4c5d6e7f8.cloudfront.net", 1),
        // Let's Encrypt ACME DNS-01 TXT challenges
        ("_acme-challenge.example.com", 16),
        ("_acme-challenge.api.example.com", 16),
        ("_acme-challenge.gateway.production.example.com", 16),
        (
            "_acme-challenge.api.prod.ap-northeast-1.elb.amazonaws.com",
            16,
        ),
        // Kubernetes internal service & SRV DNS (`svc.cluster.local`) across multiple namespaces
        ("kubernetes.default.svc.cluster.local", 1),
        ("api-gateway.default.svc.cluster.local", 1),
        ("frontend-web.default.svc.cluster.local", 1),
        ("worker-queue.default.svc.cluster.local", 1),
        ("coredns.kube-system.svc.cluster.local", 1),
        ("metrics-server.kube-system.svc.cluster.local", 1),
        ("kube-state-metrics.kube-system.svc.cluster.local", 1),
        ("postgres.database.svc.cluster.local", 1),
        ("postgres-0.postgres-hl.database.svc.cluster.local", 1),
        ("redis-master.cache.svc.cluster.local", 1),
        ("redis-replica.cache.svc.cluster.local", 1),
        ("prometheus.monitoring.svc.cluster.local", 1),
        ("alertmanager.monitoring.svc.cluster.local", 1),
        ("grafana.monitoring.svc.cluster.local", 1),
        ("opentelemetry.observability.svc.cluster.local", 1),
        ("authenticationsvc.observability.svc.cluster.local", 1),
        ("_https._tcp.kubernetes.default.svc.cluster.local", 33),
        ("_http._tcp.prometheus.monitoring.svc.cluster.local", 33),
        // UUID-bearing SaaS subdomains
        ("550e8400-e29b-41d4-a716-446655440000.svc.example.com", 1),
        ("9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d.ingest.sentry.io", 1),
        ("f47ac10b-58cc-4372-a567-0e02b2c3d479.preview.vercel.app", 1),
        (
            "123e4567-e89b-12d3-a456-426614174000.tunnel.ngrok-free.app",
            1,
        ),
        (
            "550e8400-e29b-41d4-a716-446655440000.9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d.svc.example.com",
            1,
        ),
    ];

    for (idx, &(domain, qtype)) in dev_queries.iter().enumerate() {
        let (src, dst) = if idx % 3 == 0 {
            (IpAddr::V6(HOME_IPV6_CLIENT), IpAddr::V6(HOME_IPV6_RESOLVER))
        } else {
            (IpAddr::V4(HOME_IPV4_CLIENT), IpAddr::V4(HOME_IPV4_RESOLVER))
        };
        let _ = writeln!(
            feed,
            "kind=query ts_ms={ts_ms} src={src} dst={dst} dport=53 name={domain} qtype={qtype}"
        );
        ts_ms += 120 + ((idx as u64 % 7) * 95);
    }

    // 2. Apple / Home Ecosystem DNS Queries (iCloud, Apple services, NTP, DHCP/PTR)
    let apple_home_queries: &[(&str, u16)] = &[
        ("p123-caldav.icloud.com", 1),
        ("p123-caldav.icloud.com", 65),
        ("p123-contacts.icloud.com", 1),
        ("gateway.icloud.com", 1),
        ("gateway.icloud.com", 28),
        ("gateway.icloud.com", 65),
        ("mask.icloud.com", 1),
        ("mask.icloud.com", 28),
        ("mask-h2.icloud.com", 1),
        ("setup.icloud.com", 1),
        ("configuration.apple.com", 1),
        ("configuration.apple.com", 65),
        ("gsa.apple.com", 1),
        ("mesu.apple.com", 1),
        ("updates-http.cdn-apple.com", 1),
        ("bag.itunes.apple.com", 1),
        ("init.ess.apple.com", 1),
        ("captive.apple.com", 1),
        // NTP / Home router / Reverse PTR (DHCP & IPv6 RA neighbor verification)
        ("time.apple.com", 1),
        ("time.apple.com", 28),
        ("time-ios.apple.com", 1),
        ("ntp.nict.jp", 1),
        ("ntp.nict.jp", 28),
        ("0.jp.pool.ntp.org", 1),
        ("1.jp.pool.ntp.org", 1),
        ("router.home.arpa", 1),
        ("nas.home.arpa", 1),
        ("1.1.168.192.in-addr.arpa", 12),
        ("9.1.168.192.in-addr.arpa", 12),
        ("20.1.168.192.in-addr.arpa", 12),
        (
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa",
            12,
        ),
    ];

    for (idx, &(domain, qtype)) in apple_home_queries.iter().enumerate() {
        let _ = writeln!(
            feed,
            "kind=query ts_ms={ts_ms} src={HOME_IPV4_CLIENT} dst={HOME_IPV4_RESOLVER} dport=53 name={domain} qtype={qtype}"
        );
        ts_ms += 180 + ((idx as u64 % 5) * 140);
    }

    // 3. Home mDNS / Bonjour Service Discovery over RFC 6762 Multicast (224.0.0.251:5353 & ff02::fb:5353)
    // Includes >= 25 distinct `._tcp.local` / `._udp.local` / `.local` queries to ensure
    // service discovery bursts on wake never collapse into a false `_tcp.local` tunnel alert.
    let mdns_queries: &[(&str, u16, bool)] = &[
        ("MacBook-Pro.local", 1, false),
        ("MacBook-Pro.local", 28, true),
        ("HomePod-LivingRoom.local", 1, false),
        ("Apple-TV-4K.local", 28, true),
        ("TimeMachine-NAS.local", 1, false),
        ("_airdrop._tcp.local", 12, false),
        ("_airdrop._tcp.local", 12, true),
        ("_adisk._tcp.local", 12, false),
        ("_hap._tcp.local", 12, false),
        ("_hap._tcp.local", 12, true),
        ("_raop._tcp.local", 12, false),
        ("_companion-link._tcp.local", 12, true),
        ("_sleep-proxy._udp.local", 12, false),
        ("_homekit._tcp.local", 12, true),
        ("_matter._tcp.local", 12, true),
        ("_matterc._udp.local", 12, false),
        ("_meshcop._udp.local", 12, true),
        ("_ipp._tcp.local", 12, false),
        ("_ipps._tcp.local", 12, false),
        ("_printer._tcp.local", 12, false),
        ("_scanner._tcp.local", 12, false),
        ("_smb._tcp.local", 12, false),
        ("_ssh._tcp.local", 12, false),
        ("_sftp-ssh._tcp.local", 12, false),
        ("_spotify-connect._tcp.local", 12, false),
        ("_googlecast._tcp.local", 12, false),
        ("_http._tcp.local", 12, false),
        ("TimeMachine-NAS._adisk._tcp.local", 33, false),
        ("LivingRoom-Bridge._hap._tcp.local", 33, true),
        ("MacBook-Pro._airdrop._tcp.local", 16, true),
    ];

    for (idx, &(domain, qtype, ipv6)) in mdns_queries.iter().enumerate() {
        if ipv6 {
            let _ = writeln!(
                feed,
                "kind=query ts_ms={ts_ms} src=fe80::14 dst=ff02::fb sport=5353 dport={MDNS_PORT} name={domain} qtype={qtype}"
            );
        } else {
            let _ = writeln!(
                feed,
                "kind=query ts_ms={ts_ms} src={HOME_IPV4_CLIENT} dst=224.0.0.251 sport=5353 dport={MDNS_PORT} name={domain} qtype={qtype}"
            );
        }
        ts_ms += 15 + ((idx as u64 % 4) * 10);
    }

    // 4. Sleep/Wake & Wi-Fi <-> Ethernet Reconnection DNS Burst + Responses
    // Rapid sub-second reconnection burst (25 queries + 25 responses within ~600ms, including
    // EDNS0 1232B responses and 4 benign NXDOMAIN responses from search-path suffix checks).
    ts_ms += 30_000;
    let reconnect_domains: &[(&str, u16)] = &[
        ("captive.apple.com", 1),
        ("time.apple.com", 1),
        ("gateway.icloud.com", 1),
        ("gateway.icloud.com", 28),
        ("mask.icloud.com", 1),
        ("mask.icloud.com", 65),
        ("p123-caldav.icloud.com", 1),
        ("configuration.apple.com", 1),
        ("api.github.com", 1),
        ("api.github.com", 28),
        ("objects.githubusercontent.com", 1),
        ("codeload.github.com", 1),
        ("index.crates.io", 1),
        ("static.crates.io", 1),
        ("registry.npmjs.org", 1),
        ("registry-1.docker.io", 1),
        ("ghcr.io", 1),
        ("production.cloudflare.docker.com", 1),
        ("ntp.nict.jp", 1),
        ("kubernetes.default.svc.cluster.local", 1),
    ];

    for (idx, &(domain, qtype)) in reconnect_domains.iter().enumerate() {
        let _ = writeln!(
            feed,
            "kind=query ts_ms={ts_ms} src={HOME_IPV4_CLIENT} dst={HOME_IPV4_RESOLVER} dport=53 name={domain} qtype={qtype}"
        );
        let resp_bytes = if idx % 6 == 0 { 1232 } else { 96 + (idx * 24) };
        let _ = writeln!(
            feed,
            "kind=response ts_ms={} client={HOME_IPV4_CLIENT} resolver={HOME_IPV4_RESOLVER} rcode={RCODE_NOERROR} bytes={resp_bytes} name={domain}",
            ts_ms + 4
        );
        ts_ms += 18;
    }

    // Occasional benign NXDOMAINs during search-domain suffix probing (< 20 storm threshold)
    for (idx, miss) in [
        "wpad.home.arpa",
        "api.github.com.home.arpa",
        "index.crates.io.home.arpa",
        "isatap.home.arpa",
    ]
    .iter()
    .enumerate()
    {
        let _ = writeln!(
            feed,
            "kind=response ts_ms={} client={HOME_IPV4_CLIENT} resolver={HOME_IPV4_RESOLVER} rcode={RCODE_NXDOMAIN} bytes=104 name={miss}",
            ts_ms + (idx as u64) * 25
        );
    }
    ts_ms += 500;

    // 5. Legitimate Normal HTTPS (TCP 443 w/ TLS SNI) & QUIC/HTTP3 (UDP 443) Traffic to Non-DoH Destinations
    let normal_443_flows: &[(&str, &str, &str)] = &[
        ("140.82.121.4", "tcp", "github.com"),
        ("140.82.121.6", "tcp", "api.github.com"),
        ("185.199.108.133", "tcp", "objects.githubusercontent.com"),
        ("185.199.109.133", "udp", "objects.githubusercontent.com"),
        ("140.82.121.10", "tcp", "codeload.github.com"),
        ("108.138.85.20", "tcp", "crates.io"),
        ("108.138.85.21", "tcp", "index.crates.io"),
        ("108.138.85.22", "udp", "static.crates.io"),
        ("104.16.29.34", "tcp", "registry.npmjs.org"),
        ("104.16.29.34", "udp", "registry.npmjs.org"),
        ("54.198.86.24", "tcp", "registry-1.docker.io"),
        ("140.82.121.34", "tcp", "ghcr.io"),
        ("104.18.12.34", "tcp", "production.cloudflare.docker.com"),
        ("17.253.144.10", "tcp", "icloud.com"),
        ("17.253.144.12", "tcp", "gateway.icloud.com"),
        ("17.248.208.50", "tcp", "mask.icloud.com"),
        ("17.248.208.50", "udp", "mask-h2.icloud.com"),
        ("17.253.14.201", "tcp", "configuration.apple.com"),
        ("2606:50c0:8000::154", "tcp", "raw.githubusercontent.com"),
        (
            "2600:9000:24eb:dc00:18:3e45:fc80:93a1",
            "udp",
            "static.crates.io",
        ),
    ];

    for (idx, &(dst_ip, proto, sni)) in normal_443_flows.iter().enumerate() {
        let src: IpAddr = if dst_ip.contains(':') {
            IpAddr::V6(HOME_IPV6_CLIENT)
        } else {
            IpAddr::V4(HOME_IPV4_CLIENT)
        };
        if proto == "tcp" {
            let _ = writeln!(
                feed,
                "kind=flow ts_ms={ts_ms} src={src} dst={dst_ip} sport={} dport={DOH_HTTPS_PORT} proto=tcp sni={sni}",
                55000 + idx
            );
        } else {
            let _ = writeln!(
                feed,
                "kind=flow ts_ms={ts_ms} src={src} dst={dst_ip} sport={} dport={DOH_HTTPS_PORT} proto=udp",
                56000 + idx
            );
        }
        ts_ms += 80;
    }

    feed
}

#[test]
fn lv64_home_and_dev_workload_corpus_achieves_strict_fp_zero() {
    let feed_text = build_home_dev_benign_feed();
    let events = parse_feed_bytes(feed_text.as_bytes()).expect("valid Lv 64 benign feed");
    assert!(
        events.len() >= 180,
        "corpus must contain >= 150 realistic events, got {}",
        events.len()
    );

    let anomaly_policy = home_dev_anomaly_policy();
    let mut query_tracker =
        StatefulDnsTracker::new(StatefulDnsPolicy::default()).expect("valid stateful policy");
    let mut response_tracker = StatefulResponseTracker::new(ResponseObservationPolicy::default())
        .expect("valid response policy");

    let mut false_positives = Vec::new();
    let mut query_count = 0usize;
    let mut flow_count = 0usize;
    let mut response_count = 0usize;

    for (idx, ev) in events.iter().enumerate() {
        match ev {
            FeedEvent::Query {
                timestamp_ms,
                packet,
            } => {
                query_count += 1;
                let stateless = inspect_packet_query(packet, &anomaly_policy);
                let stateful = query_tracker.observe(&packet.dns, *timestamp_ms);
                if stateless.anomalous || stateful.anomalous {
                    false_positives.push(format!(
                        "event#{idx} query={} dst={}:{} stateless={:?} stateful={:?}",
                        packet.dns.escaped_name(),
                        packet.destination_ip,
                        packet.destination_port,
                        stateless.reasons,
                        stateful.reasons
                    ));
                }
            }
            FeedEvent::Flow { flow, .. } => {
                flow_count += 1;
                let verdict = inspect_endpoint_flow(flow, &anomaly_policy);
                if verdict.anomalous {
                    false_positives.push(format!(
                        "event#{idx} flow={}:{}/{:?} sni={:?} reasons={:?}",
                        flow.destination_ip,
                        flow.destination_port,
                        flow.protocol,
                        flow.server_name,
                        verdict.reasons
                    ));
                }
            }
            FeedEvent::Response { event, name } => {
                response_count += 1;
                let obs = response_tracker.observe_response(event);
                if obs.anomalous {
                    false_positives.push(format!(
                        "event#{idx} response={:?} rcode={} bytes={} reasons={:?}",
                        name, event.rcode, event.response_bytes, obs.reasons
                    ));
                }
            }
        }
    }

    assert!(
        query_count >= 120,
        "expected >= 120 queries, got {query_count}"
    );
    assert!(flow_count >= 15, "expected >= 15 flows, got {flow_count}");
    assert!(
        response_count >= 20,
        "expected >= 20 responses, got {response_count}"
    );
    assert!(
        false_positives.is_empty(),
        "expected FP = 0.000% (0/{}), got {} FPs:\n{}",
        events.len(),
        false_positives.len(),
        false_positives.join("\n")
    );

    // End-to-end CLI verification on the exact same feed file -> anomalies=0
    let dir = std::env::temp_dir().join(format!("bh-lv64-fp0-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let feed_path = dir.join("lv64_home_dev.feed");
    std::fs::write(&feed_path, &feed_text).expect("write benign feed");

    let output = Command::new(env!("CARGO_BIN_EXE_veil-blackhole"))
        .args([
            "replay",
            "--fixture",
            feed_path.to_str().unwrap(),
            "--format",
            "feed",
            "--allowed-resolver",
            "192.168.1.1",
            "--allowed-resolver",
            "fd52:0:0:50::1",
        ])
        .output()
        .expect("run veil-blackhole replay");
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        output.status.success(),
        "CLI replay failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let expected_summary =
        format!("queries={query_count} flows={flow_count} responses={response_count} anomalies=0");
    assert!(
        stdout.contains(&expected_summary),
        "expected `{expected_summary}` (0.000% FP), got:\n{stdout}"
    );
}

#[test]
fn lv64_attack_positive_controls_preserve_100_percent_detection() {
    let policy = home_dev_anomaly_policy();
    let resolver = IpAddr::V4(HOME_IPV4_RESOLVER);
    let client = IpAddr::V4(HOME_IPV4_CLIENT);

    // 1. High-entropy single-label Base32 & Hex exfiltration -> 100% detected
    for exfil_domain in [
        "mzxw6ytboi2dqnzqge3tknrwgy4dsnjx.exfil.example.test",
        "4f7a9c1e8b3d6f205a8c4e1b9d7f3a602c5e.c2.example.test",
        "mzxw6ytboi2dqnzqg.e3tknrwgy4dsnjxge.4tgnjxgq2dmnzwg43.ex.co",
        "_mzxw6ytboi2dqnzqg._e3tknrwgy4dsnjxge._4tgnjxgq2dmnz.ex.co",
        "mzxw6ytboi2dqnzqg.e3tknrwgy4dsnjxge.4tgnjxgq2dmnz.svc.cluster.local",
        // R1-04: Interior allowlisted underscore-label stuffing must NOT evade aggregate entropy
        "mzxw6ytbo._tcp.i2dqnzqge._udp.3tknrwgy4.ex.co",
        "_tcp.mzxw6ytbo._tcp.i2dqnzqge._udp.3tknrwgy4.ex.co",
    ] {
        let pkt = make_packet_query(client, resolver, 53, exfil_domain, 1);
        let verdict = inspect_packet_query(&pkt, &policy);
        assert!(
            verdict.anomalous,
            "high-entropy exfil missed: {exfil_domain}"
        );
    }

    // 2. Hyphen-padded Base32 / Base36 exfiltration -> 100% detected
    for padded_domain in [
        "k7m2p4q9r3s5t6u7-v2w3x4y5z6a7b2c3-d4e5f6g7h2j3k4.exfil.example.test",
        "a2b3c4d5e6f7g8h9-j2k3m4n5p6q7r8s9-t2u3v4w5x6y7z8.exfil.example.test",
        "a2b3c4d5e6f7g8-h9j2k3m4n5p6q7.r8s9t2u3v4w5x6-y7z8019ab3cd5e.exfil.example.test",
    ] {
        let pkt = make_packet_query(client, resolver, 53, padded_domain, 1);
        let verdict = inspect_packet_query(&pkt, &policy);
        assert!(
            verdict.anomalous,
            "hyphen-padded exfil missed: {padded_domain}"
        );
    }

    // Non-.local external domain sent over mDNS multicast 224.0.0.251:5353 OR .local sent to rogue
    // unicast resolver MUST still trigger UnauthorizedResolver.
    let spoofed_mdns = make_packet_query(
        client,
        IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)),
        5353,
        "c2.evil.test",
        1,
    );
    assert!(
        inspect_packet_query(&spoofed_mdns, &policy).anomalous,
        "non-.local query to 224.0.0.251:5353 must not receive mDNS exemption"
    );
    let rogue_unicast_local = make_packet_query(
        client,
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        53,
        "host.local",
        1,
    );
    assert!(
        inspect_packet_query(&rogue_unicast_local, &policy).anomalous,
        ".local query to external unicast 8.8.8.8:53 must be flagged"
    );

    // 3. Low-alphabet split tunnel (Base-11 short labels, missed by stateless, caught by stateful)
    let mut tunnel_tracker = StatefulDnsTracker::new(StatefulDnsPolicy::default()).unwrap();
    let mut low_alpha_caught = false;
    for i in 0..26u64 {
        let pkt = make_packet_query(
            client,
            resolver,
            53,
            &format!("{:08}a.lowalpha.example.test", 1000 + i * 37),
            1,
        );
        if tunnel_tracker
            .observe(&pkt.dns, 2_000_000 + i * 200)
            .anomalous
        {
            low_alpha_caught = true;
        }
    }
    assert!(low_alpha_caught, "low-alphabet tunnel must be detected");

    // Intra-namespace K8s `svc.cluster.local` subdomain burst tunnel must ALSO be caught
    let mut k8s_tunnel_caught = false;
    for i in 0..26u64 {
        let pkt = make_packet_query(
            client,
            resolver,
            53,
            &format!("exfil{i:03}.default.svc.cluster.local"),
            1,
        );
        if tunnel_tracker
            .observe(&pkt.dns, 2_100_000 + i * 150)
            .anomalous
        {
            k8s_tunnel_caught = true;
        }
    }
    assert!(
        k8s_tunnel_caught,
        "intra-namespace svc.cluster.local tunnel must be detected"
    );

    // R1-04: 4-label `<payload>.svc.cluster.local` AND sharded `<payload>.<rand>.svc.cluster.local`
    // AND mDNS `<payload>._tcp.local` low-alphabet / byte-budget exfiltration MUST be caught.
    let mut k8s_4label_tracker = StatefulDnsTracker::new(StatefulDnsPolicy::default()).unwrap();
    let mut k8s_4label_caught = false;
    for i in 0..25u64 {
        let pkt = make_packet_query(
            client,
            resolver,
            53,
            &format!("exfil{i:04}data{i:04}part{i:04}.svc.cluster.local"),
            1,
        );
        if k8s_4label_tracker
            .observe(&pkt.dns, 2_200_000 + i * 120)
            .anomalous
        {
            k8s_4label_caught = true;
        }
    }
    assert!(
        k8s_4label_caught,
        "4-label <payload>.svc.cluster.local stateful exfiltration must be caught"
    );

    let mut mdns_tunnel_tracker = StatefulDnsTracker::new(StatefulDnsPolicy::default()).unwrap();
    let mut mdns_tcp_local_caught = false;
    let mdns_dst = IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251));
    for i in 0..25u64 {
        let pkt = make_packet_query(
            client,
            mdns_dst,
            MDNS_PORT,
            &format!("exfil{i:04}data{i:04}part{i:04}._tcp.local"),
            16,
        );
        if mdns_tunnel_tracker
            .observe(&pkt.dns, 2_300_000 + i * 120)
            .anomalous
        {
            mdns_tcp_local_caught = true;
        }
    }
    assert!(
        mdns_tcp_local_caught,
        "<payload>._tcp.local over mDNS must be caught by stateful byte-budget/unique-subdomain tracking"
    );

    // 4. Periodic C2 beacon -> 100% detected
    let mut beacon_tracker = StatefulDnsTracker::new(StatefulDnsPolicy::default()).unwrap();
    let mut beacon_caught = false;
    for i in 0..8u64 {
        let jitter = if i % 2 == 0 { 80 } else { 0 };
        let pkt = make_packet_query(
            client,
            resolver,
            53,
            &format!("hb{i:04}.beacon.example.test"),
            1,
        );
        if beacon_tracker
            .observe(&pkt.dns, 5_000_000 + i * 20_000 + jitter)
            .anomalous
        {
            beacon_caught = true;
        }
    }
    assert!(beacon_caught, "periodic C2 beacon must be detected");

    // 5. Subdomain byte-budget exfiltration -> 100% detected
    let mut budget_tracker = StatefulDnsTracker::new(StatefulDnsPolicy::default()).unwrap();
    let mut budget_caught = false;
    for i in 0..22u64 {
        let pkt = make_packet_query(
            client,
            resolver,
            53,
            &format!("chunk{i:04}data{i:04}part{i:04}.budget.example.test"),
            1,
        );
        if budget_tracker
            .observe(&pkt.dns, 6_000_000 + i * 600)
            .anomalous
        {
            budget_caught = true;
        }
    }
    assert!(budget_caught, "byte-budget exfiltration must be detected");

    // 6. DoH / DoT / DoQ bypasses to dns.google, 1.1.1.1, and 8.8.8.8:853 -> 100% detected
    let doh_dns_lookup = make_packet_query(client, resolver, 53, "dns.google", 1);
    assert!(
        inspect_packet_query(&doh_dns_lookup, &policy).anomalous,
        "DNS lookup for dns.google must be detected"
    );

    let bypass_flows = [
        // DoH TCP 443 w/ SNI dns.google
        EndpointFlow {
            source_ip: client,
            destination_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            source_port: 55100,
            destination_port: DOH_HTTPS_PORT,
            protocol: TransportProtocol::Tcp,
            server_name: Some("dns.google".to_owned()),
        },
        // DoH TCP 443 to 1.1.1.1 without SNI (ECH / IP literal)
        EndpointFlow {
            source_ip: client,
            destination_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            source_port: 55101,
            destination_port: DOH_HTTPS_PORT,
            protocol: TransportProtocol::Tcp,
            server_name: None,
        },
        // DoH3 QUIC UDP 443 to 1.1.1.1
        EndpointFlow {
            source_ip: client,
            destination_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            source_port: 55102,
            destination_port: DOH_HTTPS_PORT,
            protocol: TransportProtocol::Udp,
            server_name: None,
        },
        // DoT TCP 853 to 8.8.8.8:853
        EndpointFlow {
            source_ip: client,
            destination_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            source_port: 55103,
            destination_port: DOT_PORT,
            protocol: TransportProtocol::Tcp,
            server_name: Some("dns.google".to_owned()),
        },
        // DoQ QUIC UDP 853 to 8.8.8.8:853
        EndpointFlow {
            source_ip: client,
            destination_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            source_port: 55104,
            destination_port: DOT_PORT,
            protocol: TransportProtocol::Udp,
            server_name: None,
        },
        // Rogue plain DNS UDP 53 to 1.1.1.1:53
        EndpointFlow {
            source_ip: client,
            destination_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            source_port: 55105,
            destination_port: 53,
            protocol: TransportProtocol::Udp,
            server_name: None,
        },
    ];
    for (idx, flow) in bypass_flows.iter().enumerate() {
        let verdict = inspect_endpoint_flow(flow, &policy);
        assert!(
            verdict.anomalous,
            "DoH/DoT/DoQ bypass flow #{idx} missed: {flow:?}"
        );
    }

    // 7. NXDOMAIN storm (>= 20 NXDOMAIN responses in 60s window) -> 100% detected
    let mut resp_tracker =
        StatefulResponseTracker::new(ResponseObservationPolicy::default()).unwrap();
    let mut storm_caught = false;
    for i in 0..20u64 {
        let obs = resp_tracker.observe_response(&DnsResponseEvent {
            client_ip: client,
            resolver_ip: Some(resolver),
            rcode: RCODE_NXDOMAIN,
            response_bytes: 96,
            domain_hash: fnv1a_64_lowercase(format!("dga-{i}.evil.test").as_bytes()),
            timestamp_ms: 8_000_000 + i * 250,
        });
        if obs.anomalous {
            storm_caught = true;
        }
    }
    assert!(storm_caught, "NXDOMAIN storm must be detected");

    // 8. Oversized DNS response (> 1232 bytes EDNS0 threshold) -> 100% detected
    let oversized = resp_tracker.observe_response(&DnsResponseEvent {
        client_ip: client,
        resolver_ip: Some(resolver),
        rcode: RCODE_NOERROR,
        response_bytes: 1640,
        domain_hash: fnv1a_64_lowercase(b"txt-stage.c2.test"),
        timestamp_ms: 8_010_000,
    });
    assert!(
        oversized.anomalous,
        "oversized DNS response (1640 B > 1232 B) must be detected"
    );
}

fn build_ipv4_tls_443_frame(dst_ip: [u8; 4], sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let mut sni_ext = Vec::new();
    sni_ext.extend_from_slice(&((3 + sni_bytes.len()) as u16).to_be_bytes());
    sni_ext.push(0);
    sni_ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(sni_bytes);

    let mut exts = Vec::new();
    exts.extend_from_slice(&0u16.to_be_bytes());
    exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_ext);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x42; 32]);
    body.push(0);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::new();
    hs.push(1);
    let hs_len = body.len();
    hs.push(((hs_len >> 16) & 0xff) as u8);
    hs.push(((hs_len >> 8) & 0xff) as u8);
    hs.push((hs_len & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut tls = Vec::new();
    tls.push(22);
    tls.extend_from_slice(&[0x03, 0x01]);
    tls.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    tls.extend_from_slice(&hs);

    let mut frame = Vec::new();
    frame.extend_from_slice(&[0u8; 12]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    let total_len = (20 + 20 + tls.len()) as u16;
    frame.extend_from_slice(&[0x45, 0x00]);
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 64, 6, 0, 0]);
    frame.extend_from_slice(&HOME_IPV4_CLIENT.octets());
    frame.extend_from_slice(&dst_ip);
    frame.extend_from_slice(&54321u16.to_be_bytes());
    frame.extend_from_slice(&DOH_HTTPS_PORT.to_be_bytes());
    frame.extend_from_slice(&[0u8; 8]);
    frame.extend_from_slice(&[0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
    frame.extend_from_slice(&tls);
    frame
}

#[test]
fn lv64_wire_tls_client_hello_distinguishes_benign_https_from_doh_sni_zero_fp() {
    let policy = home_dev_anomaly_policy();

    for (ip, sni) in [
        ([140, 82, 121, 4], "github.com"),
        ([108, 138, 85, 20], "crates.io"),
        ([17, 253, 144, 10], "icloud.com"),
    ] {
        let frame = build_ipv4_tls_443_frame(ip, sni);
        let DecodedPacket::TransportFlow(flow) =
            decode_frame_extended(DLT_EN10MB, &frame).expect("decode TLS 443 frame")
        else {
            panic!("expected TransportFlow for {sni}");
        };
        assert_eq!(flow.server_name.as_deref(), Some(sni));
        let verdict = inspect_endpoint_flow(&flow, &policy);
        assert!(
            !verdict.anomalous,
            "unexpected FP on raw wire HTTPS ClientHello to {sni}: {:?}",
            verdict.reasons
        );
    }

    for (ip, doh_sni) in [
        ([8, 8, 8, 8], "dns.google"),
        ([104, 16, 248, 249], "cloudflare-dns.com"),
    ] {
        let frame = build_ipv4_tls_443_frame(ip, doh_sni);
        let DecodedPacket::TransportFlow(flow) =
            decode_frame_extended(DLT_EN10MB, &frame).expect("decode DoH TLS frame")
        else {
            panic!("expected TransportFlow for {doh_sni}");
        };
        assert!(
            inspect_endpoint_flow(&flow, &policy).anomalous,
            "DoH ClientHello to {doh_sni} must be detected"
        );
    }
}
