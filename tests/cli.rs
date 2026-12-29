use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_veil-blackhole"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn defaults_to_help_and_invalid_live_args_fail_before_device_access() {
    let help = run(&[]);
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("読み取り専用"));
    // Never call a valid capture command in an unprivileged test suite: a
    // developer may already have BPF access. Invalid name must fail pre-open.
    let live = run(&["capture", "--interface", "bad/name", "--duration", "60"]);
    assert_eq!(live.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&live.stderr).contains("不正"));
}

#[test]
fn names_and_endpoints_are_hidden_unless_requested() {
    let args = ["replay", "--fixture", "tests/fixtures/query-a.hex"];
    let hidden = run(&args);
    assert!(hidden.status.success());
    let text = String::from_utf8_lossy(&hidden.stdout);
    assert!(text.contains("queries=1"));
    assert!(!text.contains("tracker"));
    assert!(!text.contains("192.0.2.10"));
    let shown = run(&[
        args[0],
        args[1],
        args[2],
        "--show-names",
        "--show-endpoints",
    ]);
    let text = String::from_utf8_lossy(&shown.stdout);
    assert!(shown.status.success());
    assert!(text.contains("name=tracker.test."));
    assert!(text.contains("192.0.2.10:53000 -> 198.51.100.53:53"));
    assert!(text.contains("checksum=unverified direction=unverified"));
}

#[test]
fn reserved_dns_z_flag_is_counted_as_malformed_without_query() {
    let output = run(&[
        "replay",
        "--fixture",
        "tests/fixtures/dns-reserved-z.hex",
        "--format",
        "dns",
    ]);
    assert_eq!(output.status.code(), Some(2));
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("DNS reserved Z flag"));
    assert!(text.contains("queries=0 unsupported=0 malformed=1 truncated=0"));
    assert!(!text.contains("tracker.test"));
}

#[test]
fn replays_dns_and_multiple_bpf_records() {
    for (file, format, count) in [
        ("tests/fixtures/dns-query-a.hex", "dns", 1),
        ("tests/fixtures/bpf-two-records.hex", "bpf-darwin", 2),
    ] {
        let output = run(&["replay", "--fixture", file, "--format", format]);
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains(&format!("queries={count}")));
    }
}

#[test]
fn invalid_input_and_options_fail_explicitly() {
    let bad = run(&["replay", "--fixture", "tests/fixtures/bad-udp-length.hex"]);
    assert_eq!(bad.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad.stdout).contains("malformed=1"));
    for args in [
        vec!["replay"],
        vec![
            "replay",
            "--fixture",
            "tests/fixtures/query-a.hex",
            "--unknown",
        ],
        vec!["capture", "--interface", "en0", "--duration", "0"],
        vec!["capture", "--interface", "en0"],
        vec!["replay", "--fixture", "tests/fixtures"],
    ] {
        assert_eq!(run(&args).status.code(), Some(2));
    }
}

#[test]
fn ipv6_replay_is_private_by_default_and_formats_opt_in_endpoints() {
    let private = run(&["replay", "--fixture", "tests/fixtures/query-v6.hex"]);
    assert!(private.status.success());
    let text = String::from_utf8_lossy(&private.stdout);
    assert!(text.contains("queries=1"));
    assert!(!text.contains("2001:db8"));
    assert!(!text.contains("tracker"));
    let shown = run(&[
        "replay",
        "--fixture",
        "tests/fixtures/query-v6.hex",
        "--show-endpoints",
    ]);
    assert!(shown.status.success());
    assert!(
        String::from_utf8_lossy(&shown.stdout)
            .contains("[2001:db8::10]:53000 -> [2001:db8::53]:53")
    );
}

#[test]
fn checksum_verification_is_opt_in_and_restricted_to_frames() {
    for (file, format, count) in [
        ("query-a.hex", "ethernet", 1),
        ("query-v6.hex", "ethernet", 1),
        ("query-v6-options.hex", "ethernet", 1),
        ("bpf-two-records.hex", "bpf-darwin", 2),
    ] {
        let path = format!("tests/fixtures/{file}");
        let output = run(&[
            "replay",
            "--fixture",
            &path,
            "--format",
            format,
            "--verify-checksums",
        ]);
        assert!(output.status.success());
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(text.contains("checksum=verification-enabled"));
        assert_eq!(text.matches("udp=valid").count(), count);
        assert!(!text.contains("tracker.test"));
    }
    for args in [
        vec![
            "replay",
            "--fixture",
            "tests/fixtures/dns-query-a.hex",
            "--format",
            "dns",
            "--verify-checksums",
        ],
        vec![
            "capture",
            "--interface",
            "en0",
            "--duration",
            "10",
            "--verify-checksums",
        ],
        vec![
            "replay",
            "--fixture",
            "tests/fixtures/query-a.hex",
            "--verify-checksums",
            "--verify-checksums",
        ],
    ] {
        assert_eq!(run(&args).status.code(), Some(2));
    }
}

#[test]
fn invalid_checksum_exits_two_without_counting_query() {
    let args = ["replay", "--fixture", "tests/fixtures/bad-udp-checksum.hex"];
    assert!(run(&args).status.success());
    let output = run(&[args[0], args[1], args[2], "--verify-checksums"]);
    assert_eq!(output.status.code(), Some(2));
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("UDP checksum"));
    assert!(text.contains("queries=0 unsupported=0 malformed=1"));
}

#[test]
fn short_dns_header_is_counted_as_malformed_once() {
    // Eleven bytes: one byte short of the fixed DNS header, not a BPF capture truncation.
    let output = run(&[
        "replay",
        "--fixture",
        "tests/fixtures/dns-short-header.hex",
        "--format",
        "dns",
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stderr.is_empty());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("入力不正: DNS message length"));
    assert_eq!(
        text.lines()
            .filter(|line| line.starts_with("queries="))
            .collect::<Vec<_>>(),
        ["queries=0 unsupported=0 malformed=1 truncated=0"]
    );
}

#[test]
fn replay_anomaly_and_resolver_allowlist_flags_work_and_fail_closed_on_dns_format() {
    // Unauthorized resolver flagged; IP redacted when --show-endpoints is off
    let rogue = run(&[
        "replay",
        "--fixture",
        "tests/fixtures/query-a.hex",
        "--allowed-resolver",
        "192.0.2.99",
    ]);
    assert!(rogue.status.success());
    let rogue_out = String::from_utf8(rogue.stdout).unwrap();
    assert!(rogue_out.contains("UnauthorizedResolver([redacted])"));
    assert!(rogue_out.contains("queries=1 anomalies=1"));

    // With --show-endpoints, destination IP is explicitly displayed
    let rogue_ep = run(&[
        "replay",
        "--fixture",
        "tests/fixtures/query-a.hex",
        "--show-endpoints",
        "--allowed-resolver",
        "192.0.2.99",
    ]);
    assert!(rogue_ep.status.success());
    let rogue_ep_out = String::from_utf8(rogue_ep.stdout).unwrap();
    assert!(rogue_ep_out.contains("UnauthorizedResolver(198.51.100.53)"));

    // Allowlisted resolver (including IPv4-mapped IPv6) passes with anomalies=0
    let ok = run(&[
        "replay",
        "--fixture",
        "tests/fixtures/query-a.hex",
        "--allowed-resolver",
        "::ffff:198.51.100.53",
    ]);
    assert!(ok.status.success());
    let ok_out = String::from_utf8(ok.stdout).unwrap();
    assert!(ok_out.contains("queries=1 anomalies=0"));

    // Fail-closed: --allowed-resolver rejected on --format dns (no destination IP)
    let bad_dns = run(&[
        "replay",
        "--fixture",
        "tests/fixtures/dns-query-a.hex",
        "--format",
        "dns",
        "--allowed-resolver",
        "192.0.2.53",
    ]);
    assert_eq!(bad_dns.status.code(), Some(2));

    // Capture accepts --detect-anomalies and --allowed-resolver before failing on invalid duration
    let cap_bad_dur = run(&[
        "capture",
        "--interface",
        "en0",
        "--duration",
        "0",
        "--detect-anomalies",
        "--allowed-resolver",
        "192.0.2.53",
    ]);
    assert_eq!(cap_bad_dur.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&cap_bad_dur.stderr).contains("duration"),
        "capture should accept anomaly flags and reject duration=0"
    );

    // Unknown capture flag at end reports unknown flag (not missing value)
    let cap_unknown = run(&[
        "capture",
        "--interface",
        "en0",
        "--duration",
        "1",
        "--bogus-flag",
    ]);
    assert_eq!(cap_unknown.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&cap_unknown.stderr).contains("未知"));
}

#[test]
fn version_flag_and_ndjson_stateful_uds_alerting_work() {
    for flag in ["--version", "-V"] {
        let ver = run(&[flag]);
        assert!(ver.status.success());
        let text = String::from_utf8(ver.stdout).unwrap();
        let expected_prefix = format!("veil-blackhole {} (commit ", env!("CARGO_PKG_VERSION"));
        assert!(
            text.starts_with(&expected_prefix),
            "unexpected version output: {text}"
        );
    }

    // R1-20: --window-secs before --stateful must succeed in any flag order.
    let order_ok = run(&[
        "replay",
        "--fixture",
        "tests/fixtures/query-a.hex",
        "--window-secs",
        "60",
        "--max-domains",
        "128",
        "--stateful",
    ]);
    assert!(order_ok.status.success());

    // NDJSON replay output redacts domain/IP by default and emits valid JSON lines.
    let ndjson = run(&[
        "replay",
        "--fixture",
        "tests/fixtures/query-a.hex",
        "--allowed-resolver",
        "192.0.2.99",
        "--stateful",
        "--alert-format",
        "ndjson",
    ]);
    assert!(ndjson.status.success());
    let ndjson_out = String::from_utf8(ndjson.stdout).unwrap();
    assert!(ndjson_out.contains("\"schema_version\":\"veil-blackhole.alert.v1\""));
    assert!(ndjson_out.contains("\"domain\":\"[redacted]\""));
    assert!(ndjson_out.contains("\"destination_ip\":\"[redacted]\""));
    assert!(!ndjson_out.contains("tracker.test"));
    assert!(!ndjson_out.contains("198.51.100.53"));

    #[cfg(unix)]
    {
        use std::io::Read;
        use std::os::unix::net::UnixListener;
        let dir = std::env::temp_dir().join(format!("bh-cli-uds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("sink.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let receiver = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = String::new();
            conn.read_to_string(&mut buf).unwrap();
            buf
        });

        let uds_res = run(&[
            "replay",
            "--fixture",
            "tests/fixtures/query-a.hex",
            "--allowed-resolver",
            "192.0.2.99",
            "--alert-uds",
            sock.to_str().unwrap(),
        ]);
        assert!(uds_res.status.success());
        let delivered = receiver.join().unwrap();
        assert!(delivered.contains("\"schema_version\":\"veil-blackhole.alert.v1\""));
        assert!(delivered.contains("UnauthorizedResolver([redacted])"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn replay_feed_exercises_doh_dot_nxdomain_oversized_and_o1_memory_cap_with_zero_fp() {
    let dir = std::env::temp_dir().join(format!("bh-cli-feed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // 1. Benign feed -> 0.000% FP
    let benign_path = dir.join("benign.feed");
    let mut benign = String::new();
    benign.push_str("kind=query ts_ms=1000 src=192.0.2.10 dst=198.51.100.53 dport=53 name=api.github.com qtype=1\n");
    benign.push_str(
        "kind=query ts_ms=1100 src=192.0.2.10 dst=198.51.100.53 dport=53 name=crates.io qtype=1\n",
    );
    benign.push_str("kind=flow ts_ms=1200 src=192.0.2.10 dst=198.51.100.44 dport=443 proto=tcp sni=api.github.com\n");
    benign.push_str("kind=flow ts_ms=1300 src=192.0.2.10 dst=198.51.100.53 dport=853 proto=tcp\n");
    benign.push_str("kind=response ts_ms=1400 client=192.0.2.10 resolver=198.51.100.53 rcode=0 bytes=128 name=api.github.com\n");
    benign.push_str("kind=response ts_ms=1500 client=192.0.2.10 resolver=198.51.100.53 rcode=3 bytes=96 name=typo.example.test\n");
    benign.push_str("kind=response ts_ms=1600 client=192.0.2.10 resolver=198.51.100.53 rcode=0 bytes=1232 name=edns.example.test\n");
    std::fs::write(&benign_path, &benign).unwrap();

    let benign_out = run(&[
        "replay",
        "--fixture",
        benign_path.to_str().unwrap(),
        "--format",
        "feed",
        "--allowed-resolver",
        "198.51.100.53",
    ]);
    assert!(benign_out.status.success());
    let benign_text = String::from_utf8(benign_out.stdout).unwrap();
    assert!(
        benign_text.contains("queries=2 flows=2 responses=3 anomalies=0"),
        "benign feed must have 0 FP: {benign_text}"
    );

    // 2. Attack feed: DoH domain, DoT port 853, DoH IPv6 endpoint, unregistered resolver,
    //    oversized response (>1232B), and NXDOMAIN storm -> all detected & redacted by default
    let attack_path = dir.join("attack.feed");
    let mut attack = String::new();
    attack.push_str("kind=query ts_ms=1000 src=192.0.2.10 dst=198.51.100.53 dport=53 name=mozilla.cloudflare-dns.com qtype=1\n");
    attack.push_str(
        "kind=query ts_ms=1100 src=192.0.2.10 dst=8.8.8.8 dport=53 name=api.github.com qtype=1\n",
    );
    attack.push_str("kind=flow ts_ms=1200 src=192.0.2.10 dst=1.1.1.1 dport=853 proto=tcp\n");
    attack.push_str("kind=flow ts_ms=1300 src=2001:db8::10 dst=2606:4700:4700::1111 dport=443 proto=tcp sni=cloudflare-dns.com\n");
    attack.push_str("kind=response ts_ms=1400 client=192.0.2.10 resolver=198.51.100.53 rcode=0 bytes=1600 name=amp.example.test\n");
    for i in 0..5u64 {
        attack.push_str(&format!(
            "kind=response ts_ms={} client=192.0.2.10 resolver=198.51.100.53 rcode=3 bytes=96 name=dga{i}.example.test\n",
            2000 + i * 100
        ));
    }
    std::fs::write(&attack_path, &attack).unwrap();

    let attack_ndjson = run(&[
        "replay",
        "--fixture",
        attack_path.to_str().unwrap(),
        "--format",
        "feed",
        "--allowed-resolver",
        "198.51.100.53",
        "--nxdomain-threshold",
        "5",
        "--max-response-bytes",
        "1232",
        "--alert-format",
        "ndjson",
    ]);
    assert!(attack_ndjson.status.success());
    let ndjson_text = String::from_utf8(attack_ndjson.stdout).unwrap();
    let lines: Vec<&str> = ndjson_text.lines().collect();
    assert_eq!(lines.len(), 6, "expected 6 alerts: {ndjson_text}");
    assert!(ndjson_text.contains("DohDotBypassDomain(provider=cloudflare)"));
    assert!(ndjson_text.contains("UnregisteredPublicResolver([redacted], provider=google)"));
    assert!(ndjson_text.contains("DotEndpointBypass([redacted]:853/tcp)"));
    assert!(ndjson_text.contains("DohEndpointBypass([redacted]:443/tcp, provider=cloudflare)"));
    assert!(ndjson_text.contains("OversizedDnsResponse"));
    assert!(ndjson_text.contains("NxdomainStorm"));
    // Verify default privacy redaction (zero raw domains or resolver/client IPs leaked)
    assert!(!ndjson_text.contains("mozilla.cloudflare-dns.com"));
    assert!(!ndjson_text.contains("8.8.8.8"));
    assert!(!ndjson_text.contains("1.1.1.1"));
    assert!(!ndjson_text.contains("2606:4700:4700::1111"));
    assert!(!ndjson_text.contains("192.0.2.10"));
    assert!(!ndjson_text.contains("dga0.example.test"));

    // 3. O(1) memory cap verified via CLI --max-sources 16 under 200 distinct client IPs
    let flood_path = dir.join("flood.feed");
    let mut flood = String::new();
    for i in 1..=200u16 {
        flood.push_str(&format!(
            "kind=response ts_ms={} client=192.0.2.{} rcode=0 bytes=128\n",
            i * 10,
            (i % 250) + 1
        ));
    }
    std::fs::write(&flood_path, &flood).unwrap();
    let flood_out = run(&[
        "replay",
        "--fixture",
        flood_path.to_str().unwrap(),
        "--format",
        "feed",
        "--max-sources",
        "16",
    ]);
    assert!(flood_out.status.success());
    let flood_text = String::from_utf8(flood_out.stdout).unwrap();
    assert!(
        flood_text.contains("tracked_sources=16") && flood_text.contains("source_evictions=184"),
        "expected O(1) LRU cap 16 with 184 evictions: {flood_text}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn wrap_darwin_bpf_record(frame: &[u8], seconds: u32, microseconds: u32) -> Vec<u8> {
    let hdrlen: u16 = 18;
    let mut rec = Vec::with_capacity(usize::from(hdrlen) + frame.len() + 4);
    rec.extend_from_slice(&seconds.to_le_bytes());
    rec.extend_from_slice(&microseconds.to_le_bytes());
    rec.extend_from_slice(&(frame.len() as u32).to_le_bytes()); // caplen
    rec.extend_from_slice(&(frame.len() as u32).to_le_bytes()); // datalen
    rec.extend_from_slice(&hdrlen.to_le_bytes());
    rec.extend_from_slice(frame);
    // Align to 4-byte Darwin BPF word boundary
    while rec.len() % 4 != 0 {
        rec.push(0);
    }
    rec
}

#[test]
fn replay_ethernet_and_bpf_darwin_detect_raw_dot_and_dns_response_frames() {
    let dir = std::env::temp_dir().join(format!("bh-cli-raw-ext-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // 1. Raw Ethernet IPv4 TCP port 853 (DoT) frame -> detected via --format ethernet
    let mut dot_frame = Vec::new();
    dot_frame.extend_from_slice(&[0u8; 12]);
    dot_frame.extend_from_slice(&0x0800u16.to_be_bytes());
    dot_frame.extend_from_slice(&[0x45, 0x00]);
    dot_frame.extend_from_slice(&40u16.to_be_bytes()); // 20B IPv4 + 20B TCP
    dot_frame.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 64, 6, 0, 0]);
    dot_frame.extend_from_slice(&[192, 0, 2, 10]);
    dot_frame.extend_from_slice(&[1, 1, 1, 1]);
    dot_frame.extend_from_slice(&54321u16.to_be_bytes());
    dot_frame.extend_from_slice(&853u16.to_be_bytes());
    dot_frame.extend_from_slice(&[0u8; 8]);
    dot_frame.extend_from_slice(&[0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);

    let dot_hex_path = dir.join("dot-frame.hex");
    std::fs::write(&dot_hex_path, to_hex(&dot_frame)).unwrap();

    let dot_out = run(&[
        "replay",
        "--fixture",
        dot_hex_path.to_str().unwrap(),
        "--format",
        "ethernet",
        "--detect-anomalies",
    ]);
    assert!(dot_out.status.success());
    let dot_text = String::from_utf8(dot_out.stdout).unwrap();
    assert!(
        dot_text.contains("DotEndpointBypass([redacted]:853/tcp)"),
        "expected DoT detection on raw ethernet frame: {dot_text}"
    );
    assert!(
        dot_text.contains("queries=0 flows=1 responses=0 anomalies=1"),
        "expected flow summary counts: {dot_text}"
    );

    // 2. Raw Darwin BPF stream with 3 NXDOMAIN UDP DNS response frames -> triggers NxdomainStorm
    let mut resp_frame =
        veil_blackhole::fixture::decode_hex(include_bytes!("fixtures/query-a.hex")).unwrap();
    // Swap UDP ports (src=53, dst=53000) and set QR=1 + RCODE=3 (NXDOMAIN)
    resp_frame[34..36].copy_from_slice(&53u16.to_be_bytes());
    resp_frame[36..38].copy_from_slice(&53000u16.to_be_bytes());
    resp_frame[44] |= 0x80;
    resp_frame[45] = (resp_frame[45] & 0xf0) | 3;

    let mut bpf_stream = Vec::new();
    for sec in 1..=3u32 {
        bpf_stream.extend_from_slice(&wrap_darwin_bpf_record(&resp_frame, sec, 0));
    }
    let bpf_path = dir.join("nx-responses.bpf.hex");
    std::fs::write(&bpf_path, to_hex(&bpf_stream)).unwrap();

    let bpf_out = run(&[
        "replay",
        "--fixture",
        bpf_path.to_str().unwrap(),
        "--format",
        "bpf-darwin",
        "--nxdomain-threshold",
        "3",
    ]);
    assert!(bpf_out.status.success());
    let bpf_text = String::from_utf8(bpf_out.stdout).unwrap();
    assert!(
        bpf_text.contains("NxdomainStorm"),
        "expected NxdomainStorm on raw bpf-darwin response stream: {bpf_text}"
    );
    assert!(
        bpf_text.contains("queries=0 flows=0 responses=3 anomalies=1"),
        "expected response summary counts: {bpf_text}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
