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
        assert!(
            text.starts_with("veil-blackhole 0.2.0 (commit "),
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
