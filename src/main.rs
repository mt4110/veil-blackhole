use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;
#[cfg(unix)]
use veil_blackhole::alert::UdsAlertSink;
use veil_blackhole::alert::{AlertFormat, AlertRecord};
use veil_blackhole::anomaly::{
    DnsAnomalyPolicy, inspect_dns_query, inspect_endpoint_flow, inspect_packet_query,
};
use veil_blackhole::bpf::CaptureOptions;
use veil_blackhole::decode::{
    Checksums, DLT_EN10MB, DecodedPacket, PacketQuery, decode_frame_checked, decode_frame_extended,
};
use veil_blackhole::dns::{DnsQuery, decode_query};
use veil_blackhole::error::DecodeError;
use veil_blackhole::feed::{FeedEvent, parse_feed_bytes};
use veil_blackhole::fixture::{MAX_HEX_FILE_BYTES, decode_hex};
use veil_blackhole::records::decode_darwin_records;
use veil_blackhole::stateful::{
    DnsResponseEvent, ResponseObservationPolicy, StatefulDnsPolicy, StatefulDnsTracker,
    StatefulResponseTracker, fnv1a_64_lowercase, hash_labels_lowercase,
};

const VERSION: &str = concat!(
    "veil-blackhole ",
    env!("CARGO_PKG_VERSION"),
    " (commit ",
    env!("VEIL_GIT_SHA"),
    ")"
);

const HELP: &str = "veil-blackhole — 読み取り専用L2 DNSアナライザー・異常検知器

使い方:
  veil-blackhole --version | -V
  veil-blackhole replay --fixture PATH [--format ethernet|dns|bpf-darwin|feed]
                        [--show-names] [--show-endpoints] [--verify-checksums]
                        [--detect-anomalies] [--stateful] [--window-secs SECS]
                        [--max-domains COUNT] [--max-sources COUNT]
                        [--max-response-bytes BYTES] [--nxdomain-threshold COUNT]
                        [--alert-format text|ndjson] [--alert-uds PATH]
                        [--allowed-resolver IP]... [--allowed-doh-domain DOMAIN]...
                        [--no-doh-dot]
  veil-blackhole capture --interface NAME --duration SECONDS
                         [--show-names] [--show-endpoints]
                         [--detect-anomalies] [--stateful] [--window-secs SECS]
                         [--max-domains COUNT] [--alert-format text|ndjson]
                         [--alert-uds PATH] [--allowed-resolver IP]...
                         [--allowed-doh-domain DOMAIN]... [--no-doh-dot]

fixtureはASCII hex（または--format feed時はUTF-8観測フィード）の通常ファイルです（最大1 MiB）。既定formatはethernet。
既定は集計のみ。名前/IPは明示表示（NDJSONでも既定はハッシュ・秘匿）。
--statefulは有界LRUスライディング窓で低アルファベット・超低速ビーコン・分割トンネル・NXDOMAINストーム・過大応答を検知。
--alert-udsは所有UIDを検証したローカルUnixソケットへNDJSONアラートを転送。
送信、遮断、OSネットワーク設定変更、pcap保存は提供しません。";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Ethernet,
    Dns,
    BpfDarwin,
    Feed,
}

struct Replay {
    path: PathBuf,
    format: Format,
    verify_checksums: bool,
    show_names: bool,
    show_endpoints: bool,
    detect_anomalies: bool,
    detect_doh_dot: bool,
    stateful_anomalies: bool,
    stateful_policy: StatefulDnsPolicy,
    response_policy: ResponseObservationPolicy,
    alert_format: AlertFormat,
    alert_uds: Option<PathBuf>,
    allowed_resolvers: Vec<IpAddr>,
    allowed_doh_domains: Vec<String>,
}

enum Command {
    Help,
    Version,
    Replay(Replay),
    Capture(CaptureOptions),
}

fn parse_alert_format(value: Option<&OsString>) -> Result<AlertFormat, &'static str> {
    match value.and_then(|s| s.to_str()) {
        Some("text") => Ok(AlertFormat::Text),
        Some("ndjson") => Ok(AlertFormat::Ndjson),
        _ => Err("--alert-formatはtextまたはndjsonを指定してください"),
    }
}

fn parse_args(args: Vec<OsString>) -> Result<Command, &'static str> {
    let Some(command) = args.first() else {
        return Ok(Command::Help);
    };
    if command == "--help" || command == "-h" {
        return if args.len() == 1 {
            Ok(Command::Help)
        } else {
            Err("helpには追加引数を指定できません")
        };
    }
    if command == "--version" || command == "-V" {
        return if args.len() == 1 {
            Ok(Command::Version)
        } else {
            Err("versionには追加引数を指定できません")
        };
    }
    if command == "capture" {
        let mut interface = None;
        let mut duration = None;
        let mut show_names = false;
        let mut show_endpoints = false;
        let mut explicit_detect_anomalies = false;
        let mut explicit_stateful = false;
        let mut window_secs: Option<u64> = None;
        let mut max_domains: Option<usize> = None;
        let mut alert_format: Option<AlertFormat> = None;
        let mut alert_uds: Option<PathBuf> = None;
        let mut allowed_resolvers = Vec::new();
        let mut allowed_doh_domains = Vec::new();
        let mut no_doh_dot = false;
        let mut i = 1;
        while i < args.len() {
            if args[i] == "--show-names" && !show_names {
                show_names = true;
                i += 1;
                continue;
            }
            if args[i] == "--show-endpoints" && !show_endpoints {
                show_endpoints = true;
                i += 1;
                continue;
            }
            if args[i] == "--detect-anomalies" && !explicit_detect_anomalies {
                explicit_detect_anomalies = true;
                i += 1;
                continue;
            }
            if args[i] == "--no-doh-dot" && !no_doh_dot {
                no_doh_dot = true;
                i += 1;
                continue;
            }
            if args[i] == "--stateful" && !explicit_stateful {
                explicit_stateful = true;
                i += 1;
                continue;
            }
            if args[i] == "--window-secs" && window_secs.is_none() {
                let v: u64 = args
                    .get(i + 1)
                    .and_then(|s| s.to_str())
                    .and_then(|s| s.parse().ok())
                    .ok_or("--window-secsには10〜3600の整数を指定してください")?;
                window_secs = Some(v);
                i += 2;
                continue;
            }
            if args[i] == "--max-domains" && max_domains.is_none() {
                let v: usize = args
                    .get(i + 1)
                    .and_then(|s| s.to_str())
                    .and_then(|s| s.parse().ok())
                    .ok_or("--max-domainsには1〜16384の整数を指定してください")?;
                max_domains = Some(v);
                i += 2;
                continue;
            }
            if args[i] == "--alert-format" && alert_format.is_none() {
                alert_format = Some(parse_alert_format(args.get(i + 1))?);
                i += 2;
                continue;
            }
            if args[i] == "--alert-uds" && alert_uds.is_none() {
                let value = args.get(i + 1).ok_or("--alert-udsの値がありません")?;
                if value.is_empty() {
                    return Err("--alert-udsが空です");
                }
                alert_uds = Some(PathBuf::from(value));
                i += 2;
                continue;
            }
            if args[i] == "--allowed-resolver" {
                let ip: IpAddr = args
                    .get(i + 1)
                    .and_then(|s| s.to_str())
                    .and_then(|s| s.parse().ok())
                    .ok_or("--allowed-resolverには有効なIPアドレスを指定してください")?;
                allowed_resolvers.push(ip);
                i += 2;
                continue;
            }
            if args[i] == "--allowed-doh-domain" {
                let domain = args
                    .get(i + 1)
                    .and_then(|s| s.to_str())
                    .filter(|s| !s.is_empty() && s.len() <= 255)
                    .ok_or("--allowed-doh-domainには有効なドメインを指定してください")?;
                allowed_doh_domains.push(domain.to_owned());
                i += 2;
                continue;
            }
            if args[i] == "--interface" && interface.is_none() {
                let value = args.get(i + 1).ok_or("capture引数の値がありません")?;
                interface = Some(
                    value
                        .to_str()
                        .filter(|s| !s.is_empty())
                        .ok_or("interfaceが不正です")?,
                );
            } else if args[i] == "--duration" && duration.is_none() {
                let value = args.get(i + 1).ok_or("capture引数の値がありません")?;
                duration = Some(
                    value
                        .to_str()
                        .and_then(|s| s.parse::<u32>().ok())
                        .filter(|v| (1..=3600).contains(v))
                        .ok_or("durationは1〜3600秒です")?,
                );
            } else {
                return Err("未知または重複したcapture引数です");
            }
            i += 2;
        }
        if interface.is_none() || duration.is_none() {
            return Err("captureには--interfaceと--durationが必要です");
        }
        let stateful_anomalies =
            explicit_stateful || window_secs.is_some() || max_domains.is_some();
        let mut stateful_policy = StatefulDnsPolicy::default();
        if let Some(w) = window_secs {
            stateful_policy.window_secs = w;
            stateful_policy.bucket_secs = (w / 30).clamp(1, 30);
        }
        if let Some(m) = max_domains {
            stateful_policy.max_apex_domains = m;
        }
        if stateful_anomalies {
            stateful_policy.validate()?;
        }
        let detect_anomalies = explicit_detect_anomalies
            || stateful_anomalies
            || !allowed_resolvers.is_empty()
            || !allowed_doh_domains.is_empty();
        let options = CaptureOptions {
            interface: interface.expect("checked interface").to_owned(),
            duration: Duration::from_secs(u64::from(duration.expect("checked duration"))),
            show_names,
            show_endpoints,
            detect_anomalies,
            detect_doh_dot: !no_doh_dot,
            allowed_resolvers,
            allowed_doh_domains,
            stateful_anomalies,
            stateful_policy,
            alert_format: alert_format.unwrap_or(AlertFormat::Text),
            alert_uds,
        };
        options.validate().map_err(|_| "captureの引数が不正です")?;
        return Ok(Command::Capture(options));
    }
    if command != "replay" {
        return Err("未知のコマンドです。--helpを参照してください");
    }
    let mut path = None;
    let mut format = None;
    let mut verify_checksums = false;
    let mut show_names = false;
    let mut show_endpoints = false;
    let mut explicit_detect_anomalies = false;
    let mut explicit_stateful = false;
    let mut no_doh_dot = false;
    let mut window_secs: Option<u64> = None;
    let mut max_domains: Option<usize> = None;
    let mut max_sources: Option<usize> = None;
    let mut max_response_bytes: Option<usize> = None;
    let mut nxdomain_threshold: Option<u64> = None;
    let mut alert_format: Option<AlertFormat> = None;
    let mut alert_uds: Option<PathBuf> = None;
    let mut allowed_resolvers = Vec::new();
    let mut allowed_doh_domains = Vec::new();
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--show-names" && !show_names {
            show_names = true;
            i += 1;
        } else if args[i] == "--show-endpoints" && !show_endpoints {
            show_endpoints = true;
            i += 1;
        } else if args[i] == "--verify-checksums" && !verify_checksums {
            verify_checksums = true;
            i += 1;
        } else if args[i] == "--detect-anomalies" && !explicit_detect_anomalies {
            explicit_detect_anomalies = true;
            i += 1;
        } else if args[i] == "--no-doh-dot" && !no_doh_dot {
            no_doh_dot = true;
            i += 1;
        } else if args[i] == "--stateful" && !explicit_stateful {
            explicit_stateful = true;
            i += 1;
        } else if args[i] == "--window-secs" && window_secs.is_none() {
            let v: u64 = args
                .get(i + 1)
                .and_then(|s| s.to_str())
                .and_then(|s| s.parse().ok())
                .ok_or("--window-secsには10〜3600の整数を指定してください")?;
            window_secs = Some(v);
            i += 2;
        } else if args[i] == "--max-domains" && max_domains.is_none() {
            let v: usize = args
                .get(i + 1)
                .and_then(|s| s.to_str())
                .and_then(|s| s.parse().ok())
                .ok_or("--max-domainsには1〜16384の整数を指定してください")?;
            max_domains = Some(v);
            i += 2;
        } else if args[i] == "--max-sources" && max_sources.is_none() {
            let v: usize = args
                .get(i + 1)
                .and_then(|s| s.to_str())
                .and_then(|s| s.parse().ok())
                .ok_or("--max-sourcesには1〜16384の整数を指定してください")?;
            max_sources = Some(v);
            i += 2;
        } else if args[i] == "--max-response-bytes" && max_response_bytes.is_none() {
            let v: usize = args
                .get(i + 1)
                .and_then(|s| s.to_str())
                .and_then(|s| s.parse().ok())
                .ok_or("--max-response-bytesには64〜65535の整数を指定してください")?;
            max_response_bytes = Some(v);
            i += 2;
        } else if args[i] == "--nxdomain-threshold" && nxdomain_threshold.is_none() {
            let v: u64 = args
                .get(i + 1)
                .and_then(|s| s.to_str())
                .and_then(|s| s.parse().ok())
                .ok_or("--nxdomain-thresholdには1以上の整数を指定してください")?;
            nxdomain_threshold = Some(v);
            i += 2;
        } else if args[i] == "--alert-format" && alert_format.is_none() {
            alert_format = Some(parse_alert_format(args.get(i + 1))?);
            i += 2;
        } else if args[i] == "--alert-uds" && alert_uds.is_none() {
            let value = args.get(i + 1).ok_or("--alert-udsの値がありません")?;
            if value.is_empty() {
                return Err("--alert-udsが空です");
            }
            alert_uds = Some(PathBuf::from(value));
            i += 2;
        } else if args[i] == "--allowed-resolver" {
            let ip: IpAddr = args
                .get(i + 1)
                .and_then(|s| s.to_str())
                .and_then(|s| s.parse().ok())
                .ok_or("--allowed-resolverには有効なIPアドレスを指定してください")?;
            allowed_resolvers.push(ip);
            i += 2;
        } else if args[i] == "--allowed-doh-domain" {
            let domain = args
                .get(i + 1)
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty() && s.len() <= 255)
                .ok_or("--allowed-doh-domainには有効なドメインを指定してください")?;
            allowed_doh_domains.push(domain.to_owned());
            i += 2;
        } else if args[i] == "--fixture" && path.is_none() {
            path = Some(PathBuf::from(
                args.get(i + 1).ok_or("fixtureの値がありません")?,
            ));
            i += 2;
        } else if args[i] == "--format" && format.is_none() {
            format = Some(match args.get(i + 1).and_then(|s| s.to_str()) {
                Some("ethernet") => Format::Ethernet,
                Some("dns") => Format::Dns,
                Some("bpf-darwin") => Format::BpfDarwin,
                Some("feed") => Format::Feed,
                _ => return Err("formatはethernet、dns、bpf-darwin、feedから選びます"),
            });
            i += 2;
        } else {
            return Err("未知または重複したreplay引数です");
        }
    }
    if verify_checksums && matches!(format, Some(Format::Dns | Format::Feed)) {
        return Err("このformatにはIP/UDP headerがなくチェックサム検証できません");
    }
    if !allowed_resolvers.is_empty() && matches!(format, Some(Format::Dns)) {
        return Err("DNS単体には宛先IPがなく--allowed-resolverを検証できません");
    }
    let resolved_format = format.unwrap_or(Format::Ethernet);
    let stateful_anomalies = explicit_stateful
        || window_secs.is_some()
        || max_domains.is_some()
        || max_sources.is_some()
        || max_response_bytes.is_some()
        || nxdomain_threshold.is_some()
        || resolved_format == Format::Feed;
    let mut stateful_policy = StatefulDnsPolicy::default();
    if let Some(w) = window_secs {
        stateful_policy.window_secs = w;
        stateful_policy.bucket_secs = (w / 30).clamp(1, 30);
    }
    if let Some(m) = max_domains {
        stateful_policy.max_apex_domains = m;
    }
    let mut response_policy = ResponseObservationPolicy::default();
    if let Some(w) = window_secs {
        response_policy.window_secs = w;
        response_policy.bucket_secs = (w / 12).clamp(1, 30);
    }
    if let Some(s) = max_sources {
        response_policy.max_tracked_sources = s;
    }
    if let Some(b) = max_response_bytes {
        response_policy.max_response_bytes = b;
    }
    if let Some(t) = nxdomain_threshold {
        response_policy.max_nxdomain_per_window = t;
    }
    if stateful_anomalies {
        stateful_policy.validate()?;
        response_policy.validate()?;
    }
    let detect_anomalies = explicit_detect_anomalies
        || stateful_anomalies
        || !allowed_resolvers.is_empty()
        || !allowed_doh_domains.is_empty();
    Ok(Command::Replay(Replay {
        path: path.ok_or("--fixtureが必要です")?,
        format: resolved_format,
        verify_checksums,
        show_names,
        show_endpoints,
        detect_anomalies,
        detect_doh_dot: !no_doh_dot,
        stateful_anomalies,
        stateful_policy,
        response_policy,
        alert_format: alert_format.unwrap_or(AlertFormat::Text),
        alert_uds,
        allowed_resolvers,
        allowed_doh_domains,
    }))
}

#[derive(Default)]
struct Counts {
    queries: usize,
    flows: usize,
    responses: usize,
    anomalies: usize,
    unsupported: usize,
    malformed: usize,
    truncated: usize,
}

fn display_query(out: &mut impl Write, query: &DnsQuery, show: bool) -> io::Result<()> {
    if show {
        writeln!(
            out,
            "query id={} type={} class={} name={}",
            query.id,
            query.query_type,
            query.query_class,
            query.escaped_name()
        )?;
    }
    Ok(())
}

struct ReplayContext<'a> {
    options: &'a Replay,
    anomaly_policy: Option<&'a DnsAnomalyPolicy>,
    stateful_tracker: Option<&'a mut StatefulDnsTracker>,
    response_tracker: Option<&'a mut StatefulResponseTracker>,
    #[cfg(unix)]
    uds_sink: Option<&'a mut UdsAlertSink>,
}

fn emit_alert(
    out: &mut impl Write,
    ctx: &mut ReplayContext<'_>,
    alert: &AlertRecord,
) -> io::Result<()> {
    #[cfg(unix)]
    if let Some(sink) = ctx.uds_sink.as_deref_mut() {
        let _ = sink.send_alert(alert);
    }
    match ctx.options.alert_format {
        AlertFormat::Text => writeln!(out, "anomaly reasons=[{}]", alert.reasons.join(", ")),
        AlertFormat::Ndjson => writeln!(out, "{}", alert.to_ndjson_line()),
    }
}

fn handle_decoded_query(
    out: &mut impl Write,
    packet: &PacketQuery,
    checksum: Option<Checksums>,
    timestamp_ms: u64,
    ctx: &mut ReplayContext<'_>,
    counts: &mut Counts,
) -> io::Result<()> {
    if ctx.options.alert_format == AlertFormat::Text {
        if let Some(checksum) = checksum {
            writeln!(
                out,
                "checksum ipv4_header={} udp={}",
                checksum.ipv4_header, checksum.udp
            )?;
        }
        display_query(out, &packet.dns, ctx.options.show_names)?;
        if ctx.options.show_endpoints {
            writeln!(
                out,
                "endpoint {} -> {}",
                std::net::SocketAddr::new(packet.source_ip, packet.source_port),
                std::net::SocketAddr::new(packet.destination_ip, packet.destination_port)
            )?;
        }
    }
    counts.queries += 1;

    let mut reasons = Vec::new();
    if let Some(policy) = ctx.anomaly_policy {
        let verdict = inspect_packet_query(packet, policy);
        for r in verdict.reasons {
            reasons.push(r.format_display(ctx.options.show_endpoints));
        }
    }
    let (domain_hash, apex_hash, unique_subdomains, subdomain_bytes, window_queries) =
        if let Some(tracker) = ctx.stateful_tracker.as_deref_mut() {
            let obs = tracker.observe(&packet.dns, timestamp_ms);
            for r in obs.reasons {
                reasons.push(r.format_display());
            }
            (
                obs.domain_hash,
                obs.apex_hash,
                obs.unique_subdomains,
                obs.subdomain_bytes,
                obs.window_queries,
            )
        } else {
            let h = hash_labels_lowercase(&packet.dns.labels);
            (h, h, 0, 0, 0)
        };

    if !reasons.is_empty() {
        counts.anomalies += 1;
        let alert = AlertRecord {
            timestamp_ms,
            mode: "offline",
            domain_hash,
            apex_hash,
            domain: ctx.options.show_names.then(|| packet.dns.escaped_name()),
            source_ip: ctx.options.show_endpoints.then_some(packet.source_ip),
            destination_ip: ctx.options.show_endpoints.then_some(packet.destination_ip),
            reasons,
            unique_subdomains,
            subdomain_bytes,
            window_queries,
        };
        emit_alert(out, ctx, &alert)?;
    }
    Ok(())
}

fn display_frame(
    out: &mut impl Write,
    frame: &[u8],
    timestamp_ms: u64,
    ctx: &mut ReplayContext<'_>,
    counts: &mut Counts,
) -> io::Result<()> {
    if ctx.options.verify_checksums {
        match decode_frame_checked(DLT_EN10MB, frame) {
            Ok((packet, checksum)) => {
                handle_decoded_query(out, &packet, checksum, timestamp_ms, ctx, counts)?;
            }
            Err(error) => record_error(out, error, ctx.options.alert_format, counts)?,
        }
        return Ok(());
    }

    match decode_frame_extended(DLT_EN10MB, frame) {
        Ok(DecodedPacket::DnsQuery(packet)) => {
            handle_decoded_query(out, &packet, None, timestamp_ms, ctx, counts)?;
        }
        Ok(DecodedPacket::TransportFlow(flow)) => {
            counts.flows += 1;
            if ctx.options.alert_format == AlertFormat::Text && ctx.options.show_endpoints {
                writeln!(
                    out,
                    "endpoint {} -> {}",
                    std::net::SocketAddr::new(flow.source_ip, flow.source_port),
                    std::net::SocketAddr::new(flow.destination_ip, flow.destination_port)
                )?;
            }
            let mut reasons = Vec::new();
            if let Some(policy) = ctx.anomaly_policy {
                let verdict = inspect_endpoint_flow(&flow, policy);
                for r in verdict.reasons {
                    reasons.push(r.format_display(ctx.options.show_endpoints));
                }
            }
            if !reasons.is_empty() {
                counts.anomalies += 1;
                let sni_hash = flow
                    .server_name
                    .as_deref()
                    .map_or(0, |s| fnv1a_64_lowercase(s.as_bytes()));
                let alert = AlertRecord {
                    timestamp_ms,
                    mode: "offline",
                    domain_hash: sni_hash,
                    apex_hash: sni_hash,
                    domain: if ctx.options.show_names {
                        flow.server_name.clone()
                    } else {
                        None
                    },
                    source_ip: ctx.options.show_endpoints.then_some(flow.source_ip),
                    destination_ip: ctx.options.show_endpoints.then_some(flow.destination_ip),
                    reasons,
                    unique_subdomains: 0,
                    subdomain_bytes: 0,
                    window_queries: 0,
                };
                emit_alert(out, ctx, &alert)?;
            }
        }
        Ok(DecodedPacket::DnsResponse(pkt_resp)) => {
            counts.responses += 1;
            if ctx.options.alert_format == AlertFormat::Text {
                if ctx.options.show_names && !pkt_resp.response.labels.is_empty() {
                    writeln!(
                        out,
                        "response id={} rcode={} bytes={} name={}",
                        pkt_resp.response.id,
                        pkt_resp.response.rcode,
                        pkt_resp.response.response_bytes,
                        pkt_resp.response.escaped_name()
                    )?;
                }
                if ctx.options.show_endpoints {
                    writeln!(
                        out,
                        "endpoint {} -> {}",
                        std::net::SocketAddr::new(pkt_resp.source_ip, pkt_resp.source_port),
                        std::net::SocketAddr::new(
                            pkt_resp.destination_ip,
                            pkt_resp.destination_port
                        )
                    )?;
                }
            }
            let domain_hash = if pkt_resp.response.labels.is_empty() {
                0
            } else {
                hash_labels_lowercase(&pkt_resp.response.labels)
            };
            let event = DnsResponseEvent {
                client_ip: pkt_resp.destination_ip,
                resolver_ip: Some(pkt_resp.source_ip),
                rcode: pkt_resp.response.rcode,
                response_bytes: pkt_resp.response.response_bytes,
                domain_hash,
                timestamp_ms,
            };
            let mut reasons = Vec::new();
            let mut window_responses = 0u64;
            if let Some(tracker) = ctx.response_tracker.as_deref_mut() {
                let obs = tracker.observe_response(&event);
                window_responses = obs.window_responses;
                for r in obs.reasons {
                    reasons.push(r.format_display());
                }
            }
            if !reasons.is_empty() {
                counts.anomalies += 1;
                let alert = AlertRecord {
                    timestamp_ms,
                    mode: "offline",
                    domain_hash,
                    apex_hash: domain_hash,
                    domain: (ctx.options.show_names && !pkt_resp.response.labels.is_empty())
                        .then(|| pkt_resp.response.escaped_name()),
                    source_ip: ctx.options.show_endpoints.then_some(event.client_ip),
                    destination_ip: ctx.options.show_endpoints.then_some(pkt_resp.source_ip),
                    reasons,
                    unique_subdomains: 0,
                    subdomain_bytes: event.response_bytes as u64,
                    window_queries: window_responses,
                };
                emit_alert(out, ctx, &alert)?;
            }
        }
        Err(error) => record_error(out, error, ctx.options.alert_format, counts)?,
    }
    Ok(())
}

fn record_error(
    out: &mut impl Write,
    error: DecodeError,
    format: AlertFormat,
    counts: &mut Counts,
) -> io::Result<()> {
    match error {
        DecodeError::Unsupported(_) => counts.unsupported += 1,
        DecodeError::TruncatedCapture => counts.truncated += 1,
        _ => counts.malformed += 1,
    }
    if format == AlertFormat::Text {
        writeln!(out, "{error}")?;
    }
    Ok(())
}

// Called after the path preflight; the path can change before this open.
fn open_prechecked_fixture(path: &std::path::Path) -> Result<File, &'static str> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // NOFOLLOW rejects a final symlink swapped in after preflight; NONBLOCK
        // prevents a replacement FIFO from waiting for a writer before fstat.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path).map_err(|_| "fixtureを開けません")?;
    if !file
        .metadata()
        .map_err(|_| "fixtureの情報を確認できません")?
        .is_file()
    {
        return Err("開いたfixtureは通常ファイルではありません");
    }
    Ok(file)
}

fn replay(options: &Replay, out: &mut impl Write) -> Result<i32, &'static str> {
    #[cfg(unix)]
    let mut uds_sink = match &options.alert_uds {
        Some(path) => Some(UdsAlertSink::new(path.clone())?),
        None => None,
    };
    // Do not deliberately open directories, devices, symlinks, or FIFO inputs.
    let metadata =
        std::fs::symlink_metadata(&options.path).map_err(|_| "fixtureの情報を取得できません")?;
    if !metadata.is_file() {
        return Err("fixtureはsymlinkやdeviceではない通常ファイルを指定してください");
    }
    let file = open_prechecked_fixture(&options.path)?;
    let mut input = Vec::new();
    file.take(MAX_HEX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut input)
        .map_err(|_| "fixtureを読み込めません")?;
    if input.len() > MAX_HEX_FILE_BYTES {
        return Err("fixtureは最大1 MiBまでです");
    }
    let hex_bytes = if options.format == Format::Feed {
        Vec::new()
    } else {
        match decode_hex(&input) {
            Ok(bytes) => bytes,
            Err(_) => return Err("fixtureは最大1 MiBの偶数桁ASCII hexで指定してください"),
        }
    };
    let feed_events = if options.format == Format::Feed {
        parse_feed_bytes(&input)?
    } else {
        Vec::new()
    };
    let mut counts = Counts::default();
    let anomaly_policy = options.detect_anomalies.then(|| DnsAnomalyPolicy {
        allowed_resolvers: options.allowed_resolvers.clone(),
        detect_doh_dot: options.detect_doh_dot,
        allowed_doh_domains: options.allowed_doh_domains.clone(),
        ..Default::default()
    });
    let mut stateful_tracker = if options.stateful_anomalies {
        Some(StatefulDnsTracker::new(options.stateful_policy.clone())?)
    } else {
        None
    };
    let mut response_tracker = if options.stateful_anomalies || options.detect_anomalies {
        Some(StatefulResponseTracker::new(
            options.response_policy.clone(),
        )?)
    } else {
        None
    };
    let render_res = {
        let mut ctx = ReplayContext {
            options,
            anomaly_policy: anomaly_policy.as_ref(),
            stateful_tracker: stateful_tracker.as_mut(),
            response_tracker: response_tracker.as_mut(),
            #[cfg(unix)]
            uds_sink: uds_sink.as_mut(),
        };
        let mut render = || -> io::Result<()> {
            if ctx.options.alert_format == AlertFormat::Text {
                writeln!(
                    out,
                    "mode=offline checksum={} direction=unverified",
                    if ctx.options.verify_checksums {
                        "verification-enabled"
                    } else {
                        "unverified"
                    }
                )?;
            }
            match ctx.options.format {
                Format::Ethernet => display_frame(out, &hex_bytes, 0, &mut ctx, &mut counts)?,
                Format::Dns => match decode_query(&hex_bytes) {
                    Ok(query) => {
                        counts.queries += 1;
                        if ctx.options.alert_format == AlertFormat::Text {
                            display_query(out, &query, ctx.options.show_names)?;
                        }
                        let mut reasons = Vec::new();
                        if let Some(policy) = ctx.anomaly_policy {
                            let verdict = inspect_dns_query(&query, policy);
                            for r in verdict.reasons {
                                reasons.push(r.format_display(ctx.options.show_endpoints));
                            }
                        }
                        let (
                            domain_hash,
                            apex_hash,
                            unique_subdomains,
                            subdomain_bytes,
                            window_queries,
                        ) = if let Some(tracker) = ctx.stateful_tracker.as_deref_mut() {
                            let obs = tracker.observe(&query, 0);
                            for r in obs.reasons {
                                reasons.push(r.format_display());
                            }
                            (
                                obs.domain_hash,
                                obs.apex_hash,
                                obs.unique_subdomains,
                                obs.subdomain_bytes,
                                obs.window_queries,
                            )
                        } else {
                            let h = hash_labels_lowercase(&query.labels);
                            (h, h, 0, 0, 0)
                        };
                        if !reasons.is_empty() {
                            counts.anomalies += 1;
                            let alert = AlertRecord {
                                timestamp_ms: 0,
                                mode: "offline",
                                domain_hash,
                                apex_hash,
                                domain: ctx.options.show_names.then(|| query.escaped_name()),
                                source_ip: None,
                                destination_ip: None,
                                reasons,
                                unique_subdomains,
                                subdomain_bytes,
                                window_queries,
                            };
                            emit_alert(out, &mut ctx, &alert)?;
                        }
                    }
                    Err(error) => record_error(out, error, ctx.options.alert_format, &mut counts)?,
                },
                Format::BpfDarwin => match decode_darwin_records(&hex_bytes) {
                    Ok(records) => {
                        for record in records {
                            if record.truncated {
                                record_error(
                                    out,
                                    DecodeError::TruncatedCapture,
                                    ctx.options.alert_format,
                                    &mut counts,
                                )?;
                            } else {
                                let ts_ms = if record.seconds >= 0 && record.microseconds >= 0 {
                                    (record.seconds as u64)
                                        .saturating_mul(1_000)
                                        .saturating_add((record.microseconds as u64) / 1_000)
                                } else {
                                    0
                                };
                                display_frame(out, record.frame, ts_ms, &mut ctx, &mut counts)?;
                            }
                        }
                    }
                    Err(error) => record_error(out, error, ctx.options.alert_format, &mut counts)?,
                },
                Format::Feed => {
                    for event in &feed_events {
                        match event {
                            FeedEvent::Query {
                                timestamp_ms,
                                packet,
                            } => {
                                counts.queries += 1;
                                if ctx.options.alert_format == AlertFormat::Text {
                                    display_query(out, &packet.dns, ctx.options.show_names)?;
                                    if ctx.options.show_endpoints {
                                        writeln!(
                                            out,
                                            "endpoint {} -> {}",
                                            std::net::SocketAddr::new(
                                                packet.source_ip,
                                                packet.source_port
                                            ),
                                            std::net::SocketAddr::new(
                                                packet.destination_ip,
                                                packet.destination_port
                                            )
                                        )?;
                                    }
                                }
                                let mut reasons = Vec::new();
                                if let Some(policy) = ctx.anomaly_policy {
                                    let verdict = inspect_packet_query(packet, policy);
                                    for r in verdict.reasons {
                                        reasons.push(r.format_display(ctx.options.show_endpoints));
                                    }
                                }
                                let (
                                    domain_hash,
                                    apex_hash,
                                    unique_subdomains,
                                    subdomain_bytes,
                                    window_queries,
                                ) = if let Some(tracker) = ctx.stateful_tracker.as_deref_mut() {
                                    let obs = tracker.observe(&packet.dns, *timestamp_ms);
                                    for r in obs.reasons {
                                        reasons.push(r.format_display());
                                    }
                                    (
                                        obs.domain_hash,
                                        obs.apex_hash,
                                        obs.unique_subdomains,
                                        obs.subdomain_bytes,
                                        obs.window_queries,
                                    )
                                } else {
                                    let h = hash_labels_lowercase(&packet.dns.labels);
                                    (h, h, 0, 0, 0)
                                };
                                if !reasons.is_empty() {
                                    counts.anomalies += 1;
                                    let alert = AlertRecord {
                                        timestamp_ms: *timestamp_ms,
                                        mode: "offline",
                                        domain_hash,
                                        apex_hash,
                                        domain: ctx
                                            .options
                                            .show_names
                                            .then(|| packet.dns.escaped_name()),
                                        source_ip: ctx
                                            .options
                                            .show_endpoints
                                            .then_some(packet.source_ip),
                                        destination_ip: ctx
                                            .options
                                            .show_endpoints
                                            .then_some(packet.destination_ip),
                                        reasons,
                                        unique_subdomains,
                                        subdomain_bytes,
                                        window_queries,
                                    };
                                    emit_alert(out, &mut ctx, &alert)?;
                                }
                            }
                            FeedEvent::Flow { timestamp_ms, flow } => {
                                counts.flows += 1;
                                let mut reasons = Vec::new();
                                if let Some(policy) = ctx.anomaly_policy {
                                    let verdict = inspect_endpoint_flow(flow, policy);
                                    for r in verdict.reasons {
                                        reasons.push(r.format_display(ctx.options.show_endpoints));
                                    }
                                }
                                if !reasons.is_empty() {
                                    counts.anomalies += 1;
                                    let sni_hash = flow
                                        .server_name
                                        .as_deref()
                                        .map_or(0, |s| fnv1a_64_lowercase(s.as_bytes()));
                                    let alert = AlertRecord {
                                        timestamp_ms: *timestamp_ms,
                                        mode: "offline",
                                        domain_hash: sni_hash,
                                        apex_hash: sni_hash,
                                        domain: if ctx.options.show_names {
                                            flow.server_name.clone()
                                        } else {
                                            None
                                        },
                                        source_ip: ctx
                                            .options
                                            .show_endpoints
                                            .then_some(flow.source_ip),
                                        destination_ip: ctx
                                            .options
                                            .show_endpoints
                                            .then_some(flow.destination_ip),
                                        reasons,
                                        unique_subdomains: 0,
                                        subdomain_bytes: 0,
                                        window_queries: 0,
                                    };
                                    emit_alert(out, &mut ctx, &alert)?;
                                }
                            }
                            FeedEvent::Response { event, name } => {
                                counts.responses += 1;
                                let mut reasons = Vec::new();
                                let mut window_responses = 0u64;
                                if let Some(tracker) = ctx.response_tracker.as_deref_mut() {
                                    let obs = tracker.observe_response(event);
                                    window_responses = obs.window_responses;
                                    for r in obs.reasons {
                                        reasons.push(r.format_display());
                                    }
                                }
                                if !reasons.is_empty() {
                                    counts.anomalies += 1;
                                    let alert = AlertRecord {
                                        timestamp_ms: event.timestamp_ms,
                                        mode: "offline",
                                        domain_hash: event.domain_hash,
                                        apex_hash: event.domain_hash,
                                        domain: if ctx.options.show_names {
                                            name.clone()
                                        } else {
                                            None
                                        },
                                        source_ip: ctx
                                            .options
                                            .show_endpoints
                                            .then_some(event.client_ip),
                                        destination_ip: if ctx.options.show_endpoints {
                                            event.resolver_ip
                                        } else {
                                            None
                                        },
                                        reasons,
                                        unique_subdomains: 0,
                                        subdomain_bytes: event.response_bytes as u64,
                                        window_queries: window_responses,
                                    };
                                    emit_alert(out, &mut ctx, &alert)?;
                                }
                            }
                        }
                    }
                }
            }
            Ok(())
        };
        render()
    };
    #[cfg(unix)]
    let uds_stats = uds_sink.map(UdsAlertSink::finish);
    #[cfg(not(unix))]
    let uds_stats: Option<(u64, u64)> = None;

    let tracked_domains = stateful_tracker
        .as_ref()
        .map_or(0, StatefulDnsTracker::tracked_domains);
    let domain_evictions = stateful_tracker
        .as_ref()
        .map_or(0, StatefulDnsTracker::eviction_count);
    let tracked_sources = response_tracker
        .as_ref()
        .map_or(0, StatefulResponseTracker::tracked_sources);
    let source_evictions = response_tracker
        .as_ref()
        .map_or(0, StatefulResponseTracker::eviction_count);

    let summary_res = render_res.and_then(|()| {
        if options.alert_format == AlertFormat::Text {
            if options.format == Format::Feed {
                if let Some((uds_sent, uds_dropped)) = uds_stats {
                    writeln!(
                        out,
                        "queries={} flows={} responses={} anomalies={} tracked_domains={} tracked_sources={} domain_evictions={} source_evictions={} uds_sent={} uds_dropped={}",
                        counts.queries,
                        counts.flows,
                        counts.responses,
                        counts.anomalies,
                        tracked_domains,
                        tracked_sources,
                        domain_evictions,
                        source_evictions,
                        uds_sent,
                        uds_dropped
                    )?;
                } else {
                    writeln!(
                        out,
                        "queries={} flows={} responses={} anomalies={} tracked_domains={} tracked_sources={} domain_evictions={} source_evictions={}",
                        counts.queries,
                        counts.flows,
                        counts.responses,
                        counts.anomalies,
                        tracked_domains,
                        tracked_sources,
                        domain_evictions,
                        source_evictions
                    )?;
                }
            } else if counts.flows > 0 || counts.responses > 0 {
                if let Some((uds_sent, uds_dropped)) = uds_stats
                    && options.detect_anomalies
                {
                    writeln!(
                        out,
                        "queries={} flows={} responses={} anomalies={} uds_sent={} uds_dropped={} unsupported={} malformed={} truncated={}",
                        counts.queries,
                        counts.flows,
                        counts.responses,
                        counts.anomalies,
                        uds_sent,
                        uds_dropped,
                        counts.unsupported,
                        counts.malformed,
                        counts.truncated
                    )?;
                } else if options.detect_anomalies {
                    writeln!(
                        out,
                        "queries={} flows={} responses={} anomalies={} unsupported={} malformed={} truncated={}",
                        counts.queries,
                        counts.flows,
                        counts.responses,
                        counts.anomalies,
                        counts.unsupported,
                        counts.malformed,
                        counts.truncated
                    )?;
                } else {
                    writeln!(
                        out,
                        "queries={} flows={} responses={} unsupported={} malformed={} truncated={}",
                        counts.queries,
                        counts.flows,
                        counts.responses,
                        counts.unsupported,
                        counts.malformed,
                        counts.truncated
                    )?;
                }
            } else if let Some((uds_sent, uds_dropped)) = uds_stats
                && options.detect_anomalies
            {
                writeln!(
                    out,
                    "queries={} anomalies={} uds_sent={} uds_dropped={} unsupported={} malformed={} truncated={}",
                    counts.queries,
                    counts.anomalies,
                    uds_sent,
                    uds_dropped,
                    counts.unsupported,
                    counts.malformed,
                    counts.truncated
                )?;
            } else if options.detect_anomalies {
                writeln!(
                    out,
                    "queries={} anomalies={} unsupported={} malformed={} truncated={}",
                    counts.queries,
                    counts.anomalies,
                    counts.unsupported,
                    counts.malformed,
                    counts.truncated
                )?;
            } else {
                writeln!(
                    out,
                    "queries={} unsupported={} malformed={} truncated={}",
                    counts.queries, counts.unsupported, counts.malformed, counts.truncated
                )?;
            }
        }
        Ok(())
    });
    if let Err(error) = summary_res {
        return if error.kind() == io::ErrorKind::BrokenPipe {
            Ok(0)
        } else {
            Err("標準出力への表示に失敗しました")
        };
    }
    Ok(if counts.malformed > 0 || counts.truncated > 0 {
        2
    } else {
        0
    })
}

fn main() {
    let code = match parse_args(std::env::args_os().skip(1).collect()) {
        Err(error) => {
            eprintln!("{error}");
            2
        }
        Ok(Command::Help) => {
            let _ = writeln!(io::stdout().lock(), "{HELP}");
            0
        }
        Ok(Command::Version) => {
            let _ = writeln!(io::stdout().lock(), "{VERSION}");
            0
        }
        Ok(Command::Capture(options)) => {
            let detect_anomalies = options.detect_anomalies;
            let alert_format = options.alert_format;
            let has_uds = options.alert_uds.is_some();
            let mut out = io::stdout().lock();
            match veil_blackhole::bpf::capture(options, &mut out) {
                Ok(counts) => {
                    let result = if alert_format == AlertFormat::Ndjson {
                        Ok(())
                    } else if detect_anomalies && has_uds {
                        writeln!(
                            out,
                            "queries={} anomalies={} uds_sent={} uds_dropped={} unsupported={} malformed={} truncated={} display_dropped={} kernel_received={} kernel_dropped={} interrupted={}",
                            counts.queries,
                            counts.anomalies,
                            counts.uds_alerts_sent,
                            counts.uds_alerts_dropped,
                            counts.unsupported,
                            counts.malformed,
                            counts.truncated,
                            counts.display_dropped,
                            counts.kernel_received,
                            counts.kernel_dropped,
                            counts.interrupted
                        )
                    } else if detect_anomalies {
                        writeln!(
                            out,
                            "queries={} anomalies={} unsupported={} malformed={} truncated={} display_dropped={} kernel_received={} kernel_dropped={} interrupted={}",
                            counts.queries,
                            counts.anomalies,
                            counts.unsupported,
                            counts.malformed,
                            counts.truncated,
                            counts.display_dropped,
                            counts.kernel_received,
                            counts.kernel_dropped,
                            counts.interrupted
                        )
                    } else {
                        writeln!(
                            out,
                            "queries={} unsupported={} malformed={} truncated={} display_dropped={} kernel_received={} kernel_dropped={} interrupted={}",
                            counts.queries,
                            counts.unsupported,
                            counts.malformed,
                            counts.truncated,
                            counts.display_dropped,
                            counts.kernel_received,
                            counts.kernel_dropped,
                            counts.interrupted
                        )
                    };
                    if result.is_err() {
                        3
                    } else if counts.interrupted {
                        130
                    } else {
                        0
                    }
                }
                Err(error) => {
                    eprintln!("{error}");
                    3
                }
            }
        }
        Ok(Command::Replay(options)) => {
            let mut out = io::stdout().lock();
            match replay(&options, &mut out) {
                Ok(code) => code,
                Err(error) => {
                    eprintln!("{error}");
                    2
                }
            }
        }
    };
    std::process::exit(code);
}

#[cfg(all(test, unix))]
mod fixture_open_tests {
    use super::open_prechecked_fixture;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn directory() -> std::path::PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "blackhole-open-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn fifo_replacement_after_preflight_is_rejected_without_a_writer() {
        let dir = directory();
        let path = dir.join("fixture");
        fs::write(&path, b"12 34").unwrap();
        assert!(fs::symlink_metadata(&path).unwrap().is_file());
        fs::rename(&path, dir.join("original")).unwrap();
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        assert!(open_prechecked_fixture(&path).is_err());
    }

    #[test]
    fn regular_fixture_remains_readable() {
        use std::io::Read;
        let dir = directory();
        let path = dir.join("fixture");
        fs::write(&path, b"12 34").unwrap();
        let mut input = String::new();
        open_prechecked_fixture(&path)
            .unwrap()
            .read_to_string(&mut input)
            .unwrap();
        assert_eq!(input, "12 34");
    }

    #[test]
    fn symlink_replacement_after_preflight_is_rejected() {
        let dir = directory();
        let path = dir.join("fixture");
        fs::write(&path, b"12 34").unwrap();
        assert!(fs::symlink_metadata(&path).unwrap().is_file());
        fs::rename(&path, dir.join("original")).unwrap();
        symlink(dir.join("original"), &path).unwrap();
        assert!(open_prechecked_fixture(&path).is_err());
    }
}
