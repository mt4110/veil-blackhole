//! Pure-Rust parser for structured line-oriented DNS/DoH/DoT/response observation feeds.
//!
//! Designed for deterministic offline replay and benchmark verification without external parser
//! dependencies. Each non-empty, non-comment (`#`) line consists of whitespace-separated
//! `key=value` fields:
//!
//! - `kind=query ts_ms=1000 src=192.0.2.10 dst=198.51.100.53 dport=53 name=api.github.com [qtype=1] [sport=53000]`
//! - `kind=flow ts_ms=1100 src=192.0.2.10 dst=1.1.1.1 dport=853 proto=tcp [sport=54000] [sni=cloudflare-dns.com]`
//! - `kind=response ts_ms=1200 client=192.0.2.10 [resolver=198.51.100.53] rcode=3 bytes=96 [name=x.example.test]`

use crate::anomaly::{EndpointFlow, TransportProtocol};
use crate::decode::PacketQuery;
use crate::dns::DnsQuery;
use crate::stateful::{DnsResponseEvent, fnv1a_64_lowercase};
use std::net::IpAddr;

pub const MAX_FEED_LINES: usize = 100_000;
pub const MAX_FEED_LINE_BYTES: usize = 2048;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FeedEvent {
    Query {
        timestamp_ms: u64,
        packet: PacketQuery,
    },
    Flow {
        timestamp_ms: u64,
        flow: EndpointFlow,
    },
    Response {
        event: DnsResponseEvent,
        name: Option<String>,
    },
}

fn domain_to_labels(name: &str) -> Result<Vec<Vec<u8>>, &'static str> {
    if name.is_empty() || name.len() > 255 {
        return Err("feed domain名が不正です");
    }
    let mut labels = Vec::new();
    for part in name.trim_end_matches('.').split('.') {
        if part.is_empty() || part.len() > 63 {
            return Err("feed domainラベル長が不正です");
        }
        if !part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err("feed domainに許可されない文字が含まれています");
        }
        labels.push(part.as_bytes().to_vec());
    }
    if labels.is_empty() {
        return Err("feed domainが空です");
    }
    Ok(labels)
}

/// Parse a single observation feed line. Returns `Ok(None)` for blank or `#` comment lines.
pub fn parse_feed_line(line: &str) -> Result<Option<FeedEvent>, &'static str> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(None);
    }
    if trimmed.len() > MAX_FEED_LINE_BYTES {
        return Err("feed行が最大長を超えています");
    }

    let mut kind: Option<&str> = None;
    let mut ts_ms: Option<u64> = None;
    let mut src: Option<IpAddr> = None;
    let mut dst: Option<IpAddr> = None;
    let mut client: Option<IpAddr> = None;
    let mut resolver: Option<IpAddr> = None;
    let mut sport: Option<u16> = None;
    let mut dport: Option<u16> = None;
    let mut proto: Option<TransportProtocol> = None;
    let mut name: Option<&str> = None;
    let mut sni: Option<&str> = None;
    let mut qtype: Option<u16> = None;
    let mut rcode: Option<u16> = None;
    let mut bytes: Option<usize> = None;

    for token in trimmed.split_whitespace() {
        let Some((k, v)) = token.split_once('=') else {
            return Err("feedトークンはkey=value形式で指定してください");
        };
        if v.is_empty() {
            return Err("feed値が空です");
        }
        match k {
            "kind" if kind.is_none() => kind = Some(v),
            "ts_ms" if ts_ms.is_none() => {
                ts_ms = Some(v.parse::<u64>().map_err(|_| "ts_msが不正です")?);
            }
            "src" if src.is_none() => {
                src = Some(v.parse::<IpAddr>().map_err(|_| "src IPが不正です")?);
            }
            "dst" if dst.is_none() => {
                dst = Some(v.parse::<IpAddr>().map_err(|_| "dst IPが不正です")?);
            }
            "client" if client.is_none() => {
                client = Some(v.parse::<IpAddr>().map_err(|_| "client IPが不正です")?);
            }
            "resolver" if resolver.is_none() => {
                resolver = Some(v.parse::<IpAddr>().map_err(|_| "resolver IPが不正です")?);
            }
            "sport" if sport.is_none() => {
                sport = Some(v.parse::<u16>().map_err(|_| "sportが不正です")?);
            }
            "dport" if dport.is_none() => {
                dport = Some(v.parse::<u16>().map_err(|_| "dportが不正です")?);
            }
            "proto" if proto.is_none() => {
                proto = Some(match v {
                    "tcp" | "TCP" => TransportProtocol::Tcp,
                    "udp" | "UDP" => TransportProtocol::Udp,
                    _ => return Err("protoはtcpまたはudpを指定してください"),
                });
            }
            "name" if name.is_none() => name = Some(v),
            "sni" if sni.is_none() => sni = Some(v),
            "qtype" if qtype.is_none() => {
                qtype = Some(v.parse::<u16>().map_err(|_| "qtypeが不正です")?);
            }
            "rcode" if rcode.is_none() => {
                rcode = Some(v.parse::<u16>().map_err(|_| "rcodeが不正です")?);
            }
            "bytes" if bytes.is_none() => {
                bytes = Some(v.parse::<usize>().map_err(|_| "bytesが不正です")?);
            }
            _ => return Err("未知または重複したfeedキーです"),
        }
    }

    let timestamp_ms = ts_ms.unwrap_or(0);
    match kind {
        Some("query") => {
            if client.is_some()
                || resolver.is_some()
                || proto.is_some()
                || sni.is_some()
                || rcode.is_some()
                || bytes.is_some()
            {
                return Err("queryイベントに不要なキーが含まれています");
            }
            let source_ip = src.ok_or("queryイベントにはsrcが必要です")?;
            let destination_ip = dst.ok_or("queryイベントにはdstが必要です")?;
            let destination_port = dport.unwrap_or(53);
            if destination_port == 0 {
                return Err("dportは1以上で指定してください");
            }
            let domain = name.ok_or("queryイベントにはnameが必要です")?;
            let labels = domain_to_labels(domain)?;
            Ok(Some(FeedEvent::Query {
                timestamp_ms,
                packet: PacketQuery {
                    source_mac: [0; 6],
                    destination_mac: [0; 6],
                    source_ip,
                    destination_ip,
                    source_port: sport.unwrap_or(53000),
                    destination_port,
                    dns: DnsQuery {
                        id: 1,
                        flags: 0x0100,
                        labels,
                        query_type: qtype.unwrap_or(1),
                        query_class: 1,
                    },
                },
            }))
        }
        Some("flow") => {
            if client.is_some()
                || resolver.is_some()
                || name.is_some()
                || qtype.is_some()
                || rcode.is_some()
                || bytes.is_some()
            {
                return Err("flowイベントに不要なキーが含まれています");
            }
            let source_ip = src.ok_or("flowイベントにはsrcが必要です")?;
            let destination_ip = dst.ok_or("flowイベントにはdstが必要です")?;
            let destination_port = dport.ok_or("flowイベントにはdportが必要です")?;
            if destination_port == 0 {
                return Err("dportは1以上で指定してください");
            }
            let protocol = proto.unwrap_or(TransportProtocol::Tcp);
            let server_name = if let Some(s) = sni {
                let _ = domain_to_labels(s)?;
                Some(s.to_owned())
            } else {
                None
            };
            Ok(Some(FeedEvent::Flow {
                timestamp_ms,
                flow: EndpointFlow {
                    source_ip,
                    destination_ip,
                    source_port: sport.unwrap_or(54000),
                    destination_port,
                    protocol,
                    server_name,
                },
            }))
        }
        Some("response") => {
            if src.is_some()
                || dst.is_some()
                || sport.is_some()
                || dport.is_some()
                || proto.is_some()
                || sni.is_some()
                || qtype.is_some()
            {
                return Err("responseイベントに不要なキーが含まれています");
            }
            let client_ip = client.ok_or("responseイベントにはclientが必要です")?;
            let rcode = rcode.ok_or("responseイベントにはrcodeが必要です")?;
            let response_bytes = bytes.ok_or("responseイベントにはbytesが必要です")?;
            if response_bytes == 0 || response_bytes > 65535 {
                return Err("response bytesは1〜65535で指定してください");
            }
            let (domain_hash, validated_name) = if let Some(n) = name {
                let _ = domain_to_labels(n)?;
                (
                    fnv1a_64_lowercase(n.trim_end_matches('.').as_bytes()),
                    Some(n.to_owned()),
                )
            } else {
                (0, None)
            };
            Ok(Some(FeedEvent::Response {
                event: DnsResponseEvent {
                    client_ip,
                    resolver_ip: resolver,
                    rcode,
                    response_bytes,
                    domain_hash,
                    timestamp_ms,
                },
                name: validated_name,
            }))
        }
        _ => Err("kindはquery、flow、responseから指定してください"),
    }
}

/// Parse an entire UTF-8 observation feed into bounded `FeedEvent` records.
pub fn parse_feed_bytes(input: &[u8]) -> Result<Vec<FeedEvent>, &'static str> {
    let text = std::str::from_utf8(input).map_err(|_| "feedはUTF-8テキストで指定してください")?;
    let mut events = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if idx >= MAX_FEED_LINES {
            return Err("feed行数が上限を超えています");
        }
        if let Some(ev) = parse_feed_line(line)? {
            events.push(ev);
        }
    }
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_query_flow_and_response_lines_and_rejects_malformed() {
        let sample = "\
# mixed observation feed
kind=query ts_ms=1000 src=192.0.2.10 dst=198.51.100.53 dport=53 name=api.github.com qtype=1
kind=flow ts_ms=1100 src=192.0.2.10 dst=1.1.1.1 dport=853 proto=tcp sni=cloudflare-dns.com
kind=response ts_ms=1200 client=192.0.2.10 resolver=198.51.100.53 rcode=3 bytes=96 name=missing.example.test
";
        let events = parse_feed_bytes(sample.as_bytes()).unwrap();
        assert_eq!(events.len(), 3);
        assert!(matches!(
            events[0],
            FeedEvent::Query {
                timestamp_ms: 1000,
                ..
            }
        ));
        assert!(matches!(
            events[1],
            FeedEvent::Flow {
                timestamp_ms: 1100,
                ..
            }
        ));
        assert!(matches!(events[2], FeedEvent::Response { .. }));

        for bad in [
            "kind=unknown ts_ms=1",
            "kind=query src=192.0.2.10 dst=1.1.1.1",
            "kind=flow src=192.0.2.10 dst=1.1.1.1 dport=0 proto=tcp",
            "kind=response client=192.0.2.10 rcode=3 bytes=0",
            "kind=response client=192.0.2.10 rcode=3 bytes=70000",
            "not-a-kv",
        ] {
            assert!(parse_feed_line(bad).is_err(), "expected error on {bad}");
        }
    }
}
