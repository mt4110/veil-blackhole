//! Structured NDJSON anomaly alerts (privacy-redacted by default) and owner-verified local
//! Unix Domain Socket (`AF_UNIX`) alert forwarding (`Lv 42`, zero extra crate dependencies).

use std::fmt::Write as _;
use std::io::{self, ErrorKind, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlertFormat {
    Text,
    Ndjson,
}

#[derive(Clone, Debug)]
pub struct AlertRecord {
    pub timestamp_ms: u64,
    pub mode: &'static str,
    pub domain_hash: u64,
    pub apex_hash: u64,
    pub domain: Option<String>,
    pub source_ip: Option<IpAddr>,
    pub destination_ip: Option<IpAddr>,
    pub reasons: Vec<String>,
    pub unique_subdomains: usize,
    pub subdomain_bytes: u64,
    pub window_queries: u64,
}

fn push_json_escaped(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

impl AlertRecord {
    /// Serialize as a single-line RFC 8259 JSON object (`veil-blackhole.alert.v1`).
    pub fn to_ndjson_line(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str("{\"schema_version\":\"veil-blackhole.alert.v1\",\"timestamp_ms\":");
        let _ = write!(out, "{}", self.timestamp_ms);
        out.push_str(",\"mode\":");
        push_json_escaped(&mut out, self.mode);
        let _ = write!(
            out,
            ",\"domain_hash\":\"{:016x}\",\"apex_hash\":\"{:016x}\"",
            self.domain_hash, self.apex_hash
        );
        out.push_str(",\"domain\":");
        match &self.domain {
            Some(d) => push_json_escaped(&mut out, d),
            None => out.push_str("\"[redacted]\""),
        }
        out.push_str(",\"source_ip\":");
        match self.source_ip {
            Some(ip) => push_json_escaped(&mut out, &ip.to_string()),
            None => out.push_str("\"[redacted]\""),
        }
        out.push_str(",\"destination_ip\":");
        match self.destination_ip {
            Some(ip) => push_json_escaped(&mut out, &ip.to_string()),
            None => out.push_str("\"[redacted]\""),
        }
        out.push_str(",\"reasons\":[");
        for (idx, reason) in self.reasons.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_json_escaped(&mut out, reason);
        }
        let _ = write!(
            out,
            "],\"stateful\":{{\"unique_subdomains\":{},\"subdomain_bytes\":{},\"window_queries\":{}}}}}",
            self.unique_subdomains, self.subdomain_bytes, self.window_queries
        );
        out
    }
}

#[cfg(unix)]
mod uds {
    use super::*;
    use std::fs;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::FileTypeExt;
    use std::os::unix::net::UnixStream;
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc,
    };
    use std::thread;

    const DEFAULT_SEND_TIMEOUT: Duration = Duration::from_millis(250);
    const ASYNC_QUEUE_CAPACITY: usize = 64;

    #[allow(unsafe_code)]
    fn verify_peer_same_euid(stream: &UnixStream) -> io::Result<()> {
        let my_uid = unsafe { libc::geteuid() };
        #[cfg(target_os = "macos")]
        {
            let mut peer_uid: libc::uid_t = 0;
            let mut peer_gid: libc::gid_t = 0;
            let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut peer_uid, &mut peer_gid) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            if peer_uid != my_uid {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "alert UDS peer UID does not match current user",
                ));
            }
            Ok(())
        }
        #[cfg(target_os = "linux")]
        {
            let mut cred = libc::ucred {
                pid: 0,
                uid: 0,
                gid: 0,
            };
            let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
                    &mut len,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            if cred.uid != my_uid {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "alert UDS peer UID does not match current user",
                ));
            }
            Ok(())
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = (stream, my_uid);
            Err(io::Error::new(
                ErrorKind::Unsupported,
                "peer UID verification unsupported on this Unix target",
            ))
        }
    }

    /// Validates that `path` is a non-symlink Unix domain socket and that its immediate parent
    /// directory is not a symlink (R1-18).
    pub fn validate_uds_path(path: &Path) -> Result<(), &'static str> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let pmeta = fs::symlink_metadata(parent)
                .map_err(|_| "alert-udsの親ディレクトリ情報を取得できません")?;
            if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
                return Err(
                    "alert-udsの親ディレクトリはsymlinkではない実ディレクトリを指定してください",
                );
            }
        }
        let meta = fs::symlink_metadata(path).map_err(|_| "alert-udsの情報を取得できません")?;
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            return Err("alert-udsはsymlinkではないUnixドメインソケットを指定してください");
        }
        Ok(())
    }

    fn try_send_line(path: &Path, timeout: Duration, data: &[u8]) -> io::Result<()> {
        validate_uds_path(path).map_err(|msg| io::Error::new(ErrorKind::InvalidInput, msg))?;
        let deadline = Instant::now() + timeout;
        let mut stream = UnixStream::connect(path)?;
        verify_peer_same_euid(&stream)?;
        stream.set_nonblocking(true)?;

        let mut written = 0usize;
        while written < data.len() {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    ErrorKind::TimedOut,
                    "alert UDS write deadline exceeded",
                ));
            }
            match stream.write(&data[written..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        ErrorKind::WriteZero,
                        "alert UDS peer closed early",
                    ));
                }
                Ok(n) => written += n,
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err(io::Error::new(
                            ErrorKind::TimedOut,
                            "alert UDS write deadline exceeded",
                        ));
                    }
                    thread::sleep(rem.min(Duration::from_millis(2)));
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    /// Bounded background-thread UDS alert forwarder so slow/stalled sinks never block
    /// the live BPF display loop (R1-18).
    pub struct UdsAlertSink {
        tx: Option<mpsc::SyncSender<String>>,
        worker: Option<thread::JoinHandle<()>>,
        sent: Arc<AtomicU64>,
        dropped: Arc<AtomicU64>,
    }

    impl UdsAlertSink {
        pub fn new(path: PathBuf) -> Result<Self, &'static str> {
            validate_uds_path(&path)?;
            let (tx, rx) = mpsc::sync_channel::<String>(ASYNC_QUEUE_CAPACITY);
            let sent = Arc::new(AtomicU64::new(0));
            let dropped = Arc::new(AtomicU64::new(0));
            let sent_w = Arc::clone(&sent);
            let dropped_w = Arc::clone(&dropped);
            let worker = thread::Builder::new()
                .name("veil-bh-uds".into())
                .spawn(move || {
                    while let Ok(line) = rx.recv() {
                        match try_send_line(&path, DEFAULT_SEND_TIMEOUT, line.as_bytes()) {
                            Ok(()) => {
                                sent_w.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(_) => {
                                dropped_w.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                })
                .map_err(|_| "alert-uds送信スレッドを起動できません")?;
            Ok(Self {
                tx: Some(tx),
                worker: Some(worker),
                sent,
                dropped,
            })
        }

        /// Enqueue an NDJSON alert without blocking the caller; drops immediately if full.
        pub fn send_alert(&mut self, record: &AlertRecord) -> bool {
            let line = format!("{}\n", record.to_ndjson_line());
            let Some(tx) = &self.tx else {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return false;
            };
            match tx.try_send(line) {
                Ok(()) => true,
                Err(_) => {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                    false
                }
            }
        }

        /// Flush queued alerts by closing the channel and joining the worker, returning `(sent, dropped)`.
        pub fn finish(mut self) -> (u64, u64) {
            self.tx.take();
            if let Some(handle) = self.worker.take() {
                let _ = handle.join();
            }
            (
                self.sent.load(Ordering::Relaxed),
                self.dropped.load(Ordering::Relaxed),
            )
        }
    }

    impl Drop for UdsAlertSink {
        fn drop(&mut self) {
            self.tx.take();
            if let Some(handle) = self.worker.take() {
                let _ = handle.join();
            }
        }
    }
}

#[cfg(unix)]
pub use uds::{UdsAlertSink, validate_uds_path};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ndjson_redacts_domain_and_ips_by_default_and_escapes_json() {
        let rec = AlertRecord {
            timestamp_ms: 1_700_000_000_000,
            mode: "offline",
            domain_hash: 0x0123_4567_89ab_cdef,
            apex_hash: 0xfedc_ba98_7654_3210,
            domain: None,
            source_ip: None,
            destination_ip: None,
            reasons: vec!["StatefulUniqueSubdomainBurst(\"quoted\"\\x)".to_owned()],
            unique_subdomains: 25,
            subdomain_bytes: 600,
            window_queries: 40,
        };
        let line = rec.to_ndjson_line();
        assert!(line.contains("\"schema_version\":\"veil-blackhole.alert.v1\""));
        assert!(line.contains("\"domain\":\"[redacted]\""));
        assert!(line.contains("\"source_ip\":\"[redacted]\""));
        assert!(line.contains("\"destination_ip\":\"[redacted]\""));
        assert!(line.contains("\\\"quoted\\\"\\\\x"));
        assert!(!line.contains('\n'));
    }

    #[cfg(unix)]
    #[test]
    fn uds_sink_delivers_verified_ndjson_and_rejects_symlinks() {
        use std::io::Read;
        use std::os::unix::fs::symlink;
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::{AtomicUsize, Ordering};

        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "bh-uds-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("alerts.sock");
        let link_path = dir.join("alerts-link.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        symlink(&sock_path, &link_path).unwrap();

        assert!(UdsAlertSink::new(link_path.clone()).is_err());

        let reader = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = String::new();
            conn.read_to_string(&mut buf).unwrap();
            buf
        });

        let mut sink = UdsAlertSink::new(sock_path.clone()).unwrap();
        let rec = AlertRecord {
            timestamp_ms: 42_000,
            mode: "offline",
            domain_hash: 0xdead_beef,
            apex_hash: 0xcafe_babe,
            domain: None,
            source_ip: None,
            destination_ip: None,
            reasons: vec!["UniqueSubdomainBurst { unique_count: 24, max: 24 }".to_owned()],
            unique_subdomains: 24,
            subdomain_bytes: 288,
            window_queries: 24,
        };
        assert!(sink.send_alert(&rec));
        let (sent, dropped) = sink.finish();
        assert_eq!(sent, 1);
        assert_eq!(dropped, 0);

        let received = reader.join().unwrap();
        assert!(received.contains("\"schema_version\":\"veil-blackhole.alert.v1\""));
        assert!(received.contains("\"domain\":\"[redacted]\""));

        let _ = std::fs::remove_file(&link_path);
        let _ = std::fs::remove_file(&sock_path);
        let _ = std::fs::remove_dir(&dir);
    }
}
