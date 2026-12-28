//! One bounded live check, launched by the user in their authenticated terminal.
//!
//! No sudoers edits, build as root, public resolver selection, QNAME/IP output,
//! packet files, or raw injection. Sends one normal IPv6 UDP DNS question to an
//! already configured resolver after the analyzer reports successful startup.

use std::fs;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const INTERFACE: &str = "en0";
const STARTUP_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_STARTUP_BYTES: usize = 64 * 1024;

#[derive(Debug)]
enum SmokeError {
    Runtime(String),
    OsOrTimeout,
}

impl SmokeError {
    fn runtime(msg: impl Into<String>) -> Self {
        Self::Runtime(msg.into())
    }
}

enum ReadChunk {
    Data(Vec<u8>),
    Eof,
    Timeout,
    Error,
}

trait CaptureHandle {
    fn pid(&self) -> u32;
    fn try_wait(&mut self) -> Result<Option<i32>, SmokeError>;
    fn read_chunk(&mut self, timeout: Duration) -> ReadChunk;
    fn wait_and_drain(&mut self, timeout: Duration) -> Result<(Vec<u8>, i32), SmokeError>;
    fn wait_exit(&mut self, timeout: Duration) -> Result<(), SmokeError>;
}

struct PipeCaptureHandle {
    child: Child,
    rx: Option<Receiver<io::Result<Vec<u8>>>>,
    reader_thread: Option<JoinHandle<()>>,
    eof: bool,
}

impl PipeCaptureHandle {
    fn spawn(program: &str, args: &[String]) -> Result<Self, SmokeError> {
        let (mut pipe_reader, pipe_writer) = io::pipe().map_err(|_| SmokeError::OsOrTimeout)?;
        let pipe_writer_err = pipe_writer
            .try_clone()
            .map_err(|_| SmokeError::OsOrTimeout)?;

        let child = Command::new(program)
            .args(args)
            .stdout(Stdio::from(pipe_writer))
            .stderr(Stdio::from(pipe_writer_err))
            .spawn()
            .map_err(|_| SmokeError::OsOrTimeout)?;

        let (tx, rx) = mpsc::sync_channel::<io::Result<Vec<u8>>>(16);
        let reader_thread = thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match pipe_reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx.send(Ok(buf[..n].to_vec())).is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(Err(err));
                        break;
                    }
                }
            }
        });

        Ok(Self {
            child,
            rx: Some(rx),
            reader_thread: Some(reader_thread),
            eof: false,
        })
    }

    fn disconnect_reader(&mut self) {
        self.eof = true;
        drop(self.rx.take());
    }

    fn join_reader(&mut self) {
        self.disconnect_reader();
        if let Some(handle) = self.reader_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for PipeCaptureHandle {
    fn drop(&mut self) {
        self.disconnect_reader();
    }
}

impl CaptureHandle for PipeCaptureHandle {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn try_wait(&mut self) -> Result<Option<i32>, SmokeError> {
        match self.child.try_wait() {
            Ok(Some(status)) => Ok(Some(status.code().unwrap_or(-1))),
            Ok(None) => Ok(None),
            Err(_) => Err(SmokeError::OsOrTimeout),
        }
    }

    fn read_chunk(&mut self, timeout: Duration) -> ReadChunk {
        if self.eof {
            return ReadChunk::Eof;
        }
        let Some(rx) = self.rx.as_ref() else {
            self.eof = true;
            return ReadChunk::Eof;
        };
        match rx.recv_timeout(timeout) {
            Ok(Ok(bytes)) => ReadChunk::Data(bytes),
            Ok(Err(_)) => ReadChunk::Error,
            Err(RecvTimeoutError::Timeout) => ReadChunk::Timeout,
            Err(RecvTimeoutError::Disconnected) => {
                self.eof = true;
                ReadChunk::Eof
            }
        }
    }

    fn wait_and_drain(&mut self, timeout: Duration) -> Result<(Vec<u8>, i32), SmokeError> {
        let deadline = Instant::now() + timeout;
        let mut collected = Vec::new();
        while !self.eof {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Err(SmokeError::OsOrTimeout);
            };
            let Some(rx) = self.rx.as_ref() else {
                self.eof = true;
                break;
            };
            match rx.recv_timeout(remaining) {
                Ok(Ok(bytes)) => collected.extend_from_slice(&bytes),
                Ok(Err(_)) => return Err(SmokeError::OsOrTimeout),
                Err(RecvTimeoutError::Timeout) => return Err(SmokeError::OsOrTimeout),
                Err(RecvTimeoutError::Disconnected) => {
                    self.eof = true;
                    break;
                }
            }
        }
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => {
                    self.join_reader();
                    return Ok((collected, status.code().unwrap_or(-1)));
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        return Err(SmokeError::OsOrTimeout);
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return Err(SmokeError::OsOrTimeout),
            }
        }
    }

    fn wait_exit(&mut self, timeout: Duration) -> Result<(), SmokeError> {
        // Disconnect the bounded channel receiver before waiting so a blocked
        // reader thread exits promptly instead of deadlocking join_reader().
        self.disconnect_reader();
        let deadline = Instant::now() + timeout;
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => {
                    self.join_reader();
                    return Ok(());
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        return Err(SmokeError::OsOrTimeout);
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return Err(SmokeError::OsOrTimeout),
            }
        }
    }
}

trait SmokeEnv {
    fn is_macos(&self) -> bool;
    fn is_root(&self) -> Result<bool, SmokeError>;
    fn configured_resolver(&self) -> Result<String, SmokeError>;
    fn binary_exists(&self, path: &Path) -> bool;
    fn startup_timeout(&self) -> Duration;
    fn spawn_capture(&mut self, args: &[String]) -> Result<Box<dyn CaptureHandle>, SmokeError>;
    fn run_dig(&mut self, args: &[String]) -> Result<i32, SmokeError>;
    fn run_kill(&mut self, args: &[String]) -> Result<i32, SmokeError>;
}

fn run_command_with_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
    capture_stdout: bool,
) -> Result<(i32, String), SmokeError> {
    let mut cmd = Command::new(program);
    cmd.args(args).stderr(Stdio::null());
    if capture_stdout {
        cmd.stdout(Stdio::piped());
    } else {
        cmd.stdout(Stdio::null());
    }
    let mut child = cmd.spawn().map_err(|_| SmokeError::OsOrTimeout)?;
    let reader = child.stdout.take().map(|mut out| {
        thread::spawn(move || {
            let mut buf = String::new();
            let _ = out.read_to_string(&mut buf);
            buf
        })
    });
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = reader
                    .and_then(|handle| handle.join().ok())
                    .unwrap_or_default();
                return Ok((status.code().unwrap_or(-1), stdout));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(SmokeError::OsOrTimeout);
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return Err(SmokeError::OsOrTimeout),
        }
    }
}

fn parse_resolv_conf_v6_servers(content: &str) -> Vec<String> {
    let mut servers = Vec::new();
    for line in content.lines() {
        let Some(rest) = line.strip_prefix("nameserver") else {
            continue;
        };
        if !rest.starts_with(char::is_whitespace) {
            continue;
        }
        let Some(server) = rest.split_whitespace().next() else {
            continue;
        };
        let (addr_part, valid_scope) = match server.split_once('%') {
            Some((addr, scope)) => (
                addr,
                !scope.is_empty()
                    && scope.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':')
                    }),
            ),
            None => (server, true),
        };
        if valid_scope
            && let Ok(IpAddr::V6(v6)) = addr_part.parse::<IpAddr>()
            && v6.to_ipv4_mapped().is_none()
        {
            servers.push(server.to_owned());
        }
    }
    servers
}

fn parse_route_interface(route_stdout: &str) -> Option<&str> {
    for line in route_stdout.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("interface:") {
            let iface = rest.split_whitespace().next();
            if iface.is_some() {
                return iface;
            }
        }
    }
    None
}

fn parse_counts(output: &str) -> Option<(u64, u64, u64)> {
    for line in output.lines() {
        if !line.starts_with("queries=") {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let queries = tokens
            .first()?
            .strip_prefix("queries=")?
            .parse::<u64>()
            .ok()?;
        for pair in tokens.windows(2) {
            if let (Some(malformed_str), Some(truncated_str)) = (
                pair[0].strip_prefix("malformed="),
                pair[1].strip_prefix("truncated="),
            ) && let (Ok(malformed), Ok(truncated)) =
                (malformed_str.parse::<u64>(), truncated_str.parse::<u64>())
            {
                return Some((queries, malformed, truncated));
            }
        }
    }
    None
}

struct RealEnv;

impl SmokeEnv for RealEnv {
    fn is_macos(&self) -> bool {
        cfg!(target_os = "macos")
    }

    fn is_root(&self) -> Result<bool, SmokeError> {
        let (code, stdout) =
            run_command_with_timeout("/usr/bin/id", &["-u"], Duration::from_secs(3), true)?;
        if code != 0 {
            return Err(SmokeError::OsOrTimeout);
        }
        Ok(stdout.trim() == "0")
    }

    fn configured_resolver(&self) -> Result<String, SmokeError> {
        let content =
            fs::read_to_string("/etc/resolv.conf").map_err(|_| SmokeError::OsOrTimeout)?;
        for server in parse_resolv_conf_v6_servers(&content) {
            let (code, stdout) = run_command_with_timeout(
                "/sbin/route",
                &["-n", "get", "-inet6", &server],
                Duration::from_secs(3),
                true,
            )?;
            if code == 0 && parse_route_interface(&stdout) == Some(INTERFACE) {
                return Ok(server);
            }
        }
        Err(SmokeError::runtime(
            "en0を通る既存IPv6リゾルバーを確認できません。問い合わせは送信しません",
        ))
    }

    fn binary_exists(&self, path: &Path) -> bool {
        path.is_file()
    }

    fn startup_timeout(&self) -> Duration {
        STARTUP_TIMEOUT
    }

    fn spawn_capture(&mut self, args: &[String]) -> Result<Box<dyn CaptureHandle>, SmokeError> {
        let (program, rest) = args.split_first().ok_or(SmokeError::OsOrTimeout)?;
        Ok(Box::new(PipeCaptureHandle::spawn(program, rest)?))
    }

    fn run_dig(&mut self, args: &[String]) -> Result<i32, SmokeError> {
        let (program, rest) = args.split_first().ok_or(SmokeError::OsOrTimeout)?;
        let rest_refs: Vec<&str> = rest.iter().map(String::as_str).collect();
        let (code, _) =
            run_command_with_timeout(program, &rest_refs, Duration::from_secs(5), false)?;
        Ok(code)
    }

    fn run_kill(&mut self, args: &[String]) -> Result<i32, SmokeError> {
        let (program, rest) = args.split_first().ok_or(SmokeError::OsOrTimeout)?;
        let rest_refs: Vec<&str> = rest.iter().map(String::as_str).collect();
        let (code, _) =
            run_command_with_timeout(program, &rest_refs, Duration::from_secs(3), false)?;
        Ok(code)
    }
}

fn repo_root() -> PathBuf {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    if cwd.join("Cargo.toml").is_file() {
        cwd
    } else {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }
}

fn stop_capture(env: &mut dyn SmokeEnv, process: &mut dyn CaptureHandle) -> Result<(), SmokeError> {
    if process.try_wait()?.is_none() {
        // sudo's monitor may still be root; stop only the child PID we launched.
        let kill_args = vec![
            "sudo".to_owned(),
            "-n".to_owned(),
            "/bin/kill".to_owned(),
            "-TERM".to_owned(),
            process.pid().to_string(),
        ];
        let _ = env.run_kill(&kill_args)?;
        process.wait_exit(Duration::from_secs(5))?;
    }
    Ok(())
}

/// Read complete startup lines by deadline, retaining bytes after readiness.
fn wait_for_startup(
    process: &mut dyn CaptureHandle,
    timeout: Duration,
    out: &mut dyn Write,
) -> Result<Vec<u8>, SmokeError> {
    let mut pending = Vec::new();
    let mut received = 0usize;
    let deadline = Instant::now() + timeout;

    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        let poll = remaining.min(Duration::from_millis(200));
        match process.read_chunk(poll) {
            ReadChunk::Timeout => continue,
            ReadChunk::Eof => break,
            ReadChunk::Error => return Err(SmokeError::OsOrTimeout),
            ReadChunk::Data(chunk) => {
                received = received.saturating_add(chunk.len());
                if received > MAX_STARTUP_BYTES {
                    return Err(SmokeError::runtime(
                        "取得開始前の出力が上限を超えました。問い合わせは送信しません",
                    ));
                }
                pending.extend_from_slice(&chunk);
                while let Some(pos) = pending.iter().position(|&b| b == b'\n') {
                    let line: Vec<u8> = pending.drain(..pos).collect();
                    pending.drain(..1);
                    let decoded = String::from_utf8_lossy(&line);
                    let trimmed = decoded.trim_end();
                    let _ = writeln!(out, "{trimmed}");
                    let _ = out.flush();
                    if line.starts_with(b"mode=live ") {
                        return Ok(pending);
                    }
                }
            }
        }
    }

    Err(SmokeError::runtime(
        "取得開始を期限内に確認できません。問い合わせは送信しません",
    ))
}

fn run_with_env(
    env: &mut dyn SmokeEnv,
    args: &[String],
    binary: &Path,
    out: &mut dyn Write,
) -> Result<i32, SmokeError> {
    if !env.is_macos() || env.is_root()? {
        return Err(SmokeError::runtime(
            "macOSの一般ユーザーで起動してください。script自体にsudoは付けません",
        ));
    }
    if !args.is_empty() && args != ["--check"] {
        return Err(SmokeError::runtime("引数は--checkのみ指定できます"));
    }

    let server = env.configured_resolver()?;
    let _ = writeln!(
        out,
        "preflight interface=en0 resolver_transport=IPv6 names=false endpoints=false"
    );
    let _ = out.flush();

    if args == ["--check"] {
        let _ = writeln!(out, "preflightのみ完了。device open・query送信なし");
        return Ok(0);
    }

    if !env.binary_exists(binary) {
        return Err(SmokeError::runtime(
            "release binaryがありません。一般ユーザーでcargo build --locked --releaseを実行してください",
        ));
    }

    // Same controlling terminal preserves normal per-TTY sudo caching.
    let capture_args = vec![
        "sudo".to_owned(),
        "-n".to_owned(),
        binary.display().to_string(),
        "capture".to_owned(),
        "--interface".to_owned(),
        INTERFACE.to_owned(),
        "--duration".to_owned(),
        "10".to_owned(),
    ];
    let mut process = env.spawn_capture(&capture_args)?;
    let timeout = env.startup_timeout();

    let result = (|| -> Result<i32, SmokeError> {
        let pending = wait_for_startup(process.as_mut(), timeout, out)?;
        if process.try_wait()?.is_some() {
            return Err(SmokeError::runtime(
                "取得開始を確認できません。問い合わせは送信しません",
            ));
        }

        // Existing server only. One attempt; no TCP retry, no banner or DNS data.
        let dig_args = vec![
            "/usr/bin/dig".to_owned(),
            "-6".to_owned(),
            format!("@{server}"),
            "example.com".to_owned(),
            "A".to_owned(),
            "+notcp".to_owned(),
            "+ignore".to_owned(),
            "+tries=1".to_owned(),
            "+time=2".to_owned(),
            "+noall".to_owned(),
            "+nocmd".to_owned(),
        ];
        let dig_exit = env.run_dig(&dig_args)?;
        let _ = writeln!(out, "test_query_attempts=1 dig_exit={dig_exit}");
        let _ = out.flush();

        let (rest, capture_exit) = process.wait_and_drain(Duration::from_secs(20))?;
        let mut combined = pending;
        combined.extend_from_slice(&rest);
        let output = String::from_utf8_lossy(&combined);
        let _ = write!(out, "{output}");
        let _ = out.flush();
        let _ = writeln!(out, "capture_exit={capture_exit}");
        let _ = out.flush();

        if capture_exit == 0
            && let Some((queries, malformed, truncated)) = parse_counts(&output)
            && queries > 0
            && malformed == 0
            && truncated == 0
        {
            let _ = writeln!(
                out,
                "result=observed（実DNSのread・デコードを確認。queryの個別同定はしていません）"
            );
            return Ok(0);
        }
        let _ = writeln!(
            out,
            "result=unconfirmed（集計結果から追加の切り分けが必要）"
        );
        Ok(1)
    })();

    let stop_result = stop_capture(env, process.as_mut());
    match (result, stop_result) {
        (Ok(code), Ok(())) => Ok(code),
        (Err(err), _) => Err(err),
        (Ok(_), Err(err)) => Err(err),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let binary = repo_root()
        .join("target")
        .join("release")
        .join("veil-blackhole");
    let mut env = RealEnv;
    let mut stdout = io::stdout();

    match run_with_env(&mut env, &args, &binary, &mut stdout) {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(SmokeError::Runtime(message)) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
        Err(SmokeError::OsOrTimeout) => {
            eprintln!("OS操作または待機に失敗しました");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockCapture {
        startup: bool,
        malformed: u64,
        exit_code: Option<i32>,
        startup_sent: bool,
    }

    impl MockCapture {
        fn new(startup: bool, malformed: u64) -> Self {
            Self {
                startup,
                malformed,
                exit_code: if startup { None } else { Some(3) },
                startup_sent: false,
            }
        }
    }

    impl CaptureHandle for MockCapture {
        fn pid(&self) -> u32 {
            12345
        }

        fn try_wait(&mut self) -> Result<Option<i32>, SmokeError> {
            Ok(self.exit_code)
        }

        fn read_chunk(&mut self, _timeout: Duration) -> ReadChunk {
            if self.startup_sent {
                return ReadChunk::Eof;
            }
            self.startup_sent = true;
            if self.startup {
                ReadChunk::Data(b"mode=live names=false endpoints=false\n".to_vec())
            } else {
                ReadChunk::Data(b"sudo failed\n".to_vec())
            }
        }

        fn wait_and_drain(&mut self, _timeout: Duration) -> Result<(Vec<u8>, i32), SmokeError> {
            self.exit_code = Some(0);
            let line = format!(
                "queries=1 unsupported=0 malformed={} truncated=0 display_dropped=0\n",
                self.malformed
            );
            Ok((line.into_bytes(), 0))
        }

        fn wait_exit(&mut self, _timeout: Duration) -> Result<(), SmokeError> {
            self.exit_code = Some(0);
            Ok(())
        }
    }

    struct MockEnv {
        startup: bool,
        malformed: u64,
        spawn_calls: Vec<Vec<String>>,
        dig_calls: Vec<Vec<String>>,
        kill_calls: Vec<Vec<String>>,
    }

    impl MockEnv {
        fn new(startup: bool, malformed: u64) -> Self {
            Self {
                startup,
                malformed,
                spawn_calls: Vec::new(),
                dig_calls: Vec::new(),
                kill_calls: Vec::new(),
            }
        }
    }

    impl SmokeEnv for MockEnv {
        fn is_macos(&self) -> bool {
            true
        }

        fn is_root(&self) -> Result<bool, SmokeError> {
            Ok(false)
        }

        fn configured_resolver(&self) -> Result<String, SmokeError> {
            Ok("2001:db8::53".to_owned())
        }

        fn binary_exists(&self, _path: &Path) -> bool {
            true
        }

        fn startup_timeout(&self) -> Duration {
            Duration::from_secs(2)
        }

        fn spawn_capture(&mut self, args: &[String]) -> Result<Box<dyn CaptureHandle>, SmokeError> {
            self.spawn_calls.push(args.to_vec());
            Ok(Box::new(MockCapture::new(self.startup, self.malformed)))
        }

        fn run_dig(&mut self, args: &[String]) -> Result<i32, SmokeError> {
            self.dig_calls.push(args.to_vec());
            Ok(0)
        }

        fn run_kill(&mut self, args: &[String]) -> Result<i32, SmokeError> {
            self.kill_calls.push(args.to_vec());
            Ok(0)
        }
    }

    #[test]
    fn failed_startup_never_sends_a_query() {
        let mut env = MockEnv::new(false, 0);
        let mut out = Vec::new();
        let result = run_with_env(&mut env, &[], Path::new("/fake/veil-blackhole"), &mut out);
        assert!(matches!(result, Err(SmokeError::Runtime(_))));
        assert!(env.dig_calls.is_empty());
    }

    #[test]
    fn success_sends_once_without_banner_or_tcp_retry() {
        let mut env = MockEnv::new(true, 0);
        let mut out = Vec::new();
        let result = run_with_env(&mut env, &[], Path::new("/fake/veil-blackhole"), &mut out)
            .expect("should succeed");
        assert_eq!(result, 0);
        assert_eq!(env.dig_calls.len(), 1);
        let command = &env.dig_calls[0];
        assert_eq!(&command[..3], ["/usr/bin/dig", "-6", "@2001:db8::53"]);
        for flag in ["+tries=1", "+notcp", "+ignore", "+noall", "+nocmd"] {
            assert!(command.iter().any(|arg| arg == flag), "missing {flag}");
        }
        assert_eq!(env.spawn_calls.len(), 1);
        assert!(!env.spawn_calls[0].iter().any(|a| a == "--show-names"));
        assert!(!env.spawn_calls[0].iter().any(|a| a == "--show-endpoints"));
        let output = String::from_utf8(out).expect("utf8 output");
        assert!(!output.contains("2001:db8"));
        assert!(!output.contains("example.com"));
    }

    #[test]
    fn malformed_counts_do_not_pass() {
        let mut env = MockEnv::new(true, 1);
        let mut out = Vec::new();
        let result = run_with_env(&mut env, &[], Path::new("/fake/veil-blackhole"), &mut out)
            .expect("should return exit code 1");
        assert_eq!(result, 1);
        let output = String::from_utf8(out).expect("utf8 output");
        assert!(output.contains("result=unconfirmed"));
    }

    #[test]
    fn check_only_never_starts_capture_or_query() {
        let mut env = MockEnv::new(true, 0);
        let mut out = Vec::new();
        let result = run_with_env(
            &mut env,
            &["--check".to_owned()],
            Path::new("/fake/veil-blackhole"),
            &mut out,
        )
        .expect("check-only should succeed");
        assert_eq!(result, 0);
        assert!(env.dig_calls.is_empty());
        assert!(env.spawn_calls.is_empty());
    }

    /// Real owned POSIX shell children; resolver, dig, and privileged kill are substituted.
    struct RealPipeTestEnv {
        shell_script: String,
        timeout: Duration,
        launched_pid: Option<u32>,
        queries: Vec<Vec<String>>,
        stops: Vec<u32>,
    }

    impl RealPipeTestEnv {
        fn new(shell_script: &str, timeout: Duration) -> Self {
            Self {
                shell_script: shell_script.to_owned(),
                timeout,
                launched_pid: None,
                queries: Vec::new(),
                stops: Vec::new(),
            }
        }
    }

    impl SmokeEnv for RealPipeTestEnv {
        fn is_macos(&self) -> bool {
            true
        }

        fn is_root(&self) -> Result<bool, SmokeError> {
            Ok(false)
        }

        fn configured_resolver(&self) -> Result<String, SmokeError> {
            Ok("2001:db8::53".to_owned())
        }

        fn binary_exists(&self, _path: &Path) -> bool {
            true
        }

        fn startup_timeout(&self) -> Duration {
            self.timeout
        }

        fn spawn_capture(
            &mut self,
            _args: &[String],
        ) -> Result<Box<dyn CaptureHandle>, SmokeError> {
            let handle =
                PipeCaptureHandle::spawn("/bin/sh", &["-c".to_owned(), self.shell_script.clone()])?;
            self.launched_pid = Some(handle.pid());
            Ok(Box::new(handle))
        }

        fn run_dig(&mut self, args: &[String]) -> Result<i32, SmokeError> {
            self.queries.push(args.to_vec());
            Ok(0)
        }

        fn run_kill(&mut self, args: &[String]) -> Result<i32, SmokeError> {
            assert_eq!(&args[..4], ["sudo", "-n", "/bin/kill", "-TERM"]);
            let pid: u32 = args[4].parse().expect("numeric pid");
            assert_eq!(Some(pid), self.launched_pid);
            self.stops.push(pid);
            let status = Command::new("/bin/kill")
                .args(["-TERM", &pid.to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .expect("send SIGTERM to owned test child");
            Ok(status.code().unwrap_or(0))
        }
    }

    #[test]
    fn partial_startup_line_times_out_without_query_and_reaps_child() {
        let mut env = RealPipeTestEnv::new(
            "printf 'mode=live '; exec sleep 2",
            Duration::from_millis(200),
        );
        let mut out = Vec::new();
        let started = Instant::now();
        let result = run_with_env(&mut env, &[], Path::new("/fake/veil-blackhole"), &mut out);
        let elapsed = started.elapsed();

        assert!(matches!(result, Err(SmokeError::Runtime(_))));
        assert!(env.queries.is_empty());
        assert!(
            elapsed < Duration::from_millis(1500),
            "0.2-second startup deadline plus cleanup margin, got {elapsed:?}"
        );
        assert_eq!(env.stops.len(), 1);
    }

    #[test]
    fn fragmented_normal_startup_preserves_following_summary() {
        let mut env = RealPipeTestEnv::new(
            "printf 'mode=li'; sleep 0.03; printf 've names=false endpoints=false\\nqueries=1 unsupported=0 malformed=0 truncated=0 display_dropped=0\\n'; sleep 0.1",
            Duration::from_secs(2),
        );
        let mut out = Vec::new();
        let result = run_with_env(&mut env, &[], Path::new("/fake/veil-blackhole"), &mut out)
            .expect("should succeed");

        assert_eq!(result, 0);
        assert_eq!(env.queries.len(), 1);
        assert!(env.stops.is_empty());
        let output = String::from_utf8(out).expect("utf8 output");
        assert!(output.contains("queries=1"));
        assert!(output.contains("result=observed"));
    }

    #[test]
    fn eof_with_partial_line_never_sends_query() {
        let mut env = RealPipeTestEnv::new("printf 'mode=live '", Duration::from_millis(500));
        let mut out = Vec::new();
        let result = run_with_env(&mut env, &[], Path::new("/fake/veil-blackhole"), &mut out);

        assert!(matches!(result, Err(SmokeError::Runtime(_))));
        assert!(env.queries.is_empty());
    }

    #[test]
    fn startup_output_limit_stops_and_reaps_child() {
        let mut env = RealPipeTestEnv::new(
            "dd if=/dev/zero bs=65537 count=1 2>/dev/null; exec sleep 2",
            Duration::from_secs(2),
        );
        let mut out = Vec::new();
        let result = run_with_env(&mut env, &[], Path::new("/fake/veil-blackhole"), &mut out);

        assert!(matches!(result, Err(SmokeError::Runtime(_))));
        assert!(env.queries.is_empty());
        assert_eq!(env.stops.len(), 1);
    }

    #[test]
    fn large_startup_output_above_channel_capacity_stops_and_reaps_child() {
        let mut env = RealPipeTestEnv::new(
            "dd if=/dev/zero bs=4096 count=256 2>/dev/null; exec sleep 2",
            Duration::from_secs(2),
        );
        let mut out = Vec::new();
        let started = Instant::now();
        let result = run_with_env(&mut env, &[], Path::new("/fake/veil-blackhole"), &mut out);
        let elapsed = started.elapsed();

        assert!(matches!(result, Err(SmokeError::Runtime(_))));
        assert!(env.queries.is_empty());
        assert_eq!(env.stops.len(), 1);
        assert!(
            elapsed < Duration::from_secs(2),
            "cleanup must not deadlock on full reader channel, got {elapsed:?}"
        );
    }

    #[test]
    fn parsers_handle_resolv_conf_route_and_counts() {
        let resolv = "# comment\nnameserver 192.0.2.1\nnameserver 192.0.2.1%en0\nnameserver ::ffff:192.0.2.1\nnameserver fe80::1%\nnameserver fe80::1%en0\nnameserver 2001:db8::53\n";
        assert_eq!(
            parse_resolv_conf_v6_servers(resolv),
            vec!["fe80::1%en0", "2001:db8::53"]
        );

        let route = "   route to: 2001:db8::53\n  interface: en0\n";
        assert_eq!(parse_route_interface(route), Some("en0"));

        let summary = "queries=3 unsupported=0 malformed=0 truncated=0 display_dropped=0\n";
        assert_eq!(parse_counts(summary), Some((3, 0, 0)));
    }
}
