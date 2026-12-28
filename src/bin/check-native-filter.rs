//! Evaluate synthetic frames with system libpcap, without opening a device.

use std::process::ExitCode;

#[cfg(target_os = "macos")]
mod macos {
    use std::fmt::Write as _;
    use std::fs;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use veil_blackhole::filter::query_filter;
    use veil_blackhole::fixture::decode_hex;

    fn repo_root() -> PathBuf {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        if cwd.join("tests").join("fixtures").is_dir() {
            cwd
        } else {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        }
    }

    fn load_fixture(root: &Path, name: &str) -> Result<Vec<u8>, String> {
        let path = root.join("tests").join("fixtures").join(name);
        let raw = fs::read(&path)
            .map_err(|err| format!("failed to read fixture {}: {err}", path.display()))?;
        decode_hex(&raw).map_err(|err| format!("failed to decode fixture {name}: {err}"))
    }

    pub fn run() -> Result<(), String> {
        let root = repo_root();
        let program = query_filter(&[
            Ipv4Addr::new(203, 0, 113, 1).into(),
            Ipv4Addr::new(192, 0, 2, 10).into(),
            "2001:db8::10"
                .parse()
                .map_err(|err| format!("invalid fixed IPv6: {err}"))?,
            "2001:db8:1::11"
                .parse()
                .map_err(|err| format!("invalid fixed IPv6: {err}"))?,
        ])
        .map_err(|err| format!("query_filter failed: {err}"))?;

        let frame = load_fixture(&root, "query-a.hex")?;
        let options_frame = load_fixture(&root, "query-options.hex")?;
        let v6 = load_fixture(&root, "query-v6.hex")?;

        let mut cases: Vec<(Vec<u8>, bool)> = vec![(frame.clone(), true), (options_frame, true)];

        let mut first = frame.clone();
        first[26..30].copy_from_slice(&[203, 0, 113, 1]);
        cases.push((first, true));

        for (offset, value) in [
            (12, 0x86u8),
            (14, 0x65),
            (14, 0x44),
            (23, 6),
            (20, 0x20),
            (20, 0x80),
            (21, 1),
            (29, 11),
            (37, 54),
        ] {
            let mut changed = frame.clone();
            changed[offset] = value;
            cases.push((changed, false));
        }

        for length in 0..38 {
            cases.push((frame[..length].to_vec(), false));
        }

        cases.push((v6.clone(), true));

        let other_v6: Ipv6Addr = "2001:db8:1::11"
            .parse()
            .map_err(|err| format!("invalid IPv6: {err}"))?;
        let mut other = v6.clone();
        other[22..38].copy_from_slice(&other_v6.octets());
        cases.push((other, true));

        for offset in [22, 26, 30, 37] {
            let mut mutated = v6.clone();
            mutated[offset] ^= 1;
            cases.push((mutated, false));
        }

        for (offset, value) in [(14, 0x45u8), (20, 0), (20, 44), (20, 6), (57, 54)] {
            let mut mutated = v6.clone();
            mutated[offset] = value;
            cases.push((mutated, false));
        }

        for length in 0..58 {
            cases.push((v6[..length].to_vec(), false));
        }

        let mut source = String::new();
        source.push_str("#include <pcap/pcap.h>\n");
        source.push_str("#include <stdio.h>\n");
        source.push_str("static struct bpf_insn instructions[] = {\n");
        for insn in &program {
            let _ = writeln!(
                source,
                "{{{}, {}, {}, {}}},",
                insn.code, insn.jt, insn.jf, insn.k
            );
        }
        source.push_str("};\n");
        source.push_str("int main(void) {\n");
        source.push_str("struct bpf_program program = {\n");
        source.push_str("sizeof(instructions)/sizeof(instructions[0]), instructions};\n");
        source.push_str("struct pcap_pkthdr header = {0};\n");

        for (number, (data, accepted)) in cases.iter().enumerate() {
            source.push_str("{\n");
            source.push_str("unsigned char data[] = {");
            let bytes: &[u8] = if data.is_empty() {
                &[0]
            } else {
                data.as_slice()
            };
            for (idx, byte) in bytes.iter().enumerate() {
                if idx > 0 {
                    source.push(',');
                }
                let _ = write!(source, "{byte}");
            }
            source.push_str("};\n");
            let _ = writeln!(
                source,
                "header.caplen = {}; header.len = {};",
                data.len(),
                data.len()
            );
            source
                .push_str("unsigned int result = pcap_offline_filter(&program, &header, data);\n");
            let expected = if *accepted { 65589u32 } else { 0u32 };
            let _ = writeln!(source, "if (result != {expected}U) {{");
            let _ = writeln!(
                source,
                "fprintf(stderr, \"case {number}: %u\\n\", result); return 1; }}"
            );
            source.push_str("}\n");
        }

        let _ = writeln!(
            source,
            "puts(\"system libpcap: {} synthetic cases passed; no live device access\");",
            cases.len()
        );
        source.push_str("return 0; }\n");

        let output_dir = root.join(".local").join("validation").join("native-filter");
        fs::create_dir_all(&output_dir)
            .map_err(|err| format!("failed to create {}: {err}", output_dir.display()))?;
        let c_file = output_dir.join("check.c");
        let binary = output_dir.join("check");
        fs::write(&c_file, source)
            .map_err(|err| format!("failed to write {}: {err}", c_file.display()))?;

        let compile_status = Command::new("xcrun")
            .args(["clang", "-Wall", "-Wextra", "-Werror"])
            .arg(&c_file)
            .args(["-lpcap", "-o"])
            .arg(&binary)
            .current_dir(&root)
            .status()
            .map_err(|err| format!("failed to invoke xcrun clang: {err}"))?;
        if !compile_status.success() {
            return Err(format!("xcrun clang failed with status: {compile_status}"));
        }

        let run_status = Command::new(&binary)
            .current_dir(&root)
            .status()
            .map_err(|err| format!("failed to execute {}: {err}", binary.display()))?;
        if !run_status.success() {
            return Err(format!(
                "native filter check binary failed with status: {run_status}"
            ));
        }
        Ok(())
    }
}

fn main() -> ExitCode {
    #[cfg(not(target_os = "macos"))]
    {
        eprintln!("This independent check requires macOS SDK and system libpcap");
        ExitCode::from(1)
    }

    #[cfg(target_os = "macos")]
    {
        match macos::run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("{err}");
                ExitCode::from(1)
            }
        }
    }
}
