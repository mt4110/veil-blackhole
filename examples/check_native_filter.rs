//! Evaluate synthetic frames with system libpcap, without opening a live BPF device.
use std::fmt::Write as _;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use veil_blackhole::filter::query_filter;

fn decode_hex_fixture(root: &std::path::Path, name: &str) -> Vec<u8> {
    let raw = fs::read_to_string(root.join("tests/fixtures").join(name))
        .unwrap_or_else(|err| panic!("failed to read fixture {name}: {err}"));
    let hex_chars: Vec<u8> = raw.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let (pairs, remainder) = hex_chars.as_chunks::<2>();
    assert!(remainder.is_empty(), "fixture {name} has odd hex length");
    let mut out = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let hi = (pair[0] as char).to_digit(16).expect("valid hex") as u8;
        let lo = (pair[1] as char).to_digit(16).expect("valid hex") as u8;
        out.push((hi << 4) | lo);
    }
    out
}

fn main() -> ExitCode {
    if !cfg!(target_os = "macos") {
        eprintln!("This independent check requires macOS SDK and system libpcap");
        return ExitCode::FAILURE;
    }

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let instructions = query_filter(&[
        Ipv4Addr::new(203, 0, 113, 1).into(),
        Ipv4Addr::new(192, 0, 2, 10).into(),
        "2001:db8::10".parse().expect("fixed IPv6"),
        "2001:db8:1::11".parse().expect("fixed IPv6"),
    ])
    .expect("fixed addresses");

    let frame = decode_hex_fixture(&root, "query-a.hex");
    let mut cases: Vec<(Vec<u8>, bool)> = vec![
        (frame.clone(), true),
        (decode_hex_fixture(&root, "query-options.hex"), true),
    ];

    let mut first = frame.clone();
    first[26..30].copy_from_slice(&[203, 0, 113, 1]);
    cases.push((first, true));

    for (offset, value) in [
        (12usize, 0x86u8),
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

    let v6 = decode_hex_fixture(&root, "query-v6.hex");
    cases.push((v6.clone(), true));

    let mut other = v6.clone();
    let alt_v6: Ipv6Addr = "2001:db8:1::11".parse().expect("fixed IPv6");
    other[22..38].copy_from_slice(&alt_v6.octets());
    cases.push((other, true));

    for offset in [22usize, 26, 30, 37] {
        let mut mutated = v6.clone();
        mutated[offset] ^= 1;
        cases.push((mutated, false));
    }
    for (offset, value) in [(14usize, 0x45u8), (20, 0), (20, 44), (20, 6), (57, 54)] {
        let mut mutated = v6.clone();
        mutated[offset] = value;
        cases.push((mutated, false));
    }
    for length in 0..58 {
        cases.push((v6[..length].to_vec(), false));
    }

    let mut src = String::from(
        "#include <pcap/pcap.h>\n#include <stdio.h>\nstatic struct bpf_insn instructions[] = {\n",
    );
    for insn in &instructions {
        writeln!(src, "{{{},{},{},{}}},", insn.code, insn.jt, insn.jf, insn.k).unwrap();
    }
    src.push_str(
        "};\nint main(void) {\nstruct bpf_program program = {\n\
         sizeof(instructions)/sizeof(instructions[0]), instructions};\n\
         struct pcap_pkthdr header = {0};\n",
    );

    for (number, (data, accepted)) in cases.iter().enumerate() {
        src.push_str("{\nunsigned char data[] = {");
        if data.is_empty() {
            src.push('0');
        } else {
            for (idx, b) in data.iter().enumerate() {
                if idx > 0 {
                    src.push(',');
                }
                write!(src, "{b}").unwrap();
            }
        }
        writeln!(src, "}};").unwrap();
        writeln!(
            src,
            "header.caplen = {}; header.len = {};",
            data.len(),
            data.len()
        )
        .unwrap();
        src.push_str("unsigned int result = pcap_offline_filter(&program, &header, data);\n");
        let expected = if *accepted { 65589u32 } else { 0u32 };
        writeln!(
            src,
            "if (result != {expected}U) {{ fprintf(stderr, \"case {number}: %u\\n\", result); return 1; }}\n}}"
        )
        .unwrap();
    }
    writeln!(
        src,
        "puts(\"system libpcap: {} synthetic cases passed; no live device access\");\nreturn 0;\n}}",
        cases.len()
    )
    .unwrap();

    let out_dir = root.join(".local/validation/native-filter");
    fs::create_dir_all(&out_dir).expect("create validation dir");
    let c_file = out_dir.join("check.c");
    let binary = out_dir.join("check");
    fs::write(&c_file, src).expect("write check.c");

    let compile = Command::new("xcrun")
        .args([
            "clang",
            "-Wall",
            "-Wextra",
            "-Werror",
            c_file.to_str().expect("utf8 path"),
            "-lpcap",
            "-o",
            binary.to_str().expect("utf8 path"),
        ])
        .current_dir(&root)
        .status()
        .expect("invoke xcrun clang");
    if !compile.success() {
        return ExitCode::FAILURE;
    }

    let run = Command::new(&binary)
        .current_dir(&root)
        .status()
        .expect("run native filter binary");
    if run.success() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
