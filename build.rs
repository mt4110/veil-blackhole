use std::path::PathBuf;
use std::process::Command;

fn emit_git_rerun_hints() {
    let Ok(out) = Command::new("git")
        .args(["rev-parse", "--git-path", "HEAD"])
        .output()
    else {
        return;
    };
    if !out.status.success() {
        return;
    }
    let head_path = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    if !head_path.as_os_str().is_empty() {
        println!("cargo:rerun-if-changed={}", head_path.display());
        if let Ok(head_contents) = std::fs::read_to_string(&head_path)
            && let Some(ref_rel) = head_contents.trim().strip_prefix("ref: ")
            && let Ok(ref_out) = Command::new("git")
                .args(["rev-parse", "--git-path", ref_rel])
                .output()
            && ref_out.status.success()
        {
            let ref_path = String::from_utf8_lossy(&ref_out.stdout).trim().to_owned();
            if !ref_path.is_empty() {
                println!("cargo:rerun-if-changed={ref_path}");
            }
        }
    }
    if let Ok(packed) = Command::new("git")
        .args(["rev-parse", "--git-path", "packed-refs"])
        .output()
        && packed.status.success()
    {
        let packed_path = String::from_utf8_lossy(&packed.stdout).trim().to_owned();
        if !packed_path.is_empty() {
            println!("cargo:rerun-if-changed={packed_path}");
        }
    }
}

fn resolve_git_sha() -> String {
    if let Ok(sha) = std::env::var("VEIL_GIT_SHA")
        && !sha.trim().is_empty()
    {
        return sha.trim().to_owned();
    }
    let Ok(out) = Command::new("git")
        .args(["rev-parse", "--short=7", "HEAD"])
        .output()
    else {
        return "unknown".to_owned();
    };
    if out.status.success() {
        let sha = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if !sha.is_empty() {
            return sha;
        }
    }
    "unknown".to_owned()
}

fn main() {
    println!("cargo:rerun-if-changed=src/darwin.c");
    println!("cargo:rerun-if-env-changed=VEIL_GIT_SHA");
    emit_git_rerun_hints();
    println!("cargo:rustc-env=VEIL_GIT_SHA={}", resolve_git_sha());

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        cc::Build::new()
            .file("src/darwin.c")
            .flag("-std=c11")
            .flag("-Wall")
            .flag("-Wextra")
            .flag("-Werror")
            .compile("veil_darwin");
    }
}
