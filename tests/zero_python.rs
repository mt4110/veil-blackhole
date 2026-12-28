use std::path::Path;

fn walk_for_py(dir: &Path, found: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let Some(name_s) = name.to_str() else {
            continue;
        };
        if matches!(name_s, ".git" | "target" | ".local") {
            continue;
        }
        if path.is_dir() {
            walk_for_py(&path, found);
        } else if path.extension().and_then(|e| e.to_str()) == Some("py") {
            found.push(path.display().to_string());
        }
    }
}

#[test]
fn repository_contains_zero_python_files() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = Vec::new();
    walk_for_py(root, &mut found);
    assert!(
        found.is_empty(),
        "Python files are forbidden in veil-blackhole: {found:?}"
    );
}
