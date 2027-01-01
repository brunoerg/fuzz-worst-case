//! Tests that run the built binary: file handling and stderr output.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SRC: &str = "bool b = fdp.ConsumeBool();\n";
const REWRITTEN: &str = "bool b = true;\n";

/// A fresh directory for one test, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("fuzz-worst-case-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }

    fn file(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, contents).unwrap();
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(dir: &TempDir, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fuzz-worst-case"))
        .args(args)
        .current_dir(&dir.0)
        .output()
        .unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn in_place_keeps_a_backup() {
    let dir = TempDir::new("in-place");
    let input = dir.file("h.cpp", SRC);
    assert!(run(&dir, &["-i", "h.cpp"]).status.success());
    assert_eq!(read(&input), REWRITTEN);
    assert_eq!(read(&dir.0.join("h.cpp.bak")), SRC);
}

#[test]
fn in_place_refuses_to_overwrite_a_backup() {
    let dir = TempDir::new("existing-bak");
    let input = dir.file("h.cpp", SRC);
    let backup = dir.file("h.cpp.bak", "precious\n");
    let out = run(&dir, &["-i", "h.cpp"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("h.cpp.bak already exists"), "{}", stderr(&out));
    assert_eq!(read(&input), SRC);
    assert_eq!(read(&backup), "precious\n");
}
