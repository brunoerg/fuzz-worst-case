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

#[test]
fn output_writes_another_file() {
    let dir = TempDir::new("output");
    let input = dir.file("h.cpp", SRC);
    let output = dir.file("out.cpp", "old\n");
    assert!(run(&dir, &["h.cpp", "-o", "out.cpp"]).status.success());
    assert_eq!(read(&input), SRC);
    assert_eq!(read(&output), REWRITTEN);
}

#[test]
fn output_refuses_the_input_file() {
    let dir = TempDir::new("same-file");
    let input = dir.file("h.cpp", SRC);
    let mut outputs = vec!["h.cpp", "./h.cpp", input.to_str().unwrap()];
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("h.cpp", dir.0.join("symlink.cpp")).unwrap();
        fs::hard_link(&input, dir.0.join("hardlink.cpp")).unwrap();
        outputs.extend(["symlink.cpp", "hardlink.cpp"]);
    }
    for output in outputs {
        let out = run(&dir, &["h.cpp", "-o", output]);
        assert!(!out.status.success(), "{output}");
        assert!(stderr(&out).contains("same file as the input"), "{}", stderr(&out));
        assert_eq!(read(&input), SRC, "{output}");
    }
}

#[test]
fn skipped_calls_are_reported_on_stderr() {
    let dir = TempDir::new("skipped");
    dir.file("h.cpp", "int a;\nbool b = get().ConsumeBool();\n");
    let out = run(&dir, &["h.cpp"]);
    assert!(out.status.success());
    assert!(
        stderr(&out).contains("h.cpp:2: warning: ConsumeBool left unchanged: receiver"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn pinned_calls_that_skip_work_are_reported_on_stderr() {
    let dir = TempDir::new("pinned");
    dir.file("h.cpp", "int a;\nif (fdp.ConsumeBool()) return;\n");
    let out = run(&dir, &["h.cpp"]);
    assert!(out.status.success());
    assert_eq!(out.stdout, b"int a;\nif (true) return;\n");
    assert!(
        stderr(&out).contains("h.cpp:2: warning: ConsumeBool pinned to true: selects the `return`"),
        "{}",
        stderr(&out)
    );
    assert_eq!(stderr(&run(&dir, &["-q", "h.cpp"])), "");
}
