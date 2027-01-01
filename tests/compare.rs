//! Tests of scripts/compare.sh with a shell script in place of the harnesses.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A directory with the two harnesses and some inputs, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str, inputs: &[(&str, &str)]) -> Self {
        let dir = std::env::temp_dir().join(format!("fuzz-worst-case-compare-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for harness in ["original", "rewritten"] {
            symlink(repo().join("tests/harness/fake.sh"), dir.join(harness)).unwrap();
        }
        for (input, contents) in inputs {
            fs::write(dir.join(input), format!("{contents}\n")).unwrap();
        }
        Dir(dir)
    }

    fn compare(&self, args: &[&str]) -> Output {
        let mut command = Command::new(repo().join("scripts/compare.sh"));
        command.args(args).current_dir(&self.0).env("FAKE_LOG", self.0.join("log")).output().unwrap()
    }

    fn log(&self) -> String {
        fs::read_to_string(self.0.join("log")).unwrap_or_default()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn repo() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn each_harness_runs_its_own_input() {
    let inputs = [("in", "0.1"), ("in.rewritten", "0.1"), ("a", ""), ("b", ""), ("b.rewritten", "")];
    let dir = Dir::new("inputs", &inputs);
    let out = dir.compare(&["-n", "2", "original", "rewritten", "in", "a", "b"]);
    assert!(out.status.success(), "{}", text(&out.stderr));

    // Two timed rounds after the one that is not counted.
    let round = "original in\nrewritten in.rewritten\noriginal empty\noriginal a\noriginal b\nrewritten b.rewritten\n";
    assert_eq!(dir.log(), round.repeat(3));

    let stdout = text(&out.stdout);
    let rows: Vec<Vec<&str>> = stdout.lines().skip(2).map(|l| l.split_whitespace().collect()).collect();
    let column = |i: usize| rows.iter().map(|r| r[i]).collect::<Vec<_>>();
    assert_eq!(column(0), ["original", "rewritten", "original", "original", "original", "rewritten"]);
    assert_eq!(column(4), ["./in", "./in.rewritten", "(empty)", "./a", "./b", "./b.rewritten"]);
    assert_eq!(rows[0][3], "1.00");
    for row in &rows {
        let [median, min] = [1, 2].map(|i| row[i].parse::<f64>().unwrap());
        assert!(min <= median, "{stdout}");
    }
    // The first two sleep for 100 ms.
    assert!(rows[..2].iter().all(|r| r[2].parse::<f64>().unwrap() >= 100.0), "{stdout}");
}

#[test]
fn failing_harness_is_reported() {
    let dir = Dir::new("fail", &[("in", ""), ("in.rewritten", "fail")]);
    let out = dir.compare(&["original", "rewritten", "in"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = text(&out.stderr);
    assert!(stderr.contains("assertion failed"), "{stderr}");
    assert!(stderr.contains("rewritten harness failed on ./in.rewritten (exit code 77)"), "{stderr}");
    assert!(out.stdout.is_empty());
}

#[test]
fn bad_arguments_are_refused_before_running() {
    let dir = Dir::new("arguments", &[("in", ""), ("in.rewritten", ""), ("alone", "")]);
    for (args, message) in [
        (&["original", "rewritten"][..], "usage"),
        (&["-n", "0", "original", "rewritten", "in"], "positive number"),
        (&["original", "missing", "in"], "not an executable file"),
        (&["original", "rewritten", "alone"], "alone.rewritten not found"),
        (&["original", "rewritten", "in", "missing"], "cannot read ./missing"),
    ] {
        let out = dir.compare(args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert!(text(&out.stderr).contains(message), "{args:?}: {}", text(&out.stderr));
    }
    assert_eq!(dir.log(), "");
}
