//! Tests that generate the input of a toy harness and run it: the original
//! harness, compiled with the real FuzzedDataProvider, must observe the same
//! values on it as the rewritten one.
//!
//! They need a C++ compiler that finds <fuzzer/FuzzedDataProvider.h>, which is
//! part of clang. Set CXX to choose it. Without one the tests are skipped.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn succeed(command: &mut Command) -> Output {
    let out = command.output().unwrap_or_else(|e| panic!("{command:?}: {e}"));
    assert!(out.status.success(), "{command:?}: {}", stderr(&out));
    out
}

/// The compiler to use. One that is set explicitly has to work.
fn compiler() -> Option<String> {
    if let Ok(cxx) = std::env::var("CXX") {
        return Some(cxx);
    }
    let source = repo().join("tests/harness/values.cpp");
    let works = |cxx: &str| {
        let out = Command::new(cxx).args(["-std=c++17", "-fsyntax-only"]).arg(&source).output();
        out.is_ok_and(|o| o.status.success())
    };
    let found = ["clang++", "c++"].into_iter().find(|cxx| works(cxx)).map(str::to_string);
    if found.is_none() {
        // Unlike eprintln!, this is shown for tests that pass.
        let _ = writeln!(std::io::stderr(), "SKIPPED: no C++ compiler with <fuzzer/FuzzedDataProvider.h>; set CXX");
    }
    found
}

fn repo() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// The three builds of a toy harness, in a directory removed on drop.
struct Harness(PathBuf);

impl Harness {
    fn build(name: &str) -> Option<Self> {
        let cxx = compiler()?;
        // Tests that run at the same time may use the same harness.
        static BUILDS: AtomicU32 = AtomicU32::new(0);
        let id = format!("{}-{}", std::process::id(), BUILDS.fetch_add(1, Ordering::Relaxed));
        let dir = std::env::temp_dir().join(format!("fuzz-worst-case-record-{id}-{name}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let harness = Harness(dir);

        let source = repo().join(format!("tests/harness/{name}.cpp"));
        let rewrite = |args: &[&str]| {
            succeed(
                Command::new(env!("CARGO_BIN_EXE_fuzz-worst-case")).args(args).arg(&source).current_dir(&harness.0),
            );
        };
        rewrite(&["-o", "rewritten.cpp"]);
        rewrite(&["--record", "-o", "record.cpp"]);

        let compile = |output: &str, args: &[PathBuf]| {
            let mut command = Command::new(&cxx);
            succeed(command.args(["-std=c++17", "-g", "-o", output]).args(args).current_dir(&harness.0));
        };
        let main = repo().join("tests/harness/main.cpp");
        compile("original", &[source.clone(), main.clone()]);
        compile("rewritten", &["rewritten.cpp".into(), main]);
        let recorder = repo().join("recorder");
        let header = recorder.join("recorder.h");
        compile("record", &["-include".into(), header, "record.cpp".into(), recorder.join("main.cpp")]);
        Some(harness)
    }

    /// Generate `input` and `input.rewritten`.
    fn record(&self, args: &[&str]) -> Output {
        Command::new(self.0.join("record")).args(["-o", "input"]).args(args).current_dir(&self.0).output().unwrap()
    }

    /// What one of the builds prints for an input.
    fn run(&self, build: &str, input: &str) -> String {
        let out = succeed(Command::new(self.0.join(build)).arg(input).current_dir(&self.0));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// Generate the inputs from a seed, check that both harnesses observe the
    /// same on theirs, and return that.
    fn observe(&self, seed: &[u8]) -> String {
        fs::write(self.0.join("seed"), seed).unwrap();
        let out = self.record(&["-s", "seed"]);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        assert!(stderr(&out).contains("checked: both inputs reproduce"), "{}", stderr(&out));
        let original = self.run("original", "input");
        assert_eq!(original, self.run("rewritten", "input.rewritten"));
        original
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn original_harness_observes_the_pinned_values() {
    let Some(harness) = Harness::build("values") else { return };
    let pinned = |string: &str, pick: &str, bytes: &str, unlimited: &str| {
        format!(
            "bool 1\nu8 255\nstring{string}\ni16 32767\ni64 9223372036854775807\nu64 18446744073709551615\n\
             range 1000\nwide 1000000007\nsingle 7\npick {pick}\nbytes{bytes}\nenum 2\n\
             float 3.4028234663852885981e+38\ndouble 1.7976931348623157081e+308\nfloat range 3\nprobability 1\n\
             unlimited{unlimited}\nlast 65535\n"
        )
    };
    // Without a seed: an empty string, and zero for the rest.
    assert_eq!(harness.observe(b""), pinned("", "10", " 00 00 00", ""));
    // `pick` reads the last byte, the others read from the start.
    assert_eq!(harness.observe(b"abcdefghi\x02"), pinned(" 61 62 63 64", "30", " 65 66 67", " 68 69"));
    // A backslash ends a string, and two of them are one character.
    assert_eq!(harness.observe(b"a\\.bcde\\\\f\x01"), pinned(" 61", "20", " 62 63 64", " 65 5c 66"));
    // The seed ends within an escape sequence, or within the bytes.
    assert_eq!(harness.observe(b"abcdefgh\\\x01"), pinned(" 61 62 63 64", "20", " 65 66 67", " 68 5c"));
    assert_eq!(harness.observe(b"abcde\x01"), pinned(" 61 62 63 64", "20", " 65 00 00", ""));
}

#[test]
fn original_harness_follows_the_pinned_control_flow() {
    let Some(harness) = Harness::build("control_flow") else { return };
    // 20 iterations of 100 bytes reach the guard before the limit of 50.
    let end = format!("rounds 300 total {}\n", 2000 + 300 * 255);
    assert_eq!(harness.observe(b""), format!("{}total 2000\n{end}", "zero 100\n".repeat(20)));

    let seed: Vec<u8> = (0..4000u32).map(|i| (i * i / 7 + i) as u8).collect();
    let got = harness.observe(&seed);
    for line in ["zero 100\n", "one 32767\n", "two ", "total 2000\n"] {
        assert!(got.contains(line), "{got}");
    }
    assert!(got.ends_with(&end), "{got}");
}

#[test]
fn impossible_input_is_reported() {
    let Some(harness) = Harness::build("no_exact_input") else { return };
    let out = harness.record(&[]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("input for the original harness is not exact"), "{}", stderr(&out));
    assert!(stderr(&out).contains("ConsumeRemainingBytes"), "{}", stderr(&out));
}

#[test]
fn loop_over_the_remaining_input_ends_with_the_seed() {
    let Some(harness) = Harness::build("remaining_loop") else { return };
    assert_eq!(harness.observe(b""), "");
    assert_eq!(harness.observe(b"abcdefghi"), "abc 32767\ndef 32767\nghi 32767\n");
}

#[test]
fn pinned_calls_of_a_second_provider_are_reported() {
    let Some(harness) = Harness::build("two_providers") else { return };
    let out = harness.record(&[]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert_eq!(stderr(&out).matches("not the first one over the whole input").count(), 5, "{}", stderr(&out));
}

#[test]
fn endless_harness_is_stopped() {
    let Some(harness) = Harness::build("endless") else { return };
    let out = harness.record(&["-m", "1000"]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(stderr(&out).contains("size limit"), "{}", stderr(&out));
    assert!(!harness.0.join("input").exists());
}

#[test]
fn forced_values_are_encoded_exactly() {
    let Some(cxx) = compiler() else { return };
    let program = std::env::temp_dir().join(format!("fuzz-worst-case-encoding-{}", std::process::id()));
    succeed(
        Command::new(cxx)
            .args(["-std=c++17", "-include"])
            .arg(repo().join("recorder/recorder.h"))
            .arg(repo().join("tests/harness/encoding.cpp"))
            .arg("-o")
            .arg(&program),
    );
    let out = Command::new(&program).output().unwrap();
    let _ = fs::remove_file(&program);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
}

/// The number of runs that a search reports.
fn runs(out: &Output) -> u32 {
    let stderr = stderr(out);
    let (_, rest) = stderr.split_once("search: ").unwrap_or_else(|| panic!("{stderr}"));
    rest.split(' ').next().unwrap().parse().unwrap()
}

#[test]
fn search_finds_expensive_selectors() {
    let Some(harness) = Harness::build("selector") else { return };
    // The pinned selector takes its last case, and the other one the first.
    assert_eq!(harness.observe(b""), "work 0\n");

    let out = harness.record(&["-S"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stderr(&out).contains("checked: the input reproduces"), "{}", stderr(&out));
    assert!(stderr(&out).contains("the rewritten harness does not follow"), "{}", stderr(&out));
    assert_eq!(harness.run("original", "input"), "work 21\n", "{}", stderr(&out));
}

#[test]
fn search_stops_after_the_given_trials() {
    let Some(harness) = Harness::build("selector") else { return };
    fs::write(harness.0.join("seed"), b"abc").unwrap();
    for trials in [1, 2, 3, 7, 50, 51, 200, 1000] {
        let out = harness.record(&["-S", "--trials", &trials.to_string(), "-s", "seed", "-s", "original"]);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        // A single run is not enough to measure anything.
        assert!(runs(&out) <= trials.max(2), "{}", stderr(&out));
    }
    // Without -S, the option would have no effect.
    assert_eq!(harness.record(&["--trials", "50"]).status.code(), Some(1));
}

#[test]
fn search_goes_on_after_failed_runs() {
    // The loop only ends if its condition is not pinned to true.
    let Some(harness) = Harness::build("endless") else { return };
    let out = harness.record(&["-S", "-m", "1000"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stderr(&out).contains("seed (empty): no exact input"), "{}", stderr(&out));

    // Here every run fails, which ends like without a search.
    let Some(harness) = Harness::build("no_exact_input") else { return };
    let out = harness.record(&["-S"]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("input for the original harness is not exact"), "{}", stderr(&out));
}

/// Without time for more than one candidate, the search returns the seed.
#[test]
fn search_reproduces_the_seed() {
    let noise: Vec<u8> = (0..600u32).map(|i| (i * i / 7 + i * 13 + 5) as u8).collect();
    for name in ["values", "control_flow", "remaining_loop", "no_exact_input", "two_providers", "selector", "rounding"]
    {
        let Some(harness) = Harness::build(name) else { return };
        // The seed ends in all kinds of calls, or not at all.
        let mut seeds: Vec<&[u8]> = (1..75).map(|size| &noise[..size]).collect();
        seeds.extend([&noise[..], b"\\", b"ab\\", b"a\\\\"]);
        for seed in seeds {
            fs::write(harness.0.join("seed"), seed).unwrap();
            let out = harness.record(&["-S", "--trials", "2", "-s", "seed"]);
            assert_eq!(out.status.code(), Some(0), "{name} {seed:?}: {}", stderr(&out));
            assert!(stderr(&out).contains("checked: "), "{name} {seed:?}: {}", stderr(&out));
            assert_eq!(harness.run("original", "input"), harness.run("original", "seed"), "{name} {seed:?}");
        }
    }
}

/// The input for tests/harness/sequence.cpp that makes this many rounds of work.
fn sequence(rounds: usize) -> Vec<u8> {
    let key = 41u32;
    let mut bytes = key.to_be_bytes().to_vec();
    for _ in 0..rounds {
        for (state, operation) in [2, 5, 1, 6].into_iter().enumerate() {
            bytes.push(operation);
            bytes.extend((key as u16 + state as u16).to_be_bytes());
        }
    }
    // The harness reads them from the end.
    bytes.reverse();
    bytes
}

#[test]
fn search_keeps_and_repeats_the_work_of_a_seed() {
    let Some(harness) = Harness::build("sequence") else { return };
    fs::write(harness.0.join("bad"), b"abc").unwrap();
    fs::write(harness.0.join("good"), sequence(5)).unwrap();
    assert_eq!(harness.run("original", "good"), "rounds 20 work 5\n");

    let out = harness.record(&["-S", "--trials", "300", "-s", "bad", "-s", "good"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stderr(&out).contains("checked: the input reproduces"), "{}", stderr(&out));
    let printed = harness.run("original", "input");
    let work: u32 = printed.trim().rsplit(' ').next().unwrap().parse().unwrap();
    // The limit of the loop allows 50. That is ten times the work of the seed,
    // so noise cannot hide it, but it might make up for a round or two.
    assert!((40..=50).contains(&work), "{printed}{}", stderr(&out));
}

#[test]
fn search_rejects_inexact_recordings() {
    let Some(harness) = Harness::build("rounding") else { return };
    // No seed to follow, so every candidate has the pinned value.
    let out = harness.record(&["-S", "--trials", "100"]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("best cost 0.000 ms"), "{}", stderr(&out));

    fs::write(harness.0.join("seed"), b"abcdefghijkl").unwrap();
    let out = harness.record(&["-S", "--trials", "500", "-s", "seed"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stderr(&out).contains("seed seed: no exact input"), "{}", stderr(&out));
}
