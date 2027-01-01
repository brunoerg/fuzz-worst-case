//! fuzz-worst-case
//!
//! Rewrite a Bitcoin Core fuzz harness (`src/test/fuzz/*.cpp`) so that every
//! `FuzzedDataProvider` call that controls how much work the harness does is
//! pinned to its worst (most expensive) value. The result is a harness whose
//! single execution path mimics the slowest input the fuzzer could ever pick,
//! which is handy for profiling / spotting time bombs without having to wait
//! for the fuzzer to discover the bad input on its own.
//!
//! Transformations (string/comment-safe, receiver-name agnostic):
//!   LIMITED_WHILE(cond, N)                  -> LIMITED_WHILE(true, N)
//!   x.ConsumeBool()                         -> true
//!   x.ConsumeIntegral<T>()                  -> std::numeric_limits<T>::max()
//!   x.ConsumeIntegralInRange<T>(a, b)       -> static_cast<T>(b)
//!   x.ConsumeFloatingPoint<T>()             -> std::numeric_limits<T>::max()
//!   x.ConsumeFloatingPointInRange<T>(a, b)  -> static_cast<T>(b)
//!   x.ConsumeProbability<T>()               -> static_cast<T>(1)
//!   x.ConsumeEnum<T>()                      -> T::kMaxValue
//!
//! Other Consume* helpers (ConsumeBytes, ConsumeRandomLengthString, ...) are
//! left untouched: they turn raw bytes into data and have no obvious scalar
//! worst case.

use std::io::{ErrorKind, Write};
use std::process::ExitCode;

#[derive(Debug)]
struct Replacement {
    /// 1-based line number where the replaced span starts (for the report).
    line: usize,
    old: String,
    new: String,
}

struct Args {
    input: String,
    output: Option<String>,
    in_place: bool,
    quiet: bool,
}

fn print_usage() {
    eprintln!(
        "fuzz-worst-case — pin a fuzz harness's FuzzedDataProvider calls to their worst case\n\
\n\
USAGE:\n\
    fuzz-worst-case [OPTIONS] <HARNESS.cpp>\n\
\n\
OPTIONS:\n\
    -o, --output <FILE>   Write the rewritten harness to FILE (not the input)\n\
    -i, --in-place        Overwrite the harness in place (creates <FILE>.bak,\n\
                          which must not exist yet)\n\
    -q, --quiet           Do not print the change report to stderr\n\
    -h, --help            Show this help\n\
\n\
With no -o/-i the rewritten harness is printed to stdout and the report to stderr."
    );
}

fn parse_args() -> Result<Args, String> {
    let mut input: Option<String> = None;
    let mut output: Option<String> = None;
    let mut in_place = false;
    let mut quiet = false;

    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            "-i" | "--in-place" => in_place = true,
            "-q" | "--quiet" => quiet = true,
            "-o" | "--output" => {
                output = Some(it.next().ok_or("--output requires a file argument")?);
            }
            s if s.starts_with('-') && s.len() > 1 => {
                return Err(format!("unknown option: {s}"));
            }
            s => {
                if input.is_some() {
                    return Err(format!("unexpected extra argument: {s}"));
                }
                input = Some(s.to_string());
            }
        }
    }

    let input = input.ok_or("missing <HARNESS.cpp> argument")?;
    if in_place && output.is_some() {
        return Err("--in-place and --output are mutually exclusive".to_string());
    }
    Ok(Args { input, output, in_place, quiet })
}

/// Is the `'` at index `i` a C++ digit separator (e.g. `4'040'000`) rather than
/// the opening of a character literal? A separator sits between two hex digits.
fn is_digit_separator(s: &[u8], i: usize) -> bool {
    i > 0
        && i + 1 < s.len()
        && s[i - 1].is_ascii_hexdigit()
        && s[i + 1].is_ascii_hexdigit()
}

fn is_ident_start(c: u8) -> bool {
    c == b'_' || c.is_ascii_alphabetic()
}
fn is_ident_char(c: u8) -> bool {
    c == b'_' || c.is_ascii_alphanumeric()
}

/// Given that `s[open]` is an opening delimiter, return the index of the
/// matching closing delimiter, skipping nested () [] {}, strings, chars and
/// comments. Returns None if unbalanced.
fn match_delim(s: &[u8], open: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut i = open;
    while i < s.len() {
        let c = s[i];
        match c {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            b'"' => {
                i = skip_string(s, i);
                continue;
            }
            b'\'' if !is_digit_separator(s, i) => {
                i = skip_char(s, i);
                continue;
            }
            b'/' if i + 1 < s.len() && s[i + 1] == b'/' => {
                i = skip_line_comment(s, i);
                continue;
            }
            b'/' if i + 1 < s.len() && s[i + 1] == b'*' => {
                i = skip_block_comment(s, i);
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Given `s[open] == '<'`, return index of the matching '>' by angle-bracket
/// depth. Bails out (None) on `;` or `)` which can never appear inside a real
/// template argument list, guarding against mistaking `a < b` for a template.
fn match_angle(s: &[u8], open: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut i = open;
    while i < s.len() {
        match s[i] {
            b'<' => depth += 1,
            b'>' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            b';' | b')' | b'{' | b'}' => return None,
            _ => {}
        }
        i += 1;
    }
    None
}

fn skip_string(s: &[u8], start: usize) -> usize {
    // start points at opening '"'. Handle simple escapes (not raw strings).
    let mut i = start + 1;
    while i < s.len() {
        match s[i] {
            b'\\' => i += 2,
            b'"' => return i + 1,
            _ => i += 1,
        }
    }
    s.len() // unterminated; an escape may have stepped past the end
}

fn skip_char(s: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    while i < s.len() {
        match s[i] {
            b'\\' => i += 2,
            b'\'' => return i + 1,
            _ => i += 1,
        }
    }
    s.len() // unterminated; an escape may have stepped past the end
}

fn skip_line_comment(s: &[u8], start: usize) -> usize {
    let mut i = start + 2;
    while i < s.len() && s[i] != b'\n' {
        i += 1;
    }
    i
}

fn skip_block_comment(s: &[u8], start: usize) -> usize {
    let mut i = start + 2;
    while i + 1 < s.len() {
        if s[i] == b'*' && s[i + 1] == b'/' {
            return i + 2;
        }
        i += 1;
    }
    s.len()
}

/// Split a comma-separated list (the inside of a `(...)`) on top-level commas.
///
/// Only `()[]{}` count toward nesting depth; `<`/`>` are deliberately ignored
/// because in this context they are overwhelmingly comparison operators
/// (`remaining_bytes() > 0`) rather than template brackets. Template argument
/// lists are parsed separately via `match_angle`, so a comma inside a template
/// *value* (e.g. `std::map<int,int>`) is the only thing this would mis-split,
/// which essentially never occurs as a Consume argument.
fn split_top_level_commas(inner: &str) -> Vec<String> {
    let b = inner.as_bytes();
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'"' => {
                i = skip_string(b, i);
                continue;
            }
            b'\'' if !is_digit_separator(b, i) => {
                i = skip_char(b, i);
                continue;
            }
            b',' if depth == 0 => {
                parts.push(inner[start..i].trim().to_string());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(inner[start..].trim().to_string());
    parts
}

/// A Consume* call located in the source, with its component spans resolved.
struct ConsumeCall {
    name: String,
    template: Option<String>, // inner of <...>, trimmed
    args: Vec<String>,
    /// byte offset just past the closing ')' of the argument list.
    end: usize,
}

/// Try to parse a `Consume...` call beginning at `name_start` (index of the
/// first letter of the identifier). Returns None if it is not followed by a
/// well-formed `(...)` (optionally preceded by `<...>`).
fn parse_consume_call(s: &[u8], name_start: usize) -> Option<ConsumeCall> {
    let mut i = name_start;
    while i < s.len() && is_ident_char(s[i]) {
        i += 1;
    }
    let name = std::str::from_utf8(&s[name_start..i]).ok()?.to_string();

    // optional template
    let mut j = i;
    while j < s.len() && s[j].is_ascii_whitespace() {
        j += 1;
    }
    let mut template = None;
    if j < s.len() && s[j] == b'<' {
        let close = match_angle(s, j)?;
        template = Some(std::str::from_utf8(&s[j + 1..close]).ok()?.trim().to_string());
        j = close + 1;
        while j < s.len() && s[j].is_ascii_whitespace() {
            j += 1;
        }
    }

    // argument list
    if j >= s.len() || s[j] != b'(' {
        return None;
    }
    let close = match_delim(s, j)?;
    let inner = std::str::from_utf8(&s[j + 1..close]).ok()?;
    let args = if inner.trim().is_empty() {
        Vec::new()
    } else {
        split_top_level_commas(inner)
    };

    Some(ConsumeCall { name, template, args, end: close + 1 })
}

/// Compute the worst-case replacement text for a parsed Consume call, or None
/// if this Consume* helper has no scalar worst case we can express.
fn worst_case(call: &ConsumeCall) -> Option<String> {
    let t = call.template.as_deref();
    match call.name.as_str() {
        "ConsumeBool" => Some("true".to_string()),
        "ConsumeIntegral" | "ConsumeFloatingPoint" => {
            let t = t?;
            Some(format!("std::numeric_limits<{t}>::max()"))
        }
        "ConsumeIntegralInRange" | "ConsumeFloatingPointInRange" => {
            let hi = call.args.get(1)?;
            match t {
                Some(t) => Some(format!("static_cast<{t}>({hi})")),
                None => Some(format!("({hi})")),
            }
        }
        "ConsumeProbability" => {
            let t = t?;
            Some(format!("static_cast<{t}>(1)"))
        }
        "ConsumeEnum" => {
            let t = t?;
            Some(format!("{t}::kMaxValue"))
        }
        _ => None,
    }
}

/// Rewrite `src`, returning the new source and the list of replacements made.
fn transform(src: &str) -> (String, Vec<Replacement>) {
    let s = src.as_bytes();
    let mut out = String::with_capacity(src.len() + 64);
    let mut reps: Vec<Replacement> = Vec::new();
    // running line counter for `out`'s current write position == s[i]
    let mut line = 1usize;
    let mut i = 0usize;

    // helper to push a verbatim byte range to out while counting newlines
    macro_rules! push_range {
        ($from:expr, $to:expr) => {{
            for &c in &s[$from..$to] {
                if c == b'\n' {
                    line += 1;
                }
            }
            out.push_str(std::str::from_utf8(&s[$from..$to]).unwrap_or(""));
        }};
    }

    while i < s.len() {
        let c = s[i];

        // skip & copy comments / string / char literals verbatim
        if c == b'/' && i + 1 < s.len() && s[i + 1] == b'/' {
            let end = skip_line_comment(s, i);
            push_range!(i, end);
            i = end;
            continue;
        }
        if c == b'/' && i + 1 < s.len() && s[i + 1] == b'*' {
            let end = skip_block_comment(s, i);
            push_range!(i, end);
            i = end;
            continue;
        }
        if c == b'"' {
            let end = skip_string(s, i);
            push_range!(i, end);
            i = end;
            continue;
        }
        if c == b'\'' && !is_digit_separator(s, i) {
            let end = skip_char(s, i);
            push_range!(i, end);
            i = end;
            continue;
        }

        // identifier: detect LIMITED_WHILE; otherwise copy verbatim. Detecting
        // identifiers as a unit prevents matching `.Consume...` substrings that
        // are part of a larger token.
        if is_ident_start(c) && (i == 0 || !is_ident_char(s[i - 1])) {
            let mut j = i;
            while j < s.len() && is_ident_char(s[j]) {
                j += 1;
            }
            let word = &src[i..j];
            if word == "LIMITED_WHILE" {
                if let Some(rep) = try_limited_while(s, i, j, line) {
                    out.push_str(&rep.new);
                    i = rep.start_advance;
                    line = rep.line_after;
                    reps.push(rep.replacement);
                    continue;
                }
            }
            push_range!(i, j);
            i = j;
            continue;
        }

        // accessor `.` or `->` possibly introducing a Consume call
        let accessor_len = if c == b'.' && !(i + 1 < s.len() && s[i + 1] == b'.') {
            1
        } else if c == b'-' && i + 1 < s.len() && s[i + 1] == b'>' {
            2
        } else {
            0
        };
        if accessor_len > 0 {
            let name_start = i + accessor_len;
            if name_start < s.len()
                && is_ident_start(s[name_start])
                && src[name_start..].starts_with("Consume")
            {
                if let Some(call) = parse_consume_call(s, name_start) {
                    if let Some(new_text) = worst_case(&call) {
                        // The receiver identifier was already written to `out`.
                        // Strip "<ws>receiver" so the call becomes a literal.
                        let trimmed = out.trim_end_matches([' ', '\t']);
                        let recv_len = trimmed
                            .as_bytes()
                            .iter()
                            .rev()
                            .take_while(|&&b| is_ident_char(b))
                            .count();
                        // Only rewrite when the receiver is a plain identifier
                        // (e.g. `fdp`). Complex receivers like `foo().Consume...`
                        // are left untouched to stay safe.
                        if recv_len > 0 {
                            let new_out_len = trimmed.len() - recv_len;
                            let receiver = out[new_out_len..].to_string();
                            out.truncate(new_out_len);
                            let old = format!("{}{}{}", receiver, accessor_str(accessor_len), &src[name_start..call.end]);
                            out.push_str(&new_text);
                            reps.push(Replacement {
                                line,
                                old,
                                new: new_text,
                            });
                            // count newlines we skipped over inside the call args
                            for &b in &s[i..call.end] {
                                if b == b'\n' {
                                    line += 1;
                                }
                            }
                            i = call.end;
                            continue;
                        }
                    }
                }
            }
            // not a transformable Consume call: copy the accessor verbatim
            push_range!(i, i + accessor_len);
            i += accessor_len;
            continue;
        }

        // default: copy one character, keeping multi-byte UTF-8 intact
        let mut end = i + 1;
        while !src.is_char_boundary(end) {
            end += 1;
        }
        push_range!(i, end);
        i = end;
    }

    (out, reps)
}

fn accessor_str(len: usize) -> &'static str {
    if len == 2 {
        "->"
    } else {
        "."
    }
}

struct LimitedWhileRewrite {
    new: String,
    start_advance: usize,
    line_after: usize,
    replacement: Replacement,
}

/// `name_start..name_end` spans the `LIMITED_WHILE` token. Rewrite the first
/// macro argument (the loop condition) to `true`.
fn try_limited_while(s: &[u8], name_start: usize, name_end: usize, line: usize) -> Option<LimitedWhileRewrite> {
    let mut j = name_end;
    while j < s.len() && s[j].is_ascii_whitespace() {
        j += 1;
    }
    if j >= s.len() || s[j] != b'(' {
        return None;
    }
    let close = match_delim(s, j)?;
    let inner = std::str::from_utf8(&s[j + 1..close]).ok()?;
    let parts = split_top_level_commas(inner);
    if parts.len() < 2 {
        return None; // not the 2-arg macro we expect
    }
    // keep everything except the first arg, which becomes `true`
    let rest = parts[1..].join(", ");
    let new = format!("LIMITED_WHILE(true, {rest})");

    let mut line_after = line;
    for &b in &s[name_start..close + 1] {
        if b == b'\n' {
            line_after += 1;
        }
    }
    let old = std::str::from_utf8(&s[name_start..close + 1]).ok()?.to_string();
    Some(LimitedWhileRewrite {
        new: new.clone(),
        start_advance: close + 1,
        line_after,
        replacement: Replacement { line, old, new },
    })
}

fn print_report(reps: &[Replacement], path: &str) {
    if reps.is_empty() {
        eprintln!("fuzz-worst-case: no transformable patterns found in {path}");
        return;
    }
    eprintln!("fuzz-worst-case: {} replacement(s) in {path}", reps.len());
    for r in reps {
        let old = collapse_ws(&r.old);
        let new = collapse_ws(&r.new);
        eprintln!("  L{:<5} {}  ->  {}", r.line, truncate(&old, 60), truncate(&new, 60));
    }
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}
fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let head: String = s.chars().take(n - 1).collect();
        format!("{head}…")
    }
}

/// Write the backup, refusing to replace anything already at that path.
fn write_backup(path: &str, contents: &str) -> Result<(), String> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| match e.kind() {
            ErrorKind::AlreadyExists => {
                format!("backup {path} already exists; move or remove it before using --in-place")
            }
            _ => format!("cannot write backup {path}: {e}"),
        })?;
    file.write_all(contents.as_bytes())
        .map_err(|e| format!("cannot write backup {path}: {e}"))
}

/// Do both paths name the same existing file, possibly through a link?
fn is_same_file(a: &str, b: &str) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(a), Ok(b)) = (std::fs::metadata(a), std::fs::metadata(b)) {
            return a.dev() == b.dev() && a.ino() == b.ino();
        }
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    let src = std::fs::read_to_string(&args.input)
        .map_err(|e| format!("cannot read {}: {e}", args.input))?;

    if let Some(o) = &args.output {
        if is_same_file(&args.input, o) {
            return Err(format!("output {o} is the same file as the input; use --in-place to overwrite it"));
        }
    }

    let (out, reps) = transform(&src);

    if !args.quiet {
        print_report(&reps, &args.input);
    }

    if args.in_place {
        let backup = format!("{}.bak", args.input);
        write_backup(&backup, &src)?;
        std::fs::write(&args.input, &out).map_err(|e| format!("cannot write {}: {e}", args.input))?;
        if !args.quiet {
            eprintln!("fuzz-worst-case: wrote {} (backup at {})", args.input, backup);
        }
    } else if let Some(o) = &args.output {
        std::fs::write(o, &out).map_err(|e| format!("cannot write {o}: {e}"))?;
        if !args.quiet {
            eprintln!("fuzz-worst-case: wrote {o}");
        }
    } else {
        print!("{out}");
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(src: &str) -> String {
        transform(src).0
    }

    #[test]
    fn consume_bool() {
        assert_eq!(t("if (fdp.ConsumeBool()) {}"), "if (true) {}");
    }

    #[test]
    fn consume_integral() {
        assert_eq!(
            t("auto x = provider.ConsumeIntegral<uint32_t>();"),
            "auto x = std::numeric_limits<uint32_t>::max();"
        );
    }

    #[test]
    fn consume_in_range() {
        assert_eq!(
            t("auto n = fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, sz - 1);"),
            "auto n = static_cast<size_t>(sz - 1);"
        );
    }

    #[test]
    fn nested_call_in_range_arg() {
        assert_eq!(
            t("a = fdp.ConsumeIntegralInRange<int>(0, f(g(1, 2), 3));"),
            "a = static_cast<int>(f(g(1, 2), 3));"
        );
    }

    #[test]
    fn limited_while_basic() {
        assert_eq!(
            t("LIMITED_WHILE(fdp.ConsumeBool(), 100) {"),
            "LIMITED_WHILE(true, 100) {"
        );
    }

    #[test]
    fn limited_while_remaining_bytes() {
        assert_eq!(
            t("LIMITED_WHILE(fuzzed_data_provider.remaining_bytes() > 0, 3000)\n{"),
            "LIMITED_WHILE(true, 3000)\n{"
        );
    }

    #[test]
    fn pointer_accessor() {
        assert_eq!(t("x = p->ConsumeBool();"), "x = true;");
    }

    #[test]
    fn leaves_strings_and_comments_alone() {
        let s = "// fdp.ConsumeBool()\nconst char* z = \"fdp.ConsumeBool()\";";
        assert_eq!(t(s), s);
    }

    #[test]
    fn leaves_unknown_consume_alone() {
        let s = "auto v = fdp.ConsumeRandomLengthString(32);";
        assert_eq!(t(s), s);
    }

    #[test]
    fn enum_and_probability() {
        assert_eq!(t("auto e = fdp.ConsumeEnum<MyEnum>();"), "auto e = MyEnum::kMaxValue;");
        assert_eq!(
            t("auto p = fdp.ConsumeProbability<double>();"),
            "auto p = static_cast<double>(1);"
        );
    }

    #[test]
    fn digit_separators_in_args() {
        // The `'` digit separators must not be mistaken for char literals.
        assert_eq!(
            t("auto n = fdp.ConsumeIntegralInRange<unsigned int>(num_peers, 6'000);"),
            "auto n = static_cast<unsigned int>(6'000);"
        );
        assert_eq!(
            t("LIMITED_WHILE(outpoints.size() < 200'000 && fdp.ConsumeBool(), 1000) {"),
            "LIMITED_WHILE(true, 1000) {"
        );
    }

    #[test]
    fn char_literal_still_skipped() {
        let s = "if (c == ',') { x = fdp.ConsumeBool(); }";
        assert_eq!(t(s), "if (c == ',') { x = true; }");
    }

    #[test]
    fn non_ascii_source_is_copied_unchanged() {
        let s = "int caf\u{e9} = 1; \u{65e5}\u{672c} // \u{e9}\nauto z = \"\u{e9}\";\u{1f600}";
        assert_eq!(t(s), s);
        assert_eq!(t("\u{e9} = fdp.ConsumeBool();"), "\u{e9} = true;");
    }

    #[test]
    fn unterminated_literals_do_not_panic() {
        for s in ["x = \"abc", "x = \"abc\\", "x = \"", "x = 'a", "x = '\\", "x = '", "f(\"\\", "f('\\"] {
            assert_eq!(t(s), s);
            // The same literal inside an argument list.
            for call in ["fdp.ConsumeIntegralInRange<int>(0, ", "LIMITED_WHILE(a, "] {
                let s = format!("{call}{s}");
                assert_eq!(t(&s), s);
            }
        }
    }

    #[test]
    fn template_with_nested_angles() {
        assert_eq!(
            t("auto m = fdp.ConsumeIntegralInRange<std::map<int,int>::size_type>(0, 9);"),
            "auto m = static_cast<std::map<int,int>::size_type>(9);"
        );
    }
}
