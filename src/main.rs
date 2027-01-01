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
//!   LIMITED_WHILE(x.remaining_bytes() > 0, N) -> LIMITED_WHILE(true, N)
//!   x.ConsumeBool()                         -> true
//!   x.ConsumeIntegral<T>()                  -> std::numeric_limits<T>::max()
//!   x.ConsumeIntegralInRange<T>(a, b)       -> static_cast<T>(b)
//!   x.ConsumeFloatingPoint<T>()             -> std::numeric_limits<T>::max()
//!   x.ConsumeFloatingPointInRange<T>(a, b)  -> static_cast<T>(b)
//!   x.ConsumeProbability<T>()               -> static_cast<T>(1)
//!   x.ConsumeEnum<T>()                      -> T::kMaxValue
//!
//! The rest of a LIMITED_WHILE condition is kept: those guards depend on the
//! state of the harness, and no input can bypass them.
//!
//! Other Consume* helpers (ConsumeBytes, ConsumeRandomLengthString, ...) are
//! left untouched: they turn raw bytes into data and have no obvious scalar
//! worst case.
//!
//! With --record, the same calls are renamed instead (`x.PinBool()`). Compiled
//! with recorder/recorder.h, that copy writes the input which makes the original
//! harness take the path of the rewritten one.

use std::collections::HashMap;
use std::io::{ErrorKind, Write};
use std::ops::Range;
use std::process::ExitCode;

#[derive(Debug)]
struct Replacement {
    /// 1-based line number where the replaced span starts (for the report).
    line: usize,
    old: String,
    new: String,
}

#[derive(Debug, PartialEq)]
enum WarningKind {
    /// A call that looks transformable but was left unchanged.
    Skipped,
    /// A call that was pinned, which may not give the worst case.
    Pinned,
}

#[derive(Debug)]
struct Warning {
    kind: WarningKind,
    line: usize,
    what: String,
    reason: String,
}

struct Args {
    input: String,
    output: Option<String>,
    in_place: bool,
    record: bool,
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
    -r, --record          Write a copy that records its input instead, to be\n\
                          compiled with recorder/recorder.h (see README.md)\n\
    -q, --quiet           Do not print the change report and warnings to stderr\n\
    -h, --help            Show this help\n\
\n\
With no -o/-i the rewritten harness is printed to stdout and the report to stderr.\n\
Calls that should have been rewritten but were not are reported as warnings, and\n\
so are calls whose pinned value may not give the worst case."
    );
}

fn parse_args() -> Result<Args, String> {
    let mut input: Option<String> = None;
    let mut output: Option<String> = None;
    let mut in_place = false;
    let mut record = false;
    let mut quiet = false;

    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            "-i" | "--in-place" => in_place = true,
            "-r" | "--record" => record = true,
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
    Ok(Args { input, output, in_place, record, quiet })
}

fn is_ident_start(c: u8) -> bool {
    // Bytes >= 128 belong to UTF-8 encoded characters, which C++ allows in
    // identifiers. This also keeps token boundaries on character boundaries.
    c == b'_' || c.is_ascii_alphabetic() || c >= 128
}
fn is_ident_char(c: u8) -> bool {
    is_ident_start(c) || c.is_ascii_digit()
}

/// Given that `s[start]` opens a string or char literal, return the offset just
/// past its closing quote, or None if it is unterminated. Handles simple
/// escapes (not raw strings).
fn skip_quoted(s: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    while i < s.len() {
        match s[i] {
            b'\\' => i += 2,
            c if c == s[start] => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

/// Return the offset just past a number. It covers digit separators
/// (`4'040'000`), so those are not mistaken for char literals.
fn skip_number(s: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < s.len() {
        match s[i] {
            b'.' => i += 1,
            b'\'' if i + 1 < s.len() && is_ident_char(s[i + 1]) => i += 2,
            c if is_ident_char(c) => i += 1,
            _ => break,
        }
    }
    i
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

/// Multi-character operators that must stay whole: the accessors, those
/// containing a `<` or `>` that is not a template bracket, and those looked for
/// in conditions. `>>` is left as two tokens because it can close two template
/// argument lists.
const OPERATORS: [&str; 10] = ["<=>", "...", "->", "::", "<<", "<=", ">=", "&&", "||", "!="];

/// A C++ token. Comments and whitespace are not tokens.
struct Token {
    start: usize,
    end: usize,
    /// 1-based line number of `start`.
    line: usize,
    is_ident: bool,
    /// Part of a preprocessor directive, such as a macro definition.
    in_directive: bool,
}

/// Tokenize `src`. An unterminated string or char literal extends to the end of
/// the file; its line is returned as the second value.
fn tokenize(src: &str) -> (Vec<Token>, Option<usize>) {
    let s = src.as_bytes();
    let mut toks = Vec::new();
    let mut unterminated = None;
    let mut line = 1usize;
    let mut at_line_start = true; // only whitespace and comments so far
    let mut in_directive = false;
    let mut i = 0usize;
    while i < s.len() {
        let c = s[i];
        if c == b'\n' {
            at_line_start = true;
            // A directive ends with its line, unless a backslash continues it.
            let before = src[..i].strip_suffix('\r').unwrap_or(&src[..i]);
            in_directive &= before.ends_with('\\');
        }
        let mut is_token = true;
        let end = if c.is_ascii_whitespace() {
            is_token = false;
            i + 1
        } else if src[i..].starts_with("//") {
            is_token = false;
            skip_line_comment(s, i)
        } else if src[i..].starts_with("/*") {
            is_token = false;
            skip_block_comment(s, i)
        } else if c == b'"' || c == b'\'' {
            skip_quoted(s, i).unwrap_or_else(|| {
                unterminated = Some(line);
                s.len()
            })
        } else if c.is_ascii_digit() {
            skip_number(s, i)
        } else if is_ident_start(c) {
            i + s[i..].iter().take_while(|&&b| is_ident_char(b)).count()
        } else {
            i + OPERATORS.iter().find(|op| src[i..].starts_with(**op)).map_or(1, |op| op.len())
        };
        if is_token {
            in_directive |= at_line_start && c == b'#';
            at_line_start = false;
            toks.push(Token { start: i, end, line, is_ident: is_ident_start(c), in_directive });
        }
        line += s[i..end].iter().filter(|&&b| b == b'\n').count();
        i = end;
    }
    (toks, unterminated)
}

/// Is `name` a Consume* helper with a scalar worst case?
fn is_scalar_consume(name: &str) -> bool {
    matches!(
        name,
        "ConsumeBool"
            | "ConsumeIntegral"
            | "ConsumeIntegralInRange"
            | "ConsumeFloatingPoint"
            | "ConsumeFloatingPointInRange"
            | "ConsumeProbability"
            | "ConsumeEnum"
    )
}

/// Keywords that can directly precede an expression, so are never part of a
/// receiver.
fn is_keyword(word: &str) -> bool {
    matches!(
        word,
        "return"
            | "co_return"
            | "co_yield"
            | "co_await"
            | "throw"
            | "case"
            | "else"
            | "do"
            | "template"
            | "new"
            | "delete"
            | "sizeof"
            | "and"
            | "or"
            | "not"
            | "xor"
            | "bitand"
            | "bitor"
            | "compl"
    )
}

/// A rewrite of one call. `first`, `last` and `kept` are token indices.
struct Rewrite {
    first: usize,
    /// The closing `)`.
    last: usize,
    new: String,
    /// The argument that is carried over into `new`.
    kept: Range<usize>,
    /// The argument that is not.
    dropped: Range<usize>,
}

struct Source<'a> {
    src: &'a str,
    toks: Vec<Token>,
}

impl<'a> Source<'a> {
    /// Text of token `i`, or "" past the end.
    fn text(&self, i: usize) -> &'a str {
        self.toks.get(i).map_or("", |t| &self.src[t.start..t.end])
    }

    /// Source text covered by a range of tokens, without surrounding comments.
    fn span(&self, r: &Range<usize>) -> &'a str {
        if r.is_empty() {
            return "";
        }
        &self.src[self.toks[r.start].start..self.toks[r.end - 1].end]
    }

    /// Given that token `open` is an opening delimiter, return the matching
    /// closing one, or None if unbalanced.
    fn match_delim(&self, open: usize) -> Option<usize> {
        let mut depth = 0usize;
        for i in open..self.toks.len() {
            match self.text(i) {
                "(" | "[" | "{" => depth += 1,
                ")" | "]" | "}" => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// Given that token `open` is `<`, return the matching `>`. Bails out
    /// (None) on tokens which can never appear inside a real template argument
    /// list, guarding against mistaking `a < b` for a template.
    fn match_angle(&self, open: usize) -> Option<usize> {
        let mut depth = 0usize;
        let mut i = open;
        while i < self.toks.len() {
            match self.text(i) {
                // `decltype(a.b)`, `(x > 1)`, `T{}`: brackets in here are not ours
                "(" | "[" | "{" => i = self.match_delim(i)?,
                "<" => depth += 1,
                ">" => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                ";" | ")" | "]" | "}" => return None,
                _ => {}
            }
            i += 1;
        }
        None
    }

    /// Split the tokens inside a `(...)` on top-level commas.
    ///
    /// A `<` after a name is taken as a template bracket if it has a matching
    /// `>` before the end. That can misread `a < b, c > d` as one argument, but
    /// the caller then sees the wrong number of arguments and skips the call.
    fn split_args(&self, inner: Range<usize>) -> Vec<Range<usize>> {
        if inner.is_empty() {
            return Vec::new();
        }
        let mut parts = Vec::new();
        let mut start = inner.start;
        let mut i = inner.start;
        while i < inner.end {
            match self.text(i) {
                // `inner` is balanced, so the closing one is always found.
                "(" | "[" | "{" => i = self.match_delim(i).unwrap_or(i),
                "<" if i > inner.start && self.toks[i - 1].is_ident => i = self.match_angle(i).unwrap_or(i),
                "," => {
                    parts.push(start..i);
                    start = i + 1;
                }
                _ => {}
            }
            i += 1;
        }
        parts.push(start..inner.end);
        parts
    }

    /// Parse the argument list opening at token `open`, which must hold exactly
    /// `expected` arguments. Returns them and the closing `)`.
    fn parse_args(&self, open: usize, expected: usize) -> Result<(Vec<Range<usize>>, usize), String> {
        if self.text(open) != "(" {
            return Err("no argument list found".to_string());
        }
        let close = self.match_delim(open).ok_or("unbalanced argument list")?;
        let args = self.split_args(open + 1..close);
        if args.len() != expected {
            return Err(format!("expected {expected} argument(s), found {}", args.len()));
        }
        if args.iter().any(|a| a.is_empty()) {
            return Err("empty argument".to_string());
        }
        Ok((args, close))
    }

    /// Does token `i` look like the start of a call we are meant to rewrite?
    fn is_candidate(&self, i: usize) -> bool {
        let name = self.text(i);
        let next = self.text(i + 1);
        (name == "LIMITED_WHILE" && next == "(") || (is_scalar_consume(name) && (next == "(" || next == "<"))
    }

    /// Find the first token of the receiver chain (`a->b.c`, `ns::fdp`) of the
    /// member call whose name is token `name`.
    fn receiver_start(&self, name: usize) -> Result<usize, String> {
        if name == 0 || !matches!(self.text(name - 1), "." | "->") {
            return Err("not called through `.` or `->`".to_string());
        }
        // Walk back over `identifier accessor` pairs.
        let mut accessor = name - 1;
        loop {
            let before = accessor.checked_sub(1);
            match before {
                Some(id) if self.toks[id].is_ident && !is_keyword(self.text(id)) => {
                    if id == 0 || !matches!(self.text(id - 1), "." | "->" | "::") {
                        return Ok(id);
                    }
                    accessor = id - 1;
                }
                // A leading `::`, unless it qualifies something like `T<int>`.
                _ if self.text(accessor) == "::"
                    && !before.is_some_and(|b| matches!(self.text(b), ">" | ")" | "]")) =>
                {
                    return Ok(accessor);
                }
                _ => return Err("receiver is not a plain chain of names".to_string()),
            }
        }
    }

    /// Replace a Consume* call, including its receiver, by its worst case.
    fn rewrite_consume(&self, name: usize) -> Result<Rewrite, String> {
        let first = self.receiver_start(name)?;
        let mut open = name + 1;
        let mut template = None;
        if self.text(open) == "<" {
            let close = self.match_angle(open).ok_or("cannot parse the template arguments")?;
            template = Some(self.span(&(open + 1..close))).filter(|t| !t.is_empty());
            open = close + 1;
        }
        let in_range = self.text(name).ends_with("InRange");
        let (args, last) = self.parse_args(open, if in_range { 2 } else { 0 })?;
        let explicit = template.ok_or("no explicit template argument");
        let (mut kept, mut dropped) = (last..last, last..last);
        let new = match self.text(name) {
            "ConsumeBool" => "true".to_string(),
            "ConsumeIntegral" | "ConsumeFloatingPoint" => format!("std::numeric_limits<{}>::max()", explicit?),
            "ConsumeProbability" => format!("static_cast<{}>(1)", explicit?),
            "ConsumeEnum" => format!("{}::kMaxValue", explicit?),
            _ => {
                (dropped, kept) = (args[0].clone(), args[1].clone());
                let hi = self.span(&kept);
                match template {
                    Some(t) => format!("static_cast<{t}>({hi})"),
                    None => format!("({hi})"),
                }
            }
        };
        Ok(Rewrite { first, last, new, kept, dropped })
    }

    /// The call that stands for the rewrite `rw` of the call at token `name` in
    /// a recording harness: the same one, under the name that recorder.h uses.
    fn recording_call(&self, rw: &Rewrite, name: usize) -> String {
        let receiver = &self.src[self.toks[rw.first].start..self.toks[name].start];
        match self.text(name).strip_prefix("Consume") {
            Some(kind) => {
                let arguments = &self.src[self.toks[name].end..self.toks[rw.last].end];
                format!("{receiver}Pin{kind}{arguments}")
            }
            None => format!("{receiver}PinInputLeft()"), // remaining_bytes() > 0
        }
    }

    /// Find the condition of the LIMITED_WHILE at token `name`.
    fn limited_while_condition(&self, name: usize) -> Result<Range<usize>, String> {
        let (args, _) = self.parse_args(name + 1, 2)?;
        Ok(args[0].clone())
    }

    /// Split a condition into the terms joined by `&&` and `||`, looking inside
    /// parentheses and negations. The flag tells whether the term being true
    /// helps the condition to be true (false below an odd number of `!`).
    fn condition_terms(&self, cond: Range<usize>, positive: bool) -> Vec<(Range<usize>, bool)> {
        let mut parts = Vec::new();
        let mut start = cond.start;
        let mut i = cond.start;
        while i < cond.end {
            match self.text(i) {
                "(" | "[" | "{" => i = self.match_delim(i).unwrap_or(i),
                "&&" | "||" | "and" | "or" => {
                    parts.push(start..i);
                    start = i + 1;
                }
                "?" => return vec![(cond, positive)], // `a ? b : c && d`
                _ => {}
            }
            i += 1;
        }
        parts.push(start..cond.end);
        if parts.len() > 1 {
            return parts.into_iter().flat_map(|p| self.condition_terms(p, positive)).collect();
        }
        match self.text(cond.start) {
            _ if cond.is_empty() => Vec::new(),
            "!" | "not" => self.condition_terms(cond.start + 1..cond.end, !positive),
            "(" if self.match_delim(cond.start) == Some(cond.end - 1) => {
                self.condition_terms(cond.start + 1..cond.end - 1, positive)
            }
            _ => vec![(cond, positive)],
        }
    }

    /// If `term` starts with the call `receiver.name()`, return the token of
    /// `name` and the tokens that follow the call.
    fn leading_call(&self, term: &Range<usize>, name: &str) -> Option<(usize, Range<usize>)> {
        let i = term.clone().find(|&i| self.text(i) == name)?;
        let is_call = self.text(i + 1) == "(" && self.text(i + 2) == ")" && i + 3 <= term.end;
        (is_call && self.receiver_start(i) == Ok(term.start)).then_some((i, i + 3..term.end))
    }

    /// Find the checks in a LIMITED_WHILE condition that only ask for more
    /// input, and replace them by `true`. They are keyed by the token of
    /// `remaining_bytes`.
    ///
    /// Every pinned value assumes that the input has not run out, because an
    /// exhausted provider returns the minimum instead. These checks state the
    /// same assumption, so an input long enough for the pinned values also
    /// passes them, and the loop ends at its limit or at another guard.
    fn input_left_checks(&self, cond: &Range<usize>) -> HashMap<usize, Rewrite> {
        let mut checks = HashMap::new();
        for (term, positive) in self.condition_terms(cond.clone(), true) {
            if let Some((name, rest)) = self.leading_call(&term, "remaining_bytes") {
                let rest: Vec<_> = rest.map(|i| self.text(i)).collect();
                if positive && matches!(rest[..], [] | [">" | "!=", "0"]) {
                    let (first, last) = (term.start, term.end - 1);
                    let new = "true".to_string();
                    checks.insert(name, Rewrite { first, last, new, kept: last..last, dropped: last..last });
                }
            }
        }
        checks
    }

    /// Token past the statement starting at token `i`. An unbraced statement is
    /// taken to end at its first `;`.
    fn statement_end(&self, mut i: usize) -> Option<usize> {
        if self.text(i) == "{" {
            return Some(self.match_delim(i)? + 1);
        }
        while i < self.toks.len() {
            match self.text(i) {
                "(" | "[" | "{" => i = self.match_delim(i)?,
                ";" => return Some(i + 1),
                _ => {}
            }
            i += 1;
        }
        None
    }

    /// The keyword that leaves the enclosing block, if the statement at token
    /// `i` starts with one.
    fn leading_jump(&self, mut i: usize) -> Option<&'a str> {
        while self.text(i) == "{" {
            i += 1;
        }
        let word = self.text(i);
        matches!(word, "continue" | "return" | "break" | "goto" | "throw" | "co_return").then_some(word)
    }

    /// Warnings about the ConsumeBool() calls that decide the `if` at token
    /// `name`, for the case that they are pinned to true.
    fn if_warnings(&self, name: usize) -> Option<Vec<(usize, String)>> {
        let close = self.match_delim(name + 1).filter(|_| self.text(name + 1) == "(")?;
        let mut body = close + 1;
        while self.text(body) == "[" {
            body = self.match_delim(body)? + 1; // [[likely]]
        }
        let jump = self.leading_jump(body);
        let other = self.statement_end(body).filter(|&e| self.text(e) == "else").map(|e| e + 1);
        let other_jump = other.and_then(|o| self.leading_jump(o));

        let calls = self.deciding_bools(name + 2..close);
        let warnings = calls.into_iter().filter_map(|(call, positive)| {
            let reason = match (positive, jump, other) {
                (true, Some(jump), _) => format!("selects the `{jump}`, which skips work"),
                (false, None, None) => "the body of this `if` is skipped".to_string(),
                (false, None, Some(_)) => format!("selects the `{}`, which skips work", other_jump?),
                _ => return None,
            };
            Some((call, reason))
        });
        Some(warnings.collect())
    }

    /// Same for the `while`, `do ... while`, `for` or LIMITED_WHILE at token
    /// `name`.
    fn loop_warnings(&self, name: usize) -> Option<Vec<(usize, String)>> {
        let close = self.match_delim(name + 1).filter(|_| self.text(name + 1) == "(")?;
        let cond = match self.text(name) {
            "LIMITED_WHILE" => self.limited_while_condition(name).ok()?,
            "for" => {
                // Without a `;` it is a range-based loop.
                let start = self.statement_end(name + 2).filter(|&i| i < close)?;
                start..self.statement_end(start).filter(|&i| i <= close)? - 1
            }
            _ => name + 2..close,
        };
        let calls = self.deciding_bools(cond).into_iter();
        let warnings = calls.filter_map(|(call, positive)| match positive {
            false => Some((call, "ends the loop, because it is negated".to_string())),
            true if self.text(name) == "LIMITED_WHILE" => None,
            true => Some((call, format!("this `{}` loop may not terminate", self.text(name)))),
        });
        Some(warnings.collect())
    }

    /// The ConsumeBool() calls that are whole terms of a condition, with the
    /// flag of `condition_terms`.
    fn deciding_bools(&self, mut cond: Range<usize>) -> Vec<(usize, bool)> {
        // `if (init; cond)`
        let mut i = cond.start;
        while i < cond.end {
            match self.text(i) {
                "(" | "[" | "{" => i = self.match_delim(i).unwrap_or(i),
                ";" => cond.start = i + 1,
                _ => {}
            }
            i += 1;
        }
        let terms = self.condition_terms(cond, true).into_iter();
        terms
            .filter_map(|(term, positive)| match self.leading_call(&term, "ConsumeBool")? {
                (call, rest) if rest.is_empty() => Some((call, positive)),
                _ => None,
            })
            .collect()
    }
}

/// Rewrite `src`, returning the new source, the replacements made, and the
/// warnings: calls that look transformable but were left unchanged, and pinned
/// calls that may not give the worst case.
///
/// With `record`, the same calls are replaced by ones that recorder.h provides.
fn transform(src: &str, record: bool) -> (String, Vec<Replacement>, Vec<Warning>) {
    let (toks, unterminated) = tokenize(src);
    let source = Source { src, toks };
    let mut out = String::with_capacity(src.len() + 64);
    let mut reps: Vec<Replacement> = Vec::new();
    let mut warnings: Vec<Warning> = Vec::new();
    let warning = |kind: WarningKind, i: usize, reason: &str| Warning {
        kind,
        line: source.toks[i].line,
        what: source.text(i).to_string(),
        reason: reason.to_string(),
    };

    let mut copied = 0usize; // src[..copied] is already in `out`
    let mut i = 0usize;
    let mut loop_cond = 0..0; // condition of the last LIMITED_WHILE
    let mut input_checks: HashMap<usize, Rewrite> = HashMap::new();
    let mut pin_warnings: HashMap<usize, String> = HashMap::new(); // by token of the call
    while i < source.toks.len() {
        let decides = match source.text(i) {
            "if" => source.if_warnings(i),
            "while" | "for" | "LIMITED_WHILE" => source.loop_warnings(i),
            _ => None,
        };
        pin_warnings.extend(decides.unwrap_or_default());
        let in_loop_cond = loop_cond.contains(&i);
        if !source.is_candidate(i) && !(in_loop_cond && source.text(i) == "remaining_bytes") {
            i += 1;
            continue;
        }
        let result = if source.toks[i].in_directive {
            Err("macro definitions and other preprocessor directives are not rewritten".to_string())
        } else if source.text(i) == "LIMITED_WHILE" {
            match source.limited_while_condition(i) {
                Ok(cond) => {
                    // The calls in both arguments are handled one by one.
                    input_checks.extend(source.input_left_checks(&cond));
                    loop_cond = cond;
                    i += 1;
                    continue;
                }
                Err(reason) => Err(reason),
            }
        } else if source.text(i) == "remaining_bytes" {
            input_checks
                .remove(&i)
                .ok_or("only a plain check for remaining input is replaced in a loop condition".to_string())
        } else if in_loop_cond && source.text(i) != "ConsumeBool" {
            Err("the largest value may end the loop whose condition it is in".to_string())
        } else {
            source.rewrite_consume(i)
        };
        // Replacing a span such as `f(\n#ifdef X\n...)` would drop directives.
        let result = result.and_then(|rw| {
            if source.toks[rw.first..=rw.last].iter().any(|t| t.in_directive) {
                return Err("contains a preprocessor directive".to_string());
            }
            Ok(rw)
        });
        match result {
            Ok(mut rw) => {
                if record {
                    rw.new = source.recording_call(&rw, i);
                }
                let (start, end) = (source.toks[rw.first].start, source.toks[rw.last].end);
                out.push_str(&src[copied..start]);
                if start > 0 && is_ident_char(src.as_bytes()[start - 1]) {
                    out.push(' '); // `return::fdp.ConsumeBool()`
                }
                out.push_str(&rw.new);
                copied = end;
                reps.push(Replacement {
                    line: source.toks[rw.first].line,
                    old: src[start..end].to_string(),
                    new: rw.new,
                });
                if let Some(reason) = pin_warnings.remove(&i) {
                    warnings.push(warning(WarningKind::Pinned, i, &reason));
                }
                for k in rw.kept.filter(|&k| source.is_candidate(k)) {
                    warnings.push(warning(WarningKind::Skipped, k, "nested in an argument of a rewritten call"));
                }
                if record && rw.dropped.clone().any(|k| source.text(k).starts_with("Consume")) {
                    let reason = "the rewritten harness does not make the call in the lower bound, \
                                  so the input for it may be wrong";
                    warnings.push(warning(WarningKind::Pinned, i, reason));
                }
                i = rw.last + 1;
            }
            Err(reason) => {
                warnings.push(warning(WarningKind::Skipped, i, &reason));
                i += 1;
            }
        }
    }
    out.push_str(&src[copied..]);

    if let Some(line) = unterminated {
        warnings.push(Warning {
            kind: WarningKind::Skipped,
            line,
            what: "rest of file".to_string(),
            reason: "unterminated string or char literal".to_string(),
        });
    }
    (out, reps, warnings)
}

fn print_report(reps: &[Replacement], warnings: &[Warning], path: &str) {
    if reps.is_empty() {
        eprintln!("fuzz-worst-case: no replacements in {path}");
    } else {
        eprintln!("fuzz-worst-case: {} replacement(s) in {path}", reps.len());
    }
    for r in reps {
        let old = collapse_ws(&r.old);
        let new = collapse_ws(&r.new);
        eprintln!("  L{:<5} {}  ->  {}", r.line, truncate(&old, 60), truncate(&new, 60));
    }
    for w in warnings {
        let action = match w.kind {
            WarningKind::Skipped => "left unchanged",
            WarningKind::Pinned if w.what == "ConsumeBool" => "pinned to true",
            WarningKind::Pinned => "pinned",
        };
        eprintln!("{path}:{}: warning: {} {action}: {}", w.line, w.what, w.reason);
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
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(path).map_err(|e| match e.kind() {
        ErrorKind::AlreadyExists => {
            format!("backup {path} already exists; move or remove it before using --in-place")
        }
        _ => format!("cannot write backup {path}: {e}"),
    })?;
    file.write_all(contents.as_bytes()).map_err(|e| format!("cannot write backup {path}: {e}"))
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
    let src = std::fs::read_to_string(&args.input).map_err(|e| format!("cannot read {}: {e}", args.input))?;

    if let Some(o) = &args.output {
        if is_same_file(&args.input, o) {
            return Err(format!("output {o} is the same file as the input; use --in-place to overwrite it"));
        }
    }

    let (out, reps, warnings) = transform(&src, args.record);

    if !args.quiet {
        print_report(&reps, &warnings, &args.input);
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
        transform(src, false).0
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
        assert_eq!(t("a = fdp.ConsumeIntegralInRange<int>(0, f(g(1, 2), 3));"), "a = static_cast<int>(f(g(1, 2), 3));");
    }

    #[test]
    fn limited_while_basic() {
        assert_eq!(t("LIMITED_WHILE(fdp.ConsumeBool(), 100) {"), "LIMITED_WHILE(true, 100) {");
    }

    #[test]
    fn limited_while_remaining_bytes() {
        assert_eq!(
            t("LIMITED_WHILE(fuzzed_data_provider.remaining_bytes() > 0, 3000)\n{"),
            "LIMITED_WHILE(true, 3000)\n{"
        );
    }

    /// Assert how a LIMITED_WHILE condition is rewritten, without warnings.
    fn assert_condition(cond: &str, want: &str) {
        let src = format!("LIMITED_WHILE({cond}, 10) {{}}");
        assert_eq!(t(&src), format!("LIMITED_WHILE({want}, 10) {{}}"));
        assert_eq!(skipped(&src), [], "{cond}");
    }

    #[test]
    fn limited_while_keeps_other_guards() {
        for (cond, want) in [
            // Conditions used in Bitcoin Core.
            ("good_data && fdp.ConsumeBool()", "good_data && true"),
            ("good_data && fdp.remaining_bytes() > 0", "good_data && true"),
            ("outpoints.size() < 400 && fdp.ConsumeBool()", "outpoints.size() < 400 && true"),
            ("tx.vout.empty() || fdp.ConsumeBool()", "tx.vout.empty() || true"),
            ("buffer.size() > 0", "buffer.size() > 0"),
            ("!available_coins.empty()", "!available_coins.empty()"),
            // Other shapes.
            ("fdp.ConsumeBool() && n < 400", "true && n < 400"),
            ("n < 400 && fdp.remaining_bytes() > 0", "n < 400 && true"),
            ("(a || (fdp.remaining_bytes() > 0)) && b", "(a || (true)) && b"),
            ("ok and a->b.ConsumeBool()", "ok and true"),
        ] {
            assert_condition(cond, want);
        }
    }

    #[test]
    fn limited_while_input_left_checks() {
        for check in ["", " > 0", " != 0"] {
            assert_condition(&format!("fdp.remaining_bytes(){check}"), "true");
            assert_condition(&format!("f->m_fdp.remaining_bytes(){check}"), "true");
        }
        // Checks that are not known to hold for every long enough input.
        for cond in [
            "!fdp.remaining_bytes()",
            "!(a && fdp.remaining_bytes() > 0)",
            "fdp.remaining_bytes() == 0",
            "fdp.remaining_bytes() < 10",
            "fdp.remaining_bytes() > limit",
            "f(fdp.remaining_bytes())",
            "a ? b : c && fdp.remaining_bytes() > 0",
            "get().remaining_bytes() > 0",
        ] {
            assert_skipped(&format!("LIMITED_WHILE({cond}, 10) {{}}"), &["plain check"]);
        }
        // Outside of a LIMITED_WHILE nothing bounds the loop.
        assert_skipped("while (fdp.remaining_bytes() > 0) {}", &[]);
    }

    #[test]
    fn limited_while_arguments_with_other_calls() {
        // The maximum is not known to satisfy the condition.
        assert_skipped("LIMITED_WHILE(fdp.ConsumeIntegral<uint8_t>() < 9, 10) {}", &["may end the loop"]);
        // The limit is rewritten like any other expression.
        assert_eq!(
            t("LIMITED_WHILE(ok, fdp.ConsumeIntegralInRange<int>(1, 50)) { x = fdp.ConsumeIntegral<int>(); }"),
            "LIMITED_WHILE(ok, static_cast<int>(50)) { x = std::numeric_limits<int>::max(); }"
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
        assert_eq!(t("auto p = fdp.ConsumeProbability<double>();"), "auto p = static_cast<double>(1);");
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
            "LIMITED_WHILE(outpoints.size() < 200'000 && true, 1000) {"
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

    /// The (line, call, reason) of everything reported as left unchanged.
    fn skipped(src: &str) -> Vec<(usize, String, String)> {
        let warnings = transform(src, false).2.into_iter().filter(|w| w.kind == WarningKind::Skipped);
        warnings.map(|w| (w.line, w.what, w.reason)).collect()
    }

    /// The (line, reason) of every warning about a pinned call.
    fn pinned(src: &str) -> Vec<(usize, String)> {
        let warnings = transform(src, false).2.into_iter().filter(|w| w.kind == WarningKind::Pinned);
        warnings.map(|w| (w.line, w.reason)).collect()
    }

    /// Assert that `src` is left unchanged, with one warning per given reason.
    fn assert_skipped(src: &str, reasons: &[&str]) {
        assert_eq!(t(src), src);
        let got = skipped(src);
        assert_eq!(got.len(), reasons.len(), "{src}: {got:?}");
        for (g, want) in got.iter().zip(reasons) {
            assert!(g.2.contains(want), "{src}: {got:?}");
        }
    }

    #[test]
    fn receiver_chain_is_replaced_whole() {
        for recv in [
            "fuzzed_file->m_fuzzed_data_provider",
            "a->b.c",
            "ns::fdp",
            "::fdp",
            "::ns::obj.fdp",
            "this->m_fdp",
            "a -> b . c",
            "a->/* provider */b",
        ] {
            assert_eq!(t(&format!("x = {recv}.ConsumeBool();")), "x = true;", "{recv}");
            assert_eq!(t(&format!("return {recv}->ConsumeBool();")), "return true;", "{recv}");
            assert_eq!(t(&format!("if (!{recv}.ConsumeBool()) {{}}")), "if (!true) {}", "{recv}");
        }
        assert_eq!(t("return::fdp.ConsumeBool();"), "return true;");
        assert_eq!(t("f(a->b.ConsumeIntegralInRange<int>(0, 9), s.p.ConsumeBool());"), "f(static_cast<int>(9), true);");
    }

    #[test]
    fn unsafe_receivers_are_skipped() {
        for recv in ["get()", "get().fdp", "v[0]", "v[0].fdp", "(*fdp)", "T<int>::fdp", "f(x)->a.b"] {
            assert_skipped(&format!("x = {recv}.ConsumeBool();"), &["receiver"]);
        }
        assert_skipped("x = ConsumeBool();", &["not called through"]);
    }

    #[test]
    fn receiver_on_another_line() {
        assert_eq!(t("x = fdp\n    .ConsumeBool();\ny = 1;"), "x = true;\ny = 1;");
        assert_eq!(t("x = a->\n  b\n  .ConsumeBool();"), "x = true;");
        // Words of a comment are not the receiver.
        assert_eq!(t("x = fdp // the provider\n    .ConsumeBool();"), "x = true;");
    }

    #[test]
    fn skipped_calls_are_reported() {
        assert_eq!(
            skipped("a;\nx = fdp.ConsumeBool();\n\ny = get().ConsumeBool();"),
            [(4, "ConsumeBool".to_string(), "receiver is not a plain chain of names".to_string())]
        );
        assert_skipped("x = fdp.ConsumeIntegral();", &["no explicit template argument"]);
        assert_skipped("x = fdp.ConsumeBool(", &["unbalanced"]);
        assert_skipped("LIMITED_WHILE(a, 1", &["unbalanced"]);
        assert_skipped("x = 'a", &["unterminated"]);
        // Nothing to report: not a call, or no scalar worst case.
        assert_skipped("&FuzzedDataProvider::ConsumeBool; fdp.ConsumeBytes<uint8_t>(3);", &[]);
    }

    #[test]
    fn nested_calls_in_kept_arguments_are_reported() {
        let src = "x = fdp.ConsumeIntegralInRange<int>(fdp.ConsumeIntegral<int>(), fdp.ConsumeIntegral<int>());";
        assert_eq!(t(src), "x = static_cast<int>(fdp.ConsumeIntegral<int>());");
        // Only the upper bound survives, so only it is reported.
        assert_eq!(skipped(src).len(), 1);
    }

    #[test]
    fn prefixed_char_literal_is_not_a_digit_separator() {
        assert_eq!(t("c = u8'a'; x = fdp.ConsumeBool();"), "c = u8'a'; x = true;");
    }

    #[test]
    fn parentheses_in_template_arguments() {
        assert_eq!(
            t("x = provider.ConsumeIntegral<decltype(header.nVersion)>();"),
            "x = std::numeric_limits<decltype(header.nVersion)>::max();"
        );
        assert_eq!(
            t("x = p.ConsumeIntegralInRange<decltype(a->b(1, 2))>(0, 9);"),
            "x = static_cast<decltype(a->b(1, 2))>(9);"
        );
        assert_eq!(
            t("x = p.ConsumeIntegral<std::conditional_t<(N > 1), int, long>>();"),
            "x = std::numeric_limits<std::conditional_t<(N > 1), int, long>>::max();"
        );
        assert_skipped("x = p.ConsumeIntegral<decltype(a)();", &["template arguments"]);
    }

    #[test]
    fn macro_definitions_are_left_unchanged() {
        // As in Bitcoin Core's fuzz.h.
        let s = "#define LIMITED_WHILE(condition, limit) \\\n    for (unsigned _count{limit}; (condition) && _count; --_count)\n";
        assert_skipped(s, &["macro definition"]);
        assert_skipped("  # define X(p) \\\r\n  f(p.ConsumeBool(), \\\r\n  1)\r\n", &["macro definition"]);
        // The directive ends with its line.
        assert_eq!(
            t(&format!("{s}LIMITED_WHILE(x.ConsumeBool(), 10) {{}}")),
            format!("{s}LIMITED_WHILE(true, 10) {{}}")
        );
    }

    #[test]
    fn directives_inside_a_call_are_not_dropped() {
        assert_skipped(
            "x = fdp.ConsumeIntegralInRange<int>(0,\n#ifdef A\n  1\n#else\n  2\n#endif\n);",
            &["preprocessor directive"],
        );
    }

    #[test]
    fn commas_in_template_arguments_do_not_split() {
        assert_eq!(
            t("x = fdp.ConsumeIntegralInRange<int>(0, std::tuple_size<std::pair<int, int>>::value);"),
            "x = static_cast<int>(std::tuple_size<std::pair<int, int>>::value);"
        );
        assert_eq!(
            t("x = fdp.ConsumeIntegralInRange<int>(F<a, b>(), G<c, (d > e)>::v - 1);"),
            "x = static_cast<int>(G<c, (d > e)>::v - 1);"
        );
        assert_skipped("LIMITED_WHILE(a < b && c.size() > 0, 10) {}", &[]);
        assert_skipped("LIMITED_WHILE(a < b, 1 << 4) {}", &[]);
    }

    #[test]
    fn comments_in_arguments_do_not_split() {
        assert_eq!(
            t("x = fdp.ConsumeIntegralInRange<int>(/* min, */ 0, /*max=*/9 /* a, b */);"),
            "x = static_cast<int>(9);"
        );
        // A trailing line comment must not swallow the closing parenthesis.
        assert_eq!(
            t("x = fdp.ConsumeIntegralInRange<int>(0, // low, \")\"\n  9 // it's high, )\n);"),
            "x = static_cast<int>(9);"
        );
        assert_eq!(t("LIMITED_WHILE(x.ConsumeBool() /* a, b */, 10) {}"), "LIMITED_WHILE(true /* a, b */, 10) {}");
    }

    #[test]
    fn unexpected_argument_counts_are_skipped() {
        for (src, count) in [
            ("x = fdp.ConsumeBool(1);", 1),
            ("x = fdp.ConsumeIntegral<int>(1, 2);", 2),
            ("x = fdp.ConsumeIntegralInRange<int>(1);", 1),
            ("x = fdp.ConsumeIntegralInRange<int>(F<a, b>());", 1),
            ("x = fdp.ConsumeIntegralInRange<int>(1, 2, 3);", 3),
            ("LIMITED_WHILE(x) {}", 1),
            ("LIMITED_WHILE(x, 1, 2) {}", 3),
            ("LIMITED_WHILE(a < b, c > d) {}", 1),
        ] {
            assert_skipped(src, &[&format!("found {count}")]);
        }
        assert_skipped("x = fdp.ConsumeIntegralInRange<int>(0, );", &["empty argument"]);
    }

    #[test]
    fn template_with_nested_angles() {
        assert_eq!(
            t("auto m = fdp.ConsumeIntegralInRange<std::map<int,int>::size_type>(0, 9);"),
            "auto m = static_cast<std::map<int,int>::size_type>(9);"
        );
    }

    #[test]
    fn pinned_bool_that_selects_a_jump_is_reported() {
        for (src, jump) in [
            ("if (x.ConsumeBool()) continue;", "continue"),
            ("if (cond && x.ConsumeBool()) return;", "return"),
            ("if (a == nullptr || n == 0 || x->p.ConsumeBool()) {\n    return -1;\n}", "return"),
            ("if (a && (b || x.ConsumeBool())) { { break; } }", "break"),
            ("if (x.ConsumeBool()) [[unlikely]] { // why\n return; }", "return"),
            ("if (int n = f(); x.ConsumeBool()) return n;", "return"),
            ("if (x.ConsumeBool()) return; else work();", "return"),
            ("if (!!x.ConsumeBool()) throw 1;", "throw"),
            ("if (!x.ConsumeBool()) { work(); } else { return; }", "return"),
            ("if (!x.ConsumeBool()) work(); else continue;", "continue"),
        ] {
            let got = pinned(src);
            assert_eq!(got.len(), 1, "{src}: {got:?}");
            assert!(got[0].1.contains(&format!("`{jump}`")), "{src}: {got:?}");
            // Only a warning: the call is still pinned.
            assert!(!t(src).contains("ConsumeBool"), "{src}");
        }
        let src = "a;\nif (b &&\n    x.ConsumeBool()) return x.ConsumeBool();";
        assert_eq!(pinned(src), [(3, "selects the `return`, which skips work".to_string())]);
    }

    #[test]
    fn pinned_bool_that_skips_the_body_is_reported() {
        for src in ["if (!x.ConsumeBool()) work();", "if (!(a && x.ConsumeBool())) { work(); }"] {
            let got = pinned(src);
            assert_eq!(got.len(), 1, "{src}: {got:?}");
            assert!(got[0].1.contains("body of this `if` is skipped"), "{src}: {got:?}");
        }
    }

    #[test]
    fn pinned_bool_that_does_not_skip_work_is_not_reported() {
        for src in [
            "if (x.ConsumeBool()) { work(); return; }",
            "if (x.ConsumeBool()) work(); else return;",
            "if (!x.ConsumeBool()) return;",
            "if (!x.ConsumeBool()) { a(); } else { b(); }",
            // The call does not decide the branch by itself.
            "if (f(x.ConsumeBool())) return;",
            "if (a ? b : c && x.ConsumeBool()) return;",
            "if (a) { x.ConsumeBool(); } return;",
            "if (x.ConsumeBool()",
            "if (x.ConsumeBool())",
            "if (x.ConsumeBool()) {",
            "if",
        ] {
            assert_eq!(pinned(src), [], "{src}");
        }
        // Nothing is pinned here.
        for src in ["if (get().ConsumeBool()) return;", "#define F(x) if (x.ConsumeBool()) return;"] {
            assert_eq!(pinned(src), [], "{src}");
            assert_eq!(skipped(src).len(), 1, "{src}");
        }
    }

    #[test]
    fn pinned_loop_without_a_limit_is_reported() {
        for (src, want, keyword) in [
            ("while (x.ConsumeBool()) { work(); }", "while (true) { work(); }", "while"),
            ("while (x.ConsumeBool() && env.RunOne()) {}", "while (true && env.RunOne()) {}", "while"),
            ("while (a || (b && x->p.ConsumeBool())) {}", "while (a || (b && true)) {}", "while"),
            ("do { work(); } while (x.ConsumeBool());", "do { work(); } while (true);", "while"),
            ("for (int i = 0; x.ConsumeBool(); ++i) {}", "for (int i = 0; true; ++i) {}", "for"),
            ("for (; i < 9 && x.ConsumeBool();) {}", "for (; i < 9 && true;) {}", "for"),
        ] {
            assert_eq!(t(src), want);
            assert_eq!(pinned(src), [(1, format!("this `{keyword}` loop may not terminate"))], "{src}");
        }
    }

    #[test]
    fn pinned_loop_that_never_runs_is_reported() {
        for src in ["while (!x.ConsumeBool()) {}", "LIMITED_WHILE(a && !x.ConsumeBool(), 10) {}"] {
            let got = pinned(src);
            assert_eq!(got.len(), 1, "{src}: {got:?}");
            assert!(got[0].1.contains("ends the loop"), "{src}: {got:?}");
        }
    }

    #[test]
    fn bounded_loops_are_not_reported() {
        for src in [
            "LIMITED_WHILE(x.ConsumeBool(), 10) {}",
            "LIMITED_WHILE(a && x.ConsumeBool(), 10) {}",
            "while (i < 10) { x.ConsumeBool(); }",
            "while (f(x.ConsumeBool())) {}",
            "for (auto& v : f(x.ConsumeBool())) {}",
            "for (bool b = x.ConsumeBool(); b; b = false) {}",
            "for (;;) { x.ConsumeBool(); }",
            "for (int i = 0; i < 9; x.ConsumeBool()) {}",
            "while (x.ConsumeBool()",
            "for (;x.ConsumeBool()",
            "for (;x.ConsumeBool())",
        ] {
            assert_eq!(pinned(src), [], "{src}");
        }
    }

    /// Assert what a recording harness does instead of `src`.
    fn assert_recorded(src: &str, want: &str) {
        let (out, reps, _) = transform(src, true);
        assert_eq!(out, want);
        // Exactly the calls that are pinned otherwise.
        let lines = |reps: &[Replacement]| reps.iter().map(|r| (r.line, r.old.clone())).collect::<Vec<_>>();
        assert_eq!(lines(&reps), lines(&transform(src, false).1));
    }

    #[test]
    fn record_renames_the_pinned_calls() {
        assert_recorded("x = a->b.ConsumeBool();", "x = a->b.PinBool();");
        assert_recorded("x = p.ConsumeIntegral<int>();", "x = p.PinIntegral<int>();");
        assert_recorded(
            "x = p.ConsumeIntegralInRange<F<a, b>>(0, f(1));",
            "x = p.PinIntegralInRange<F<a, b>>(0, f(1));",
        );
        assert_recorded("x = p.ConsumeIntegralInRange(a, b);", "x = p.PinIntegralInRange(a, b);");
        assert_recorded("x = p.ConsumeFloatingPoint<float>();", "x = p.PinFloatingPoint<float>();");
        assert_recorded("x = p.ConsumeEnum<E>();", "x = p.PinEnum<E>();");
        assert_recorded("x = p // why\n  .ConsumeProbability<double>();", "x = p // why\n  .PinProbability<double>();");
        assert_recorded(
            "LIMITED_WHILE(ok && p.remaining_bytes() > 0, 9) { p.ConsumeBool(); }",
            "LIMITED_WHILE(ok && p.PinInputLeft(), 9) { p.PinBool(); }",
        );
    }

    #[test]
    fn record_keeps_the_calls_that_are_not_pinned() {
        for src in [
            "x = p.ConsumeBytes<uint8_t>(9) + p.PickValueInArray(a);",
            "while (p.remaining_bytes() > 0) {}",
            "x = get().ConsumeBool();",
            "// p.ConsumeBool()",
        ] {
            assert_recorded(src, src);
        }
        assert_recorded(
            "x = p.ConsumeIntegralInRange<int>(0, p.ConsumeIntegral<int>());",
            "x = p.PinIntegralInRange<int>(0, p.ConsumeIntegral<int>());",
        );
    }

    #[test]
    fn record_reports_a_call_in_the_lower_bound() {
        let src = "x = p.ConsumeIntegralInRange<int>(p.ConsumeIntegral<int8_t>(), 200);";
        let warnings = transform(src, true).2;
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].reason.contains("lower bound"));
        assert!(transform(src, false).2.is_empty());
    }
}
