# fuzz-worst-case

A small Rust CLI that rewrites a Bitcoin Core fuzz harness so that every
`FuzzedDataProvider` call which controls *how much work* the harness does is
pinned to its **worst (most expensive) value**.

The result is a harness whose single run mimics the slowest input the fuzzer
could ever choose — useful for profiling, finding accidental time bombs, and
reasoning about worst-case runtime without waiting for the fuzzer to discover
the bad input on its own.

## Usage

```sh
cargo build --release

# print rewritten harness to stdout, change report to stderr
./target/release/fuzz-worst-case ../src/test/fuzz/rolling_bloom_filter.cpp

# write to a new file
./target/release/fuzz-worst-case ../src/test/fuzz/rolling_bloom_filter.cpp -o /tmp/worst.cpp

# rewrite in place (keeps a .bak next to the original)
./target/release/fuzz-worst-case -i ../src/test/fuzz/rolling_bloom_filter.cpp
```

Options:

| Flag | Meaning |
|---|---|
| `-o, --output <FILE>` | write rewritten harness to `FILE`; refuses if that is the input file |
| `-i, --in-place` | overwrite the harness, saving the original as `<FILE>.bak`; refuses if that backup already exists |
| `-q, --quiet` | suppress the change report and warnings on stderr |
| `-h, --help` | usage |

## Transformations

| Original | Worst case | Why |
|---|---|---|
| `LIMITED_WHILE(x.remaining_bytes() > 0, N)` | `LIMITED_WHILE(true, N)` | do not stop early for lack of input |
| `x.ConsumeBool()` | `true` | take the "do more work" branch |
| `x.ConsumeIntegral<T>()` | `std::numeric_limits<T>::max()` | largest magnitude |
| `x.ConsumeIntegralInRange<T>(a, b)` | `static_cast<T>(b)` | high end of the range |
| `x.ConsumeFloatingPoint<T>()` | `std::numeric_limits<T>::max()` | largest |
| `x.ConsumeFloatingPointInRange<T>(a, b)` | `static_cast<T>(b)` | high end of the range |
| `x.ConsumeProbability<T>()` | `static_cast<T>(1)` | maximum probability |
| `x.ConsumeEnum<T>()` | `T::kMaxValue` | last enum value |

### Loop conditions

The rewritten harness should do what the original does for some input, not
reach an upper bound that no input can. So in `LIMITED_WHILE(cond, N)` only the
parts of `cond` that the input decides are replaced, and the guards stay:

| Original | Rewritten |
|---|---|
| `LIMITED_WHILE(x.ConsumeBool(), N)` | `LIMITED_WHILE(true, N)` |
| `LIMITED_WHILE(good_data && x.ConsumeBool(), N)` | `LIMITED_WHILE(good_data && true, N)` |
| `LIMITED_WHILE(v.size() < 400 && x.remaining_bytes() > 0, N)` | `LIMITED_WHILE(v.size() < 400 && true, N)` |

`x.remaining_bytes()`, alone or compared with `> 0` or `!= 0`, becomes `true`
because every pinned value already assumes that the input has not run out: an
exhausted provider returns the minimum, not the maximum. The result is reachable
by an input that is long enough to still have data at every iteration. A fuzzer
with a smaller `-max_len` cannot produce that input. When running the rewritten
harness, give it enough data for the calls that are not pinned.

Other uses of `remaining_bytes()` in the condition, and `Consume*` calls other
than `ConsumeBool()`, are left unchanged with a warning. `remaining_bytes()`
outside of a `LIMITED_WHILE` condition is never changed.

### Receivers and skipped calls

The receiver (`fuzzed_data_provider`, `fdp`, `file->m_provider`, `ns::fdp`, ...)
is detected generically: any chain of names joined by `.`, `->` or `::` is
replaced together with the call, also when it spans several lines.

A call from the table that cannot be rewritten safely is left unchanged and
reported on stderr as `file:line: warning: ...` with the reason. This happens for
other receivers (`get().ConsumeBool()`, `(*fdp).ConsumeBool()`), an unexpected
number of arguments, calls in macro definitions, and calls nested in an argument
that the rewrite keeps. The exit code is still 0.

### Pinned calls that may not be the worst case

`ConsumeBool()` always becomes `true`, but that is not always the expensive
choice. These calls are still pinned, and reported as
`file:line: warning: ConsumeBool pinned to true: ...`:

- The call decides an `if` whose body starts with `continue`, `return`, `break`,
  `goto` or `throw`, as in `if (x.ConsumeBool()) continue;` and
  `if (cond && x.ConsumeBool()) return;`.
- The call is negated, so that the body of the `if` is skipped, as in
  `if (!x.ConsumeBool()) { work(); }`.
- The call decides a `while`, `do ... while` or `for` loop, as in
  `while (x.ConsumeBool())`. The original loop ends when the input runs out, but
  `while (true)` may never end. Look for a `break` or another bound in the body,
  or add one before running the harness.
- The call is negated in a loop condition, so that the loop ends.

### Other helpers

Other `Consume*` helpers (`ConsumeBytes`, `ConsumeRandomLengthString`,
`ConsumeDeserializable`, `ConsumeScript`, ...) are **left untouched**: they turn
raw bytes into structured data and have no obvious scalar worst case. They are
not reported.

## How it works

The tool is a single-pass, dependency-free scanner (no external crates). It is
not a full C++ parser, but it is aware of the things that matter for correctly
locating and rewriting these calls:

- string literals, char literals, and `//` / `/* */` comments are skipped, so
  patterns inside them are never rewritten;
- balanced `()`/`[]`/`{}` matching is used to find argument lists, so nested
  calls in arguments (`ConsumeIntegralInRange<int>(0, f(g(1,2), 3))`) are
  handled;
- template argument lists are matched with angle-bracket depth, so nested
  templates (`ConsumeIntegralInRange<std::map<int,int>::size_type>(...)`) and
  `decltype(...)` work, and commas inside them do not split an argument list;
- preprocessor directives, including macro definitions, are left unchanged;
- C++14 digit separators (`200'000`, `4'040'000`) are recognised and not
  mistaken for character literals.

## Caveats

- "Worst case" is a heuristic. For most harnesses the cost is dominated by loop
  iteration counts and allocation sizes, where *max* is the worst value — but in
  rare cases the slow path is the *minimum* of a range, or a particular
  `CallOneOf` branch. `CallOneOf` selection is intentionally left alone because
  which branch is most expensive is harness-specific.
- `while (x.remaining_bytes() > 0)` is left unchanged, but pinned calls in its
  body no longer consume input. If nothing else in the body does, the loop may
  not end. This is not reported.
- Raw string literals are not recognised as such. One that contains a `"` can
  confuse the scanner.
- The rewritten harness is meant for profiling, not for committing.

## Tests

```sh
cargo test
```
