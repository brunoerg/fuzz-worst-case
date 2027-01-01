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
| `-q, --quiet` | suppress the change report on stderr |
| `-h, --help` | usage |

## Transformations

| Original | Worst case | Why |
|---|---|---|
| `LIMITED_WHILE(cond, N)` | `LIMITED_WHILE(true, N)` | force the loop to run all `N` iterations |
| `x.ConsumeBool()` | `true` | take the "do more work" branch |
| `x.ConsumeIntegral<T>()` | `std::numeric_limits<T>::max()` | largest magnitude |
| `x.ConsumeIntegralInRange<T>(a, b)` | `static_cast<T>(b)` | high end of the range |
| `x.ConsumeFloatingPoint<T>()` | `std::numeric_limits<T>::max()` | largest |
| `x.ConsumeFloatingPointInRange<T>(a, b)` | `static_cast<T>(b)` | high end of the range |
| `x.ConsumeProbability<T>()` | `static_cast<T>(1)` | maximum probability |
| `x.ConsumeEnum<T>()` | `T::kMaxValue` | last enum value |

The receiver name (`fuzzed_data_provider`, `fdp`, `provider`, ...) is detected
generically — both `.` and `->` access are handled.

Other `Consume*` helpers (`ConsumeBytes`, `ConsumeRandomLengthString`,
`ConsumeDeserializable`, `ConsumeScript`, ...) are **left untouched**: they turn
raw bytes into structured data and have no obvious scalar worst case.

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
  templates (`ConsumeIntegralInRange<std::map<int,int>::size_type>(...)`) work;
- C++14 digit separators (`200'000`, `4'040'000`) are recognised and not
  mistaken for character literals.

## Caveats

- "Worst case" is a heuristic. For most harnesses the cost is dominated by loop
  iteration counts and allocation sizes, where *max* is the worst value — but in
  rare cases the slow path is the *minimum* of a range, or a particular
  `CallOneOf` branch. `CallOneOf` selection is intentionally left alone because
  which branch is most expensive is harness-specific.
- The rewritten harness is meant for profiling, not for committing.

## Tests

```sh
cargo test
```
