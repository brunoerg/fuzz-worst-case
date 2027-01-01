# fuzz-worst-case

A small Rust CLI that rewrites a Bitcoin Core fuzz harness so that every
`FuzzedDataProvider` call which controls *how much work* the harness does is
pinned to its **worst (most expensive) value**.

The result is a harness whose single run mimics the slowest input the fuzzer
could ever choose — useful for profiling, finding accidental time bombs, and
reasoning about worst-case runtime without waiting for the fuzzer to discover
the bad input on its own.

It can also [generate the input](#generating-the-input) that makes the original
harness take that path, and [time](#timing) both.

## Workflow

1. **Rewrite** the harness, and read the warnings on stderr. They point at calls
   that were [left unchanged](#receivers-and-skipped-calls), and at pinned calls
   that [may not be the worst case](#pinned-calls-that-may-not-be-the-worst-case)
   or may never end a loop.
2. [**Generate the input**](#generating-the-input) with a recording copy of the
   harness. This gives one file for the original harness and one for the
   rewritten harness. Try several seeds, or [search](#searching-for-a-slow-input)
   for an input that is slower still.
3. [**Time**](#timing) both harnesses, each on its own file, and compare with
   inputs from the corpus.

```sh
fuzz-worst-case harness.cpp -o rewritten.cpp
fuzz-worst-case --record harness.cpp -o record.cpp

# main.cpp calls LLVMFuzzerTestOneInput() on a file, like tests/harness/main.cpp
clang++ -std=c++20 -O2 harness.cpp main.cpp -o original
clang++ -std=c++20 -O2 rewritten.cpp main.cpp -o rewritten
clang++ -std=c++20 -O2 -include recorder/recorder.h record.cpp recorder/main.cpp -o record

./record -o worst.bin
scripts/compare.sh ./original ./rewritten worst.bin corpus/some_input
```

The generated input is a real input of the original harness: if it is slow there,
a fuzzer could find it. A rewritten harness that is slow without such an input
proves less. The main limits are that only the pinned calls are at their worst
case, while [the seed](#the-seed) decides the rest, that the largest value is
[not always the slowest](#caveats), and that [some runs have no
input](#limits).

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
| `-r, --record` | write a copy that [records its input](#generating-the-input) instead of the rewritten harness |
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
with a smaller `-max_len` cannot produce that input. The next
section shows how to generate the inputs for both harnesses.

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

## Generating the input

The rewritten harness still reads input for the calls that are not pinned, and it
should correspond to an input that the fuzzer could produce. Both inputs can be
generated. Which bytes they need depends on the order of the calls at runtime, so
the harness has to run once, in a copy that records what it consumes:

```sh
# 1. write a copy in which the pinned calls are renamed (ConsumeBool -> PinBool)
fuzz-worst-case --record harness.cpp -o record.cpp

# 2. compile it with the recording FuzzedDataProvider, without libFuzzer
clang++ -std=c++20 -include recorder/recorder.h record.cpp recorder/main.cpp -o record

# 3. write the inputs
./record -o worst.bin -s seed.bin
```

| File | Run it with |
|---|---|
| `worst.bin` | the **original** harness: every pinned call returns its worst-case value |
| `worst.bin.rewritten` | the **rewritten** harness: the same without the bytes of the pinned calls, which it does not read |

Do not swap them: each harness would read the bytes meant for other calls.

`recorder/main.cpp` then runs the harness on both, decoding them like the real
`FuzzedDataProvider`, and checks that every call returns what was recorded.

| Flag of `record` | Meaning |
|---|---|
| `-o <FILE>` | write `<FILE>` and `<FILE>.rewritten`, replacing existing files |
| `-s <SEED>` | input to read for the calls that are not pinned |
| `-m <MAX_LEN>` | give up if the input gets larger than this (default 1048576, the most that libFuzzer uses unless `-max_len` is set) |
| `-n` | skip the check, which runs the harness two more times |
| `-S` | [search](#searching-for-a-slow-input) for a slow input |
| `-- <ARGS>` | pass the rest to `LLVMFuzzerInitialize` |

The exit code is 0 if no problem was found, 1 if nothing was written, and 2 if
they were written but are not exact, with a warning that says why.

### The seed

Calls that are not pinned, such as `ConsumeBytes()`, the choice in `CallOneOf()`
and everything in helpers like those in Bitcoin Core's `util.h`, read the seed as
the rewritten harness would. When it runs out they get zero bytes, and
`ConsumeRandomLengthString()` ends its string. The seed is empty by default.

So the result is the worst case only for the pinned values, and **the seed
matters**. Compare several: none, large corpus inputs, and inputs saved as
`worst.bin.rewritten`. Random bytes are often bad, because a harness may stop
early on invalid data. In Bitcoin Core's `bloom_filter`, a random seed ended the
loop after a few iterations, while the empty one reached all 10,000.

### Searching for a slow input

The largest value is a good guess for a length or a loop limit, but not for a
selector: a `switch` value, a command byte or the index of `CallOneOf()`. There it
picks the last case, which is often a cheap one. Selectors that are not pinned
follow the seed, which is no better. With `-S`, the recording program tries other
values, and keeps those that make the **original** harness slower:

```sh
./record -S -o worst.bin -s corpus/seed1 -s corpus/seed2 --seconds 300
```

| Search option | Meaning |
|---|---|
| `-s <SEED>` | may be repeated, each seed is a starting point (default: the empty one) |
| `--trials <N>` | stop after running the harness `N` times (default 20000) |
| `--seconds <T>` | stop after `T` seconds (default 120) |
| `--max-choices <K>` | try every value of a call that has at most `K` of them (default 256) |
| `--passes <P>` | go through all calls up to `P` times (default 3) |

Every integer, `bool`, enum and array pick that is read from the whole input is a
decision, whether it is pinned or not. The search

1. records up to three runs for each seed, and prints how long each takes:
   - `as it is`: all calls read the seed, also the pinned ones. This is the run of
     the original harness on the seed, and ends with it;
   - without a suffix: the pinned values, as without `-S`;
   - `repeated`: like the first, but the input does not end with the seed. After
     that, scalar calls go through the values from the seed again and again, so
     that loops continue up to their limits. Byte strings are zeros or empty.

   The slowest one is the baseline. The empty seed has only the second one;
2. gives all decisions with few values the same one: all the first, all the
   second, and so on;
3. starts from the slowest run so far, and changes all decisions with the same
   number of values together, if there are few values. Such decisions are often
   one call in a loop. It tries each value, two values in turns if there are at
   most 16, and longer patterns, up to four values, if that helped. Steps 2 and 3
   end when half of the budget is used up;
4. changes one decision after the other. It tries every value, or, if there are
   more than `K`, the smallest and largest two and the middle. In a `repeated` run,
   a change to a decision from the seed also changes its repetitions.

A candidate counts only if the original harness makes exactly the recorded calls
on its input, it stays within `-m`, and recording it gave no warning that the
input is not exact. Its cost is the CPU time of that run on
the main thread, the shortest of several if it is short. It has to be 2% above
that of the best one, also when both are measured again in turns, since the
speed of the machine can change during the search. At the end, the best run is
recorded again, written and checked as usual. These last runs, and at least one
recording, are made even if the budget is used up.

Limits:

- Only scalars are searched. Byte strings, and so everything that is deserialized
  from them, come from the seed. Zero bytes are often invalid, and the harness may
  then stop early. **Pass corpus inputs as seeds**, such as the slowest ones. The
  result is then at least about as slow as they are, unless a seed is over `-m` or
  the budget runs out before it was tried.
- The result is a local optimum. A change that helps only together with another one
  is not found, unless steps 2 or 3 happen to make both.
- A slow seed takes a large part of the budget for each run, so there are fewer
  attempts to improve on it. The best cost may then stay at the baseline.
- A `repeated` run that gets over `-m`, or does not end in time, is not used. A loop
  without a limit never ends if the seed has no value that ends it.
- If a pinned floating point value cannot be reached because of
  [rounding](#limits), all runs with pinned values are rejected. Only seeds, which
  are followed instead, can then give a result.
- Decisions are numbered in the order of the calls. If a value changes the control
  flow, the later numbers belong to other calls. Candidates are always measured as
  a whole, so the result is right, but values found before may be lost.
- A harness with many calls or slow runs needs a larger budget to get through all
  decisions once.
- All runs are made in one process. Times can depend on what earlier runs left
  behind, and a harness that crashes on a candidate ends the search, with nothing
  written. Compare the result with the slowest corpus inputs in separate processes,
  with [`scripts/compare.sh`](#timing).
- **The rewritten harness does not follow the searched values.** It has the largest
  ones compiled in. If a pinned call got another value, a note says so, and
  `<FILE>.rewritten` is written but not checked. Then use only `<FILE>`, with the
  original harness.

### Bitcoin Core

`recorder.h` must come before `FuzzedDataProvider.h` in every source file that
uses it, including the helpers in `test/fuzz/util.cpp`. Mixing both versions in
one program is undefined behavior. So use a separate source tree, in which the
recording copy replaces the harness, and a separate build:

```sh
clang++ -std=c++20 -O2 -fPIC -c recorder/main.cpp -o /path/to/main.o

cmake -B build-record -DBUILD_FOR_FUZZING=ON \
    -DAPPEND_CXXFLAGS="-include /path/to/recorder/recorder.h" \
    -DFUZZ_LIBS=/path/to/main.o
cmake --build build-record --target fuzz

FUZZ=rolling_bloom_filter build-record/bin/fuzz -o worst.bin
```

Use absolute paths. `FUZZ_LIBS` links `recorder/main.cpp`, and Core then leaves
out the `main()` of `fuzz.cpp`. Do not set `SANITIZERS=fuzzer`, which would add
the one of libFuzzer. For [timing](#timing), build the original and the rewritten
harness with the same options except `APPEND_CXXFLAGS` and `FUZZ_LIBS`.

This was tried with `rolling_bloom_filter` and `bloom_filter` at commit
`bc8779d0269c`, without the wallet and IPC, and with the other harnesses removed
from `src/test/fuzz/CMakeLists.txt` to save time.

### Limits

- Some pinned runs have no input. If the harness consumes input after
  `ConsumeRemainingBytes()`, or after a check saw that none is left, the values of
  the later calls cannot be reproduced. This is reported.
- `remaining_bytes()` returns what is left of the seed while recording, since the
  later calls are not known yet. If only the number differs, and not the calls,
  there is a note. Comparing it with 0 is fine.
- Only the first `FuzzedDataProvider` over the whole input is recorded. Pinned
  calls of others, for example over bytes from the first, are reported.
- `ConsumeFloatingPointInRange()` may round to a value next to the maximum. This
  is reported, and the input gives the rounded value.
- If the harness crashes, does not terminate, or passes a minimum above the
  maximum, no input is written. A harness that hangs without calling the provider
  has to be interrupted.
- The harness must be deterministic, and must not depend on earlier runs in the
  same process. Input that it reads without a `FuzzedDataProvider` is not seen.
- C++ does not fix the order in which arguments such as `f(x.ConsumeBool(),
  x.ConsumeIntegral<int>())` are evaluated. Use the same compiler to record and to
  run. Clang and GCC differ here.
- A call in the lower bound of a pinned range is dropped by the rewritten harness,
  so its input may be wrong. `--record` warns about this.
- A fuzzer whose `-max_len` is below the size of `worst.bin` cannot find it.

## Timing

`scripts/compare.sh` runs both harnesses on the generated input:

```sh
scripts/compare.sh [-n <N>] <ORIGINAL> <REWRITTEN> <INPUT> [<EXTRA>...]
```

| Argument | Meaning |
|---|---|
| `<ORIGINAL>` | binary of the original harness, runs `<INPUT>` |
| `<REWRITTEN>` | binary of the rewritten harness, runs `<INPUT>.rewritten` |
| `<INPUT>` | the file passed to `record -o`, which wrote both |
| `<EXTRA>...` | more inputs for the original harness, such as corpus files; if `<EXTRA>.rewritten` exists, the rewritten harness runs that |
| `-n <N>` | timed runs of each (default 10), after one that is not counted |

It does not build the binaries. They must run the file given as their only
argument, as libFuzzer and the `main()` of Bitcoin Core's `fuzz.cpp` do, and
should be built with the same flags. Environment variables such as `FUZZ` are
passed on. The script needs bash 5, and stops if a run fails.

This is Bitcoin Core's `rolling_bloom_filter`, built as [above](#bitcoin-core)
with `-DCMAKE_BUILD_TYPE=Release`. `empty` was generated without a seed, and
`random` with the 200 kB of random bytes in `seed`:

```
$ FUZZ=rolling_bloom_filter scripts/compare.sh -n 50 fuzz-orig fuzz-rewr empty random seed
50 timed runs each; ratio = median / median of the first row
harness       median ms       min ms    ratio  input
original           3.23         3.11     1.00  ./empty
rewritten          3.39         3.13     1.05  ./empty.rewritten
original           1.82         1.58     0.56  (empty)
original          10.00         8.86     3.09  ./random
rewritten          9.75         8.79     3.02  ./random.rewritten
original           8.77         8.17     2.71  ./seed
```

- The rewritten harness should take about as long as the original on its own
  input. If it is much slower, check the warnings of the rewrite and of `record`.
- `(empty)` is the original harness on an empty file. That is mostly startup,
  which is part of every time. When the other rows are close to it, the ratios say
  little about the harness.
- An `<EXTRA>` with a ratio above 1 is slower than the generated input, so that
  input is not the worst case. Here the seed matters more than the pinned values:
  `random` is three times as slow as `empty`, and only a little slower than the
  seed itself.
- Runs take turns, so that other load on the machine affects all rows. Small
  differences are still noise. For short runs use a larger `-n`.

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
  which branch is most expensive is harness-specific. A
  [search](#searching-for-a-slow-input) can find these, but only for the input of
  the original harness.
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

The tests in `tests/record.rs` compile small harnesses, so they need a compiler
that finds `<fuzzer/FuzzedDataProvider.h>`, such as clang. Set `CXX` to choose it.
Without one they are skipped. Those in
`tests/compare.rs` need bash 5.

CI also runs `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings`.
