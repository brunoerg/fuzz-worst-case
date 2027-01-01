// A FuzzedDataProvider that records what a harness consumes, so that an input
// reproducing the recorded run can be written. See "Generating the input" in
// README.md.
//
// Compile every source file that uses FuzzedDataProvider with
// `-include recorder/recorder.h`. This header includes the real one under
// another name, and the include guard of the real one then turns the later
// #include of the harness into a no-op.
//
// Needs C++17.

#ifndef FUZZ_WORST_CASE_RECORDER_H
#define FUZZ_WORST_CASE_RECORDER_H

#ifdef LLVM_FUZZER_FUZZED_DATA_PROVIDER_H_
#error "recorder.h must be included before FuzzedDataProvider.h; use -include"
#endif

// The real class does all the decoding, so the two cannot disagree on it.
#define FuzzedDataProvider FuzzedDataProviderReal
#if __has_include(<test/fuzz/FuzzedDataProvider.h>)
#include <test/fuzz/FuzzedDataProvider.h> // Bitcoin Core's copy
#else
#include <fuzzer/FuzzedDataProvider.h>
#endif
#undef FuzzedDataProvider

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <optional>

namespace fuzz_worst_case {

enum class Mode {
    /// Behave like the real provider.
    OFF,
    /// Return pinned values for Pin*() and read the seed for everything else.
    RECORD,
    /// Behave like the real provider, and check that every call returns what
    /// was recorded.
    REPLAY_ORIGINAL,
    /// The same for the rewritten harness: Pin*() does not consume input.
    REPLAY_REWRITTEN,
};

/// Exit codes of the recording program.
constexpr int EXIT_NOTHING_WRITTEN{1};
constexpr int EXIT_NOT_EXACT{2};

/// The result of one call. `value` is a hash if the result is a byte string.
struct Event {
    const char* name;
    uint64_t value;
    size_t size;
};

/// A scalar call while recording with a plan. Values are stored as the offset
/// from the minimum, so the domain is always [0, range].
struct Decision {
    uint64_t range;
    uint64_t offset;
    bool pinned;
};

/// Values to force while recording. Calls that it says nothing about return
/// what they do without a plan.
struct Plan {
    /// By the index of the decision, in the order of the calls. An earlier
    /// value can change which call has an index, so one that is out of range
    /// for the call is ignored.
    std::map<size_t, uint64_t> offsets;
    /// For every other decision with at most `max_choices` values, if it has
    /// this one.
    std::optional<uint64_t> fill;
    uint64_t max_choices{256};
};

struct State {
    Mode mode{Mode::OFF};
    size_t max_len{1 << 20};

    // The input of the current run, and whether a provider was made for it.
    const uint8_t* data{nullptr};
    size_t size{0};
    bool provider_seen{false};

    // The recorded run.
    std::vector<Event> events;
    std::vector<uint8_t> front;       //!< consumed from the start, in order
    std::vector<uint8_t> back;        //!< consumed from the end, in order
    std::vector<uint8_t> back_seeded; //!< `back` without the pinned calls
    size_t seed_front{0};             //!< bytes taken from either end of the seed
    size_t seed_back{0};
    bool input_left_last{false};      //!< nothing was consumed since PinInputLeft()
    bool remaining_used{false};       //!< remaining_bytes() was called
    const Plan* plan{nullptr};        //!< values to force, if any
    std::vector<Decision> decisions;  //!< only filled if there is a plan

    // The current replay.
    size_t next_event{0};
    size_t remaining_differs{0};

    bool inexact{false};
    unsigned warnings{0};

    // For the search, which makes many runs and goes on after a failed one.
    bool searching{false}; //!< do not exit if a run fails, and print nothing
    bool stopped{false};   //!< the current run failed
    std::chrono::steady_clock::time_point deadline{std::chrono::steady_clock::time_point::max()};
    unsigned calls_until_clock{0};
};

inline State g_state;

/// End a run that failed. While searching this returns, and the harness goes on
/// as if its input had ended, which is how it gets to an end by itself. Throwing
/// is no option, since many helpers in Bitcoin Core are noexcept.
inline void Stop(int exit_code)
{
    if (g_state.searching) {
        g_state.mode = Mode::OFF;
        g_state.stopped = true;
        return;
    }
    std::fflush(nullptr);
    std::_Exit(exit_code);
}

/// Report something that makes the generated input differ from the pinned run.
inline void WarnInexact(const char* what)
{
    constexpr unsigned MAX_WARNINGS{5};
    g_state.inexact = true;
    if (g_state.searching) return;
    if (++g_state.warnings > MAX_WARNINGS) return; // the call may be in a long loop
    std::fprintf(stderr, "warning: call #%zu: %s\n", g_state.events.size() + 1, what);
    if (g_state.warnings == MAX_WARNINGS) std::fprintf(stderr, "  Further warnings of this kind are not shown.\n");
}

inline void Fail(const char* what)
{
    if (!g_state.searching) {
        std::fprintf(stderr, "error: call #%zu: %s; no input written\n", g_state.events.size() + 1, what);
    }
    Stop(EXIT_NOTHING_WRITTEN);
}

/// The replay has left the recorded path, so going on is pointless and might
/// not even terminate.
inline void Diverged(const Event& got)
{
    const State& s{g_state};
    if (s.searching) return Stop(EXIT_NOT_EXACT);
    std::fprintf(stderr, "warning: the input for the %s harness is not exact\n",
                 s.mode == Mode::REPLAY_ORIGINAL ? "original" : "rewritten");
    if (s.next_event >= s.events.size()) {
        std::fprintf(stderr, "  call #%zu (%s) was not made while recording\n", s.next_event + 1, got.name);
    } else {
        const Event& want{s.events[s.next_event]};
        std::fprintf(stderr, "  call #%zu: recorded %s = %#llx (%zu bytes), but got %s = %#llx (%zu bytes)\n",
                     s.next_event + 1,
                     want.name, static_cast<unsigned long long>(want.value), want.size,
                     got.name, static_cast<unsigned long long>(got.value), got.size);
    }
    std::fprintf(stderr, "  There may be no exact input, for example if the harness consumes input after\n"
                         "  a call that takes all of it, or after seeing that none remains.\n");
    Stop(EXIT_NOT_EXACT);
}

/// Record the result of a call, or compare it to the recorded one.
inline void Log(const Event& event, bool compare_value = true)
{
    State& s{g_state};
    if (s.mode == Mode::OFF) return;
    if (s.searching && s.calls_until_clock-- == 0) {
        s.calls_until_clock = 1000;
        if (std::chrono::steady_clock::now() > s.deadline) return Fail("out of time");
    }
    if (s.mode == Mode::RECORD) {
        // Loops that consume nothing would otherwise use up the memory.
        if (s.events.size() >= (size_t{1} << 25)) return Fail("too many calls, the harness may not terminate");
        s.events.push_back(event);
        return;
    }
    if (s.next_event >= s.events.size()) return Diverged(event);
    const Event& want{s.events[s.next_event]};
    if (std::strcmp(want.name, event.name) != 0) return Diverged(event);
    if (compare_value && (want.value != event.value || want.size != event.size)) return Diverged(event);
    ++s.next_event;
}

/// The offset that the plan has for the next decision, if any.
inline std::optional<uint64_t> PlannedOffset(uint64_t range)
{
    const State& s{g_state};
    if (!s.plan) return std::nullopt;
    const auto it{s.plan->offsets.find(s.decisions.size())};
    if (it != s.plan->offsets.end() && it->second <= range) return it->second;
    if (s.plan->fill && range < s.plan->max_choices && *s.plan->fill <= range) return s.plan->fill;
    return std::nullopt;
}

inline void AddDecision(const Decision& decision)
{
    if (g_state.plan) g_state.decisions.push_back(decision);
}

template <typename T>
uint64_t ToBits(T value)
{
    if constexpr (std::is_floating_point_v<T>) {
        const double d{static_cast<double>(value)};
        uint64_t bits;
        static_assert(sizeof(bits) == sizeof(d));
        std::memcpy(&bits, &d, sizeof(bits));
        return bits;
    } else {
        return static_cast<uint64_t>(value);
    }
}

inline Event BytesEvent(const char* name, const void* data, size_t size)
{
    uint64_t hash{0xcbf29ce484222325}; // FNV-1a
    for (size_t i{0}; i < size; ++i) {
        hash = (hash ^ static_cast<const uint8_t*>(data)[i]) * 0x100000001b3;
    }
    return {name, hash, size};
}

} // namespace fuzz_worst_case

class FuzzedDataProvider
{
    using Real = FuzzedDataProviderReal;
    using Mode = fuzz_worst_case::Mode;
    template <typename F>
    using Result = std::invoke_result_t<F, Real&>;

public:
    FuzzedDataProvider(const uint8_t* data, size_t size) : m_real{data, size}
    {
        auto& s{fuzz_worst_case::g_state};
        m_is_main = s.mode != Mode::OFF && !s.provider_seen && data == s.data && size == s.size;
        s.provider_seen |= m_is_main;
    }

    FuzzedDataProvider(const FuzzedDataProvider&) = delete;
    FuzzedDataProvider& operator=(const FuzzedDataProvider&) = delete;

    // Calls that consume from the start of the input.

    template <typename T>
    std::vector<T> ConsumeBytes(size_t num_bytes)
    {
        return Bytes("ConsumeBytes", num_bytes, [&](Real& r) { return r.ConsumeBytes<T>(num_bytes); });
    }

    template <typename T>
    std::vector<T> ConsumeBytesWithTerminator(size_t num_bytes, T terminator = 0)
    {
        return Bytes("ConsumeBytesWithTerminator", num_bytes,
                     [&](Real& r) { return r.ConsumeBytesWithTerminator<T>(num_bytes, terminator); });
    }

    template <typename T>
    std::vector<T> ConsumeRemainingBytes()
    {
        return Bytes("ConsumeRemainingBytes", m_real.remaining_bytes(),
                     [](Real& r) { return r.ConsumeRemainingBytes<T>(); });
    }

    std::string ConsumeBytesAsString(size_t num_bytes)
    {
        return Bytes("ConsumeBytesAsString", num_bytes, [&](Real& r) { return r.ConsumeBytesAsString(num_bytes); });
    }

    std::string ConsumeRemainingBytesAsString()
    {
        return Bytes("ConsumeRemainingBytesAsString", m_real.remaining_bytes(),
                     [](Real& r) { return r.ConsumeRemainingBytesAsString(); });
    }

    size_t ConsumeData(void* destination, size_t num_bytes)
    {
        size_t written;
        if (Recording()) {
            const std::vector<uint8_t> chunk{TakeFront(num_bytes)};
            written = Decode(chunk, [&](Real& r) { return r.ConsumeData(destination, num_bytes); });
        } else {
            written = Input().ConsumeData(destination, num_bytes);
        }
        fuzz_worst_case::Log(fuzz_worst_case::BytesEvent("ConsumeData", destination, written));
        return written;
    }

    // Without an argument, the limit is the input itself. What is left of it is
    // not known while recording, but a terminated string does not depend on it.
    std::string ConsumeRandomLengthString() { return ConsumeRandomLengthString(std::numeric_limits<size_t>::max()); }

    std::string ConsumeRandomLengthString(size_t max_length)
    {
        // The real one reserves the smaller of max_length and the input left.
        const auto consume{[&](Real& r) { return r.ConsumeRandomLengthString(max_length); }};
        const std::string result{Recording() ? Decode(TakeString(max_length), consume) : consume(Input())};
        fuzz_worst_case::Log(fuzz_worst_case::BytesEvent("ConsumeRandomLengthString", result.data(), result.size()));
        return result;
    }

    // Calls that consume from the end of the input.

    template <typename T>
    T ConsumeIntegral()
    {
        constexpr T MIN{std::numeric_limits<T>::min()};
        return Choose("ConsumeIntegral", MIN, Range(MIN, std::numeric_limits<T>::max()),
                      [](Real& r) { return r.ConsumeIntegral<T>(); });
    }

    template <typename T>
    T ConsumeIntegralInRange(T min, T max)
    {
        if (!CheckRange(min, max)) return min;
        return Choose("ConsumeIntegralInRange", min, Range(min, max),
                      [&](Real& r) { return r.ConsumeIntegralInRange<T>(min, max); });
    }

    template <typename T>
    T ConsumeFloatingPoint()
    {
        return Scalar("ConsumeFloatingPoint", [](Real& r) { return r.ConsumeFloatingPoint<T>(); });
    }

    template <typename T>
    T ConsumeFloatingPointInRange(T min, T max)
    {
        if (!CheckRange(min, max)) return min;
        return Scalar("ConsumeFloatingPointInRange",
                      [&](Real& r) { return r.ConsumeFloatingPointInRange<T>(min, max); });
    }

    template <typename T>
    T ConsumeProbability()
    {
        return Scalar("ConsumeProbability", [](Real& r) { return r.ConsumeProbability<T>(); });
    }

    bool ConsumeBool()
    {
        return Choose("ConsumeBool", false, 1, [](Real& r) { return r.ConsumeBool(); });
    }

    template <typename T>
    T ConsumeEnum()
    {
        return Choose("ConsumeEnum", T{}, static_cast<uint32_t>(T::kMaxValue),
                      [](Real& r) { return r.ConsumeEnum<T>(); });
    }

    template <typename T, size_t size>
    T PickValueInArray(const T (&array)[size])
    {
        return array[PickIndex(size)];
    }

    template <typename T, size_t size>
    T PickValueInArray(const std::array<T, size>& array)
    {
        return array[PickIndex(size)];
    }

    template <typename T>
    T PickValueInArray(std::initializer_list<const T> list)
    {
        if (!list.size()) abort();
        return *(list.begin() + PickIndex(list.size()));
    }

    size_t remaining_bytes()
    {
        auto& s{fuzz_worst_case::g_state};
        const size_t remaining{Input().remaining_bytes()};
        // While recording, the bytes for later calls are not known yet. So the
        // number may differ in the replay, which matters for certain only if
        // one of them is zero.
        bool compare{true};
        if (m_is_main && s.mode == Mode::RECORD) {
            s.remaining_used = true;
        } else if (m_is_main && s.next_event < s.events.size()) {
            const size_t recorded{static_cast<size_t>(s.events[s.next_event].value)};
            compare = (recorded == 0) != (remaining == 0);
            s.remaining_differs += recorded != remaining;
        }
        fuzz_worst_case::Log({"remaining_bytes", remaining, 0}, compare);
        return remaining;
    }

    // What `fuzz-worst-case --record` puts in place of the calls that the
    // rewritten harness pins.

    bool PinBool()
    {
        return PinChoice("PinBool", true, 1, [](Real& r) { return r.ConsumeBool(); });
    }

    template <typename T>
    T PinIntegral()
    {
        return PinIntegralInRange<T>(std::numeric_limits<T>::min(), std::numeric_limits<T>::max());
    }

    template <typename T>
    T PinIntegralInRange(T min, T max)
    {
        if (!CheckRange(min, max)) return min;
        return PinChoice("PinIntegralInRange", max, Range(min, max),
                         [&](Real& r) { return r.ConsumeIntegralInRange<T>(min, max); });
    }

    template <typename T>
    T PinEnum()
    {
        return PinChoice("PinEnum", T::kMaxValue, static_cast<uint32_t>(T::kMaxValue),
                         [](Real& r) { return r.ConsumeEnum<T>(); });
    }

    template <typename T>
    T PinProbability()
    {
        return PinFloat("PinProbability", T{1}, [](Real& r) { return r.ConsumeProbability<T>(); });
    }

    template <typename T>
    T PinFloatingPoint()
    {
        return PinFloat("PinFloatingPoint", std::numeric_limits<T>::max(),
                        [](Real& r) { return r.ConsumeFloatingPoint<T>(); });
    }

    template <typename T>
    T PinFloatingPointInRange(T min, T max)
    {
        if (!CheckRange(min, max)) return min;
        return PinFloat("PinFloatingPointInRange", max,
                        [&](Real& r) { return r.ConsumeFloatingPointInRange<T>(min, max); });
    }

    /// Stands for a `remaining_bytes() > 0` that the rewriter replaces by true.
    bool PinInputLeft()
    {
        auto& s{fuzz_worst_case::g_state};
        bool result{Input().remaining_bytes() > 0};
        if (Recording()) {
            s.input_left_last = true;
            result = true;
        } else if (s.mode == Mode::REPLAY_REWRITTEN) {
            result = true;
        } else if (s.mode == Mode::RECORD) {
            NotMain();
        }
        fuzz_worst_case::Log({"PinInputLeft", result, 0});
        return result;
    }

private:
    Real m_real;          //!< over the seed while recording
    bool m_is_main{false}; //!< reads the whole input, rather than some other data

    /// What to read from if not recording: nothing is left after a failure.
    Real& Input()
    {
        if (m_is_main && fuzz_worst_case::g_state.stopped) (void)m_real.ConsumeRemainingBytes<uint8_t>();
        return m_real;
    }

    bool Recording() const { return m_is_main && fuzz_worst_case::g_state.mode == Mode::RECORD; }

    static void NotMain()
    {
        fuzz_worst_case::WarnInexact("pinned, but on a FuzzedDataProvider that is not the first one over the whole "
                                     "input; not recorded, it returns what its own data says");
    }

    /// Whether to go on with the call. The real provider aborts if the minimum
    /// is above the maximum, so a run that failed must not get there.
    template <typename T>
    static bool CheckRange(T min, T max)
    {
        const auto& s{fuzz_worst_case::g_state};
        if (min <= max) return true;
        if (s.mode == Mode::RECORD) {
            fuzz_worst_case::Fail("the minimum is above the maximum, where the original harness aborts");
        }
        return !s.stopped;
    }

    /// Run `consume` on the real provider over just `chunk`.
    template <typename F>
    static Result<F> Decode(const std::vector<uint8_t>& chunk, F consume)
    {
        static constexpr uint8_t EMPTY{0};
        Real real{chunk.empty() ? &EMPTY : chunk.data(), chunk.size()};
        return consume(real);
    }

    static void CheckSize()
    {
        const auto& s{fuzz_worst_case::g_state};
        if (s.front.size() + s.back.size() > s.max_len) {
            fuzz_worst_case::Fail("the input is over the size limit (-m), or the harness does not terminate");
        }
    }

    uint8_t SeedFront()
    {
        uint8_t byte;
        m_real.ConsumeData(&byte, 1);
        ++fuzz_worst_case::g_state.seed_front;
        return byte;
    }

    void AddFront(const std::vector<uint8_t>& chunk)
    {
        auto& s{fuzz_worst_case::g_state};
        s.front.insert(s.front.end(), chunk.begin(), chunk.end());
        if (!chunk.empty()) s.input_left_last = false;
        CheckSize();
    }

    /// Take bytes from the start of the seed, continuing with zeros after its
    /// end. A size over the limit means "all there is", so that adds no zeros.
    std::vector<uint8_t> TakeFront(size_t num_bytes)
    {
        const auto& s{fuzz_worst_case::g_state};
        const size_t from_seed{std::min(num_bytes, m_real.remaining_bytes())};
        const bool fill{num_bytes <= s.max_len};
        std::vector<uint8_t> chunk;
        chunk.reserve(fill ? num_bytes : from_seed);
        while (chunk.size() < from_seed) chunk.push_back(SeedFront());
        if (fill) chunk.resize(num_bytes);
        AddFront(chunk);
        return chunk;
    }

    /// Take the encoding of a random length string from the seed. If the seed
    /// ends first, so does the string: it is terminated explicitly, because
    /// otherwise it would go on into the bytes of later calls.
    std::vector<uint8_t> TakeString(size_t max_length)
    {
        std::vector<uint8_t> chunk;
        for (size_t length{0}; length < max_length; ++length) {
            if (m_real.remaining_bytes() == 0) {
                chunk.insert(chunk.end(), {'\\', 0});
                break;
            }
            chunk.push_back(SeedFront());
            if (chunk.back() == '\\') {
                // At the very end of the input, a single backslash is enough.
                chunk.push_back(m_real.remaining_bytes() > 0 ? SeedFront() : uint8_t{'\\'});
                if (chunk.back() != '\\') break;
            }
        }
        AddFront(chunk);
        return chunk;
    }

    template <typename F>
    Result<F> Bytes(const char* name, size_t num_bytes, F consume)
    {
        Result<F> result = Recording() ? Decode(TakeFront(num_bytes), consume) : consume(Input());
        fuzz_worst_case::Log(fuzz_worst_case::BytesEvent(name, result.data(), result.size()));
        return result;
    }

    /// Record `bytes`, given in the order of consumption, and decode them.
    template <typename F>
    static Result<F> AddBack(const std::vector<uint8_t>& bytes, bool pinned, F consume)
    {
        auto& s{fuzz_worst_case::g_state};
        s.back.insert(s.back.end(), bytes.begin(), bytes.end());
        if (!pinned) s.back_seeded.insert(s.back_seeded.end(), bytes.begin(), bytes.end());
        if (!bytes.empty()) s.input_left_last = false;
        CheckSize();
        return Decode({bytes.rbegin(), bytes.rend()}, consume);
    }

    /// How many bytes `consume` takes from the end. Never depends on the data.
    template <typename F>
    static size_t Width(F consume)
    {
        const std::vector<uint8_t> probe(32);
        return Decode(probe, [&](Real& r) {
            (void)consume(r);
            return probe.size() - r.remaining_bytes();
        });
    }

    /// The bytes of the seed for a call that takes `width` from the end.
    std::vector<uint8_t> TakeBack(size_t width)
    {
        std::vector<uint8_t> bytes(width); // zeros after the end of the seed
        for (uint8_t& byte : bytes) {
            if (m_real.remaining_bytes() == 0) break;
            byte = m_real.ConsumeIntegral<uint8_t>();
            ++fuzz_worst_case::g_state.seed_back;
        }
        return bytes;
    }

    template <typename F>
    Result<F> Scalar(const char* name, F consume)
    {
        const Result<F> result{Recording() ? AddBack(TakeBack(Width(consume)), /*pinned=*/false, consume) :
                                             consume(Input())};
        fuzz_worst_case::Log({name, fuzz_worst_case::ToBits(result), 0});
        return result;
    }

    /// A call that returns one of the values from `min` to `min + range`, and
    /// for which a plan can choose which one.
    template <typename T, typename F>
    T Choose(const char* name, T min, uint64_t range, F consume)
    {
        if (!Recording()) return Scalar(name, consume);
        // A planned value replaces that of the seed, but still uses up its
        // bytes. Otherwise all later calls would read other ones.
        std::vector<uint8_t> bytes{TakeBack(Width(consume))};
        if (const auto planned{fuzz_worst_case::PlannedOffset(range)}) bytes = Encode(range, *planned);
        const T result{AddBack(bytes, /*pinned=*/false, consume)};
        fuzz_worst_case::AddDecision({range, Range(min, result), /*pinned=*/false});
        fuzz_worst_case::Log({name, fuzz_worst_case::ToBits(result), 0});
        return result;
    }

    size_t PickIndex(size_t size)
    {
        return Choose("PickValueInArray", size_t{0}, size - 1,
                      [&](Real& r) { return r.ConsumeIntegralInRange<size_t>(0, size - 1); });
    }

    /// The distance between two values, computed like the real provider does.
    template <typename T>
    static constexpr uint64_t Range(T min, T max)
    {
        return static_cast<uint64_t>(max) - static_cast<uint64_t>(min);
    }

    /// The bytes from which a range of this size decodes to its minimum plus
    /// `offset`: that number, most significant byte first. The size determines
    /// how many bytes are read.
    static std::vector<uint8_t> Encode(uint64_t range, uint64_t offset)
    {
        std::vector<uint8_t> bytes;
        for (; range > 0; range >>= 8, offset >>= 8) bytes.insert(bytes.begin(), static_cast<uint8_t>(offset));
        return bytes;
    }

    /// Pin a call to `max`, the last of `range + 1` values, unless there is a
    /// plan that chooses another one.
    template <typename T, typename F>
    T PinChoice(const char* name, T max, uint64_t range, F consume)
    {
        if (!Recording()) return Pin(name, max, {}, consume);
        const uint64_t offset{fuzz_worst_case::PlannedOffset(range).value_or(range)};
        const T result{AddBack(Encode(range, offset), /*pinned=*/true, consume)};
        fuzz_worst_case::AddDecision({range, offset, /*pinned=*/true});
        fuzz_worst_case::Log({name, fuzz_worst_case::ToBits(result), 0});
        return result;
    }

    template <typename T, typename F>
    T PinFloat(const char* name, T want, F consume)
    {
        // All ones is probability 1, and true for the bool that may precede it.
        return Pin(name, want, std::vector<uint8_t>(Width(consume), 0xff), consume);
    }

    /// `bytes` are those to record, in the order of consumption.
    template <typename T, typename F>
    T Pin(const char* name, T want, const std::vector<uint8_t>& bytes, F consume)
    {
        const Mode mode{fuzz_worst_case::g_state.mode};
        T result;
        if (mode == Mode::REPLAY_REWRITTEN) {
            result = want;
        } else if (Recording()) {
            result = AddBack(bytes, /*pinned=*/true, consume);
            if (result != want) {
                fuzz_worst_case::WarnInexact("rounding keeps the original harness from getting exactly the pinned "
                                             "floating point value; using the value that it gets");
            }
        } else {
            if (mode == Mode::RECORD) NotMain();
            result = consume(Input());
        }
        // Any difference in the rewritten harness has been reported above.
        const bool compare_value{mode != Mode::REPLAY_REWRITTEN};
        fuzz_worst_case::Log({name, fuzz_worst_case::ToBits(result), 0}, compare_value);
        return result;
    }
};

#endif // FUZZ_WORST_CASE_RECORDER_H
