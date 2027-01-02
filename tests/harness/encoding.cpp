// Not a harness: forces values of scalar calls with a plan, and checks that the
// real FuzzedDataProvider decodes them from the recorded bytes. Needs
// `-include recorder/recorder.h`.
#include <cstdio>
#include <limits>

using namespace fuzz_worst_case;

enum class Color { RED, GREEN, BLUE, kMaxValue = BLUE };

static int g_errors{0};

/// Force `want`, which is `offset` above the minimum, in the second of three
/// calls, so that bytes of the wrong number or order affect its neighbors.
template <typename T, typename Call, typename RealCall>
static void Check(const char* name, T want, uint64_t offset, Call call, RealCall real_call)
{
    const uint8_t seed[]{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x77, 0x42};
    Plan plan;
    plan.offsets[1] = offset;
    g_state = State{};
    g_state.mode = Mode::RECORD;
    g_state.data = seed;
    g_state.size = sizeof(seed);
    g_state.plan = &plan;
    FuzzedDataProvider fdp(seed, sizeof(seed));
    const auto first{fdp.ConsumeIntegral<uint8_t>()};
    const T forced = call(fdp);
    const auto last{fdp.ConsumeIntegral<uint8_t>()};

    const std::vector<uint8_t> input{g_state.back.rbegin(), g_state.back.rend()};
    FuzzedDataProviderReal real(input.data(), input.size());
    const bool ok{real.ConsumeIntegral<uint8_t>() == first && real_call(real) == want &&
                  real.ConsumeIntegral<uint8_t>() == last && real.remaining_bytes() == 0};
    const Decision& decision{g_state.decisions.at(1)};
    if (ok && forced == want && first == 0x42 && decision.offset == offset && g_state.decisions.size() == 3) return;
    std::printf("%s: offset %llu is wrong\n", name, static_cast<unsigned long long>(offset));
    ++g_errors;
}

template <typename T>
static void CheckRange(const char* name, T min, T max)
{
    const uint64_t range{static_cast<uint64_t>(max) - static_cast<uint64_t>(min)};
    const auto check{[&](uint64_t offset) {
        const T want = static_cast<T>(static_cast<uint64_t>(min) + offset);
        Check(name, want, offset, [&](auto& f) { return f.template ConsumeIntegralInRange<T>(min, max); },
              [&](auto& f) { return f.template ConsumeIntegralInRange<T>(min, max); });
        Check(name, want, offset, [&](auto& f) { return f.template PinIntegralInRange<T>(min, max); },
              [&](auto& f) { return f.template ConsumeIntegralInRange<T>(min, max); });
        if (min != std::numeric_limits<T>::min() || max != std::numeric_limits<T>::max()) return;
        Check(name, want, offset, [](auto& f) { return f.template ConsumeIntegral<T>(); },
              [](auto& f) { return f.template ConsumeIntegral<T>(); });
        Check(name, want, offset, [](auto& f) { return f.template PinIntegral<T>(); },
              [](auto& f) { return f.template ConsumeIntegral<T>(); });
    }};
    // Every value of a small range, and about a thousand of a large one.
    const uint64_t step{range / 1000 + 1};
    for (uint64_t offset{0};; offset += step) {
        check(offset);
        if (range - offset < step) break;
    }
    check(range);
}

template <typename T>
static void CheckFullRange(const char* name)
{
    CheckRange<T>(name, std::numeric_limits<T>::min(), std::numeric_limits<T>::max());
}

/// What calls return after the end of a seed that is repeated.
static void CheckRepeat()
{
    const auto check{[](const char* name, std::vector<uint8_t> seed, std::vector<int> want) {
        Plan plan;
        plan.follow = Follow::REPEAT;
        plan.offsets[7] = 9;
        g_state = State{};
        g_state.mode = Mode::RECORD;
        g_state.data = seed.data();
        g_state.size = seed.size();
        g_state.plan = &plan;
        FuzzedDataProvider fdp(seed.data(), seed.size());
        // One call before a loop, and two in it.
        std::vector<int> got{fdp.ConsumeIntegralInRange<int>(0, 99)};
        for (int i{0}; i < 4 && fdp.PinInputLeft(); ++i) {
            got.push_back(fdp.PinIntegralInRange<int>(0, 9));
            got.push_back(fdp.ConsumeIntegralInRange<int>(0, 19));
        }
        if (got == want) return;
        std::printf("%s: wrong values\n", name);
        ++g_errors;
    }};
    // The seed is read from its end. The planned value does not shift the others.
    check("repeat", {14, 4, 13, 3, 50}, {50, 3, 13, 4, 14, 3, 13, 9, 14});
    check("repeat nothing", {}, {0, 9, 0, 9, 0, 9, 0, 9, 0});
}

int main()
{
    CheckRepeat();
    CheckFullRange<int8_t>("int8_t");
    CheckFullRange<uint8_t>("uint8_t");
    CheckFullRange<int16_t>("int16_t");
    CheckFullRange<int32_t>("int32_t");
    CheckFullRange<int64_t>("int64_t");
    CheckFullRange<uint64_t>("uint64_t");
    CheckRange<int>("single", 7, 7);
    CheckRange<int>("signed", -5, 1000);
    CheckRange<int>("negative", -1000, -3);
    CheckRange<int8_t>("signed bytes", -100, 100);
    CheckRange<int64_t>("wide", -70'000, 1'000'000'007);
    CheckRange<int64_t>("widest", std::numeric_limits<int64_t>::min(), 0);
    for (const bool value : {false, true}) {
        const auto real{[](auto& f) { return f.ConsumeBool(); }};
        Check("bool", value, value, real, real);
        Check("pinned bool", value, value, [](auto& f) { return f.PinBool(); }, real);
    }
    for (const Color value : {Color::RED, Color::GREEN, Color::BLUE}) {
        const auto real{[](auto& f) { return f.template ConsumeEnum<Color>(); }};
        Check("enum", value, static_cast<uint64_t>(value), real, real);
        Check("pinned enum", value, static_cast<uint64_t>(value),
              [](auto& f) { return f.template PinEnum<Color>(); }, real);
    }
    for (const int value : {1, 2, 3}) {
        const auto pick{[](auto& f) { return f.PickValueInArray({10, 20, 30}); }};
        Check("pick", value * 10, value - 1, pick, pick);
    }
    std::printf("%d errors\n", g_errors);
    return g_errors != 0;
}
