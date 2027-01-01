// Straight-line code with one call of every kind. Prints what it observes.
#include <fuzzer/FuzzedDataProvider.h>

#include <cstdio>
#include <limits>

enum class Color { RED, GREEN, BLUE, kMaxValue = BLUE };

static void Print(const char* name, long double value) { std::printf("%s %.20Lg\n", name, value); }
static void Print(const char* name, const std::string& value)
{
    std::printf("%s", name);
    for (unsigned char c : value) std::printf(" %02x", c);
    std::printf("\n");
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    Print("bool", fdp.ConsumeBool());
    Print("u8", fdp.ConsumeIntegral<uint8_t>());
    Print("string", fdp.ConsumeRandomLengthString(4));
    Print("i16", fdp.ConsumeIntegral<int16_t>());
    Print("i64", fdp.ConsumeIntegral<int64_t>());
    Print("u64", fdp.ConsumeIntegral<uint64_t>());
    Print("range", fdp.ConsumeIntegralInRange<int>(-5, 1000));
    Print("wide", fdp.ConsumeIntegralInRange<int64_t>(-70'000, 1'000'000'007));
    Print("single", fdp.ConsumeIntegralInRange<int>(7, 7));
    Print("pick", fdp.PickValueInArray({10, 20, 30}));
    const auto bytes{fdp.ConsumeBytes<char>(3)};
    Print("bytes", std::string{bytes.begin(), bytes.end()});
    Print("enum", static_cast<int>(fdp.ConsumeEnum<Color>()));
    Print("float", fdp.ConsumeFloatingPoint<float>());
    Print("double", fdp.ConsumeFloatingPoint<double>());
    Print("float range", fdp.ConsumeFloatingPointInRange<double>(-1, 3));
    Print("probability", fdp.ConsumeProbability<float>());
    Print("unlimited", fdp.ConsumeRandomLengthString());
    Print("last", fdp.ConsumeIntegral<uint16_t>());
    return 0;
}
