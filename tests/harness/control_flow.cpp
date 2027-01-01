// The calls depend on earlier values, and some are made by a helper that is not
// rewritten. Prints what it observes.
#include <fuzzer/FuzzedDataProvider.h>

#include <cstdio>
#include <limits>

#define LIMITED_WHILE(condition, limit) \
    for (unsigned _count{limit}; (condition) && _count; --_count)

// Macro definitions are not rewritten, so this reads the seed, like the helpers
// in Bitcoin Core's util.h.
#define MORE(provider) provider.ConsumeBool()

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    size_t total{0};
    const auto limit{fdp.ConsumeIntegralInRange<unsigned>(1, 50)};
    LIMITED_WHILE(total < 2000 && fdp.ConsumeBool(), limit) {
        const auto bytes{fdp.ConsumeBytes<uint8_t>(fdp.ConsumeIntegralInRange<size_t>(0, 100))};
        total += bytes.size();
        switch (fdp.PickValueInArray({0, 1, 2})) {
        case 0: std::printf("zero %zu\n", bytes.size()); break;
        case 1: std::printf("one %d\n", fdp.ConsumeIntegral<int16_t>()); break;
        case 2: std::printf("two %s\n", fdp.ConsumeRandomLengthString(8).c_str()); break;
        }
    }
    std::printf("total %zu\n", total);
    while (MORE(fdp)) std::printf("more %d\n", fdp.ConsumeIntegral<uint8_t>());
    unsigned rounds{0};
    LIMITED_WHILE(fdp.remaining_bytes() > 0, 300) {
        ++rounds;
        if (fdp.ConsumeBool()) total += fdp.ConsumeIntegral<uint8_t>();
    }
    std::printf("rounds %u total %zu\n", rounds, total);
    return 0;
}
