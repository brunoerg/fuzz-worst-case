// An operation is expensive only after others in the right order, which pinned
// or constant selectors never give. Prints the amount of work.
#include <fuzzer/FuzzedDataProvider.h>

#include <cstdio>
#include <limits>

#define LIMITED_WHILE(condition, limit) \
    for (unsigned _count{limit}; (condition) && _count; --_count)

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    unsigned work{0}, rounds{0}, state{0};
    const auto key{fdp.ConsumeIntegral<uint32_t>()};
    LIMITED_WHILE(fdp.remaining_bytes() > 0, 200) {
        ++rounds;
        const auto operation{fdp.ConsumeIntegralInRange<unsigned>(0, 7)};
        const auto argument{fdp.ConsumeIntegral<uint16_t>()};
        // The operations 2, 5, 1, 6, each with an argument that fits the key.
        constexpr unsigned ORDER[]{2, 5, 1, 6};
        if (operation != ORDER[state] || argument != (key + state) % 1000) {
            state = 0;
            continue;
        }
        if (++state < 4) continue;
        state = 0;
        ++work;
        volatile unsigned sink{0};
        for (unsigned i{0}; i < 200'000; ++i) sink = sink + i;
    }
    std::printf("rounds %u work %u\n", rounds, work);
    return 0;
}
