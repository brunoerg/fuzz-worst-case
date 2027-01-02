// The values of the selectors decide how much work is done, and the largest
// ones are cheap. Prints the amount of work.
#include <fuzzer/FuzzedDataProvider.h>

#include <cstdio>
#include <limits>

// Macro definitions are not rewritten, so this selector reads the seed.
#define SELECT(provider) provider.ConsumeIntegralInRange<int>(0, 2)

static unsigned g_work;

static void Work(unsigned units)
{
    g_work += units;
    volatile unsigned sink{0};
    for (unsigned i{0}; i < units * 50'000; ++i) sink = sink + i;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    g_work = 0;
    for (int round{0}; round < 3; ++round) {
        switch (fdp.ConsumeIntegralInRange<int>(-2, 3)) {
        case -1: Work(1); break;
        case 1: Work(4); break;
        case 3: break;
        }
        if (SELECT(fdp) == 1) Work(3);
    }
    std::printf("work %u\n", g_work);
    return 0;
}
