// Rounding keeps the last call from ever returning its maximum, so there is no
// exact input for the pinned values.
#include <fuzzer/FuzzedDataProvider.h>

#include <cstdio>
#include <limits>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    const int number{fdp.ConsumeIntegralInRange<int>(0, 3)};
    std::printf("%d %.17g\n", number, fdp.ConsumeFloatingPointInRange<double>(-0.1, 0.3));
    return 0;
}
