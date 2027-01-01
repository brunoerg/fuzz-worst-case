// A loop that is not rewritten and ends with the input. Prints what it observes.
#include <fuzzer/FuzzedDataProvider.h>

#include <cstdio>
#include <limits>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    while (fdp.remaining_bytes() > 0) {
        const auto bytes{fdp.ConsumeBytesAsString(3)};
        if (fdp.ConsumeBool()) std::printf("%s %d\n", bytes.c_str(), fdp.ConsumeIntegral<int16_t>());
    }
    return 0;
}
