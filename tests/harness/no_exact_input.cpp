// No input can give the pinned value here, because nothing is left for it.
#include <fuzzer/FuzzedDataProvider.h>

#include <limits>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    const auto rest{fdp.ConsumeRemainingBytes<uint8_t>()};
    return fdp.ConsumeIntegral<uint8_t>() > rest.size() ? 0 : 0;
}
