// Ends when the input runs out, which never happens with a pinned condition.
#include <fuzzer/FuzzedDataProvider.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    while (fdp.ConsumeBool()) {}
    return 0;
}
