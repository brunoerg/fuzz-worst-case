// Ends when the input runs out, which never happens with a pinned condition.
#include <fuzzer/FuzzedDataProvider.h>

// Many helpers in Bitcoin Core are noexcept, so a failed run cannot throw.
static bool More(FuzzedDataProvider& fdp) noexcept { return fdp.ConsumeBool(); }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    while (More(fdp)) {}
    return 0;
}
