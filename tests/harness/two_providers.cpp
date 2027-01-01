// The second provider reads bytes that came from the first one.
#include <fuzzer/FuzzedDataProvider.h>

#include <limits>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    FuzzedDataProvider first(data, size);
    const auto bytes{first.ConsumeBytes<uint8_t>(4)};
    FuzzedDataProvider second(bytes.data(), bytes.size());
    for (int i{0}; i < 9; ++i) (void)second.ConsumeBool();
    return 0;
}
