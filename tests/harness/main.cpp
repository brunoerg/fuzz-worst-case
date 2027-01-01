// Runs a toy harness on one input file, without libFuzzer.
#include <cstdint>
#include <fstream>
#include <iterator>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);

int main(int argc, char** argv)
{
    if (argc != 2) return 1;
    std::ifstream file{argv[1], std::ios::binary};
    if (!file) return 1;
    const std::vector<char> input{std::istreambuf_iterator<char>{file}, {}};
    return LLVMFuzzerTestOneInput(reinterpret_cast<const uint8_t*>(input.data()), input.size());
}
