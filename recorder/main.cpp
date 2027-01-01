// Runs a harness prepared by `fuzz-worst-case --record` and writes the input
// that it corresponds to. Link this instead of libFuzzer. See "Generating the
// input" in README.md.

#include "recorder.h"

#include <fstream>
#include <iterator>
#include <memory>

using namespace fuzz_worst_case;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);
extern "C" __attribute__((weak)) int LLVMFuzzerInitialize(int* argc, char*** argv);

namespace {

constexpr const char* USAGE{
    "usage: %s -o <FILE> [-s <SEED>] [-m <MAX_LEN>] [-n] [-- <HARNESS ARGS>]\n"
    "\n"
    "Writes <FILE>, for the original harness, and <FILE>.rewritten, for the\n"
    "rewritten harness.\n"
    "\n"
    "  -s <SEED>     input to read for the calls that are not pinned (default: empty)\n"
    "  -m <MAX_LEN>  give up if the input gets larger than this (default: 1048576)\n"
    "  -n            do not run the harness again to check the two inputs\n"
    "\n"
    "Exit code: 0 on success, 1 if nothing was written, 2 if the input is not exact.\n"};

void Run(Mode mode, const std::vector<uint8_t>& input)
{
    // An allocation of the exact size lets sanitizers see overflows.
    const std::unique_ptr<uint8_t[]> data{new uint8_t[input.size()]};
    std::copy(input.begin(), input.end(), data.get());
    g_state.mode = mode;
    g_state.data = data.get();
    g_state.size = input.size();
    g_state.provider_seen = false;
    g_state.next_event = 0;
    g_state.remaining_differs = 0;
    LLVMFuzzerTestOneInput(data.get(), input.size());
    g_state.mode = Mode::OFF;
}

void Replay(Mode mode, const std::vector<uint8_t>& input)
{
    const char* harness{mode == Mode::REPLAY_ORIGINAL ? "original" : "rewritten"};
    Run(mode, input);
    if (g_state.next_event != g_state.events.size()) {
        g_state.inexact = true;
        std::fprintf(stderr, "warning: the input for the %s harness is not exact: it makes %zu calls instead of %zu\n",
                     harness, g_state.next_event, g_state.events.size());
        return;
    }
    if (g_state.remaining_differs > 0) {
        std::fprintf(stderr,
                     "note: %s harness: remaining_bytes() returned another number than while recording, %zu time(s).\n"
                     "  The calls are the same, but work that depends on that number may differ.\n",
                     harness, g_state.remaining_differs);
    }
}

/// Front bytes in the order of consumption, then `middle`, which is never
/// consumed, then the back bytes in reverse.
std::vector<uint8_t> Serialize(const std::vector<uint8_t>& middle, const std::vector<uint8_t>& back)
{
    std::vector<uint8_t> input{g_state.front};
    input.insert(input.end(), middle.begin(), middle.end());
    input.insert(input.end(), back.rbegin(), back.rend());
    return input;
}

bool Write(const std::string& path, const std::vector<uint8_t>& input)
{
    std::ofstream file{path, std::ios::binary};
    file.write(reinterpret_cast<const char*>(input.data()), static_cast<std::streamsize>(input.size()));
    file.close();
    if (!file) {
        std::fprintf(stderr, "error: cannot write %s\n", path.c_str());
        return false;
    }
    std::fprintf(stderr, "wrote %s (%zu bytes)\n", path.c_str(), input.size());
    return true;
}

} // namespace

int main(int argc, char** argv)
{
    std::string output, seed_path;
    bool check{true};
    int i{1};
    for (; i < argc; ++i) {
        const std::string arg{argv[i]};
        const bool has_value{i + 1 < argc};
        char* end{nullptr};
        if (arg == "--") {
            break;
        } else if (arg == "-o" && has_value) {
            output = argv[++i];
        } else if (arg == "-s" && has_value) {
            seed_path = argv[++i];
        } else if (arg == "-m" && has_value && (g_state.max_len = std::strtoull(argv[++i], &end, 10)) > 0 && !*end) {
        } else if (arg == "-n") {
            check = false;
        } else {
            std::fprintf(stderr, USAGE, argv[0]);
            return EXIT_NOTHING_WRITTEN;
        }
    }
    if (output.empty() || output == seed_path) {
        std::fprintf(stderr, USAGE, argv[0]);
        return EXIT_NOTHING_WRITTEN;
    }

    std::vector<uint8_t> seed;
    if (!seed_path.empty()) {
        std::ifstream file{seed_path, std::ios::binary};
        seed.assign(std::istreambuf_iterator<char>{file}, {});
        if (!file) {
            std::fprintf(stderr, "error: cannot read %s\n", seed_path.c_str());
            return EXIT_NOTHING_WRITTEN;
        }
    }

    if (LLVMFuzzerInitialize) {
        // Only the arguments after `--` are for the harness.
        std::vector<char*> args{argv[0]};
        if (i < argc) args.insert(args.end(), argv + i + 1, argv + argc);
        int count{static_cast<int>(args.size())};
        args.push_back(nullptr);
        char** data{args.data()};
        LLVMFuzzerInitialize(&count, &data);
    }

    Run(Mode::RECORD, seed);
    if (!g_state.provider_seen) {
        std::fprintf(stderr, "error: the harness made no FuzzedDataProvider over its whole input; if it returns early\n"
                             "  for short inputs, pass a longer seed with -s\n");
        return EXIT_NOTHING_WRITTEN;
    }

    // Unused bytes of the seed only matter to a harness that looks at how much
    // is left.
    std::vector<uint8_t> middle;
    if (g_state.remaining_used) {
        middle.assign(seed.begin() + g_state.seed_front, seed.end() - g_state.seed_back);
    }
    const std::vector<uint8_t> rewritten{Serialize(middle, g_state.back_seeded)};
    // A last check for remaining input needs a byte to see.
    if (middle.empty() && g_state.input_left_last) middle.push_back(0);
    const std::vector<uint8_t> original{Serialize(middle, g_state.back)};

    if (!Write(output, original) || !Write(output + ".rewritten", rewritten)) return EXIT_NOTHING_WRITTEN;
    std::fflush(nullptr);

    if (check) {
        Replay(Mode::REPLAY_ORIGINAL, original);
        Replay(Mode::REPLAY_REWRITTEN, rewritten);
        if (!g_state.inexact) {
            std::fprintf(stderr, "checked: both inputs reproduce all %zu recorded calls\n", g_state.events.size());
        }
    }
    return g_state.inexact ? EXIT_NOT_EXACT : 0;
}
