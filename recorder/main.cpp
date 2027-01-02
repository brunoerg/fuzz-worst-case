// Runs a harness prepared by `fuzz-worst-case --record` and writes the input
// that it corresponds to. Link this instead of libFuzzer. See "Generating the
// input" in README.md.

#include "recorder.h"

#include <algorithm>
#include <cctype>
#include <ctime>
#include <fstream>
#include <iterator>
#include <limits>
#include <map>
#include <memory>

using namespace fuzz_worst_case;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);
extern "C" __attribute__((weak)) int LLVMFuzzerInitialize(int* argc, char*** argv);

namespace {

constexpr const char* USAGE{
    "usage: %s -o <FILE> [-s <SEED>] [-m <MAX_LEN>] [-n] [-S [SEARCH OPTIONS]] [-- <HARNESS ARGS>]\n"
    "\n"
    "Writes <FILE>, for the original harness, and <FILE>.rewritten, for the\n"
    "rewritten harness.\n"
    "\n"
    "  -s <SEED>     input to read for the calls that are not pinned (default: empty)\n"
    "  -m <MAX_LEN>  give up if the input gets larger than this (default: 1048576)\n"
    "  -n            do not run the harness again to check the two inputs\n"
    "  -S            search for values that make the original harness slow, starting from\n"
    "                the seeds as they are and from the pinned values\n"
    "\n"
    "Search options:\n"
    "  -s <SEED>          may be repeated, each seed is a starting point\n"
    "  --trials <N>       stop after running the harness N times (default: 20000)\n"
    "  --seconds <T>      stop after T seconds (default: 120)\n"
    "  --max-choices <K>  try every value of a call that has at most K (default: 256)\n"
    "  --passes <P>       how often to go through all calls (default: 3)\n"
    "\n"
    "Exit code: 0 on success, 1 if nothing was written, 2 if the input is not exact.\n"};

using Bytes = std::vector<uint8_t>;
using Clock = std::chrono::steady_clock;

/// CPU time of this thread in seconds.
double CpuTime()
{
    timespec time{};
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &time);
    return static_cast<double>(time.tv_sec) + static_cast<double>(time.tv_nsec) * 1e-9;
}

/// Returns the CPU time that the harness took.
double Run(Mode mode, const Bytes& input)
{
    // An allocation of the exact size lets sanitizers see overflows.
    const std::unique_ptr<uint8_t[]> data{new uint8_t[input.size()]};
    std::copy(input.begin(), input.end(), data.get());
    g_state.mode = mode;
    g_state.data = data.get();
    g_state.size = input.size();
    g_state.provider_seen = false;
    g_state.stopped = false;
    g_state.next_event = 0;
    g_state.remaining_differs = 0;
    const double start{CpuTime()};
    LLVMFuzzerTestOneInput(data.get(), input.size());
    const double elapsed{CpuTime() - start};
    g_state.mode = Mode::OFF;
    return elapsed;
}

/// Record a run from scratch.
void Record(const Bytes& seed)
{
    State& s{g_state};
    s.events.clear();
    s.front.clear();
    s.back.clear();
    s.back_seeded.clear();
    s.seed_front = s.seed_back = 0;
    s.input_left_last = s.remaining_used = false;
    s.decisions.clear();
    s.pattern_uses.clear();
    s.cycle.reset();
    s.pinned_changed = false;
    s.inexact = false;
    s.warnings = 0;
    Run(Mode::RECORD, seed);
}

void Replay(Mode mode, const Bytes& input)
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
Bytes Serialize(const Bytes& middle, const Bytes& back)
{
    Bytes input{g_state.front};
    input.insert(input.end(), middle.begin(), middle.end());
    input.insert(input.end(), back.rbegin(), back.rend());
    return input;
}

struct Inputs {
    Bytes original;
    Bytes rewritten;
};

/// The inputs for the recorded run.
Inputs MakeInputs(const Bytes& seed)
{
    // Unused bytes of the seed only matter to a harness that looks at how much
    // is left.
    Bytes middle;
    if (g_state.remaining_used) {
        middle.assign(seed.begin() + g_state.seed_front, seed.end() - g_state.seed_back);
    }
    Bytes rewritten{Serialize(middle, g_state.back_seeded)};
    // A last check for remaining input needs a byte to see.
    if (middle.empty() && g_state.input_left_last) middle.push_back(0);
    return {Serialize(middle, g_state.back), std::move(rewritten)};
}

struct Limits {
    uint64_t trials{20'000};
    uint64_t seconds{120};
    uint64_t max_choices{256};
    uint64_t passes{3};
};

/// Looks for the plan whose input takes the original harness the longest.
class Search
{
public:
    /// A seed, a plan for it, and what came out.
    struct Candidate {
        const Bytes* seed{nullptr};
        Plan plan{};
        std::vector<Decision> decisions{};
        double cost{0};
    };

    explicit Search(const Limits& limits) : m_limits{limits} {}

    /// `names` are those of the seeds. The result has the default plan if
    /// there is no exact input.
    Candidate Find(const std::vector<Bytes>& seeds, const std::vector<std::string>& names)
    {
        g_state.searching = true;
        std::vector<Candidate> starts;
        const auto by_cost{[](const Candidate& a, const Candidate& b) { return a.cost > b.cost; }};
        const auto start{[&](const Bytes& seed, Follow follow) {
            if (starts.empty() || !Exhausted()) starts.push_back(Start(seed, names[&seed - seeds.data()], follow));
        }};
        // The seeds as they are come first: nothing else is known to be slow.
        // An empty one has nothing to follow.
        for (const Bytes& seed : seeds) {
            if (!seed.empty()) start(seed, Follow::SEED);
        }
        std::stable_sort(starts.begin(), starts.end(), by_cost);
        std::vector<const Bytes*> to_repeat;
        for (const Candidate& candidate : starts) to_repeat.push_back(candidate.seed);
        for (const Bytes& seed : seeds) start(seed, Follow::UNPINNED);
        // These can take much longer than the seed, so the most promising ones
        // first, in case the time runs out.
        for (const Bytes* seed : to_repeat) start(*seed, Follow::REPEAT);
        std::stable_sort(starts.begin(), starts.end(), by_cost);
        Compare(starts);
        std::stable_sort(starts.begin(), starts.end(), by_cost);
        if (starts.front().cost > 0) {
            m_best = starts.front();
        } else {
            // Without any exact input, go on from the default plan.
            const auto it{std::find_if(starts.begin(), starts.end(),
                                       [](const auto& c) { return c.plan.follow == Follow::UNPINNED; })};
            m_best = it != starts.end() ? *it : Candidate{&seeds.front()};
        }
        const double baseline{m_best.cost};

        std::vector<const Bytes*> filled;
        for (const Candidate& candidate : starts) {
            if (std::count(filled.begin(), filled.end(), candidate.seed) > 0) continue;
            filled.push_back(candidate.seed);
            Fill(*candidate.seed);
        }
        TryPatterns();
        for (uint64_t pass{0}; pass < m_limits.passes && !Exhausted(); ++pass) {
            if (!Descend()) break;
        }

        g_state.searching = false;
        std::fprintf(stderr, "search: %llu runs in %.1f s, best cost %.3f ms, baseline cost %.3f ms\n",
                     static_cast<unsigned long long>(m_runs), Elapsed(), m_best.cost * 1e3, baseline * 1e3);
        return std::move(m_best);
    }

private:
    /// How much slower a candidate has to be, so that it is not just noise.
    static constexpr double MIN_GAIN{1.02};
    /// How much of the budget may be used up after Fill() and TryPatterns().
    static constexpr double FILL_END{0.4};
    static constexpr double PATTERNS_END{0.5};

    const Limits m_limits;
    const Clock::time_point m_start{Clock::now()};
    uint64_t m_runs{0};
    unsigned m_attempts{0};
    double m_refresh_seconds{0}; //!< spent on measuring the best plan again
    uint64_t m_largest_range{0}; //!< of the decisions with few values seen so far
    Candidate m_best;

    double Elapsed() const { return std::chrono::duration<double>(Clock::now() - m_start).count(); }

    /// Whether that fraction of the budget is used up. A candidate takes at
    /// least two runs.
    bool Exhausted(double fraction = 1) const
    {
        return static_cast<double>(m_runs + 2) > static_cast<double>(m_limits.trials) * fraction ||
               Elapsed() >= static_cast<double>(m_limits.seconds) * fraction;
    }

    /// Run the harness, and return the time unless the run failed.
    std::optional<double> TryRun(Mode mode, const Bytes& input)
    {
        ++m_runs;
        double elapsed{0};
        if (mode == Mode::RECORD) {
            Record(input);
        } else {
            elapsed = Run(mode, input);
        }
        if (g_state.stopped) return std::nullopt;
        return elapsed;
    }

    /// Run the harness a few times if it is fast, and return the shortest time.
    std::optional<double> Measure(Mode mode, const Bytes& input)
    {
        constexpr double ENOUGH{0.002};
        constexpr int MAX_REPEATS{50};
        std::optional<double> best;
        double total{0};
        for (int i{0}; i < MAX_REPEATS && total < ENOUGH; ++i) {
            if (i > 0 && Exhausted()) break;
            const auto elapsed{TryRun(mode, input)};
            if (!elapsed) return std::nullopt;
            if (mode == Mode::REPLAY_ORIGINAL && g_state.next_event != g_state.events.size()) return std::nullopt;
            best = std::min(best.value_or(*elapsed), *elapsed);
            total += *elapsed;
        }
        return best;
    }

    /// The cost is 0 if there is no exact input, or no budget to find out.
    Candidate Evaluate(const Bytes& seed, Plan plan)
    {
        plan.max_choices = m_limits.max_choices;
        Candidate result{&seed, std::move(plan)};
        if (m_runs > 0 && Exhausted()) return result;
        g_state.plan = &result.plan;
        // An inexact one would only fail the check at the end.
        const bool recorded{TryRun(Mode::RECORD, seed) && g_state.provider_seen && !g_state.inexact};
        g_state.plan = nullptr;
        for (const Decision& decision : g_state.decisions) {
            if (decision.range < m_limits.max_choices) m_largest_range = std::max(m_largest_range, decision.range);
        }
        if (recorded) {
            result.cost = Measure(Mode::REPLAY_ORIGINAL, MakeInputs(seed).original).value_or(0);
        }
        result.decisions = std::move(g_state.decisions);
        return result;
    }

    Candidate Start(const Bytes& seed, const std::string& name, Follow follow)
    {
        Plan plan;
        plan.follow = follow;
        Candidate start{Evaluate(seed, std::move(plan))};
        // From now on. A slow harness has to get through its first run.
        g_state.deadline = m_start + std::chrono::seconds{m_limits.seconds};
        const char* how{follow == Follow::SEED ? " as it is" : follow == Follow::REPEAT ? " repeated" : ""};
        if (start.cost > 0) {
            std::fprintf(stderr, "seed %s%s: recorded %.3f ms\n", name.c_str(), how, start.cost * 1e3);
        } else {
            std::fprintf(stderr, "seed %s%s: no exact input\n", name.c_str(), how);
        }
        return start;
    }

    /// Measure the slowest ones again in turns if they are close, and keep the
    /// lowest cost of each. Otherwise noise would decide between them.
    void Compare(std::vector<Candidate>& sorted)
    {
        constexpr int ROUNDS{3};
        constexpr size_t MAX_CANDIDATES{5};
        constexpr double CLOSE{0.9};
        const double slowest{sorted.front().cost};
        size_t count{0};
        while (count < std::min(sorted.size(), MAX_CANDIDATES) && sorted[count].cost > slowest * CLOSE) ++count;
        if (count < 2) return;
        for (int round{0}; round < ROUNDS; ++round) {
            for (size_t i{0}; i < count && !Exhausted(FILL_END); ++i) {
                const double cost{Evaluate(*sorted[i].seed, sorted[i].plan).cost};
                if (cost > 0) sorted[i].cost = std::min(sorted[i].cost, cost);
            }
        }
    }

    /// Evaluate the plan, and make it the best one if it is slower.
    ///
    /// The speed of the machine can change by more than the plans differ, for
    /// example with the load on the other cores. So the best plan is measured
    /// again next to one that seems to beat it. Its known cost is the lowest
    /// seen, which a plan that is really slower exceeds at any speed.
    bool Attempt(const Bytes& seed, Plan plan)
    {
        constexpr int ROUNDS{3};
        constexpr unsigned REFRESH_INTERVAL{4};
        constexpr double MAX_REFRESH_TIME{0.1};
        // Less often if the best plan is much slower than the others.
        if (m_attempts++ % REFRESH_INTERVAL == 0 && m_refresh_seconds <= Elapsed() * MAX_REFRESH_TIME) {
            const double before{Elapsed()};
            Refresh();
            m_refresh_seconds += Elapsed() - before;
        }

        Candidate candidate{Evaluate(seed, std::move(plan))};
        double best_now{std::numeric_limits<double>::max()};
        for (int round{0}; round < ROUNDS; ++round) {
            if (candidate.cost <= m_best.cost * MIN_GAIN || Exhausted()) return false;
            best_now = std::min(best_now, Refresh());
            candidate.cost = std::min(candidate.cost, Evaluate(seed, candidate.plan).cost);
            if (round > 0 && candidate.cost <= best_now * MIN_GAIN) return false;
        }
        m_best = std::move(candidate);
        return true;
    }

    /// Measure the best plan again. Returns the new time, and keeps the lowest.
    double Refresh()
    {
        if (m_best.cost == 0) return 0; // there is none yet
        const double cost{Evaluate(*m_best.seed, m_best.plan).cost};
        // It is 0 if the time ran out.
        if (cost > 0) m_best.cost = std::min(m_best.cost, cost);
        return cost > 0 ? cost : m_best.cost;
    }

    /// Give all decisions that have few values the same one. This helps if
    /// changing a single one does nothing.
    void Fill(const Bytes& seed)
    {
        for (uint64_t offset{0}; offset <= m_largest_range && !Exhausted(FILL_END); ++offset) {
            Plan plan;
            plan.fill = offset;
            Attempt(seed, std::move(plan));
        }
    }

    /// Change all decisions with the same range together, which often are one
    /// call in a loop: to one value, or to two in turns. If that helps, make the
    /// pattern longer.
    void TryPatterns()
    {
        constexpr uint64_t MAX_RANGE_FOR_PAIRS{15};
        constexpr size_t MAX_LENGTH{4};
        std::map<uint64_t, size_t> ranges; // the smallest first, they have the fewest patterns
        for (const Decision& decision : m_best.decisions) {
            if (decision.range > 0 && decision.range < m_limits.max_choices) ++ranges[decision.range];
        }
        for (const auto& entry : ranges) {
            const uint64_t range{entry.first};
            if (entry.second < 2) continue;
            std::vector<uint64_t> best;
            const auto attempt{[&](const std::vector<uint64_t>& pattern) {
                if (Exhausted(PATTERNS_END)) return;
                Plan plan{m_best.plan};
                plan.patterns[range] = pattern;
                if (Attempt(*m_best.seed, std::move(plan))) best = pattern;
            }};
            for (uint64_t a{0}; a <= range && !Exhausted(PATTERNS_END); ++a) attempt({a});
            for (uint64_t a{0}; a < range && range <= MAX_RANGE_FOR_PAIRS; ++a) {
                for (uint64_t b{a + 1}; b <= range; ++b) attempt({a, b});
            }
            for (size_t length{0}; best.size() > length && best.size() < MAX_LENGTH;) {
                length = best.size();
                std::vector<uint64_t> longer{best};
                longer.push_back(0);
                for (; longer.back() <= range && !Exhausted(PATTERNS_END); ++longer.back()) attempt(longer);
            }
        }
    }

    /// Improve one decision after the other. Returns whether any changed.
    bool Descend()
    {
        bool improved{false};
        // A new best plan may have another number of decisions.
        for (size_t i{0}; i < m_best.decisions.size() && !Exhausted(); ++i) {
            const Decision current{m_best.decisions[i]};
            const auto attempt{[&](uint64_t offset) {
                Plan plan{m_best.plan};
                plan.offsets[i] = offset;
                improved |= Attempt(*m_best.seed, std::move(plan));
            }};
            if (current.range < m_limits.max_choices) {
                for (uint64_t offset{0}; offset <= current.range && !Exhausted(); ++offset) {
                    if (offset != current.offset) attempt(offset);
                }
            } else {
                std::vector<uint64_t> offsets{0, 1, current.range / 2, current.range - 1, current.range};
                offsets.erase(std::unique(offsets.begin(), offsets.end()), offsets.end());
                for (const uint64_t offset : offsets) {
                    if (offset != current.offset && offset <= current.range && !Exhausted()) attempt(offset);
                }
            }
        }
        return improved;
    }
};

bool ParseNumber(const char* text, uint64_t& number)
{
    char* end{nullptr};
    number = std::strtoull(text, &end, 10);
    return std::isdigit(static_cast<unsigned char>(*text)) && !*end;
}

bool ReadFile(const std::string& path, Bytes& content)
{
    std::ifstream file{path, std::ios::binary};
    content.assign(std::istreambuf_iterator<char>{file}, {});
    if (!file) std::fprintf(stderr, "error: cannot read %s\n", path.c_str());
    return static_cast<bool>(file);
}

bool Write(const std::string& path, const Bytes& input)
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
    std::string output;
    std::vector<std::string> seed_paths;
    bool check{true}, search{false}, search_option{false};
    Limits limits;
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
            seed_paths.push_back(argv[++i]);
        } else if (arg == "-m" && has_value && (g_state.max_len = std::strtoull(argv[++i], &end, 10)) > 0 && !*end) {
        } else if (arg == "-n") {
            check = false;
        } else if (arg == "-S") {
            search = true;
        } else if (arg == "--trials" && has_value && ParseNumber(argv[++i], limits.trials) && limits.trials > 0) {
            search_option = true;
        } else if (arg == "--seconds" && has_value && ParseNumber(argv[++i], limits.seconds) && limits.seconds > 0) {
            search_option = true;
        } else if (arg == "--max-choices" && has_value && ParseNumber(argv[++i], limits.max_choices) &&
                   limits.max_choices > 0) {
            search_option = true;
        } else if (arg == "--passes" && has_value && ParseNumber(argv[++i], limits.passes)) {
            search_option = true;
        } else {
            std::fprintf(stderr, USAGE, argv[0]);
            return EXIT_NOTHING_WRITTEN;
        }
    }
    if (!search && seed_paths.size() > 1) seed_paths.erase(seed_paths.begin(), seed_paths.end() - 1);
    const bool overwrites_seed{std::count(seed_paths.begin(), seed_paths.end(), output) > 0};
    if (output.empty() || overwrites_seed || (search_option && !search)) {
        std::fprintf(stderr, USAGE, argv[0]);
        return EXIT_NOTHING_WRITTEN;
    }

    std::vector<Bytes> seeds(std::max<size_t>(seed_paths.size(), 1));
    for (size_t j{0}; j < seed_paths.size(); ++j) {
        if (!ReadFile(seed_paths[j], seeds[j])) return EXIT_NOTHING_WRITTEN;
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

    const Bytes* seed{&seeds.front()};
    Plan plan;
    if (search) {
        if (seed_paths.empty()) seed_paths.push_back("(empty)");
        // Keeps the clock from overflowing.
        limits.seconds = std::min<uint64_t>(limits.seconds, 1'000'000'000);
        auto best{Search{limits}.Find(seeds, seed_paths)};
        seed = best.seed;
        plan = std::move(best.plan);
        g_state.plan = &plan;
    }

    // After a search, this is the best run once more, now with all warnings.
    Record(*seed);
    if (!g_state.provider_seen) {
        std::fprintf(stderr, "error: the harness made no FuzzedDataProvider over its whole input; if it returns early\n"
                             "  for short inputs, pass a longer seed with -s\n");
        return EXIT_NOTHING_WRITTEN;
    }

    const auto [original, rewritten]{MakeInputs(*seed)};
    if (!Write(output, original) || !Write(output + ".rewritten", rewritten)) return EXIT_NOTHING_WRITTEN;
    const bool rewritten_follows{!g_state.pinned_changed};
    if (!rewritten_follows) {
        std::fprintf(stderr, "note: the input does not have all pinned values, which the rewritten harness does not follow.\n"
                             "  Use only %s, with the original harness. %s.rewritten is not checked.\n",
                     output.c_str(), output.c_str());
    }
    std::fflush(nullptr);

    if (check) {
        Replay(Mode::REPLAY_ORIGINAL, original);
        if (rewritten_follows) Replay(Mode::REPLAY_REWRITTEN, rewritten);
        if (!g_state.inexact) {
            std::fprintf(stderr, "checked: %s all %zu recorded calls\n",
                         rewritten_follows ? "both inputs reproduce" : "the input reproduces", g_state.events.size());
        }
    }
    return g_state.inexact ? EXIT_NOT_EXACT : 0;
}
