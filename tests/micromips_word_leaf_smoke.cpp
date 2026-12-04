#include "detours.h"

#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <cerrno>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

extern "C" int compressed_update_words(volatile int *, int);
extern "C" int compressed_read_words(volatile int *, int), compressed_exchange_words(volatile int *, int), compressed_accumulate_words(volatile int *, int);
extern "C" int compressed_fill_words(volatile int *, int);
extern "C" int compressed_min_words(volatile int *, int), compressed_max_words(volatile int *, int), compressed_gate_words(volatile int *, int);
extern "C" int compressed_set_words(volatile int *, int), compressed_clear_words(volatile int *, int), compressed_toggle_words(volatile int *, int);
extern "C" int compressed_count_words(volatile int *, int), compressed_advance_words(volatile int *, int);
extern "C" int compressed_order_words(volatile int *, int), compressed_adjust_words(volatile int *, int);
using Update = decltype(&compressed_update_words);
static PVOID original;

static int replacement(volatile int *words, int value)
{
    return reinterpret_cast<Update>(original)(words, value) + 100;
}

static bool checkUpdate(Update function, int increment)
{
    int words[] = {71, -37, 1, 2, 3, 4, 5, 6, 7, 72};
    const int after[] = {71, -17, 0, -17, 0, -17, 0, -17, 0, 72};
    return function(words + 1, -17) == -37 + increment && !std::memcmp(words, after, sizeof(words));
}

static bool checkBranches(Update function, int increment, bool order)
{
    const struct { int previous, first, second, third; } ordered[] = {{-7, -2, -12, 77}, {5, 0, 10, 77}, {9, 4, 14, 77}},
        adjusted[] = {{-7, -2, -12, -2}, {5, 10, 66, 77}, {9, 14, 4, 14}};
    for (const auto &sample : (order ? ordered : adjusted)) {
        int words[] = {55, sample.previous, 44, 66, 77, 88};
        const int after[] = {55, sample.previous, sample.first, sample.second, sample.third, 88};
        if (function(words + 1, 5) != sample.previous + increment || std::memcmp(words, after, sizeof(words))) return false;
    }
    return true;
}

static int checkHook(Update function)
{
    Update volatile invoke = function;
    original = reinterpret_cast<PVOID>(invoke);
    const auto check = [function](Update call, int increment) {
        if (function == compressed_min_words || function == compressed_max_words || function == compressed_gate_words) {
            const struct { int bound, value, minimum, maximum, gated; } cases[] = {
                {-93, 18, -93, 18, 18}, {81, -32, -32, 81, -32}, {0, -19, -19, 0, 0}, {7, 7, 7, 7, 7}
            };
            for (const auto &sample : cases) {
                int bound = sample.bound;
                const int expected = function == compressed_min_words ? sample.minimum :
                    function == compressed_max_words ? sample.maximum : sample.gated;
                if (call(&bound, sample.value) != expected + increment || bound != sample.bound) return false;
            }
            return true;
        }
        if (function == compressed_set_words || function == compressed_clear_words || function == compressed_toggle_words) {
            for (const int mask : {0, -1, 0x5070, -0x1234567}) {
                const int previous = -0x12345678;
                int words[] = {71, previous, 72};
                const int updated = function == compressed_set_words ? previous | mask :
                    function == compressed_clear_words ? previous & ~mask : previous ^ mask;
                if (call(words + 1, mask) != previous + increment || words[1] != updated || words[0] != 71 || words[2] != 72) return false;
            }
            return true;
        }
        if (function == compressed_read_words || function == compressed_exchange_words || function == compressed_accumulate_words) {
            int words[] = {55, -37, 77};
            const int result = function == compressed_accumulate_words ? -54 : -37;
            const int stored = function == compressed_exchange_words ? -17 : result;
            return call(words + 1, -17) == result + increment && words[0] == 55 && words[1] == stored && words[2] == 77;
        }
        if (function == compressed_fill_words) {
            int words[] = {55, -37, 1, 2, 3, 88};
            const int after[] = {55, -17, -17, -17, -17, 88};
            return call(words + 1, -17) == -37 + increment && !std::memcmp(words, after, sizeof(words));
        }
        if (function == compressed_count_words || function == compressed_advance_words) {
            int words[] = {55, 1, 2, 3, 4, 5, 88};
            const int stored = function == compressed_count_words ? -4 : -3;
            const int after[] = {55, -4, 0, stored, 0, stored, 88};
            return call(words + 1, -7) == -3 + increment && !std::memcmp(words, after, sizeof(words));
        }
        return function == compressed_update_words ? checkUpdate(call, increment) : checkBranches(call, increment, function == compressed_order_words);
    };
    const auto entry = original;
    const auto code = static_cast<PBYTE>(entry) - 1;
    unsigned char saved[16];
    if (!(reinterpret_cast<ULONG_PTR>(entry) & 1) || !check(invoke, 0)) return 1;
    std::memcpy(saved, code, sizeof(saved));
    if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread())) return 2;
    const auto hook = reinterpret_cast<PVOID>(replacement);
    const auto attached = DetourAttach(&original, hook);
    const auto committed = DetourTransactionCommit();
    if (attached || committed) {
        std::fprintf(stderr, "microMIPS word leaf: attach=%u commit=%u\n", unsigned(attached), unsigned(committed));
        return 3;
    }
    const bool tiny = function == compressed_read_words || function == compressed_exchange_words || function == compressed_accumulate_words ||
        function == compressed_set_words || function == compressed_clear_words || function == compressed_toggle_words || function == compressed_gate_words;
    const bool installed = original != entry && (!tiny || !std::memcmp(saved + 4, code + 4, sizeof(saved) - 4)) &&
        check(invoke, 100) && check(reinterpret_cast<Update>(original), 0);
    if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&original, hook) || DetourTransactionCommit()) return 4;
    return installed && original == entry && !std::memcmp(code, saved, sizeof(saved)) && check(invoke, 0) ? 0 : 5;
}

extern "C" void compressed_repeat_words(volatile unsigned *, unsigned);
using Repeat = decltype(&compressed_repeat_words);
static PVOID repeatOriginal;

static void repeatReplacement(volatile unsigned *words, unsigned value)
{
    ++words[4];
    reinterpret_cast<Repeat>(repeatOriginal)(words, value);
}

static bool checkIterations(Repeat call, unsigned replacements)
{
    const auto memory = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (memory == MAP_FAILED) return false;
    const auto words = static_cast<volatile unsigned *>(memory);
    words[2] = 7;
    const auto child = fork();
    if (!child) {
        call(words, 23);
        _exit(1);
    }
    bool passed = false;
    if (child > 0) {
        for (unsigned attempt = 0; attempt < 1000 && words[0] < 3; ++attempt) usleep(1000);
        const bool iterated = words[0] >= 3;
        kill(child, SIGKILL);
        int status = 0;
        pid_t waited;
        do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
        passed = waited == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL && iterated &&
            words[1] == 23 && !words[2] && words[3] == 23 && words[4] == replacements;
    }
    munmap(memory, 4096);
    return passed;
}

static bool checkRepeatHook()
{
    Repeat volatile invoke = compressed_repeat_words;
    const auto entry = reinterpret_cast<PVOID>(invoke);
    const auto code = static_cast<PBYTE>(entry) - 1;
    unsigned char saved[16];
    std::memcpy(saved, code, sizeof(saved));
    if (!checkIterations(invoke, 0)) return false;
    repeatOriginal = entry;
    const auto hook = reinterpret_cast<PVOID>(repeatReplacement);
    if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourAttach(&repeatOriginal, hook) || DetourTransactionCommit()) return false;
    const bool installed = checkIterations(invoke, 1) && checkIterations(reinterpret_cast<Repeat>(repeatOriginal), 0);
    return !DetourTransactionBegin() && !DetourUpdateThread(GetCurrentThread()) && !DetourDetach(&repeatOriginal, hook) && !DetourTransactionCommit() &&
        installed && repeatOriginal == entry && !std::memcmp(saved, code, sizeof(saved)) && checkIterations(invoke, 0);
}

int main()
{
    const Update fixtures[] = {compressed_read_words, compressed_exchange_words, compressed_accumulate_words, compressed_fill_words,
        compressed_update_words, compressed_order_words, compressed_adjust_words, compressed_count_words, compressed_advance_words,
        compressed_set_words, compressed_clear_words, compressed_toggle_words, compressed_min_words, compressed_max_words, compressed_gate_words};
    for (auto function : fixtures) {
        const int result = checkHook(function);
        if (result) return result;
    }
    return checkRepeatHook() ? 0 : 6;
}
