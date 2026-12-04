#include "detours.h"

#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <initializer_list>
#include <pthread.h>
#include <sys/mman.h>

using Unary = long (*)(long);
using Callback = long (*)(Unary, long);
using Tail = long (*)(long *, Unary, long);
extern "C" long caller_tail(long *, Unary, long);
extern "C" long caller_tail_bare(Unary, long);
extern "C" long caller_tail_table(Unary *, long);
extern "C" long caller_forward(Unary, long), caller_forward_table(Unary *, long);
extern "C" long caller_forward_compact(long, Unary), caller_forward_compact_table(long, Unary *);
extern "C" long caller(long), caller_frame(long), callback_once(Unary, long), callback_twice(Unary, long);
static PVOID original;
static unsigned calls;
static ULONG_PTR frameAddress;
static long frameFirst, frameLast;
static long tailWord;

static long tailSink(long value)
{
    ++calls;
    return value + tailWord;
}

extern "C" void sink_frame(long *words)
{
    ++calls;
    frameAddress = reinterpret_cast<ULONG_PTR>(words);
    frameFirst = words[0];
    frameLast = words[31];
    words[0] = frameFirst + 17;
    words[31] = frameLast - 3;
}

extern "C" long sink(long value)
{
    ++calls;
    return value - 3;
}

static long replaceUnary(long value) { return reinterpret_cast<Unary>(original)(value) + 100; }
static long replaceCallback(Unary target, long value) { return reinterpret_cast<Callback>(original)(target, value) + 100; }
static long replaceTable(Unary *table, long value) { return reinterpret_cast<decltype(&caller_tail_table)>(original)(table, value) + 100; }
static long replaceCompact(long value, Unary target) { return reinterpret_cast<decltype(&caller_forward_compact)>(original)(value, target) + 100; }
static long replaceCompactTable(long value, Unary *table) { return reinterpret_cast<decltype(&caller_forward_compact_table)>(original)(value, table) + 100; }
static long replaceTail(long *word, Unary target, long value) { return reinterpret_cast<Tail>(original)(word, target, value) + 100; }

template<class Function, class Check>
static bool checkHook(const char *name, Function function, Function replacement, Check check, unsigned bytes = 16, unsigned patch = 16)
{
    Function volatile entry = function;
    const auto tagged = reinterpret_cast<ULONG_PTR>(entry);
    if (!(tagged & 1) || !check(entry, 0)) {
        std::fprintf(stderr, "%s: baseline\n", name);
        return false;
    }
    const auto code = reinterpret_cast<const void *>(tagged - 1);
    unsigned char saved[16];
    std::memcpy(saved, code, bytes);
    original = reinterpret_cast<PVOID>(entry);
    const auto hook = reinterpret_cast<PVOID>(replacement);
    if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourAttach(&original, hook) || DetourTransactionCommit()) {
        std::fprintf(stderr, "%s: attach\n", name);
        return false;
    }
    const bool installed = original != reinterpret_cast<PVOID>(entry) && std::memcmp(saved, code, patch) &&
        !std::memcmp(saved + patch, static_cast<const unsigned char *>(code) + patch, bytes - patch) &&
        check(entry, 100) && check(reinterpret_cast<Function>(original), 0);
    if (!installed) std::fprintf(stderr, "%s: installed\n", name);
    if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&original, hook) || DetourTransactionCommit()) return false;
    return installed && original == reinterpret_cast<PVOID>(entry) && !std::memcmp(saved, code, bytes) && check(entry, 0);
}

static void *run(void *failure)
{
    constexpr long input = 0x100000002L;
    if (!checkHook("caller", caller, replaceUnary, [](Unary call, long bias) {
        calls = 0;
        return call(input) == input - 2 + bias && calls == 1;
    })) return failure;
    for (bool twice : {false, true}) {
        if (!checkHook(twice ? "callback_twice" : "callback_once", twice ? callback_twice : callback_once, replaceCallback, [&](Callback call, long bias) {
            calls = 0;
            return call(sink, input) == (twice ? 2 * input - 6 : input + 4) + bias && calls == (twice ? 2u : 1u);
        })) return failure;
    }
    return nullptr;
}

int main(int argc, char **argv)
{
    if (argc != 2) return 1;
    if (!checkHook("caller_tail", caller_tail, replaceTail, [](Tail call, long bias) {
        for (auto target : {tailSink, sink}) {
            constexpr long value = -0x200000003L;
            calls = 0;
            tailWord = 0;
            if (call(&tailWord, target, value) != (target == tailSink ? 2 * value + 7 : value + 4) + bias ||
                calls != 1 || tailWord != value) return false;
        }
        return true;
    }, 12, 4)) return 7;
    if (!checkHook("caller_tail_bare", caller_tail_bare, replaceCallback, [](Callback call, long bias) {
        constexpr long input = -0x200000003L;
        calls = 0;
        if (call(sink, input) != input + 4 + bias || calls != 1) return false;
        calls = 0;
        return call(caller_frame, input) == 2 * (input + 7) + 21 + bias && calls == 1 && frameFirst == input + 7;
    }, 8, 4)) return 8;
    if (!checkHook("caller_tail_table", caller_tail_table, replaceTable, [](decltype(&caller_tail_table) call, long bias) {
        constexpr long input = 0x200000003L;
        Unary table[] = {nullptr, nullptr, sink};
        calls = 0;
        if (call(table, input) != input + 4 + bias || calls != 1) return false;
        table[2] = caller_frame;
        return call(table, input) == 2 * (input + 7) + 21 + bias && calls == 2 && frameFirst == input + 7;
    }, 10, 4)) return 9;
    const auto checkForward = [](auto invoke, long bias) {
        constexpr long input = -0x300000005L;
        Unary table[] = {nullptr, nullptr, sink};
        calls = 0;
        if (invoke(input, table) != input - 3 + bias || calls != 1) return false;
        table[2] = caller_frame;
        return invoke(input, table) == 2 * input + 21 + bias && calls == 2 && frameFirst == input;
    };
    if (!checkHook("caller_forward", caller_forward, replaceCallback, [&](Callback call, long bias) {
        return checkForward([&](long value, Unary *table) { return call(table[2], value); }, bias);
    }, 6, 4) || !checkHook("caller_forward_table", caller_forward_table, replaceTable, [&](auto call, long bias) {
        return checkForward([&](long value, Unary *table) { return call(table, value); }, bias);
    }, 8, 4) || !checkHook("caller_forward_compact", caller_forward_compact, replaceCompact, [&](auto call, long bias) {
        return checkForward([&](long value, Unary *table) { return call(value, table[2]); }, bias);
    }, 4, 4) || !checkHook("caller_forward_compact_table", caller_forward_compact_table, replaceCompactTable, [&](auto call, long bias) {
        return checkForward(call, bias);
    }, 6, 4)) return 10;
    const auto checkFrame = [](Unary call, long bias) {
        for (long value : {0x100000002L, -0x200000003L}) {
            calls = 0;
            if (call(value) != value * 2 + 21 + bias || calls != 1 || frameAddress <= 0xffffffffUL ||
                frameFirst != value || frameLast != value + 7) return false;
        }
        return true;
    };
    if (!checkHook("caller_frame", caller_frame, replaceUnary, checkFrame)) return 4;
    auto module = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!module) {
        std::fprintf(stderr, "dlopen: %s\n", dlerror());
        return 5;
    }
    const auto sharedFrame = reinterpret_cast<Unary>(dlsym(module, "caller_frame"));
    if (!sharedFrame || sharedFrame == caller_frame) return 6;
    if ((reinterpret_cast<ULONG_PTR>(sharedFrame) >> 28) == (reinterpret_cast<ULONG_PTR>(replaceUnary) >> 28)) {
        std::fprintf(stderr, "shared caller_frame: expected a different 256 MiB region from replacement\n");
        return 6;
    }
    Unary volatile linkedFrame = caller_frame;
    if (!checkHook("shared caller_frame", sharedFrame, replaceUnary, [&](Unary call, long bias) {
        return checkFrame(call, bias) && (!bias || checkFrame(linkedFrame, 0));
    }) || dlclose(module)) return 6;
    constexpr size_t size = 1024 * 1024;
    const auto stack = mmap(reinterpret_cast<void *>(0x50000000), size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stack == MAP_FAILED || reinterpret_cast<ULONG_PTR>(stack) > 0x80000000UL - size) return 1;
    pthread_attr_t attr;
    pthread_t thread;
    if (pthread_attr_init(&attr) || pthread_attr_setstack(&attr, stack, size) || pthread_create(&thread, &attr, run, stack)) return 2;
    void *result = nullptr;
    if (pthread_attr_destroy(&attr) || pthread_join(thread, &result) || munmap(stack, size)) return 3;
    if (result) std::fprintf(stderr, "microMIPS PIC call or hook failed\n");
    return result != nullptr;
}
