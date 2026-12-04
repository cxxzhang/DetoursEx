#include "detours.h"

#include <cstring>
#include <dlfcn.h>

using Update = long (*)(long);
static PVOID original;
static long observed;
static unsigned calls;

extern "C" long mips64_pic_sink(long value)
{
    ++calls;
    observed = value;
    return value - 3;
}

static long replacement(long value)
{
    return reinterpret_cast<Update>(original)(value) + 100;
}

static bool check(Update invoke, long *state, long initial, long bias)
{
    *state = initial;
    calls = 0;
    return invoke(7) == initial + bias && calls == 1 && observed == initial + 7 && *state == initial + 4;
}

int main(int argc, char **argv)
{
    if (argc != 2) return 1;
    auto module = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!module) return 2;
    auto entry = dlsym(module, "mips64_pic_update");
    auto state = static_cast<long *>(dlsym(module, "mips64_pic_state"));
    auto invoke = reinterpret_cast<Update>(entry);
    if (!entry || !state || !check(invoke, state, 0x100000002L, 0)) return 3;
    unsigned char saved[16];
    std::memcpy(saved, entry, sizeof(saved));
    original = entry;
    auto hook = reinterpret_cast<PVOID>(replacement);
    if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourAttach(&original, hook) || DetourTransactionCommit()) return 4;
    const bool installed = original != entry && std::memcmp(saved, entry, sizeof(saved)) &&
        check(invoke, state, -0x100000002L, 100) && check(reinterpret_cast<Update>(original), state, 0x200000003L, 0);
    if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&original, hook) || DetourTransactionCommit()) return 5;
    if (!installed || original != entry || std::memcmp(saved, entry, sizeof(saved)) || !check(invoke, state, 0x300000004L, 0)) return 6;
    return dlclose(module) != 0;
}
