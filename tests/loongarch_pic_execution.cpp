#include <detours.h>

#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <thread>

using Entry = long (*)(long);
static PVOID original;

extern "C" long loongPicSink(long value)
{
    return 73 - value;
}

static long replacement(long value)
{
    return reinterpret_cast<Entry>(original)(value) + 100;
}

static bool change(bool attach)
{
    if (DetourTransactionBegin()) return false;
    auto hook = reinterpret_cast<PVOID>(replacement);
    if (DetourUpdateThread(GetCurrentThread()) ||
        (attach ? DetourAttach(&original, hook) : DetourDetach(&original, hook))) {
        DetourTransactionAbort();
        return false;
    }
    return !DetourTransactionCommit();
}

static bool check(void *module, const char *name, const char *data, bool tls, bool strict)
{
    auto address = dlsym(module, name);
    if (!address) return false;
    ULONG saved;
    std::memcpy(&saved, address, sizeof(saved));
    if (strict && (data ? saved >> 25 != 0x0d : saved >> 26 != 0x14)) {
        std::fprintf(stderr, "%s: expected %s entry, got %08x\n", name, data ? "PCALAU12I" : "B", saved);
        return false;
    }
    auto invoke = reinterpret_cast<Entry>(address);
    const auto exercise = [&](long state, bool hooked) {
        long expected = loongPicSink(7);
        if (data) {
            auto slot = static_cast<long *>(dlsym(module, data));
            if (!slot) return false;
            *slot = state;
            expected = state + 7;
        }
        return invoke(7) == expected + (hooked ? 100 : 0) &&
            (!hooked || reinterpret_cast<Entry>(original)(7) == expected);
    };
    original = address;
    if (!exercise(0x123456789L, false) || !change(true)) return false;
    bool valid = original != address && exercise(-0x123456789L, true);
    if (valid && tls) {
        std::thread worker([&] { valid = exercise(0x3456789abL, true); });
        worker.join();
        valid = valid && invoke(7) == -0x123456789L + 107;
    }
    return change(false) && valid && original == address && !std::memcmp(&saved, address, sizeof(saved)) &&
        exercise(0x23456789aL, false);
}

int main(int argc, char **argv)
{
    const bool strict = argc == 3 && !std::strcmp(argv[2], "--sdk-entries");
    if (argc != 2 && !strict) return 2;
    auto module = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!module) { std::fprintf(stderr, "%s\n", dlerror()); return 1; }
    return check(module, "loongPicGlobal", "loongPicData", false, strict) &&
        check(module, "loongPicThread", "loongPicTls", true, strict) &&
        check(module, "loongPicTail", nullptr, false, strict) && !dlclose(module) ? 0 : 1;
}
