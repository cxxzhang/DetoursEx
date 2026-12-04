#include <windows.h>
#include <detours.h>
#include <cstdio>
#include <cstring>

using GetEnv = char *(__cdecl *)(const char *);
using PutEnv = int (__cdecl *)(const char *, const char *);
static const char variable[] = "DETOURSEX2_UCRT_HOOK_TEST";
static char hooked[] = "hooked";
static GetEnv original;
static unsigned calls;

static bool equals(const char *value, const char *expected)
{
    return value && std::strcmp(value, expected) == 0;
}

static char *__cdecl replacement(const char *name)
{
    char *value = original(name);
    if (equals(name, variable) && equals(value, "baseline")) {
        ++calls;
        return hooked;
    }
    return value;
}

static LONG changeHook(bool attach)
{
    LONG result = DetourTransactionBegin();
    if (result != NO_ERROR) return result;
    result = DetourUpdateThread(GetCurrentThread());
    if (result == NO_ERROR) {
        auto slot = reinterpret_cast<PVOID *>(&original);
        auto hook = reinterpret_cast<PVOID>(replacement);
        result = attach ? DetourAttach(slot, hook) : DetourDetach(slot, hook);
    }
    if (result == NO_ERROR) return DetourTransactionCommit();
    DetourTransactionAbort();
    return result;
}

int main()
{
    const auto module = LoadLibraryW(L"ucrtbase.dll");
    if (!module) {
        std::fprintf(stderr, "LoadLibrary(ucrtbase.dll) failed: %lu\n", GetLastError());
        return 1;
    }
    const auto entry = reinterpret_cast<GetEnv>(GetProcAddress(module, "getenv"));
    const auto putEnv = reinterpret_cast<PutEnv>(GetProcAddress(module, "_putenv_s"));
    if (!entry || !putEnv || putEnv(variable, "baseline") || !equals(entry(variable), "baseline")) {
        std::fputs("UCRT getenv baseline failed\n", stderr);
        return 1;
    }
    original = entry;
    const LONG attach = changeHook(true);
    if (attach != NO_ERROR) {
        std::fprintf(stderr, "UCRT getenv attach failed: %ld\n", attach);
        return 1;
    }
    const bool intercepted = equals(entry(variable), hooked) && calls == 1;
    const LONG detach = changeHook(false);
    if (detach != NO_ERROR) {
        std::fprintf(stderr, "UCRT getenv detach failed: %ld\n", detach);
        return 1;
    }
    if (!intercepted || !equals(entry(variable), "baseline") || original != entry || calls != 1) {
        std::fputs("UCRT getenv interception or restoration failed\n", stderr);
        return 1;
    }
    FreeLibrary(module);
    return 0;
}
