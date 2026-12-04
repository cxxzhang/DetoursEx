#if !defined(__APPLE__)
#include <features.h>
#endif

#if defined(__GLIBC__) || defined(__APPLE__)
#include <detours.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#if defined(__APPLE__) && defined(DETOURS_ARM64)
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include "pointer_auth.h"
#endif

using Getenv = decltype(&std::getenv);

static constexpr char variable[] = "DETOURSEX2_GLIBC_HOOK_TEST";
static constexpr char originalValue[] = "original";
static char hookedValue[] = "hooked";
static PVOID original = reinterpret_cast<PVOID>(&std::getenv);
static Getenv volatile entry = &std::getenv;

static char *replacement(const char *name) noexcept
{
    auto value = reinterpret_cast<Getenv>(original)(name);
    if (std::strcmp(name, variable) == 0 && value && std::strcmp(value, originalValue) == 0) {
        return hookedValue;
    }
    return value;
}

static bool returnsValue(const char *expected)
{
    auto value = entry(variable);
    return value && std::strcmp(value, expected) == 0;
}

#if defined(__APPLE__) && defined(DETOURS_ARM64)
static bool trampolineProtection(PVOID pointer, bool executable)
{
    const auto target = reinterpret_cast<mach_vm_address_t>(detour_code_pointer(pointer));
    mach_vm_address_t address = target;
    mach_vm_size_t bytes = 0;
    natural_t depth = 0;
    vm_region_submap_info_data_64_t info{};
    do {
        mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
        const auto result = mach_vm_region_recurse(mach_task_self(), &address, &bytes, &depth,
            reinterpret_cast<vm_region_recurse_info_t>(&info), &count);
        if (result == KERN_INVALID_ADDRESS || address > target) return !executable;
        if (result != KERN_SUCCESS) return false;
        if (!info.is_submap) break;
        ++depth;
        address = target;
    } while (true);
    return executable ? info.protection == (VM_PROT_READ | VM_PROT_EXECUTE) :
                        info.protection == VM_PROT_NONE && info.max_protection == VM_PROT_NONE;
}
#endif

static LONG changeHook(bool attach, PVOID *slot = &original, PVOID hook = reinterpret_cast<PVOID>(replacement))
{
    LONG result = DetourTransactionBegin();
    if (result != NO_ERROR) return result;
    result = DetourUpdateThread(GetCurrentThread());
    if (result == NO_ERROR) {
        result = attach ? DetourAttach(slot, hook) : DetourDetach(slot, hook);
    }
    if (result == NO_ERROR) return DetourTransactionCommit();
    DetourTransactionAbort();
    return result;
}

#ifdef DETOURS_LOONGARCH64
extern "C" void __cyg_profile_func_enter(void *, void *);
extern "C" void __cyg_profile_func_exit(void *, void *);
using Profile = decltype(&__cyg_profile_func_enter);
static Profile volatile profileEnter = __cyg_profile_func_enter;
static Profile volatile profileExit = __cyg_profile_func_exit;
static PVOID profileOriginal;
static unsigned profileCalls;

static void profileReplacement(void *function, void *caller)
{
    reinterpret_cast<Profile>(profileOriginal)(function, caller);
    ++profileCalls;
}

static bool checkOldworldProfileAliases()
{
    const auto address = reinterpret_cast<PVOID>(profileEnter);
    if (address != reinterpret_cast<PVOID>(profileExit)) return false;
    ULONG saved = 0;
    std::memcpy(&saved, address, sizeof(saved));
    if (saved != 0x4c000020) return false;
    profileEnter(nullptr, nullptr);
    profileOriginal = address;
    auto hook = reinterpret_cast<PVOID>(profileReplacement);
    if (changeHook(true, &profileOriginal, hook) != NO_ERROR) return false;
    profileEnter(nullptr, nullptr);
    profileExit(nullptr, nullptr);
    if (changeHook(false, &profileOriginal, hook) != NO_ERROR) return false;
    profileExit(nullptr, nullptr);
    return profileCalls == 2 && profileOriginal == address && std::memcmp(address, &saved, sizeof(saved)) == 0;
}
#endif

int main(int argc, char **argv)
{
    if (argc != 1) {
#ifdef DETOURS_LOONGARCH64
        if (argc == 2 && std::strcmp(argv[1], "--oldworld-profile-aliases") == 0)
            return checkOldworldProfileAliases() ? 0 : 1;
#endif
        return 2;
    }
    if (setenv(variable, originalValue, 1) != 0 || !returnsValue(originalValue)) {
        std::fputs("glibc getenv baseline check failed\n", stderr);
        return 1;
    }
    const LONG attach = changeHook(true);
    if (attach != NO_ERROR) {
        std::fprintf(stderr, "glibc getenv attach failed: %d\n", static_cast<int>(attach));
        return 1;
    }
    bool intercepted = returnsValue(hookedValue);
#if defined(__APPLE__) && defined(DETOURS_ARM64)
    const auto trampoline = original;
    intercepted = trampolineProtection(trampoline, true) && intercepted;
#endif
    const LONG detach = changeHook(false);
#if defined(__APPLE__) && defined(DETOURS_ARM64)
    intercepted = trampolineProtection(trampoline, false) && intercepted;
#endif
    if (!intercepted || detach != NO_ERROR || !returnsValue(originalValue)) {
        std::fprintf(stderr, "glibc getenv hook check failed (intercepted=%d, detach=%d)\n",
                     intercepted, static_cast<int>(detach));
        return 1;
    }
    return 0;
}
#else
int main()
{
    return 77;
}
#endif
