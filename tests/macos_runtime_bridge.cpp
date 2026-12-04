#include <detours_notify.h>
#include "pointer_auth.h"

#include <cstdio>
#include <cstdlib>
#include <dlfcn.h>

static void *runtimeSymbol(const char *name)
{
    static void *library = [] {
        const char *path = std::getenv("DETOURS_TEST_RUNTIME_LIBRARY");
        void *handle = path ? dlopen(path, RTLD_NOW | RTLD_LOCAL) : nullptr;
        if (!handle) {
            std::fprintf(stderr, "Cannot load test hook dylib: %s\n", path ? dlerror() : "path not set");
            std::exit(1);
        }
        return handle;
    }();
    void *symbol = dlsym(library, name);
    if (!symbol) {
        std::fprintf(stderr, "Missing hook dylib symbol %s: %s\n", name, dlerror());
        std::exit(1);
    }
    return detour_callable_pointer(detour_code_pointer(symbol));
}

#define FORWARD(result, name, params, args) \
    result name params { \
        using Function = result (*) params; \
        static const auto invoke = reinterpret_cast<Function>(runtimeSymbol(#name)); \
        return invoke args; \
    }

FORWARD(LONG, DetourTransactionBegin, (), ())
FORWARD(LONG, DetourTransactionAbort, (), ())
FORWARD(LONG, DetourTransactionCommit, (), ())
FORWARD(LONG, DetourTransactionCommitEx, (PVOID **failed), (failed))
FORWARD(LONG, DetourUpdateThread, (HANDLE thread), (thread))
FORWARD(LONG, DetourAttach, (PVOID *slot, PVOID hook), (slot, hook))
FORWARD(LONG, DetourAttachEx, (PVOID *slot, PVOID hook, PDETOUR_TRAMPOLINE *trampoline,
    PVOID *target, PVOID *detour), (slot, hook, trampoline, target, detour))
FORWARD(LONG, DetourDetach, (PVOID *slot, PVOID hook), (slot, hook))
FORWARD(BOOL, DetourSetIgnoreTooSmall, (BOOL value), (value))
FORWARD(BOOL, DetourSetRetainRegions, (BOOL value), (value))
FORWARD(PVOID, DetourSetSystemRegionLowerBound, (PVOID value), (value))
FORWARD(PVOID, DetourSetSystemRegionUpperBound, (PVOID value), (value))
FORWARD(PVOID, DetourCodeFromPointer, (PVOID pointer, PVOID *globals), (pointer, globals))
FORWARD(PVOID, DetourCopyInstruction, (PVOID output, PVOID *pool, PVOID source,
    PVOID *target, LONG *extra), (output, pool, source, target, extra))
FORWARD(PVOID, DetourAllocateRegionWithinJumpBounds, (LPCVOID target, PDWORD bytes), (target, bytes))
FORWARD(BOOL, DetourVirtualProtectSameExecuteEx, (HANDLE process, PVOID address, SIZE_T bytes,
    DWORD protection, PDWORD previous), (process, address, bytes, protection, previous))
FORWARD(BOOL, DetourVirtualProtectSameExecute, (PVOID address, SIZE_T bytes, DWORD protection,
    PDWORD previous), (address, bytes, protection, previous))
FORWARD(LONG, DetourNotifyTransactionBegin, (), ())
FORWARD(LONG, DetourNotifyTransactionAbort, (), ())
FORWARD(LONG, DetourNotifyTransactionCommit, (), ())
FORWARD(LONG, DetourInstallNotify, (PVOID *slot, PF_DETOUR_HOOK_NOTIFY callback, PVOID context),
    (slot, callback, context))
FORWARD(LONG, DetourInstallNotifyEx, (PVOID *slot, PF_DETOUR_HOOK_NOTIFY callback, PVOID context,
    USHORT cleanup), (slot, callback, context, cleanup))
FORWARD(LONG, DetourUnInstallNotify, (PVOID *slot, PF_DETOUR_HOOK_NOTIFY callback), (slot, callback))
FORWARD(UCHAR *, SkipJump, (UCHAR *pointer), (pointer))
FORWARD(BOOL, CodePatch, (void *address, const void *buffer, size_t bytes), (address, buffer, bytes))
FORWARD(BOOL, CodePatchEx, (void *address, const void *buffer, size_t bytes, size_t *written),
        (address, buffer, bytes, written))
FORWARD(int, GetLastError, (), ())
FORWARD(void, SetLastError, (int error), (error))

extern "C" {
FORWARD(int, DetoursTestLibraryOwnedHook, (PVOID target), (target))
}
