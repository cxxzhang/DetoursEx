#include <detours_notify.h>
#include "pointer_auth.h"
#include <initializer_list>

using Function = int (*)(int);
static Function original;
static unsigned hookCalls;
static unsigned notifyCalls;
static bool resumeOriginal;

static __attribute__((noinline)) int replacement(int value)
{
    ++hookCalls;
    return original(value) + 100;
}

static BOOL CALLBACK notify(PDETROUS_HOOK_NOTIFY_INFO_STRCUT info)
{
    ++notifyCalls;
    *static_cast<ULONG_PTR *>(info->pX0) += 10;
    return resumeOriginal;
}

// Both the slots and callbacks live inside the arm64e dylib. The incoming
// target belongs to a separately compiled arm64 or arm64e executable.
extern "C" int DetoursTestLibraryOwnedHook(PVOID address)
{
#define CHECK(expression) do { if (!(expression)) return __LINE__; } while (0)
    original = reinterpret_cast<Function>(detour_callable_pointer(detour_code_pointer(address)));
    Function volatile invoke = original;
    const auto saved = reinterpret_cast<PVOID>(original);
    auto slot = reinterpret_cast<PVOID *>(&original);
    const auto callback = reinterpret_cast<PVOID>(replacement);
    hookCalls = 0;
    CHECK(invoke(7) == 10);
    for (unsigned round = 0; round < 2; ++round) {
        CHECK(DetourTransactionBegin() == NO_ERROR);
        CHECK(DetourUpdateThread(GetCurrentThread()) == NO_ERROR);
        CHECK(DetourAttach(slot, callback) == NO_ERROR);
        CHECK(DetourTransactionCommit() == NO_ERROR);
        CHECK(invoke(7) == 110 && original(7) == 10 && hookCalls == round + 1);
        CHECK(DetourTransactionBegin() == NO_ERROR);
        CHECK(DetourDetach(slot, callback) == NO_ERROR);
        CHECK(DetourTransactionCommit() == NO_ERROR);
        CHECK(reinterpret_cast<PVOID>(original) == saved && invoke(7) == 10);
    }
    for (bool resume : {true, false}) {
        resumeOriginal = resume;
        notifyCalls = 0;
        CHECK(DetourNotifyTransactionBegin() == NO_ERROR);
        CHECK(DetourInstallNotify(slot, notify, nullptr) == NO_ERROR);
        CHECK(DetourNotifyTransactionCommit() == NO_ERROR);
        CHECK(invoke(7) == (resume ? 20 : 17) && notifyCalls == 1);
        CHECK(DetourNotifyTransactionBegin() == NO_ERROR);
        CHECK(DetourUnInstallNotify(slot, notify) == NO_ERROR);
        CHECK(DetourNotifyTransactionCommit() == NO_ERROR);
        CHECK(reinterpret_cast<PVOID>(original) == saved && invoke(7) == 10);
    }
    return 0;
#undef CHECK
}
