#include "detours.h"

#include <cstring>
#include <signal.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

using Callback = long (*)(long);
extern "C" long callback_once(Callback, long), callback_twice(Callback, long);

static long callbackReplacement(Callback target, long value) { return target(value) + 100; }
static volatile sig_atomic_t callbackCalls;
static volatile sig_atomic_t callsAtFault;
static long subtractThree(long value)
{
    ++callbackCalls;
    return value - 3;
}

static uintptr_t callbackCode;

static int callbackExecution(decltype(&callback_once) call, PBYTE entry, long expected, int calls, int expectedAtFault)
{
    const auto child = fork();
    if (!child) {
        callbackCode = reinterpret_cast<uintptr_t>(entry) & ~uintptr_t{1};
        callbackCalls = 0;
        callsAtFault = expectedAtFault;
        struct sigaction action{};
        action.sa_flags = SA_SIGINFO;
        action.sa_sigaction = [](int, siginfo_t *, void *context) {
            const auto pc = static_cast<ucontext_t *>(context)->uc_mcontext.pc & ~uintptr_t{1};
            _exit(pc - callbackCode < 64 && callbackCalls == callsAtFault ? 64 + pc - callbackCode : 127);
        };
        if (sigemptyset(&action.sa_mask) || sigaction(SIGILL, &action, nullptr)) _exit(1);
        _exit(call(subtractThree, 0x100000002L) == expected && callbackCalls == calls ? 0 : 2);
    }
    int status = 0;
    if (child <= 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status)) return -1;
    return WEXITSTATUS(status);
}

static bool checkCallbackHook(decltype(&callback_once) function)
{
    decltype(function) volatile invoke = function;
    const auto entry = reinterpret_cast<PBYTE>(invoke);
    PVOID trampoline = entry;
    const unsigned size = function == callback_once ? 26 : 54;
    unsigned char saved[54];
    std::memcpy(saved, entry - 1, size);
    const long expected = function == callback_once ? 0x100000006L : 0x1fffffffeL;
    const int calls = function == callback_once ? 1 : 2;
    const int baseline = callbackExecution(invoke, entry, expected, calls, 0);
    if (baseline != 0 && baseline != 64) return false;
    const auto hook = reinterpret_cast<PVOID>(callbackReplacement);
    if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourAttach(&trampoline, hook) || DetourTransactionCommit()) return false;
    PVOID relay = nullptr;
    LONG extra = -1;
    const int copied = callbackExecution(reinterpret_cast<decltype(function)>(trampoline), entry, expected, calls, calls);
    const bool executed = !copied || (baseline == 64 && copied == 64 + (function == callback_once ? 20 : 40));
    const bool installed = executed && DetourCopyInstruction(nullptr, nullptr, entry, &relay, &extra) == entry + 4 && !extra &&
        (reinterpret_cast<ULONG_PTR>(relay) & 1) && trampoline != entry && !std::memcmp(saved + 4, entry + 3, size - 4) &&
        invoke(subtractThree, 0x100000002L) == 0x100000063L;
    return !DetourTransactionBegin() && !DetourUpdateThread(GetCurrentThread()) && !DetourDetach(&trampoline, hook) && !DetourTransactionCommit() &&
        installed && trampoline == entry && !std::memcmp(saved, entry - 1, size) && callbackExecution(invoke, entry, expected, calls, 0) == baseline;
}

int main()
{
    return checkCallbackHook(callback_once) && checkCallbackHook(callback_twice) ? 0 : 1;
}
