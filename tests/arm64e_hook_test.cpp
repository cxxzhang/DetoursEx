#include <detours_notify.h>
#include "pointer_auth.h"

#include <cstdio>
#include <cstring>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

using Function = int (*)(int);
static PVOID original;

static __attribute__((noinline)) int protectedTarget(int value)
{
    volatile char buffer[32]{};
    buffer[value & 31] = static_cast<char>(value);
    return buffer[value & 31] + 3;
}

static __attribute__((noinline)) int replacement(int value)
{
    return reinterpret_cast<Function>(detour_callable_pointer(detour_code_pointer(original)))(value) + 100;
}

static bool begin()
{
    if (DetourTransactionBegin() != NO_ERROR) return false;
    if (DetourUpdateThread(GetCurrentThread()) == NO_ERROR) return true;
    DetourTransactionAbort();
    return false;
}

static bool checkHook(PVOID pointer, int expected, size_t readableBytes = 24)
{
    auto code = static_cast<unsigned char *>(detour_code_pointer(pointer));
    Function volatile invoke = reinterpret_cast<Function>(detour_callable_pointer(code));
    const auto callback = reinterpret_cast<PVOID>(replacement);
    unsigned char saved[24];
    if (readableBytes > sizeof(saved)) return false;
    std::memcpy(saved, code, readableBytes);
    original = pointer;
    for (unsigned round = 0; round < 2; ++round) {
        if (invoke(7) != expected || !begin()) return false;
        if (DetourAttach(&original, callback) != NO_ERROR || DetourTransactionAbort() != NO_ERROR ||
            original != pointer || std::memcmp(saved, code, readableBytes) != 0 || !begin()) return false;
        PDETOUR_TRAMPOLINE trampoline = nullptr;
        PVOID realTarget = nullptr, realDetour = nullptr;
        if (DetourAttachEx(&original, callback, &trampoline, &realTarget, &realDetour) != NO_ERROR ||
            DetourTransactionCommit() != NO_ERROR) return false;
        if (original != detour_pointer_like(trampoline, pointer) ||
            detour_code_pointer(original) != trampoline ||
            realTarget != detour_pointer_like(code, pointer) || realDetour != callback ||
            invoke(7) != expected + 100 ||
            reinterpret_cast<Function>(detour_callable_pointer(detour_code_pointer(original)))(7) != expected ||
            reinterpret_cast<Function>(realDetour)(7) != expected + 100) return false;
        const auto installed = original;
        if (!begin() || DetourDetach(&original, callback) != NO_ERROR ||
            DetourTransactionAbort() != NO_ERROR || original != installed || invoke(7) != expected + 100 ||
            !begin() || DetourDetach(&original, callback) != NO_ERROR ||
            DetourTransactionCommit() != NO_ERROR || original != pointer || invoke(7) != expected ||
            std::memcmp(saved, code, readableBytes) != 0) return false;
    }
    return true;
}

static bool checkGeneratedEntries()
{
    const auto bytes = static_cast<size_t>(getpagesize());
    auto mapping = static_cast<unsigned char *>(mmap(nullptr, bytes * 2, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (mapping == MAP_FAILED) return false;
    constexpr unsigned instructions[][6] = {
        {0xd503237f, 0x11000c00, 0xd65f0fff, 0xffffffff, 0xffffffff, 0xffffffff},
        {0xd503237f, 0xd65f0fff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff},
        {0x58000051, 0xd61f0a3f, 0, 0, 0xffffffff, 0xffffffff},
        {0x58000051, 0xd61f0e3f, 0, 0, 0xffffffff, 0xffffffff},
        {0xd2824690, 0x58000071, 0xd71f0a30, 0xffffffff, 0, 0},
        {0xd503233f, 0xd65f0bff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff},
    };
    const auto target = detour_code_pointer(reinterpret_cast<PVOID>(protectedTarget));
    const auto keyA = ptrauth_sign_unauthenticated(target, ptrauth_key_asia, 0);
    const auto keyB = ptrauth_sign_unauthenticated(target, ptrauth_key_asib, 0);
    const auto modified = ptrauth_sign_unauthenticated(target, ptrauth_key_asia, 0x1234);
    for (size_t index = 0; index < sizeof(instructions) / sizeof(instructions[0]); ++index) {
        auto code = mapping + index * 64;
        std::memcpy(code, instructions[index], sizeof(instructions[index]));
        if (index == 2) std::memcpy(code + 8, &keyA, sizeof(keyA));
        if (index == 3) std::memcpy(code + 8, &keyB, sizeof(keyB));
        if (index == 4) std::memcpy(code + 16, &modified, sizeof(modified));
    }
    const unsigned shortFunction[] = {0x11000c00, 0xd65f03c0};
    auto end = mapping + bytes;
    std::memcpy(end - sizeof(shortFunction), shortFunction, sizeof(shortFunction));
    bool valid = mprotect(end, bytes, PROT_NONE) == 0 && mprotect(mapping, bytes, PROT_READ | PROT_EXEC) == 0;
    if (valid) __builtin___clear_cache(reinterpret_cast<char *>(mapping), reinterpret_cast<char *>(mapping + bytes));
    for (size_t index = 0; valid && index < sizeof(instructions) / sizeof(instructions[0]); ++index) {
        const int expected = index == 1 || index == 5 ? 7 : 10;
        auto code = mapping + index * 64;
        valid = checkHook(code, expected) && checkHook(detour_callable_pointer(code), expected);
        if (!valid) std::fprintf(stderr, "arm64e generated fixture %zu failed\n", index);
    }
    valid = valid && checkHook(end - sizeof(shortFunction), 10, sizeof(shortFunction)) &&
        checkHook(end - sizeof(unsigned), 7, sizeof(unsigned));
    return munmap(mapping, bytes * 2) == 0 && valid;
}

struct NotifyContext {
    unsigned calls = 0;
    bool resume = true;
};

static BOOL CALLBACK notify(PDETROUS_HOOK_NOTIFY_INFO_STRCUT info)
{
    auto context = static_cast<NotifyContext *>(info->pContext);
    ++context->calls;
    *static_cast<ULONG_PTR *>(info->pX0) += 10;
    return context->resume;
}

extern "C" int arm64eNotifyTarget(int);
extern "C" void arm64eNotifySite();
asm(".text\n.p2align 2\n.globl _arm64eNotifyTarget\n_arm64eNotifyTarget:\n"
    "pacibsp\nstp x29,x30,[sp,#-16]!\nmov x29,sp\n"
    ".globl _arm64eNotifySite\n_arm64eNotifySite:\n"
    "add w0,w0,#2\nldp x29,x30,[sp],#16\nretab\n");

static bool checkNotify(PVOID pointer, Function entry, int baseline, bool resume)
{
    NotifyContext context;
    context.resume = resume;
    Function volatile invoke = entry;
    PVOID slot = pointer;
    for (unsigned round = 0; round < 2; ++round) {
        if (invoke(7) != baseline || DetourNotifyTransactionBegin() != NO_ERROR ||
            DetourInstallNotify(&slot, notify, &context) != NO_ERROR ||
            DetourNotifyTransactionCommit() != NO_ERROR) return false;
        const int expected = resume ? baseline + 10 : 17;
        if (invoke(7) != expected || context.calls != round + 1 ||
            DetourNotifyTransactionBegin() != NO_ERROR || DetourUnInstallNotify(&slot, notify) != NO_ERROR ||
            DetourNotifyTransactionCommit() != NO_ERROR || slot != pointer || invoke(7) != baseline) return false;
    }
    return true;
}

static bool checkInvalidSignature()
{
    const auto signedPointer = reinterpret_cast<uintptr_t>(reinterpret_cast<PVOID>(protectedTarget));
    const auto child = fork();
    if (child == 0) {
        auto tampered = reinterpret_cast<PVOID>(signedPointer ^ (uintptr_t{1} << 48));
        _exit(DetourCodeFromPointer(tampered, nullptr) == nullptr ? 0 : 1);
    }
    int status = 0;
    return child > 0 && waitpid(child, &status, 0) == child &&
        ((WIFEXITED(status) && WEXITSTATUS(status) == 0) ||
         (WIFSIGNALED(status) && (WTERMSIG(status) == SIGBUS || WTERMSIG(status) == SIGSEGV)));
}

static bool checkCodePointers()
{
    const auto pointer = reinterpret_cast<PVOID>(protectedTarget);
    auto code = static_cast<unsigned char *>(detour_code_pointer(pointer));
    alignas(4) unsigned char copied[32]{};
    LONG extra = 0;
    PVOID target = nullptr;
    return DetourCodeFromPointer(pointer, nullptr) == code &&
        DetourCopyInstruction(copied, nullptr, pointer, &target, &extra) == code + 4 &&
        extra == 0 && std::memcmp(copied, code, 4) == 0;
}

int main()
{
    static_assert(__has_feature(ptrauth_calls) && __has_feature(ptrauth_returns), "arm64e ABI required");
    if (!checkCodePointers() || !checkHook(reinterpret_cast<PVOID>(protectedTarget), 10) || !checkGeneratedEntries()) {
        std::fputs("arm64e authenticated hook check failed\n", stderr);
        return 1;
    }
    if (!checkNotify(reinterpret_cast<PVOID>(protectedTarget), protectedTarget, 10, true) ||
        !checkNotify(reinterpret_cast<PVOID>(protectedTarget), protectedTarget, 10, false) ||
        !checkNotify(detour_code_pointer(reinterpret_cast<PVOID>(protectedTarget)), protectedTarget, 10, true) ||
        !checkNotify(reinterpret_cast<PVOID>(arm64eNotifySite), arm64eNotifyTarget, 9, true)) {
        std::fputs("arm64e authenticated Notify check failed\n", stderr);
        return 1;
    }
    if (!checkInvalidSignature()) {
        std::fputs("arm64e invalid function pointer signature was accepted\n", stderr);
        return 1;
    }
    return 0;
}
