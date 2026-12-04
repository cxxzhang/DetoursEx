#ifdef _WIN32
#include <windows.h>
#endif
#if defined(_LINUX) || defined(_DARWIN)
#define DETOURS_INTERNAL
#endif
#include <detours.h>
#if defined(_LINUX) || defined(_DARWIN)
#include "pointer_auth.h"
#endif
#if (defined(_LINUX) || defined(_DARWIN)) && (defined(DETOURS_X86) || defined(DETOURS_X64))
#include "transaction_internal.h"
#endif
#if defined(DETOURS_MIPS64) && __mips_isa_rev >= 6
#define DETOURS_TEST_MIPS64_R6
#elif defined(DETOURS_MIPS64)
#include "mips64.h"
#include <signal.h>
#include <sys/auxv.h>
#include <ucontext.h>
#elif defined(DETOURS_LOONGARCH64)
#include "loongarch64.h"
#ifdef DETOURS_LOONGARCH_OLDWORLD_TRAP
#include <pthread.h>
#endif
#endif

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>
#include <vector>
#if defined(_LINUX) || defined(_DARWIN)
#include <sys/wait.h>
#endif

#ifdef _MSC_VER
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

using Function = int (*)(int);

static NOINLINE int target(int value)
{
    volatile int result = value + 3;
    return result * 2;
}

static PVOID original = reinterpret_cast<PVOID>(target);
static Function volatile entry = target;

static int replacement(int value)
{
    return reinterpret_cast<Function>(original)(value) + 1;
}

static std::string permissions(LPCVOID pointer = reinterpret_cast<LPCVOID>(target))
{
#ifdef _LINUX
    const auto address = reinterpret_cast<std::uintptr_t>(pointer);
    std::ifstream maps("/proc/self/maps");
    for (std::string line; std::getline(maps, line);) {
        unsigned long start = 0, end = 0;
        char flags[5] = {};
        if (std::sscanf(line.c_str(), "%lx-%lx %4s", &start, &end, flags) == 3 &&
            start <= address && address < end) {
            return flags;
        }
    }
    return {};
#elif defined(_WIN32) || defined(_DARWIN)
    MEMORY_BASIC_INFORMATION info = {};
#ifdef _DARWIN
    pointer = detour_code_pointer(const_cast<PVOID>(pointer));
#endif
    if (!VirtualQuery(pointer, &info, sizeof(info)) || info.State != MEM_COMMIT) {
        return {};
    }
    return std::to_string(info.Protect);
#endif
}

#if defined(_LINUX) || defined(_DARWIN)
static bool checkAllocationIsolation()
{
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto allocation = VirtualAlloc(nullptr, pageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!allocation) return false;
    auto* bytes = static_cast<volatile unsigned char*>(allocation);
    *bytes = 0x15;
    const auto child = fork();
    if (child == 0) {
        *bytes = 0x42;
        _exit(0);
    }
    int status = 0;
    pid_t waited = -1;
    if (child > 0) {
        do {
            waited = waitpid(child, &status, 0);
        } while (waited < 0 && errno == EINTR);
    }
    const bool isolated = child > 0 && waited == child && WIFEXITED(status) &&
        WEXITSTATUS(status) == 0 && *bytes == 0x15;
    return VirtualFree(allocation, pageSize, MEM_RELEASE) && isolated;
}
#endif

static bool begin()
{
    if (DetourTransactionBegin() != NO_ERROR) {
        return false;
    }
    if (DetourUpdateThread(GetCurrentThread()) != NO_ERROR) {
        DetourTransactionAbort();
        return false;
    }
    return true;
}

#if defined(_LINUX) && defined(DETOURS_X86)
static bool checkX86AddressOverride()
{
    const struct { BYTE bytes[10]; size_t length; } cases[] = {
        {{0x67, 0x8b, 0x06, 0x34, 0x12}, 5},
        {{0x67, 0x8b, 0x04}, 3},
        {{0x67, 0x8b, 0x44, 0x7f}, 4},
        {{0x67, 0x8b, 0x84, 0x34, 0x12}, 5},
        {{0x67, 0x8b, 0xc6}, 3},
        {{0x66, 0x67, 0xc7, 0x06, 0x34, 0x12, 0x78, 0x56}, 8},
        {{0x8b, 0x04, 0x24}, 3}
    };
    for (const auto &item : cases) {
        BYTE input[sizeof(item.bytes)], output[sizeof(item.bytes) + 1];
        memcpy(input, item.bytes, sizeof(input));
        memset(output, 0xcc, sizeof(output));
        PVOID target = nullptr;
        LONG extra = 0;
        if (DetourCopyInstruction(output, nullptr, input, &target, &extra) != input + item.length ||
            target || extra || memcmp(output, input, item.length) || output[item.length] != 0xcc) return false;
    }
    return true;
}

extern "C" ULONG_PTR x86CallNext();
asm(".pushsection .text\n.p2align 4\n"
    ".globl x86CallNext\n.type x86CallNext,@function\nx86CallNext:\n"
    "call 1f\n1: pop %eax\nret\n"
    ".size x86CallNext, .-x86CallNext\n.popsection\n");

static PVOID x86Original;

static ULONG_PTR x86CallNextReplacement()
{
    return reinterpret_cast<decltype(&x86CallNext)>(x86Original)() + 1;
}

static bool checkX86CallNext()
{
    const auto target = reinterpret_cast<PVOID>(x86CallNext);
    const auto hook = reinterpret_cast<PVOID>(x86CallNextReplacement);
    const auto expected = reinterpret_cast<ULONG_PTR>(target) + 5;
    decltype(&x86CallNext) volatile invoke = x86CallNext;
    x86Original = target;
    if (invoke() != expected || !begin()) return false;
    if (DetourAttach(&x86Original, hook) != NO_ERROR) {
        DetourTransactionAbort();
        return false;
    }
    if (DetourTransactionCommit() != NO_ERROR) return false;
    const bool hooked = invoke() == expected + 1 &&
        reinterpret_cast<decltype(&x86CallNext)>(x86Original)() == expected;
    return begin() && DetourDetach(&x86Original, hook) == NO_ERROR &&
        DetourTransactionCommit() == NO_ERROR && x86Original == target && invoke() == expected && hooked;
}
#endif

#if (defined(_LINUX) || defined(_DARWIN)) && (defined(DETOURS_X86) || defined(DETOURS_X64))
static bool checkX86SourceBounds()
{
    const auto size = static_cast<size_t>(getpagesize());
    auto page = static_cast<BYTE *>(VirtualAlloc(nullptr, size * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!page) return false;
    auto boundary = page + size;
    boundary[-4] = 0x8b;
    boundary[-3] = 0x05;
    boundary[-2] = 0;
    boundary[-1] = 0xe9;
    bool valid = mprotect(boundary, size, PROT_NONE) == 0 &&
        mprotect(page, size, PROT_READ | PROT_EXEC) == 0;
    for (auto source : {boundary - 4, boundary - 1, boundary}) {
        if (!valid || !begin()) { valid = false; break; }
        PVOID slot = source;
        const auto attached = DetourAttach(&slot, reinterpret_cast<PVOID>(replacement));
        const auto aborted = DetourTransactionAbort();
        valid = attached == ERROR_INVALID_BLOCK && aborted == NO_ERROR && slot == source;
    }
    return VirtualFree(page, size * 2, MEM_RELEASE) && valid;
}

#ifdef DETOURS_X64
static bool checkX64PatchReads()
{
    BYTE storage[64]{};
    auto source = storage + 16;
    auto output = storage + 32;
    auto copies = [&](BYTE opcode, INT32 displacement) {
        source[0] = opcode;
        source[1] = 0x05;
        memcpy(source + 2, &displacement, sizeof(displacement));
        PVOID target = nullptr;
        LONG extra = 0;
        return detour_copy_x86_bounded(output, output + 16, source, source, &target, &extra) != nullptr;
    };
    return !copies(0x8b, -6) && !copies(0x8b, -9) && copies(0x8b, -10) &&
        copies(0x8b, 0) && copies(0x8d, -6);
}
#endif

#endif

#if defined(_LINUX) && (defined(DETOURS_X86) || defined(DETOURS_X64))
static bool checkX86RejectedCopies()
{
    BYTE storage[65536 + 16] = {};
    BYTE *output = storage + 65536;
    const BYTE cases[][5] = {
        {0x0f, 0x04},
        {0x66, 0xc7, 0xf8, 0, 0},
#ifdef DETOURS_X86
        {0x66, 0x74, 0},
        {0x66, 0xeb, 0},
#endif
    };
    for (const auto &instruction : cases) {
        memcpy(storage, instruction, sizeof(instruction));
        PVOID target = nullptr;
        LONG extra = 0;
        if (detour_copy_x86_bounded(output, output + 16, storage, nullptr, &target, &extra)) return false;
    }
    return true;
}

static bool checkX86RelocationCapacity()
{
    BYTE source[] = {0x67, 0xe3, 0};
    BYTE output[16];
    constexpr size_t encodedSize = 10;
    for (size_t capacity = 0; capacity <= encodedSize; ++capacity) {
        memset(output, 0xcc, sizeof(output));
        LONG extra = 0;
        PVOID target = nullptr;
        const auto next = detour_copy_x86_bounded(output, output + capacity, source, nullptr, &target, &extra);
        if (capacity == encodedSize) {
            if (next != source + sizeof(source) || target != next || extra != 7) return false;
        } else if (next) return false;
        for (size_t offset = capacity; offset < sizeof(output); ++offset) {
            if (output[offset] != 0xcc) return false;
        }
    }
    return true;
}

extern "C" void x86IndirectTail();
extern "C" int x86ShortLoop(int);
extern "C" int x86InternalLoop(int);
extern "C" int x86LoopFallthrough(int);
extern "C" int x86PrefixedZeroCount(int);
extern "C" int x86InternalBranch(int);
asm(".pushsection .text\n.p2align 4\n"
    ".globl x86IndirectTail\n.type x86IndirectTail,@function\nx86IndirectTail:\n"
    ".byte 0xff, 0xe0\nmov $37, %eax\nret\n"
    ".size x86IndirectTail, .-x86IndirectTail\n"
    ".globl x86ShortLoop\n.type x86ShortLoop,@function\nx86ShortLoop:\n"
    "xor %ecx, %ecx\nloope 1f\nmov $11, %eax\nret\n1: mov $37, %eax\nret\n"
    ".size x86ShortLoop, .-x86ShortLoop\n"
    ".globl x86InternalLoop\n.type x86InternalLoop,@function\nx86InternalLoop:\n"
    "xor %ecx, %ecx\nloope 1f\n1: mov $37, %eax\nret\n"
    ".size x86InternalLoop, .-x86InternalLoop\n"
    ".globl x86LoopFallthrough\n.type x86LoopFallthrough,@function\nx86LoopFallthrough:\n"
    "xor %ecx, %ecx\nloopne 1f\nmov $37, %eax\nret\n1: mov $11, %eax\nret\n"
    ".size x86LoopFallthrough, .-x86LoopFallthrough\n"
    ".globl x86PrefixedZeroCount\n.type x86PrefixedZeroCount,@function\nx86PrefixedZeroCount:\n"
    "xor %ecx, %ecx\n.byte 0x67, 0xe3, 1f - . - 1\nmov $11, %eax\nret\n1: mov $37, %eax\nret\n"
    ".size x86PrefixedZeroCount, .-x86PrefixedZeroCount\n"
    ".globl x86InternalBranch\n.type x86InternalBranch,@function\nx86InternalBranch:\n"
    "xor %eax, %eax\njz 1f\n1: add $37, %eax\nret\n"
    ".size x86InternalBranch, .-x86InternalBranch\n.popsection\n");

static bool checkX86RejectedRelocation(PVOID target)
{
    auto site = target;
    if (!begin()) return false;
    if (DetourAttach(&site, reinterpret_cast<PVOID>(replacement)) != ERROR_INVALID_BLOCK) {
        DetourTransactionAbort();
        return false;
    }
    PVOID *failed = nullptr;
    return DetourTransactionCommitEx(&failed) == ERROR_INVALID_BLOCK && failed == &site && site == target;
}

static bool checkX86Branch(Function entryPoint)
{
    const auto targetPointer = reinterpret_cast<PVOID>(entryPoint);
    const auto hook = reinterpret_cast<PVOID>(replacement);
    Function volatile invoke = entryPoint;
    const auto saved = original;
    original = targetPointer;
    if (invoke(0) != 37 || !begin()) return false;
    if (DetourAttach(&original, hook) != NO_ERROR) {
        DetourTransactionAbort();
        return false;
    }
    if (DetourTransactionCommit() != NO_ERROR) return false;
    const bool hooked = invoke(0) == 38;
    const bool removed = begin() && DetourDetach(&original, hook) == NO_ERROR &&
        DetourTransactionCommit() == NO_ERROR && original == targetPointer && invoke(0) == 37;
    original = saved;
    return hooked && removed;
}
#endif

#if defined(_LINUX) && defined(DETOURS_ARM64)
static bool checkArm64BranchRelocation()
{
    constexpr size_t branchLimit = 1u << 27;
    const auto bytes = branchLimit + static_cast<size_t>(getpagesize());
    auto mapping = static_cast<BYTE *>(VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!mapping) return false;
    auto source = reinterpret_cast<ULONG *>(mapping);
    *source = 0xb4000011;
    auto boundary = reinterpret_cast<ULONG *>(mapping + branchLimit - 4);
    auto beyond = boundary + 1;
    PVOID target = nullptr;
    LONG extra = 0;
    const bool atLimit = DetourCopyInstruction(boundary, nullptr, source, &target, &extra) == source + 1 &&
        target == source && extra == 4 && boundary[0] == 0xb5000051 && boundary[1] == 0x16000000;
    *beyond = 0;
    const bool rejects = DetourCopyInstruction(beyond, nullptr, source, nullptr, nullptr) == nullptr &&
        GetLastError() == ERROR_INVALID_BLOCK && *beyond == 0;
    *source = 0x5400000f;
    const bool always = DetourCopyInstruction(beyond, nullptr, source, &target, &extra) == source + 1 &&
        target == source && extra == 0 && *beyond == 0x16000000;
    *source = 0x94000000;
    const bool linkAtLimit = DetourCopyInstruction(beyond, nullptr, source, &target, &extra) == source + 1 &&
        target == source && extra == 0 && *beyond == 0x96000000;
    beyond[1] = 0;
    const bool linkBeyondLimit = !DetourCopyInstruction(beyond + 1, nullptr, source, nullptr, nullptr) &&
        GetLastError() == ERROR_INVALID_BLOCK && beyond[1] == 0;
    *source = 0x54000010;
    const bool consistentQuery = DetourCopyInstruction(nullptr, nullptr, source, &target, &extra) == source + 1 &&
        target == source && extra == 0;
    const bool consistentNear = DetourCopyInstruction(source + 1, nullptr, source, &target, &extra) == source + 1 &&
        target == source && extra == 0 && source[1] == 0x54fffff0;
    const bool consistentFar = DetourCopyInstruction(boundary, nullptr, source, &target, &extra) == source + 1 &&
        target == source && extra == 4 && boundary[0] == 0x54000051 && boundary[1] == 0x16000000;
    auto upperSource = beyond + 1;
    *upperSource = 0x36000011;
    auto upperDestination = source + 1;
    const bool acceptsPositiveLimit =
        DetourCopyInstruction(upperDestination, nullptr, upperSource, &target, &extra) == upperSource + 1 &&
        target == upperSource && extra == 4 && upperDestination[0] == 0x37000051 &&
        upperDestination[1] == 0x15ffffff;
    source[0] = 0;
    source[1] = 0;
    const bool rejectsPositiveOverflow =
        DetourCopyInstruction(source, nullptr, upperSource, nullptr, nullptr) == nullptr &&
        GetLastError() == ERROR_INVALID_BLOCK && source[0] == 0 && source[1] == 0;
    auto bitSource = source + 8192;
    bool bitRange = true;
    for (ULONG opcode : {0x36000011u, 0xb7380013u}) {
        *bitSource = opcode;
        for (int words : {-8193, -8192, 8191, 8192}) {
            auto output = bitSource - words;
            const bool direct = words >= -8192 && words <= 8191;
            bitRange = bitRange && DetourCopyInstruction(output, nullptr, bitSource, &target, &extra) == bitSource + 1 &&
                target == bitSource && extra == (direct ? 0 : 4) &&
                (!direct || *output == (opcode | ((static_cast<ULONG>(words) & 0x3fffu) << 5)));
        }
    }
    return VirtualFree(mapping, bytes, MEM_RELEASE) && atLimit && rejects && always &&
        linkAtLimit && linkBeyondLimit && bitRange &&
        consistentQuery && consistentNear && consistentFar && acceptsPositiveLimit && rejectsPositiveOverflow;
}

static bool checkArm64LiteralRelocation()
{
    constexpr size_t distance = 0x180000;
    const auto pageSize = static_cast<size_t>(getpagesize());
    const auto bytes = distance + pageSize;
    auto mapping = static_cast<BYTE *>(VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!mapping) return false;
    auto source = reinterpret_cast<ULONG *>(mapping);
    auto literal = reinterpret_cast<ULONG *>(mapping + pageSize);
    source[0] = 0x18000000 | (static_cast<ULONG>(pageSize / sizeof(ULONG)) << 5);
    source[1] = 0x9c000060;
    source[4] = 21;
    auto output = reinterpret_cast<ULONG *>(mapping + distance);
    auto vectorOutput = output + 16;
    vectorOutput[0] = 0xd28004b1;
    LONG integerExtra = 0, vectorExtra = 0;
    const bool copied = mprotect(literal, pageSize, PROT_NONE) == 0 &&
        DetourCopyInstruction(output, nullptr, source, nullptr, &integerExtra) == source + 1 &&
        DetourCopyInstruction(vectorOutput + 1, nullptr, source + 1, nullptr, &vectorExtra) == source + 2;
    bool valid = false;
    if (copied && integerExtra >= 0 && integerExtra <= 48 && vectorExtra >= 0 && vectorExtra <= 48 &&
        integerExtra % 4 == 0 && vectorExtra % 4 == 0) {
        output[1 + integerExtra / 4] = 0xd65f03c0;
        auto vectorTail = vectorOutput + 2 + vectorExtra / 4;
        vectorTail[0] = 0x1e260000;
        vectorTail[1] = 0x0b110000;
        vectorTail[2] = 0xd65f03c0;
        DWORD previous = 0;
        if (VirtualProtect(output, pageSize, PAGE_EXECUTE_READ, &previous) &&
            FlushInstructionCache(GetCurrentProcess(), output, pageSize) &&
            mprotect(literal, pageSize, PROT_READ | PROT_WRITE) == 0) {
            const auto readInteger = reinterpret_cast<int (*)()>(output);
            const auto readVector = reinterpret_cast<int (*)()>(vectorOutput);
            *literal = 31;
            const bool firstRead = readInteger() == 31;
            *literal = 47;
            source[4] = 29;
            valid = firstRead && readInteger() == 47 && readVector() == 66;
        }
    }
    return VirtualFree(mapping, bytes, MEM_RELEASE) && valid;
}

extern "C" int arm64LiveX17(int);
asm(".pushsection .text\n.p2align 2\n"
    ".globl arm64LiveX17\n.type arm64LiveX17,%function\narm64LiveX17:\n"
    "mov x17, #37\nnop\nnop\nadd w0, w0, w17\nret\n"
    ".size arm64LiveX17, .-arm64LiveX17\n.popsection\n");

extern "C" int arm64InternalBranches(int);
asm(".pushsection .text\n.p2align 2\n"
    ".globl arm64InternalBranches\n.type arm64InternalBranches,%function\narm64InternalBranches:\n"
    "cbz w0, 2f\n1: sub w0, w0, #1\n2: cbnz w0, 1b\nadd w0, w0, #37\nret\n"
    ".size arm64InternalBranches, .-arm64InternalBranches\n.popsection\n");

extern "C" int arm64OverlappingLiteral(int);
asm(".pushsection .text\n.p2align 3\n"
    "1: .word 37\n"
    ".globl arm64OverlappingLiteral\n.type arm64OverlappingLiteral,%function\narm64OverlappingLiteral:\n"
    "ldr x0, 1b\nnop\nnop\nret\n"
    ".size arm64OverlappingLiteral, .-arm64OverlappingLiteral\n.popsection\n");

static bool checkArm64OverlappingLiteral()
{
    const auto target = reinterpret_cast<PVOID>(arm64OverlappingLiteral);
    auto site = target;
    if (arm64OverlappingLiteral(0) != 37 || !begin()) return false;
    const auto attached = DetourAttach(&site, reinterpret_cast<PVOID>(replacement));
    if (attached != ERROR_INVALID_BLOCK) {
        DetourTransactionAbort();
        return false;
    }
    PVOID *failed = nullptr;
    return DetourTransactionCommitEx(&failed) == ERROR_INVALID_BLOCK && failed == &site &&
        site == target && arm64OverlappingLiteral(0) == 37;
}

extern "C" void arm64TailBranch();
asm(".pushsection .text\n.p2align 2\n"
    ".globl arm64TailBranch\n.type arm64TailBranch,%function\narm64TailBranch:\n"
    "br x0\nmov w0, #37\nret\n"
    ".size arm64TailBranch, .-arm64TailBranch\n.popsection\n");

static bool checkArm64TailBranch()
{
    const auto target = reinterpret_cast<PVOID>(arm64TailBranch);
    auto site = target;
    if (!begin()) return false;
    const auto attached = DetourAttach(&site, reinterpret_cast<PVOID>(replacement));
    if (attached != ERROR_INVALID_BLOCK) {
        DetourTransactionAbort();
        return false;
    }
    PVOID *failed = nullptr;
    return DetourTransactionCommitEx(&failed) == ERROR_INVALID_BLOCK && failed == &site && site == target;
}

static bool checkArm64Trampoline(Function target, int argument, int expected)
{
    Function volatile invoke = target;
    const auto targetPointer = reinterpret_cast<PVOID>(target);
    const auto hook = reinterpret_cast<PVOID>(replacement);
    const auto saved = original;
    original = targetPointer;
    if (invoke(argument) != expected || !begin()) return false;
    if (DetourAttach(&original, hook) != NO_ERROR) {
        DetourTransactionAbort();
        return false;
    }
    if (DetourTransactionCommit() != NO_ERROR) return false;
    const bool valid = invoke(argument) == expected + 1;
    if (!begin()) return false;
    if (DetourDetach(&original, hook) != NO_ERROR) {
        DetourTransactionAbort();
        return false;
    }
    const bool restored = DetourTransactionCommit() == NO_ERROR && original == targetPointer &&
        invoke(argument) == expected;
    original = saved;
    return valid && restored;
}
#endif

#if defined(_LINUX) && defined(DETOURS_ARM)
PBYTE detour_gen_jmp_immediate(PBYTE code, PBYTE *pool, PBYTE target);

extern "C" int thumbInternalBranch(int);
extern "C" int thumbCallArm(int);
extern "C" int thumbItBlock(int);
extern "C" int thumbTailWithPadding(int);
extern "C" int thumbTailWithoutPadding(int);
extern "C" int thumbOverlappingLiteral(int);
asm(".pushsection .text\n.thumb\n.p2align 2\n"
    ".globl thumbCallArm\n.type thumbCallArm,%function\n.thumb_func\nthumbCallArm:\n"
    "push {r4, lr}\nblx armAdd\nadds r0, #1\npop {r4, pc}\n.size thumbCallArm, .-thumbCallArm\n"
    ".p2align 2\n.arm\n.type armAdd,%function\narmAdd:\nadd r0, r0, #36\nbx lr\n.size armAdd, .-armAdd\n.thumb\n"
    ".globl thumbInternalBranch\n.type thumbInternalBranch,%function\n.thumb_func\nthumbInternalBranch:\n"
    "cmp r0, #0\nbeq.n 1f\nadds r0, #5\n1: adds r0, #37\nbx lr\n"
    ".size thumbInternalBranch, .-thumbInternalBranch\n.p2align 2\n"
    ".globl thumbItBlock\n.type thumbItBlock,%function\n.thumb_func\nthumbItBlock:\n"
    "cmp r0, #0\nnop\nnop\nit eq\naddeq r0, #37\nadds r0, #1\nbx lr\n"
    ".size thumbItBlock, .-thumbItBlock\n.p2align 2\n"
    ".globl thumbTailWithPadding\n.type thumbTailWithPadding,%function\n.thumb_func\nthumbTailWithPadding:\n"
    "b.n 1f\nnop\nnop\nnop\n1: adds r0, #37\nbx lr\n"
    ".size thumbTailWithPadding, .-thumbTailWithPadding\n.p2align 2\n"
    ".globl thumbTailWithoutPadding\n.type thumbTailWithoutPadding,%function\n.thumb_func\nthumbTailWithoutPadding:\n"
    "b.n 1f\nadds r0, #5\nnop\nnop\n1: adds r0, #37\nbx lr\n"
    ".size thumbTailWithoutPadding, .-thumbTailWithoutPadding\n.p2align 2\n"
    ".globl thumbOverlappingLiteral\n.type thumbOverlappingLiteral,%function\n.thumb_func\nthumbOverlappingLiteral:\n"
    "ldr.n r0, 1f\nnop\n1: nop\nnop\nbx lr\n"
    ".size thumbOverlappingLiteral, .-thumbOverlappingLiteral\n.popsection\n");

static bool checkThumbTrampoline(Function target, int expectedZero, int expectedOne)
{
    Function volatile invoke = target;
    const auto targetPointer = reinterpret_cast<PVOID>(target);
    const auto hook = reinterpret_cast<PVOID>(replacement);
    const auto saved = original;
    original = targetPointer;
    if (invoke(0) != expectedZero || invoke(1) != expectedOne || !begin()) return false;
    if (DetourAttach(&original, hook) != NO_ERROR) {
        DetourTransactionAbort();
        return false;
    }
    if (DetourTransactionCommit() != NO_ERROR) return false;
    const bool hooked = invoke(0) == expectedZero + 1 && invoke(1) == expectedOne + 1;
    const bool removed = begin() && DetourDetach(&original, hook) == NO_ERROR &&
        DetourTransactionCommit() == NO_ERROR && original == targetPointer &&
        invoke(0) == expectedZero && invoke(1) == expectedOne;
    original = saved;
    return hooked && removed;
}

static bool checkThumbWideLiteralLoads()
{
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto page = static_cast<PBYTE>(mmap(nullptr, pageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (page == MAP_FAILED) return false;
    constexpr USHORT opcodes[] = {0xf89f, 0xf8bf, 0xf99f, 0xf9bf, 0xf85f};
    constexpr int expected[] = {129, 33409, -127, -32127, 0x48438281};
    constexpr ULONG data = 0x48438281;
    for (size_t index = 0; index < ARRAYSIZE(opcodes); ++index) {
        auto entry = page + 16 + 32 * index;
        const USHORT instructions[] = {opcodes[index], 8, 0xbf00, 0x4770};
        memcpy(entry, instructions, sizeof(instructions));
        memcpy(entry + (index == 4 ? -4 : 12), &data, sizeof(data));
    }
    bool valid = mprotect(page, pageSize, PROT_READ | PROT_EXEC) == 0 &&
        FlushInstructionCache(GetCurrentProcess(), page, pageSize);
    for (size_t index = 0; valid && index < ARRAYSIZE(opcodes); ++index) {
        auto entry = reinterpret_cast<Function>(reinterpret_cast<ULONG_PTR>(page + 16 + 32 * index) | 1);
        valid = checkThumbTrampoline(entry, expected[index], expected[index]);
    }
    return munmap(page, pageSize) == 0 && valid;
}

static bool checkThumbLiteralPair()
{
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto page = static_cast<PBYTE>(mmap(nullptr, pageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (page == MAP_FAILED) return false;
    constexpr ULONG data[] = {37, 6};
    for (const bool backward : {false, true}) {
        auto entry = page + (backward ? 64 : 16);
        const USHORT instructions[] = {static_cast<USHORT>(backward ? 0xe95f : 0xe9df), 0x0103, 0x1840, 0x4770};
        memcpy(entry, instructions, sizeof(instructions));
        memcpy(entry + (backward ? -8 : 16), data, sizeof(data));
    }
    bool valid = mprotect(page, pageSize, PROT_READ | PROT_EXEC) == 0 &&
        FlushInstructionCache(GetCurrentProcess(), page, pageSize);
    for (const auto offset : {16, 64}) {
        auto entry = reinterpret_cast<Function>(reinterpret_cast<ULONG_PTR>(page + offset) | 1);
        valid = valid && checkThumbTrampoline(entry, 43, 43);
    }
    return munmap(page, pageSize) == 0 && valid;
}

static bool checkThumbLiteralBranch()
{
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto page = static_cast<PBYTE>(mmap(nullptr, 4 * pageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (page == MAP_FAILED) return false;
    auto source = page + pageSize - 16;
    auto literal = reinterpret_cast<ULONG_PTR *>(page + pageSize);
    auto near = source - 64;
    auto far = page + 3 * pageSize;
    const USHORT branch[] = {0xf8df, 0xf00c, 0xbf00, 0xbf00};
    const USHORT first[] = {0x3025, 0x4770};
    const USHORT second[] = {0x302b, 0x4770};
    const ULONG arm[] = {0xe280002f, 0xe12fff1e};
    memcpy(source, branch, sizeof(branch));
    memcpy(page, first, sizeof(first));
    memcpy(page + 4, second, sizeof(second));
    memcpy(page + 8, arm, sizeof(arm));
    const auto thumb = [](PBYTE address) { return reinterpret_cast<ULONG_PTR>(address) | 1; };
    *literal = thumb(page);
    PVOID pool = far + 64;
    PVOID target = nullptr;
    LONG extra = 0;
    USHORT nearCode[2] = {};
    const bool compact = DetourCopyInstruction(near, &pool, source, &target, &extra) == source + 4 &&
        target == DETOUR_INSTRUCTION_TARGET_DYNAMIC && extra == 0 && pool == far + 64;
    memcpy(nearCode, near, sizeof(nearCode));
    bool valid = compact && nearCode[0] == 0xf8df && nearCode[1] == 0xf04c &&
        DetourCopyInstruction(far, &pool, source, &target, &extra) == source + 4 &&
        target == DETOUR_INSTRUCTION_TARGET_DYNAMIC && extra > 0 &&
        mprotect(page, pageSize, PROT_READ | PROT_EXEC) == 0 &&
        mprotect(far, pageSize, PROT_READ | PROT_EXEC) == 0 &&
        FlushInstructionCache(GetCurrentProcess(), page, pageSize) &&
        FlushInstructionCache(GetCurrentProcess(), far, pageSize);
    if (valid) {
        Function volatile invokeNear = reinterpret_cast<Function>(thumb(near));
        Function volatile invokeFar = reinterpret_cast<Function>(thumb(far));
        valid = invokeNear(7) == 44 && invokeFar(7) == 44 &&
            checkThumbTrampoline(reinterpret_cast<Function>(thumb(source)), 37, 38);
        *literal = thumb(page + 4);
        valid = valid && invokeNear(7) == 50 && invokeFar(7) == 50 &&
            checkThumbTrampoline(reinterpret_cast<Function>(thumb(source)), 43, 44);
        *literal = reinterpret_cast<ULONG_PTR>(page + 8);
        valid = valid && invokeNear(7) == 54 && invokeFar(7) == 54 &&
            checkThumbTrampoline(reinterpret_cast<Function>(thumb(source)), 47, 48);
    }
    return munmap(page, 4 * pageSize) == 0 && valid;
}

static bool checkThumbReturnBranch()
{
    alignas(ULONG) UINT16 code[16] = {};
    auto start = reinterpret_cast<PBYTE>(code);
    auto end = start + sizeof(code);
    auto pool = end;
    const auto pc = reinterpret_cast<ULONG_PTR>(start) + 4;
    const bool shortBranch = detour_gen_jmp_immediate(start, &pool, reinterpret_cast<PBYTE>((pc - 0x800) | 1)) ==
        start + 2 && code[0] == 0xe400 && pool == end;
    const bool wideBranch = detour_gen_jmp_immediate(start, &pool, reinterpret_cast<PBYTE>((pc + 0x1000) | 1)) ==
        start + 4 && code[0] == 0xf001 && code[1] == 0xb800 && pool == end;
    const auto farTarget = (pc + 0x1000000) | 1;
    pool = end - sizeof(UINT16);
    const bool farBranch = detour_gen_jmp_immediate(start, &pool, reinterpret_cast<PBYTE>(farTarget)) ==
        start + 4 && code[0] == 0xf8df && code[1] == 0xf014 && pool == end - 8;
    ULONG literal = 0;
    memcpy(&literal, end - 8, sizeof(literal));
    return shortBranch && wideBranch && farBranch && literal == farTarget;
}

static bool checkThumbRejectedTarget(Function invoke, ULONG expected)
{
    const auto target = reinterpret_cast<PVOID>(invoke);
    auto site = target;
    if (static_cast<ULONG>(invoke(1)) != expected || !begin()) return false;
    if (DetourAttach(&site, reinterpret_cast<PVOID>(replacement)) != ERROR_INVALID_BLOCK) {
        DetourTransactionAbort();
        return false;
    }
    PVOID *failed = nullptr;
    return DetourTransactionCommitEx(&failed) == ERROR_INVALID_BLOCK && failed == &site &&
        site == target && static_cast<ULONG>(invoke(1)) == expected;
}

extern "C" int armReplacement(int);
asm(".pushsection .text\n.arm\n.p2align 2\n"
    ".globl armReplacement\n.type armReplacement,%function\narmReplacement:\n"
    ".rept 4\nmovne r0, r0\n.endr\nadd r0, r0, #93\nbx lr\n"
    ".size armReplacement, .-armReplacement\n.thumb\n.popsection\n");

static bool checkArmStateTargetRejection()
{
    const auto armEntry = reinterpret_cast<PVOID>(armReplacement);
    PVOID site = armEntry;
    if (!begin()) return false;
    const auto attached = DetourAttach(&site, reinterpret_cast<PVOID>(replacement));
    if (attached != ERROR_INVALID_BLOCK) {
        DetourTransactionAbort();
        return false;
    }
    PVOID *failed = nullptr;
    return DetourTransactionCommitEx(&failed) == ERROR_INVALID_BLOCK && failed == &site &&
        site == armEntry && armReplacement(4) == 97;
}

static bool checkArmDetourInterworking()
{
    const auto hook = reinterpret_cast<PVOID>(armReplacement);
    const auto saved = original;
    if (!begin()) return false;
    if (DetourAttach(&original, hook) != NO_ERROR) {
        DetourTransactionAbort();
        return false;
    }
    if (DetourTransactionCommit() != NO_ERROR) return false;
    const bool valid = entry(4) == 97 && reinterpret_cast<Function>(original)(4) == 14;
    if (!begin()) return false;
    if (DetourDetach(&original, hook) != NO_ERROR) {
        DetourTransactionAbort();
        return false;
    }
    return DetourTransactionCommit() == NO_ERROR && valid && original == saved && entry(4) == 14;
}
#endif

#if defined(_LINUX) || defined(_DARWIN)
#include <atomic>
#include <thread>
#endif

#ifdef _LINUX
#include <new>

static std::atomic<bool> failNextAllocation{false};
static std::atomic<void *> failProtectionRestoreAt{nullptr};
static std::atomic<void *> rejectExecuteAt{nullptr};
static std::atomic<bool> rejectNextExecutableMapping{false};
static bool rejectThreadId = false;
static int mapsReadsBeforeFailure = -1;

extern "C" int __real_mprotect(void *address, size_t length, int protection);
extern "C" void *__real_mmap(void *address, size_t length, int protection, int flags, int fd, off_t offset);
extern "C" long __real_syscall(long number, ...);
extern "C" FILE *__real_fopen(const char *path, const char *mode);

static ssize_t failMapsStreamRead(void *, char *, size_t)
{
    errno = EIO;
    return -1;
}

extern "C" FILE *__wrap_fopen(const char *path, const char *mode)
{
    if (mapsReadsBeforeFailure >= 0 && strcmp(path, "/proc/self/maps") == 0 &&
        mapsReadsBeforeFailure-- == 0) {
        cookie_io_functions_t callbacks{};
        callbacks.read = failMapsStreamRead;
        return fopencookie(nullptr, "r", callbacks);
    }
    return __real_fopen(path, mode);
}

static bool checkMapsReadFailure()
{
    auto address = reinterpret_cast<PVOID>(target);
    DWORD previous = 0;
    SetLastError(NO_ERROR);
    mapsReadsBeforeFailure = 0;
    const BOOL result = DetourVirtualProtectSameExecute(address, 1, PAGE_READONLY, &previous);
    const int error = GetLastError();
    SetLastError(NO_ERROR);
    mapsReadsBeforeFailure = 0;
    const BOOL directResult = VirtualProtect(address, 1, PAGE_READONLY, &previous);
    const int directError = GetLastError();

    const BYTE code[] = {0x90};
    DWORD bytes = 1;
#ifdef DETOURS_X64
    mapsReadsBeforeFailure = 1;
#else
    mapsReadsBeforeFailure = 0;
#endif
    auto region = DetourAllocateRegionWithinJumpBounds(code, &bytes);
    const int allocationError = GetLastError();
    const bool readFailed = mapsReadsBeforeFailure == -1;
    mapsReadsBeforeFailure = -1;
    if (region) VirtualFree(region, bytes, MEM_RELEASE);
    if (result || directResult || error != ERROR_ERRNO_FAIL_BASE + EIO ||
        directError != error || previous != 0 || !readFailed || region || bytes != 0 ||
        allocationError != error) return false;

#ifdef DETOURS_X64
    mapsReadsBeforeFailure = 0;
    region = DetourAllocateRegionWithinJumpBounds(code, &bytes);
    const int validationError = GetLastError();
    mapsReadsBeforeFailure = -1;
    if (region) VirtualFree(region, bytes, MEM_RELEASE);
    if (region || bytes != 0 || validationError != error) return false;
#endif

    if (!begin()) return false;
    const auto originalPointer = original;
    mapsReadsBeforeFailure = 0;
    const LONG attached = DetourAttach(&original, reinterpret_cast<PVOID>(replacement));
    const bool attachReadFailed = mapsReadsBeforeFailure == -1;
    mapsReadsBeforeFailure = -1;
    PVOID *failed = nullptr;
    const LONG committed = DetourTransactionCommitEx(&failed);
    return attachReadFailed && attached == error && committed == error && failed == &original &&
        original == originalPointer && entry(4) == 14;
}

extern "C" long __wrap_syscall(long number, ...)
{
    if (number != SYS_gettid) std::abort();
    if (rejectThreadId) {
        errno = EPERM;
        return -1;
    }
    return __real_syscall(number);
}

static bool checkFailedThreadIdentity()
{
    rejectThreadId = true;
    const LONG result = DetourTransactionBegin();
    const LONG abortResult = DetourTransactionAbort();
    rejectThreadId = false;
    return result == ERROR_ERRNO_FAIL_BASE + EPERM && abortResult == ERROR_INVALID_OPERATION &&
        DetourTransactionBegin() == NO_ERROR && DetourTransactionAbort() == NO_ERROR;
}

extern "C" void *__wrap_mmap(void *address, size_t length, int protection, int flags, int fd, off_t offset)
{
    if ((protection & PROT_EXEC) && rejectNextExecutableMapping.exchange(false)) {
        errno = EPERM;
        return MAP_FAILED;
    }
    return __real_mmap(address, length, protection, flags, fd, offset);
}

extern "C" int __wrap_mprotect(void *address, size_t length, int protection)
{
    auto expected = address;
    if ((protection & PROT_EXEC) && address &&
        rejectExecuteAt.compare_exchange_strong(expected, nullptr)) {
        errno = EACCES;
        return -1;
    }
    expected = failProtectionRestoreAt.load();
    const auto start = reinterpret_cast<std::uintptr_t>(address);
    const auto watched = reinterpret_cast<std::uintptr_t>(expected);
    if (protection == (PROT_READ | PROT_EXEC) && expected && watched >= start && watched - start < length &&
        failProtectionRestoreAt.compare_exchange_strong(expected, nullptr)) {
        errno = EACCES;
        return -1;
    }
    return __real_mprotect(address, length, protection);
}

void *operator new(std::size_t size, const std::nothrow_t &) noexcept
{
    if (failNextAllocation.exchange(false)) return nullptr;
    try {
        return ::operator new(size);
    } catch (...) {
        return nullptr;
    }
}

static bool checkOperationAllocationFailure(PVOID hook, bool removing, int expected)
{
    if (!begin()) return false;
    const auto previous = original;
    failNextAllocation = true;
    const LONG result = removing ? DetourDetach(&original, hook) : DetourAttach(&original, hook);
    const bool allocationWasAttempted = !failNextAllocation.exchange(false);
    PVOID *failed = nullptr;
    const LONG commit = DetourTransactionCommitEx(&failed);
    return allocationWasAttempted && result == ERROR_NOT_ENOUGH_MEMORY &&
        commit == ERROR_NOT_ENOUGH_MEMORY && failed == &original &&
        original == previous && entry(4) == expected;
}

static bool checkProtectionRestoreFailure(PVOID hook, const std::string &before)
{
    enum Outcome { ExplicitAbort, FailedCommit, AppliedCommit };
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto page = reinterpret_cast<void *>(reinterpret_cast<std::uintptr_t>(target) & ~(pageSize - 1));
    for (auto outcome : {ExplicitAbort, FailedCommit, AppliedCommit}) {
        const auto originalTarget = original;
        PVOID alias = originalTarget;
        if (!begin() || DetourAttach(&original, hook) != NO_ERROR) return false;
        if (outcome == FailedCommit && DetourAttach(&alias, hook) != ERROR_INVALID_OPERATION) return false;

        failProtectionRestoreAt = page;
        PVOID *failed = nullptr;
        const LONG result = outcome == ExplicitAbort ? DetourTransactionAbort() :
            DetourTransactionCommitEx(&failed);
        const bool injected = !failProtectionRestoreAt.exchange(nullptr);
        const bool repaired = __real_mprotect(page, pageSize, PROT_READ | PROT_EXEC) == 0;

        const bool applied = outcome == AppliedCommit;
        const LONG expected = outcome == FailedCommit ? ERROR_DETOUR_ABORT_PROTECTION_RESTORE :
            ERROR_DETOUR_PROTECTION_RESTORE;
        if (!injected || !repaired || result != expected ||
            failed != (applied ? &original : outcome == FailedCommit ? &alias : nullptr) ||
            (original != originalTarget) != applied || entry(4) != (applied ? 15 : 14) ||
            permissions() != before) return false;
        if (applied && (!begin() || DetourDetach(&original, hook) != NO_ERROR ||
            DetourTransactionCommit() != NO_ERROR || original != originalTarget || entry(4) != 14)) {
            return false;
        }
    }
    return true;
}

static bool checkProtectionConversion()
{
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto pages = static_cast<char *>(mmap(nullptr, 2 * pageSize, PROT_READ | PROT_WRITE,
                                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (pages == MAP_FAILED) return false;

    DWORD previous = 0;
    failProtectionRestoreAt = pages;
    const bool rejected = !VirtualProtect(pages, pageSize, PAGE_EXECUTE_READ, &previous) &&
        previous == 0 && GetLastError() == ERROR_ERRNO_FAIL_BASE + EACCES &&
        permissions(pages) == "rw-p";
    const bool injected = !failProtectionRestoreAt.exchange(nullptr);
    const bool valid =
        rejected && injected && VirtualProtect(pages, pageSize, PAGE_NOACCESS, &previous) &&
        previous == PAGE_READWRITE && permissions(pages) == "---p" &&
        !VirtualProtect(pages, 2 * pageSize, PAGE_READONLY, &previous) &&
        previous == PAGE_READWRITE &&
        permissions(pages) == "---p" && permissions(pages + pageSize) == "rw-p" &&
        VirtualProtect(pages, pageSize, PAGE_EXECUTE, &previous) &&
        previous == PAGE_NOACCESS && permissions(pages) == "--xp" &&
        DetourVirtualProtectSameExecute(pages, pageSize, PAGE_READONLY, &previous) &&
        previous == PAGE_EXECUTE && permissions(pages) == "r-xp";
    rejectExecuteAt = pages;
    previous = 0;
    const bool unchanged = VirtualProtect(pages, pageSize, PAGE_EXECUTE_READ, &previous) &&
        previous == PAGE_EXECUTE_READ && permissions(pages) == "r-xp";
    const bool noProtectCall = rejectExecuteAt.exchange(nullptr) == pages;
    return munmap(pages, 2 * pageSize) == 0 && valid && unchanged && noProtectCall;
}

static bool checkTrampolineProtectionRestoreFailure(PVOID hook)
{
    const auto originalTarget = original;
    if (!begin()) return false;
    PDETOUR_TRAMPOLINE trampoline = nullptr;
    if (DetourAttachEx(&original, hook, &trampoline, nullptr, nullptr) != NO_ERROR) {
        DetourTransactionAbort();
        return false;
    }
    if (!trampoline) {
        DetourTransactionAbort();
        return false;
    }

    failProtectionRestoreAt = trampoline;
    PVOID *failed = nullptr;
    const LONG committed = DetourTransactionCommitEx(&failed);
    const bool injected = !failProtectionRestoreAt.exchange(nullptr);
    auto published = reinterpret_cast<ULONG_PTR>(original);
#ifdef DETOURS_ARM
    published &= ~ULONG_PTR{1};
#endif
    const bool applied = published == reinterpret_cast<ULONG_PTR>(trampoline);
    const bool writable = permissions(trampoline) == "rwxp";
    const bool repaired = begin() && DetourTransactionAbort() == NO_ERROR &&
        permissions(trampoline) == "r-xp";
    if (!repaired || !applied) return false;
    const bool hooked = entry(4) == 15;
    const bool removed = begin() && DetourDetach(&original, hook) == NO_ERROR &&
        DetourTransactionCommit() == NO_ERROR && original == originalTarget && entry(4) == 14;
    return injected && committed == ERROR_DETOUR_PROTECTION_RESTORE && !failed && writable && hooked && removed;
}

static bool checkCodePatchAcrossPages()
{
    const auto pageSize = static_cast<size_t>(getpagesize());
    std::vector<char> bytes(pageSize + 2, '\x5a');
    auto pages = static_cast<char *>(mmap(nullptr, 3 * pageSize, PROT_READ,
                                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (pages == MAP_FAILED) return false;

    auto start = pages + pageSize - 1;
    rejectExecuteAt = pages;
    const bool valid = !CodePatch(start, bytes.data(), 0) &&
        !CodePatch(start, nullptr, bytes.size()) && GetLastError() == ERROR_INVALID_PARAMETER &&
        !CodePatch(start, start - 1, bytes.size()) && GetLastError() == ERROR_INVALID_PARAMETER &&
        !CodePatch(start, start + 1, bytes.size()) && GetLastError() == ERROR_INVALID_PARAMETER &&
        *start == 0 && permissions(pages) == "r--p" && permissions(pages + pageSize) == "r--p" &&
        CodePatch(start, bytes.data(), bytes.size()) &&
        memcmp(start, bytes.data(), bytes.size()) == 0 && start[-1] == 0 &&
        start[bytes.size()] == 0 && permissions(pages) == "r--p" &&
        permissions(pages + pageSize) == "r--p" && permissions(pages + 2 * pageSize) == "r--p";
    const bool noExecuteRequested = rejectExecuteAt.exchange(nullptr) == pages;
    const char patch[] = {'a', 'b'};
    size_t written = 0;
    bool errors = mprotect(pages + pageSize, pageSize, PROT_READ | PROT_EXEC) == 0;
    rejectExecuteAt = pages + pageSize;
    errors = errors && !CodePatchEx(start, patch, sizeof(patch), &written) && written == 1 &&
        GetLastError() == ERROR_ERRNO_FAIL_BASE + EACCES && start[0] == 'a' && start[1] == '\x5a';
    rejectExecuteAt = pages + pageSize;
    errors = errors && !CodePatch(start, patch, sizeof(patch)) && GetLastError() == ERROR_DETOUR_PATCH_MODIFIED;
    rejectExecuteAt = nullptr;
    failProtectionRestoreAt = pages + pageSize;
    errors = errors && !CodePatchEx(start + 1, patch, sizeof(patch), &written) && written == sizeof(patch) &&
        GetLastError() == ERROR_ERRNO_FAIL_BASE + EACCES && !memcmp(start + 1, patch, sizeof(patch));
    failProtectionRestoreAt = nullptr;
    errors = munmap(pages + pageSize, 2 * pageSize) == 0 && errors;
    const char rejected[] = {'x', 'y'};
    errors = errors && !CodePatchEx(start, rejected, sizeof(rejected), &written) && written == 0 && start[0] == 'a';
    return munmap(pages, pageSize) == 0 && valid && noExecuteRequested && errors;
}

#if defined(DETOURS_X86) || defined(DETOURS_X64)
static bool checkPageEndFiller()
{
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto pages = static_cast<BYTE *>(mmap(nullptr, 2 * pageSize, PROT_READ | PROT_WRITE,
                                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (pages == MAP_FAILED) return false;
    auto end = pages + pageSize;
    bool valid = mprotect(end, pageSize, PROT_NONE) == 0;
    for (size_t tail : {0u, 1u, 4u}) {
        auto start = end - tail - 1;
        valid = valid && mprotect(pages, pageSize, PROT_READ | PROT_WRITE) == 0;
        if (!valid) break;
        *start = 0xc3;
        memset(start + 1, tail == 1 ? 0x66 : 0x90, tail);
        PVOID slot = start;
        valid = mprotect(pages, pageSize, PROT_READ | PROT_EXEC) == 0 && begin();
        if (!valid) break;
        const auto result = DetourAttach(&slot, reinterpret_cast<PVOID>(replacement));
        valid = DetourTransactionAbort() == NO_ERROR && slot == start && *start == 0xc3 &&
            result == (tail == 4 ? NO_ERROR : ERROR_INVALID_BLOCK);
    }
    return munmap(pages, 2 * pageSize) == 0 && valid;
}
#endif

static bool checkFixedAddressAllocation()
{
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto page = static_cast<char *>(mmap(nullptr, pageSize, PROT_READ | PROT_WRITE,
                                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (page == MAP_FAILED) return false;
    *page = 'x';
    auto displaced = VirtualAlloc(page, pageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    const bool valid = !displaced && *page == 'x';
    if (displaced && displaced != page) VirtualFree(displaced, pageSize, MEM_RELEASE);
    return munmap(page, pageSize) == 0 && valid;
}

static bool checkTrampolineReuse(PVOID hook)
{
    DetourSetRetainRegions(TRUE);
    if (!begin() || DetourAttach(&original, hook) != NO_ERROR ||
        DetourTransactionCommit() != NO_ERROR) return false;
    const auto slot = original;
    if (!begin() || DetourDetach(&original, hook) != NO_ERROR ||
        DetourTransactionCommit() != NO_ERROR || permissions(slot).empty()) return false;
    if (!begin() || DetourAttach(&original, hook) != NO_ERROR ||
        DetourTransactionCommit() != NO_ERROR || original != slot) return false;
    if (!begin() || DetourDetach(&original, hook) != NO_ERROR ||
        DetourTransactionCommit() != NO_ERROR || permissions(slot).empty()) return false;

    const auto previousLow = DetourSetSystemRegionLowerBound(slot);
    const auto previousHigh = DetourSetSystemRegionUpperBound(slot);
    const bool redirected = begin() && DetourAttach(&original, hook) == NO_ERROR &&
        DetourTransactionCommit() == NO_ERROR && original != slot;
    DetourSetSystemRegionLowerBound(previousLow);
    DetourSetSystemRegionUpperBound(previousHigh);
    if (!redirected) return false;

    const auto replacementSlot = original;
    DetourSetRetainRegions(FALSE);
    return begin() && DetourDetach(&original, hook) == NO_ERROR &&
        DetourTransactionCommit() == NO_ERROR && permissions(slot).empty() && permissions(replacementSlot).empty();
}

static bool checkAbortedTrampolineReclamation(PVOID hook)
{
    const auto originalTarget = original;
    for (const bool retain : {true, false}) {
        DetourSetRetainRegions(retain);
        if (!begin()) return false;
        PDETOUR_TRAMPOLINE trampoline = nullptr;
        const auto attach = DetourAttachEx(&original, hook, &trampoline, nullptr, nullptr);
        const auto slot = reinterpret_cast<LPCVOID>(trampoline);
        const bool allocated = slot && !permissions(slot).empty();
        const auto abort = DetourTransactionAbort();
        if (attach != NO_ERROR || !allocated || abort != NO_ERROR ||
            permissions(slot).empty() == retain || original != originalTarget) return false;
        if (retain) {
            DetourSetRetainRegions(FALSE);
            if (!begin() || DetourTransactionCommit() != NO_ERROR || !permissions(slot).empty()) {
                return false;
            }
        }
    }
    return true;
}
#endif

#if defined(_LINUX) || defined(_DARWIN)
static bool checkPublicRegionAllocation()
{
    DWORD bytes = 1;
    const auto code = DetourCodeFromPointer(reinterpret_cast<PVOID>(target), nullptr);
    if (!code || DetourAllocateRegionWithinJumpBounds(nullptr, &bytes) || bytes != 0 ||
        GetLastError() != ERROR_INVALID_PARAMETER || DetourAllocateRegionWithinJumpBounds(code, nullptr) ||
        GetLastError() != ERROR_INVALID_PARAMETER) return false;

    const auto pageSize = static_cast<ULONG_PTR>(getpagesize());
#if defined(_LINUX) && defined(DETOURS_X64)
    auto inaccessible = mmap(nullptr, pageSize, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (inaccessible == MAP_FAILED) return false;
    bytes = 1;
    const bool rejected = !DetourAllocateRegionWithinJumpBounds(inaccessible, &bytes) &&
        bytes == 0 && GetLastError() == ERROR_INVALID_PARAMETER;
    if (munmap(inaccessible, pageSize) != 0 || !rejected) return false;
#endif
#ifdef _LINUX
    rejectNextExecutableMapping = true;
    auto unexpected = DetourAllocateRegionWithinJumpBounds(code, &bytes);
    const bool attempted = !rejectNextExecutableMapping.exchange(false);
    const int error = GetLastError();
    if (unexpected) VirtualFree(unexpected, bytes, MEM_RELEASE);
    if (!attempted || unexpected || bytes != 0 || error != ERROR_DYNAMIC_CODE_BLOCKED) return false;
#endif
    auto region = DetourAllocateRegionWithinJumpBounds(code, &bytes);
    if (!region) return false;
    const bool aligned = bytes >= pageSize && bytes % pageSize == 0 &&
        reinterpret_cast<ULONG_PTR>(region) % pageSize == 0;
    const auto reserved = reinterpret_cast<ULONG_PTR>(region) + bytes / 2;
    if (!VirtualFree(region, bytes, MEM_RELEASE) || !aligned) return false;
    const auto previousLow = DetourSetSystemRegionLowerBound(reinterpret_cast<PVOID>(reserved));
    const auto previousHigh = DetourSetSystemRegionUpperBound(reinterpret_cast<PVOID>(reserved));
    region = DetourAllocateRegionWithinJumpBounds(code, &bytes);
    DetourSetSystemRegionLowerBound(previousLow);
    DetourSetSystemRegionUpperBound(previousHigh);
    if (!region) return false;
    const auto start = reinterpret_cast<ULONG_PTR>(region);
    const bool excluded = reserved < start || reserved - start >= bytes;
    return VirtualFree(region, bytes, MEM_RELEASE) && excluded;
}

template<typename Setter, typename Value>
static bool checkConcurrentSetting(Setter set, Value initial, Value updated)
{
    const auto originalValue = set(initial);
    std::atomic<bool> start{false};
    Value otherPrevious = initial;
    std::thread other([&] {
        while (!start.load()) std::this_thread::yield();
        otherPrevious = set(updated);
    });
    start = true;
    const auto previous = set(updated);
    other.join();
    const bool finalSet = set(originalValue) == updated;
    return finalSet && ((previous == initial && otherPrevious == updated) ||
        (previous == updated && otherPrevious == initial));
}

static bool checkTransactionOwnership()
{
    if (DetourTransactionCommit() != ERROR_INVALID_OPERATION ||
        DetourTransactionAbort() != ERROR_INVALID_OPERATION || !begin()) {
        return false;
    }
    const bool rejectedNestedBegin = DetourTransactionBegin() == ERROR_INVALID_OPERATION;
    bool rejectedOtherThread = false;
    std::thread contender([&] {
        rejectedOtherThread = DetourTransactionBegin() == ERROR_INVALID_OPERATION &&
            DetourUpdateThread(GetCurrentThread()) == ERROR_INVALID_OPERATION &&
            DetourTransactionCommit() == ERROR_INVALID_OPERATION &&
            DetourTransactionAbort() == ERROR_INVALID_OPERATION;
    });
    contender.join();
    return DetourTransactionAbort() == NO_ERROR && rejectedNestedBegin && rejectedOtherThread;
}

static bool checkConflictingAttachments(PVOID hook, const std::string &before)
{
    const auto originalTarget = original;
    for (bool useAlias : {false, true}) {
        PVOID alias = originalTarget;
        PVOID *second = useAlias ? &alias : &original;
        PVOID *failed = nullptr;
        if (!begin()) return false;
        if (DetourAttach(&original, hook) != NO_ERROR ||
            DetourAttach(second, hook) != ERROR_INVALID_OPERATION) {
            DetourTransactionAbort();
            return false;
        }
        if (DetourTransactionCommitEx(&failed) != ERROR_INVALID_OPERATION || failed != second ||
            original != originalTarget || alias != originalTarget || entry(4) != 14 ||
            permissions() != before) {
            return false;
        }
    }
    return true;
}

static bool checkUnsupportedThreadRegistration(PVOID hook, const std::string &before)
{
    const auto originalTarget = original;
    if (!begin()) return false;
    const auto attach = DetourAttach(&original, hook);
    const auto update = DetourUpdateThread(nullptr);
    PVOID *failed = &original;
    const auto commit = DetourTransactionCommitEx(&failed);
    return attach == NO_ERROR && update == ERROR_NOT_SAME_THREAD &&
        commit == ERROR_NOT_SAME_THREAD && !failed && original == originalTarget &&
        entry(4) == 14 && permissions() == before;
}
#endif

#if defined(DETOURS_MIPS64) || defined(DETOURS_LOONGARCH64) || (defined(_LINUX) && defined(DETOURS_ARM64))
static bool checkFixedWidthInstructionAlignment(ULONG instruction)
{
    ULONG source[] = {instruction, 0};
    ULONG destination[5] = {};
    auto sourceBytes = reinterpret_cast<PBYTE>(source);
    auto destinationBytes = reinterpret_cast<PBYTE>(destination);
    for (bool badSource : {false, true}) {
        PVOID target = source;
        LONG extra = -1;
        if (DetourCopyInstruction(destinationBytes + !badSource, nullptr, sourceBytes + badSource, &target, &extra) ||
            GetLastError() != ERROR_INVALID_BLOCK || target != DETOUR_INSTRUCTION_TARGET_NONE || extra != 0) {
            return false;
        }
    }
    for (auto word : destination) {
        if (word != 0) return false;
    }
    return true;
}

static bool checkFixedWidthAttachAlignment()
{
    auto entry = reinterpret_cast<PBYTE>(target);
    auto hook = reinterpret_cast<PBYTE>(replacement);
    ULONG before[2];
    memcpy(before, entry, sizeof(before));
    const auto entryPermissions = permissions(entry);
    for (bool badEntry : {false, true}) {
        PVOID alias = entry + badEntry;
        PVOID *failed = nullptr;
        if (!begin()) return false;
        const auto attach = DetourAttach(&alias, hook + !badEntry);
        const auto commit = DetourTransactionCommitEx(&failed);
        if (attach != ERROR_INVALID_BLOCK || commit != attach || failed != &alias || alias != entry + badEntry ||
            memcmp(before, entry, sizeof(before)) != 0 || permissions(entry) != entryPermissions) {
            return false;
        }
    }
    return true;
}
#endif

#if defined(DETOURS_MIPS64) && !defined(DETOURS_TEST_MIPS64_R6)
extern "C" int mipsBranchEntry(int);
extern "C" int mipsLikelyEntry(int);
extern "C" int mipsIndirectEntry(int);
extern "C" int mipsIndirectBarrierEntry(int);
extern "C" int mipsSecondBranchEntry(int);
extern "C" ULONG_PTR mipsInvokeJump(PVOID, int);
extern "C" ULONG_PTR mipsInvokeFpJump(PVOID, int);
extern "C" ULONG_PTR mipsInvokeFpAnyJump(PVOID, ULONG);
extern "C" ULONG_PTR mipsInvokeDspJump(PVOID, ULONG);
extern "C" ULONG_PTR mipsInvokeMsaJump(PVOID, const ULONG_PTR *);
#ifdef DETOURS_MIPS64_OCTEON
extern "C" ULONG_PTR mipsInvokeBitJump(PVOID, ULONG_PTR);
#endif
extern "C" int mipsIndexedFloatEntry(const float *, int);
asm(".text\n"
    ".set push\n"
    ".set noreorder\n"
    ".p2align 2\n"
    ".globl mipsBranchEntry\n"
    ".type mipsBranchEntry, @function\n"
    "mipsBranchEntry:\n"
    "beq $4, $0, 1f\n"
    "addiu $2, $4, 7\n"
    "addiu $2, $2, 11\n"
    "1: jr $31\n"
    "nop\n"
    ".size mipsBranchEntry, .-mipsBranchEntry\n"
    ".globl mipsLikelyEntry\n"
    ".type mipsLikelyEntry, @function\n"
    "mipsLikelyEntry:\n"
    "beql $4, $0, 2f\n"
    "addiu $2, $4, 7\n"
    "addiu $2, $4, 11\n"
    "2: jr $31\n"
    "nop\n"
    ".size mipsLikelyEntry, .-mipsLikelyEntry\n"
    ".globl mipsIndirectEntry\n"
    ".type mipsIndirectEntry, @function\n"
    "mipsIndirectEntry:\n"
    "jr $31\n"
    "addiu $2, $4, 7\n"
    ".size mipsIndirectEntry, .-mipsIndirectEntry\n"
    ".globl mipsIndirectBarrierEntry\n"
    ".type mipsIndirectBarrierEntry, @function\n"
    "mipsIndirectBarrierEntry:\n"
    "jr.hb $31\n"
    "addiu $2, $4, 7\n"
    ".size mipsIndirectBarrierEntry, .-mipsIndirectBarrierEntry\n"
    ".globl mipsSecondBranchEntry\n"
    ".type mipsSecondBranchEntry, @function\n"
    "mipsSecondBranchEntry:\n"
    "3: addiu $4, $4, -1\n"
    "bgtz $4, 3b\n"
    "addiu $2, $4, 8\n"
    "jr $31\n"
    "nop\n"
    ".size mipsSecondBranchEntry, .-mipsSecondBranchEntry\n"
    ".globl mipsInvokeJump\n"
    ".type mipsInvokeJump, @function\n"
    "mipsInvokeJump:\n"
    "move $3, $0\n"
    "jr $4\n"
    "move $4, $31\n"
    ".size mipsInvokeJump, .-mipsInvokeJump\n"
    ".globl mipsInvokeFpJump\n"
    ".type mipsInvokeFpJump, @function\n"
    "mipsInvokeFpJump:\n"
    "mtc1 $5, $f0\n"
    "mtc1 $0, $f2\n"
    "mtc1 $0, $f4\n"
    "lui $8, 0x3f80\n"
    "mtc1 $8, $f6\n"
    "c.eq.s $fcc3, $f0, $f2\n"
    "jr $4\n"
    "move $4, $31\n"
    ".size mipsInvokeFpJump, .-mipsInvokeFpJump\n"
    ".globl mipsInvokeFpAnyJump\n"
    ".type mipsInvokeFpAnyJump, @function\n"
    "mipsInvokeFpAnyJump:\n"
    "ctc1 $5, $25\n"
    "ehb\n"
    "move $2, $0\n"
    "jr $4\n"
    "move $4, $31\n"
    ".size mipsInvokeFpAnyJump, .-mipsInvokeFpAnyJump\n"
    ".globl mipsInvokeDspJump\n"
    ".type mipsInvokeDspJump, @function\n"
    "mipsInvokeDspJump:\n"
    ".word 0x7ca00cf8\n"
    "move $2, $0\n"
    "jr $4\n"
    "move $4, $31\n"
    ".size mipsInvokeDspJump, .-mipsInvokeDspJump\n"
    ".globl mipsInvokeMsaJump\n"
    ".type mipsInvokeMsaJump, @function\n"
    "mipsInvokeMsaJump:\n"
    ".set push\n"
    ".set msa\n"
    "ld.b $w31, 0($5)\n"
    ".set pop\n"
    "move $2, $0\n"
    "jr $4\n"
    "move $4, $31\n"
    ".size mipsInvokeMsaJump, .-mipsInvokeMsaJump\n"
#ifdef DETOURS_MIPS64_OCTEON
    ".globl mipsInvokeBitJump\n"
    ".type mipsInvokeBitJump, @function\n"
    "mipsInvokeBitJump:\n"
    "move $2, $0\n"
    "jr $4\n"
    "move $4, $31\n"
    ".size mipsInvokeBitJump, .-mipsInvokeBitJump\n"
#endif
    ".globl mipsIndexedFloatEntry\n"
    ".type mipsIndexedFloatEntry, @function\n"
    "mipsIndexedFloatEntry:\n"
    "lwxc1 $f0, $5($4)\n"
    "madd.s $f0, $f0, $f0, $f0\n"
    "trunc.w.s $f0, $f0\n"
    "jr $31\n"
    "mfc1 $2, $f0\n"
    ".size mipsIndexedFloatEntry, .-mipsIndexedFloatEntry\n"
    ".set pop\n");

static PVOID mipsBranchOriginal = reinterpret_cast<PVOID>(mipsBranchEntry);
static PVOID mipsIndexedFloatOriginal = reinterpret_cast<PVOID>(mipsIndexedFloatEntry);
static PVOID mipsConditionalLinkOriginal;
static PVOID mipsFpBranchOriginal;

static ULONG_PTR mipsConditionalLinkHook(PVOID, int argument)
{
    return mipsInvokeJump(mipsConditionalLinkOriginal, argument) + 8;
}

static ULONG_PTR mipsFpBranchHook(PVOID, int operand)
{
    return mipsInvokeFpJump(mipsFpBranchOriginal, operand) + 8;
}

using MipsIndexedFloatFunction = int (*)(const float *, int);

static int mipsIndexedFloatHook(const float *values, int offset)
{
    return reinterpret_cast<MipsIndexedFloatFunction>(mipsIndexedFloatOriginal)(values, offset) + 1;
}

static bool checkMipsIndexedFloat()
{
    MipsIndexedFloatFunction volatile invoke = mipsIndexedFloatEntry;
    const auto target = reinterpret_cast<PVOID>(mipsIndexedFloatEntry);
    const auto hook = reinterpret_cast<PVOID>(mipsIndexedFloatHook);
    const float values[] = {2, 3};
    ULONG bytes[2];
    memcpy(bytes, target, sizeof(bytes));
    if (invoke(values, 0) != 6 || invoke(values, sizeof(float)) != 12 || !begin()) return false;
    const auto attach = DetourAttach(&mipsIndexedFloatOriginal, hook);
    if (DetourTransactionCommit() != NO_ERROR || attach != NO_ERROR) return false;
    const bool hooked = invoke(values, 0) == 7 && invoke(values, sizeof(float)) == 13;
    if (!begin()) return false;
    const auto detach = DetourDetach(&mipsIndexedFloatOriginal, hook);
    return DetourTransactionCommit() == NO_ERROR && detach == NO_ERROR && hooked &&
        mipsIndexedFloatOriginal == target && memcmp(bytes, target, sizeof(bytes)) == 0 &&
        invoke(values, 0) == 6 && invoke(values, sizeof(float)) == 12;
}

static int mipsBranchHook(int value)
{
    return reinterpret_cast<Function>(mipsBranchOriginal)(value) + 1;
}

static PVOID mipsMsaOriginal;

static ULONG_PTR mipsMsaBranchHook(ULONG_PTR, const ULONG_PTR *vector)
{
    return mipsInvokeMsaJump(mipsMsaOriginal, vector) + 10;
}

static bool checkMipsBranchPair(Function entryPoint, int expectedNonzero, size_t words = 2,
                                PVOID *usedSlot = nullptr, int expectedZero = 7, int nonzero = 2)
{
    mipsBranchOriginal = reinterpret_cast<PVOID>(entryPoint);
    Function volatile invoke = entryPoint;
    const auto hook = reinterpret_cast<PVOID>(mipsBranchHook);
    ULONG originalCode[3];
    memcpy(originalCode, reinterpret_cast<PVOID>(entryPoint), words * sizeof(ULONG));
    const auto baselineZero = invoke(0);
    const auto baselineNonzero = invoke(nonzero);
    if (baselineZero != expectedZero || baselineNonzero != expectedNonzero || !begin()) {
        std::fprintf(stderr, "MIPS64 branch baseline: got %d/%d, expected %d/%d\n",
                     baselineZero, baselineNonzero, expectedZero, expectedNonzero);
        return false;
    }
    const auto attach = DetourAttach(&mipsBranchOriginal, hook);
    const auto commit = DetourTransactionCommit();
    if (commit != NO_ERROR || attach != NO_ERROR) {
        std::fprintf(stderr, "MIPS64 branch transaction: attach=%ld commit=%ld\n",
                     static_cast<long>(attach), static_cast<long>(commit));
        return false;
    }
    if (usedSlot) *usedSlot = mipsBranchOriginal;
    const bool hooked = invoke(0) == expectedZero + 1 && invoke(nonzero) == expectedNonzero + 1;
    if (!begin()) return false;
    const auto detach = DetourDetach(&mipsBranchOriginal, hook);
    return DetourTransactionCommit() == NO_ERROR && detach == NO_ERROR && hooked &&
        invoke(0) == expectedZero && invoke(nonzero) == expectedNonzero &&
        memcmp(originalCode, reinterpret_cast<PVOID>(entryPoint), words * sizeof(ULONG)) == 0;
}

static constexpr struct {
    ULONG instruction;
    int nonzero;
    bool takenAtZero;
    int fallthrough;
} mipsIntegerBranches[] = {
    {0x10800003, 2, true, 7}, {0x14800003, 2, false, 7}, {0x18800003, 2, true, 7},
    {0x1c800003, 2, false, 7}, {0x04800003, -2, false, 7}, {0x04810003, -2, true, 7},
    {0x50800003, 2, true, 3}, {0x54800003, 2, false, 3}, {0x58800003, 2, true, 3},
    {0x5c800003, 2, false, 3}, {0x04820003, -2, false, 3}, {0x04830003, -2, true, 3},
};

static bool checkMipsIntegerBranches()
{
    const auto &branches = mipsIntegerBranches;
    constexpr size_t stride = 8 * sizeof(ULONG);
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto code = static_cast<PBYTE>(VirtualAlloc(nullptr, pageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!code) return false;
    for (size_t index = 0; index < ARRAYSIZE(branches); ++index) {
        auto output = code + index * stride;
        detour_mips64_emit(output, 0x24020003);
        detour_mips64_emit(output, branches[index].instruction);
        detour_mips64_emit(output, 0x24420004);
        detour_mips64_emit(output, 0x03e00008);
        detour_mips64_emit(output, 0);
        detour_mips64_emit(output, 0x03e00008);
        detour_mips64_emit(output, 0x24420005);
    }
    DWORD previous = 0;
    bool valid = VirtualProtect(code, pageSize, PAGE_EXECUTE_READ, &previous) &&
        FlushInstructionCache(GetCurrentProcess(), code, pageSize);
    for (size_t index = 0; valid && index < ARRAYSIZE(branches); ++index) {
        auto entry = code + index * stride;
        const auto &branch = branches[index];
        valid = checkMipsBranchPair(reinterpret_cast<Function>(entry), branch.takenAtZero ? branch.fallthrough : 12,
                                    3, nullptr, branch.takenAtZero ? 12 : branch.fallthrough, branch.nonzero);
        if (!valid && mipsBranchOriginal != entry) return false;
    }
    return VirtualFree(code, pageSize, MEM_RELEASE) && valid;
}

static bool checkMipsBranchesToDelaySlot()
{
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto code = static_cast<PBYTE>(VirtualAlloc(nullptr, pageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!code) return false;
    constexpr size_t stride = 32;
    constexpr size_t integerBranches = ARRAYSIZE(mipsIntegerBranches);
    constexpr ULONG integerTransfers = 6;
    constexpr ULONG_PTR gap = 0x500000;
    for (size_t index = 0; index < integerBranches; ++index) {
        auto output = code + index * stride;
        detour_mips64_emit(output, 0x24020003);
        detour_mips64_emit(output, mipsIntegerBranches[index].instruction & 0xffff0000);
        detour_mips64_emit(output, 0x24420004);
        detour_mips64_emit(output, 0x03e00008);
        detour_mips64_emit(output, 0);
    }
    auto transfers = code + integerBranches * stride;
    for (ULONG variant = 0; variant < integerTransfers; ++variant) {
        auto output = transfers + variant * stride;
        const auto slot = reinterpret_cast<ULONG_PTR>(output + sizeof(ULONG));
        const ULONG instruction = variant < 2 ? ((2 + variant) << 26) | ((slot >> 2) & 0x03ffffff)
                                             : 0x04a00000 | ((14 + variant) << 16);
        detour_mips64_emit(output, instruction);
        detour_mips64_emit(output, 0x64630001);
        detour_mips64_emit(output, 0x00800008);
        detour_mips64_emit(output, variant == 0 ? 0x0003102d : 0x03e3102d);
    }
    for (ULONG variant = 0; variant < 4; ++variant) {
        auto output = transfers + (integerTransfers + variant) * stride;
        detour_mips64_emit(output, 0x450c0000 | (variant << 16));
        detour_mips64_emit(output, 0x46062100);
        detour_mips64_emit(output, 0x00800008);
        detour_mips64_emit(output, 0x44022000);
    }
    DWORD previous = 0;
    bool valid = VirtualProtect(code, pageSize, PAGE_EXECUTE_READ, &previous) &&
        FlushInstructionCache(GetCurrentProcess(), code, pageSize);
    for (size_t index = 0; valid && index < 2 * integerBranches; ++index) {
        const auto variant = index % integerBranches;
        auto entry = code + variant * stride;
        const auto &branch = mipsIntegerBranches[variant];
        const bool far = index >= integerBranches;
        const auto source = reinterpret_cast<ULONG_PTR>(entry);
        const auto previousLow = far ? DetourSetSystemRegionLowerBound(reinterpret_cast<PVOID>(source - gap)) : nullptr;
        const auto previousHigh = far ? DetourSetSystemRegionUpperBound(reinterpret_cast<PVOID>(source + gap)) : nullptr;
        PVOID usedSlot = nullptr;
        valid = checkMipsBranchPair(reinterpret_cast<Function>(entry), branch.takenAtZero ? branch.fallthrough : 11,
                                    3, &usedSlot, branch.takenAtZero ? 11 : branch.fallthrough, branch.nonzero);
        if (far) {
            DetourSetSystemRegionLowerBound(previousLow);
            DetourSetSystemRegionUpperBound(previousHigh);
            const auto relocated = reinterpret_cast<ULONG_PTR>(usedSlot);
            const auto distance = source > relocated ? source - relocated : relocated - source;
            valid = valid && distance >= gap;
        }
        if (!valid && usedSlot && mipsBranchOriginal != entry) return false;
    }
    constexpr ULONG variants = integerTransfers + 4;
    for (ULONG index = 0; valid && index < 2 * variants; ++index) {
        const auto variant = index % variants;
        const bool far = index >= variants;
        auto entry = transfers + variant * stride;
        ULONG original[2];
        memcpy(original, entry, sizeof(original));
        const auto link = variant == 0 ? 0 : reinterpret_cast<ULONG_PTR>(entry + sizeof(original));
        const auto matches = [entry, variant, link](ULONG_PTR hookDelta) {
            if (variant >= integerTransfers) {
                for (int operand : {0, 0x3f800000}) {
                    const bool taken = (operand == 0) == ((variant & 1) != 0);
                    const ULONG_PTR expected = taken ? 0x40000000 : variant < integerTransfers + 2 ? 0x3f800000 : 0;
                    if (mipsInvokeFpJump(entry, operand) != expected + hookDelta) return false;
                }
                return true;
            }
            for (int argument : {-1, 0}) {
                const bool taken = variant < 2 || ((variant & 1) ? argument >= 0 : argument < 0);
                const auto count = taken ? 2 : variant < 4 ? 1 : 0;
                if (mipsInvokeJump(entry, argument) != link + count + hookDelta) return false;
            }
            return true;
        };
        valid = matches(0) && begin();
        if (!valid) break;
        const bool floatingPoint = variant >= integerTransfers;
        auto &alias = floatingPoint ? mipsFpBranchOriginal : mipsConditionalLinkOriginal;
        alias = entry;
        const auto hook = reinterpret_cast<PVOID>(floatingPoint ? mipsFpBranchHook : mipsConditionalLinkHook);
        const auto source = reinterpret_cast<ULONG_PTR>(entry);
        const auto previousLow = far ? DetourSetSystemRegionLowerBound(reinterpret_cast<PVOID>(source - gap)) : nullptr;
        const auto previousHigh = far ? DetourSetSystemRegionUpperBound(reinterpret_cast<PVOID>(source + gap)) : nullptr;
        const auto attach = DetourAttach(&alias, hook);
        if (far) {
            DetourSetSystemRegionLowerBound(previousLow);
            DetourSetSystemRegionUpperBound(previousHigh);
        }
        valid = DetourTransactionCommit() == NO_ERROR && attach == NO_ERROR;
        if (!valid) break;
        const auto relocated = reinterpret_cast<ULONG_PTR>(alias);
        const auto distance = source > relocated ? source - relocated : relocated - source;
        const bool intercepted = matches(8);
        if (!begin()) return false;
        const auto detach = DetourDetach(&alias, hook);
        if (DetourTransactionCommit() != NO_ERROR || detach != NO_ERROR) return false;
        valid = intercepted && (!far || distance >= gap) && alias == entry && matches(0) &&
            memcmp(original, entry, sizeof(original)) == 0;
    }
    return VirtualFree(code, pageSize, MEM_RELEASE) && valid;
}

extern "C" ULONG_PTR mipsInvokeLoadSlotFault(PVOID, ULONG_PTR, PVOID, ULONG_PTR, ULONG_PTR expectedLink = 0);

asm(".text\n"
    ".set push\n"
    ".set noreorder\n"
    ".globl mipsInvokeLoadSlotFault\n"
    ".type mipsInvokeLoadSlotFault,@function\n"
    "mipsInvokeLoadSlotFault:\n"
    "move $10,$8\n"
    "beq $7,$zero,3f\n"
    "addiu $8,$zero,2\n"
    "beq $7,$8,1f\n"
    "addiu $8,$zero,3\n"
    "beq $7,$8,2f\n"
    "addiu $8,$zero,4\n"
    "beq $7,$8,4f\n"
    "nop\n"
    "mtc1 $5,$f0\n"
    "mtc1 $zero,$f2\n"
    "c.eq.s $fcc3,$f0,$f2\n"
    "b 3f\n"
    "nop\n"
    "1:\n"
    "ctc1 $5,$25\n"
    "b 3f\n"
    "ehb\n"
    "2:\n"
    ".word 0x7ca00cf8\n"
    "3:\n"
    "move $25,$4\n"
    "move $4,$5\n"
    "move $5,$6\n"
    "addiu $2,$zero,7\n"
    "jr $25\n"
    "move $6,$31\n"
    "4:\n"
    ".set push\n"
    ".set msa\n"
    "fill.d $w31,$5\n"
    ".set pop\n"
    "b 3b\n"
    "nop\n"
    ".size mipsInvokeLoadSlotFault,.-mipsInvokeLoadSlotFault\n"
    ".set pop\n");

static bool checkMipsLoadSlotFaults()
{
    constexpr ULONG_PTR gap = 0x500000;
    constexpr ULONG load = 0x8ca20000;
    constexpr ULONG dataWord = 0x12345678;
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto code = static_cast<PBYTE>(VirtualAlloc(nullptr, 2 * pageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!code) return false;
    auto data = code + pageSize;
    memcpy(data, &dataWord, sizeof(dataWord));
    static const void *faultAddress;
    static ULONG_PTR faultPc;
    static ULONG_PTR faultLink;
    static size_t faultPageSize;
    static volatile sig_atomic_t faultSeen;
    const auto faults = [&](PVOID entry, ULONG_PTR argument, ULONG_PTR pc, bool shouldFault, ULONG_PTR link,
                            bool taken, ULONG_PTR inputMode) {
        const auto child = fork();
        if (child < 0) return false;
        if (!child) {
            faultAddress = data;
            faultPc = pc;
            faultLink = link;
            faultPageSize = pageSize;
            faultSeen = 0;
            struct sigaction action {};
            action.sa_flags = SA_SIGINFO;
            action.sa_sigaction = +[](int, siginfo_t *info, void *context) {
                const auto &state = static_cast<const ucontext_t *>(context)->uc_mcontext;
                if (faultSeen || info->si_code != SEGV_ACCERR || info->si_addr != faultAddress || state.pc != faultPc ||
                    (faultLink && state.gregs[31] != faultLink)) _exit(1);
                faultSeen = 1;
                if (mprotect(const_cast<void *>(faultAddress), faultPageSize, PROT_READ)) _exit(2);
            };
            if (sigemptyset(&action.sa_mask) || sigaction(SIGSEGV, &action, nullptr)) _exit(2);
            const auto value = mipsInvokeLoadSlotFault(entry, argument, data, inputMode);
            _exit(value == (taken ? dataWord : 7) && faultSeen == shouldFault ? 0 : 3);
        }
        int status = 0;
        return waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    };
    const auto source = reinterpret_cast<ULONG_PTR>(code);
    const auto previousLow = DetourSetSystemRegionLowerBound(reinterpret_cast<PVOID>(source - gap));
    const auto previousHigh = DetourSetSystemRegionUpperBound(reinterpret_cast<PVOID>(source + gap));
    DWORD previous = 0;
    bool valid = VirtualProtect(data, pageSize, PAGE_NOACCESS, &previous);
    constexpr size_t integerCount = ARRAYSIZE(mipsIntegerBranches);
    constexpr size_t conditionalCount = integerCount + 4;
    constexpr size_t jumpStart = conditionalCount + 4;
    const auto targetBits = static_cast<ULONG>(((source + 16) >> 2) & 0x03ffffff);
    const struct { ULONG instruction; bool links; bool indirect; } jumps[] = {
        {0x08000000 | targetBits, false, false}, {0x0c000000 | targetBits, true, false},
        {0x00800008, false, true}, {0x00800408, false, true},
        {0x0080f809, true, true}, {0x0080fc09, true, true},
    };
    constexpr size_t extendedStart = jumpStart + ARRAYSIZE(jumps);
    constexpr struct { ULONG instruction; ULONG_PTR inputMode; ULONG_PTR other; bool takenAtZero; } extended[] = {
        {0x45280003, 2, 0x0c, true}, {0x45290003, 2, 0x0c, false},
        {0x45500003, 2, 0xf0, true}, {0x45510003, 2, 0xf0, false},
        {0x041c0003, 3, 32, false}, {0x041d0003, 3, 64, false},
        {0x457f0003, 4, ~ULONG_PTR{0}, true}, {0x45ff0003, 4, ~ULONG_PTR{0}, false},
        {0x471f0003, 4, ~ULONG_PTR{0}, true}, {0x479f0003, 4, ~ULONG_PTR{0}, false},
        {0x473f0003, 4, ~ULONG_PTR{0}, true}, {0x47bf0003, 4, ~ULONG_PTR{0}, false},
        {0x475f0003, 4, ~ULONG_PTR{0}, true}, {0x47df0003, 4, ~ULONG_PTR{0}, false},
        {0x477f0003, 4, ~ULONG_PTR{0}, true}, {0x47ff0003, 4, ~ULONG_PTR{0}, false},
    };
    ULONG fpFeatures;
    asm volatile("cfc1 %0, $0" : "=r"(fpFeatures));
    const bool runMips3d = (fpFeatures & (1u << 19)) != 0;
    const bool runDsp = std::getenv("DETOURS_TEST_MIPS_DSP") != nullptr;
    constexpr unsigned long mipsHwcapMsa = 1UL << 1;
    const bool runMsa = (getauxval(AT_HWCAP) & mipsHwcapMsa) || std::getenv("DETOURS_TEST_MIPS_MSA") != nullptr;
    constexpr size_t ownSlotStart = extendedStart + ARRAYSIZE(extended);
    size_t verifiedExtended[5] {};
    size_t verifiedConditionalOwnSlot = 0;
    size_t verifiedDirectOwnSlot = 0;
    size_t verifiedIndirectOwnSlot = 0;
    for (size_t fixture = 0; fixture < 2 * ownSlotStart; ++fixture) {
        const bool ownSlot = fixture >= ownSlotStart;
        const auto index = fixture % ownSlotStart;
        const auto extra = index >= extendedStart ? &extended[index - extendedStart] : nullptr;
        if (extra && !(extra->inputMode == 2 ? runMips3d : extra->inputMode == 3 ? runDsp : runMsa)) continue;
        if (!valid || !VirtualProtect(code, pageSize, PAGE_READWRITE, &previous)) {
            valid = false;
            break;
        }
        const bool cop1 = index >= conditionalCount && index < jumpStart;
        const auto fpSelector = cop1 ? static_cast<ULONG>(index - conditionalCount) : 0;
        const auto jump = index >= jumpStart && !extra ? &jumps[index - jumpStart] : nullptr;
        const bool indirectOwnSlot = ownSlot && jump && jump->indirect;
        if (__mips_isa_rev < 2 && indirectOwnSlot && !jump->links) continue;
        const bool links = jump ? jump->links : index >= integerCount && index < conditionalCount;
        const auto selector = !jump && links ? index - integerCount : 0;
        const auto branch = extra ? extra->instruction :
            jump ? jump->instruction : cop1 ? 0x450c0003u | (fpSelector << 16) :
            links ? 0x04900003u | (static_cast<ULONG>(selector) << 16) : mipsIntegerBranches[index].instruction;
        const auto instruction = !ownSlot || indirectOwnSlot ? branch : jump ? (branch & 0xfc000000) |
            static_cast<ULONG>(((source + sizeof(ULONG)) >> 2) & 0x03ffffff) : branch & 0xffff0000;
        const bool likely = !jump && !extra && (cop1 ? fpSelector >= 2 : links ? selector >= 2 : mipsIntegerBranches[index].fallthrough == 3);
        const bool takenAtZero = extra ? extra->takenAtZero : !jump && (cop1 ? (fpSelector & 1) != 0 :
            links ? (selector & 1) != 0 : mipsIntegerBranches[index].takenAtZero);
        const auto first = jump && jump->indirect ? source + (indirectOwnSlot ? sizeof(ULONG) : 16) : 0;
        const auto other = extra ? extra->other : jump ? (jump->indirect ? source + 8 : 0) : cop1 ? 0x3f800000 :
            static_cast<ULONG_PTR>(links ? -1 : mipsIntegerBranches[index].nonzero);
        const auto link = links ? source + 8 : 0;
        const auto inputMode = extra ? extra->inputMode : static_cast<ULONG_PTR>(cop1);
        const ULONG body[] = {instruction, load, 0x00c00008, ownSlot ? 0u : 0x34020007u, 0x00c00008, 0};
        const auto faultsForInputs = [&](PVOID entry, ULONG_PTR pc) {
            return faults(entry, first, pc, !likely || takenAtZero, link,
                          jump || takenAtZero || (ownSlot && !likely), inputMode) &&
                ((jump && (!jump->indirect || indirectOwnSlot)) || faults(entry, other, pc, !likely || !takenAtZero, link,
                                                     !jump && (!takenAtZero || (ownSlot && !likely)), inputMode));
        };
        memcpy(code, body, sizeof(body));
        valid = VirtualProtect(code, pageSize, PAGE_EXECUTE_READ, &previous) &&
            FlushInstructionCache(GetCurrentProcess(), code, pageSize) && faultsForInputs(code, source) && begin();
        if (!valid) break;
        PVOID alias = code;
        const auto hook = reinterpret_cast<PVOID>(mipsBranchHook);
        const auto attached = DetourAttach(&alias, hook);
        valid = DetourTransactionCommit() == NO_ERROR && attached == NO_ERROR;
        if (!valid) break;
        const auto relocated = reinterpret_cast<ULONG_PTR>(alias);
        const auto distance = source > relocated ? source - relocated : relocated - source;
        ULONG generated[DETOUR_MIPS64_TRAMPOLINE_CODE_BYTES / sizeof(ULONG)];
        memcpy(generated, alias, sizeof(generated));
        ULONG_PTR branchPc = 0;
        bool localBarrier = false;
        const auto localBarrierRegister = (instruction >> (links ? 11 : 21)) & 31;
        for (size_t index = 1; index < ARRAYSIZE(generated); ++index) {
            if (index + 1 < ARRAYSIZE(generated) && generated[index] == (0x00000409 | (localBarrierRegister << 21)) &&
                generated[index + 1] != load) localBarrier = true;
            if (generated[index] == load && (!indirectOwnSlot || generated[index - 1] == 0x10000000)) {
                branchPc = relocated + (index - 1) * sizeof(ULONG);
                break;
            }
        }
        const bool barrier = !(jump && (instruction & 0x400) && jump->indirect) ||
            (indirectOwnSlot ? localBarrier :
                branchPc && (detour_mips64_read(reinterpret_cast<PBYTE>(branchPc)) & 0x400));
        valid = distance >= gap && branchPc && barrier && faultsForInputs(alias, branchPc);
        if (!begin()) return false;
        const auto detached = DetourDetach(&alias, hook);
        if (DetourTransactionCommit() != NO_ERROR || detached != NO_ERROR) return false;
        valid = valid && alias == code && !memcmp(code, body, sizeof(body));
        if (valid && extra) ++verifiedExtended[extra->inputMode];
        if (valid && ownSlot && jump && !jump->indirect) ++verifiedDirectOwnSlot;
        if (valid && indirectOwnSlot) ++verifiedIndirectOwnSlot;
        if (valid && ownSlot && !extra && !jump) ++verifiedConditionalOwnSlot;
        if (!valid) std::fprintf(stderr, "MIPS64 branch %08x load slot fault mismatch\n", instruction);
    }
    if (valid) {
        std::fprintf(stderr, "MIPS64 extended far fault layouts (including own-slot targets): MIPS-3D=%zu DSP=%zu MSA=%zu\n",
                     verifiedExtended[2], verifiedExtended[3], verifiedExtended[4]);
        valid = verifiedExtended[2] == (runMips3d ? 8u : 0u) && verifiedExtended[3] == (runDsp ? 4u : 0u) &&
            verifiedExtended[4] == (runMsa ? 20u : 0u) && verifiedConditionalOwnSlot == jumpStart &&
            verifiedDirectOwnSlot == 2 && verifiedIndirectOwnSlot == (__mips_isa_rev >= 2 ? 4u : 2u);
    }
    DetourSetSystemRegionLowerBound(previousLow);
    DetourSetSystemRegionUpperBound(previousHigh);
    return VirtualFree(code, 2 * pageSize, MEM_RELEASE) && valid;
}

static bool checkMipsJumps()
{
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto code = static_cast<PBYTE>(VirtualAlloc(nullptr, pageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!code) return false;
    auto target = code + 16;
    detour_mips64_jump(code, target);
    auto slot = code + sizeof(ULONG);
    detour_mips64_emit(slot, 0x24820007);
    detour_mips64_emit(target, 0x03e00008);
    detour_mips64_emit(target, 0);
    auto indirect = code + 32;
    detour_mips64_emit(indirect, 0x03e00008);
    detour_mips64_emit(indirect, 0x24820007);
    detour_mips64_emit(indirect, 0x03e00408);
    detour_mips64_emit(indirect, 0x24820007);
    DWORD previous = 0;
    mipsBranchOriginal = code;
    bool valid = VirtualProtect(code, pageSize, PAGE_EXECUTE_READ, &previous) &&
        FlushInstructionCache(GetCurrentProcess(), code, pageSize) &&
        checkMipsBranchPair(reinterpret_cast<Function>(code), 9);
    if (mipsBranchOriginal != code) return false;
    constexpr ULONG_PTR gap = 0x500000;
    const auto address = reinterpret_cast<ULONG_PTR>(code);
    const auto previousLow = DetourSetSystemRegionLowerBound(reinterpret_cast<PVOID>(address - gap));
    const auto previousHigh = DetourSetSystemRegionUpperBound(reinterpret_cast<PVOID>(address + pageSize + gap));
    bool detached = true;
    for (auto entry : {code, code + 32, code + 40}) {
        if (!valid) break;
        PVOID usedSlot = nullptr;
        valid = checkMipsBranchPair(reinterpret_cast<Function>(entry), 9, 2, &usedSlot);
        detached = mipsBranchOriginal == entry;
        const auto entryAddress = reinterpret_cast<ULONG_PTR>(entry);
        const auto slotAddress = reinterpret_cast<ULONG_PTR>(usedSlot);
        const auto distance = slotAddress >= entryAddress ? slotAddress - entryAddress : entryAddress - slotAddress;
        valid = valid && detached && usedSlot && distance >= gap;
    }
    DetourSetSystemRegionLowerBound(previousLow);
    DetourSetSystemRegionUpperBound(previousHigh);
    if (!detached) return false;
    return VirtualFree(code, pageSize, MEM_RELEASE) && valid;
}

#ifndef DETOURS_MIPS64_OCTEON
static bool checkMipsMsaImmediate()
{
    constexpr ULONG laneReads[] = {0x788f1099, 0x78a71099, 0x78b31099, 0x78b91099};
    constexpr int immediates[] = {-128, -512, 511, -1};
    constexpr unsigned long mipsHwcapMsa = 1UL << 1;
    const bool execute = (getauxval(AT_HWCAP) & mipsHwcapMsa) || std::getenv("DETOURS_TEST_MIPS_MSA");
    for (size_t width = 0; width < ARRAYSIZE(laneReads); ++width) {
        ULONG instruction = 0x7b000087u | (static_cast<ULONG>(width) << 21) |
            ((static_cast<ULONG>(immediates[width]) & 0x3ffu) << 11);
        ULONG copied = 0;
        if (DetourCopyInstruction(&copied, nullptr, &instruction, nullptr, nullptr) != &instruction + 1 ||
            copied != instruction) return false;
        if (!execute) continue;
        const ULONG entries[][5] = {
            {instruction, 0, laneReads[width], 0x03e00008, 0x7b000087},
            {0x10000001, instruction, laneReads[width], 0x03e00008, 0x7b000087},
        };
        const auto pageSize = static_cast<size_t>(getpagesize());
        auto code = static_cast<PBYTE>(VirtualAlloc(nullptr, pageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        if (!code) return false;
        memcpy(code, entries, sizeof(entries));
        DWORD previous = 0;
        bool valid = VirtualProtect(code, pageSize, PAGE_EXECUTE_READ, &previous) &&
            FlushInstructionCache(GetCurrentProcess(), code, sizeof(entries));
        for (size_t index = 0; valid && index < ARRAYSIZE(entries); ++index) {
            auto entry = code + index * sizeof(entries[0]);
            valid = checkMipsBranchPair(reinterpret_cast<Function>(entry), immediates[width], 2,
                                        nullptr, immediates[width]);
            if (mipsBranchOriginal != entry) return false;
        }
        if (!VirtualFree(code, pageSize, MEM_RELEASE) || !valid) return false;
    }
    return true;
}
#endif

static bool checkMipsSynci()
{
#if __mips_isa_rev >= 2
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto code = static_cast<PBYTE>(VirtualAlloc(nullptr, pageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!code) return false;
    constexpr ULONG synci = 0x07bf0000;
    const ULONG entries[][6] = {
        {synci, 0x24820007, 0x0000000f, 0x03e00408, 0, 0},
        {0x10000002, synci, 0, 0x0000000f, 0x03e00408, 0x24820007},
    };
    memcpy(code, entries, sizeof(entries));
    DWORD previous = 0;
    bool valid = VirtualProtect(code, pageSize, PAGE_EXECUTE_READ, &previous) &&
        FlushInstructionCache(GetCurrentProcess(), code, sizeof(entries));
    for (size_t index = 0; valid && index < ARRAYSIZE(entries); ++index) {
        auto entry = code + index * sizeof(entries[0]);
        auto source = entry + index * sizeof(ULONG);
        mipsBranchOriginal = entry;
        ULONG copied = 0;
        PVOID target = DETOUR_INSTRUCTION_TARGET_DYNAMIC;
        valid = DetourCopyInstruction(&copied, nullptr, source, &target, nullptr) == source + sizeof(ULONG) &&
            target == DETOUR_INSTRUCTION_TARGET_NONE && copied == synci &&
            checkMipsBranchPair(reinterpret_cast<Function>(entry), 9);
        if (mipsBranchOriginal != entry) return false;
    }
    return VirtualFree(code, pageSize, MEM_RELEASE) && valid;
#else
    return true;
#endif
}

static bool checkMipsJalxTransaction()
{
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto code = static_cast<PBYTE>(VirtualAlloc(nullptr, pageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!code) return false;
    const auto address = reinterpret_cast<ULONG_PTR>(code);
    constexpr unsigned targetOffset = 2048;
    const ULONG jump = 0x74000000 | (((address + targetOffset) >> 2) & 0x03ffffff);
    const ULONG self = 0x74000000 | (((address + 32) >> 2) & 0x03ffffff);
    const struct { ULONG words[4]; bool accept; } entries[] = {
        {{jump,0},true}, {{0,jump,0x03e02025},true}, {{0,self,0},false}, {{jump,0x8fbf0000},false},
        {{jump,0x64840001},true}, {{jump,0x03e42026},true}, {{jump,0x67fd0004},false}, {{jump,0x63e40001},true},
        {{jump,0x8fe2fff8},false}, {{jump,0xaffefffc},false}, {{jump,0xdf22fffc},false}, {{0,jump,0x83e2fff4},false},
        {{0,jump,0x6be40001},false}, {{0,jump,0x6fe40001},true}, {{0,jump,0xb3ff0003},false}, {{0,jump,0xb7ff0003},true},
        {{jump,0x6cbf0001},false}, {{jump,0x883f0001},false},
        {{jump,0xc7fffffc},false}, {{jump,0xc7ff0000},true}, {{jump,0xf7fffff8},false}, {{jump,0xf7ff0000},true},
        {{jump,0x00823001},false}, {{jump,0x00803041},false},
        {{jump,0x46011106},false}, {{jump,0x46221111},false},
        {{jump,0x7c85f840},false}, {{jump,0x7c85f841},false}, {{jump,0x7c85f842},false},
        {{jump,0x7c850044},false}, {{jump,0x7c850046},false}, {{jump,0x7c850047},false},
        {{jump,0x3c850001},false}, {{jump,0x7c8518a0},false}, {{jump,0x7c0518e4},false},
        {{jump,0x70851820},false}, {{jump,0x70831865},false},
        {{jump,0x00850818},false}, {{jump,0x0085009e},false},
        {{jump,0x70850800},false}, {{jump,0x70850045},false},
        {{jump,0x00202010},false}, {{jump,0x00800813},false},
        {{jump,0x443f2000},false}, {{jump,0x44852001},false}, {{jump,0x44452000},false},
        {{jump,0x445fc800},false}, {{jump,0x44c5c801},false}, {{jump,0x44c5f800},true}, {{jump,0x44c5d800},false},
        {{jump,0x46c41103},false}, {{jump,0x46041118},false}, {{jump,0x4624111a},false},
        {{jump,0x4604112c},false}, {{jump,0x4624112f},false}, {{jump,0x4ca4111f},false},
        {{jump,0x46041104},false}, {{jump,0x46c01104},false},
        {{jump,0x46011105},false}, {{jump,0x46211107},false}, {{jump,0x46c11105},false}, {{jump,0x46801107},false},
        {{jump,0x46041072},true}, {{jump,0x462410b2},false}, {{jump,0x46c41132},false}, {{jump,0x46841032},false},
        {{jump,0x460410f2},false}, {{jump,0x46c41172},false}, {{jump,0x46841072},false},
        {{jump,0xe0a40000},false}, {{0xc0a60000,jump,0xf0a40000},false}, {{0xd0a60000,jump,0xf0a40008},false},
        {{0xc0a50000,jump,0xe0a40000},false}, {{0xc0a60000,jump,0xe0bf0000},false}, {{0xc0a60000,jump,0xe0c40000},false}};
    constexpr auto stride = sizeof(entries[0].words);
    static_assert(sizeof(entries[0].words) * ARRAYSIZE(entries) <= targetOffset,"JALX target overlaps fixtures");
    for (size_t index = 0; index < ARRAYSIZE(entries); ++index) memcpy(code + index * stride, entries[index].words, stride);
    DWORD previous = 0;
    bool valid = VirtualProtect(code, pageSize, PAGE_EXECUTE_READ, &previous) &&
        FlushInstructionCache(GetCurrentProcess(), code, ARRAYSIZE(entries) * stride);
    for (size_t index = 0; valid && index < ARRAYSIZE(entries); ++index) {
        auto entry = code + index * stride;
        auto branch = entry + ((entries[index].words[0] >> 26) == 29 ? 0 : 4);
        PVOID called = nullptr;
        ULONG copy = 0xdeadbeef;
        valid = DetourCopyInstruction(nullptr, nullptr, branch, &called, nullptr) == branch + 4 &&
            called == code + (index == 2 ? 33 : targetOffset + 1) &&
            !DetourCopyInstruction(&copy, nullptr, branch, nullptr, nullptr) &&
            GetLastError() == ERROR_INVALID_BLOCK && copy == 0xdeadbeef;
        if (!valid || !begin()) return false;
        PVOID alias = entry;
        auto hook = reinterpret_cast<PVOID>(target);
        const auto attach = DetourAttach(&alias, hook);
        const auto commit = DetourTransactionCommit();
        if (entries[index].accept) {
            if (attach != NO_ERROR || commit != NO_ERROR || alias == entry) return false;
            Function volatile invoke = reinterpret_cast<Function>(entry);
            valid = invoke(17) == target(17);
            if (!begin() || DetourDetach(&alias, hook) != NO_ERROR || DetourTransactionCommit() != NO_ERROR) return false;
        } else {
            valid = attach == ERROR_INVALID_BLOCK && commit == attach;
        }
        valid = valid && alias == entry && !memcmp(entry, entries[index].words, stride);
    }
    return VirtualFree(code, pageSize, MEM_RELEASE) && valid;
}

static bool checkMipsRejectedBranches()
{
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto code = static_cast<PBYTE>(VirtualAlloc(nullptr, pageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!code) return false;
    const ULONG entries[][4] = {
#ifndef DETOURS_MIPS64_OCTEON
        {0xc8000000, 0, 0, 0},
        {0x7b800087, 0, 0, 0}, {0x10000001, 0x7b000086, 0, 0},
#endif
        {0x00802009, 0, 0, 0}, {0x07f10002, 0, 0, 0},
        {0x00810008, 0, 0, 0}, {0, 0x00800808, 0, 0}, {0x00800048, 0, 0, 0},
        {0x0081fc09, 0, 0, 0}, {0, 0x00800049, 0, 0},
        {0x18810002, 0, 0, 0}, {0, 0x1c9f0002, 0, 0},
        {0x58810002, 0, 0, 0}, {0, 0x5c9f0002, 0, 0},
        {0x7000003f, 0, 0, 0},
        {0x04180003, 0, 0, 0}, {0, 0x04180003, 0, 0},
        {0x41000003, 0, 0, 0}, {0x41010003, 0, 0, 0}, {0x41020003, 0, 0, 0}, {0x41030003, 0, 0, 0},
#ifndef DETOURS_MIPS64_R2_COP2
        {0x49000003, 0, 0, 0}, {0x49010003, 0, 0, 0}, {0x49020003, 0, 0, 0}, {0x49030003, 0, 0, 0},
#endif
        {0x4d000003, 0, 0, 0}, {0x4d010003, 0, 0, 0}, {0x4d020003, 0, 0, 0}, {0x4d030003, 0, 0, 0},
    };
    constexpr ULONG exceptionInstructions[] = {
        0x0000000c, 0x0000000d, 0x7159e27f,
        0x00850030, 0x00850031, 0x00850032, 0x00850033, 0x00850034, 0x00850036,
        0x04880001, 0x04890001, 0x048a0001, 0x048b0001, 0x048c0001, 0x048e0001,
        0x42000018, 0x4200001f,
    };
    constexpr struct {
        ULONG words[4];
        size_t exceptionIndex;
    } layouts[] = {
        {{0, 0, 0, 0}, 0}, {{0x24840001, 0, 0, 0}, 1},
        {{0x10800002, 0, 0, 0}, 1}, {{0x24840001, 0x10800002, 0, 0}, 2},
    };
    constexpr size_t count = ARRAYSIZE(entries) + ARRAYSIZE(exceptionInstructions) * ARRAYSIZE(layouts);
    ULONG fixtures[count][4];
    memcpy(fixtures, entries, sizeof(entries));
    size_t next = ARRAYSIZE(entries);
    for (const auto instruction : exceptionInstructions) {
        for (const auto &layout : layouts) {
            memcpy(fixtures[next], layout.words, sizeof(layout.words));
            fixtures[next++][layout.exceptionIndex] = instruction;
        }
    }
    memcpy(code, fixtures, sizeof(fixtures));
    DWORD previous = 0;
    bool valid = VirtualProtect(code, pageSize, PAGE_EXECUTE_READ, &previous);
    for (size_t index = 0; valid && index < count; ++index) {
        auto entry = code + index * sizeof(fixtures[0]);
        PVOID alias = entry;
        PVOID *failed = nullptr;
        valid = begin();
        if (!valid) break;
        rejectNextExecutableMapping = true;
        const auto attach = DetourAttach(&alias, reinterpret_cast<PVOID>(mipsBranchHook));
        const auto commit = DetourTransactionCommitEx(&failed);
        const bool allocationNotAttempted = rejectNextExecutableMapping.exchange(false);
        if (commit == NO_ERROR) return false;
        valid = allocationNotAttempted && attach == ERROR_INVALID_BLOCK && commit == attach &&
            failed == &alias && alias == entry && permissions(entry) == "r-xp" &&
            memcmp(fixtures[index], entry, sizeof(fixtures[0])) == 0;
        if (!valid) std::fprintf(stderr, "MIPS64 rejected fixture %zu: %08x %08x %08x\n", index,
                                 fixtures[index][0], fixtures[index][1], fixtures[index][2]);
    }
    return VirtualFree(code, pageSize, MEM_RELEASE) && valid;
}

template <typename Invoke>
static bool checkMipsInstalledTrampoline(PBYTE source, Invoke invoke, ULONG_PTR minimumDistance = 0,
                                         PVOID *originalPointer = nullptr, PVOID hook = reinterpret_cast<PVOID>(mipsBranchHook))
{
    ULONG original[2];
    memcpy(original, source, sizeof(original));
    PVOID localTrampoline = source;
    auto &trampoline = originalPointer ? *originalPointer : localTrampoline;
    trampoline = source;
    if (!begin()) return false;
    const auto attach = DetourAttach(&trampoline, hook);
    if (DetourTransactionCommit() != NO_ERROR || attach != NO_ERROR) return false;
    const auto entryAddress = reinterpret_cast<ULONG_PTR>(source);
    const auto slotAddress = reinterpret_cast<ULONG_PTR>(trampoline);
    const auto distance = slotAddress >= entryAddress ? slotAddress - entryAddress : entryAddress - slotAddress;
    const bool relocated = trampoline != source && memcmp(original, source, sizeof(original)) != 0 &&
        distance >= minimumDistance && invoke(trampoline);
    if (!begin()) return false;
    const auto detach = DetourDetach(&trampoline, hook);
    return DetourTransactionCommit() == NO_ERROR && detach == NO_ERROR && relocated &&
        trampoline == source && memcmp(original, source, sizeof(original)) == 0 && invoke(source);
}

#ifdef DETOURS_MIPS64_R2_COP2
static int cop2Hook(int) { return 42; }

static int observeMipsCop2(PVOID function, const void *branch, bool likely)
{
    const auto child = fork();
    if (!child) {
        static volatile ULONG_PTR expected;
        expected = reinterpret_cast<ULONG_PTR>(branch);
        struct sigaction action{};
        action.sa_flags = SA_SIGINFO;
        action.sa_sigaction = +[](int, siginfo_t *info, void *context) {
            _exit(info->si_code > 0 && static_cast<ucontext_t *>(context)->uc_mcontext.pc == expected ? 77 : 125);
        };
        if (sigemptyset(&action.sa_mask) || sigaction(SIGILL, &action, nullptr)) _exit(125);
        const auto result = reinterpret_cast<Function>(function)(0);
        _exit(result == 24 || result == (likely ? 1 : 8) ? result : 125);
    }
    int status = 0;
    return child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) ? WEXITSTATUS(status) : 125;
}

static bool checkMipsCop2Entries(int (*observations)[32] = nullptr)
{
    const auto diagnostic = std::getenv("DETOURS_TEST_COP2_CC");
    if (diagnostic && strcmp(diagnostic, "55") && strcmp(diagnostic, "aa")) return false;
    const unsigned conditionMask = diagnostic && !strcmp(diagnostic, "55") ? 0x55 : 0xaa;
    constexpr ULONG stride = 8;
    const auto bytes = static_cast<size_t>(getpagesize());
    auto code = static_cast<ULONG *>(VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!code) return false;
    for (unsigned selector = 0; selector < 32; ++selector) {
        const ULONG body[] = {0x49000004u | (selector << 16), 0x24840007, 0x24820001, 0x03e00008, 0,
                              0x24820011, 0x03e00008, 0};
        memcpy(code + selector * stride, body, sizeof(body));
    }
    DWORD previous;
    bool valid = VirtualProtect(code, bytes, PAGE_EXECUTE_READ, &previous) && FlushInstructionCache(GetCurrentProcess(), code, bytes);
    const ULONG_PTR gap = 0x500000;
    const auto address = reinterpret_cast<ULONG_PTR>(code);
    const auto low = DetourSetSystemRegionLowerBound(reinterpret_cast<PVOID>(address - gap));
    const auto high = DetourSetSystemRegionUpperBound(reinterpret_cast<PVOID>(address + bytes + gap));
    for (unsigned selector = 0; valid && selector < 32; ++selector) {
        auto entry = code + selector * stride;
        const ULONG expected[] = {0x49000003u | (selector << 16), 0x24840007, 0x10000003, 0};
        const bool probe = observations || diagnostic || selector < 4;
        const auto baseline = probe ? observeMipsCop2(entry, entry, selector & 2) : 0;
        if (observations) (*observations)[selector] = baseline;
        const bool taken = ((conditionMask >> (selector / 4)) & 1) == (selector & 1);
        if (baseline == 125 || (diagnostic && baseline != (taken ? 24 : selector & 2 ? 1 : 8))) {
            std::fprintf(stderr, "R2 COP2 selector %u: unexpected original result %d\n", selector, baseline);
            valid = false;
            break;
        }
        valid = checkMipsInstalledTrampoline(reinterpret_cast<PBYTE>(entry), [&](PVOID trampoline) {
            if (trampoline == entry) return !probe || observeMipsCop2(entry, entry, selector & 2) == baseline;
            Function volatile call = reinterpret_cast<Function>(entry);
            if (call(0) != 42) return false;
            auto words = static_cast<ULONG *>(trampoline);
            for (unsigned index = 0; index <= DETOUR_MIPS64_LOAD_MAX_BYTES / sizeof(ULONG); ++index) {
                if (memcmp(words + index, expected, sizeof(expected))) continue;
                const auto transfer = words + index + 4;
                return (transfer[0] >> 26 == 2 || (transfer[0] >> 16) == 0x1000) && !transfer[1] &&
                    detour_mips64_static_target(reinterpret_cast<PBYTE>(transfer), transfer[0]) == reinterpret_cast<ULONG_PTR>(entry + 5) &&
                    (!probe || observeMipsCop2(trampoline, words + index, selector & 2) == baseline);
            }
            return false;
        }, gap, nullptr, reinterpret_cast<PVOID>(cop2Hook));
        if (valid && probe) std::fprintf(stderr, "R2 COP2 selector %u original/trampoline/restored: %s\n", selector,
            baseline == 77 ? "SIGILL at branch" : baseline == 24 ? "taken" : "not taken");
    }
    DetourSetSystemRegionLowerBound(low);
    DetourSetSystemRegionUpperBound(high);
    return VirtualFree(code, bytes, MEM_RELEASE) && valid;
}

static int checkMipsCop2Execution()
{
    int observations[32];
    if (std::getenv("DETOURS_TEST_COP2_CC") || !checkMipsCop2Entries(&observations)) return 1;
    unsigned unavailable = 0;
    for (unsigned condition = 0; condition < 8; ++condition) {
        const auto group = observations + 4 * condition;
        if (group[0] == 77 && group[1] == 77 && group[2] == 77 && group[3] == 77) {
            ++unavailable;
            continue;
        }
        if (!((group[0] == 24 && group[1] == 8 && group[2] == 24 && group[3] == 1) ||
              (group[0] == 8 && group[1] == 24 && group[2] == 1 && group[3] == 24))) {
            std::fprintf(stderr, "COP2 CC%u inconsistent F/T/FL/TL: %d/%d/%d/%d\n",
                         condition, group[0], group[1], group[2], group[3]);
            return 1;
        }
    }
    std::fprintf(stderr, "COP2: %u/8 condition codes executed complementary branches\n", 8 - unavailable);
    return unavailable ? 77 : 0;
}
#endif

static bool checkMipsIndirectOwnSlot()
{
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto code = static_cast<PBYTE>(VirtualAlloc(nullptr, pageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!code) return false;
    constexpr ULONG branches[] = {
        0x00800008, 0x00800408, 0x00800009, 0x00800409,
        0x0080f809, 0x0080fc09, 0x00804809, 0x00804c09,
    };
    constexpr size_t stride = 9 * sizeof(ULONG);
    constexpr size_t count = 2 * ARRAYSIZE(branches);
    for (size_t fixture = 0; fixture < count; ++fixture) {
        const auto index = fixture % ARRAYSIZE(branches);
        const bool second = fixture >= ARRAYSIZE(branches);
        const auto link = (branches[index] >> 11) & 31;
        const ULONG body[] = {0x24420004, branches[index], 0x24420001, 0x00851826, 0x0003100b,
                              0x000a1826 | (link << 21), 0x0003100b, 0x00c00008, 0};
        const auto skip = second ? 0u : 1u;
        memcpy(code + fixture * stride, body + skip, sizeof(body) - skip * sizeof(ULONG));
    }
    DWORD previous = 0;
    if (!VirtualProtect(code, pageSize, PAGE_EXECUTE_READ, &previous) ||
        !FlushInstructionCache(GetCurrentProcess(), code, pageSize)) {
        VirtualFree(code, pageSize, MEM_RELEASE);
        return false;
    }
    bool valid = true;
    for (size_t fixture = 0; fixture < count; ++fixture) {
        const auto index = fixture % ARRAYSIZE(branches);
        const bool second = fixture >= ARRAYSIZE(branches);
#if __mips_isa_rev < 2
        if (!(branches[index] & 0xf800) || (branches[index] & 0x400)) continue;
#endif
        auto entry = code + fixture * stride;
        for (const auto gap : {ULONG_PTR{0}, ULONG_PTR{0x500000}}) {
            const auto address = reinterpret_cast<ULONG_PTR>(entry);
            const auto previousLow = gap ? DetourSetSystemRegionLowerBound(reinterpret_cast<PVOID>(address - gap)) : nullptr;
            const auto previousHigh = gap ? DetourSetSystemRegionUpperBound(reinterpret_cast<PVOID>(address + gap)) : nullptr;
            const auto matches = [&](PVOID trampoline) {
                for (const auto word : {1u, 2u}) {
                    auto target = entry + (word + second) * sizeof(ULONG);
                    const auto link = branches[index] & 0xf800 ? address + (2 + second) * sizeof(ULONG) : 0;
                    const auto result = mipsInvokeLoadSlotFault(trampoline, reinterpret_cast<ULONG_PTR>(target), target, 0, link);
                    if (result != (word == 1 ? 9u : 8u) + (second ? 4u : 0u)) {
                        std::fprintf(stderr, "MIPS64 indirect %08x second=%d target word %u far=%d relocated=%d result=%lu\n",
                                     branches[index], second, word, gap != 0, trampoline != entry,
                                     static_cast<unsigned long>(result));
                        return false;
                    }
                }
                return true;
            };
            valid = (matches(entry) && checkMipsInstalledTrampoline(entry, matches, gap)) && valid;
            if (gap) {
                DetourSetSystemRegionLowerBound(previousLow);
                DetourSetSystemRegionUpperBound(previousHigh);
            }
        }
    }
    return VirtualFree(code, pageSize, MEM_RELEASE) && valid;
}

static bool checkMipsLinkAddress()
{
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto code = static_cast<PBYTE>(VirtualAlloc(nullptr, pageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!code) return false;
    auto source = code + 64;
    auto target = code + 128;
    auto output = source;
    const ULONG jal = 0x0c000000 | ((reinterpret_cast<ULONG_PTR>(target) >> 2) & 0x03ffffff);
    detour_mips64_emit(output, jal);
    detour_mips64_emit(output, 0x03e01025);
    output = target;
    detour_mips64_emit(output, 0x00800008);
    detour_mips64_emit(output, 0);
    output = code;
    const bool direct = detour_mips64_copy_branch_pair(output, source, jal);
    auto indirectSource = source + 8;
    output = indirectSource;
    constexpr ULONG jalr = 0x00803009;
    detour_mips64_emit(output, jalr);
    detour_mips64_emit(output, 0x00c01025);
    auto indirectCode = code + 256;
    output = indirectCode;
    const bool indirect = detour_mips64_copy_branch_pair(output, indirectSource, jalr);
    auto barrierSource = source + 16;
    auto barrierCode = code + 160;
    constexpr ULONG jalrBarrier = jalr | 0x400;
    output = barrierSource;
    detour_mips64_emit(output, jalrBarrier);
    detour_mips64_emit(output, 0x00c01025);
    output = barrierCode;
    const bool barrier = detour_mips64_copy_branch_pair(output, barrierSource, jalrBarrier) &&
        detour_mips64_read(output - 4 * sizeof(ULONG)) == (0x00c00000 | 0x409) &&
        detour_mips64_read(output - sizeof(ULONG)) == 0x00c01025;
    DWORD previous = 0;
    PVOID reported = nullptr;
    LONG extra = -1;
    auto delay = source + sizeof(ULONG);
    const bool valid = direct && indirect && barrier && VirtualProtect(code, pageSize, PAGE_EXECUTE_READ, &previous) &&
        FlushInstructionCache(GetCurrentProcess(), code, pageSize) &&
        DetourCopyInstruction(source, nullptr, source, &reported, &extra) == delay &&
        reported == target && extra == 0 && detour_mips64_read(source) == jal &&
        DetourCopyInstruction(delay, nullptr, delay, &reported, &extra) == indirectSource &&
        reported == DETOUR_INSTRUCTION_TARGET_NONE && extra == 0 && detour_mips64_read(delay) == 0x03e01025 &&
        DetourCopyInstruction(indirectSource, nullptr, indirectSource, &reported, &extra) ==
            indirectSource + sizeof(ULONG) && reported == DETOUR_INSTRUCTION_TARGET_DYNAMIC &&
        extra == 0 && detour_mips64_read(indirectSource) == jalr &&
        mipsInvokeJump(code, 0) == reinterpret_cast<ULONG_PTR>(source + 8) &&
        mipsInvokeJump(indirectCode, 0) == reinterpret_cast<ULONG_PTR>(indirectSource + 8) &&
        mipsInvokeJump(barrierCode, 0) == reinterpret_cast<ULONG_PTR>(barrierSource + 8);
    bool installed = valid;
    const auto address = reinterpret_cast<ULONG_PTR>(code);
    for (const auto gap : {ULONG_PTR{0}, ULONG_PTR{0x500000}}) {
        if (!installed) break;
        const auto previousLow = gap ? DetourSetSystemRegionLowerBound(reinterpret_cast<PVOID>(address - gap)) : nullptr;
        const auto previousHigh = gap ? DetourSetSystemRegionUpperBound(reinterpret_cast<PVOID>(address + pageSize + gap)) : nullptr;
        for (auto entry : {source, indirectSource, barrierSource}) {
            const auto expected = reinterpret_cast<ULONG_PTR>(entry + 8);
            installed = checkMipsInstalledTrampoline(entry, [=](PVOID trampoline) {
                return mipsInvokeJump(trampoline, 0) == expected;
            }, gap);
            if (!installed) break;
        }
        if (gap) {
            DetourSetSystemRegionLowerBound(previousLow);
            DetourSetSystemRegionUpperBound(previousHigh);
        }
    }
    return VirtualFree(code, pageSize, MEM_RELEASE) && installed;
}

static constexpr size_t mipsFarBranchDistance = 0x21000;

static PBYTE mipsSameRegionSpan(PBYTE mapping, size_t span)
{
    constexpr size_t regionSize = 1u << 28;
    return (reinterpret_cast<ULONG_PTR>(mapping) ^ reinterpret_cast<ULONG_PTR>(mapping + span - 1)) >= regionSize
        ? mapping + span : mapping;
}

static bool checkMipsConditionalLink()
{
    const auto pageSize = static_cast<size_t>(getpagesize());
    const auto span = mipsFarBranchDistance + pageSize;
    const auto bytes = 2 * span;
    auto mapping = static_cast<PBYTE>(VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!mapping) return false;
    auto code = mipsSameRegionSpan(mapping, span);
    constexpr size_t stride = 128;
    bool valid = true;
    for (ULONG selector = 16; selector <= 19; ++selector) {
        auto source = code + (selector - 16) * stride;
        auto entry = source + 64;
        auto output = source;
        const ULONG instruction = 0x04a00003 | (selector << 16);
        detour_mips64_emit(output, instruction);
        detour_mips64_emit(output, 0x64030001);
        detour_mips64_emit(output, 0x00800008);
        detour_mips64_emit(output, 0x03e3102d);
        detour_mips64_emit(output, 0x64630002);
        detour_mips64_emit(output, 0x00800008);
        detour_mips64_emit(output, 0x03e3102d);
        output = entry;
        valid = detour_mips64_copy_branch_pair(output, source, instruction) && valid;
        const auto nearBytes = output - entry;
        detour_mips64_jump(output, source + 8);
        auto farEntry = source + mipsFarBranchDistance;
        output = farEntry;
        valid = detour_mips64_copy_branch_pair(output, source, instruction) &&
            output - farEntry == nearBytes + 2 * sizeof(ULONG) && valid;
        detour_mips64_jump(output, source + 8);
    }
    DWORD previous = 0;
    valid = valid && VirtualProtect(mapping, bytes, PAGE_EXECUTE_READ, &previous) &&
        FlushInstructionCache(GetCurrentProcess(), mapping, bytes);
    for (ULONG selector = 16; valid && selector <= 19; ++selector) {
        auto source = code + (selector - 16) * stride;
        const auto link = reinterpret_cast<ULONG_PTR>(source + 8);
        for (int argument : {-1, 0}) {
            const bool taken = (selector & 1) ? argument >= 0 : argument < 0;
            const auto expected = link + (taken ? 3 : selector < 18 ? 1 : 0);
            valid = mipsInvokeJump(source, argument) == expected &&
                mipsInvokeJump(source + 64, argument) == expected &&
                mipsInvokeJump(source + mipsFarBranchDistance, argument) == expected && valid;
        }
    }
    return VirtualFree(mapping, bytes, MEM_RELEASE) && valid;
}

static bool checkMipsSingleInstructionCopy()
{
    for (const ULONG opcode : {4u, 5u, 6u, 7u, 20u, 21u, 22u, 23u}) {
        for (ULONG selector = 0; selector < 32; ++selector) {
            const ULONG instruction = (opcode << 26) | (4u << 21) | (selector << 16) | 1u;
            ULONG words[] = {instruction, 0xdeadbeef, 0};
            PVOID reported = nullptr;
            const auto query = DetourCopyInstruction(nullptr, nullptr, words, &reported, nullptr);
            if ((opcode & 2) && selector) {
                if (query || GetLastError() != ERROR_INVALID_BLOCK ||
                    DetourCopyInstruction(words + 1, nullptr, words, nullptr, nullptr) ||
                    GetLastError() != ERROR_INVALID_BLOCK || words[1] != 0xdeadbeef) return false;
            } else if (query != words + 1 || reported != words + 2 ||
                DetourCopyInstruction(words + 1, nullptr, words, &reported, nullptr) != words + 1 ||
                reported != words + 2 || words[1] != instruction - 1) return false;
        }
    }
    for (ULONG source : {0x00800008u, 0x00800408u, 0x00800009u, 0x00800409u, 0x0080f809u, 0x0080fc09u}) {
        ULONG destination = 0xdeadbeef;
        PVOID target = nullptr;
        if (DetourCopyInstruction(nullptr, nullptr, &source, &target, nullptr) != &source + 1 ||
            target != DETOUR_INSTRUCTION_TARGET_DYNAMIC) return false;
        const auto next = DetourCopyInstruction(&destination, nullptr, &source, &target, nullptr);
        if ((source & 0xf800) ? (next || GetLastError() != ERROR_INVALID_BLOCK || destination != 0xdeadbeef) :
            (next != &source + 1 || destination != source)) return false;
    }
    for (ULONG source : {0x00810008u, 0x00800808u, 0x00800048u, 0x0081fc09u, 0x00800049u}) {
        ULONG destination = 0xdeadbeef;
        if (DetourCopyInstruction(nullptr, nullptr, &source, nullptr, nullptr) || GetLastError() != ERROR_INVALID_BLOCK ||
            DetourCopyInstruction(&destination, nullptr, &source, nullptr, nullptr) ||
            GetLastError() != ERROR_INVALID_BLOCK || destination != 0xdeadbeef) return false;
    }
    ULONG code[] = {0x10000001, 0, 0, 0x03e00008, 0, 0x04b10001, 0};
    PVOID target = nullptr;
    LONG extra = -1;
    const bool branch = DetourCopyInstruction(code + 1, nullptr, code, &target, &extra) == code + 1 &&
        target == code + 2 && extra == 0 && code[1] == 0x10000000;
    const bool indirect = DetourCopyInstruction(code + 4, nullptr, code + 3, &target, &extra) == code + 4 &&
        target == DETOUR_INSTRUCTION_TARGET_DYNAMIC && extra == 0 && code[4] == code[3];
    const bool linkQuery = DetourCopyInstruction(nullptr, nullptr, code + 5, &target, &extra) == code + 6 &&
        target == code + 7 && extra == 0;
    const bool linkRejected = !DetourCopyInstruction(code + 6, nullptr, code + 5, &target, &extra) &&
        target == code + 7 && GetLastError() == ERROR_INVALID_BLOCK && code[6] == 0;
    const auto bytes = static_cast<size_t>(0x20000 + getpagesize());
    auto mapping = static_cast<ULONG *>(VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!mapping) return false;
    *mapping = 0x10000000;
    auto boundary = mapping + 0x20000 / sizeof(ULONG);
    const bool acceptsLimit = DetourCopyInstruction(boundary, nullptr, mapping, &target, &extra) == mapping + 1 &&
        target == mapping + 1 && extra == 0 && *boundary == 0x10008000;
    const bool rejectsOverflow = !DetourCopyInstruction(boundary + 1, nullptr, mapping, nullptr, nullptr) &&
        GetLastError() == ERROR_INVALID_BLOCK && boundary[1] == 0;
    boundary[0] = 0x10000000;
    const bool acceptsPositiveLimit =
        DetourCopyInstruction(mapping + 1, nullptr, boundary, &target, &extra) == boundary + 1 &&
        target == boundary + 1 && extra == 0 && mapping[1] == 0x10007fff;
    const bool rejectsPositiveOverflow =
        !DetourCopyInstruction(mapping, nullptr, boundary, &target, &extra) &&
        target == boundary + 1 && extra == 0 && GetLastError() == ERROR_INVALID_BLOCK &&
        mapping[0] == 0x10000000;
    return VirtualFree(mapping, bytes, MEM_RELEASE) && branch && indirect && linkQuery && linkRejected &&
        acceptsLimit && rejectsOverflow && acceptsPositiveLimit && rejectsPositiveOverflow;
}

static void emitMipsFpBranch(PBYTE output, ULONG instruction)
{
    detour_mips64_emit(output, instruction);
    detour_mips64_emit(output, 0x46063100);
    detour_mips64_emit(output, 0x00800008);
    detour_mips64_emit(output, 0x44022000);
    detour_mips64_emit(output, 0x44022000);
    detour_mips64_emit(output, 0x00800008);
    detour_mips64_emit(output, 0x24420002);
}

static ULONG_PTR mipsFpBranchExpected(ULONG variant, int operand)
{
    const bool taken = (operand == 0) == ((variant & 1) != 0);
    return taken ? 0x40000002 : variant < 2 ? 0x40000000 : 0;
}

static bool checkMipsFpBranches()
{
    const auto pageSize = static_cast<size_t>(getpagesize());
    const auto span = mipsFarBranchDistance + pageSize;
    const auto bytes = 2 * span;
    auto mapping = static_cast<PBYTE>(VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!mapping) return false;
    auto code = mipsSameRegionSpan(mapping, span);
    constexpr size_t stride = 64;
    bool valid = true;
    for (ULONG variant = 0; variant < 4; ++variant) {
        auto source = code + variant * stride;
        const ULONG instruction = 0x450c0003 | (variant << 16);
        emitMipsFpBranch(source, instruction);
        auto output = source + 32;
        valid = detour_mips64_copy_branch_pair(output, source, instruction) && valid;
        detour_mips64_jump(output, source + 8);
        auto farEntry = source + mipsFarBranchDistance;
        output = farEntry;
        valid = detour_mips64_copy_branch_pair(output, source, instruction) &&
            output == farEntry + 4 * sizeof(ULONG) && valid;
        detour_mips64_jump(output, source + 8);
    }
    DWORD previous = 0;
    valid = valid && VirtualProtect(mapping, bytes, PAGE_EXECUTE_READ, &previous) &&
        FlushInstructionCache(GetCurrentProcess(), mapping, bytes);
    for (ULONG variant = 0; variant < 4 && valid; ++variant) {
        auto source = code + variant * stride;
        for (int operand : {0, 0x3f800000}) {
            const auto expected = mipsFpBranchExpected(variant, operand);
            valid = mipsInvokeFpJump(source, operand) == expected &&
                mipsInvokeFpJump(source + 32, operand) == expected &&
                mipsInvokeFpJump(source + mipsFarBranchDistance, operand) == expected && valid;
        }
        valid = valid && checkMipsInstalledTrampoline(source, [=](PVOID trampoline) {
            return mipsInvokeFpJump(trampoline, 0) == mipsFpBranchExpected(variant, 0) &&
                mipsInvokeFpJump(trampoline, 0x3f800000) == mipsFpBranchExpected(variant, 0x3f800000);
        });
    }
    constexpr ULONG_PTR gap = 0x500000;
    const auto address = reinterpret_cast<ULONG_PTR>(code);
    const auto previousLow = DetourSetSystemRegionLowerBound(reinterpret_cast<PVOID>(address - gap));
    const auto previousHigh = DetourSetSystemRegionUpperBound(reinterpret_cast<PVOID>(address + pageSize + gap));
    for (ULONG variant = 0; valid && variant < 4; ++variant) {
        valid = checkMipsInstalledTrampoline(code + variant * stride, [=](PVOID trampoline) {
            return mipsInvokeFpJump(trampoline, 0) == mipsFpBranchExpected(variant, 0) &&
                mipsInvokeFpJump(trampoline, 0x3f800000) == mipsFpBranchExpected(variant, 0x3f800000);
        }, gap);
    }
    DetourSetSystemRegionLowerBound(previousLow);
    DetourSetSystemRegionUpperBound(previousHigh);
    return VirtualFree(mapping, bytes, MEM_RELEASE) && valid;
}

static bool checkMipsExtendedBranches()
{
    const auto pageSize = static_cast<size_t>(getpagesize());
    const auto span = mipsFarBranchDistance + pageSize;
    auto mapping = static_cast<PBYTE>(VirtualAlloc(nullptr, 2 * span, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!mapping) return false;
    auto code = mipsSameRegionSpan(mapping, span);
    constexpr ULONG instructions[] = {
        0x45280003, 0x45290003, 0x45500003, 0x45510003, 0x041c0003, 0x041d0003,
#ifdef DETOURS_MIPS64_OCTEON
        0xc8a50003, 0xd8a50003, 0xe8a50003, 0xf8a50003,
#endif
        0x457f0003, 0x45ff0003,
        0x471f0003, 0x479f0003, 0x473f0003, 0x47bf0003,
        0x475f0003, 0x47df0003, 0x477f0003, 0x47ff0003,
    };
    constexpr size_t stride = 64;
    constexpr size_t ownSlotOffset = 48;
    constexpr ULONG mips3dFeature = 1u << 19;
    constexpr unsigned long mipsHwcapMsa = 1UL << 1;
    ULONG features;
    asm volatile("cfc1 %0, $0" : "=r"(features));
    const bool runDsp = std::getenv("DETOURS_TEST_MIPS_DSP") != nullptr;
    const bool runOcteon = std::getenv("DETOURS_TEST_MIPS_OCTEON") != nullptr;
    const bool runMsa = (getauxval(AT_HWCAP) & mipsHwcapMsa) || std::getenv("DETOURS_TEST_MIPS_MSA") != nullptr;
    bool valid = true;
    for (size_t index = 0; index < ARRAYSIZE(instructions); ++index) {
        auto source = code + index * stride;
        auto output = source;
        detour_mips64_emit(output, instructions[index]);
        detour_mips64_emit(output, 0x24420001);
        detour_mips64_emit(output, 0x00800008);
        detour_mips64_emit(output, 0);
        detour_mips64_emit(output, 0x00800008);
        detour_mips64_emit(output, 0x24420002);
        PVOID target = nullptr;
        auto nearEntry = source + 32;
        valid = DetourCopyInstruction(nearEntry, nullptr, source, &target, nullptr) == source + 4 &&
            target == source + 16 && detour_mips64_read(nearEntry) == ((instructions[index] & 0xffff0000) | 0xfffb) && valid;
        output = nearEntry;
        valid = detour_mips64_copy_branch_pair(output, source, instructions[index]) && output == nearEntry + 8 && valid;
        detour_mips64_jump(output, source + 8);
        output = source + ownSlotOffset;
        detour_mips64_emit(output, instructions[index] & 0xffff0000);
        detour_mips64_emit(output, 0x24420001);
        detour_mips64_emit(output, 0x00800008);
        detour_mips64_emit(output, 0);
        auto farEntry = source + mipsFarBranchDistance;
        output = farEntry;
        const bool bitBranch = detour_mips64_bit_branch(instructions[index]);
        const bool msaBranch = detour_mips64_msa_branch(instructions[index]);
        const auto farBytes = bitBranch || msaBranch ? 16 : 24;
        valid = detour_mips64_copy_branch_pair(output, source, instructions[index]) &&
            output == farEntry + farBytes && valid;
        if (bitBranch || msaBranch) {
            const auto invert = bitBranch ? 0x20000000 : 0x00800000;
            valid = detour_mips64_read(farEntry) == (instructions[index] ^ invert) &&
                detour_mips64_read(farEntry + 4) == 0x24420001 && valid;
        }
        detour_mips64_jump(output, source + 8);
    }
    DWORD previous = 0;
    valid = valid && VirtualProtect(mapping, 2 * span, PAGE_EXECUTE_READ, &previous) &&
        FlushInstructionCache(GetCurrentProcess(), mapping, 2 * span);
    if (!(features & mips3dFeature)) {
        std::fputs("MIPS64 CPU lacks MIPS-3D; skipping execution of BC1ANY branches\n", stderr);
    }
    if (!runMsa) {
        std::fputs("MIPS64 HWCAP lacks MSA; skipping execution of MSA branches\n", stderr);
    }
    size_t verifiedMsa = 0;
    for (size_t index = 0; valid && index < ARRAYSIZE(instructions); ++index) {
        const bool msa = detour_mips64_msa_branch(instructions[index]);
        const bool dsp = detour_mips64_dsp_branch(instructions[index]);
        const bool bitBranch = detour_mips64_bit_branch(instructions[index]);
        if (msa ? !runMsa : bitBranch ? !runOcteon : dsp ? !runDsp : !(features & mips3dFeature)) continue;
        auto source = code + index * stride;
        const ULONG mask = index < 2 ? 0x0c : 0xf0;
        const auto matches = [=](PVOID entry, bool ownSlot, ULONG_PTR bias = 0) {
            const auto takenResult = ownSlot ? 2 : 3;
            if (msa) {
                const auto instruction = instructions[index];
                const bool whole = (instruction & 0xff000000) == 0x45000000;
                const bool nonzero = (instruction & 0x00800000) != 0;
                const ULONG format = (instruction >> 21) & 3;
                constexpr ULONG_PTR all = ~ULONG_PTR{0};
                alignas(16) const ULONG_PTR vectors[][2] = {
                    {0, 0}, {all, all}, {all ^ 0xff, all}, {all ^ 0xffff, all},
                    {all ^ 0xffffffff, all}, {0, all},
                };
                for (size_t vector = 0; vector < ARRAYSIZE(vectors); ++vector) {
                    const bool zeroCondition = vector == 0 || (!whole && vector >= format + 2);
                    const bool taken = zeroCondition != nonzero;
                    if (mipsInvokeMsaJump(entry, vectors[vector]) != bias + (taken ? takenResult : 1)) return false;
                }
                return true;
            }
#ifdef DETOURS_MIPS64_OCTEON
            if (bitBranch) {
                const auto instruction = instructions[index];
                const ULONG_PTR bit = ULONG_PTR{1} << ((instruction & 0x10000000) ? 37 : 5);
                for (const auto value : {ULONG_PTR{0}, bit, bit >> 1, ~ULONG_PTR{0}}) {
                    const bool taken = ((value & bit) != 0) == ((instruction & 0x20000000) != 0);
                    if (mipsInvokeBitJump(entry, value) != (taken ? takenResult : 1)) return false;
                }
                return true;
            }
#endif
            for (ULONG flags = 0; flags < (dsp ? 128 : 256); ++flags) {
                const bool taken = dsp ? flags >= ((index & 1) ? 64u : 32u)
                    : (index & 1) ? (flags & mask) != 0 : (flags & mask) != mask;
                const auto result = dsp ? mipsInvokeDspJump(entry, flags) : mipsInvokeFpAnyJump(entry, flags);
                if (result != (taken ? takenResult : 1)) return false;
            }
            return true;
        };
        valid = matches(source + 32, false) && matches(source + mipsFarBranchDistance, false);
        for (const bool ownSlot : {false, true}) {
            if (!valid) break;
            auto entry = source + (ownSlot ? ownSlotOffset : 0);
            const auto invoke = [&](PVOID trampoline) {
                return matches(trampoline, ownSlot) && (!msa || trampoline == entry || matches(entry, ownSlot, 10));
            };
            const auto checkInstalled = [&](ULONG_PTR gap) {
                return msa ? checkMipsInstalledTrampoline(entry, invoke, gap, &mipsMsaOriginal,
                                                          reinterpret_cast<PVOID>(mipsMsaBranchHook))
                           : checkMipsInstalledTrampoline(entry, invoke, gap);
            };
            valid = invoke(entry) && checkInstalled(0);
            if (!valid) break;
            constexpr ULONG_PTR gap = 0x500000;
            const auto address = reinterpret_cast<ULONG_PTR>(entry);
            const auto previousLow = DetourSetSystemRegionLowerBound(reinterpret_cast<PVOID>(address - gap));
            const auto previousHigh = DetourSetSystemRegionUpperBound(reinterpret_cast<PVOID>(address + gap));
            valid = checkInstalled(gap);
            DetourSetSystemRegionLowerBound(previousLow);
            DetourSetSystemRegionUpperBound(previousHigh);
            if (!valid) std::fprintf(stderr, "MIPS64 extended branch %08x far hook failed (own slot: %d)\n",
                                     instructions[index], ownSlot);
        }
        if (valid && msa) ++verifiedMsa;
    }
    if (valid && runMsa) {
        std::fprintf(stderr, "MIPS64 MSA: %zu branch encodings passed default/far dispatch and own-slot checks\n",
                     verifiedMsa);
        valid = verifiedMsa == 10;
    }
    return VirtualFree(mapping, 2 * span, MEM_RELEASE) && valid;
}

static bool checkMipsLastReachableSlot()
{
    constexpr size_t regionSize = 1u << 28;
    constexpr size_t granularity = 1u << 16;
    const auto pageSize = static_cast<size_t>(getpagesize());
    const auto bytes = 2 * regionSize + 2 * granularity;
    auto mapping = static_cast<PBYTE>(mmap(nullptr, bytes, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (mapping == MAP_FAILED) return false;
    const auto aligned = reinterpret_cast<ULONG_PTR>(mapping) + granularity;
    auto boundary = reinterpret_cast<PBYTE>((aligned + regionSize - 1) & ~(regionSize - 1));
    auto hole = boundary + granularity;
    auto source = boundary;
    bool valid = munmap(hole, granularity) == 0 && mprotect(source, pageSize, PROT_READ | PROT_WRITE) == 0;
    PVOID firstSlot = nullptr;
    if (valid) {
        auto output = source;
        detour_mips64_emit(output, 0x03e00008);
        detour_mips64_emit(output, 0x24820007);
        valid = mprotect(source, pageSize, PROT_READ | PROT_EXEC) == 0 &&
            FlushInstructionCache(GetCurrentProcess(), source, pageSize) &&
            checkMipsBranchPair(reinterpret_cast<Function>(source), 9, 2, &firstSlot) &&
            reinterpret_cast<ULONG_PTR>(firstSlot) - reinterpret_cast<ULONG_PTR>(hole) < granularity;
    }
    if (firstSlot && mipsBranchOriginal != source) return false;

    if (valid) {
        ULONG load[DETOUR_MIPS64_LOAD_MAX_BYTES / sizeof(ULONG)];
        auto loadStart = reinterpret_cast<PBYTE>(load);
        auto loadEnd = loadStart;
        detour_mips64_load_t9(loadEnd, source);
        const auto target = static_cast<PBYTE>(firstSlot) + (loadEnd - loadStart) + sizeof(ULONG) - 0x20000;
        auto targetPage = reinterpret_cast<PBYTE>((reinterpret_cast<ULONG_PTR>(target - sizeof(ULONG))) & ~(pageSize - 1));
        valid = mprotect(targetPage, 2 * pageSize, PROT_READ | PROT_WRITE) == 0;
        if (valid) {
            auto output = target - sizeof(ULONG);
            detour_mips64_emit(output, 0);
            detour_mips64_emit(output, 0x03e00008);
            detour_mips64_emit(output, 0);
            valid = mprotect(targetPage, 2 * pageSize, PROT_READ | PROT_EXEC) == 0 &&
                FlushInstructionCache(GetCurrentProcess(), targetPage, 2 * pageSize);
        }
        auto invoke = reinterpret_cast<Function>(source);
        for (bool reachable : {true, false}) {
            if (!valid || mprotect(source, pageSize, PROT_READ | PROT_WRITE) != 0) {
                valid = false;
                break;
            }
            const auto destination = target - (reachable ? 0 : sizeof(ULONG));
            const auto displacement = (destination - (source + sizeof(ULONG))) / static_cast<LONG>(sizeof(ULONG));
            const ULONG original[] = {0x10800000 | (static_cast<ULONG>(displacement) & 0xffff),
                                      0x24020007, 0x03e00008, 0x2442000b};
            memcpy(source, original, sizeof(original));
            valid = mprotect(source, pageSize, PROT_READ | PROT_EXEC) == 0 &&
                FlushInstructionCache(GetCurrentProcess(), source, pageSize);
            if (!valid) break;
            if (reachable) {
                PVOID slot = nullptr;
                valid = checkMipsBranchPair(invoke, 18, 2, &slot) && slot == firstSlot;
                if (slot && mipsBranchOriginal != source) return false;
            } else if (begin()) {
                PVOID alias = source;
                PVOID *failed = nullptr;
                const auto attach = DetourAttach(&alias, reinterpret_cast<PVOID>(mipsBranchHook));
                const auto commit = DetourTransactionCommitEx(&failed);
                if (commit == NO_ERROR) return false;
                valid = attach == ERROR_NOT_ENOUGH_MEMORY && commit == attach && failed == &alias && alias == source &&
                    memcmp(source, original, sizeof(original)) == 0 && permissions(source) == "r-xp" &&
                    invoke(0) == 7 && invoke(2) == 18;
            } else {
                valid = false;
            }
        }
    }
    return munmap(mapping, bytes) == 0 && valid;
}

static bool checkMipsCrossRegionBranch()
{
    constexpr size_t regionSize = 1u << 28;
    constexpr size_t granularity = 1u << 16;
    const auto pageSize = static_cast<size_t>(getpagesize());
    const auto bytes = regionSize + 7 * granularity + pageSize;
    auto mapping = static_cast<PBYTE>(mmap(nullptr, bytes, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (mapping == MAP_FAILED) return false;
    const auto address = reinterpret_cast<ULONG_PTR>(mapping) + 3 * granularity;
    auto boundary = reinterpret_cast<PBYTE>((address + regionSize - 1) & ~(regionSize - 1));
    auto start = boundary - pageSize;
    auto source = boundary - 16;
    auto relocated = boundary - 64;
    auto far = boundary - 0x20004;
    auto farPages = boundary - 0x20000 - pageSize;
    bool valid = mprotect(start, 2 * pageSize, PROT_READ | PROT_WRITE) == 0 &&
        mprotect(farPages, 2 * pageSize, PROT_READ | PROT_WRITE) == 0;
    if (valid) {
        auto directSource = boundary - sizeof(ULONG);
        auto directOutput = directSource;
        constexpr ULONG jump = 0x08000008;
        detour_mips64_emit(directOutput, jump);
        PVOID reported = nullptr;
        LONG extra = -1;
        valid = DetourCopyInstruction(boundary + 48, nullptr, directSource, &reported, &extra) == boundary &&
            reported == boundary + 32 && extra == 0 && detour_mips64_read(boundary + 48) == jump &&
            !DetourCopyInstruction(boundary - 32, nullptr, directSource, &reported, &extra) &&
            reported == boundary + 32 && extra == 0 && GetLastError() == ERROR_INVALID_BLOCK &&
            detour_mips64_read(boundary - 32) == 0;
        auto output = source;
        constexpr ULONG beq = 0x10a00003;
        detour_mips64_emit(output, beq);
        detour_mips64_emit(output, 0x24020007);
        detour_mips64_emit(output, 0x00800008);
        detour_mips64_emit(output, 0x2442000b);
        detour_mips64_emit(output, 0x00800008);
        detour_mips64_emit(output, 0);
        auto lastReachable = far - sizeof(ULONG);
        auto firstUnreachable = lastReachable - sizeof(ULONG);
        auto candidate = lastReachable;
        valid = detour_mips64_copy_branch_pair(candidate, source, beq, nullptr, false) &&
            candidate == lastReachable + 4 * sizeof(ULONG) && detour_mips64_read(lastReachable) == 0 && valid;
        candidate = firstUnreachable;
        valid = !detour_mips64_copy_branch_pair(candidate, source, beq, nullptr, false) &&
            candidate == firstUnreachable && detour_mips64_read(firstUnreachable) == 0 && valid;
        output = relocated;
        valid = detour_mips64_copy_branch_pair(output, source, beq) && valid &&
            output == relocated + 8 && (detour_mips64_read(relocated) >> 26) == 4;
        detour_mips64_jump(output, source + 8);
        output = far;
        valid = detour_mips64_copy_branch_pair(output, source, beq) && output == far + 16 &&
            (detour_mips64_read(far + 8) >> 26) == 4 && valid;
        detour_mips64_jump(output, source + 8);
        valid = valid && mprotect(start, 2 * pageSize, PROT_READ | PROT_EXEC) == 0 &&
            mprotect(farPages, 2 * pageSize, PROT_READ | PROT_EXEC) == 0 &&
            FlushInstructionCache(GetCurrentProcess(), start, 2 * pageSize) &&
            FlushInstructionCache(GetCurrentProcess(), farPages, 2 * pageSize) &&
            mipsInvokeJump(source, 0) == 7 && mipsInvokeJump(relocated, 0) == 7 &&
            mipsInvokeJump(far, 0) == 7 && mipsInvokeJump(source, 1) == 18 &&
            mipsInvokeJump(relocated, 1) == 18 && mipsInvokeJump(far, 1) == 18;
        if (valid && mprotect(start, 2 * pageSize, PROT_READ | PROT_WRITE) == 0 &&
            mprotect(farPages, 2 * pageSize, PROT_READ | PROT_WRITE) == 0) {
            constexpr ULONG beql = 0x50a00003;
            output = source;
            detour_mips64_emit(output, beql);
            detour_mips64_emit(output, 0x24030007);
            detour_mips64_emit(output, 0x00800008);
            detour_mips64_emit(output, 0x2462000b);
            detour_mips64_emit(output, 0x00800008);
            detour_mips64_emit(output, 0x00601025);
            output = relocated;
            valid = detour_mips64_copy_branch_pair(output, source, beql) && output == relocated + 8;
            detour_mips64_jump(output, source + 8);
            output = far;
            valid = detour_mips64_copy_branch_pair(output, source, beql) && output == far + 16 && valid;
            detour_mips64_jump(output, source + 8);
            valid = valid && mprotect(start, 2 * pageSize, PROT_READ | PROT_EXEC) == 0 &&
                mprotect(farPages, 2 * pageSize, PROT_READ | PROT_EXEC) == 0 &&
                FlushInstructionCache(GetCurrentProcess(), start, 2 * pageSize) &&
                FlushInstructionCache(GetCurrentProcess(), farPages, 2 * pageSize);
            for (auto entry : {source, relocated, far}) {
                valid = valid && mipsInvokeJump(entry, 0) == 7 && mipsInvokeJump(entry, 1) == 11;
            }
        } else {
            valid = false;
        }
        if (valid && mprotect(start, 2 * pageSize, PROT_READ | PROT_WRITE) == 0) {
            output = source;
            detour_mips64_emit(output, 0x10800003);
            detour_mips64_emit(output, 0x24020007);
            detour_mips64_emit(output, 0x03e00008);
            detour_mips64_emit(output, 0x2442000b);
            output = boundary;
            detour_mips64_emit(output, 0x03e00008);
            detour_mips64_emit(output, 0);
            valid = mprotect(start, 2 * pageSize, PROT_READ | PROT_EXEC) == 0 &&
                FlushInstructionCache(GetCurrentProcess(), start, 2 * pageSize) && begin();
            if (valid) {
                PVOID alias = source;
                PVOID *failed = nullptr;
                const auto attach = DetourAttach(&alias, reinterpret_cast<PVOID>(mipsBranchHook));
                const auto commit = DetourTransactionCommitEx(&failed);
                if (commit == NO_ERROR) return false;
                auto invoke = reinterpret_cast<Function>(source);
                valid = attach == ERROR_NOT_ENOUGH_MEMORY && commit == attach && failed == &alias &&
                    alias == source && detour_mips64_read(source) == 0x10800003 &&
                    detour_mips64_read(source + sizeof(ULONG)) == 0x24020007 &&
                    permissions(source) == "r-xp" && invoke(0) == 7 && invoke(2) == 18;
            }
            valid = valid && munmap(boundary - 2 * granularity, granularity) == 0 &&
                checkMipsBranchPair(reinterpret_cast<Function>(source), 18);
            if (mipsBranchOriginal != source && !valid) return false;
            if (valid && mprotect(start, 2 * pageSize, PROT_READ | PROT_WRITE) == 0) {
                auto likelyEntry = source - sizeof(ULONG);
                output = likelyEntry;
                detour_mips64_emit(output, 0x24020000);
                detour_mips64_emit(output, 0x50800003);
                valid = mprotect(start, 2 * pageSize, PROT_READ | PROT_EXEC) == 0 &&
                    FlushInstructionCache(GetCurrentProcess(), start, 2 * pageSize) &&
                    checkMipsBranchPair(reinterpret_cast<Function>(likelyEntry), 11, 3);
                if (!valid && mipsBranchOriginal != likelyEntry && mipsBranchOriginal != source) return false;
            } else {
                valid = false;
            }
            auto edge = boundary - 2 * sizeof(ULONG);
            for (const bool branchAtEdge : {false, true}) {
                if (!valid || mprotect(start, 2 * pageSize, PROT_READ | PROT_WRITE) != 0) {
                    valid = false;
                    break;
                }
                output = source;
                detour_mips64_emit(output, 0x03e00008);
                detour_mips64_emit(output, 0x2442000b);
                detour_mips64_emit(output, branchAtEdge ? 0x1480fffd : 0x24820007);
                detour_mips64_emit(output, branchAtEdge ? 0x24020007 : 0);
                valid = mprotect(start, 2 * pageSize, PROT_READ | PROT_EXEC) == 0 &&
                    FlushInstructionCache(GetCurrentProcess(), start, 2 * pageSize) &&
                    checkMipsBranchPair(reinterpret_cast<Function>(edge), branchAtEdge ? 18 : 9);
                if (!valid && mipsBranchOriginal != edge && mipsBranchOriginal != source - sizeof(ULONG)) return false;
            }
            auto farUpper = boundary + 3 * granularity;
            if (valid && mmap(start, 2 * pageSize, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == start &&
                munmap(farUpper, granularity) == 0) {
                auto loopEntry = boundary - sizeof(ULONG);
                output = loopEntry;
                detour_mips64_emit(output, 0x2484ffff);
                detour_mips64_emit(output, 0x1c80fffe);
                detour_mips64_emit(output, 0x24820007);
                detour_mips64_emit(output, 0x03e00008);
                detour_mips64_emit(output, 0);
                PVOID usedSlot = nullptr;
                valid = mprotect(start, 2 * pageSize, PROT_READ | PROT_EXEC) == 0 &&
                    FlushInstructionCache(GetCurrentProcess(), start, 2 * pageSize) &&
                    checkMipsBranchPair(reinterpret_cast<Function>(loopEntry), 7, 3, &usedSlot, 6) &&
                    reinterpret_cast<ULONG_PTR>(usedSlot) - reinterpret_cast<ULONG_PTR>(farUpper) < granularity;
                if (!valid && usedSlot && mipsBranchOriginal != loopEntry) return false;
                auto reservation = mmap(farUpper, granularity, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (reservation != farUpper && reservation != MAP_FAILED) munmap(reservation, granularity);
                if (!valid || reservation != farUpper) {
                    std::fprintf(stderr, "MIPS64 cross-region loop: slot=%p expected=%p reservation=%p result=%d\n",
                                 usedSlot, static_cast<PVOID>(farUpper), reservation, valid);
                }
                valid = valid && reservation == farUpper;
            } else {
                valid = false;
            }
            if (valid && mmap(start, 2 * pageSize, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == start &&
                munmap(boundary + granularity, granularity) == 0) {
                auto split = boundary - sizeof(ULONG);
                output = split;
                detour_mips64_emit(output, 0x14800003);
                detour_mips64_emit(output, 0x24020007);
                detour_mips64_emit(output, 0x03e00008);
                detour_mips64_emit(output, 0);
                detour_mips64_emit(output, 0x03e00008);
                detour_mips64_emit(output, 0x2442000b);
                valid = mprotect(start, 2 * pageSize, PROT_READ | PROT_EXEC) == 0 &&
                    FlushInstructionCache(GetCurrentProcess(), start, 2 * pageSize) &&
                    checkMipsBranchPair(reinterpret_cast<Function>(split), 18);
                if (!valid && mipsBranchOriginal != split && mipsBranchOriginal != edge) return false;
            } else {
                valid = false;
            }
            if (valid && mmap(start, 2 * pageSize, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == start) {
                auto split = boundary - sizeof(ULONG);
                auto taken = boundary - 80;
                output = taken;
                detour_mips64_emit(output, 0x03e00008);
                detour_mips64_emit(output, 0x2442000b);
                output = split;
                detour_mips64_emit(output, 0x1480ffec);
                detour_mips64_emit(output, 0x24020007);
                detour_mips64_emit(output, 0x03e00008);
                detour_mips64_emit(output, 0);
                valid = mprotect(start, 2 * pageSize, PROT_READ | PROT_EXEC) == 0 &&
                    FlushInstructionCache(GetCurrentProcess(), start, 2 * pageSize) &&
                    checkMipsBranchPair(reinterpret_cast<Function>(split), 18);
                if (!valid && mipsBranchOriginal != split) return false;
            } else {
                valid = false;
            }
            if (valid) {
                for (const size_t distance : {12u, 8u}) {
                    if (!valid || mmap(start, 2 * pageSize, PROT_READ | PROT_WRITE,
                                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) != start) {
                        valid = false;
                        break;
                    }
                    auto taken = boundary - 80;
                    output = taken;
                    detour_mips64_emit(output, 0x03e00008);
                    detour_mips64_emit(output, 0x2442000b);
                    auto extended = boundary - distance;
                    output = extended;
                    detour_mips64_emit(output, 0x24020006);
                    const auto wordsToTarget = static_cast<ULONG>((taken - (extended + 8)) / 4);
                    detour_mips64_emit(output, 0x14800000 | (wordsToTarget & 0xffff));
                    detour_mips64_emit(output, 0x24420001);
                    detour_mips64_emit(output, 0x03e00008);
                    detour_mips64_emit(output, 0);
                    valid = mprotect(start, 2 * pageSize, PROT_READ | PROT_EXEC) == 0 &&
                        FlushInstructionCache(GetCurrentProcess(), start, 2 * pageSize) &&
                        checkMipsBranchPair(reinterpret_cast<Function>(extended), 18, 3);
                    if (!valid && mipsBranchOriginal != extended) return false;
                    if (valid && mprotect(start, 2 * pageSize, PROT_READ | PROT_WRITE) == 0) {
                        output = extended + sizeof(ULONG);
                        detour_mips64_emit(output, 0x50800000);
                        valid = mprotect(start, 2 * pageSize, PROT_READ | PROT_EXEC) == 0 &&
                            FlushInstructionCache(GetCurrentProcess(), start, 2 * pageSize) &&
                            checkMipsBranchPair(reinterpret_cast<Function>(extended), 6, 3, nullptr, 8);
                        if (!valid && mipsBranchOriginal != extended) return false;
                    } else {
                        valid = false;
                    }
                    if (valid && distance == 8) {
                        ULONG before[3];
                        memcpy(before, extended, sizeof(before));
                        valid = mprotect(boundary, pageSize, PROT_READ) == 0 && begin();
                        if (valid) {
                            PVOID alias = extended;
                            PVOID *failed = nullptr;
                            const auto attach = DetourAttach(&alias, reinterpret_cast<PVOID>(mipsBranchHook));
                            const auto commit = DetourTransactionCommitEx(&failed);
                            if (commit == NO_ERROR) return false;
                            valid = attach == ERROR_INVALID_PARAMETER && commit == attach && failed == &alias &&
                                alias == extended && memcmp(before, extended, sizeof(before)) == 0 &&
                                permissions(extended) == "r-xp" && permissions(boundary) == "r--p";
                        }
                    }
                }
            } else {
                valid = false;
            }
            if (valid && mmap(start, 2 * pageSize, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == start) {
                auto linked = boundary - 2 * sizeof(ULONG);
                auto linkAddress = boundary + sizeof(ULONG);
                output = linked;
                detour_mips64_emit(output, 0);
                detour_mips64_emit(output, 0x0c000100);
                detour_mips64_emit(output, 0x03e01025);
                output = boundary + 1024;
                detour_mips64_emit(output, 0x00800008);
                detour_mips64_emit(output, 0);
                ULONG before[3];
                memcpy(before, linked, sizeof(before));
                const auto expected = reinterpret_cast<ULONG_PTR>(linkAddress);
                valid = mprotect(start, 2 * pageSize, PROT_READ | PROT_EXEC) == 0 &&
                    FlushInstructionCache(GetCurrentProcess(), start, 2 * pageSize) &&
                    mipsInvokeJump(linked, 0) == expected && begin();
                if (valid) {
                    PVOID alias = linked;
                    const auto hook = reinterpret_cast<PVOID>(mipsBranchHook);
                    const auto attach = DetourAttach(&alias, hook);
                    valid = DetourTransactionCommit() == NO_ERROR && attach == NO_ERROR;
                    if (valid) {
                        const bool preserved = mipsInvokeJump(alias, 0) == expected;
                        if (!begin()) return false;
                        const auto detach = DetourDetach(&alias, hook);
                        if (DetourTransactionCommit() != NO_ERROR || detach != NO_ERROR) return false;
                        valid = preserved && alias == linked && memcmp(before, linked, sizeof(before)) == 0 &&
                            mipsInvokeJump(linked, 0) == expected;
                    }
                }
            } else {
                valid = false;
            }
            auto nearHole = boundary - 2 * granularity;
            auto farHole = boundary - 3 * granularity;
            void *nearReservation = valid ? mmap(nearHole, granularity, PROT_NONE,
                                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) : MAP_FAILED;
            if (nearReservation != MAP_FAILED && nearReservation != nearHole) {
                munmap(nearReservation, granularity);
            }
            valid = valid && nearReservation == nearHole && munmap(farHole, granularity) == 0;
            for (const auto &branch : mipsIntegerBranches) {
                if (!valid || mprotect(start, 2 * pageSize, PROT_READ | PROT_WRITE) != 0) {
                    valid = false;
                    break;
                }
                auto branchEntry = source - sizeof(ULONG);
                auto taken = boundary - 80;
                output = branchEntry;
                detour_mips64_emit(output, 0x24020003);
                const auto wordsToTarget = static_cast<ULONG>((taken - (source + sizeof(ULONG))) / 4);
                detour_mips64_emit(output, (branch.instruction & 0xffff0000) | (wordsToTarget & 0xffff));
                detour_mips64_emit(output, 0x24420004);
                detour_mips64_emit(output, 0x03e00008);
                detour_mips64_emit(output, 0);
                output = taken;
                detour_mips64_emit(output, 0x03e00008);
                detour_mips64_emit(output, 0x24420005);
                PVOID usedSlot = nullptr;
                valid = mprotect(start, 2 * pageSize, PROT_READ | PROT_EXEC) == 0 &&
                    FlushInstructionCache(GetCurrentProcess(), start, 2 * pageSize) &&
                    checkMipsBranchPair(reinterpret_cast<Function>(branchEntry),
                                        branch.takenAtZero ? branch.fallthrough : 12, 3, &usedSlot,
                                        branch.takenAtZero ? 12 : branch.fallthrough, branch.nonzero) &&
                    reinterpret_cast<ULONG_PTR>(usedSlot) - reinterpret_cast<ULONG_PTR>(farHole) < granularity;
                if (!valid && usedSlot && mipsBranchOriginal != branchEntry) return false;
            }
            for (ULONG selector = 16; valid && selector <= 19; ++selector) {
                auto linkEntry = source - 16;
                if (mprotect(start, 2 * pageSize, PROT_READ | PROT_WRITE) != 0) {
                    valid = false;
                    break;
                }
                const ULONG original[] = {0x04a00003 | (selector << 16), 0x64030001};
                output = linkEntry;
                for (auto instruction : original) detour_mips64_emit(output, instruction);
                detour_mips64_emit(output, 0x00800008);
                detour_mips64_emit(output, 0x03e3102d);
                detour_mips64_emit(output, 0x64630002);
                detour_mips64_emit(output, 0x00800008);
                detour_mips64_emit(output, 0x03e3102d);
                const auto matches = [linkEntry, selector](ULONG_PTR hookDelta) {
                    const auto link = reinterpret_cast<ULONG_PTR>(linkEntry + 8);
                    for (int argument : {-1, 0}) {
                        const bool taken = (selector & 1) ? argument >= 0 : argument < 0;
                        const auto expected = link + (taken ? 3 : selector < 18 ? 1 : 0) + hookDelta;
                        if (mipsInvokeJump(linkEntry, argument) != expected) {
                            return false;
                        }
                    }
                    return true;
                };
                valid = mprotect(start, 2 * pageSize, PROT_READ | PROT_EXEC) == 0 &&
                    FlushInstructionCache(GetCurrentProcess(), start, 2 * pageSize) && matches(0) && begin();
                if (!valid) break;
                mipsConditionalLinkOriginal = linkEntry;
                const auto hook = reinterpret_cast<PVOID>(mipsConditionalLinkHook);
                const auto attach = DetourAttach(&mipsConditionalLinkOriginal, hook);
                valid = DetourTransactionCommit() == NO_ERROR && attach == NO_ERROR;
                if (!valid) break;
                const auto slotOffset = reinterpret_cast<ULONG_PTR>(mipsConditionalLinkOriginal) -
                    reinterpret_cast<ULONG_PTR>(farHole);
                const bool intercepted = slotOffset < granularity && matches(8);
                if (!begin()) return false;
                const auto detach = DetourDetach(&mipsConditionalLinkOriginal, hook);
                if (DetourTransactionCommit() != NO_ERROR || detach != NO_ERROR) return false;
                valid = intercepted && mipsConditionalLinkOriginal == linkEntry &&
                    memcmp(original, linkEntry, sizeof(original)) == 0 && matches(0);
            }
            for (ULONG variant = 0; valid && variant < 4; ++variant) {
                auto fpEntry = source - 16;
                if (mprotect(start, 2 * pageSize, PROT_READ | PROT_WRITE) != 0) {
                    valid = false;
                    break;
                }
                emitMipsFpBranch(fpEntry, 0x450c0003 | (variant << 16));
                ULONG original[2];
                memcpy(original, fpEntry, sizeof(original));
                const auto matches = [fpEntry, variant](ULONG_PTR hookDelta) {
                    for (int operand : {0, 0x3f800000}) {
                        if (mipsInvokeFpJump(fpEntry, operand) != mipsFpBranchExpected(variant, operand) + hookDelta) {
                            return false;
                        }
                    }
                    return true;
                };
                valid = mprotect(start, 2 * pageSize, PROT_READ | PROT_EXEC) == 0 &&
                    FlushInstructionCache(GetCurrentProcess(), start, 2 * pageSize) && matches(0) && begin();
                if (!valid) break;
                mipsFpBranchOriginal = fpEntry;
                const auto hook = reinterpret_cast<PVOID>(mipsFpBranchHook);
                const auto attach = DetourAttach(&mipsFpBranchOriginal, hook);
                valid = DetourTransactionCommit() == NO_ERROR && attach == NO_ERROR;
                if (!valid) break;
                const auto slotOffset = reinterpret_cast<ULONG_PTR>(mipsFpBranchOriginal) -
                    reinterpret_cast<ULONG_PTR>(farHole);
                const bool intercepted = slotOffset < granularity && matches(8);
                if (!begin()) return false;
                const auto detach = DetourDetach(&mipsFpBranchOriginal, hook);
                if (DetourTransactionCommit() != NO_ERROR || detach != NO_ERROR) return false;
                valid = intercepted && mipsFpBranchOriginal == fpEntry &&
                    memcmp(original, fpEntry, sizeof(original)) == 0 && matches(0);
            }
        } else {
            valid = false;
        }
    }
    return munmap(mapping, bytes) == 0 && valid;
}

static bool checkMipsLoadT9()
{
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto code = static_cast<PBYTE>(VirtualAlloc(nullptr, pageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!code) return false;
    constexpr ULONG_PTR addresses[] = {0xabcd, 0x12340000, 0x7fffffff, 0x80000000, 0x80001234,
                                       0x100000000, 0x876500001234, 0x8000000000001234,
                                       0x8000000087654321, 0x8123456789abcdef, 0x7abc12345678,
                                       0xffff876512345678, 0xffffffff80000000, 0xffffffff80001234,
                                       0xffffffffffff8000, 0xffffffffffff7fff, 0xffffffffffffffff};
    constexpr size_t lengths[] = {1, 1, 2, 2, 3, 2, 3, 3, 5, 6, 4, 4, 1, 2, 1, 2, 1};
    constexpr size_t stride = 9 * sizeof(ULONG);
    constexpr ULONG_PTR patterns[] = {0x000180007fffffff, 0x7fff8000abcd0001,
                                      0x8000ffff00018000, 0xffff8000ffff7fff};
    constexpr size_t maskCount = 16;
    ULONG_PTR samples[ARRAYSIZE(addresses) + ARRAYSIZE(patterns) * maskCount];
    memcpy(samples, addresses, sizeof(addresses));
    size_t sampleCount = ARRAYSIZE(addresses);
    for (const auto pattern : patterns) {
        for (size_t mask = 0; mask < maskCount; ++mask) {
            ULONG_PTR address = 0;
            for (size_t chunk = 0; chunk < 4; ++chunk) {
                if (mask & (1u << chunk)) address |= pattern & (ULONG_PTR{0xffff} << (16 * chunk));
            }
            samples[sampleCount++] = address;
        }
    }
    bool valid = sampleCount * stride <= pageSize;
    for (size_t index = 0; valid && index < sampleCount; ++index) {
        auto start = code + index * stride;
        auto output = start;
        detour_mips64_load_t9(output, reinterpret_cast<PBYTE>(samples[index]));
        valid = output > start && output <= start + DETOUR_MIPS64_LOAD_MAX_BYTES &&
            (index >= ARRAYSIZE(lengths) || output == start + lengths[index] * sizeof(ULONG));
        if (!valid) break;
        detour_mips64_emit(output, 0x03201025);
        detour_mips64_emit(output, 0x03e00008);
        detour_mips64_emit(output, 0);
    }
    DWORD previous = 0;
    valid = valid && VirtualProtect(code, pageSize, PAGE_EXECUTE_READ, &previous) &&
        FlushInstructionCache(GetCurrentProcess(), code, pageSize);
    for (size_t index = 0; valid && index < sampleCount; ++index) {
        const auto load = reinterpret_cast<ULONG_PTR (*)()>(code + index * stride);
        valid = load() == samples[index];
    }
    return VirtualFree(code, pageSize, MEM_RELEASE) && valid;
}
#endif

#ifdef DETOURS_LOONGARCH64
extern "C" int loongPcRelative(int);
extern "C" int loongConditional(int);
extern "C" ULONG_PTR loongReadLink();
extern "C" ULONG_PTR loongInvokeDirectLink(PVOID);
extern "C" int loongInvokeFpBranch(PVOID, int);
extern "C" int loongInvokeIntegerBranch(PVOID, int, int);
extern "C" ULONG_PTR loongIndirectEntry(PVOID);
extern "C" void loongIndirectCallee();

asm(".text\n"
    ".p2align 2\n"
    ".globl loongPcRelative\n"
    ".type loongPcRelative, @function\n"
    "loongPcRelative:\n"
    "pcaddi $a0, 0\n"
    "pcaddi $a1, 0\n"
    "sub.d $a0, $a1, $a0\n"
    "jirl $zero, $ra, 0\n"
    ".size loongPcRelative, .-loongPcRelative\n"
    ".globl loongConditional\n"
    ".type loongConditional, @function\n"
    "loongConditional:\n"
    "beqz $a0, .Lloong_zero\n"
    "addi.d $a0, $a0, 10\n"
    "jirl $zero, $ra, 0\n"
    ".Lloong_zero:\n"
    "addi.d $a0, $zero, 20\n"
    "jirl $zero, $ra, 0\n"
    ".size loongConditional, .-loongConditional\n"
    ".globl loongReadLink\n"
    ".type loongReadLink, @function\n"
    "loongReadLink:\n"
    "or $a0, $a1, $zero\n"
    "jirl $zero, $ra, 0\n"
    ".size loongReadLink, .-loongReadLink\n"
    ".globl loongInvokeDirectLink\n"
    ".type loongInvokeDirectLink, @function\n"
    "loongInvokeDirectLink:\n"
    "or $a1, $ra, $zero\n"
    "jirl $zero, $a0, 0\n"
    ".size loongInvokeDirectLink, .-loongInvokeDirectLink\n"
    ".globl loongInvokeFpBranch\n"
    ".type loongInvokeFpBranch, @function\n"
    "loongInvokeFpBranch:\n"
    "movgr2cf $fcc3, $a1\n"
    "jirl $zero, $a0, 0\n"
    ".size loongInvokeFpBranch, .-loongInvokeFpBranch\n"
    ".globl loongInvokeIntegerBranch\n"
    ".type loongInvokeIntegerBranch, @function\n"
    "loongInvokeIntegerBranch:\n"
    "or $a3, $a0, $zero\n"
    "or $a0, $a1, $zero\n"
    "or $a1, $a2, $zero\n"
    "jirl $zero, $a3, 0\n"
    ".size loongInvokeIntegerBranch, .-loongInvokeIntegerBranch\n"
    ".globl loongIndirectEntry\n"
    ".type loongIndirectEntry, @function\n"
    "loongIndirectEntry:\n"
    ".word 0x4c000885\n"
    "addi.d $a0, $a0, 2\n"
    "jirl $zero, $ra, 0\n"
    ".size loongIndirectEntry, .-loongIndirectEntry\n"
    ".globl loongIndirectCallee\n"
    ".type loongIndirectCallee, @function\n"
    "loongIndirectCallee:\n"
    "break 0\n"
    "break 0\n"
    "or $a0, $a1, $zero\n"
    "jirl $zero, $a1, 0\n"
    ".size loongIndirectCallee, .-loongIndirectCallee\n");

static PVOID loongOriginal;

using LoongIndirectFunction = ULONG_PTR (*)(PVOID);

static ULONG_PTR loongIndirectReplacement(PVOID callee)
{
    return reinterpret_cast<LoongIndirectFunction>(loongOriginal)(callee) + 1;
}

static bool checkLoongIndirectHook(PBYTE entry, PBYTE hole = nullptr, size_t holeSize = 0)
{
    LoongIndirectFunction volatile invoke = reinterpret_cast<LoongIndirectFunction>(entry);
    const auto callee = reinterpret_cast<PVOID>(loongIndirectCallee);
    const auto replacement = reinterpret_cast<PVOID>(loongIndirectReplacement);
    const auto expected = reinterpret_cast<ULONG_PTR>(entry) + sizeof(ULONG) + 2;
    const ULONG original = detour_loongarch_read(entry);
    loongOriginal = entry;
    if (invoke(callee) != expected || !begin()) return false;
    const auto attach = DetourAttach(&loongOriginal, replacement);
    if (DetourTransactionCommit() != NO_ERROR || attach != NO_ERROR) return false;
    PVOID entryThunk = nullptr;
    PVOID thunkTarget = nullptr;
    bool entryEncoding = DetourCopyInstruction(nullptr, nullptr, entry, &entryThunk, nullptr) &&
        entryThunk != DETOUR_INSTRUCTION_TARGET_NONE && entryThunk != DETOUR_INSTRUCTION_TARGET_DYNAMIC;
    if (entryEncoding && detour_loongarch_fits(detour_loongarch_delta(entry, static_cast<PBYTE>(replacement)), 26)) {
        entryEncoding = entryThunk == replacement;
    } else if (entryEncoding) {
        auto thunk = static_cast<PBYTE>(entryThunk);
        if (detour_loongarch_fits(detour_loongarch_delta(thunk, static_cast<PBYTE>(replacement)), 26)) {
            entryEncoding = DetourCopyInstruction(nullptr, nullptr, thunk, &thunkTarget, nullptr) &&
                thunkTarget == replacement && (detour_loongarch_read(thunk) >> 26) == 0x14;
        } else {
            const auto first = detour_loongarch_read(thunk);
            entryEncoding = (first >> 25) == 0x0f
                ? (detour_loongarch_read(thunk + sizeof(ULONG)) & 0xfc0003ff) == 0x4c000180
                : detour_loongarch_read(thunk + 4 * sizeof(ULONG)) == 0x4c000180;
        }
    }
    const bool atExpectedSlot = !hole ||
        reinterpret_cast<ULONG_PTR>(loongOriginal) - reinterpret_cast<ULONG_PTR>(hole) < holeSize;
    const bool intercepted = entryEncoding && atExpectedSlot && (!hole ||
        detour_loongarch_read(static_cast<PBYTE>(loongOriginal) + 2 * sizeof(ULONG)) == (original & ~31u)) &&
        invoke(callee) == expected + 1;
    if (!begin()) return false;
    const auto detach = DetourDetach(&loongOriginal, replacement);
    return DetourTransactionCommit() == NO_ERROR && detach == NO_ERROR && intercepted &&
        loongOriginal == entry && invoke(callee) == expected &&
        detour_loongarch_read(entry) == original;
}

static bool checkLoongFarIndirectHook(bool backward)
{
    constexpr size_t reach = 1u << 27;
    constexpr size_t granularity = 1u << 16;
    constexpr size_t holeDistance = 1u << 22;
    const auto pageSize = static_cast<size_t>(getpagesize());
    constexpr size_t bytes = 2 * reach + 2 * granularity;
    auto mapping = static_cast<PBYTE>(mmap(nullptr, bytes, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (mapping == MAP_FAILED) return false;
    const auto aligned = (reinterpret_cast<ULONG_PTR>(mapping) + granularity - 1) & ~(granularity - 1);
    auto entry = reinterpret_cast<PBYTE>(aligned + reach);
    auto hole = backward ? entry - holeDistance : entry + holeDistance;
    bool valid = mprotect(entry, pageSize, PROT_READ | PROT_WRITE) == 0 && munmap(hole, granularity) == 0;
    if (valid) {
        memcpy(entry, reinterpret_cast<PBYTE>(loongIndirectEntry), 3 * sizeof(ULONG));
        valid = mprotect(entry, pageSize, PROT_READ | PROT_EXEC) == 0 &&
            FlushInstructionCache(GetCurrentProcess(), entry, pageSize);
        if (valid) {
            valid = checkLoongIndirectHook(entry, hole, granularity);
            if (!valid && loongOriginal != entry) return false;
        }
    }
    return munmap(mapping, bytes) == 0 && valid;
}

static bool checkLoongEntryThunkPlacement()
{
    constexpr size_t reach = 1u << 27;
    constexpr size_t granularity = 1u << 16;
    constexpr size_t bytes = 2 * reach + 6 * granularity;
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto mapping = static_cast<PBYTE>(mmap(nullptr, bytes, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (mapping == MAP_FAILED) return false;
    const auto aligned = (reinterpret_cast<ULONG_PTR>(mapping) + granularity - 1) & ~(granularity - 1);
    auto entry = reinterpret_cast<PBYTE>(aligned + reach + 2 * granularity);
    auto hole = entry + granularity;
    auto nearHook = entry + 16;
    auto bridgeHook = entry + reach;
    auto farHook = entry + reach + 2 * granularity;
    auto backwardHook = entry - reach - 2 * granularity;
    PBYTE absoluteHook = nullptr;
    for (const auto bit : {38, 39}) {
        auto hint = reinterpret_cast<PBYTE>(reinterpret_cast<ULONG_PTR>(entry) ^ (ULONG_PTR{1} << bit));
        auto page = static_cast<PBYTE>(mmap(hint, pageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
        if (page == hint) {
            absoluteHook = page;
            break;
        }
        if (page != MAP_FAILED) munmap(page, pageSize);
    }
    bool valid = absoluteHook && munmap(hole, granularity) == 0 &&
        mprotect(entry, pageSize, PROT_READ | PROT_WRITE) == 0 &&
        mprotect(bridgeHook, pageSize, PROT_READ | PROT_WRITE) == 0 &&
        mprotect(farHook, pageSize, PROT_READ | PROT_WRITE) == 0 &&
        mprotect(backwardHook, pageSize, PROT_READ | PROT_WRITE) == 0;
    if (valid) {
        for (auto address : {entry, nearHook, bridgeHook, farHook, backwardHook, absoluteHook}) {
            auto output = address;
            detour_loongarch_emit(output, address == entry ? 0x02c01c04 : 0x02c03404);
            detour_loongarch_emit(output, 0x4c000020);
        }
        for (auto page : {entry, bridgeHook, farHook, backwardHook, absoluteHook}) {
            valid = valid && mprotect(page, pageSize, PROT_READ | PROT_EXEC) == 0 &&
                FlushInstructionCache(GetCurrentProcess(), page, pageSize);
        }
    }
    Function volatile invoke = reinterpret_cast<Function>(entry);
    for (auto hook : {nearHook, bridgeHook, farHook, backwardHook, absoluteHook}) {
        if (!valid || invoke(0) != 7 || !begin()) {
            valid = false;
            break;
        }
        PVOID alias = entry;
        const auto stagedAttach = DetourAttach(&alias, hook);
        const bool unchangedBeforeCommit = alias == entry && invoke(0) == 7 &&
            detour_loongarch_read(entry) == 0x02c01c04;
        const auto attachAbort = DetourTransactionAbort();
        valid = stagedAttach == NO_ERROR && unchangedBeforeCommit && attachAbort == NO_ERROR &&
            alias == entry && invoke(0) == 7 && detour_loongarch_read(entry) == 0x02c01c04 &&
            permissions(entry) == "r-xp" && begin();
        if (!valid) break;
        const auto attach = DetourAttach(&alias, hook);
        valid = DetourTransactionCommit() == NO_ERROR && attach == NO_ERROR;
        if (!valid) break;
        PVOID thunk = nullptr;
        const bool inHole = reinterpret_cast<ULONG_PTR>(alias) - reinterpret_cast<ULONG_PTR>(hole) < granularity;
        bool encoding = inHole && DetourCopyInstruction(nullptr, nullptr, entry, &thunk, nullptr);
        if (encoding && hook == nearHook) {
            encoding = thunk == hook;
        } else if (encoding) {
            encoding = reinterpret_cast<ULONG_PTR>(thunk) - reinterpret_cast<ULONG_PTR>(hole) < granularity;
        }
        if (encoding && hook == bridgeHook) {
            PVOID target = nullptr;
            encoding = DetourCopyInstruction(nullptr, nullptr, thunk, &target, nullptr) && target == hook;
        } else if (encoding && hook == absoluteHook) {
            auto pc = static_cast<PBYTE>(thunk);
            encoding = (detour_loongarch_read(pc) & 0xfe00001f) == 0x1400000c &&
                detour_loongarch_read(pc + 4 * sizeof(ULONG)) == 0x4c000180;
        } else if (encoding && hook != nearHook) {
            auto pc = static_cast<PBYTE>(thunk);
            encoding = (detour_loongarch_read(pc) >> 25) == 0x0f &&
                (detour_loongarch_read(pc + sizeof(ULONG)) & 0xfc0003ff) == 0x4c000180;
        }
        const bool intercepted = encoding && invoke(0) == 13 && reinterpret_cast<Function>(alias)(0) == 7;
        const auto installedAlias = alias;
        const auto installedInstruction = detour_loongarch_read(entry);
        if (!begin()) return false;
        const auto stagedDetach = DetourDetach(&alias, hook);
        const auto detachAbort = DetourTransactionAbort();
        const bool unchangedAfterAbort = stagedDetach == NO_ERROR && detachAbort == NO_ERROR &&
            alias == installedAlias && detour_loongarch_read(entry) == installedInstruction &&
            invoke(0) == 13 && permissions(entry) == "r-xp";
        if (!begin()) return false;
        const auto detach = DetourDetach(&alias, hook);
        if (DetourTransactionCommit() != NO_ERROR || detach != NO_ERROR) return false;
        valid = intercepted && unchangedAfterAbort && alias == entry && invoke(0) == 7 &&
            detour_loongarch_read(entry) == 0x02c01c04;
    }
    if (absoluteHook && munmap(absoluteHook, pageSize) != 0) valid = false;
    return munmap(mapping, bytes) == 0 && valid;
}

static bool checkLoongPcJumpLimits()
{
    constexpr LONG64 highReach = LONG64{1} << 37;
    constexpr LONG64 lowReach = LONG64{1} << 17;
    constexpr LONG64 lower = -highReach - lowReach;
    constexpr LONG64 upper = highReach - lowReach;
    ULONG words[2] = {};
    auto code = reinterpret_cast<PBYTE>(words);
    for (const auto delta : {lower - 4, lower, -lowReach - 4, -lowReach, lowReach - 4, lowReach,
                             upper - 4, upper, LONG64{2}}) {
        words[0] = words[1] = 0;
        auto output = code;
        auto target = reinterpret_cast<PBYTE>(reinterpret_cast<ULONG_PTR>(code) + delta);
        const bool encoded = detour_loongarch_pc_jump(output, target, 12);
        const bool inRange = delta >= lower && delta < upper && delta % 4 == 0;
        if (encoded != inRange) return false;
        if (!encoded) {
            if (output != code || words[0] != 0 || words[1] != 0) return false;
            continue;
        }
        const auto high = static_cast<LONG64>(((words[0] >> 5) & 0xfffff) ^ 0x80000) - 0x80000;
        const auto low = static_cast<LONG64>(((words[1] >> 10) & 0xffff) ^ 0x8000) - 0x8000;
        if (output != code + sizeof(words) || (words[0] & 0xfe00001f) != 0x1e00000c ||
            (words[1] & 0xfc0003ff) != 0x4c000180 || high * (1 << 18) + low * 4 != delta) return false;
    }
    return true;
}

static bool checkLoongRejectedEntries()
{
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto code = static_cast<ULONG *>(VirtualAlloc(nullptr, pageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!code) return false;
    constexpr ULONG traps[] = {0x002a0000, 0x002a7fff, 0x002a8000, 0x002affff, 0x002b0000, 0x002b7fff,
                               0x002b8000, 0x002bffff, 0x00011480, 0x00019480, 0x00019080};
    ULONG instructions[ARRAYSIZE(traps) + 16];
    memcpy(instructions, traps, sizeof(traps));
    for (ULONG selector = 0; selector < 16; ++selector) {
        instructions[ARRAYSIZE(traps) + selector] = 0x48000200 | (selector << 5);
    }
    memcpy(code, instructions, sizeof(instructions));
    DWORD previous = 0;
    bool valid = VirtualProtect(code, pageSize, PAGE_EXECUTE_READ, &previous);
    for (size_t index = 0; valid && index < ARRAYSIZE(instructions); ++index) {
        auto entry = code + index;
#ifdef DETOURS_LOONGARCH_LBT_JISCR0
        if (instructions[index] == 0x48000200 && detour_loongarch_allows_jiscr0()) continue;
#endif
        ULONG copy = 0;
        PVOID target = entry;
        LONG extra = -1;
        valid = !DetourCopyInstruction(nullptr, nullptr, entry, &target, &extra) &&
            GetLastError() == ERROR_INVALID_BLOCK && target == DETOUR_INSTRUCTION_TARGET_NONE && extra == 0 &&
            !DetourCopyInstruction(&copy, nullptr, entry, nullptr, nullptr) &&
            GetLastError() == ERROR_INVALID_BLOCK && copy == 0 &&
            DetourCopyInstruction(entry, nullptr, entry, nullptr, nullptr) == entry + 1 && begin();
        if (!valid) break;
        PVOID alias = entry;
        PVOID *failed = nullptr;
        rejectNextExecutableMapping = true;
        const auto attach = DetourAttach(&alias, reinterpret_cast<PVOID>(loongReadLink));
        const auto commit = DetourTransactionCommitEx(&failed);
        const bool allocationNotAttempted = rejectNextExecutableMapping.exchange(false);
        valid = allocationNotAttempted && attach == ERROR_INVALID_BLOCK && commit == attach &&
            failed == &alias && alias == entry && *entry == instructions[index] && permissions(entry) == "r-xp";
    }
    return VirtualFree(code, pageSize, MEM_RELEASE) && valid;
}

static bool checkLoongJirlEncodings()
{
    constexpr ULONG untouched = 0xdeadbeef;
    for (ULONG base = 0; base < 32; ++base) {
        for (ULONG link = 0; link < 32; ++link) {
            for (ULONG displacement : {0u, 1u, 0xffffu, 0x8000u, 0x7fffu}) {
                ULONG instruction = 0x4c000000 | (displacement << 10) | (base << 5) | link;
                ULONG output[] = {untouched, untouched, untouched, untouched, untouched, untouched};
                PVOID target = nullptr;
                LONG extra = -1;
                const auto next = DetourCopyInstruction(output, nullptr, &instruction, &target, &extra);
                if (target != DETOUR_INSTRUCTION_TARGET_DYNAMIC) return false;
                if (link != 0 && base == link) {
                    if (next || extra || GetLastError() != ERROR_INVALID_BLOCK) return false;
                    for (const auto word : output) if (word != untouched) return false;
                } else {
                    if (next != &instruction + 1 || (link ? extra != 4 && extra != 8 && extra != 16 : extra != 0))
                        return false;
                    const auto last = static_cast<unsigned>(extra) / sizeof(ULONG);
                    if (output[last] != (instruction & ~31u) || output[last + 1] != untouched) return false;
                }
            }
        }
    }
    return true;
}

static bool checkLoongIndirectLink()
{
    const auto pageSize = static_cast<size_t>(getpagesize());
    constexpr size_t farDistance = (1u << 21) + 256;
    const auto bytes = farDistance + pageSize;
    auto code = static_cast<ULONG *>(VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!code) return false;
    auto source = code + 16;
    auto farCode = code + farDistance / sizeof(ULONG);
    source[0] = 0x4c000085;
    source[1] = 0x4c000084;
    source[2] = 0x4c000480;
    source[8] = 0x02c09404;
    source[9] = 0x4c000020;
    PVOID target = nullptr;
    LONG extra = 0;
    const bool copied = DetourCopyInstruction(code, nullptr, source, &target, &extra) == source + 1 &&
        target == DETOUR_INSTRUCTION_TARGET_DYNAMIC && extra == sizeof(ULONG) && code[1] == 0x4c000080;
    const bool copiedFar = DetourCopyInstruction(farCode, nullptr, source, &target, &extra) == source + 1 &&
        target == DETOUR_INSTRUCTION_TARGET_DYNAMIC && extra == 2 * sizeof(ULONG) && farCode[2] == 0x4c000080;
    const bool rejected = !DetourCopyInstruction(code + 5, nullptr, source + 1, &target, &extra) &&
        GetLastError() == ERROR_INVALID_BLOCK && target == DETOUR_INSTRUCTION_TARGET_DYNAMIC && code[5] == 0;
    const bool inPlace = DetourCopyInstruction(source, nullptr, source, &target, &extra) == source + 1 &&
        target == DETOUR_INSTRUCTION_TARGET_DYNAMIC && extra == 0 && source[0] == 0x4c000085 &&
        DetourCopyInstruction(source + 1, nullptr, source + 1, &target, &extra) == source + 2 &&
        target == DETOUR_INSTRUCTION_TARGET_DYNAMIC && extra == 0 && source[1] == 0x4c000084 &&
        source[2] == 0x4c000480;
    const bool copiedTail = DetourCopyInstruction(code + 8, nullptr, source + 2, &target, &extra) == source + 3 &&
        target == DETOUR_INSTRUCTION_TARGET_DYNAMIC && extra == 0 && code[8] == source[2];
    DWORD previous = 0;
    bool valid = copied && copiedFar && rejected && inPlace && copiedTail &&
        VirtualProtect(code, bytes, PAGE_EXECUTE_READ, &previous) &&
        FlushInstructionCache(GetCurrentProcess(), code, bytes);
    using Invoke = ULONG_PTR (*)(ULONG_PTR (*)());
    if (valid) {
        const auto expected = reinterpret_cast<ULONG_PTR>(source + 1);
        valid = reinterpret_cast<Invoke>(code)(loongReadLink) == expected &&
            reinterpret_cast<Invoke>(farCode)(loongReadLink) == expected;
        const auto tail = reinterpret_cast<LoongIndirectFunction>(code + 8);
        valid = valid && tail(source + 7) == 37;
    }
    if (valid && begin()) {
        PVOID alias = source;
        const auto hook = static_cast<PVOID>(source + 8);
        Invoke volatile invoke = reinterpret_cast<Invoke>(source);
        const auto expected = reinterpret_cast<ULONG_PTR>(source + 1);
        const auto attach = DetourAttach(&alias, hook);
        valid = DetourTransactionCommit() == NO_ERROR && attach == NO_ERROR;
        if (valid) {
            const bool intercepted = invoke(loongReadLink) == 37 &&
                reinterpret_cast<Invoke>(alias)(loongReadLink) == expected;
            if (!begin()) return false;
            const auto detach = DetourDetach(&alias, hook);
            valid = DetourTransactionCommit() == NO_ERROR && detach == NO_ERROR && intercepted &&
                alias == source && source[0] == 0x4c000085 && invoke(loongReadLink) == expected &&
                permissions(source) == "r-xp";
        }
    } else {
        valid = false;
    }
    const auto sameRegisterEntry = reinterpret_cast<LoongIndirectFunction>(source + 1);
    const auto sameRegisterTarget = static_cast<PVOID>(source + 9);
    const auto sameRegisterLink = reinterpret_cast<ULONG_PTR>(source + 2);
    if (valid && sameRegisterEntry(sameRegisterTarget) == sameRegisterLink && begin()) {
        PVOID alias = source + 1;
        PVOID *failed = nullptr;
        rejectNextExecutableMapping = true;
        const auto attach = DetourAttach(&alias, reinterpret_cast<PVOID>(loongReadLink));
        const auto commit = DetourTransactionCommitEx(&failed);
        const auto allocationNotAttempted = rejectNextExecutableMapping.exchange(false);
        valid = allocationNotAttempted && attach == ERROR_INVALID_BLOCK && commit == attach && failed == &alias &&
            alias == source + 1 && source[1] == 0x4c000084 && permissions(source) == "r-xp" &&
            sameRegisterEntry(sameRegisterTarget) == sameRegisterLink;
    } else {
        valid = false;
    }
    if (valid && begin()) {
        const auto entry = static_cast<PVOID>(source + 2);
        LoongIndirectFunction volatile invoke = reinterpret_cast<LoongIndirectFunction>(entry);
        const auto hook = reinterpret_cast<PVOID>(loongIndirectReplacement);
        loongOriginal = entry;
        const auto attach = DetourAttach(&loongOriginal, hook);
        if (DetourTransactionCommit() == NO_ERROR && attach == NO_ERROR) {
            const bool intercepted = invoke(source + 7) == 38;
            valid = begin() && DetourDetach(&loongOriginal, hook) == NO_ERROR &&
                DetourTransactionCommit() == NO_ERROR && intercepted && loongOriginal == entry &&
                source[2] == 0x4c000480 && invoke(source + 7) == 37;
        } else {
            valid = false;
        }
    } else {
        valid = false;
    }
    return VirtualFree(code, bytes, MEM_RELEASE) && valid;
}

static bool checkLoongIndirectLinkLimits()
{
    constexpr ptrdiff_t reach = 1 << 21;
    constexpr ptrdiff_t word = sizeof(ULONG);
    constexpr ptrdiff_t deltas[] = {-reach - word, -reach, reach - word, reach};
    const auto pageSize = static_cast<size_t>(getpagesize());
    const auto bytes = 2 * reach + 3 * pageSize;
    auto mapping = static_cast<PBYTE>(VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!mapping) return false;
    auto center = mapping + reach + pageSize;
    PBYTE entries[ARRAYSIZE(deltas)] = {};
    bool valid = true;
    for (size_t index = 0; index < ARRAYSIZE(deltas); ++index) {
        auto source = center + index * 64;
        auto output = source;
        detour_loongarch_emit(output, 0x4c000085);
        auto entry = output - deltas[index];
        entries[index] = entry;
        const auto linkWords = index == 0 ? 2 : 1;
        PVOID target = nullptr;
        LONG extra = -1;
        valid = DetourCopyInstruction(entry, nullptr, source, &target, &extra) == output &&
            target == DETOUR_INSTRUCTION_TARGET_DYNAMIC && extra == linkWords * word &&
            detour_loongarch_read(entry + linkWords * word) == 0x4c000080 && valid;
    }
    DWORD previous = 0;
    valid = valid && VirtualProtect(mapping, bytes, PAGE_EXECUTE_READ, &previous) &&
        FlushInstructionCache(GetCurrentProcess(), mapping, bytes);
    using Invoke = ULONG_PTR (*)(ULONG_PTR (*)());
    for (size_t index = 0; valid && index < ARRAYSIZE(deltas); ++index) {
        const auto expected = reinterpret_cast<ULONG_PTR>(center + index * 64 + word);
        valid = reinterpret_cast<Invoke>(entries[index])(loongReadLink) == expected;
    }
    return VirtualFree(mapping, bytes, MEM_RELEASE) && valid;
}

static bool checkLoongSelfBranches()
{
    ULONG code[20] = {0x50000000, 0x54000000, 0x40000080};
    PVOID target = nullptr;
    LONG extra = -1;
    const bool direct = DetourCopyInstruction(code + 8, nullptr, code, &target, &extra) == code + 1 &&
        target == code && extra == 0 && code[8] == code[0];
    const ULONG linkLoad = 0x18000001 | ((static_cast<ULONG>(-10) & 0xfffff) << 5);
    const bool link = DetourCopyInstruction(code + 12, nullptr, code + 1, &target, &extra) == code + 2 &&
        target == code + 1 && extra == sizeof(ULONG) && code[12] == linkLoad && code[13] == 0x53ffffff;
    const bool conditional = DetourCopyInstruction(code + 16, nullptr, code + 2, &target, &extra) == code + 3 &&
        target == code + 2 && extra == 0 && code[16] == code[2];
    return direct && link && conditional;
}

static bool checkLoongDirectLink()
{
    constexpr size_t reach = 1u << 21;
    constexpr size_t branchReach = 1u << 27;
    const auto pageSize = static_cast<size_t>(getpagesize());
    constexpr size_t linkReach = 1u << 17;
    const auto bytes = branchReach + 2 * linkReach + 2 * pageSize;
    auto mapping = static_cast<PBYTE>(VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!mapping) return false;
    auto source = mapping;
    auto target = mapping + 32;
    auto near = mapping + 64;
    auto far = mapping + reach + 8;
    auto output = source;
    detour_loongarch_emit(output, detour_loongarch_branch(0x54000000, target - source, 26));
    detour_loongarch_emit(output, 0x4c0000a0);
    output = target;
    detour_loongarch_emit(output, 0x00150024);
    detour_loongarch_emit(output, 0x4c000020);
    const auto checkPlan = [](PBYTE destination, PBYTE instruction, size_t expected) {
        ULONG before[5];
        memcpy(before, destination, sizeof(before));
        SetLastError(ERROR_INVALID_PARAMETER);
        return detour_loongarch_copy_size(destination, instruction) == expected &&
            GetLastError() == ERROR_INVALID_PARAMETER && memcmp(before, destination, sizeof(before)) == 0;
    };
    PVOID reported = nullptr;
    LONG extra = 0;
    const bool compact = checkPlan(near, source, 2 * sizeof(ULONG)) &&
        DetourCopyInstruction(near, nullptr, source, &reported, &extra) == source + 4 &&
        reported == target && extra == sizeof(ULONG);
    const bool expanded = checkPlan(far, source, 3 * sizeof(ULONG)) &&
        DetourCopyInstruction(far, nullptr, source, &reported, &extra) == source + 4 &&
        reported == target && extra == 2 * sizeof(ULONG);
    const ULONG originalBranch = detour_loongarch_read(source);
    const bool inPlace = DetourCopyInstruction(source, nullptr, source, &reported, &extra) == source + 4 &&
        reported == target && extra == 0 && detour_loongarch_read(source) == originalBranch &&
        detour_loongarch_read(source + 4) == 0x4c0000a0;
    constexpr size_t linkBytes = 2 * sizeof(ULONG);
    auto limit = target + branchReach - linkBytes;
    auto overflow = limit + 4 * sizeof(ULONG);
    const bool viaLink = checkPlan(overflow, source, linkBytes + sizeof(ULONG)) &&
        DetourCopyInstruction(overflow, nullptr, source, &reported, &extra) == source + 4 &&
        reported == target && extra == linkBytes && detour_loongarch_read(overflow + linkBytes) == 0x4c001c20;
    const bool atLimit = checkPlan(limit, source, linkBytes + sizeof(ULONG)) &&
        DetourCopyInstruction(limit, nullptr, source, &reported, &extra) == source + 4 &&
        reported == target && extra == linkBytes && detour_loongarch_read(limit + linkBytes) == 0x50000200;
    auto positiveSource = mapping + branchReach + 128;
    auto positiveTarget = positiveSource + 256;
    output = positiveSource;
    detour_loongarch_emit(output, detour_loongarch_branch(0x54000000, positiveTarget - positiveSource, 26));
    detour_loongarch_emit(output, 0x4c0000a0);
    output = positiveTarget;
    detour_loongarch_emit(output, 0x00150024);
    detour_loongarch_emit(output, 0x4c000020);
    auto positiveLimit = positiveTarget - branchReach + sizeof(ULONG) - linkBytes;
    auto positiveOverflow = positiveLimit - 4 * sizeof(ULONG);
    const bool positiveViaLink = checkPlan(positiveOverflow, positiveSource, linkBytes + sizeof(ULONG)) &&
        DetourCopyInstruction(positiveOverflow, nullptr, positiveSource, &reported, &extra) == positiveSource + 4 &&
        reported == positiveTarget && extra == linkBytes && detour_loongarch_read(positiveOverflow + linkBytes) == 0x4c00fc20;
    const bool atPositiveLimit =
        checkPlan(positiveLimit, positiveSource, linkBytes + sizeof(ULONG)) &&
        DetourCopyInstruction(positiveLimit, nullptr, positiveSource, &reported, &extra) == positiveSource + 4 &&
        reported == positiveTarget && extra == linkBytes &&
        detour_loongarch_read(positiveLimit + linkBytes) == 0x53fffdff;
    const int displacements[] = {-131072, 131068, -131076, 131072};
    auto edgeSource = mapping + linkReach + pageSize;
    auto edgeCopy = mapping + bytes - 256;
    bool edges = true;
    for (size_t index = 0; index < ARRAYSIZE(displacements); ++index) {
        auto entry = edgeSource + index * 32;
        auto copy = edgeCopy + index * 32;
        auto landing = entry + 4 + displacements[index];
        output = entry;
        detour_loongarch_emit(output, detour_loongarch_branch(0x54000000, landing - entry, 26));
        detour_loongarch_emit(output, 0x4c0000a0);
        output = landing;
        detour_loongarch_emit(output, 0x00150024);
        detour_loongarch_emit(output, 0x4c000020);
        if (index < 2) {
            edges = edges && checkPlan(copy, entry, linkBytes + 4) &&
                DetourCopyInstruction(copy, nullptr, entry, &reported, &extra) == entry + 4 &&
                reported == landing && extra == linkBytes;
        } else {
            edges = edges && checkPlan(copy, entry, 0) && !DetourCopyInstruction(copy, nullptr, entry, &reported, &extra) &&
                GetLastError() == ERROR_INVALID_BLOCK && reported == landing && !extra && !detour_loongarch_read(copy);
        }
    }
    DWORD previous = 0;
    const auto expected = reinterpret_cast<ULONG_PTR>(source + 4);
    const bool valid = edges && compact && expanded && inPlace && viaLink && atLimit &&
        positiveViaLink && atPositiveLimit &&
        VirtualProtect(mapping, bytes, PAGE_EXECUTE_READ, &previous) &&
        FlushInstructionCache(GetCurrentProcess(), mapping, bytes) && loongInvokeDirectLink(source) == expected &&
        loongInvokeDirectLink(near) == expected && loongInvokeDirectLink(far) == expected &&
        loongInvokeDirectLink(limit) == expected && loongInvokeDirectLink(overflow) == expected &&
        loongInvokeDirectLink(positiveOverflow) == reinterpret_cast<ULONG_PTR>(positiveSource + sizeof(ULONG)) &&
        loongInvokeDirectLink(positiveLimit) == reinterpret_cast<ULONG_PTR>(positiveSource + sizeof(ULONG)) &&
        loongInvokeDirectLink(edgeCopy) == reinterpret_cast<ULONG_PTR>(edgeSource + 4) &&
        loongInvokeDirectLink(edgeCopy + 32) == reinterpret_cast<ULONG_PTR>(edgeSource + 36);
    return VirtualFree(mapping, bytes, MEM_RELEASE) && valid;
}

static int loongMarker()
{
    return 91;
}

#ifdef DETOURS_LOONGARCH_LBT_JISCR0
static bool checkLoongJiscrZero()
{
    constexpr ULONG words[] = {0x48000200, 0x48000600, 0x4bfffe1f, 0x48000210, 0x4bfffe0f};
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto code = static_cast<ULONG *>(VirtualAlloc(nullptr, pageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!code) return false;
    memcpy(code, words, sizeof(words));
    DWORD previous;
    bool valid = VirtualProtect(code, pageSize, PAGE_EXECUTE_READ, &previous) &&
        FlushInstructionCache(GetCurrentProcess(), code, sizeof(words));
    for (size_t index = 0; valid && index < ARRAYSIZE(words); ++index) {
        auto entry = code + index;
        ULONG copy[2] = {0, 0xdeadbeef};
        for (auto destination : {static_cast<ULONG *>(nullptr), entry, &copy[0]}) {
            PVOID target = nullptr;
            LONG extra = -1;
            valid = DetourCopyInstruction(destination, nullptr, entry, &target, &extra) == entry + 1 &&
                target == DETOUR_INSTRUCTION_TARGET_DYNAMIC && !extra && valid;
        }
        PVOID trampoline = entry;
        auto hook = reinterpret_cast<PVOID>(loongMarker);
        if (!valid || copy[0] != words[index] || copy[1] != 0xdeadbeef || !begin() ||
            DetourAttach(&trampoline, hook) != NO_ERROR || DetourTransactionCommit() != NO_ERROR) {
            valid = false;
            break;
        }
        const bool installed = trampoline != entry && *static_cast<ULONG *>(trampoline) == words[index] &&
            reinterpret_cast<int (*)()>(entry)() == 91;
        valid = begin() && DetourDetach(&trampoline, hook) == NO_ERROR && DetourTransactionCommit() == NO_ERROR &&
            trampoline == entry && !memcmp(code, words, sizeof(words)) && installed;
    }
    return VirtualFree(code, pageSize, MEM_RELEASE) && valid;
}
#endif

template <typename Check>
static bool checkLoongInstalledEntry(PBYTE entry, Check check)
{
    PVOID trampoline = entry;
    const auto original = detour_loongarch_read(entry);
    const auto hook = reinterpret_cast<PVOID>(loongMarker);
    if (!check(entry) || !begin() || DetourAttach(&trampoline, hook) != NO_ERROR ||
        DetourTransactionCommit() != NO_ERROR) return false;
    const bool installed = reinterpret_cast<int (*)()>(entry)() == 91 && check(static_cast<PBYTE>(trampoline));
    return begin() && DetourDetach(&trampoline, hook) == NO_ERROR && DetourTransactionCommit() == NO_ERROR &&
        trampoline == entry && detour_loongarch_read(entry) == original && check(entry) && installed;
}

static bool checkLoongSameRegisterCallPair()
{
    constexpr int offsets[] = {0, 1, -1, 32767, -32768};
    constexpr size_t stride = 32;
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto code = static_cast<ULONG *>(VirtualAlloc(nullptr, pageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!code) return false;
    for (size_t index = 0; index < ARRAYSIZE(offsets); ++index) {
        auto entry = code + index * stride;
        auto callee = entry + 8;
        for (auto sequence : {entry, entry + 16}) {
            const auto addressWords = static_cast<ULONG>(callee - sequence - offsets[index]);
            sequence[0] = 0x18000001 | ((addressWords & 0xfffff) << 5);
            sequence[1] = 0x4c000021 | ((static_cast<ULONG>(offsets[index]) & 0xffff) << 10);
            sequence[2] = 0x4c0000a0;
        }
        callee[0] = 0x00150024;
        callee[1] = 0x4c000020;
    }
    DWORD previous = 0;
    bool valid = VirtualProtect(code, pageSize, PAGE_EXECUTE_READ, &previous) &&
        FlushInstructionCache(GetCurrentProcess(), code, ARRAYSIZE(offsets) * stride * sizeof(ULONG));
    for (size_t index = 0; valid && index < ARRAYSIZE(offsets); ++index) {
        auto entry = code + index * stride;
        auto clone = entry + 16;
        valid = entry[1] == clone[1] && loongInvokeDirectLink(clone) == reinterpret_cast<ULONG_PTR>(clone + 2) &&
            checkLoongInstalledEntry(reinterpret_cast<PBYTE>(entry), [entry](PBYTE callable) {
                return loongInvokeDirectLink(callable) == reinterpret_cast<ULONG_PTR>(entry + 2);
            });
    }
    return VirtualFree(code, pageSize, MEM_RELEASE) && valid;
}

extern "C" ULONG_PTR loongBareRaInvoke(PVOID, ULONG_PTR, ULONG_PTR, ULONG_PTR, unsigned);
extern "C" ULONG loongBareRaEntries[], loongBareRaTarget[];
asm(".pushsection .text\n.p2align 2\n"
    ".globl loongBareRaInvoke, loongBareRaEntries, loongBareRaTarget\n"
    "loongBareRaInvoke: or $a5,$ra,$zero\n"
    "or $ra,$a1,$zero\nxor $t0,$a2,$a4\nor $t1,$a3,$zero\njirl $zero,$a0,0\n"
    "loongBareRaEntries:\n"
    ".irp words,0,1,-1,32767,-32768\n"
    ".word 0x4c000021 | ((\\words & 0xffff) << 10)\nbreak 0\n.endr\n"
    "loongBareRaTarget: bne $t0,$a2,.LloongBadScratch\nbne $t1,$a3,.LloongBadScratch\n"
    "or $a0,$ra,$zero\njirl $zero,$a5,0\n"
    ".LloongBadScratch: or $a0,$zero,$zero\njirl $zero,$a5,0\n.popsection\n");

#ifdef DETOURS_LOONGARCH_OLDWORLD_TRAP
static volatile sig_atomic_t loongTrapHits, loongOtherTraps;
alignas(16) static unsigned char loongAltStack[1 << 17];
static volatile sig_atomic_t loongAltStackHits;

static void loongTestDispatcher(int number, siginfo_t *info, void *context)
{
    if (DetourDispatchLoongTrap(number, info, context)) {
        ++loongTrapHits;
        const auto address = reinterpret_cast<uintptr_t>(&number);
        loongAltStackHits += address - reinterpret_cast<uintptr_t>(loongAltStack) < sizeof(loongAltStack);
    }
    else if (info && info->si_code <= 0) ++loongOtherTraps;
    else _exit(93);
}
#endif

static bool checkLoongBareRaExecution([[maybe_unused]] bool assisted = false)
{
    constexpr int displacements[] = {0, 4, -4, 131068, -131072};
    bool passed = true;
    for (size_t index = 0; index < ARRAYSIZE(displacements); ++index) {
        auto entry = loongBareRaEntries + index * 2;
        const auto instruction = *entry;
        const auto base = reinterpret_cast<ULONG_PTR>(loongBareRaTarget) - displacements[index];
        const auto link = reinterpret_cast<ULONG_PTR>(entry + 1);
        const auto invoke = [base](PVOID target, unsigned corrupt) {
            return loongBareRaInvoke(target, base, 0x123456789abcdef0ULL, 0xfedcba9876543210ULL, corrupt);
        };
        if (invoke(entry, 0) != link || invoke(entry, 1) != 0 || !begin()) return false;
        PVOID trampoline = entry;
        const auto hook = reinterpret_cast<PVOID>(loongMarker);
        const auto attach =
#ifdef DETOURS_LOONGARCH_OLDWORLD_TRAP
            assisted ? DetourAttachLoongTrap(&trampoline, hook, loongTestDispatcher) :
#endif
            DetourAttach(&trampoline, hook);
        if (attach != NO_ERROR) {
            std::printf("bare JIRL ra,ra,%d: original and scratch control OK; attach error=%ld\n",
                        displacements[index], static_cast<long>(attach));
            if (DetourTransactionAbort() != NO_ERROR) return false;
            passed = false;
            continue;
        }
        if (DetourTransactionCommit() != NO_ERROR) return false;
        const bool correct = reinterpret_cast<int (*)()>(entry)() == 91 && invoke(trampoline, 0) == link;
        if (!begin() || DetourDetach(&trampoline, hook) != NO_ERROR || DetourTransactionCommit() != NO_ERROR ||
            trampoline != entry || *entry != instruction || invoke(entry, 0) != link || !correct) return false;
    }
    return passed;
}

#ifdef DETOURS_LOONGARCH_OLDWORLD_TRAP
struct LoongAliasFixture {
    ULONG *entries;
    ULONG_PTR (*invoke)(PVOID, ULONG_PTR);
    PVOID landing;
};
extern "C" const LoongAliasFixture loongAliasFixtures[28];
asm(".pushsection .data.rel.ro,\"aw\",@progbits\n.balign 8\n.globl loongAliasFixtures\nloongAliasFixtures:\n"
    ".irp reg,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31\n"
    ".quad .LaliasEntry\\reg,.LaliasInvoke\\reg,.LaliasTarget\\reg\n.pushsection .text\n.balign 4\n"
    ".LaliasEntry\\reg:\n.irp offset,0,1,-1,32767,-32768\n"
    ".word 0x4c000000 | (\\reg << 5) | \\reg | ((\\offset & 0xffff) << 10)\nbreak 0\n.endr\n"
    ".LaliasInvoke\\reg: addi.d $sp,$sp,-32\nst.d $ra,$sp,0\nst.d $r\\reg,$sp,8\n"
    ".if \\reg == 14\nor $r15,$a0,$zero\nor $r\\reg,$a1,$zero\njirl $zero,$r15,0\n"
    ".else\nor $r14,$a0,$zero\nor $r\\reg,$a1,$zero\njirl $zero,$r14,0\n.endif\n"
    ".LaliasTarget\\reg: st.d $r\\reg,$sp,16\nld.d $r\\reg,$sp,8\nld.d $ra,$sp,0\nld.d $a0,$sp,16\n"
    "addi.d $sp,$sp,32\njirl $zero,$ra,0\n.popsection\n.endr\n.popsection\n");

extern "C" ULONG loongSpEntries[], loongSpLanding[];
extern "C" ULONG_PTR loongSpInvoke(PVOID, ULONG_PTR);
asm(".pushsection .text\n.p2align 2\n.globl loongSpEntries,loongSpLanding,loongSpInvoke\n"
    "loongSpEntries:\n.irp offset,0,1,-1,32767,-32768\n.word 0x4c000063 | ((\\offset & 0xffff) << 10)\nbreak 0\n.endr\n"
    "loongSpInvoke: or $t0,$sp,$zero\nor $sp,$a1,$zero\njirl $zero,$a0,0\n"
    "loongSpLanding: or $a0,$sp,$zero\nor $sp,$t0,$zero\njirl $zero,$ra,0\n.popsection\n");

static bool checkLoongAlias(const LoongAliasFixture &fixture)
{
    constexpr int offsets[] = {0, 4, -4, 131068, -131072};
    const auto hook = reinterpret_cast<PVOID>(loongMarker);
    for (size_t index = 0; index < ARRAYSIZE(offsets); ++index) {
        const auto entry = fixture.entries + index * 2;
        const auto instruction = *entry;
        const auto link = reinterpret_cast<ULONG_PTR>(entry + 1);
        const auto base = reinterpret_cast<ULONG_PTR>(fixture.landing) - offsets[index];
        PVOID trampoline = entry;
        if (fixture.invoke(entry, base) != link || !begin() ||
            DetourAttachLoongTrap(&trampoline, hook, loongTestDispatcher) || DetourTransactionCommit()) return false;
        const auto former = trampoline;
        if (reinterpret_cast<int (*)()>(entry)() != 91 || fixture.invoke(trampoline, base) != link ||
            !begin() || DetourDetach(&trampoline, hook) || DetourTransactionCommit() ||
            trampoline != entry || *entry != instruction || fixture.invoke(entry, base) != link) return false;
        ucontext_t context{};
        siginfo_t info{};
        info.si_code = TRAP_BRKPT;
        info.si_addr = former;
        context.uc_mcontext.__pc = reinterpret_cast<uintptr_t>(former);
        if (DetourDispatchLoongTrap(SIGTRAP, &info, &context)) return false;
    }
    return true;
}

static bool checkLoongAltStackAlias(struct sigaction action)
{
    stack_t stack{}, previous{};
    stack.ss_sp = loongAltStack;
    stack.ss_size = sizeof(loongAltStack);
    if (sigaltstack(&stack, &previous)) return false;
    auto reject = [] {
        PVOID entry = loongSpEntries;
        return begin() && DetourAttachLoongTrap(&entry, reinterpret_cast<PVOID>(loongMarker), loongTestDispatcher) ==
            ERROR_INVALID_BLOCK && !DetourTransactionAbort();
    };
    bool valid = reject();
    action.sa_flags |= SA_ONSTACK;
    if (sigaction(SIGTRAP, &action, nullptr)) valid = false;
    stack_t disabled{};
    disabled.ss_flags = SS_DISABLE;
    valid = valid && !sigaltstack(&disabled, nullptr) && reject() && !sigaltstack(&stack, nullptr) &&
        checkLoongAlias({loongSpEntries, loongSpInvoke, loongSpLanding}) && loongAltStackHits == 5;
    return sigaltstack(&previous, nullptr) == 0 && valid;
}

extern "C" ULONG loongTpEntries[], loongTpLanding[], loongTpMiss[];
extern "C" ULONG_PTR loongTpInvoke(PVOID, ULONG_PTR);
asm(".pushsection .text\n.p2align 2\n.globl loongTpEntries,loongTpLanding,loongTpInvoke\n"
    "loongTpEntries:\n.irp offset,0,1,-1,32767,-32768\n.word 0x4c000042 | ((\\offset & 0xffff) << 10)\nbreak 0\n.endr\n"
    "loongTpInvoke: or $a2,$sp,$zero\nor $a3,$ra,$zero\nor $a4,$a0,$zero\n"
    "addi.d $a5,$zero,238\naddi.d $a6,$zero,717\nor $a7,$a5,$zero\nor $t1,$a6,$zero\n"
    "or $t0,$tp,$zero\nor $tp,$a1,$zero\njirl $zero,$a0,0\n"
    "loongTpLanding: or $a0,$tp,$zero\nb 1f\n.globl loongTpMiss\n"
    "loongTpMiss: bne $a0,$a4,2f\nbne $tp,$a1,2f\naddi.d $a0,$zero,73\n"
    "1: bne $sp,$a2,2f\nbne $ra,$a3,2f\nbne $a7,$a5,2f\nbne $t1,$a6,2f\nb 3f\n"
    "2: or $a0,$zero,$zero\n3: or $tp,$t0,$zero\njirl $zero,$ra,0\n.popsection\n");
static thread_local volatile sig_atomic_t loongTpMarker, loongTpHits;

static void loongRequireTls(int number, siginfo_t *info, void *context)
{
    auto &frame = static_cast<ucontext_t *>(context)->uc_mcontext;
    if (reinterpret_cast<uintptr_t>(__builtin_thread_pointer()) != frame.__gregs[12] ||
        (loongTpMarker != 731 && loongTpMarker != 917)) _exit(95);
    if (!DetourDispatchLoongTrap(number, info, context)) _exit(96);
    ++loongTpHits;
}

struct LoongTpCall { PVOID trampoline; ULONG_PTR base, link; };

static void *loongTpWorker(void *argument)
{
    const auto call = static_cast<LoongTpCall *>(argument);
    loongTpMarker = 917;
    if (loongTpInvoke(call->trampoline, call->base) != 73 || loongTpHits || DetourSetLoongTpThread(TRUE) ||
        loongTpInvoke(call->trampoline, call->base) != call->link || loongTpHits != 1) return argument;
    return nullptr;
}

static bool checkLoongStandaloneCopies()
{
    struct sigaction action{}, previous{};
    stack_t stack{}, previousStack{};
    stack.ss_sp = loongAltStack;
    stack.ss_size = sizeof(loongAltStack);
    action.sa_sigaction = loongTestDispatcher;
    action.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&action.sa_mask);
    if (sigaltstack(&stack, &previousStack) || sigaction(SIGTRAP, &action, &previous)) return false;
    DETOUR_LOONG_COPY pool[64]{}, excess{};
    for (auto &copy : pool) {
        if (DetourCreateLoongTrapCopy(&copy, loongBareRaEntries, DETOUR_LOONG_COPY_JIRL, loongTestDispatcher, nullptr)) return false;
    }
    if (DetourCreateLoongTrapCopy(&excess, loongBareRaEntries, DETOUR_LOONG_COPY_JIRL, loongTestDispatcher, nullptr) !=
        ERROR_NOT_ENOUGH_MEMORY || excess.entry || excess.token) return false;
    auto stale = pool[0];
    if (DetourReleaseLoongTrapCopy(&pool[0]) ||
        DetourCreateLoongTrapCopy(&pool[0], loongBareRaEntries, DETOUR_LOONG_COPY_JIRL, loongTestDispatcher, nullptr)) return false;
    stale.entry = pool[0].entry;
    if (DetourReleaseLoongTrapCopy(&stale) != ERROR_INVALID_HANDLE) return false;
    for (auto &copy : pool) if (DetourReleaseLoongTrapCopy(&copy) || DetourReleaseLoongTrapCopy(&copy) != ERROR_INVALID_HANDLE) return false;
    DETOUR_LOONG_COPY retired{};
    const auto run = [&](ULONG *entries, PVOID landing, auto invoke, bool tp) {
        constexpr int offsets[] = {0, 4, -4, 131068, -131072};
        for (size_t index = 0; index < ARRAYSIZE(offsets); ++index) {
            auto source = entries + index * 2;
            const auto before = *source;
            const auto base = reinterpret_cast<ULONG_PTR>(landing) - offsets[index];
            const auto expected = reinterpret_cast<ULONG_PTR>(source + 1);
            DETOUR_LOONG_COPY copy{};
            if (invoke(source, base) != expected || DetourCreateLoongTrapCopy(&copy, source,
                tp ? DETOUR_LOONG_COPY_TP : DETOUR_LOONG_COPY_JIRL, tp ? loongRequireTls : loongTestDispatcher,
                tp ? loongTpMiss : nullptr) || !copy.entry || !copy.token || *source != before ||
                permissions(copy.entry) != "r-xp" || (retired.token && DetourReleaseLoongTrapCopy(&retired) != ERROR_INVALID_HANDLE)) return false;
            if (tp && (DetourSetLoongTpThread(FALSE) || invoke(copy.entry, base) != 73 || DetourSetLoongTpThread(TRUE))) return false;
            if (invoke(copy.entry, base) != expected) return false;
            retired = copy;
            if (DetourReleaseLoongTrapCopy(&copy) || copy.entry || copy.token || !permissions(retired.entry).empty() ||
                *source != before || invoke(source, base) != expected) return false;
            siginfo_t info{};
            ucontext_t context{};
            info.si_code = TRAP_BRKPT;
            info.si_addr = static_cast<PBYTE>(retired.entry) + (tp ? 44 : 0);
            context.uc_mcontext.__pc = reinterpret_cast<uintptr_t>(info.si_addr);
            if (DetourDispatchLoongTrap(SIGTRAP, &info, &context)) return false;
        }
        return true;
    };
    bool valid = run(loongBareRaEntries, loongBareRaTarget, [](PVOID entry, ULONG_PTR base) {
        return loongBareRaInvoke(entry, base, 0x123456789abcdef0ULL, 0xfedcba9876543210ULL, 0);
    }, false);
    for (const auto &fixture : loongAliasFixtures) valid = valid && run(fixture.entries, fixture.landing, fixture.invoke, false);
    valid = valid && run(loongSpEntries, loongSpLanding, loongSpInvoke, false);
    action.sa_sigaction = loongRequireTls;
    loongTpMarker = 731;
    valid = valid && !sigaction(SIGTRAP, &action, nullptr) && run(loongTpEntries, loongTpLanding, loongTpInvoke, true) &&
        !DetourSetLoongTpThread(FALSE) && loongTrapHits == 150 && loongTpHits == 5;
    std::printf("independent JIRL copies: %d ordinary, %d TP\n", (int)loongTrapHits, (int)loongTpHits);
    return sigaction(SIGTRAP, &previous, nullptr) == 0 && !sigaltstack(&previousStack, nullptr) && valid;
}

static bool checkLoongTpExecution()
{
    struct sigaction action{}, previous{};
    action.sa_sigaction = loongRequireTls;
    action.sa_flags = SA_SIGINFO;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGTRAP, &action, &previous)) return false;
    loongTpMarker = 731;
    if (DetourSetLoongTpThread(TRUE)) return false;
    const auto hook = reinterpret_cast<PVOID>(loongMarker);
    PVOID candidate = loongTpEntries;
    if (!begin() || DetourAttachLoongTpTrap(&candidate, hook, loongRequireTls, nullptr) != ERROR_INVALID_PARAMETER ||
        DetourTransactionAbort() || !begin() ||
        DetourAttachLoongTpTrap(&candidate, hook, loongRequireTls, candidate) != ERROR_INVALID_BLOCK ||
        DetourTransactionAbort()) return false;
    for (unsigned attempt = 0; attempt < 65; ++attempt) {
        if (!begin() || DetourAttachLoongTpTrap(&candidate, hook, loongRequireTls, loongTpMiss) ||
            DetourTransactionAbort() || candidate != loongTpEntries) return false;
    }
    const int offsets[] = {0, 4, -4, 131068, -131072};
    bool passed = true;
    for (size_t index = 0; index < ARRAYSIZE(offsets); ++index) {
        auto entry = loongTpEntries + 2 * index;
        const auto instruction = *entry;
        const auto base = reinterpret_cast<ULONG_PTR>(loongTpLanding) - offsets[index];
        const auto link = reinterpret_cast<ULONG_PTR>(entry + 1);
        PVOID trampoline = entry;
        if (loongTpInvoke(entry, base) != link || loongTpMarker != 731 || !begin()) return false;
        const auto result = DetourAttachLoongTpTrap(&trampoline, hook, loongRequireTls, loongTpMiss);
        if (result) {
            std::printf("TP JIRL %+d: original OK; attach error=%ld\n", offsets[index], static_cast<long>(result));
            if (DetourTransactionAbort() || trampoline != entry || *entry != instruction) return false;
            passed = false;
            continue;
        }
        if (DetourTransactionCommit() || reinterpret_cast<int (*)()>(entry)() != 91) return false;
        LoongTpCall call{trampoline, base, link};
        pthread_t worker;
        void *workerResult;
        if (pthread_create(&worker, nullptr, loongTpWorker, &call)) return false;
        const bool linked = loongTpInvoke(trampoline, base) == link;
        if (pthread_join(worker, &workerResult) || workerResult || !linked) return false;
        if (!index) {
            for (unsigned attempt = 0; attempt < 65; ++attempt) {
                if (pthread_create(&worker, nullptr, loongTpWorker, &call) ||
                    pthread_join(worker, &workerResult) || workerResult) return false;
            }
            const auto child = fork();
            if (!child) _exit(loongTpInvoke(trampoline, base) == 73 && !DetourSetLoongTpThread(TRUE) &&
                              loongTpInvoke(trampoline, base) == link ? 0 : 1);
            int status;
            if (child < 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) return false;
            if (DetourSetLoongTpThread(FALSE) || loongTpInvoke(trampoline, base) != 73 || DetourSetLoongTpThread(TRUE)) return false;
        }
        if (!begin() || DetourDetach(&trampoline, hook) || DetourTransactionCommit() || trampoline != entry ||
            *entry != instruction || loongTpInvoke(entry, base) != link || loongTpMarker != 731) return false;
        std::printf("TP JIRL %+d: registered links, unregistered continuation and restored entry OK\n", offsets[index]);
    }
    return !DetourSetLoongTpThread(FALSE) && !sigaction(SIGTRAP, &previous, nullptr) && passed && loongTpHits == 5;
}

static bool checkLoongAssistedRa()
{
    struct sigaction action{}, previous{}, current{};
    action.sa_sigaction = loongTestDispatcher;
    action.sa_flags = SA_SIGINFO;
    sigemptyset(&action.sa_mask);
    PVOID entry = loongBareRaEntries;
    auto hook = reinterpret_cast<PVOID>(loongMarker);
    if (!begin() || DetourAttachLoongTrap(&entry, hook, loongTestDispatcher) != ERROR_INVALID_OPERATION ||
        DetourTransactionAbort() || sigaction(SIGTRAP, &action, &previous)) return false;
    sigset_t block, saved;
    sigemptyset(&block);
    sigaddset(&block, SIGTRAP);
    bool valid = !pthread_sigmask(SIG_BLOCK, &block, &saved) && begin() &&
        DetourAttachLoongTrap(&entry, hook, loongTestDispatcher) == ERROR_INVALID_OPERATION &&
        !DetourTransactionAbort() && !pthread_sigmask(SIG_SETMASK, &saved, nullptr);
    alignas(4) static const ULONG excluded[] = {0x4c000042u, 0x4c000063u};
    for (const auto &instruction : excluded) {
        PVOID unsupported = const_cast<ULONG *>(&instruction);
        valid = valid && begin() && DetourAttachLoongTrap(&unsupported, hook, loongTestDispatcher) == ERROR_INVALID_BLOCK &&
            !DetourTransactionAbort();
    }
    valid = valid && begin() && DetourAttach(&entry, hook) == ERROR_INVALID_BLOCK && !DetourTransactionAbort();
    for (unsigned index = 0; valid && index < 65; ++index)
        valid = begin() && DetourAttachLoongTrap(&entry, hook, loongTestDispatcher) == NO_ERROR &&
            !DetourTransactionAbort() && entry == loongBareRaEntries;
    valid = valid && raise(SIGTRAP) == 0 && checkLoongBareRaExecution(true) && loongTrapHits == 5;
    for (const auto &fixture : loongAliasFixtures) valid = valid && checkLoongAlias(fixture);
    valid = valid && loongTrapHits == 145 && checkLoongAltStackAlias(action) && loongTrapHits == 150 &&
        loongOtherTraps == 1 && !sigaction(SIGTRAP, nullptr, &current) && current.sa_sigaction == loongTestDispatcher;
    std::printf("assisted JIRL: %d registered traps, %d unrelated signals\n", (int)loongTrapHits, (int)loongOtherTraps);
    return sigaction(SIGTRAP, &previous, nullptr) == 0 && valid;
}
#endif

static bool checkLoongAssertions()
{
    for (ULONG first = 0; first < 32; ++first) {
        for (ULONG second = 0; second < 32; ++second) {
            for (ULONG opcode : {0x00010000u, 0x00018000u}) {
                ULONG source = opcode | (first << 5) | (second << 10);
                ULONG destination = 0xdeadbeef;
                PVOID target = &source;
                LONG extra = -1;
                const auto next = DetourCopyInstruction(&destination, nullptr, &source, &target, &extra);
                if (target != DETOUR_INSTRUCTION_TARGET_NONE || extra != 0) return false;
                if (first == second && opcode == 0x00010000) {
                    if (next != &source + 1 || destination != source) return false;
                } else if (next || destination != 0xdeadbeef || GetLastError() != ERROR_INVALID_BLOCK) return false;
            }
        }
    }
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto code = static_cast<ULONG *>(VirtualAlloc(nullptr, pageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!code) return false;
    code[0] = 0x00011080;
    code[1] = 0x4c000020;
    DWORD previous = 0;
    const bool valid = VirtualProtect(code, pageSize, PAGE_EXECUTE_READ, &previous) &&
        FlushInstructionCache(GetCurrentProcess(), code, 2 * sizeof(ULONG)) &&
        checkLoongInstalledEntry(reinterpret_cast<PBYTE>(code), [](PBYTE entry) {
            const auto invoke = reinterpret_cast<Function>(entry);
            return invoke(-23) == -23 && invoke(17) == 17;
        });
    return VirtualFree(code, pageSize, MEM_RELEASE) && valid;
}

static bool checkLoongConditionalExpansion()
{
    constexpr size_t reach = 1u << 22;
    const auto pageSize = static_cast<size_t>(getpagesize());
    const auto bytes = reach + pageSize;
    auto mapping = static_cast<PBYTE>(VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!mapping) return false;
    struct BranchCase {
        ULONG opcode;
        ULONG width;
        ULONG takenMask;
        bool floatingPoint;
    };
    constexpr BranchCase branches[] = {
        {0x58000085, 16, 0x4, false}, {0x5c000085, 16, 0xb, false},
        {0x60000085, 16, 0x3, false}, {0x64000085, 16, 0xc, false},
        {0x68000085, 16, 0x2, false}, {0x6c000085, 16, 0xd, false},
        {0x40000080, 21, 0x2, false}, {0x44000080, 21, 0xd, false},
        {0x48000060, 21, 0x1, true}, {0x48000160, 21, 0x2, true},
    };
    constexpr size_t stride = 128;
    bool valid = true;
    for (size_t index = 0; index < ARRAYSIZE(branches); ++index) {
        const auto &branch = branches[index];
        auto source = mapping + index * stride;
        auto target = source + 16;
        auto near = source + 32;
        auto far = source + reach + 32;
        auto output = source;
        detour_loongarch_emit(output, detour_loongarch_branch(branch.opcode, target - source, branch.width));
        detour_loongarch_emit(output, 0x02c02c04);
        detour_loongarch_emit(output, 0x4c000020);
        output = target;
        detour_loongarch_emit(output, 0x02c05c04);
        detour_loongarch_emit(output, 0x4c000020);
        PVOID reported = nullptr;
        LONG extra = -1;
        valid = DetourCopyInstruction(near, nullptr, source, &reported, &extra) == source + 4 &&
            reported == target && extra == 0 && valid;
        detour_loongarch_jump(near + 4, source + 4);
        valid = DetourCopyInstruction(far, nullptr, source, &reported, &extra) == source + 4 &&
            reported == target && extra == sizeof(ULONG) && valid;
        detour_loongarch_jump(far + 8, source + 4);
    }
    DWORD previous = 0;
    valid = valid && VirtualProtect(mapping, bytes, PAGE_EXECUTE_READ, &previous) &&
        FlushInstructionCache(GetCurrentProcess(), mapping, bytes);
    for (size_t index = 0; valid && index < ARRAYSIZE(branches); ++index) {
        const auto &branch = branches[index];
        auto source = mapping + index * stride;
        const auto check = [&](PBYTE entry) {
            for (int sample = 0; sample < (branch.floatingPoint ? 2 : 4); ++sample) {
                const int expected = (branch.takenMask & (1u << sample)) ? 23 : 11;
                const int result = branch.floatingPoint ? loongInvokeFpBranch(entry, sample) :
                    loongInvokeIntegerBranch(entry, sample - 1, 1);
                if (result != expected) return false;
            }
            return true;
        };
        valid = check(source + 32) && check(source + reach + 32) && checkLoongInstalledEntry(source, check);
    }
    return VirtualFree(mapping, bytes, MEM_RELEASE) && valid;
}

static bool checkLoongConditionalLimits()
{
    constexpr size_t maxReach = 1u << 22;
    const auto bytes = 2 * maxReach + static_cast<size_t>(getpagesize());
    auto mapping = static_cast<PBYTE>(VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!mapping) return false;
    auto source = mapping + maxReach + sizeof(ULONG);
    auto target = source + sizeof(ULONG);
    bool valid = true;
    for (const ULONG width : {16u, 21u}) {
        const ULONG instruction = width == 16 ? 0x58000085 : 0x48000060;
        const ULONG inversion = width == 16 ? (1u << 26) : (1u << 8);
        auto output = source;
        detour_loongarch_emit(output, detour_loongarch_branch(instruction, sizeof(ULONG), width));
        const auto reach = LONG64{1} << (width + 1);
        for (const LONG64 delta : {-reach, reach - 4, -reach - 4, reach}) {
            auto destination = target - delta;
            const bool expanded = delta < -reach || delta >= reach;
            PVOID reported = nullptr;
            LONG extra = -1;
            const ULONG first = expanded ? detour_loongarch_branch(instruction ^ inversion, 8, width)
                                         : detour_loongarch_branch(instruction, delta, width);
            valid = DetourCopyInstruction(destination, nullptr, source, &reported, &extra) == source + 4 &&
                reported == target && extra == (expanded ? 4 : 0) &&
                detour_loongarch_read(destination) == first && valid;
            if (expanded) {
                valid = detour_loongarch_read(destination + 4) ==
                    detour_loongarch_branch(0x50000000, delta - 4, 26) && valid;
            }
        }
    }
    return VirtualFree(mapping, bytes, MEM_RELEASE) && valid;
}

static bool checkLoongPcAddressLimits()
{
    constexpr LONG64 lower = -(LONG64{1} << 31) - 2048;
    constexpr LONG64 upper = (LONG64{1} << 31) - 2048;
    constexpr LONG64 pageReach = LONG64{1} << 31;
    constexpr LONG64 instructionPage = 1 << 12;
    constexpr struct {
        LONG64 delta;
        size_t words;
        bool pageRelative = false;
    } cases[] = {{lower - 1, 4}, {lower, 2}, {lower + 1, 2}, {-2049, 2}, {-2048, 1},
                 {2047, 2}, {2048, 1}, {upper - 1, 2}, {upper, 4},
                 {-(LONG64{1} << 31), 1}, {LONG64{1} << 31, 1},
                 {-(LONG64{1} << 37), 1}, {(LONG64{1} << 37) - (1 << 18), 1},
                 {LONG64{1} << 37, 4}, {1 << 24, 1, true},
                 {-pageReach - instructionPage, 4, true}, {-pageReach, 1, true},
                 {pageReach - instructionPage, 1, true}, {pageReach, 4, true}};
    constexpr size_t stride = 5 * sizeof(ULONG);
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto code = static_cast<PBYTE>(VirtualAlloc(nullptr, pageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!code) return false;
    const auto expectedAddress = [](PBYTE entry, size_t index) {
        auto base = reinterpret_cast<ULONG_PTR>(entry);
        if (cases[index].pageRelative) base &= ~ULONG_PTR{0xfff};
        return base + cases[index].delta;
    };
    bool valid = true;
    for (size_t index = 0; index < ARRAYSIZE(cases); ++index) {
        auto entry = code + index * stride;
        auto address = reinterpret_cast<PBYTE>(expectedAddress(entry, index));
        auto output = entry;
        detour_loongarch_load_pc_address(output, 4, address);
        const auto expectedSize = cases[index].words * sizeof(ULONG);
        valid = valid && output == entry + expectedSize &&
            detour_loongarch_address_size(entry, address) == expectedSize;
        if (cases[index].pageRelative && cases[index].words == 1) {
            valid = valid && (detour_loongarch_read(entry) >> 25) == 0x0d;
        }
        detour_loongarch_emit(output, 0x4c000020);
    }
    DWORD previous = 0;
    valid = valid && VirtualProtect(code, pageSize, PAGE_EXECUTE_READ, &previous) &&
        FlushInstructionCache(GetCurrentProcess(), code, pageSize);
    using ReadAddress = ULONG_PTR (*)();
    for (size_t index = 0; valid && index < ARRAYSIZE(cases); ++index) {
        auto entry = code + index * stride;
        valid = reinterpret_cast<ReadAddress>(entry)() == expectedAddress(entry, index);
    }
    return VirtualFree(code, pageSize, MEM_RELEASE) && valid;
}

static bool checkLoongPcRelativeDistance()
{
    constexpr size_t reach = 1u << 21;
    const auto pageSize = static_cast<size_t>(getpagesize());
    const auto bytes = reach + pageSize;
    auto mapping = static_cast<PBYTE>(VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!mapping) return false;
    auto source = reinterpret_cast<ULONG *>(mapping);
    auto boundary = reinterpret_cast<ULONG *>(mapping + reach);
    auto beyond = boundary + 2;
    source[0] = 0x18000004;
    constexpr ULONG returnInstruction = 0x4c000020;
    LONG extra = -1;
    const bool compact = DetourCopyInstruction(boundary, nullptr, source, nullptr, &extra) == source + 1 &&
        extra == 0 && boundary[0] == 0x19000004;
    boundary[1] = returnInstruction;
    const bool pageRelative = DetourCopyInstruction(beyond, nullptr, source, nullptr, &extra) == source + 1 &&
        extra == 0 && (beyond[0] >> 25) == 0x0d;
    beyond[1] = returnInstruction;
    DWORD previous = 0;
    bool valid = compact && pageRelative && VirtualProtect(mapping + reach, pageSize, PAGE_EXECUTE_READ, &previous) &&
        FlushInstructionCache(GetCurrentProcess(), mapping + reach, pageSize);
    if (valid) {
        using ReadAddress = ULONG_PTR (*)();
        const auto expected = reinterpret_cast<ULONG_PTR>(source);
        valid = reinterpret_cast<ReadAddress>(boundary)() == expected &&
            reinterpret_cast<ReadAddress>(beyond)() == expected;
    }
    return VirtualFree(mapping, bytes, MEM_RELEASE) && valid;
}

static bool checkLoongWidePcRelative()
{
    constexpr size_t distance = 1u << 22;
    const auto pageSize = static_cast<size_t>(getpagesize());
    const auto bytes = distance + pageSize;
    auto mapping = static_cast<PBYTE>(VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!mapping) return false;
    constexpr ULONG opcodes[] = {0x18000000, 0x1a000000, 0x1c000000, 0x1e000000};
    constexpr ULONG offsets[] = {4, 4096, 4096, 262144};
    constexpr size_t stride = 128;
    constexpr ULONG returnInstruction = 0x4c000020;
    bool valid = true;
    for (size_t index = 0; index < ARRAYSIZE(opcodes); ++index) {
        auto source = mapping + index * stride + 64;
        auto output = source;
        detour_loongarch_emit(output, opcodes[index] | 0x01ffffe4);
        detour_loongarch_emit(output, returnInstruction);
        detour_loongarch_emit(output, 0x02c09404);
        for (size_t offset : {size_t{0}, size_t{32}}) {
            auto dest = source + distance + offset;
            const bool reencoded = index == 1 || (index > 1 && offset == 0);
            const LONG expansion = reencoded ? 0 : sizeof(ULONG);
            LONG extra = -1;
            valid = DetourCopyInstruction(dest, nullptr, source, nullptr, &extra) == source + sizeof(ULONG) &&
                extra == expansion && valid;
            output = dest + sizeof(ULONG) + expansion;
            detour_loongarch_emit(output, returnInstruction);
        }
        auto zeroSource = source + 64;
        auto zeroDestination = zeroSource + distance + 4;
        const ULONG discardedAddress = opcodes[index] | 0x01ffffe0;
        output = zeroSource;
        detour_loongarch_emit(output, discardedAddress);
        detour_loongarch_emit(output, returnInstruction);
        LONG extra = -1;
        valid = DetourCopyInstruction(zeroDestination, nullptr, zeroSource, nullptr, &extra) == zeroSource + 4 &&
            extra == 0 && detour_loongarch_read(zeroDestination) == discardedAddress && valid;
        output = zeroDestination + sizeof(ULONG);
        detour_loongarch_emit(output, returnInstruction);
    }
    DWORD previous = 0;
    valid = valid && VirtualProtect(mapping, bytes, PAGE_EXECUTE_READ, &previous) &&
        FlushInstructionCache(GetCurrentProcess(), mapping, bytes);
    using ReadAddress = ULONG_PTR (*)();
    for (size_t index = 0; index < ARRAYSIZE(opcodes) && valid; ++index) {
        auto source = mapping + index * stride + 64;
        auto expected = reinterpret_cast<ULONG_PTR>(source) - offsets[index];
        if (index == 1) expected &= ~ULONG_PTR{0xfff};
        for (auto entry : {source, source + 8, source + 64}) {
            const ULONG original = detour_loongarch_read(entry);
            PVOID reported = source;
            LONG extra = -1;
            valid = DetourCopyInstruction(entry, nullptr, entry, &reported, &extra) == entry + sizeof(ULONG) &&
                reported == DETOUR_INSTRUCTION_TARGET_NONE && extra == 0 &&
                detour_loongarch_read(entry) == original && valid;
        }
        const auto check = [&](PBYTE entry) { return reinterpret_cast<ReadAddress>(entry)() == expected; };
        valid = valid && check(source + distance) && check(source + distance + 32) && checkLoongInstalledEntry(source, check);
        for (auto entry : {source + 64, source + distance + 68}) {
            valid = reinterpret_cast<Function>(entry)(37) == 37 && valid;
        }
    }
    return VirtualFree(mapping, bytes, MEM_RELEASE) && valid;
}

static int loongReplacement(int value)
{
    return reinterpret_cast<Function>(loongOriginal)(value) + 1;
}

static bool checkLoongRelocation(Function function, int expectedZero, int expectedNonzero,
                                 PVOID *usedSlot = nullptr)
{
    Function volatile invoke = function;
    loongOriginal = reinterpret_cast<PVOID>(function);
    const auto hook = reinterpret_cast<PVOID>(loongReplacement);
    if (invoke(0) != expectedZero || invoke(1) != expectedNonzero ||
        !begin() || DetourAttach(&loongOriginal, hook) != NO_ERROR ||
        DetourTransactionCommit() != NO_ERROR) {
        return false;
    }
    if (usedSlot) *usedSlot = loongOriginal;
    const bool intercepted = invoke(0) == expectedZero + 1 && invoke(1) == expectedNonzero + 1;
    return begin() && DetourDetach(&loongOriginal, hook) == NO_ERROR &&
           DetourTransactionCommit() == NO_ERROR && intercepted &&
           invoke(0) == expectedZero && invoke(1) == expectedNonzero;
}

static bool checkLoongFarBranchPlacement(bool backward, bool link = false)
{
    constexpr size_t reach = 1u << 27;
    constexpr size_t granularity = 1u << 16;
    const auto pageSize = static_cast<size_t>(getpagesize());
    const auto bytes = 2 * reach + 2 * granularity;
    auto mapping = static_cast<PBYTE>(mmap(nullptr, bytes, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (mapping == MAP_FAILED) return false;
    const auto start = (reinterpret_cast<ULONG_PTR>(mapping) + granularity - 1) & ~(granularity - 1);
    auto source = reinterpret_cast<PBYTE>(start + reach);
    auto target = backward ? source - reach : source + reach - sizeof(ULONG);
    auto targetPage = backward ? target : source + reach - pageSize;
    const auto targetBytes = backward ? pageSize : 2 * pageSize;
    const auto hole = backward ? source - 2 * granularity : source + 2 * granularity;
    const auto unreachableHole = backward ? source + 2 * granularity : source - 2 * granularity;
    const auto expected = link ? reinterpret_cast<ULONG_PTR>(source + sizeof(ULONG)) : 31;
    const auto invoke = [link](PVOID entry) -> ULONG_PTR {
        return link ? loongInvokeDirectLink(entry) : reinterpret_cast<Function>(entry)(0);
    };
    const auto hook = reinterpret_cast<PVOID>(loongReplacement);
    bool valid = mprotect(source, pageSize, PROT_READ | PROT_WRITE) == 0 &&
        mprotect(targetPage, targetBytes, PROT_READ | PROT_WRITE) == 0 &&
        munmap(unreachableHole, granularity) == 0;
    if (valid) {
        auto output = source;
        const ULONG linkBit = link ? 0x04000000 : 0;
        const auto entryInstruction = detour_loongarch_branch(0x50000000 | linkBit, target - source, 26);
        detour_loongarch_emit(output, entryInstruction);
        if (link) detour_loongarch_emit(output, 0x4c0000a0);
        output = target;
        detour_loongarch_emit(output, link ? 0x00150024 : 0x02c07c04);
        detour_loongarch_emit(output, 0x4c000020);
        valid = entryInstruction == ((backward ? 0x50000200u : 0x53fffdffu) | linkBit) &&
            mprotect(source, pageSize, PROT_READ | PROT_EXEC) == 0 &&
            mprotect(targetPage, targetBytes, PROT_READ | PROT_EXEC) == 0 &&
            FlushInstructionCache(GetCurrentProcess(), source, pageSize) &&
            FlushInstructionCache(GetCurrentProcess(), targetPage, targetBytes) && begin();
        if (valid) {
            loongOriginal = source;
            const auto attach = DetourAttach(&loongOriginal, hook);
            const auto commit = DetourTransactionCommit();
            valid = attach == ERROR_NOT_ENOUGH_MEMORY && commit == attach && loongOriginal == source &&
                permissions(source) == "r-xp" && detour_loongarch_read(source) == entryInstruction &&
                invoke(source) == expected;
        }
        valid = valid && munmap(hole, granularity) == 0;
        if (valid && link) {
            if (!begin()) return false;
            const auto attach = DetourAttach(&loongOriginal, hook);
            valid = DetourTransactionCommit() == NO_ERROR && attach == NO_ERROR;
            if (valid) {
                const bool preserved = invoke(loongOriginal) == expected;
                if (!begin()) return false;
                const auto detach = DetourDetach(&loongOriginal, hook);
                if (DetourTransactionCommit() != NO_ERROR || detach != NO_ERROR) return false;
                valid = preserved && loongOriginal == source && invoke(source) == expected;
            }
        } else if (valid) {
            valid = checkLoongRelocation(reinterpret_cast<Function>(source), 31, 31);
        }
        valid = valid && detour_loongarch_read(source) == entryInstruction;
    }
    return munmap(mapping, bytes) == 0 && valid;
}

static bool checkLoongLinkRelativeSlot()
{
    constexpr size_t reach = 1u << 27, granularity = 1u << 16;
    const auto bytes = 2 * reach + 2 * granularity;
    auto mapping = static_cast<PBYTE>(mmap(nullptr, bytes, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (mapping == MAP_FAILED) return false;
    const auto aligned = (reinterpret_cast<ULONG_PTR>(mapping) + granularity - 1) & ~(granularity - 1);
    auto source = reinterpret_cast<PBYTE>(aligned + reach);
    auto target = source - 2 * granularity + 4;
    auto hole = source + reach - granularity;
    const auto link = reinterpret_cast<ULONG_PTR>(source + 4);
    const auto instruction = detour_loongarch_branch(0x54000000, target - source, 26);
    const auto codeBytes = 3 * granularity;
    bool valid = !mprotect(source - 2 * granularity, codeBytes, PROT_READ | PROT_WRITE) && !munmap(hole, granularity);
    if (valid) {
        auto output = source;
        detour_loongarch_emit(output, instruction);
        detour_loongarch_emit(output, 0x4c0000a0);
        output = target;
        detour_loongarch_emit(output, 0x00150024);
        detour_loongarch_emit(output, 0x4c000020);
        valid = !mprotect(source - 2 * granularity, codeBytes, PROT_READ | PROT_EXEC) &&
            FlushInstructionCache(GetCurrentProcess(), source - 2 * granularity, codeBytes) &&
            loongInvokeDirectLink(source) == link && begin();
    }
    if (valid) {
        PVOID alias = source;
        auto hook = reinterpret_cast<PVOID>(loongMarker);
        auto result = DetourAttach(&alias, hook);
        valid = DetourTransactionCommit() == NO_ERROR && result == NO_ERROR;
        if (valid) {
            auto slot = static_cast<PBYTE>(alias);
            const bool preserved = reinterpret_cast<ULONG_PTR>(slot) - reinterpret_cast<ULONG_PTR>(hole) < granularity &&
                detour_loongarch_read(slot + detour_loongarch_address_size(slot, source + 4)) == 0x4e000020 &&
                loongInvokeDirectLink(source) == 91 && loongInvokeDirectLink(alias) == link;
            if (!begin()) return false;
            result = DetourDetach(&alias, hook);
            valid = DetourTransactionCommit() == NO_ERROR && result == NO_ERROR && preserved && alias == source &&
                detour_loongarch_read(source) == instruction && loongInvokeDirectLink(source) == link;
        }
    }
    return !munmap(mapping, bytes) && valid;
}

static bool checkLoongPartialTrampolineRegion(bool backward)
{
    constexpr size_t granularity = 1u << 16;
    constexpr size_t reach = 1u << 27;
    const auto pageSize = static_cast<size_t>(getpagesize());
    const auto bytes = 2 * reach + 3 * granularity;
    auto mapping = static_cast<PBYTE>(mmap(nullptr, bytes, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (mapping == MAP_FAILED) return false;
    const auto aligned = (reinterpret_cast<ULONG_PTR>(mapping) + granularity - 1) & ~(granularity - 1);
    auto center = reinterpret_cast<PBYTE>(aligned + reach);
    auto source = center + granularity / 2;
    auto sourcePage = reinterpret_cast<PBYTE>(reinterpret_cast<ULONG_PTR>(source) & ~(pageSize - 1));
    auto hole = backward ? center - reach : center + reach;
    bool valid = mprotect(sourcePage, pageSize, PROT_READ | PROT_WRITE) == 0 && munmap(hole, granularity) == 0;
    if (valid) {
        auto output = source;
        constexpr ULONG branch = 0x40001080;
        detour_loongarch_emit(output, branch);
        detour_loongarch_emit(output, 0x02c07c04);
        detour_loongarch_emit(output, 0x4c000020);
        output = source + 4 * sizeof(ULONG);
        detour_loongarch_emit(output, 0x02c09404);
        detour_loongarch_emit(output, 0x4c000020);
        valid = mprotect(sourcePage, pageSize, PROT_READ | PROT_EXEC) == 0 &&
            FlushInstructionCache(GetCurrentProcess(), source, 6 * sizeof(ULONG));
        if (valid) {
            const auto previousRetain = DetourSetRetainRegions(TRUE);
            PVOID firstSlot = nullptr;
            PVOID secondSlot = nullptr;
            const auto entry = reinterpret_cast<Function>(source);
            valid = checkLoongRelocation(entry, 37, 31, &firstSlot) &&
                reinterpret_cast<ULONG_PTR>(firstSlot) - reinterpret_cast<ULONG_PTR>(hole) < granularity &&
                permissions(firstSlot) == "r-xp" &&
                checkLoongRelocation(entry, 37, 31, &secondSlot) && secondSlot == firstSlot &&
                detour_loongarch_read(source) == branch;
            for (const bool conditional : {false, true}) {
                if (!valid || backward) break;
                auto target = static_cast<PBYTE>(firstSlot) - reach + (conditional ? sizeof(ULONG) : 0);
                auto targetPage = reinterpret_cast<PBYTE>(reinterpret_cast<ULONG_PTR>(target) & ~(pageSize - 1));
                valid = mprotect(sourcePage, pageSize, PROT_READ | PROT_WRITE) == 0 &&
                    mprotect(targetPage, pageSize, PROT_READ | PROT_WRITE) == 0;
                if (valid) {
                    output = source;
                    const ULONG opcode = conditional ? 0x40000080 : 0x50000000;
                    detour_loongarch_emit(output, detour_loongarch_branch(opcode, target - source, conditional ? 21 : 26));
                    output = target;
                    detour_loongarch_emit(output, conditional ? 0x02c09404 : 0x02c07c04);
                    detour_loongarch_emit(output, 0x4c000020);
                    PVOID limitSlot = nullptr;
                    valid = mprotect(sourcePage, pageSize, PROT_READ | PROT_EXEC) == 0 &&
                        mprotect(targetPage, pageSize, PROT_READ | PROT_EXEC) == 0 &&
                        FlushInstructionCache(GetCurrentProcess(), source, sizeof(ULONG)) &&
                        FlushInstructionCache(GetCurrentProcess(), target, 2 * sizeof(ULONG)) &&
                        checkLoongRelocation(entry, conditional ? 37 : 31, 31, &limitSlot) && limitSlot == firstSlot;
                }
            }
            if (valid) {
                auto slot = static_cast<PBYTE>(firstSlot);
                const auto linkBytes = detour_loongarch_address_size(slot, source + sizeof(ULONG));
                auto target = backward ? slot + linkBytes + reach - sizeof(ULONG) : slot + linkBytes - reach;
                auto targetPage = reinterpret_cast<PBYTE>(reinterpret_cast<ULONG_PTR>(target) & ~(pageSize - 1));
                valid = linkBytes == 2 * sizeof(ULONG) &&
                    mprotect(sourcePage, pageSize, PROT_READ | PROT_WRITE) == 0 &&
                    mprotect(targetPage, pageSize, PROT_READ | PROT_WRITE) == 0;
                if (valid) {
                    const auto instruction = detour_loongarch_branch(0x54000000, target - source, 26);
                    output = source;
                    detour_loongarch_emit(output, instruction);
                    detour_loongarch_emit(output, 0x4c0000a0);
                    output = target;
                    detour_loongarch_emit(output, 0x00150024);
                    detour_loongarch_emit(output, 0x4c000020);
                    const auto expected = reinterpret_cast<ULONG_PTR>(source + sizeof(ULONG));
                    valid = mprotect(sourcePage, pageSize, PROT_READ | PROT_EXEC) == 0 &&
                        mprotect(targetPage, pageSize, PROT_READ | PROT_EXEC) == 0 &&
                        FlushInstructionCache(GetCurrentProcess(), source, 2 * sizeof(ULONG)) &&
                        FlushInstructionCache(GetCurrentProcess(), target, 2 * sizeof(ULONG)) &&
                        loongInvokeDirectLink(source) == expected && begin();
                    if (valid) {
                        const auto hook = reinterpret_cast<PVOID>(loongReplacement);
                        const auto attach = DetourAttach(&loongOriginal, hook);
                        valid = DetourTransactionCommit() == NO_ERROR && attach == NO_ERROR;
                        if (valid) {
                            const bool preserved = loongOriginal == slot &&
                                detour_loongarch_read(slot + linkBytes) == (backward ? 0x53fffdff : 0x50000200) &&
                                loongInvokeDirectLink(loongOriginal) == expected;
                            if (!begin()) return false;
                            const auto detach = DetourDetach(&loongOriginal, hook);
                            if (DetourTransactionCommit() != NO_ERROR || detach != NO_ERROR) return false;
                            valid = preserved && loongOriginal == source && detour_loongarch_read(source) == instruction &&
                                loongInvokeDirectLink(source) == expected;
                        }
                    }
                }
            }
            for (const auto extraWords : {0, 1, 3}) {
                if (!valid) break;
                const bool conditional = extraWords == 1;
                if (backward && !conditional) continue;
                const bool computesAddress = extraWords == 3;
                auto slot = static_cast<PBYTE>(firstSlot);
                auto edge = backward ? slot + reach : slot - reach + extraWords * sizeof(ULONG);
                auto taken = backward ? edge - 2 * sizeof(ULONG) : edge + 6 * sizeof(ULONG);
                auto codeStart = backward ? taken : edge;
                auto edgePage = reinterpret_cast<PBYTE>(reinterpret_cast<ULONG_PTR>(codeStart) & ~(pageSize - 1));
                auto hook = edge + 4 * sizeof(ULONG);
                const auto span = (static_cast<size_t>(edge + 8 * sizeof(ULONG) - edgePage) + pageSize - 1) & ~(pageSize - 1);
                valid = mprotect(edgePage, span, PROT_READ | PROT_WRITE) == 0;
                if (valid) {
                    output = edge;
                    if (conditional) detour_loongarch_emit(output, detour_loongarch_branch(0x40000080, taken - edge, 21));
                    if (computesAddress) {
                        detour_loongarch_emit(output, 0x1e2468a4);
                        detour_loongarch_emit(output, 0x0343fc84);
                    } else {
                        detour_loongarch_emit(output, 0x02c01c04);
                    }
                    detour_loongarch_emit(output, 0x4c000020);
                    output = hook;
                    detour_loongarch_emit(output, 0x02c03404);
                    detour_loongarch_emit(output, 0x4c000020);
                    if (conditional) {
                        output = taken;
                        detour_loongarch_emit(output, 0x02c04c04);
                        detour_loongarch_emit(output, 0x4c000020);
                    }
                    valid = mprotect(edgePage, span, PROT_READ | PROT_EXEC) == 0 &&
                        FlushInstructionCache(GetCurrentProcess(), codeStart, edge + 8 * sizeof(ULONG) - codeStart) && begin();
                }
                if (valid) {
                    PVOID alias = edge;
                    Function volatile invoke = reinterpret_cast<Function>(edge);
                    const auto attach = DetourAttach(&alias, hook);
                    valid = DetourTransactionCommit() == NO_ERROR && attach == NO_ERROR;
                    if (valid) {
                        const auto restored = reinterpret_cast<Function>(alias);
                        const auto lowAddress = static_cast<int>(reinterpret_cast<ULONG_PTR>(edge) & 0xff);
                        const auto expected = conditional ? 19 : computesAddress ? lowAddress : 7;
                        const auto fallthrough = computesAddress ? lowAddress : 7;
                        const bool redirected = alias == firstSlot && invoke(0) == 13 && restored(0) == expected &&
                            restored(1) == fallthrough;
                        if (!begin()) return false;
                        const auto detach = DetourDetach(&alias, hook);
                        valid = DetourTransactionCommit() == NO_ERROR && detach == NO_ERROR &&
                            redirected && alias == edge && invoke(0) == expected && invoke(1) == fallthrough;
                    }
                }
            }
            DetourSetRetainRegions(FALSE);
            if (loongOriginal != source || !begin() || DetourTransactionCommit() != NO_ERROR) {
                DetourSetRetainRegions(previousRetain);
                return false;
            }
            DetourSetRetainRegions(previousRetain);
            valid = valid && permissions(firstSlot).empty();
            if (valid && !backward) {
                const auto stride = static_cast<PBYTE>(firstSlot) - hole;
                auto rejected = center - reach;
                auto edge = center + (granularity / stride - 1) * stride + 2 * sizeof(ULONG);
                auto edgePage = reinterpret_cast<PBYTE>(reinterpret_cast<ULONG_PTR>(edge) & ~(pageSize - 1));
                auto hook = edge + 4 * sizeof(ULONG);
                valid = munmap(rejected, granularity) == 0 &&
                    mprotect(edgePage, pageSize, PROT_READ | PROT_WRITE) == 0;
                if (valid) {
                    output = edge;
                    detour_loongarch_emit(output, 0x18000004);
                    detour_loongarch_emit(output, 0x0343fc84);
                    detour_loongarch_emit(output, 0x4c000020);
                    output = hook;
                    detour_loongarch_emit(output, 0x02c03404);
                    detour_loongarch_emit(output, 0x4c000020);
                    valid = mprotect(edgePage, pageSize, PROT_READ | PROT_EXEC) == 0 &&
                        FlushInstructionCache(GetCurrentProcess(), edge, output - edge) && begin();
                }
                if (valid) {
                    PVOID alias = edge;
                    Function volatile invoke = reinterpret_cast<Function>(edge);
                    const auto attach = DetourAttach(&alias, hook);
                    valid = DetourTransactionCommit() == NO_ERROR && attach == NO_ERROR;
                    if (valid) {
                        const auto expected = static_cast<int>(reinterpret_cast<ULONG_PTR>(edge) & 0xff);
                        const bool selected = reinterpret_cast<ULONG_PTR>(alias) - reinterpret_cast<ULONG_PTR>(hole) < granularity &&
                            permissions(rejected).empty() && invoke(0) == 13 && reinterpret_cast<Function>(alias)(0) == expected;
                        if (!begin()) return false;
                        const auto detach = DetourDetach(&alias, hook);
                        valid = DetourTransactionCommit() == NO_ERROR && detach == NO_ERROR &&
                            selected && alias == edge && invoke(0) == expected;
                    }
                }
            }
        }
    }
    return munmap(mapping, bytes) == 0 && valid;
}
#endif

#ifdef _DARWIN
#ifdef DETOURS_X64
static decltype(&::write) volatile darwinWriteEntry = &::write;
static PVOID darwinWriteOriginal = reinterpret_cast<PVOID>(&::write);
static unsigned darwinWriteHits;

static ssize_t darwinWriteReplacement(int fd, const void *buffer, size_t size)
{
    ++darwinWriteHits;
    return reinterpret_cast<decltype(&::write)>(darwinWriteOriginal)(fd, buffer, size);
}

static bool checkDarwinSystemWrite()
{
    const auto callback = reinterpret_cast<PVOID>(darwinWriteReplacement);
    auto update = [&](bool attach) {
        if (DetourTransactionBegin() != NO_ERROR) return false;
        auto result = DetourUpdateThread(GetCurrentThread());
        if (result == NO_ERROR) {
            result = attach ? DetourAttach(&darwinWriteOriginal, callback) :
                              DetourDetach(&darwinWriteOriginal, callback);
        }
        if (result == NO_ERROR) return DetourTransactionCommit() == NO_ERROR;
        DetourTransactionAbort();
        return false;
    };

    int pipes[2];
    if (pipe(pipes) != 0) return false;
    auto transfer = [&](char value) {
        char actual = 0;
        return darwinWriteEntry(pipes[1], &value, 1) == 1 &&
               read(pipes[0], &actual, 1) == 1 && actual == value;
    };
    bool valid = false;
    if (transfer('a') && update(true)) {
        const bool intercepted = transfer('b') && darwinWriteHits == 1;
        valid = update(false) && intercepted && transfer('c') && darwinWriteHits == 1;
    }
    close(pipes[0]);
    close(pipes[1]);
    return valid;
}
#endif

static bool checkDarwinWriteExecuteRejection()
{
    const auto size = static_cast<SIZE_T>(getpagesize());
    auto unexpected = VirtualAlloc(nullptr, size, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (unexpected) {
        VirtualFree(unexpected, size, MEM_RELEASE);
        return false;
    }
    if (GetLastError() != ERROR_DYNAMIC_CODE_BLOCKED) return false;

    auto page = VirtualAlloc(nullptr, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!page) return false;
    DWORD previous = 0;
    constexpr vm_prot_t expected = VM_PROT_READ | VM_PROT_EXECUTE;
    const unsigned char patch = 0x5a;
    MEMORY_BASIC_INFORMATION region{};
    vm_prot_t maximum = 0;
    const bool valid = VirtualProtect(page, size, PAGE_EXECUTE_READ, &previous) &&
        previous == PAGE_READWRITE &&
        !DetourVirtualProtectSameExecute(page, size, PAGE_READWRITE, &previous) &&
        GetLastError() == ERROR_DYNAMIC_CODE_BLOCKED && previous == PAGE_READWRITE &&
        permissions(page) == std::to_string(PAGE_EXECUTE_READ) &&
        mach_vm_protect(mach_task_self(), reinterpret_cast<mach_vm_address_t>(page),
                        size, TRUE, expected) == KERN_SUCCESS &&
        CodePatch(page, &patch, sizeof(patch)) && *static_cast<const unsigned char *>(page) == patch &&
        VirtualQuery(page, &region, sizeof(region), &maximum) != 0 &&
        region.Protect == PAGE_EXECUTE_READ && maximum == expected;
    return VirtualFree(page, size, MEM_RELEASE) && valid;
}
#endif

#if defined(_LINUX) && (defined(DETOURS_X86) || defined(DETOURS_X64))
static bool checkX86IndirectRelocation()
{
    const auto pageSize = static_cast<SIZE_T>(getpagesize());
    auto source = static_cast<PBYTE>(mmap(nullptr, pageSize * 2, PROT_READ | PROT_WRITE,
                                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (source == MAP_FAILED) return false;
    auto slot = source + pageSize;
    auto destination = source + 16;
#if defined(DETOURS_X64)
    const auto operand = static_cast<INT32>(slot - (source + 6));
    const auto relocatedOperand = static_cast<INT32>(slot - (destination + 6));
#else
    const auto operand = reinterpret_cast<ULONG_PTR>(slot);
    const auto relocatedOperand = operand;
#endif
    bool valid = mprotect(slot, pageSize, PROT_NONE) == 0;
    for (BYTE modrm : {0x15, 0x25}) {
        if (!valid) break;
        source[0] = 0xff;
        source[1] = modrm;
        memcpy(source + 2, &operand, sizeof(operand));
        PVOID target = nullptr;
        LONG extra = 0;
        valid = DetourCopyInstruction(nullptr, nullptr, source, nullptr, nullptr) == source + 6 &&
                DetourCopyInstruction(destination, nullptr, source, &target, &extra) == source + 6 &&
                target == DETOUR_INSTRUCTION_TARGET_DYNAMIC && extra == 0 &&
                memcmp(destination, source, 2) == 0 &&
                memcmp(destination + 2, &relocatedOperand, sizeof(relocatedOperand)) == 0;
    }
    return munmap(source, pageSize * 2) == 0 && valid;
}

static int sharedPageReplacement(int)
{
    return 41;
}

static bool checkX86SharedPageTransaction()
{
    const auto pageSize = static_cast<SIZE_T>(getpagesize());
    auto page = static_cast<PBYTE>(VirtualAlloc(nullptr, pageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!page) return false;
    constexpr BYTE firstCode[] = {0xb8, 17, 0, 0, 0, 0xc3};
    constexpr BYTE secondCode[] = {0xb8, 29, 0, 0, 0, 0xc3};
    auto secondAddress = page + 32;
    memcpy(page, firstCode, sizeof(firstCode));
    memcpy(secondAddress, secondCode, sizeof(secondCode));
    DWORD previous = 0;
    bool valid = VirtualProtect(page, pageSize, PAGE_EXECUTE_READ, &previous) &&
        FlushInstructionCache(GetCurrentProcess(), page, pageSize);
    const auto hook = reinterpret_cast<PVOID>(sharedPageReplacement);
    Function firstEntry = reinterpret_cast<Function>(page);
    Function secondEntry = reinterpret_cast<Function>(secondAddress);
    PVOID first = page;
    PVOID second = secondAddress;
    const auto unmodified = [&] {
        return first == page && second == secondAddress && permissions(page) == "r-xp" &&
            memcmp(page, firstCode, sizeof(firstCode)) == 0 &&
            memcmp(secondAddress, secondCode, sizeof(secondCode)) == 0;
    };
    const auto attach = [&] {
        return DetourAttach(&first, hook) == NO_ERROR && DetourAttach(&second, hook) == NO_ERROR;
    };
    if (valid && begin()) {
        const bool prepared = attach();
        valid = DetourTransactionAbort() == NO_ERROR && prepared && unmodified();
    } else {
        valid = false;
    }
    if (valid && begin()) {
        const bool prepared = attach();
        const auto commit = DetourTransactionCommit();
        valid = prepared && commit == NO_ERROR && permissions(page) == "r-xp" &&
            firstEntry(0) == 41 && secondEntry(0) == 41 &&
            reinterpret_cast<Function>(first)(0) == 17 && reinterpret_cast<Function>(second)(0) == 29;
    } else {
        valid = false;
    }
    if (first != page || second != secondAddress) {
        if (!begin()) return false;
        const bool detachedFirst = first == page || DetourDetach(&first, hook) == NO_ERROR;
        const bool detachedSecond = second == secondAddress || DetourDetach(&second, hook) == NO_ERROR;
        if (DetourTransactionCommit() != NO_ERROR || !detachedFirst || !detachedSecond) return false;
    }
    valid = valid && unmodified() && firstEntry(0) == 17 && secondEntry(0) == 29;
    return VirtualFree(page, pageSize, MEM_RELEASE) && valid;
}
#endif

#if defined(_LINUX) && defined(DETOURS_X64)
static bool checkX64Rel32Boundary()
{
    BYTE code[48] = {};
    auto source = code + 16;
    source[0] = 0x8b;
    source[1] = 0x05;
    constexpr INT32 upper = INT32_MAX;
    constexpr INT32 lower = INT32_MIN;
    LONG extra = 0;
    memcpy(source + 2, &upper, sizeof(upper));
    const bool rejectsUpper = DetourCopyInstruction(code, nullptr, source, nullptr, &extra) == source + 6 && extra < 0;
    constexpr INT32 upperSource = upper - 16;
    memcpy(source + 2, &upperSource, sizeof(upperSource));
    const bool acceptsUpper = DetourCopyInstruction(code, nullptr, source, nullptr, &extra) == source + 6 &&
        extra == 0 && memcmp(code + 2, &upper, sizeof(upper)) == 0;
    memcpy(source + 2, &lower, sizeof(lower));
    const bool rejectsLower = DetourCopyInstruction(code + 32, nullptr, source, nullptr, &extra) == source + 6 && extra < 0;
    constexpr INT32 lowerSource = lower + 16;
    memcpy(source + 2, &lowerSource, sizeof(lowerSource));
    const bool acceptsLower = DetourCopyInstruction(code + 32, nullptr, source, nullptr, &extra) == source + 6 &&
        extra == 0 && memcmp(code + 34, &lower, sizeof(lower)) == 0;
    return rejectsUpper && acceptsUpper && rejectsLower && acceptsLower;
}

static bool checkX64ShortBranchBoundary()
{
    constexpr SIZE_T distance = SIZE_T{1} << 31;
    const auto bytes = distance + static_cast<SIZE_T>(getpagesize());
    auto low = static_cast<PBYTE>(VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!low) return false;
    auto high = low + distance;
    high[0] = 0xeb;
    high[1] = 3;
    LONG extra = 0;
    const bool rejectsUpper = DetourCopyInstruction(low, nullptr, high, nullptr, &extra) == high + 2 &&
        extra < 0 && low[0] == 0;
    high[1] = 2;
    PVOID target = nullptr;
    const bool copiesUpper = DetourCopyInstruction(low, nullptr, high, &target, &extra) == high + 2 &&
        target == high + 4 && extra == 3 && low[0] == 0xe9;
    INT32 upperOffset = 0;
    memcpy(&upperOffset, low + 1, sizeof(upperOffset));

    low[0] = 0x74;
    low[1] = 3;
    const bool rejectsLower = DetourCopyInstruction(high, nullptr, low, nullptr, &extra) == low + 2 &&
        extra < 0 && high[0] == 0xeb;
    low[1] = 4;
    const bool copiesLower = DetourCopyInstruction(high, nullptr, low, &target, &extra) == low + 2 &&
        target == low + 6 && extra == 4 && high[0] == 0x0f && high[1] == 0x84;
    INT32 lowerOffset = 0;
    memcpy(&lowerOffset, high + 2, sizeof(lowerOffset));
    return VirtualFree(low, bytes, MEM_RELEASE) && rejectsUpper && copiesUpper && upperOffset == INT32_MAX &&
        rejectsLower && copiesLower && lowerOffset == INT32_MIN;
}
#endif

#if defined(DETOURS_MIPS64) || defined(DETOURS_LOONGARCH64) || (defined(_LINUX) && (defined(DETOURS_ARM) || defined(DETOURS_ARM64)))
static bool checkUnreadableRelocation()
{
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto mapping = static_cast<PBYTE>(mmap(nullptr, 2 * pageSize, PROT_READ | PROT_WRITE,
                                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (mapping == MAP_FAILED) return false;
    auto guard = mapping + pageSize;
#ifdef DETOURS_ARM
    ULONG words[] = {0xbf00bf00, 0xf000bf00};
#elif defined(DETOURS_ARM64)
    ULONG words[] = {0xd503201f, 0x90000010};
#else
    ULONG words[] = {0, 0x10000002};
#endif
    auto code = guard - sizeof(words);
    memcpy(code, words, sizeof(words));
    bool valid = mprotect(guard, pageSize, PROT_NONE) == 0 &&
        mprotect(mapping, pageSize, PROT_READ | PROT_EXEC) == 0;
    const auto rejects = [&](PBYTE entry, bool beforeAllocation = true) {
        if (!begin()) return false;
#ifdef DETOURS_ARM
        PVOID pointer = reinterpret_cast<PVOID>(reinterpret_cast<ULONG_PTR>(entry) | 1);
#else
        PVOID pointer = entry;
#endif
        const auto original = pointer;
        PVOID *failed = nullptr;
        rejectNextExecutableMapping = beforeAllocation;
        const auto attach = DetourAttach(&pointer, reinterpret_cast<PVOID>(replacement));
        const auto commit = DetourTransactionCommitEx(&failed);
        const bool allocationNotAttempted = rejectNextExecutableMapping.exchange(false);
        return (!beforeAllocation || allocationNotAttempted) && attach == ERROR_INVALID_BLOCK && commit == attach &&
            failed == &pointer && pointer == original;
    };
#if defined(DETOURS_TEST_MIPS64_R6)
    valid = valid && rejects(code + sizeof(ULONG));
#elif defined(DETOURS_MIPS64) || defined(DETOURS_ARM64)
    valid = valid && rejects(code) && rejects(code + sizeof(ULONG));
#elif defined(DETOURS_ARM)
    valid = valid && rejects(guard - 4) && rejects(guard - 2) && rejects(guard);
#else
    valid = valid && rejects(guard);
#endif
    valid = valid && permissions(code) == "r-xp" && permissions(guard) == "---p" &&
        memcmp(code, words, sizeof(words)) == 0;
    valid = valid && mprotect(mapping, pageSize, PROT_EXEC) == 0 &&
        permissions(code) == "--xp" && rejects(code) && permissions(code) == "--xp" &&
        mprotect(mapping, pageSize, PROT_READ | PROT_EXEC) == 0 && memcmp(code, words, sizeof(words)) == 0;
#ifdef DETOURS_TEST_MIPS64_R6
    if (valid && mprotect(mapping, pageSize, PROT_READ | PROT_WRITE) == 0) {
        words[0] = 0x04180000;
        words[1] = 0x0418fffe;
        memcpy(code, words, sizeof(words));
        auto destination = reinterpret_cast<ULONG *>(code) - 2;
        destination[1] = 0xcafebabe;
        PVOID target = nullptr;
        LONG extra = -1;
        valid = DetourCopyInstruction(destination, nullptr, guard - sizeof(ULONG), &target, &extra) == guard &&
            target == code && extra == 0 && destination[0] == 0x04180001 && destination[1] == 0xcafebabe &&
            mprotect(mapping, pageSize, PROT_READ | PROT_EXEC) == 0 &&
            rejects(code, false) && rejects(guard - sizeof(ULONG), false) &&
            permissions(code) == "r-xp" && permissions(guard) == "---p" && memcmp(code, words, sizeof(words)) == 0;
    } else {
        valid = false;
    }
#endif
#ifdef DETOURS_ARM
    for (const ULONG tail : {0xbf08bf00u, 0xf000bf08u}) {
        if (!valid || mprotect(mapping, pageSize, PROT_READ | PROT_WRITE) != 0) {
            valid = false;
            break;
        }
        words[1] = tail;
        memcpy(code, words, sizeof(words));
        valid = mprotect(mapping, pageSize, PROT_READ | PROT_EXEC) == 0 &&
            rejects(code, false) && permissions(code) == "r-xp" && permissions(guard) == "---p" &&
            memcmp(code, words, sizeof(words)) == 0;
    }
#endif
    return munmap(mapping, 2 * pageSize) == 0 && valid;
}
#endif

#if defined(DETOURS_MIPS64) && __mips_isa_rev >= 2 && !defined(DETOURS_MIPS64_OCTEON)
static bool checkMipsBranch16InstructionCopy()
{
    std::vector<ULONG> words(65544, 0xdeadbeef);
    auto target = words.data() + 32772;
#ifdef DETOURS_TEST_MIPS64_R6
    const ULONG formats[] = {0x49200000, 0x49a00000};
#else
    const ULONG formats[] = {0x49000000};
#endif
    std::vector<ULONG> opcodes;
    for (const auto format : formats) for (unsigned selector = 0; selector < 32; ++selector)
        opcodes.push_back(format | (selector << 16));
#ifdef DETOURS_TEST_MIPS64_R6
    opcodes.push_back(0x04180000);
#endif
    for (const auto opcode : opcodes) for (const int distance : {-3, 3}) {
        auto source = target + distance;
        *source = opcode | static_cast<uint16_t>(target - (source + 1));
        PVOID reported = nullptr;
        LONG extra = -1;
        if (DetourCopyInstruction(nullptr, nullptr, source, &reported, &extra) != source + 1 || reported != target || extra) return false;
        for (const int offset : {-32769, -32768, 32767, 32768}) {
            auto destination = target - 1 - offset;
            *destination = 0xdeadbeef;
            destination[1] = 0xcafebabe;
            const auto next = DetourCopyInstruction(destination, nullptr, source, &reported, &extra);
            if (reported != target || extra || destination[1] != 0xcafebabe) return false;
            if (offset < -32768 || offset > 32767) {
                if (next || GetLastError() != ERROR_INVALID_BLOCK || *destination != 0xdeadbeef) return false;
            } else if (next != source + 1 || *destination != (opcode | static_cast<uint16_t>(offset))) return false;
        }
    }
    return true;
}
#endif

int main(int argc, char **argv)
{
#ifdef DETOURS_LOONGARCH64
    if (argc == 2 && !strcmp(argv[1], "--bare-jirl-execution")) return checkLoongBareRaExecution() ? 0 : 1;
#ifdef DETOURS_LOONGARCH_OLDWORLD_TRAP
    if (argc == 2 && !strcmp(argv[1], "--assisted-jirl-execution")) return checkLoongAssistedRa() ? 0 : 1;
    if (argc == 2 && !strcmp(argv[1], "--tp-jirl-execution")) return checkLoongTpExecution() ? 0 : 1;
    if (argc == 2 && !strcmp(argv[1], "--standalone-jirl-execution")) return checkLoongStandaloneCopies() ? 0 : 1;
#endif
#endif
#ifdef DETOURS_MIPS64_R2_COP2
    if (argc == 2 && !strcmp(argv[1], "--cop2-execution")) return checkMipsCop2Execution();
#endif
    if (argc != 1) {
        std::fprintf(stderr, "Unsupported test arguments for %s\n", argv[0]);
        return 2;
    }
#ifdef DETOURS_MIPS64_R2_COP2
    if (!checkMipsCop2Entries()) {
        std::fputs("R2 COP2 entry transaction failed\n", stderr);
        return 1;
    }
#endif
#if defined(DETOURS_MIPS64) && __mips_isa_rev >= 2 && !defined(DETOURS_MIPS64_OCTEON)
    if (!checkMipsBranch16InstructionCopy()) {
        std::fputs("MIPS64 signed 16-bit branch copy failed\n", stderr);
        return 1;
    }
#endif
#if defined(DETOURS_MIPS64) || defined(DETOURS_LOONGARCH64) || (defined(_LINUX) && (defined(DETOURS_ARM) || defined(DETOURS_ARM64)))
    if (!checkUnreadableRelocation()) {
        std::fputs("Unreadable hook entry was not rejected before touching code\n", stderr);
        return 1;
    }
#endif
#if defined(_LINUX) && defined(DETOURS_X64)
    if (!checkX64Rel32Boundary() || !checkX64ShortBranchBoundary()) {
        std::fputs("X86-64 relocation did not respect signed displacement limits\n", stderr);
        return 1;
    }
#endif
#if (defined(_LINUX) || defined(_DARWIN)) && (defined(DETOURS_X86) || defined(DETOURS_X64))
    if (!checkX86SourceBounds()) {
        std::fputs("X86 attachment did not reject an unreadable entry\n", stderr);
        return 1;
    }
#ifdef DETOURS_X64
    if (!checkX64PatchReads()) {
        std::fputs("Unexpected RIP-relative patch overlap decision\n", stderr);
        return 1;
    }
#endif
#endif
#if defined(_LINUX) && (defined(DETOURS_X86) || defined(DETOURS_X64))
    if (!checkX86RejectedCopies()) {
        std::fputs("X86 relocation accepted a non-equivalent copy\n", stderr);
        return 1;
    }
    if (!checkX86RelocationCapacity()) {
        std::fputs("X86 relocation did not respect its output capacity\n", stderr);
        return 1;
    }
    if (!checkPageEndFiller()) {
        std::fputs("X86 page-end padding check failed\n", stderr);
        return 1;
    }
    if (!checkX86IndirectRelocation()) {
        std::fputs("X86 indirect relocation did not preserve its runtime operand\n", stderr);
        return 1;
    }
    if (!checkX86SharedPageTransaction()) {
        std::fputs("X86 shared-page transaction did not preserve code and protection\n", stderr);
        return 1;
    }
    if (!checkX86Branch(x86InternalBranch) || !checkX86Branch(x86ShortLoop) ||
        !checkX86Branch(x86InternalLoop) || !checkX86Branch(x86LoopFallthrough) ||
        !checkX86Branch(x86PrefixedZeroCount)) {
        std::fputs("X86 trampoline did not preserve short branch behavior\n", stderr);
        return 1;
    }
    if (!checkX86RejectedRelocation(reinterpret_cast<PVOID>(x86IndirectTail))) {
        std::fputs("X86 attachment accepted an unsafe tail relocation\n", stderr);
        return 1;
    }
#endif
#if defined(_LINUX) && defined(DETOURS_X86)
    if (!checkX86AddressOverride()) {
        std::fputs("X86 address override changed the instruction boundary\n", stderr);
        return 1;
    }
    if (!checkX86CallNext()) {
        std::fputs("X86 call-next trampoline did not preserve the original PC\n", stderr);
        return 1;
    }
#endif
#ifdef _DARWIN
#ifdef DETOURS_X64
    if (!checkDarwinSystemWrite()) {
        std::fputs("Darwin libSystem write hook check failed\n", stderr);
        return 1;
    }
#endif
    if (!checkDarwinWriteExecuteRejection()) {
        std::fputs("Darwin write/execute protection check failed\n", stderr);
        return 1;
    }
#endif
#if defined(_LINUX) && defined(DETOURS_ARM)
    alignas(4) USHORT literalLoad[] = {0x4800, 0xbf00, 0x1234, 0x5678};
    alignas(4) USHORT relocated[16] = {};
    PVOID pool = relocated + 16;
    LONG extra = 0;
    if (DetourCopyInstruction(relocated, &pool, literalLoad, nullptr, &extra) != literalLoad + 1 ||
        extra != 4 || pool != relocated + 14 || relocated[0] != 0xf8df ||
        relocated[1] != 24 || relocated[2] != 0x6800) {
        std::fputs("Thumb literal-load relocation failed\n", stderr);
        return 1;
    }
#endif
#if defined(DETOURS_TEST_MIPS64_R6)
    if (!checkFixedWidthInstructionAlignment(0x64820007) || !checkFixedWidthAttachAlignment()) {
        std::fputs("MIPS64 R6 fixed-width alignment check failed\n", stderr);
        return 1;
    }
#elif defined(DETOURS_MIPS64)
    if (std::getenv("DETOURS_TEST_MIPS_INDIRECT_OWN_SLOT")) return checkMipsIndirectOwnSlot() ? 0 : 1;
#ifndef DETOURS_MIPS64_OCTEON
    if (!checkMipsMsaImmediate()) {
        std::fputs("MIPS64 MSA immediate relocation failed\n", stderr);
        return 1;
    }
#endif
    if (!checkMipsIndexedFloat()) {
        std::fputs("MIPS64 indexed floating-point entry was not preserved\n", stderr);
        return 1;
    }
    if (!checkMipsBranchPair(mipsBranchEntry, 20) || !checkMipsBranchPair(mipsLikelyEntry, 13) ||
        !checkMipsBranchPair(mipsIndirectEntry, 9) || !checkMipsBranchPair(mipsIndirectBarrierEntry, 9) ||
        !checkMipsJumps() || !checkMipsLinkAddress() || !checkMipsIndirectOwnSlot() ||
        !checkMipsConditionalLink() || !checkMipsFpBranches() || !checkMipsIntegerBranches() ||
        !checkMipsCrossRegionBranch() || !checkMipsJalxTransaction() || !checkMipsRejectedBranches() || !checkMipsSynci() || !checkMipsBranchesToDelaySlot() ||
        !checkMipsLoadSlotFaults() ||
        !checkMipsBranchPair(mipsSecondBranchEntry, 8, 3)) {
        std::fputs("MIPS64 entry branch or its delay slot was not preserved\n", stderr);
        return 1;
    }
    if (!checkMipsLoadT9()) {
        std::fputs("MIPS64 T9 materialization failed\n", stderr);
        return 1;
    }
    if (!checkMipsExtendedBranches()) {
        std::fputs("MIPS64 extension branch relocation failed\n", stderr);
        return 1;
    }
    if (!checkMipsLastReachableSlot()) {
        std::fputs("MIPS64 last reachable trampoline slot was not handled correctly\n", stderr);
        return 1;
    }
    if (!checkMipsSingleInstructionCopy() || !checkFixedWidthInstructionAlignment(0x24020007) ||
        !checkFixedWidthAttachAlignment()) {
        std::fputs("MIPS64 single-instruction branch copy did not preserve its target\n", stderr);
        return 1;
    }
#endif
#ifdef _LINUX
    if (!checkMapsReadFailure()) {
        std::fputs("Memory map read failure did not report the read error\n", stderr);
        return 1;
    }
    if (!checkFailedThreadIdentity()) {
        std::fputs("Failed thread identity was accepted as a transaction owner\n", stderr);
        return 1;
    }
    if (!checkProtectionConversion()) {
        std::fputs("Memory protection conversion check failed\n", stderr);
        return 1;
    }
    if (!checkCodePatchAcrossPages()) {
        std::fputs("Multi-page code patch check failed\n", stderr);
        return 1;
    }
    if (!checkFixedAddressAllocation()) {
        std::fputs("Occupied address allocation check failed\n", stderr);
        return 1;
    }
#endif
#if defined(_LINUX) || defined(_DARWIN)
    if (!checkAllocationIsolation()) {
        std::fputs("Child process modified parent VirtualAlloc memory\n", stderr);
        return 1;
    }
    MEMORY_BASIC_INFORMATION query = {};
    SetLastError(NO_ERROR);
    if (VirtualQuery(reinterpret_cast<LPCVOID>(target), &query, sizeof(query) - 1) != 0 ||
        GetLastError() != ERROR_INVALID_PARAMETER || query.BaseAddress != nullptr || query.RegionSize != 0) {
        std::fputs("Undersized memory query buffer was accepted or modified\n", stderr);
        return 1;
    }
    PVOID globals = reinterpret_cast<PVOID>(target);
    if (DetourCodeFromPointer(nullptr, &globals) != nullptr || globals != nullptr) {
        std::fputs("Null code pointer left a stale globals output\n", stderr);
        return 1;
    }
    if (!checkPublicRegionAllocation()) {
        std::fputs("Public trampoline region allocation check failed\n", stderr);
        return 1;
    }
    int marker = 0;
    if (!checkConcurrentSetting(DetourSetRetainRegions, BOOL{FALSE}, BOOL{TRUE}) ||
        !checkConcurrentSetting(DetourSetIgnoreTooSmall, BOOL{FALSE}, BOOL{TRUE}) ||
        !checkConcurrentSetting(DetourSetSystemRegionLowerBound, PVOID{nullptr}, static_cast<PVOID>(&marker)) ||
        !checkConcurrentSetting(DetourSetSystemRegionUpperBound, PVOID{nullptr}, static_cast<PVOID>(&marker))) {
        std::fputs("Concurrent configuration check failed\n", stderr);
        return 1;
    }
    if (!checkTransactionOwnership()) {
        std::fputs("Transaction ownership check failed\n", stderr);
        return 1;
    }
#endif
#ifdef DETOURS_LOONGARCH64
#ifdef DETOURS_LOONGARCH_LBT_JISCR0
    if (detour_loongarch_allows_jiscr0() && !checkLoongJiscrZero()) {
        std::fputs("LoongArch LBT JISCR0 transaction failed\n", stderr);
        return 1;
    }
#endif
    if (!checkLoongRejectedEntries() || !checkLoongAssertions() || !checkLoongJirlEncodings() || !checkLoongIndirectLink() ||
        !checkLoongSameRegisterCallPair() ||
        !checkLoongIndirectHook(reinterpret_cast<PBYTE>(loongIndirectEntry)) ||
        !checkLoongFarIndirectHook(false) || !checkLoongFarIndirectHook(true) || !checkLoongEntryThunkPlacement() ||
        !checkLoongPcJumpLimits() ||
        !checkLoongDirectLink() || !checkLoongLinkRelativeSlot() || !checkLoongIndirectLinkLimits() ||
        !checkLoongSelfBranches() || !checkFixedWidthInstructionAlignment(0x18000004) ||
        !checkFixedWidthAttachAlignment() ||
        !checkLoongConditionalExpansion() || !checkLoongConditionalLimits() ||
        !checkLoongPcAddressLimits() || !checkLoongPcRelativeDistance() || !checkLoongWidePcRelative() ||
        !checkLoongRelocation(loongPcRelative, 4, 4) ||
        !checkLoongRelocation(loongConditional, 20, 11) ||
        !checkLoongFarBranchPlacement(false) || !checkLoongFarBranchPlacement(true) ||
        !checkLoongFarBranchPlacement(false, true) || !checkLoongFarBranchPlacement(true, true) ||
        !checkLoongPartialTrampolineRegion(false) || !checkLoongPartialTrampolineRegion(true)) {
        std::fputs("LoongArch64 entry instruction relocation failed\n", stderr);
        return 1;
    }
#endif
    const auto before = permissions();
    const auto hook = reinterpret_cast<PVOID>(replacement);
    if (before.empty() || entry(4) != 14) {
        std::fputs("Baseline check failed\n", stderr);
        return 1;
    }
#if defined(_LINUX) && defined(DETOURS_ARM)
    if (!checkArmStateTargetRejection()) {
        std::fputs("Thumb relocator accepted an ARM-state target\n", stderr);
        return 1;
    }
    if (!checkThumbReturnBranch()) {
        std::fputs("Thumb return branch encoding or literal fallback failed\n", stderr);
        return 1;
    }
    if (!checkThumbWideLiteralLoads() || !checkThumbLiteralPair() || !checkThumbLiteralBranch()) {
        std::fputs("Thumb wide literal relocation changed the load width, sign or address\n", stderr);
        return 1;
    }
    if (!checkThumbTrampoline(thumbInternalBranch, 37, 43)) {
        std::fputs("Thumb trampoline did not redirect an internal branch\n", stderr);
        return 1;
    }
    if (!checkThumbTrampoline(thumbItBlock, 38, 2)) {
        std::fputs("Thumb trampoline split an IT block at the patch boundary\n", stderr);
        return 1;
    }
    if (!checkThumbTrampoline(thumbCallArm, 37, 38)) {
        std::fputs("Thumb trampoline lost an immediate ARM call target or return state\n", stderr);
        return 1;
    }
    if (!checkThumbTrampoline(thumbTailWithPadding, 37, 38) || !checkThumbRejectedTarget(thumbTailWithoutPadding, 38)) {
        std::fputs("Thumb narrow tail branch did not respect the padding boundary\n", stderr);
        return 1;
    }
    if (!checkThumbRejectedTarget(thumbOverlappingLiteral, 0xbf00bf00)) {
        std::fputs("Thumb attachment did not reject an overlapping literal load\n", stderr);
        return 1;
    }
    if (!checkArmDetourInterworking()) {
        std::fputs("Thumb target did not interwork with an ARM-state detour\n", stderr);
        return 1;
    }
#endif
#ifdef _LINUX
    if (!checkOperationAllocationFailure(hook, false, 14)) {
        std::fputs("Failed attach allocation did not roll back\n", stderr);
        return 1;
    }
    if (!checkProtectionRestoreFailure(hook, before)) {
        std::fputs("Transaction protection restore failure check failed\n", stderr);
        return 1;
    }
    if (!checkTrampolineProtectionRestoreFailure(hook)) {
        std::fputs("Trampoline protection recovery check failed\n", stderr);
        return 1;
    }
#endif
#if defined(_LINUX) || defined(_DARWIN)
    DWORD oldProtection = 0;
    SetLastError(NO_ERROR);
    if (DetourVirtualProtectSameExecuteEx(nullptr, reinterpret_cast<PVOID>(target), 1,
                                         PAGE_READONLY, &oldProtection) ||
        GetLastError() != ERROR_INVALID_HANDLE || oldProtection != 0 || permissions() != before) {
        std::fputs("Invalid process handle did not preserve page protection\n", stderr);
        return 1;
    }
    if (!checkUnsupportedThreadRegistration(hook, before)) {
        std::fputs("Unsupported thread registration did not abort the transaction\n", stderr);
        return 1;
    }
    if (!checkConflictingAttachments(hook, before)) {
        std::fputs("Conflicting attachment check failed\n", stderr);
        return 1;
    }
#ifdef DETOURS_ARM64
#ifdef _LINUX
    if (!checkFixedWidthInstructionAlignment(0xd503201f) || !checkFixedWidthInstructionAlignment(0x18000080) ||
        !checkFixedWidthAttachAlignment()) {
        std::fputs("ARM64 instruction alignment was not enforced\n", stderr);
        return 1;
    }
    if (!checkArm64BranchRelocation()) {
        std::fputs("ARM64 conditional branch relocation failed at the direct branch limit\n", stderr);
        return 1;
    }
    if (!checkArm64LiteralRelocation()) {
        std::fputs("ARM64 literal relocation did not preserve the load or X17\n", stderr);
        return 1;
    }
    if (!checkArm64OverlappingLiteral()) {
        std::fputs("ARM64 attachment did not reject a literal overlapping the entry patch\n", stderr);
        return 1;
    }
    if (!checkArm64TailBranch()) {
        std::fputs("ARM64 attachment crossed an indirect tail branch into non-padding code\n", stderr);
        return 1;
    }
    if (!checkArm64Trampoline(arm64LiveX17, 4, 41)) {
        std::fputs("ARM64 trampoline did not preserve X17 across its return branch\n", stderr);
        return 1;
    }
    if (!checkArm64Trampoline(arm64InternalBranches, 0, 37) ||
        !checkArm64Trampoline(arm64InternalBranches, 4, 37)) {
        std::fputs("ARM64 trampoline did not redirect branches within the overwritten prologue\n", stderr);
        return 1;
    }
#endif
    const auto misalignedHook = reinterpret_cast<PVOID>(reinterpret_cast<ULONG_PTR>(hook) + 1);
    PVOID misalignedTarget = reinterpret_cast<PVOID>(reinterpret_cast<ULONG_PTR>(target) + 1);
    const auto rejectsMisalignment = [](PVOID* targetPointer, PVOID detour) {
        if (!begin()) return false;
        const auto install = DetourAttach(targetPointer, detour);
        PVOID* failed = nullptr;
        const auto commit = DetourTransactionCommitEx(&failed);
        return install == ERROR_INVALID_BLOCK && commit == ERROR_INVALID_BLOCK && failed == targetPointer;
    };
    if (!rejectsMisalignment(&original, misalignedHook) ||
        !rejectsMisalignment(&misalignedTarget, hook) || entry(4) != 14) {
        std::fputs("Misaligned ARM64 detour address was not rejected\n", stderr);
        return 1;
    }
#endif
    PVOID self = hook;
    PVOID* failedSelf = nullptr;
    if (!begin() || DetourAttach(&original, hook) != NO_ERROR) return 1;
    const auto selfAttach = DetourAttach(&self, hook);
    const auto selfCommit = DetourTransactionCommitEx(&failedSelf);
    if (selfAttach != ERROR_INVALID_BLOCK || selfCommit != ERROR_INVALID_BLOCK || failedSelf != &self ||
        self != hook || original != reinterpret_cast<PVOID>(target) || entry(4) != 14 ||
        permissions() != before) {
        std::fputs("Self-attachment was not rejected and rolled back\n", stderr);
        return 1;
    }
#endif
    if (!begin() || DetourAttach(&original, hook) != NO_ERROR ||
        DetourTransactionAbort() != NO_ERROR || entry(4) != 14 || permissions() != before) {
        std::fputs("Abort check failed\n", stderr);
        return 1;
    }
#if defined(_LINUX) || defined(_DARWIN)
    if (!begin() || DetourDetach(&original, hook) != ERROR_INVALID_BLOCK ||
        DetourTransactionCommit() != ERROR_INVALID_BLOCK || entry(4) != 14) {
        std::fputs("Unattached target removal was not rejected\n", stderr);
        return 1;
    }
#endif
    if (!begin() || DetourAttach(&original, hook) != NO_ERROR ||
        DetourTransactionCommit() != NO_ERROR || entry(4) != 15 || permissions() != before) {
        std::fputs("Attach check failed\n", stderr);
        return 1;
    }
#if defined(DETOURS_ARM64) && (defined(_LINUX) || defined(_DARWIN))
    if (!begin() || DetourDetach(&original, misalignedHook) != ERROR_INVALID_BLOCK ||
        DetourTransactionCommit() != ERROR_INVALID_BLOCK || entry(4) != 15) {
        std::fputs("Misaligned ARM64 removal did not preserve the hook\n", stderr);
        return 1;
    }
#endif
#ifdef _LINUX
    if (!checkOperationAllocationFailure(hook, true, 15)) {
        std::fputs("Failed detach allocation did not roll back\n", stderr);
        return 1;
    }
#endif
#if defined(_LINUX) || defined(_DARWIN)
    PVOID alias = original;
    if (!begin() || DetourDetach(&alias, hook) != ERROR_INVALID_BLOCK ||
        DetourTransactionCommit() != ERROR_INVALID_BLOCK || original != alias || entry(4) != 15 ||
        !begin() || DetourAttach(&original, hook) != ERROR_INVALID_OPERATION ||
        DetourTransactionCommit() != ERROR_INVALID_OPERATION || original != alias || entry(4) != 15) {
        std::fputs("Active attachment ownership check failed\n", stderr);
        return 1;
    }
    PVOID targetAlias = reinterpret_cast<PVOID>(target);
    for (PVOID *candidate : {&targetAlias, &alias}) {
        const auto previous = *candidate;
        PVOID *failed = nullptr;
        if (!begin() || DetourAttach(candidate, hook) != ERROR_INVALID_OPERATION ||
            DetourTransactionCommitEx(&failed) != ERROR_INVALID_OPERATION || failed != candidate ||
            *candidate != previous || original != alias || entry(4) != 15 || permissions() != before) {
            std::fputs("Active code overlap was not rejected\n", stderr);
            return 1;
        }
    }
#endif
    if (!begin() || DetourDetach(&original, hook) != NO_ERROR ||
        DetourTransactionCommitEx(nullptr) != NO_ERROR || entry(4) != 14 || permissions() != before) {
        std::fputs("Detach check failed\n", stderr);
        return 1;
    }
#ifdef _LINUX
    if (!checkAbortedTrampolineReclamation(hook) || !checkTrampolineReuse(hook)) {
        std::fputs("Trampoline reuse and reclamation check failed\n", stderr);
        return 1;
    }
#endif
}
