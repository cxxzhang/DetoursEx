#include "detours.h"
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

using Entry = ULONG_PTR (*)(ULONG_PTR, const void *);
static Entry original;
static constexpr ULONG slotLoad = 0x8ca20000;
static constexpr ULONG dataWord = 0x12345678;

static ULONG_PTR replacement(ULONG_PTR value, const void *data)
{
    return original(value, data) + 10;
}

static bool recover(Entry function, ULONG_PTR input, ULONG_PTR expected, void *data, ULONG_PTR branchPc)
{
    static void *faultAddress;
    static ULONG_PTR faultPc;
    static size_t pageSize;
    static volatile sig_atomic_t faultSeen;
    const auto child = fork();
    if (child < 0) return false;
    if (!child) {
        faultAddress = data;
        faultPc = branchPc;
        pageSize = getpagesize();
        faultSeen = 0;
        struct sigaction action {};
        action.sa_flags = SA_SIGINFO;
        action.sa_sigaction = +[](int, siginfo_t *info, void *context) {
            const auto &state = static_cast<const ucontext_t *>(context)->uc_mcontext;
            if (faultSeen || info->si_code != SEGV_ACCERR || info->si_addr != faultAddress || state.pc != faultPc)
                _exit(1);
            faultSeen = 1;
            if (mprotect(faultAddress, pageSize, PROT_READ)) _exit(2);
        };
        if (sigemptyset(&action.sa_mask) || sigaction(SIGSEGV, &action, nullptr)) _exit(2);
        const auto value = function(input, data);
        _exit(value == expected && faultSeen == 1 ? 0 : 3);
    }
    int status = 0;
    return waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static int check(Entry entry, ULONG_PTR bit, bool nonzero, const ULONG *saved, size_t size,
                 ULONG_PTR minimumDistance, bool targetsSlot, void *faultData)
{
    const auto matches = [=](Entry function, ULONG_PTR bias, ULONG_PTR branchPc) {
        if (faultData) {
            return branchPc && recover(function, 0, bias + dataWord + (targetsSlot || nonzero ? 0 : 2), faultData, branchPc) &&
                recover(function, bit, bias + dataWord + (targetsSlot || !nonzero ? 0 : 2), faultData, branchPc);
        }
        for (const auto input : {ULONG_PTR{0}, bit, bit >> 1, ~ULONG_PTR{0}}) {
            const bool taken = ((input & bit) != 0) == nonzero;
            const auto expected = targetsSlot ? input + (taken ? 2 : 1) : (taken ? 3 : 1);
            if (function(input, nullptr) != bias + expected) return false;
        }
        return true;
    };
    original = entry;
    auto pointer = reinterpret_cast<PVOID *>(&original);
    const auto hook = reinterpret_cast<PVOID>(replacement);
    const auto code = reinterpret_cast<const void *>(entry);
    const auto source = reinterpret_cast<ULONG_PTR>(entry);
    if (!matches(entry, 0, source)) return 1;
    if (DetourTransactionBegin() || DetourAttach(pointer, hook) || DetourTransactionCommit()) return 2;
    const auto relocated = reinterpret_cast<ULONG_PTR>(original);
    const auto distance = relocated > source ? relocated - source : source - relocated;
    ULONG_PTR branchPc = 0;
    if (faultData && original != entry) {
        ULONG generated[16];
        std::memcpy(generated, reinterpret_cast<const void *>(original), sizeof(generated));
        for (size_t index = 1; index < sizeof(generated) / sizeof(generated[0]); ++index) {
            if (generated[index] == slotLoad && (generated[index - 1] & 0xcc000000) == 0xc8000000) {
                branchPc = relocated + (index - 1) * sizeof(ULONG);
                break;
            }
        }
    }
    const bool hooked = original != entry && distance >= minimumDistance && std::memcmp(code, saved, size) &&
        matches(entry, 10, branchPc) && matches(original, 0, branchPc);
    if (DetourTransactionBegin() || DetourDetach(pointer, hook) || DetourTransactionCommit()) return 4;
    if (!hooked) return 3;
    return original == entry && !std::memcmp(code, saved, size) && matches(entry, 0, source) ? 0 : 5;
}

int main()
{
    constexpr ULONG branches[] = {0xc8850003, 0xd8850003, 0xe8850003, 0xf8850003};
    constexpr size_t stride = 64;
    constexpr size_t branchCount = sizeof(branches) / sizeof(branches[0]);
    constexpr size_t count = 4 * branchCount;
    constexpr size_t size = count * stride;
    auto code = static_cast<char *>(mmap(nullptr, size, PROT_READ | PROT_WRITE,
                                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (code == MAP_FAILED) return 6;
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto data = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (data == MAP_FAILED) return 9;
    std::memcpy(data, &dataWord, sizeof(dataWord));
    if (mprotect(data, pageSize, PROT_NONE)) return 10;
    ULONG bodies[count][6];
    for (size_t index = 0; index < count; ++index) {
        const auto instruction = branches[index % branchCount];
        const bool targetsSlot = (index / branchCount & 1) != 0;
        const bool faults = index >= 2 * branchCount;
        const ULONG body[] = {targetsSlot ? instruction & 0xffff0000 : instruction,
                              faults ? slotLoad : targetsSlot ? 0x64840001u : 0x24020001u,
                              0x03e00008, targetsSlot && !faults ? 0x0080102du : 0u, 0x03e00008, 0x24420002};
        std::memcpy(bodies[index], body, sizeof(body));
        std::memcpy(code + index * stride, body, sizeof(body));
    }
    __builtin___clear_cache(code, code + size);
    int result = mprotect(code, size, PROT_READ | PROT_EXEC) ? 7 : 0;
    const auto address = reinterpret_cast<ULONG_PTR>(code);
    for (const auto gap : {ULONG_PTR{0}, ULONG_PTR{0x500000}}) {
        const auto previousLow = gap ? DetourSetSystemRegionLowerBound(reinterpret_cast<PVOID>(address - gap)) : nullptr;
        const auto previousHigh = gap ? DetourSetSystemRegionUpperBound(reinterpret_cast<PVOID>(address + size + gap)) : nullptr;
        for (size_t index = 0; !result && index < count; ++index) {
            const auto variant = index % branchCount;
            const auto bit = ULONG_PTR{1} << ((variant & 1) ? 37 : 5);
            if (index >= 2 * branchCount && !gap) continue;
            result = check(reinterpret_cast<Entry>(code + index * stride), bit, variant >= 2,
                           bodies[index], sizeof(bodies[index]), gap, (index / branchCount & 1) != 0,
                           index >= 2 * branchCount ? data : nullptr);
            if (result) std::fprintf(stderr, "Octeon branch %08x (case=%zu, far=%d) failed at stage %d\n",
                                     bodies[index][0], index / branchCount, gap != 0, result);
        }
        if (gap) {
            DetourSetSystemRegionLowerBound(previousLow);
            DetourSetSystemRegionUpperBound(previousHigh);
        }
    }
    if (munmap(data, pageSize) && !result) result = 11;
    return munmap(code, size) && !result ? 8 : result;
}
