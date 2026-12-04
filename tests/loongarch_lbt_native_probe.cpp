#include <cstdint>
#include <cstdio>
#include <csignal>
#include <cstring>
#ifdef DETOURS_LOONGARCH_LBT_JISCR0
#include <detours.h>
#include <detours_notify.h>
#include "loongarch64.h"
#endif
#include <sys/wait.h>
#include <sys/syscall.h>
#include <unistd.h>

using Address = std::uintptr_t;
using Entry = Address (*)(Address, Address);
extern "C" Address lbtControl(Address, Address), lbtZero(Address, Address), lbtOne(Address, Address);
extern "C" Address lbtScratchZero(Address, Address), lbtScratchOne(Address, Address);
extern "C" char lbtControlTarget[], lbtZeroTarget[], lbtOneTarget[], lbtOneJump[], lbtZeroJump[];
extern "C" Address lbtInvokeZero(Address, void *);
extern "C" Address lbtOnePositive(Address, Address);
extern "C" char lbtOnePositiveJump[];
#ifdef DETOURS_LOONGARCH_LBT_JISCR0
extern "C" char lbtZeroNoOffset[], lbtZeroNegative[], lbtZeroMinimum[], lbtZeroMaximum[];
extern "C" Address lbtInvokeOne(Address, void *);
extern "C" char lbtOneCheckedTarget[];
extern "C" Address lbtInvokeNotify(Address, void *);
extern "C" Address lbtCheckNotify(Address, void *);
extern "C" char lbtNotifyTarget[];
extern "C" char lbtOneRawNegative[], lbtOneRawPositive[];
extern "C" char lbtOneNoOffset[], lbtOneMinimum[], lbtOneMaximum[];
extern "C" char lbtOneRawNoOffset[], lbtOneRawMinimum[], lbtOneRawMaximum[];
asm(".text\n.p2align 2\n"
    ".globl lbtInvokeNotify, lbtCheckNotify, lbtNotifyTarget\n"
    "lbtInvokeNotify: addi.d $a2,$a0,2\naddi.d $a3,$a0,3\n"
    ".word 0x880,0x8a1,0x8c2,0x8e3\njirl $zero,$a1,0\n"
    "lbtCheckNotify: addi.d $a2,$a0,2\naddi.d $a3,$a0,3\n"
    "lbtNotifyTarget: .word 0xc2c\nbne $t0,$a1,.LlbtNotifyBad\n"
    ".word 0xc4c\nbne $t0,$a2,.LlbtNotifyBad\n.word 0xc6c\nbne $t0,$a3,.LlbtNotifyBad\n"
    ".word 0xc04\njirl $zero,$ra,0\n.LlbtNotifyBad: or $a0,$zero,$zero\njirl $zero,$ra,0\n"
    ".globl lbtInvokeOne, lbtOneRawNegative, lbtOneRawPositive\n"
    "lbtInvokeOne: .word 0x00000881\n.word 0x00000800\nxor $t0,$a0,$a1\nor $a3,$t0,$zero\n"
    "or $t1,$sp,$zero\n.word 0x8e2,0x9a3\njirl $zero,$a1,0\n"
    ".globl lbtOneCheckedTarget\nlbtOneCheckedTarget: bne $sp,$t1,.LlbtCheckedBad\n"
    "bne $t0,$a3,.LlbtCheckedBad\n.word 0xc4e,0xc6f\nbne $t2,$a3,.LlbtCheckedBad\n"
    "bne $t3,$t1,.LlbtCheckedBad\nb lbtOneTarget\n.LlbtCheckedBad: or $a0,$zero,$zero\njirl $zero,$ra,0\n"
    "lbtOneRawNegative: .word 0x4bffff1f\nbreak 0\n"
    "lbtOneRawPositive: .word 0x48000700\nbreak 0\n"
    ".irp prefix,lbtOne,lbtOneRaw\n.globl \\prefix\\()NoOffset,\\prefix\\()Minimum,\\prefix\\()Maximum\n"
    "\\prefix\\()NoOffset: .word 0x48000300\nbreak 0\n"
    "\\prefix\\()Minimum: .word 0x48000310\nbreak 0\n"
    "\\prefix\\()Maximum: .word 0x4bffff0f\nbreak 0\n.endr\n"
    ".globl lbtZeroNoOffset, lbtZeroNegative, lbtZeroMinimum, lbtZeroMaximum\n"
    "lbtZeroNoOffset: .word 0x48000200\nbreak 0\n"
    "lbtZeroNegative: .word 0x4bfffe1f\nbreak 0\n"
    "lbtZeroMinimum: .word 0x48000210\nbreak 0\n"
    "lbtZeroMaximum: .word 0x4bfffe0f\nbreak 0\n");
#endif

asm(".text\n.p2align 2\n"
    ".globl lbtControl, lbtControlTarget\n"
    "lbtControl: .word 0x4c000480\n"
    "break 0\n"
    "lbtControlTarget: or $a0,$a1,$zero\n"
    "jirl $zero,$ra,0\n"
    ".globl lbtScratchZero, lbtScratchOne\n"
    "lbtScratchZero: .word 0x00000880\n.word 0x00000c04\njirl $zero,$ra,0\n"
    "lbtScratchOne: .word 0x00000881\n.word 0x00000c24\njirl $zero,$ra,0\n"
    ".globl lbtInvokeZero\n"
    "lbtInvokeZero: .word 0x00000880\njirl $zero,$a1,0\n"
    ".globl lbtZero, lbtZeroTarget, lbtZeroJump\n"
    "lbtZero: .word 0x00000880\n"
    "lbtZeroJump: .word 0x48000600\n"
    "break 0\n"
    "lbtZeroTarget: .word 0x00000c04\n"
    "jirl $zero,$ra,0\n"
    ".globl lbtOne, lbtOneJump, lbtOneTarget\n"
    "lbtOne: .word 0x00000881\n"
    ".word 0x000008a0\n"
    "lbtOneJump: .word 0x4bffff1f\n"
    "break 0\n"
    ".globl lbtOnePositive, lbtOnePositiveJump\n"
    "lbtOnePositive: .word 0x00000881\n"
    ".word 0x000008a0\n"
    "lbtOnePositiveJump: .word 0x48000700\n"
    "break 0\n"
    "lbtOneTarget: .word 0x00000c26\n"
    "bne $a0,$a2,.LlbtOneBadBase\n"
    ".word 0x00000c04\n"
    "jirl $zero,$ra,0\n"
    ".LlbtOneBadBase: or $a0,$zero,$zero\n"
    "jirl $zero,$ra,0\n");

static int probe(const char *name, Entry entry, Address base, Address expected, bool observeLink)
{
    const auto child = fork();
    if (child < 0) return 1;
    if (!child) {
        alarm(3);
        const auto value = entry(base, 37);
        if (observeLink) {
            if (value == expected) _exit(10);
            if (value == expected + 4) _exit(11);
        }
        _exit(value == expected ? 0 : 1);
    }
    int status;
    if (waitpid(child, &status, 0) != child) return 1;
    if (WIFSIGNALED(status)) {
        std::printf("%s: guest signal %d\n", name, WTERMSIG(status));
        return WTERMSIG(status) == SIGILL ? 77 : 1;
    }
    if (!WIFEXITED(status)) return 1;
    const int result = WEXITSTATUS(status);
    const char *description = result == 0 ? "expected value" : result == 10 ? "SCR0 = jump PC" :
        result == 11 ? "SCR0 = jump PC + 4" : "wrong result";
    std::printf("%s: %s\n", name, description);
    if (observeLink) return result == 10 || result == 11 ? result : 1;
    return result == 0 ? 0 : 1;
}

static int observeJiscrOne()
{
    const auto target = reinterpret_cast<Address>(lbtOneTarget);
    const int negative = probe("JISCR1 -4", lbtOne, target + 4, reinterpret_cast<Address>(lbtOneJump), true);
    const int positive = probe("JISCR1 +4", lbtOnePositive, target - 4,
                               reinterpret_cast<Address>(lbtOnePositiveJump), true);
    if (negative == 77 && positive == 77) return 77;
    if (negative != positive || (negative != 10 && negative != 11)) return 1;
    return 0;
}

#ifdef DETOURS_LOONGARCH_LBT_JISCR0
static void *selected;

static Address invokeSelected(Address base, Address)
{
    return lbtInvokeZero(base, selected);
}

static Address marker()
{
    return 91;
}

static unsigned notifyCalls, expectedNotifyCalls;
static BOOL resumeNotify;

static BOOL CALLBACK clearScratch(PDETROUS_HOOK_NOTIFY_INFO_STRCUT)
{
    asm volatile(".word 0x800,0x801,0x802,0x803" ::: "memory");
    ++notifyCalls;
    return resumeNotify;
}

static Address invokeNotify(Address base, Address)
{
    notifyCalls = 0;
    const auto result = lbtInvokeNotify(base, lbtZeroNoOffset);
    if (!resumeNotify && expectedNotifyCalls)
        return result == 0 && notifyCalls == expectedNotifyCalls ? lbtCheckNotify(base, lbtZeroNoOffset) : 0;
    return notifyCalls == expectedNotifyCalls ? result : 0;
}

static int checkNotifyScratch()
{
    const auto base = reinterpret_cast<Address>(lbtNotifyTarget);
    expectedNotifyCalls = 0;
    const int original = probe("Notify SCR original", invokeNotify, base, base, false);
    if (original) return original;
    void *alias = lbtZeroNoOffset;
    if (DetourNotifyTransactionBegin() || DetourInstallNotify(&alias, clearScratch) ||
        DetourNotifyTransactionCommit()) return 1;
    expectedNotifyCalls = 1;
    resumeNotify = TRUE;
    const int installed = probe("Notify SCR callback and resumed target", invokeNotify, base, base, false);
    resumeNotify = FALSE;
    const int blocked = probe("Notify SCR after blocked callback", invokeNotify, base, base, false);
    if (DetourNotifyTransactionBegin() || DetourUnInstallNotify(&alias, clearScratch) ||
        DetourNotifyTransactionCommit() || alias != lbtZeroNoOffset) return 1;
    expectedNotifyCalls = 0;
    const int restored = probe("Notify SCR restored", invokeNotify, base, base, false);
    return installed || blocked || restored ? 1 : 0;
}

static Address invokeOneSelected(Address base, Address)
{
    return lbtInvokeOne(base, selected);
}

extern "C" long lbtAcrossSignal(long, long, long, long, Address, Address, Address *);
asm(".pushsection .text\n.p2align 2\n.globl lbtAcrossSignal\n"
    "lbtAcrossSignal: .word 0x900,0x921\nor $a7,$a3,$zero\nsyscall 0\nbnez $a0,1f\n"
    ".word 0xc0c,0xc2d\nst.d $t0,$a6,0\nst.d $t1,$a6,8\n"
    "1: jirl $zero,$ra,0\n.popsection\n");
static volatile sig_atomic_t delivered, disturb;

static void scratchHandler(int number)
{
    if (number != SIGUSR1) _exit(3);
    if (disturb) asm volatile(".word 0x800,0x801" ::: "memory");
    ++delivered;
}

static Address signalScratchCase(Address change, Address)
{
    struct sigaction action{}, previous{};
    action.sa_handler = scratchHandler;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGUSR1, &action, &previous)) return 0;
    disturb = change != 0;
    const Address expected[] = {0x123456789abcdef0ULL, 0xfedcba9876543210ULL};
    Address observed[] = {1, 2};
    const auto result = lbtAcrossSignal(getpid(), syscall(SYS_gettid), SIGUSR1, SYS_tgkill,
                                        expected[0], expected[1], observed);
    std::fprintf(stderr, "SCR signal change=%d tgkill=%ld delivered=%d SCR0=%#llx SCR1=%#llx\n",
                 (int)disturb, result, (int)delivered, (unsigned long long)observed[0], (unsigned long long)observed[1]);
    return !sigaction(SIGUSR1, &previous, nullptr) && delivered == 1 && result == 0 &&
        observed[0] == expected[0] && observed[1] == expected[1];
}

static int checkSignalScratch()
{
    const int zero = probe("SCR0 setup/readback", lbtScratchZero, 93, 93, false);
    const int one = probe("SCR1 setup/readback", lbtScratchOne, 59, 59, false);
    if (zero || one) return zero == 77 && one == 77 ? 77 : 1;
    if (probe("SCR0/1 across passive handler", signalScratchCase, 0, 1, false)) return 1;
    return probe("SCR0/1 restored after handler cleared both", signalScratchCase, 1, 1, false) ? 1 : 0;
}

#ifdef DETOURS_LOONGARCH_OLDWORLD_TRAP
static void lbtDispatcher(int number, siginfo_t *info, void *context)
{
    if (!DetourDispatchLoongTrap(number, info, context)) _exit(94);
}

static int checkLbtTrapRefusal(bool missingCapability)
{
    void *alias = lbtOneJump;
    ULONG before, copy = 0xdeadbeef;
    std::memcpy(&before, alias, sizeof(before));
    DETOUR_LOONG_COPY independent{};
    if (DetourCreateLoongTrapCopy(&independent, alias, missingCapability ? DETOUR_LOONG_COPY_LBT : DETOUR_LOONG_COPY_JIRL,
                                  lbtDispatcher, nullptr) != ERROR_INVALID_BLOCK || independent.entry || independent.token) return 1;
    if (DetourCopyInstruction(&copy, nullptr, alias, nullptr, nullptr) || copy != 0xdeadbeef ||
        DetourTransactionBegin()) return 1;
    const auto hook = reinterpret_cast<void *>(marker);
    const auto result = missingCapability ? DetourAttachLoongLbtTrap(&alias, hook, lbtDispatcher) :
        DetourAttachLoongTrap(&alias, hook, lbtDispatcher);
    if (DetourTransactionAbort() || result != ERROR_INVALID_BLOCK || alias != lbtOneJump ||
        std::memcmp(alias, &before, sizeof(before))) return 1;
    std::puts(missingCapability ? "JISCR1 rejected without LBT HWCAP" : "JISCR1 rejected by JIRL-only API");
    return 0;
}
#endif

static int checkJiscrEntry(void *entry, Address base, Address expected, Entry invoke, const char *name,
                           [[maybe_unused]] bool assisted = false)
{
    selected = entry;
    const int original = probe("original", invoke, base, expected, false);
    if (original) return original;
#ifdef DETOURS_LOONGARCH_OLDWORLD_TRAP
    if (assisted) {
        DETOUR_LOONG_COPY copy{};
        if (DetourCreateLoongTrapCopy(&copy, entry, DETOUR_LOONG_COPY_LBT, lbtDispatcher, nullptr)) return 1;
        selected = copy.entry;
        const int copied = probe("independent copy", invoke, base, expected, false);
        if (DetourReleaseLoongTrapCopy(&copy) || copy.entry || copy.token || copied) return 1;
        selected = entry;
    }
#endif
    void *trampoline = selected;
    const auto hook = reinterpret_cast<void *>(marker);
    if (DetourTransactionBegin()) return 1;
    LONG result = DetourUpdateThread(GetCurrentThread());
    if (!result) {
#ifdef DETOURS_LOONGARCH_OLDWORLD_TRAP
        if (assisted) result = DetourAttachLoongLbtTrap(&trampoline, hook, lbtDispatcher);
        else
#endif
        result = DetourAttach(&trampoline, hook);
    }
    if (result) {
        std::printf("%s attach error=%ld\n", name, static_cast<long>(result));
        DetourTransactionAbort();
        return 1;
    }
    if (DetourTransactionCommit()) return 1;
    const int installed = probe("hooked", invoke, base, 91, false);
    selected = trampoline;
    const int relocated = probe("trampoline", invoke, base, expected, false);
    if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&trampoline, hook) ||
        DetourTransactionCommit() || trampoline != entry) return 1;
    selected = trampoline;
    const int restored = probe("restored", invoke, base, expected, false);
    return installed || relocated || restored ? 1 : 0;
}

static int checkJiscrZeroExecution()
{
    const int scratch = probe("SCR0 setup/readback", lbtScratchZero, 93, 93, false);
    if (scratch) return scratch;
    if (!detour_loongarch_allows_jiscr0()) {
        ULONG copy = 0;
        if (DetourCopyInstruction(&copy, nullptr, lbtZeroNoOffset, nullptr, nullptr) || copy != 0 ||
            GetLastError() != ERROR_INVALID_BLOCK) return 1;
        std::puts("JISCR0 relocation disabled by runtime capability");
        return 77;
    }
    const struct { void *entry; int displacement; } cases[] = {
        {lbtZeroNoOffset, 0}, {lbtZeroJump, 4}, {lbtZeroNegative, -4},
        {lbtZeroMinimum, -4194304}, {lbtZeroMaximum, 4194300}
    };
    unsigned missing = 0;
    for (const auto &fixture : cases) {
        std::printf("JISCR0 byte displacement: %d\n", fixture.displacement);
        const auto base = reinterpret_cast<Address>(lbtZeroTarget) - fixture.displacement;
        const int result = checkJiscrEntry(fixture.entry, base, base, invokeSelected, "JISCR0");
        if (result == 77) ++missing;
        else if (result != 0) return 1;
    }
    if (missing == sizeof(cases) / sizeof(cases[0])) return 77;
    return missing ? 1 : 0;
}

static int checkJiscrOneExecution(bool assisted = false)
{
    const int available = observeJiscrOne();
    if (available) return available;
    const struct { void *entry; void *raw; int displacement; } cases[] = {
        {lbtOneNoOffset, lbtOneRawNoOffset, 0}, {lbtOneJump, lbtOneRawNegative, -4},
        {lbtOnePositiveJump, lbtOneRawPositive, 4}, {lbtOneMinimum, lbtOneRawMinimum, -4194304},
        {lbtOneMaximum, lbtOneRawMaximum, 4194300}
    };
    bool passed = true;
    for (const auto &fixture : cases) {
        std::printf("JISCR1 byte displacement: %d\n", fixture.displacement);
        const auto base = reinterpret_cast<Address>(lbtOneCheckedTarget) - fixture.displacement;
        if (fixture.raw == fixture.entry || std::memcmp(fixture.raw, fixture.entry, 4)) return 1;
        selected = fixture.raw;
        if (probe("raw copy links to copy PC", invokeOneSelected, base,
                  reinterpret_cast<Address>(fixture.raw), false)) return 1;
        if (checkJiscrEntry(fixture.entry, base, reinterpret_cast<Address>(fixture.entry),
                            invokeOneSelected, "JISCR1", assisted)) passed = false;
    }
    return passed ? 0 : 1;
}
#endif

int main(int argc, char **argv)
{
    if (probe("JIRL control", lbtControl, reinterpret_cast<Address>(lbtControlTarget) - 4, 37, false)) return 1;
#ifdef DETOURS_LOONGARCH_LBT_JISCR0
    if (argc == 2 && !std::strcmp(argv[1], "--jiscr0-execution")) return checkJiscrZeroExecution();
    if (argc == 2 && !std::strcmp(argv[1], "--jiscr1-execution")) return checkJiscrOneExecution();
#ifdef DETOURS_LOONGARCH_OLDWORLD_TRAP
    if (argc == 2 && (!std::strcmp(argv[1], "--assisted-jiscr1") || !std::strcmp(argv[1], "--no-lbt-jiscr1"))) {
        struct sigaction action{}, previous{};
        action.sa_sigaction = lbtDispatcher;
        action.sa_flags = SA_SIGINFO;
        sigemptyset(&action.sa_mask);
        if (sigaction(SIGTRAP, &action, &previous)) return 1;
        const bool missingCapability = !std::strcmp(argv[1], "--no-lbt-jiscr1");
        int result = checkLbtTrapRefusal(missingCapability);
        if (!result && !missingCapability) result = checkJiscrOneExecution(true);
        return sigaction(SIGTRAP, &previous, nullptr) ? 1 : result;
    }
#endif
    if (argc == 2 && !std::strcmp(argv[1], "--notify-scratch")) return checkNotifyScratch();
    if (argc == 2 && !std::strcmp(argv[1], "--signal-scratch")) return checkSignalScratch();
#endif
    if (argc != 1) return 2;
    const int scratchZero = probe("SCR0 setup/readback", lbtScratchZero, 93, 93, false);
    const int scratchOne = probe("SCR1 setup/readback", lbtScratchOne, 59, 59, false);
    if (scratchZero || scratchOne) return scratchZero == 1 || scratchOne == 1 ? 1 : 77;
    const auto zeroBase = reinterpret_cast<Address>(lbtZeroTarget) - 4;
    const int zero = probe("JISCR0 +4", lbtZero, zeroBase, zeroBase, false);
    const int one = observeJiscrOne();
    return zero == 1 || one == 1 ? 1 : zero || one ? 77 : 0;
}
