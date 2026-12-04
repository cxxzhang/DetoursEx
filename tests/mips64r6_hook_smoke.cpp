#include "detours.h"
#include "mips64r6_pcrel.h"
#include "mips64r6_relocate.h"
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

using Entry = ULONG_PTR (*)(ULONG_PTR, ULONG_PTR);

extern "C" ULONG_PTR mipsR6Address(ULONG_PTR, ULONG_PTR);
extern "C" ULONG_PTR mipsR6Upper(ULONG_PTR, ULONG_PTR);
extern "C" ULONG_PTR mipsR6AlignedUpper(ULONG_PTR, ULONG_PTR);
extern "C" ULONG_PTR mipsR6Word(ULONG_PTR, ULONG_PTR);
extern "C" ULONG_PTR mipsR6UnsignedWord(ULONG_PTR, ULONG_PTR);
extern "C" ULONG_PTR mipsR6Double(ULONG_PTR, ULONG_PTR);
extern "C" ULONG_PTR mipsR6Branch(ULONG_PTR, ULONG_PTR);
extern "C" ULONG_PTR mipsR6Equal(ULONG_PTR, ULONG_PTR);
extern "C" ULONG_PTR mipsR6FpZero(ULONG_PTR, ULONG_PTR);
extern "C" ULONG_PTR mipsR6FpNonzero(ULONG_PTR, ULONG_PTR);
extern "C" ULONG_PTR mipsR6Unsupported(ULONG_PTR, ULONG_PTR);
extern "C" ULONG_PTR mipsR6Cop2Zero(ULONG_PTR, ULONG_PTR), mipsR6Cop2Nonzero(ULONG_PTR, ULONG_PTR);
extern "C" ULONG_PTR mipsR6Cop2Forward(ULONG_PTR, ULONG_PTR), mipsR6Cop2Backward(ULONG_PTR, ULONG_PTR), mipsR6Cop2Taken(ULONG_PTR, ULONG_PTR);
extern "C" ULONG_PTR mipsR6ZeroPairPop10(ULONG_PTR, ULONG_PTR);
extern "C" ULONG_PTR mipsR6ZeroPairPop30(ULONG_PTR, ULONG_PTR);
extern "C" ULONG_PTR mipsR6SelfLoad(ULONG_PTR, ULONG_PTR);
extern "C" ULONG_PTR mipsR6OverlapLoad(ULONG_PTR, ULONG_PTR);
extern "C" ULONG_PTR mipsR6SlotOverlapLoad(ULONG_PTR, ULONG_PTR);
extern "C" ULONG_PTR mipsR6SlotAlignedUpper(ULONG_PTR, ULONG_PTR);
extern "C" ULONG_PTR mipsR6SlotUpper(ULONG_PTR, ULONG_PTR);
extern "C" ULONG_PTR mipsR6InvokeLinked(Entry, ULONG_PTR, ULONG_PTR, ULONG_PTR);
extern "C" ULONG_PTR mipsR6InvokeMsa(Entry, ULONG_PTR);
extern "C" ULONG_PTR mipsR6InvokeLoadFault(Entry);

asm(".text\n"
    ".set push\n"
    ".set noreorder\n"
    ".macro entry name\n"
    ".globl \\name\n"
    ".type \\name,@function\n"
    "\\name:\n"
    ".endm\n"
    ".macro finish name\n"
    "jrc $31\n"
    ".size \\name,.-\\name\n"
    ".endm\n"
    "entry mipsR6Address\n"
    "addiupc $2,0\n"
    "finish mipsR6Address\n"
    "entry mipsR6Upper\n"
    "auipc $2,0xffff\n"
    "finish mipsR6Upper\n"
    "entry mipsR6AlignedUpper\n"
    "aluipc $2,0xffff\n"
    "finish mipsR6AlignedUpper\n"
    ".balign 8\n"
    ".Lr6load:\n"
    ".dword 0x1234567880000001\n"
    "entry mipsR6Word\n"
    "lwpc $2,.Lr6load\n"
    "finish mipsR6Word\n"
    "entry mipsR6UnsignedWord\n"
    "lwupc $2,.Lr6load\n"
    "finish mipsR6UnsignedWord\n"
    ".balign 8\n"
    "nop\n"
    "entry mipsR6Double\n"
    "ldpc $2,.Lr6load\n"
    "finish mipsR6Double\n"
    "entry mipsR6Branch\n"
    "bc 1f\n"
    "ori $2,$0,1\n"
    "1: ori $2,$0,2\n"
    "finish mipsR6Branch\n"
    "entry mipsR6Equal\n"
    "beqc $4,$5,1f\n"
    "ori $2,$0,1\n"
    "jrc $31\n"
    "1: ori $2,$0,2\n"
    "finish mipsR6Equal\n"
    ".macro fpbranch name,condition\n"
    "entry \\name\n"
    "\\condition $f3,1f\n"
    "daddiu $2,$4,1\n"
    "daddiu $2,$2,2\n"
    "jrc $31\n"
    "1: daddiu $2,$2,4\n"
    "finish \\name\n"
    ".endm\n"
    "fpbranch mipsR6FpZero,bc1eqz\n"
    "fpbranch mipsR6FpNonzero,bc1nez\n"
    ".macro cop2entry name,branch,reg\n"
    "entry \\name\n"
    "\\branch \\reg,1f\n"
    "1: daddiu $4,$4,7\n"
    "move $2,$4\n"
    "finish \\name\n"
    ".endm\n"
    "cop2entry mipsR6Cop2Zero,bc2eqz,$3\n"
    "cop2entry mipsR6Cop2Nonzero,bc2nez,$29\n"
    ".macro cop2outside name,branch,reg\n"
    "entry \\name\n"
    "\\branch \\reg,mipsR6Cop2Taken\n"
    "daddiu $4,$4,7\n"
    "move $2,$4\n"
    "finish \\name\n"
    ".endm\n"
    "cop2outside mipsR6Cop2Forward,bc2eqz,$29\n"
    "entry mipsR6Cop2Taken\n"
    "daddiu $2,$4,7\n"
    "finish mipsR6Cop2Taken\n"
    "cop2outside mipsR6Cop2Backward,bc2nez,$3\n"
    "entry mipsR6Unsupported\n"
    "syscall\n"
    "finish mipsR6Unsupported\n"
    ".macro zero_pair name,opcode\n"
    "entry \\name\n"
    ".word \\opcode\n"
    "nop\n"
    "nop\n"
    "nop\n"
    "finish \\name\n"
    ".endm\n"
    "zero_pair mipsR6ZeroPairPop10,0x20000003\n"
    "zero_pair mipsR6ZeroPairPop30,0x60000003\n"
    ".purgem zero_pair\n"
    "entry mipsR6SelfLoad\n"
    "lwupc $2,mipsR6SelfLoad\n"
    "finish mipsR6SelfLoad\n"
    ".balign 8\n"
    ".Lr6overlap:\n"
    "nop\n"
    "entry mipsR6OverlapLoad\n"
    "ldpc $2,.Lr6overlap\n"
    "finish mipsR6OverlapLoad\n"
    "entry mipsR6SlotOverlapLoad\n"
    "beq $4,$5,1f\n"
    "lwupc $2,mipsR6SlotOverlapLoad\n"
    "1:\n"
    "finish mipsR6SlotOverlapLoad\n"
    ".balign 8\n"
    "entry mipsR6SlotAlignedUpper\n"
    "beq $4,$5,1f\n"
    "aluipc $2,0xffff\n"
    "daddiu $2,$2,1\n"
    "1:\n"
    "finish mipsR6SlotAlignedUpper\n"
    ".balign 65536\n"
    "entry mipsR6SlotUpper\n"
    "beq $4,$5,1f\n"
    "auipc $4,0xffff\n"
    "daddiu $4,$4,1\n"
    "1: move $2,$4\n"
    "finish mipsR6SlotUpper\n"
    "entry mipsR6InvokeLinked\n"
    "move $25,$4\n"
    "move $4,$5\n"
    "move $5,$6\n"
    "move $8,$31\n"
    "beqzc $7,1f\n"
    "nop\n"
    "move $31,$4\n"
    "1:\n"
    "jrc $25\n"
    ".size mipsR6InvokeLinked,.-mipsR6InvokeLinked\n"
    "entry mipsR6InvokeMsa\n"
    ".set push\n"
    ".set msa\n"
    "ld.b $w31,0($5)\n"
    ".set pop\n"
    "move $25,$4\n"
    "move $4,$5\n"
    "jrc $25\n"
    ".size mipsR6InvokeMsa,.-mipsR6InvokeMsa\n"
    "entry mipsR6InvokeLoadFault\n"
    "move $25,$4\n"
    "ori $2,$zero,0x5a5a\n"
    "jrc $25\n"
    ".size mipsR6InvokeLoadFault,.-mipsR6InvokeLoadFault\n"
    ".purgem fpbranch\n"
    ".purgem finish\n"
    ".purgem entry\n"
    ".set pop\n");

static Entry original;
static bool linkedFixture;
static bool linkBaseFixture;
static bool msaFixture;

static ULONG_PTR replacement(ULONG_PTR left, ULONG_PTR right)
{
    if (msaFixture) return mipsR6InvokeMsa(original, left) + 1;
    return (linkedFixture ? mipsR6InvokeLinked(original, left, right, linkBaseFixture) : original(left, right)) + 1;
}

static ULONG_PTR invoke(Entry entry, ULONG_PTR left, ULONG_PTR right, bool patched = false)
{
    if (msaFixture) return mipsR6InvokeMsa(entry, left);
    asm volatile("dmtc1 %0,$f3" : : "r"(left) : "$f3");
    if (linkedFixture) return mipsR6InvokeLinked(entry, left, right, linkBaseFixture && !patched);
    auto volatile call = entry;
    return call(left, right);
}

static int check(Entry entry, ULONG_PTR first, ULONG_PTR second, bool pair = false,
                 ULONG_PTR left = 1, ULONG_PTR right = 0, ULONG_PTR minimumDistance = 0, ULONG_PTR firstLeft = 0,
                 bool crossRegion = false, bool expandedSlot = false, ULONG slotOpcode = 0, ULONG slotBranch = 0,
                 ULONG_PTR *slotAddress = nullptr)
{
    original = entry;
    const auto code = reinterpret_cast<const void *>(entry);
    ULONG originalWords[2];
    std::memcpy(originalWords, code, sizeof(originalWords));
    if (invoke(entry, firstLeft, 0) != first || invoke(entry, left, right) != second) return 1;
    if (DetourTransactionBegin() || DetourAttach(reinterpret_cast<PVOID *>(&original), reinterpret_cast<PVOID>(replacement)) ||
        DetourTransactionCommit()) return 2;
    const auto source = reinterpret_cast<ULONG_PTR>(entry);
    const auto relocated = reinterpret_cast<ULONG_PTR>(original);
    const auto distance = relocated > source ? relocated - source : source - relocated;
    const bool farEnough = distance >= minimumDistance && (!crossRegion || ((source ^ relocated) >> 28));
    if (expandedSlot || slotOpcode) {
        ULONG generated[21];
        std::memcpy(generated, reinterpret_cast<const void *>(original), sizeof(generated));
        const bool compactRa = (originalWords[0] & 0xffff0000) == 0xf81f0000;
        const bool indirect = (originalWords[0] >> 26) == 0 || compactRa;
        const ULONG mask = indirect || slotBranch ? 0xffffffffu : 0xffff0000u;
        const ULONG expected = slotBranch ? slotBranch :
            compactRa ? 0x03e00009 : originalWords[0] & (indirect ? ~0xf800u : mask);
        DetourMips64r6PcRelative expectedSlot;
        const unsigned slotMajor = slotOpcode >> 26;
        const bool checkFullSlot = !slotOpcode || slotMajor == 0x19 || slotMajor == 0x23 || slotMajor == 0x27 || slotMajor == 0x37;
        const ULONG slotMask = detour_mips64r6_decode_pcrel(slotOpcode, 0, expectedSlot) && expectedSlot.load
            ? ~expectedSlot.mask : checkFullSlot ? 0xffffffffu : 0xffff0000u;
        bool found = false;
        for (size_t index = 0; index + 1 < sizeof(generated) / sizeof(generated[0]); ++index) {
            if ((generated[index] & mask) == expected && (generated[index + 1] & slotMask) == slotOpcode) {
                found = true;
                if (slotAddress) *slotAddress = relocated + (index + 1) * sizeof(ULONG);
            }
        }
        if (!found) return 16;
    }
    const auto resume = static_cast<const unsigned char *>(code) + sizeof(ULONG);
    if (!pair && std::memcmp(originalWords + 1, resume, sizeof(ULONG))) return 3;
    if (invoke(entry, firstLeft, 0, true) != first + 1 || invoke(entry, left, right, true) != second + 1 ||
        invoke(original, firstLeft, 0) != first || invoke(original, left, right) != second) return 4;
    if (DetourTransactionBegin() || DetourDetach(reinterpret_cast<PVOID *>(&original), reinterpret_cast<PVOID>(replacement)) ||
        DetourTransactionCommit()) return 5;
    if (!farEnough) return 12;
    return original == entry && std::memcmp(originalWords, code, sizeof(originalWords)) == 0 &&
        invoke(entry, firstLeft, 0) == first && invoke(entry, left, right) == second ? 0 : 6;
}

static bool checkLoadSlotOutOfRange(Entry entry, ULONG_PTR expected, ULONG_PTR input = 0)
{
    original = entry;
    ULONG saved[2];
    const auto code = reinterpret_cast<const void *>(entry);
    std::memcpy(saved, code, sizeof(saved));
    auto alias = reinterpret_cast<PVOID *>(&original);
    PVOID *failed = nullptr;
    if (DetourTransactionBegin()) return false;
    const auto attached = DetourAttach(alias, reinterpret_cast<PVOID>(replacement));
    const auto committed = DetourTransactionCommitEx(&failed);
    return attached == ERROR_NOT_ENOUGH_MEMORY && committed == attached && failed == alias &&
        original == entry && !std::memcmp(saved, code, sizeof(saved)) && invoke(entry, input, 0) == expected;
}

static const void *expectedLoadFaultAddress;
static ULONG_PTR expectedLoadFaultPc;
static ULONG_PTR expectedLoadFaultRegisterValue;
static int expectedLoadFaultRegister;
static int expectedLoadFaultCode;
struct LoadFaultRecovery
{
    void *page;
    size_t bytes;
    ULONG_PTR result;
    ULONG_PTR oldCondition = 0, newCondition = 0;
    int protection = PROT_READ;
};
static const LoadFaultRecovery *loadFaultRecovery;
static volatile sig_atomic_t loadFaultSeen;

static void checkLoadFaultSignal(int, siginfo_t *info, void *context)
{
    auto &registers = static_cast<ucontext_t *>(context)->uc_mcontext;
    const bool expectedContext = (!expectedLoadFaultPc || registers.pc == expectedLoadFaultPc) &&
        (expectedLoadFaultRegister < 0 || registers.gregs[expectedLoadFaultRegister] == expectedLoadFaultRegisterValue);
    if (loadFaultSeen || info->si_code != expectedLoadFaultCode || info->si_addr != expectedLoadFaultAddress ||
        !expectedContext) _exit(1);
    if (!loadFaultRecovery) _exit(0);
    if (loadFaultRecovery->oldCondition != loadFaultRecovery->newCondition) {
        if (registers.gregs[4] != loadFaultRecovery->oldCondition) _exit(4);
        registers.gregs[4] = loadFaultRecovery->newCondition;
    }
    loadFaultSeen = 1;
    if (mprotect(loadFaultRecovery->page, loadFaultRecovery->bytes, loadFaultRecovery->protection)) _exit(2);
}

static bool faultsAtLoadAddress(Entry entry, void *data, bool patched, ULONG_PTR pc = 0,
                                int reg = -1, ULONG_PTR value = 0, ULONG_PTR left = 0, int code = SEGV_ACCERR,
                                const LoadFaultRecovery *recovery = nullptr)
{
    const auto child = fork();
    if (child < 0) return false;
    if (!child) {
        expectedLoadFaultAddress = data;
        expectedLoadFaultPc = pc;
        expectedLoadFaultRegister = reg;
        expectedLoadFaultRegisterValue = value;
        expectedLoadFaultCode = code;
        loadFaultRecovery = recovery;
        loadFaultSeen = 0;
        struct sigaction action {};
        action.sa_flags = SA_SIGINFO;
        action.sa_sigaction = checkLoadFaultSignal;
        if (sigemptyset(&action.sa_mask) || sigaction(SIGSEGV, &action, nullptr)) _exit(2);
        const auto result = reg == 2 && !patched ? mipsR6InvokeLoadFault(entry) : invoke(entry, left, 0, patched);
        _exit(recovery && loadFaultSeen && result == recovery->result ? 0 : 3);
    }
    int status = 0;
    return waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static bool checkLoadFault(Entry entry, void *data, size_t bytes, bool requireCrossRegion = false,
                           ULONG_PTR minimumDistance = 0, ULONG_PTR otherInput = 0, ULONG_PTR firstInput = 0,
                           void *protectionPage = nullptr, unsigned slotBase = 25, unsigned shortLoadDest = 0,
                           bool reverseCondition = false)
{
    if (!protectionPage) protectionPage = data;
    const auto firstExpected = invoke(entry, firstInput, 0);
    const auto otherExpected = otherInput ? invoke(entry, otherInput, 0) : 0;
    if (mprotect(protectionPage, bytes, PROT_NONE)) return false;
    original = entry;
    auto alias = reinterpret_cast<PVOID *>(&original);
    const auto hook = reinterpret_cast<PVOID>(replacement);
    ULONG saved[2];
    const auto code = reinterpret_cast<const void *>(entry);
    std::memcpy(saved, code, sizeof(saved));
    const auto source = reinterpret_cast<ULONG_PTR>(entry);
    DetourMips64r6PcRelative sourceSlot;
    const bool loadSlot = detour_mips64r6_decode_pcrel(saved[1], source + 4, sourceSlot) && sourceSlot.load;
    const bool slotLinks = requireCrossRegion && loadSlot && (saved[0] >> 26) != 2;
    const bool farZeroLoad = minimumDistance && !loadSlot && (saved[0] >> 26) == 0x3b && !(saved[0] & 0x03e00000);
    const bool usesEntryBase = farZeroLoad || (minimumDistance && loadSlot);
    const int faultRegister = shortLoadDest ? static_cast<int>(shortLoadDest) : usesEntryBase ? static_cast<int>(slotBase) : minimumDistance ? 2 : slotLinks ? 31 : -1;
    const bool t9Link = (saved[0] & 0xfc1ffbff) == 0x0000c809;
    const auto sourceRegister = shortLoadDest == 25 ? source : usesEntryBase ? source + (t9Link || slotBase != 25 ? 8 : 0) : slotLinks ? source + 8 : 0x5a5a;
    const auto faultsForInputs = [&](bool patched, ULONG_PTR pc, ULONG_PTR value) {
        const LoadFaultRecovery first{protectionPage, bytes, (reverseCondition ? otherExpected : firstExpected) + patched,
                                     firstInput, reverseCondition ? otherInput : firstInput};
        const LoadFaultRecovery other{protectionPage, bytes, (reverseCondition ? firstExpected : otherExpected) + patched,
                                     otherInput, reverseCondition ? firstInput : otherInput};
        return faultsAtLoadAddress(entry, data, patched, pc, faultRegister, value, firstInput, SEGV_ACCERR, &first) &&
            (!otherInput || faultsAtLoadAddress(entry, data, patched, pc, faultRegister, value, otherInput, SEGV_ACCERR, &other));
    };
    bool valid = faultsForInputs(false, minimumDistance || loadSlot ? source : 0, sourceRegister);
    if (valid && !DetourTransactionBegin()) {
        const auto attached = DetourAttach(alias, hook);
        const auto committed = DetourTransactionCommit();
        valid = !attached && !committed;
        if (valid) {
            const auto relocated = reinterpret_cast<ULONG_PTR>(original);
            const auto distance = source > relocated ? source - relocated : relocated - source;
            const bool crossRegion = (source ^ relocated) >> 28;
            ULONG_PTR relocatedLoadPc = 0;
            if (loadSlot) {
                ULONG generated[21];
                std::memcpy(generated, reinterpret_cast<const void *>(original), sizeof(generated));
                const auto loadKind = saved[1] & 0xfff80000;
                const auto slotKind = loadKind == 0xec580000 ? 0xfffc0000u : 0xfff80000u;
                for (size_t index = 1; index < sizeof(generated) / sizeof(generated[0]); ++index) {
                    DetourMips64r6PcRelative decoded;
                    const auto slotPc = relocated + index * sizeof(ULONG);
                    if (usesEntryBase && generated[index] == (sourceSlot.load | (slotBase << 21) | (((saved[1] >> 21) & 31) << 16) |
                                                              static_cast<uint16_t>(reinterpret_cast<ULONG_PTR>(data) - sourceRegister))) {
                        relocatedLoadPc = slotPc - sizeof(ULONG);
                        break;
                    }
                    if ((generated[index] & slotKind) == (saved[1] & slotKind) &&
                        detour_mips64r6_decode_pcrel(generated[index], slotPc, decoded) &&
                        decoded.target == reinterpret_cast<ULONG_PTR>(data)) {
                        relocatedLoadPc = slotPc - sizeof(ULONG);
                        break;
                    }
                }
            } else if (minimumDistance) {
                DetourMips64r6PcRelative decoded;
                if (detour_mips64r6_decode_pcrel(saved[0], source, decoded) && decoded.load) {
                    const ULONG opcode = farZeroLoad || shortLoadDest ? decoded.load | (25u << 21) | (shortLoadDest << 16) | static_cast<uint16_t>(decoded.target - source)
                                                     : decoded.load | (2u << 21) | (2u << 16);
                    ULONG generated[21];
                    std::memcpy(generated, reinterpret_cast<const void *>(original), sizeof(generated));
                    for (size_t index = 0; index < sizeof(generated) / sizeof(generated[0]); ++index) {
                        if (generated[index] == opcode) {
                            relocatedLoadPc = relocated + index * sizeof(ULONG);
                            break;
                        }
                    }
                }
            }
            const LoadFaultRecovery direct{protectionPage, bytes, firstExpected};
            const bool sameFault = distance >= minimumDistance && (!requireCrossRegion || crossRegion) &&
                (!(minimumDistance || loadSlot) || relocatedLoadPc) &&
                (shortLoadDest ? faultsAtLoadAddress(original, data, false, relocatedLoadPc, faultRegister, sourceRegister, 0, SEGV_ACCERR, &direct) :
                 faultsForInputs(true, relocatedLoadPc, slotLinks || usesEntryBase ? sourceRegister : reinterpret_cast<ULONG_PTR>(data)));
            if (DetourTransactionBegin()) {
                valid = false;
            } else {
                const auto detached = DetourDetach(alias, hook);
                valid = !DetourTransactionCommit() && !detached && original == entry && sameFault &&
                    !std::memcmp(saved, code, sizeof(saved));
            }
        }
    } else {
        valid = false;
    }
    return !mprotect(protectionPage, bytes, PROT_READ) && valid;
}

static bool checkLoadSlotEncodingLimits()
{
    constexpr uint64_t target = 0x120800000;
    constexpr struct { uint32_t opcode; uint32_t unit; uint32_t sign; } cases[] = {
        {0xec480000, 4, 0x40000}, {0xec500000, 4, 0x40000}, {0xec580000, 8, 0x20000},
    };
    for (const auto &test : cases) {
        const auto reach = static_cast<uint64_t>(test.unit) * test.sign;
        const auto source = target + (test.unit == 8 ? 4 : 0);
        const auto first = target - reach + test.unit;
        const auto last = target + reach + (test.unit == 8 ? 4 : 0);
        uint32_t relocated = 0;
        DetourMips64r6PcRelative decoded;
        if (!detour_mips64r6_reencode_pcrel(test.opcode, source, first, relocated) ||
            relocated != (test.opcode | (test.sign - 1)) ||
            !detour_mips64r6_decode_pcrel(relocated, first, decoded) || decoded.target != target ||
            !detour_mips64r6_reencode_pcrel(test.opcode, source, last, relocated) ||
            relocated != (test.opcode | test.sign) ||
            !detour_mips64r6_decode_pcrel(relocated, last, decoded) || decoded.target != target) return false;
        constexpr uint32_t sentinel = 0xdeadbeef;
        relocated = sentinel;
        if (detour_mips64r6_reencode_pcrel(test.opcode, source, first - 4, relocated) ||
            detour_mips64r6_reencode_pcrel(test.opcode, source, last + 4, relocated) ||
            detour_mips64r6_reencode_pcrel(test.opcode, source, last - 2, relocated) || relocated != sentinel) return false;
    }
    return true;
}

static bool checkAbsoluteLoadSlotEncodingLimits()
{
    constexpr uint64_t destination = 0x120800000;
    constexpr uint64_t negativeLimit = UINT64_MAX - 0x7fff;
    constexpr struct { uint32_t relative; uint32_t absolute; uint32_t unit; } cases[] = {
        {0xec080000, 0x8c000000, 4}, {0xec100000, 0x9c000000, 4}, {0xec180000, 0xdc000000, 8},
    };
    for (const auto &test : cases) {
        const unsigned self = 0x08000000 | ((destination >> 2) & 0x03ffffff);
        for (unsigned branch : {self, self + 1, 0x10850000u, 0x1085ffffu, 0x45a30000u, 0x457fffffu}) {
            DetourMips64r6Words words = {};
            const unsigned slot = test.relative | (25u << 21) | 4;
            if (detour_mips64r6_relocate_entry(branch, slot, destination, destination + 0x500000, words)) return false;
        }
        const auto bias = test.unit == 8 ? 4u : 0u;
        constexpr uint32_t jump = 0x00800009;
        for (unsigned dest : {0u, 2u, 25u}) {
            for (unsigned link : {0u, 25u, 31u}) {
                const auto branch = jump | (link << 11);
                const auto slot = test.relative | (dest << 21) | 4;
                const bool linkBase = link == 25 || dest == 25;
                const auto delta = test.unit * 4 + (test.unit == 8 ? 0u : 4u) - (linkBase ? 8u : 0u);
                DetourMips64r6Words words{};
                if (detour_mips64r6_relocate(branch, slot, destination, destination + 0x500000, words)) return false;
                const auto count = detour_mips64r6_relocate_entry(branch, slot, destination, destination + 0x500000, words);
                if (dest == 25 && (!link || link == dest)) {
                    if (count) return false;
                } else if (count < 2 || words[count - 2] != jump ||
                           words[count - 1] != (test.absolute | ((linkBase ? link : 25u) << 21) | (dest << 16) | delta)) return false;
            }
        }
        for (unsigned entryBias : {0u, bias}) {
            const auto entry = destination + entryBias;
            const uint32_t mask = test.unit == 8 ? 0x3ffffu : 0x7ffffu;
            for (int bytes : {-32768, -32768 + int(test.unit), 32768 - int(test.unit), 32768, -32768 - int(test.unit), 32768 + int(test.unit)}) {
                const auto instruction = test.relative | (static_cast<uint32_t>(bytes / int(test.unit)) & mask);
                const int offset = bytes - int(entryBias);
                const bool fits = offset >= -32768 && offset <= 32767;
                DetourMips64r6Words words = {0xdeadbeef};
                if (detour_mips64r6_relocate(instruction, 0, entry, entry + 0x500000, words) || words[0] != 0xdeadbeef ||
                    detour_mips64r6_relocate_entry(instruction, 0, entry, entry + 0x500000, words) != unsigned(fits) ||
                    words[0] != (fits ? test.absolute | (25u << 21) | static_cast<uint16_t>(offset) : 0xdeadbeef)) return false;
            }
        }
        for (const uint32_t reg : {0u, 2u}) {
            const auto instruction = test.relative | (reg << 21);
            for (const uint64_t address : {UINT64_C(0x8000) - test.unit, negativeLimit}) {
                auto slot = instruction;
                const auto expected = test.absolute | (reg << 16) | (address & 0xffff);
                if (!detour_mips64r6_relocate_slot(slot, address + bias, destination) || slot != expected) return false;
                slot = instruction;
                if (detour_mips64r6_relocate_slot(slot, address + bias, destination + 2) || slot != instruction) return false;
            }
            for (const uint64_t address : {UINT64_C(0x8000), negativeLimit - test.unit}) {
                auto slot = instruction;
                if (detour_mips64r6_relocate_slot(slot, address + bias, destination) || slot != instruction) return false;
            }
        }
    }
    return true;
}

struct BranchFixture
{
    const char *name;
    ULONG instruction;
    ULONG_PTR left;
    ULONG_PTR right;
    bool zeroInputsTaken;
    bool unconditional = false;
    bool msa = false;
};

static ULONG useLinkCondition(ULONG instruction)
{
    if (!(instruction & 0x001f0000u)) return instruction;
    instruction |= 31u << 16;
    if (instruction & 0x03e00000u) instruction |= 31u << 21;
    return instruction;
}

template <size_t count>
static int checkBranchFixtures(const BranchFixture (&cases)[count], bool link, bool delayed = false,
                               bool linkCondition = false)
{
    constexpr size_t stride = 64;
    constexpr size_t bytes = count * stride;
    auto mapping = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) return 9;
    auto code = static_cast<char *>(mapping);
    for (size_t index = 0; index < count; ++index) {
        const auto instruction = linkCondition ? useLinkCondition(cases[index].instruction) : cases[index].instruction;
        const ULONG body[] = {instruction,
                              delayed ? link ? 0x67e40008u : 0x64840008u : link ? 0x67e20001u : 0x34020001u,
                              delayed ? 0x64820001u : link ? 0xd8080000u : 0xd81f0000u,
                              delayed ? link ? 0xd8080000u : 0xd81f0000u : 0,
                              delayed ? 0x64820002u : link ? 0x67e20002u : 0x34020002u,
                              link ? 0xd8080000u : 0xd81f0000u};
        std::memcpy(code + index * stride, body, sizeof(body));
    }
    __builtin___clear_cache(code, code + bytes);
    int result = mprotect(code, bytes, PROT_READ | PROT_EXEC) ? 10 : 0;
    constexpr ULONG_PTR gap = 0x500000;
    const auto address = reinterpret_cast<ULONG_PTR>(code);
    const auto previousLow = DetourSetSystemRegionLowerBound(reinterpret_cast<PVOID>(address - gap));
    const auto previousHigh = DetourSetSystemRegionUpperBound(reinterpret_cast<PVOID>(address + bytes + gap));
    linkedFixture = link;
    linkBaseFixture = linkCondition;
    for (size_t index = 0; !result && index < count; ++index) {
        const auto &test = cases[index];
        const auto entry = reinterpret_cast<Entry>(code + index * stride);
        const auto first = test.zeroInputsTaken ? 2 : 1;
        const auto prefix = link ? reinterpret_cast<ULONG_PTR>(entry) + (delayed ? 16 : 4) : delayed ? 8 : 0;
        const auto second = (test.unconditional ? first : 3 - first) + (delayed && !link ? test.left : 0);
        if (linkCondition) {
            const auto firstObserved = invoke(entry, 0, 0) - prefix;
            const auto secondObserved = invoke(entry, test.left, test.right) - prefix;
            std::fprintf(stderr, "%s $ra paths: %lu %lu\n", test.name, firstObserved, secondObserved);
            if ((firstObserved != 1 && firstObserved != 2) || (secondObserved != 1 && secondObserved != 2)) {
                result = 1;
            } else {
                result = check(entry, prefix + firstObserved, prefix + secondObserved,
                               delayed, test.left, test.right, gap);
            }
        } else {
            result = check(entry, prefix + first, prefix + second, delayed, test.left, test.right, gap);
        }
        if (result) std::fprintf(stderr, "%s far hook failed at stage %d (link condition: %d)\n",
                                 test.name, result, linkCondition);
    }
    linkBaseFixture = false;
    linkedFixture = false;
    DetourSetSystemRegionLowerBound(previousLow);
    DetourSetSystemRegionUpperBound(previousHigh);
    return munmap(code, bytes) && !result ? 11 : result;
}

static constexpr ULONG_PTR negativeBranchInput = ~ULONG_PTR{0};
static constexpr BranchFixture comparisons[] = {
    {"BEQC", 0x20850003, 1, 0, true},
    {"BNEC", 0x60850003, 1, 0, false},
    {"BLTC", 0x5c850003, negativeBranchInput, 0, false},
    {"BGEC", 0x58850003, negativeBranchInput, 0, true},
    {"BLTUC", 0x1c850003, 0, 1, false},
    {"BGEUC", 0x18850003, 0, 1, true},
    {"BEQZC", 0xd8800003, 1, 0, true},
    {"BNEZC", 0xf8800003, 1, 0, false},
    {"BLTZC", 0x5c840003, negativeBranchInput, 0, false},
    {"BGEZC", 0x58840003, negativeBranchInput, 0, true},
    {"BLEZC", 0x58040003, 1, 0, true},
    {"BGTZC", 0x5c040003, 1, 0, false},
    {"BOVC", 0x20a40003, 0x7fffffff, 1, false},
    {"BNVC", 0x60a40003, 0x7fffffff, 1, true},
    {"BOVC $a0,$a0", 0x20840003, 0x40000000, 0, false},
    {"BNVC $a0,$a0", 0x60840003, 0x40000000, 0, true},
    {"BOVC $a0,$zero", 0x20800003, 0x80000000, 0, false},
    {"BNVC $a0,$zero", 0x60800003, 0x80000000, 0, true},
};

static int checkBranches()
{
    constexpr auto negative = negativeBranchInput;
    const BranchFixture links[] = {
        {"BALC", 0xe8000003, 1, 0, true, true},
        {"BEQZALC", 0x20040003, 1, 0, true},
        {"BNEZALC", 0x60040003, 1, 0, false},
        {"BLTZALC", 0x1c840003, negative, 0, false},
        {"BGEZALC", 0x18840003, negative, 0, true},
        {"BLEZALC", 0x18040003, 1, 0, true},
        {"BGTZALC", 0x1c040003, 1, 0, false},
    };
    const BranchFixture delayed[] = {
        {"BEQ", 0x10850003, 1, 0, true},
        {"BNE", 0x14850003, 1, 0, false},
        {"BLEZ", 0x18800003, 1, 0, true},
        {"BGTZ", 0x1c800003, 1, 0, false},
        {"BLTZ", 0x04800003, negative, 0, false},
        {"BGEZ", 0x04810003, negative, 0, true},
    };
    const BranchFixture delayedLinks[] = {
        {"BAL", 0x04110003, 1, 0, true, true},
        {"NAL", 0x04100003, 1, 0, false, true},
    };
    if (const auto result = checkBranchFixtures(comparisons, false)) return result;
    if (const auto result = checkBranchFixtures(links, true)) return result;
    if (const auto result = checkBranchFixtures(links, true, false, true)) return result;
    if (const auto result = checkBranchFixtures(delayed, false, true)) return result;
    return checkBranchFixtures(delayedLinks, true, true);
}

static int checkIndirectLoadSlots(int dataOffset, unsigned dest)
{
    constexpr size_t region = 0x10000, gap = 0x500000, span = gap * 4;
    auto mapping = mmap(nullptr, span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (mapping == MAP_FAILED) return 9;
    const auto base = (reinterpret_cast<ULONG_PTR>(mapping) + span / 2) & ~ULONG_PTR{region - 1};
    auto codePage = reinterpret_cast<char *>(base);
    auto dataPage = dataOffset > 0 ? codePage + region : codePage - region;
    auto data = dataOffset > 0 ? dataPage : codePage - 8;
    auto source = data - dataOffset;
    const auto address = reinterpret_cast<ULONG_PTR>(source);
    const auto entry = reinterpret_cast<Entry>(source);
    constexpr struct { ULONG relative, load; ULONG_PTR value; } loads[] = {
        {0xec080000,0x8c000000,0xffffffff80000001}, {0xec100000,0x9c000000,0x80000001},
        {0xec180000,0xdc000000,0x1234567880000001}};
    int result = mprotect(dataPage, region, PROT_READ | PROT_WRITE) || munmap(codePage - gap - region, region) ? 10 : 0;
    if (!result) {
        std::memcpy(data, &loads[2].value, sizeof(loads[2].value));
        if (mprotect(dataPage, region, PROT_READ)) result = 10;
    }
    linkedFixture = true;
    for (const auto &load : loads) for (unsigned link : {0u,9u,25u,31u}) for (unsigned hint : {0u,0x400u}) {
        if (result) continue;
        ULONG slot;
        if (!detour_mips64r6_reencode_pcrel(load.relative | (dest << 21), reinterpret_cast<ULONG_PTR>(data), address + 4, slot) ||
            mprotect(codePage, region, PROT_READ | PROT_WRITE)) { result = 10; break; }
        const ULONG branch = 0x00800009 | (link << 11) | hint;
        const unsigned observed = link ? link : 25;
        const ULONG sum = (dest << 21) | (observed << 16) | 0x102d;
        const ULONG body[] = {branch, slot, 0, sum, 0x64420001, 0xd8080000, sum, 0x64420002, 0xd8080000};
        std::memcpy(source, body, sizeof(body));
        __builtin___clear_cache(source, source + sizeof(body));
        if (mprotect(codePage, region, PROT_READ | PROT_EXEC)) { result = 10; break; }
        const auto expected = load.value + (observed == dest ? load.value : address + (link ? 8 : 0));
        const bool useLink = dest == 25 || link == 25 || dataOffset > 32767;
        const unsigned slotBase = useLink ? link : 25;
        const int slotOffset = dataOffset - (useLink ? 8 : 0);
        if (!slotBase || slotBase == dest || slotOffset < -32768 || slotOffset > 32767) {
            if (!checkLoadSlotOutOfRange(entry, expected + 1, address + 12)) result = 18;
            continue;
        }
        const auto slotWord = load.load | (slotBase << 21) | (dest << 16) | static_cast<uint16_t>(slotOffset);
        result = check(entry, expected + 1, expected + 2, true, address + 24, 0, gap, address + 12, false, false, slotWord);
        if (!result && !checkLoadFault(entry, data, region, false, gap, address + 24, address + 12, dataPage, slotBase)) result = 19;
        if (result) std::fprintf(stderr, "indirect %08x load %08x offset %d failed at stage %d\n", branch, slot, int(int16_t(slotWord)), result);
    }
    linkedFixture = false;
    return munmap(mapping, span) && !result ? 11 : result;
}

static int checkIndirect(bool addressSlot = false, bool slotWritesTarget = false)
{
    const struct { const char *name; ULONG instruction; LONG offset; bool link; bool linkBase; bool delayed; } cases[] = {
        {"JIC", 0xd804fffc, -4, false, false, false},
        {"JIALC", 0xf8040004, 4, true, false, false},
        {"JIALC $ra,-4", 0xf81ffffc, -4, true, true, false},
        {"JIALC $ra,0", 0xf81f0000, 0, true, true, false},
        {"JIALC $ra,4", 0xf81f0004, 4, true, true, false},
        {"JR (JALR $zero)", 0x00800009, 0, false, false, true},
        {"JR.HB (JALR.HB $zero)", 0x00800409, 0, false, false, true},
        {"JALR", 0x0080f809, 0, true, false, true},
        {"JALR.HB", 0x0080fc09, 0, true, false, true},
    };
    const size_t stride = addressSlot ? 9 * sizeof(ULONG) : 64;
    const size_t firstCase = addressSlot ? 5 : 0;
    const size_t count = sizeof(cases) / sizeof(cases[0]) - firstCase;
    constexpr size_t region = 0x10000;
    constexpr size_t bytes = 3 * region;
    auto mapping = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) return 9;
    const auto aligned = (reinterpret_cast<ULONG_PTR>(mapping) + region - 1) & ~ULONG_PTR{region - 1};
    auto code = reinterpret_cast<char *>(aligned + (slotWritesTarget ? region : 0));
    auto hole = reinterpret_cast<char *>(aligned + (slotWritesTarget ? 0 : region));
    for (size_t index = 0; index < count; ++index) {
        const auto &test = cases[index + firstCase];
        const ULONG addressInstruction = slotWritesTarget ? 0xec9e0000u : 0xec7e0000u;
        const ULONG slot = addressSlot && test.delayed ? addressInstruction : (test.delayed ? 0x34030008u : 0x0000f825u);
        const ULONG body[] = {test.instruction, slot, 0,
                              test.link ? 0x67e20001u : 0x34020001u, 0xd8080000,
                              test.link ? 0x67e20002u : 0x34020002u, 0xd8080000};
        auto entry = code + index * stride;
        std::memcpy(entry, body, sizeof(body));
        if (test.delayed) {
            const ULONG add = slotWritesTarget ? 0x0044102du : 0x0043102du;
            const ULONG targets[] = {body[3], add, 0xd8080000, body[5], add, 0xd8080000};
            std::memcpy(entry + 3 * sizeof(ULONG), targets, sizeof(targets));
        }
    }
    __builtin___clear_cache(code, code + count * stride);
    int result = mprotect(code, count * stride, PROT_READ | PROT_EXEC) || munmap(hole, region) ? 10 : 0;
    linkedFixture = true;
    for (size_t index = 0; !result && index < count; ++index) {
        const auto &test = cases[index + firstCase];
        const auto address = reinterpret_cast<ULONG_PTR>(code + index * stride);
        const auto link = test.link ? address + (test.delayed ? 8 : 4) : 0;
        const auto firstInput = address + 3 * sizeof(ULONG) - test.offset;
        const auto secondInput = address + (test.delayed ? 6 : 5) * sizeof(ULONG) - test.offset;
        linkBaseFixture = test.linkBase;
        const auto slotValue = addressSlot ? address + 4 : (test.delayed ? 8 : 0);
        result = check(reinterpret_cast<Entry>(address), link + slotValue + 1, link + slotValue + 2,
                       test.delayed, secondInput, 0, 0, firstInput, false, addressSlot && !slotWritesTarget,
                       slotWritesTarget ? 0xec800000 : 0);
        if (result) std::fprintf(stderr, "%s hook failed at stage %d\n", test.name, result);
    }
    if (!result && slotWritesTarget) {
        constexpr ULONG_PTR gap = 0x500000;
        const auto address = reinterpret_cast<ULONG_PTR>(code);
        const auto previousLow = DetourSetSystemRegionLowerBound(reinterpret_cast<PVOID>(address - gap));
        const auto previousHigh = DetourSetSystemRegionUpperBound(reinterpret_cast<PVOID>(address + gap));
        const auto setOffset = [&](char *entry, int offset) {
            const ULONG slot = 0xec800000u | (static_cast<ULONG>((offset - 4) / 4) & 0x7ffff);
            if (mprotect(code, region, PROT_READ | PROT_WRITE)) return false;
            std::memcpy(entry + 4, &slot, sizeof(slot));
            __builtin___clear_cache(entry + 4, entry + 8);
            return !mprotect(code, region, PROT_READ | PROT_EXEC);
        };
        for (size_t index = 0; !result && index < count; ++index) {
            auto entry = code + index * stride;
            const auto pc = reinterpret_cast<ULONG_PTR>(entry);
            const bool links = cases[index + firstCase].link;
            for (int offset : {-32768,32764,32772}) {
                const bool useLink = offset > 32767;
                if (useLink && !links) continue;
                if (!setOffset(entry, offset)) { result = 10; break; }
                const auto value = pc + offset + (links ? pc + 8 : 0);
                const ULONG slot = (useLink ? 0x67e40000u : 0x67240000u) | static_cast<uint16_t>(offset - (useLink ? 8 : 0));
                result = check(reinterpret_cast<Entry>(entry), value + 1, value + 2, true, pc + 24, 0, gap, pc + 12,
                               false, false, slot);
                if (result) { std::fprintf(stderr,"far %s address slot offset %d failed at stage %d\n",cases[index + firstCase].name,offset,result); break; }
            }
        }
        if (!setOffset(code, 32772)) result = 10;
        ULONG saved[2];
        std::memcpy(saved, code, sizeof(saved));
        const auto entry = reinterpret_cast<Entry>(code);
        original = entry;
        if (DetourTransactionBegin()) {
            result = 2;
        } else {
            const auto attach = DetourAttach(reinterpret_cast<PVOID *>(&original), reinterpret_cast<PVOID>(replacement));
            const auto abort = DetourTransactionAbort();
            if (!attach || abort || original != entry || std::memcmp(saved, code, sizeof(saved))) result = 17;
        }
        DetourSetSystemRegionLowerBound(previousLow);
        DetourSetSystemRegionUpperBound(previousHigh);
        if (result) std::fprintf(stderr, "out-of-range aliased slot was not rejected at stage %d\n", result);
    }
    linkBaseFixture = false;
    linkedFixture = false;
    const int unmapped = munmap(mapping, bytes);
    return unmapped && !result ? 11 : result;
}

static bool checkCompactFetchFault(Entry entry, LONG offset, char *page, size_t bytes, ULONG_PTR slotAddress)
{
    const auto target = page + 16;
    const auto pc = reinterpret_cast<ULONG_PTR>(target);
    const auto link = reinterpret_cast<ULONG_PTR>(entry) + 4;
    const auto faults = [&](Entry site, bool patched) {
        const LoadFaultRecovery recovery{page, bytes, link + 7 + patched, 0, 0, PROT_READ | PROT_EXEC};
        return faultsAtLoadAddress(site, target, patched, pc, 31, link, pc - offset, SEGV_ACCERR, &recovery);
    };
    ULONG saved[2];
    std::memcpy(saved, reinterpret_cast<const void *>(entry), sizeof(saved));
    original = entry;
    auto alias = reinterpret_cast<PVOID *>(&original);
    const auto hook = reinterpret_cast<PVOID>(replacement);
    if (!faults(entry, false) || DetourTransactionBegin() || DetourAttach(alias, hook) || DetourTransactionCommit()) return false;
    const auto relocated = reinterpret_cast<ULONG_PTR>(original);
    uint32_t linkWord;
    if (!detour_mips64r6_encode_address(31, link, slotAddress, linkWord)) linkWord = 0x673f0004;
    const ULONG pair[] = {0x03e00009, linkWord};
    const bool sameLayout = slotAddress >= relocated + sizeof(ULONG) && slotAddress - relocated < 21 * sizeof(ULONG) &&
        !std::memcmp(reinterpret_cast<const void *>(slotAddress - sizeof(ULONG)), pair, sizeof(pair));
    const bool valid = sameLayout && faults(original, false) && faults(entry, true);
    return !DetourTransactionBegin() && !DetourDetach(alias, hook) && !DetourTransactionCommit() &&
        valid && original == entry && !std::memcmp(saved, reinterpret_cast<const void *>(entry), sizeof(saved)) && faults(entry, false);
}

static int checkFarAliasedSlot()
{
    constexpr uint64_t sampleEntry = 0x120004000, sampleTrampoline = sampleEntry + 0x500100;
    constexpr ULONG linkToT9 = 0x0080c809;
    for (int offset : {-32768,-32760,32772}) {
        const ULONG slot = 0xec800000u | (static_cast<ULONG>((offset - 4) / 4) & 0x7ffff);
        DetourMips64r6Words words{};
        if (detour_mips64r6_relocate(linkToT9,slot,sampleEntry,sampleTrampoline,words)) return 16;
        const auto count = detour_mips64r6_relocate_entry(linkToT9,slot,sampleEntry,sampleTrampoline,words);
        if (offset == -32768 ? count != 0 : count < 2 || words[count - 2] != 0x00800009 ||
            words[count - 1] != (0x67240000u | static_cast<uint16_t>(offset - 8))) return 16;
    }
    constexpr size_t region = 0x10000;
    constexpr ULONG_PTR gap = 0x500000;
    constexpr size_t span = 3 * gap + 4 * region;
    auto mapping = mmap(nullptr, span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (mapping == MAP_FAILED) return 9;
    const auto boundary = (reinterpret_cast<ULONG_PTR>(mapping) + 2 * gap + 2 * region) & ~ULONG_PTR{region - 1};
    auto pages = reinterpret_cast<char *>(boundary - region);
    auto hole = reinterpret_cast<void *>(boundary - gap - 2 * region);
    enum Layout { aligned, matching, entryRelative };
    const struct { ULONG instruction; LONG offset; bool compact; Layout layout = aligned; } cases[] = {
        {0x0080fc09, 0, false},
        {0xf81ffffc, -4, true}, {0xf81ffffc, -4, true, matching},
        {0xf81f0000, 0, true}, {0xf81f0000, 0, true, matching},
        {0xf81f0004, 4, true}, {0xf81f0004, 4, true, matching},
        {0xf81f8000, -32768, true, entryRelative}, {0xf81f0000, 0, true, entryRelative},
        {0xf81f7fff, 32767, true, entryRelative},
    };
    int result = munmap(hole, region) ? 10 : 0;
    auto fetchPage = reinterpret_cast<char *>(boundary + region);
    if (!result && !mprotect(fetchPage, region, PROT_READ | PROT_WRITE)) {
        const ULONG target[] = {0x67e20007, 0xd8080000};
        std::memcpy(fetchPage + 16, target, sizeof(target));
        __builtin___clear_cache(fetchPage + 16, fetchPage + 16 + sizeof(target));
        if (mprotect(fetchPage, region, PROT_READ)) result = 10;
    } else result = 10;
    ULONG_PTR slotAddress = 0;
    for (const auto &test : cases) {
        if (result) break;
        const auto link = boundary + (test.layout == matching ? slotAddress & (region - 1) : test.layout == entryRelative ? 0x4000 : 0);
        if (test.layout == matching && link == boundary) {
            result = 16;
            break;
        }
        auto source = reinterpret_cast<char *>(link - sizeof(ULONG));
        const ULONG add = test.compact ? 0 : 0x0044102d;
        const ULONG body[] = {test.instruction, test.compact ? 0x0000000du : 0xec9e0000u, 0,
                              0x67e20001, add, 0xd8080000,
                              0x67e20002, add, 0xd8080000};
        if (mprotect(pages, 2 * region, PROT_READ | PROT_WRITE)) {
            result = 10;
            break;
        }
        std::memcpy(source, body, sizeof(body));
        __builtin___clear_cache(source, source + sizeof(body));
        if (mprotect(pages, 2 * region, PROT_READ | PROT_EXEC)) {
            result = 10;
            break;
        }
        linkedFixture = true;
        linkBaseFixture = test.compact;
        const auto expected = test.compact ? link : link * 2 + 4;
        result = check(reinterpret_cast<Entry>(source), expected + 1, expected + 2, !test.compact,
                       link + 20 - test.offset, 0, gap, link + 8 - test.offset,
                       false, false, test.layout == entryRelative ? 0x673f0004 : test.layout == matching ? 0xeffe0000 : test.compact ? 0xefff0000 : 0xec9f0000,
                       0, &slotAddress);
        if (!result && test.layout == entryRelative) {
            uint32_t words[7]{};
            const auto destination = slotAddress - (test.offset ? 8 : 4);
            if (detour_mips64r6_copy_indirect_compact(test.instruction, link - 4, destination, words)) result = 16;
        }
        if (!result && test.compact && !checkCompactFetchFault(reinterpret_cast<Entry>(source), test.offset,
                                                               fetchPage, region, slotAddress)) result = 19;
        linkBaseFixture = false;
        linkedFixture = false;
        if (result) std::fprintf(stderr, "far aliased jump %08x (layout: %d) failed at stage %d\n",
                                 test.instruction, test.layout, result);
    }
    return munmap(mapping, span) && !result ? 11 : result;
}

static int checkAliasedLoadSlots()
{
    constexpr size_t region = 0x10000;
    constexpr size_t span = 4 * region;
    constexpr size_t stride = 64;
    auto mapping = mmap(nullptr, span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) return 9;
    const auto address = (reinterpret_cast<ULONG_PTR>(mapping) + 2 * region) & ~ULONG_PTR{region - 1};
    auto source = reinterpret_cast<char *>(address);
    constexpr ULONG jumps[] = {0x00800009, 0x00800409, 0x0080f809, 0x0080fc09};
    constexpr struct { const char *name; ULONG instruction; ULONG_PTR value; } loads[] = {
        {"LWPC", 0xec880009, 0xffffffff80000001},
        {"LWUPC", 0xec900009, 0x80000001},
        {"LDPC", 0xec980005, 0x1234567880000001},
    };
    constexpr auto jumpCount = sizeof(jumps) / sizeof(jumps[0]);
    constexpr auto loadCount = sizeof(loads) / sizeof(loads[0]);
    int result = mprotect(source, region, PROT_READ | PROT_WRITE) ? 10 : 0;
    if (!result) {
        auto entry = source;
        for (const auto jump : jumps) {
            const bool link = (jump & 0xf800) != 0;
            for (const auto &load : loads) {
                const ULONG code[] = {jump, load.instruction, 0,
                                      link ? 0x67e20001u : 0x34020001u, 0x0044102d, 0xd8080000,
                                      link ? 0x67e20002u : 0x34020002u, 0x0044102d, 0xd8080000,
                                      0, 0x80000001, 0x12345678};
                std::memcpy(entry, code, sizeof(code));
                entry += stride;
            }
        }
        __builtin___clear_cache(source, entry);
        if (mprotect(source, region, PROT_READ | PROT_EXEC) || munmap(source - region, region)) result = 10;
    }
    linkedFixture = true;
    for (size_t index = 0; !result && index < jumpCount * loadCount; ++index) {
        const auto &load = loads[index % loadCount];
        const auto jump = jumps[index / loadCount];
        const auto entry = address + index * stride;
        const auto expected = load.value + ((jump & 0xf800) ? entry + 8 : 0);
        result = check(reinterpret_cast<Entry>(entry), expected + 1, expected + 2, true,
                       entry + 24, 0, 0, entry + 12);
        if (result) std::fprintf(stderr, "aliased %s slot of %08x failed at stage %d\n", load.name, jump, result);
    }
    linkedFixture = false;
    return munmap(mapping, span) && !result ? 11 : result;
}

static int checkMsa(bool targetsSlot = false, bool addressSlot = false)
{
    constexpr ULONG instructions[] = {0x457f0003, 0x45ff0003, 0x471f0003, 0x479f0003, 0x473f0003,
                                     0x47bf0003, 0x475f0003, 0x47df0003, 0x477f0003, 0x47ff0003};
    constexpr size_t stride = 64;
    constexpr size_t count = sizeof(instructions) / sizeof(instructions[0]);
    constexpr size_t bytes = count * stride;
    auto mapping = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) return 9;
    auto code = static_cast<char *>(mapping);
    for (size_t index = 0; index < count; ++index) {
        const ULONG body[] = {targetsSlot ? instructions[index] & 0xffff0000 : instructions[index],
                              addressSlot ? 0xec400000u : targetsSlot ? 0x64840001u : 0x34020001u,
                              addressSlot ? 0u : targetsSlot ? 0x0080102du : 0x24420002u,
                              0xd81f0000, 0x24420004, 0xd81f0000};
        std::memcpy(code + index * stride, body, sizeof(body));
    }
    __builtin___clear_cache(code, code + bytes);
    int result = mprotect(code, bytes, PROT_READ | PROT_EXEC) ? 10 : 0;
    constexpr ULONG_PTR ones = ~ULONG_PTR{0};
    alignas(16) const ULONG_PTR vectors[][2] = {
        {0, 0}, {ones, ones}, {ones ^ 0xff, ones}, {ones ^ 0xffff, ones},
        {ones ^ 0xffffffff, ones}, {0, ones},
    };
    const auto address = reinterpret_cast<ULONG_PTR>(code);
    constexpr ULONG_PTR distances[] = {0, 0x500000};
    msaFixture = true;
    for (const auto gap : distances) {
        if (result) break;
        const auto previousLow = gap ? DetourSetSystemRegionLowerBound(reinterpret_cast<PVOID>(address - gap)) : nullptr;
        const auto previousHigh = gap ? DetourSetSystemRegionUpperBound(reinterpret_cast<PVOID>(address + bytes + gap)) : nullptr;
        for (size_t index = 0; !result && index < count; ++index) {
            const auto entry = reinterpret_cast<Entry>(code + index * stride);
            const bool nonzero = index % 2 != 0;
            const auto zero = reinterpret_cast<ULONG_PTR>(vectors[0]);
            const auto slotAddress = reinterpret_cast<ULONG_PTR>(entry) + 4;
            const auto first = addressSlot ? slotAddress : targetsSlot ? zero + (nonzero ? 1 : 2) : nonzero ? 3 : 5;
            for (size_t vector = 1; !result && vector < sizeof(vectors) / sizeof(vectors[0]); ++vector) {
                const bool anyZero = index >= 2 && vector >= index / 2 + 1;
                const bool taken = anyZero != nonzero;
                const auto input = reinterpret_cast<ULONG_PTR>(vectors[vector]);
                const auto second = addressSlot ? slotAddress : targetsSlot ? input + (taken ? 2 : 1) : taken ? 5 : 3;
                result = check(entry, first, second, true, input, 0, gap, zero);
                if (result) std::fprintf(stderr, "MSA branch %08x vector %zu (far=%d) failed at stage %d\n",
                                         instructions[index], vector, gap != 0, result);
            }
        }
        if (gap) {
            DetourSetSystemRegionLowerBound(previousLow);
            DetourSetSystemRegionUpperBound(previousHigh);
        }
    }
    msaFixture = false;
    return munmap(code, bytes) && !result ? 11 : result;
}

static int checkDirectJumps(bool addressSlot = false, bool targetsSlot = false, bool loadSlot = false, bool farLoad = false, unsigned dest = 2)
{
    constexpr ULONG_PTR jumpRegion = 0x10000000;
    constexpr ULONG_PTR slotRegion = 0x10000;
    constexpr size_t bytes = jumpRegion * 2 + 4 * slotRegion;
    auto mapping = mmap(nullptr, bytes, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (mapping == MAP_FAILED) return 9;
    const auto start = reinterpret_cast<ULONG_PTR>(mapping);
    const auto boundary = (start + jumpRegion / 2 + slotRegion * 2 + jumpRegion - 1) & ~(jumpRegion - 1);
    auto codePage = reinterpret_cast<char *>(boundary + slotRegion);
    auto code = dest == 31 ? codePage + 0x7ffc : farLoad ? codePage + 0xc000 : codePage;
    auto data = codePage + slotRegion;
    const ULONG_PTR minimumDistance = farLoad ? 0x500000 : slotRegion;
    auto hole = reinterpret_cast<void *>(boundary - minimumDistance);
    constexpr ULONG loads[] = {0xec480000, 0xec500000, 0xec580000};
    constexpr ULONG_PTR values[] = {0xffffffff80000001, 0x80000001, 0x1234567880000001};
    const unsigned count = loadSlot ? 12 : targetsSlot ? 3 : addressSlot ? 4 : 2;
    const size_t stride = addressSlot ? 16 : 64;
    const char *names[] = {"J", "JAL", "BAL", "NAL"};
    int result = 0;
    if (mprotect(codePage, slotRegion, PROT_READ | PROT_WRITE)) result = 10;
    if (!result && loadSlot) {
        constexpr uint64_t value = 0x1234567880000001;
        if (mprotect(data, slotRegion, PROT_READ | PROT_WRITE)) result = 10;
        else {
            for (unsigned index = 0; index < (dest == 31 ? count : 1u); ++index)
                std::memcpy(data + index * stride, &value, sizeof(value));
            if (mprotect(data, slotRegion, PROT_READ)) result = 10;
        }
    }
    if (!result) {
        for (unsigned index = 0; index < count; ++index) {
            auto entry = code + index * stride;
            if (loadSlot) {
                const auto kind = index % 4;
                const auto target = reinterpret_cast<ULONG_PTR>(entry + 16);
                const ULONG direct = (kind ? 0x0c000000 : 0x08000000) | ((target >> 2) & 0x03ffffff);
                const ULONG branch = kind < 2 ? direct : (kind == 2 ? 0x04110003u : 0x04100000u);
                ULONG load;
                const auto operand = data + (dest == 31 ? index * stride : 0);
                if (!detour_mips64r6_reencode_pcrel((loads[index / 4] & ~0x03e00000u) | (dest << 21), reinterpret_cast<ULONG_PTR>(operand),
                                                  reinterpret_cast<ULONG_PTR>(entry + 4), load)) {
                    result = 10;
                    break;
                }
                const ULONG sum = (dest << 21) | (kind ? 31u << 16 : 0) | 0x102d;
                const ULONG body[] = {branch, load, kind == 3 ? sum : 0u,
                                      kind == 3 ? 0xd8080000u : 0u, sum,
                                      0xd8080000};
                std::memcpy(entry, body, sizeof(body));
                continue;
            }
            if (targetsSlot) {
                const auto slot = reinterpret_cast<ULONG_PTR>(entry + 4);
                const ULONG direct = (index ? 0x0c000000 : 0x08000000) | ((slot >> 2) & 0x03ffffff);
                const ULONG body[] = {index < 2 ? direct : 0x04110000u, addressSlot ? 0xec5e0000u : 0x64840001u,
                                      addressSlot ? (index ? 0x005f102du : 0u) : (index ? 0x009f102du : 0x0080102du),
                                      0xd8080000};
                std::memcpy(entry, body, sizeof(body));
                continue;
            }
            if (addressSlot) {
                const auto target = reinterpret_cast<ULONG_PTR>(entry + 8);
                const ULONG direct = (index ? 0x0c000000 : 0x08000000) | ((target >> 2) & 0x03ffffff);
                const ULONG branch = index < 2 ? direct : (index == 2 ? 0x04110001u : 0x04100000u);
                const ULONG body[] = {branch, 0xec5e0000, index ? 0x005f102du : 0u, 0xd8080000};
                std::memcpy(entry, body, sizeof(body));
                continue;
            }
            const auto target = reinterpret_cast<ULONG_PTR>(entry + 16);
            const ULONG branch = (index ? 0x0c000000 : 0x08000000) | ((target >> 2) & 0x03ffffff);
            const ULONG body[] = {branch, index ? 0x67e20008u : 0x34020008u, 0, 0, 0xd8080000};
            std::memcpy(entry, body, sizeof(body));
        }
        __builtin___clear_cache(codePage, codePage + slotRegion);
        if (mprotect(codePage, slotRegion, PROT_READ | PROT_EXEC) || munmap(hole, slotRegion)) result = 10;
    }
    linkedFixture = true;
    for (unsigned index = 0; !result && index < count; ++index) {
        const auto address = reinterpret_cast<ULONG_PTR>(code + index * stride);
        const auto expected = loadSlot ? values[index / 4] + (index % 4 ? dest == 31 ? values[index / 4] : address + 8 : 0) :
            addressSlot ? address + 4 + (index ? address + 8 : 0) :
            targetsSlot ? (index ? address + 10 : 2) : (index ? address + 16 : 8);
        const auto operand = data + (dest == 31 ? index * stride : 0);
        if (dest == 31 && !(index % 4)) {
            if (!checkLoadSlotOutOfRange(reinterpret_cast<Entry>(address), expected)) result = 18;
            continue;
        }
        constexpr ULONG entryLoads[] = {0x8c000000, 0x9c000000, 0xdc000000};
        const unsigned slotBase = (dest == 25 && index % 4) || dest == 31 ? 31 : 25;
        const ULONG slotOpcode = farLoad ? entryLoads[index / 4] | (slotBase << 21) | (dest << 16) |
            static_cast<uint16_t>(reinterpret_cast<ULONG_PTR>(operand) - address - (slotBase == 31 ? 8 : 0)) :
            loadSlot ? loads[index / 4] & 0xffff0000 : 0;
        result = check(reinterpret_cast<Entry>(address), expected, expected + (targetsSlot && !addressSlot),
                       true, 1, 0, minimumDistance, 0, true, false, slotOpcode, loadSlot ? 0x10000001 : 0);
        if (!result && loadSlot && !farLoad) {
            constexpr ULONG_PTR gap = 0x500000;
            const auto previousLow = DetourSetSystemRegionLowerBound(reinterpret_cast<PVOID>(address - gap));
            const auto previousHigh = DetourSetSystemRegionUpperBound(reinterpret_cast<PVOID>(address + gap));
            const bool rejected = checkLoadSlotOutOfRange(reinterpret_cast<Entry>(address), expected);
            DetourSetSystemRegionLowerBound(previousLow);
            DetourSetSystemRegionUpperBound(previousHigh);
            if (!rejected) result = 17;
        }
        if (!result && loadSlot && !checkLoadFault(reinterpret_cast<Entry>(address), operand, slotRegion, true, farLoad ? minimumDistance : 0,
                                                   0, 0, data, slotBase)) result = 19;
        if (result) std::fprintf(stderr, "%s cross-region hook case %u failed at stage %d\n",
                                 names[loadSlot ? index % 4 : index], index, result);
    }
    linkedFixture = false;
    return munmap(mapping, bytes) && !result ? 11 : result;
}

static int checkDirectReachableRegion()
{
    constexpr ULONG_PTR jumpRegion = 0x10000000;
    constexpr ULONG_PTR slotRegion = 0x10000;
    constexpr size_t bytes = 2 * jumpRegion + 4 * slotRegion;
    auto mapping = mmap(nullptr, bytes, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (mapping == MAP_FAILED) return 9;
    const auto start = reinterpret_cast<ULONG_PTR>(mapping);
    const auto boundary = (start + slotRegion + jumpRegion - 1) & ~(jumpRegion - 1);
    auto source = reinterpret_cast<char *>(boundary + slotRegion);
    auto target = reinterpret_cast<char *>(boundary + 3 * jumpRegion / 4);
    auto unreachable = reinterpret_cast<void *>(boundary - slotRegion);
    auto reachable = source + slotRegion;
    constexpr size_t stride = 32;
    constexpr struct { ULONG slot; ULONG_PTR expected; } cases[] = {
        {0xec480003, 0xffffffff80000001}, {0xec500003, 0x80000001}, {0xec580002, 0x1234567880000001},
        {0x3402002a, 42},
    };
    constexpr auto count = 2 * sizeof(cases) / sizeof(cases[0]);
    int result = 0;
    if (mprotect(source, slotRegion, PROT_READ | PROT_WRITE) || mprotect(target, slotRegion, PROT_READ | PROT_WRITE)) {
        result = 10;
    } else {
        for (size_t index = 0; index < count; ++index) {
            const bool link = index % 2 != 0;
            auto destination = target + index * stride;
            const ULONG jump = (link ? 0x0c000000 : 0x08000000) |
                ((reinterpret_cast<ULONG_PTR>(destination) >> 2) & 0x03ffffff);
            const ULONG entry[] = {jump, cases[index / 2].slot, 0, 0, 0x80000001, 0x12345678};
            const ULONG body[] = {link ? 0x005f102du : 0u, 0xd8080000};
            std::memcpy(source + index * stride, entry, sizeof(entry));
            std::memcpy(destination, body, sizeof(body));
        }
        __builtin___clear_cache(source, source + count * stride);
        __builtin___clear_cache(target, target + count * stride);
        if (mprotect(source, slotRegion, PROT_READ | PROT_EXEC) || mprotect(target, slotRegion, PROT_READ | PROT_EXEC) ||
            munmap(unreachable, slotRegion) || munmap(reachable, slotRegion)) result = 10;
    }
    linkedFixture = true;
    for (size_t index = 0; !result && index < count; ++index) {
        auto entry = source + index * stride;
        const auto expected = cases[index / 2].expected + (index % 2 ? reinterpret_cast<ULONG_PTR>(entry + 8) : 0);
        result = check(reinterpret_cast<Entry>(entry), expected, expected, true, 1, 0, slotRegion - count * stride);
        if (result) std::fprintf(stderr, "%s reachable-region search, slot %08x, failed at stage %d\n",
                                 index % 2 ? "JAL" : "J", cases[index / 2].slot, result);
    }
    linkedFixture = false;
    return munmap(mapping, bytes) && !result ? 11 : result;
}

static constexpr BranchFixture farLinkBranches[] = {
    {"BEQZALC", 0x20047fff, 1, 0, true}, {"BNEZALC", 0x60047fff, 1, 0, false},
    {"BLTZALC", 0x1c847fff, ~ULONG_PTR{0}, 0, false}, {"BGEZALC", 0x18847fff, ~ULONG_PTR{0}, 0, true},
    {"BLEZALC", 0x18047fff, 1, 0, true}, {"BGTZALC", 0x1c047fff, 1, 0, false},
};

static int checkConditionalBeyondBc()
{
    constexpr ULONG_PTR jumpRegion = 0x10000000;
    constexpr ULONG_PTR slotRegion = 0x10000;
    constexpr size_t bytes = 2 * jumpRegion;
    auto mapping = mmap(nullptr, bytes, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (mapping == MAP_FAILED) return 9;
    const auto start = reinterpret_cast<ULONG_PTR>(mapping);
    const auto boundary = (start + jumpRegion - 1) & ~(jumpRegion - 1);
    auto source = reinterpret_cast<char *>(boundary + jumpRegion / 2 - slotRegion);
    auto target = source + 2 * slotRegion;
    auto hole = reinterpret_cast<void *>(boundary);
    constexpr auto &links = farLinkBranches;
    constexpr auto linkCount = sizeof(links) / sizeof(links[0]);
    constexpr auto compareCount = sizeof(comparisons) / sizeof(comparisons[0]);
    constexpr size_t stride = 4 * sizeof(ULONG);
    constexpr size_t linkStart = 6;
    constexpr size_t compareStart = linkStart + linkCount;
    int result = 0;
    if (mprotect(source, slotRegion, PROT_READ | PROT_WRITE) || mprotect(target, slotRegion, PROT_READ | PROT_WRITE)) {
        result = 10;
    } else {
        constexpr ULONG entries[][4] = {
            {0x10807fff, 0x24020001, 0x24420001, 0xd81f0000},
            {0x10807fff, 0xec400000, 0x64420001, 0xd81f0000},
            {0xc8007fff, 0, 0, 0},
            {0xe8007fff, 0, 0, 0},
            {0x04117fff, 0x3402002a, 0, 0},
            {0x04117fff, 0xec400000, 0, 0},
        };
        constexpr ULONG bodies[][4] = {
            {0x24420002, 0xd81f0000, 0, 0},
            {0x64420002, 0xd81f0000, 0, 0},
            {0x3402002a, 0xd8080000, 0, 0},
            {0x03e01025, 0xd8080000, 0, 0},
            {0x005f102d, 0xd8080000, 0, 0},
            {0x005f102d, 0xd8080000, 0, 0},
        };
        std::memcpy(source, entries, sizeof(entries));
        std::memcpy(target, bodies, sizeof(bodies));
        for (size_t index = 0; index < linkCount; ++index) {
            const ULONG entry[] = {links[index].instruction, 0x67e20001, 0xd8080000, 0};
            constexpr ULONG body[] = {0x67e20002, 0xd8080000, 0, 0};
            std::memcpy(source + (linkStart + index) * stride, entry, sizeof(entry));
            std::memcpy(target + (linkStart + index) * stride, body, sizeof(body));
        }
        for (size_t index = 0; index < compareCount; ++index) {
            const ULONG instruction = (comparisons[index].instruction & ~0xffffu) | 0x7fff;
            const ULONG entry[] = {instruction, 0x34020001, 0xd81f0000, 0};
            constexpr ULONG body[] = {0x34020002, 0xd81f0000, 0, 0};
            std::memcpy(source + (compareStart + index) * stride, entry, sizeof(entry));
            std::memcpy(target + (compareStart + index) * stride, body, sizeof(body));
        }
        __builtin___clear_cache(source, source + (compareStart + compareCount) * stride);
        __builtin___clear_cache(target, target + (compareStart + compareCount) * stride);
        if (mprotect(source, slotRegion, PROT_READ | PROT_EXEC) || mprotect(target, slotRegion, PROT_READ | PROT_EXEC) ||
            munmap(hole, slotRegion)) result = 10;
    }
    if (!result) {
        result = check(reinterpret_cast<Entry>(source), 3, 2, true, 1, 0, jumpRegion / 2 - 2 * slotRegion);
        if (result) std::fprintf(stderr, "BEQ beyond BC reach failed at stage %d\n", result);
    }
    if (!result) {
        auto entry = source + 4 * sizeof(ULONG);
        const auto slot = reinterpret_cast<ULONG_PTR>(entry + sizeof(ULONG));
        result = check(reinterpret_cast<Entry>(entry), slot + 2, slot + 1, true, 1, 0,
                       jumpRegion / 2 - 2 * slotRegion);
        if (result) std::fprintf(stderr, "BEQ with ADDIUPC slot beyond BC reach failed at stage %d\n", result);
    }
    linkedFixture = true;
    for (size_t index = 2; !result && index < linkStart; ++index) {
        auto entry = source + index * stride;
        const auto address = reinterpret_cast<ULONG_PTR>(entry);
        const ULONG_PTR expected[] = {42, address + 4, address + 8 + 42, address + 8 + address + 4};
        const char *names[] = {"BC", "BALC", "BAL", "BAL with ADDIUPC"};
        const auto value = expected[index - 2];
        result = check(reinterpret_cast<Entry>(entry), value, value, index >= 4, 1, 0, jumpRegion / 2 - 2 * slotRegion);
        if (result) std::fprintf(stderr, "%s beyond BC reach failed at stage %d\n", names[index - 2], result);
    }
    for (size_t index = 0; !result && index < linkCount; ++index) {
        const auto &test = links[index];
        auto entry = source + (linkStart + index) * stride;
        const auto link = reinterpret_cast<ULONG_PTR>(entry + sizeof(ULONG));
        result = check(reinterpret_cast<Entry>(entry), link + (test.zeroInputsTaken ? 2 : 1),
                       link + (test.zeroInputsTaken ? 1 : 2), false, test.left, test.right,
                       jumpRegion / 2 - 2 * slotRegion);
        if (result) std::fprintf(stderr, "%s beyond BC reach failed at stage %d\n", test.name, result);
    }
    linkedFixture = false;
    for (size_t index = 0; !result && index < compareCount; ++index) {
        const auto &test = comparisons[index];
        auto entry = source + (compareStart + index) * stride;
        const auto expected = test.zeroInputsTaken ? 2 : 1;
        result = check(reinterpret_cast<Entry>(entry), expected, 3 - expected, false, test.left, test.right,
                       jumpRegion / 2 - 2 * slotRegion);
        if (result) std::fprintf(stderr, "%s beyond BC reach failed at stage %d\n", test.name, result);
    }
    return munmap(mapping, bytes) && !result ? 11 : result;
}

static int checkGuardPage()
{
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto mapping = mmap(nullptr, pageSize * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) return 9;
    auto guard = static_cast<char *>(mapping) + pageSize;
    auto site = guard - sizeof(ULONG);
    const auto test = [&](ULONG instruction, LONG expected) {
        if (mprotect(mapping, pageSize, PROT_READ | PROT_WRITE)) return false;
        std::memcpy(site, &instruction, sizeof(instruction));
        __builtin___clear_cache(site, guard);
        if (mprotect(mapping, pageSize, PROT_READ | PROT_EXEC) || DetourTransactionBegin()) return false;
        auto entry = reinterpret_cast<Entry>(site);
        original = entry;
        const auto attached = DetourAttach(reinterpret_cast<PVOID *>(&original), reinterpret_cast<PVOID>(replacement));
        const auto aborted = DetourTransactionAbort();
        return attached == expected && !aborted && original == entry && !std::memcmp(site, &instruction, sizeof(instruction));
    };
    const bool valid = !mprotect(guard, pageSize, PROT_NONE) && test(0x10850003, ERROR_INVALID_BLOCK) &&
        test(0x457f0003, ERROR_INVALID_BLOCK) && test(0xd8040000, NO_ERROR);
    return !munmap(mapping, pageSize * 2) && valid ? 0 : 13;
}

static bool checkCompactSelfCopy()
{
    ULONG buffer[64] = {};
    auto source = buffer + 24;
    for (const ULONG instruction : {0xcbffffffu, 0xebffffffu, 0x2085ffffu, 0xd89fffffu, 0x2004ffffu}) {
        *source = instruction;
        for (auto destination : {buffer, buffer + 32}) {
            PVOID target = nullptr;
            LONG extra = -1;
            if (DetourCopyInstruction(destination, nullptr, source, &target, &extra) != source + 1 ||
                target != source || extra < 0 || extra % 4 || extra > 17 * 4) return false;
            const bool compare = instruction == 0x2085ffffu || instruction == 0xd89fffffu;
            const auto transfer = destination + (compare ? 0 : extra / 4);
            const ULONG mask = compare ? (instruction == 0xd89fffffu ? 0x1fffffu : 0xffffu) : 0x03ffffffu;
            const ULONG prefix = compare ? instruction & ~mask : 0xc8000000u;
            if (*transfer != (prefix | (static_cast<ULONG>(source - (transfer + 1)) & mask))) return false;
            DetourMips64r6Words trampoline;
            const auto count = detour_mips64r6_relocate_entry(instruction, 0, reinterpret_cast<ULONG_PTR>(source),
                reinterpret_cast<ULONG_PTR>(destination), trampoline);
            if (!count) return false;
            const auto index = compare ? 0 : count - 1;
            if (trampoline[index] != (prefix | ((0u - index - 1) & mask))) return false;
        }
    }
    return true;
}

static int checkSingleDelayedCopy()
{
    constexpr ULONG sentinel = 0xdeadbeef;
    ULONG code[8] = {};
    const auto address = reinterpret_cast<ULONG_PTR>(code + 4);
    const ULONG jump = 0x08000000 | ((address >> 2) & 0x03ffffff);
    const ULONG instructions[] = {0x10850003, 0x45230003, 0x457f0003, jump, 0x00800409};
    for (const auto instruction : instructions) {
        code[0] = instruction;
        code[2] = code[3] = sentinel;
        PVOID target = nullptr;
        LONG extra = -1;
        const auto expectedTarget = instruction == 0x00800409 ? DETOUR_INSTRUCTION_TARGET_DYNAMIC : code + 4;
        const auto expected = instruction == jump || instruction == 0x00800409 ? instruction : (instruction & ~0xffffu) | 1;
        if (DetourCopyInstruction(code + 2, nullptr, code, &target, &extra) != code + 1 ||
            target != expectedTarget || extra || code[2] != expected || code[3] != sentinel) return 14;
    }
    const ULONG rejected[] = {0x10857fff, 0x0080f809, 0x04110003, 0x04100003, jump | 0x04000000};
    for (const auto instruction : rejected) {
        code[2] = instruction;
        code[0] = code[1] = sentinel;
        LONG extra = -1;
        if (DetourCopyInstruction(code, nullptr, code + 2, nullptr, &extra) ||
            GetLastError() != ERROR_INVALID_BLOCK || extra || code[0] != sentinel || code[1] != sentinel) return 15;
    }
    return 0;
}

enum class LoadLayout { nearZero, farValue, farZeroBefore, farZeroAfter, farV0Before, farT9After };

static int checkPcRelativeLoads(LoadLayout layout)
{
    const bool far = layout != LoadLayout::nearZero;
    const unsigned shortDest = layout == LoadLayout::farV0Before ? 2 : layout == LoadLayout::farT9After ? 25 : 0;
    const unsigned dest = layout == LoadLayout::farValue ? 2 : shortDest;
    const bool before = layout == LoadLayout::farZeroBefore || layout == LoadLayout::farV0Before;
    constexpr size_t region = 0x10000;
    constexpr size_t span = 0x400000;
    constexpr size_t stride = 16;
    constexpr ULONG instructions[] = {0xec080000, 0xec100000, 0xec180000};
    constexpr ULONG_PTR values[] = {0xffffffff80000001, 0x80000001, 0x1234567880000001};
    constexpr size_t count = sizeof(instructions) / sizeof(instructions[0]);
    auto mapping = mmap(nullptr, span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (mapping == MAP_FAILED) return 9;
    const auto base = (reinterpret_cast<ULONG_PTR>(mapping) + span / 2) & ~ULONG_PTR{region - 1};
    auto source = reinterpret_cast<char *>(base);
    auto dataPage = before ? source - region : source + region;
    auto data = before ? source - 8 : dataPage;
    auto hole = source - region;
    int result = 0;
    if (mprotect(source, region, PROT_READ | PROT_WRITE) || mprotect(dataPage, region, PROT_READ | PROT_WRITE)) result = 10;
    if (!result) std::memcpy(data, &values[2], sizeof(values[2]));
    auto entries = source + (before ? 0x4000 : layout == LoadLayout::farZeroAfter || shortDest ? region - 0x4000 : 0);
    auto copy = reinterpret_cast<ULONG *>(source + 0x180000);
    if (!result && shortDest && mprotect(copy, region, PROT_READ | PROT_WRITE)) result = 10;
    for (size_t index = 0; !result && index < count; ++index) {
        const auto offset = index * stride;
        const auto shift = index == 2 ? 3 : 2;
        const auto delta = reinterpret_cast<ULONG_PTR>(data) - reinterpret_cast<ULONG_PTR>(entries + offset);
        const ULONG body[] = {instructions[index] | (dest << 21) |
                                  static_cast<ULONG>((delta >> shift) & (index == 2 ? 0x3ffff : 0x7ffff)),
                              dest == 25 ? 0x03201025u : dest ? 0u : 0x34020007u, 0xd81f0000};
        std::memcpy(entries + offset, body, sizeof(body));
        if (shortDest) {
            LONG extra = 0;
            const ULONG loads[] = {0x8c000000, 0x9c000000, 0xdc000000};
            if (DetourCopyInstruction(copy, nullptr, entries + offset, nullptr, &extra) != entries + offset + 4 ||
                extra <= 0 || extra > 24 || extra % 4 || copy[extra / 4] != (loads[index] | (dest << 21) | (dest << 16))) result = 15;
        }
    }
    if (!result) {
        __builtin___clear_cache(source, source + region);
        if (mprotect(source, region, PROT_READ | PROT_EXEC) || mprotect(dataPage, region, PROT_READ)) result = 10;
    }
    for (size_t index = 0; !far && !result && index < count; ++index) {
        if (!checkLoadSlotOutOfRange(reinterpret_cast<Entry>(source + index * stride), 7)) result = 18;
    }
    if (!far && !result && munmap(hole, region)) result = 10;
    const ULONG_PTR gap = far ? 0x500000 : 0;
    const auto previousLow = far ? DetourSetSystemRegionLowerBound(reinterpret_cast<PVOID>(base - gap)) : nullptr;
    const auto previousHigh = far ? DetourSetSystemRegionUpperBound(reinterpret_cast<PVOID>(base + gap + region)) : nullptr;
    for (size_t index = 0; !result && index < count; ++index) {
        const auto entry = reinterpret_cast<Entry>(entries + index * stride);
        const auto expected = dest ? values[index] : 7;
        result = check(entry, expected, expected, false, 1, 0, gap);
        if (!result && !checkLoadFault(entry, data, region, false, gap, 0, 0, dataPage, 25, shortDest)) result = 19;
    }
    if (far) {
        DetourSetSystemRegionLowerBound(previousLow);
        DetourSetSystemRegionUpperBound(previousHigh);
    }
    if (result) std::fprintf(stderr, "PC-relative load layout %d failed at stage %d\n", int(layout), result);
    return munmap(mapping, span) && !result ? 11 : result;
}

static int checkUpperAddressExpansion()
{
    constexpr size_t region = 0x10000;
    constexpr size_t reach = 0x08000000;
    constexpr size_t gap = 0x500000;
    constexpr size_t span = 2 * reach + 4 * region;
    for (const bool negative : {false, true}) {
        auto mapping = mmap(nullptr, span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (mapping == MAP_FAILED) return 9;
        const auto base = (reinterpret_cast<ULONG_PTR>(mapping) + reach + 2 * region) & ~ULONG_PTR{region - 1};
        auto page = reinterpret_cast<char *>(base);
        auto source = page + sizeof(ULONG);
        auto hole = reinterpret_cast<void *>(negative ? base + gap + region : base - gap - region);
        int result = munmap(hole, region) ? 10 : 0;
        for (const bool aligned : {false, true}) {
            if (result) break;
            const ULONG body[] = {(aligned ? 0xec5f0000u : 0xec5e0000u) | (negative ? 0x8000u : 0x7fffu),
                                  0xd81f0000u};
            if (mprotect(page, region, PROT_READ | PROT_WRITE)) {
                result = 10;
                break;
            }
            std::memcpy(source, body, sizeof(body));
            __builtin___clear_cache(source, source + sizeof(body));
            if (mprotect(page, region, PROT_READ | PROT_EXEC)) {
                result = 10;
                break;
            }
            const auto addressBase = base + (aligned ? 0 : sizeof(ULONG));
            const auto expected = negative ? addressBase - 0x80000000u : addressBase + 0x7fff0000u;
            result = check(reinterpret_cast<Entry>(source), expected, expected, false, 1, 0, gap);
            if (result) std::fprintf(stderr, "%s %s limit expansion failed at stage %d\n",
                                     aligned ? "ALUIPC" : "AUIPC", negative ? "negative" : "positive", result);
        }
        if (munmap(mapping, span) && !result) result = 11;
        if (result) return result;
    }
    return 0;
}

static int checkBalcBoundary()
{
    constexpr size_t reach = 0x08000000;
    constexpr size_t region = 0x10000;
    constexpr size_t span = reach * 2 + region * 8;
    auto mapping = mmap(nullptr, span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (mapping == MAP_FAILED) return 9;
    const auto start = reinterpret_cast<ULONG_PTR>(mapping);
    const auto address = (start + reach + 3 * region) & ~ULONG_PTR{region - 1};
    auto source = reinterpret_cast<char *>(address);
    auto target = source - reach;
    auto hole = source - 2 * region;
    int result = 0;
    if (mprotect(source, region, PROT_READ | PROT_WRITE) || mprotect(target, region, PROT_READ | PROT_WRITE)) {
        result = 10;
    } else {
        const ULONG branch[] = {0xea000000, 0};
        const ULONG body[] = {0, 0x03e01025, 0xd8080000};
        std::memcpy(source, branch, sizeof(branch));
        std::memcpy(target, body, sizeof(body));
        __builtin___clear_cache(source, source + sizeof(branch));
        __builtin___clear_cache(target, target + sizeof(body));
        if (mprotect(source, region, PROT_READ | PROT_EXEC) || mprotect(target, region, PROT_READ | PROT_EXEC) ||
            munmap(hole, region)) result = 10;
    }
    if (!result) {
        linkedFixture = true;
        result = check(reinterpret_cast<Entry>(source), address + 4, address + 4, false, 1, 0, region);
        linkedFixture = false;
        if (result) std::fprintf(stderr, "BALC negative boundary failed at stage %d\n", result);
    }
    return munmap(mapping, span) && !result ? 11 : result;
}

enum class FarLinkForm { unconditional, argumentCondition, linkCondition };

static int checkLinkedAcrossRegions(bool backward, FarLinkForm form)
{
    const bool conditional = form != FarLinkForm::unconditional;
    constexpr ULONG_PTR reach = 0x08000000, region = 0x10000, gap = 0x500000;
    constexpr size_t span = 6 * reach + 4 * region;
    auto mapping = mmap(nullptr, span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (mapping == MAP_FAILED) return 9;
    const auto boundary = (reinterpret_cast<ULONG_PTR>(mapping) + 3 * reach + 2 * region - 1) & ~(2 * reach - 1);
    const auto address = backward ? boundary - region : boundary + region;
    const auto holeDistance = conditional ? reach - (backward ? 3 : 2) * region : gap;
    const auto destination = backward ? boundary + holeDistance : boundary - holeDistance;
    auto source = reinterpret_cast<char *>(address);
    const auto targetDistance = conditional ? 2 * region : reach;
    auto targetPage = backward ? source - targetDistance : source + targetDistance;
    auto target = targetPage + (backward ? 4 : 0);
    DetourMips64r6Words words{};
    int result = munmap(reinterpret_cast<void *>(destination), region) ? 10 : 0;
    for (const auto &test : farLinkBranches) {
        if (result) break;
        const ULONG condition = form == FarLinkForm::linkCondition ? useLinkCondition(test.instruction) : test.instruction;
        const ULONG instruction = conditional ? (condition & 0xffff0000u) | (backward ? 0x8000u : 0x7fffu) :
                                                backward ? 0xea000000u : 0xe9ffffffu;
        const ULONG branch[] = {instruction, conditional ? 0x67e20001u : 0x0000000du, 0xd8080000};
        const ULONG body[] = {conditional ? 0x67e20002u : 0x03f9102du, 0xd8080000};
        const auto sampleSlot = destination + region / 2;
        if (detour_mips64r6_relocate(instruction, 0, address, sampleSlot, words) ||
            (!conditional && detour_mips64r6_relocate_entry(instruction ^ 0x20000000u, 0, address, destination, words))) { result = 16; break; }
        if (mprotect(source, region, PROT_READ | PROT_WRITE) || mprotect(targetPage, region, PROT_READ | PROT_WRITE)) { result = 10; break; }
        std::memcpy(source, branch, sizeof(branch));
        std::memcpy(target, body, sizeof(body));
        __builtin___clear_cache(source, source + sizeof(branch));
        __builtin___clear_cache(target, target + sizeof(body));
        if (mprotect(source, region, PROT_READ | PROT_EXEC) || mprotect(targetPage, region, PROT_READ | PROT_EXEC)) { result = 10; break; }
        linkedFixture = true;
        const auto link = address + 4;
        const auto entry = reinterpret_cast<Entry>(source);
        linkBaseFixture = form == FarLinkForm::linkCondition;
        if (linkBaseFixture) {
            const auto first = invoke(entry, 0, 0);
            for (const ULONG_PTR input : {ULONG_PTR{1}, ~ULONG_PTR{0}}) {
                const auto second = invoke(entry, input, 0);
                if ((first != link + 1 && first != link + 2) || (second != link + 1 && second != link + 2)) { result = 1; break; }
                std::fprintf(stderr,"cross-region %s $ra (%s, %s) paths: %lu %lu\n", test.name, backward ? "backward" : "forward",
                             input == 1 ? "+1" : "-1", first - link, second - link);
                result = check(entry, first, second, false, input, 0, holeDistance, 0, false, false, 0x673f0004, 0x03e00009);
                if (result) break;
            }
        } else {
            const auto first = link + (conditional ? (test.zeroInputsTaken ? 2 : 1) : address);
            const auto second = link + (conditional ? (test.zeroInputsTaken ? 1 : 2) : address);
            result = check(entry, first, second, false, test.left, test.right, holeDistance, 0, false, false, 0x673f0004, 0x03e00009);
        }
        linkBaseFixture = false;
        linkedFixture = false;
        if (result) std::fprintf(stderr,"cross-region %s (%s) failed at stage %d\n", conditional ? test.name : "BALC", backward ? "backward" : "forward", result);
        if (!conditional) break;
    }
    return munmap(mapping, span) && !result ? 11 : result;
}

static int checkAbsoluteLoadSlots()
{
    constexpr ULONG_PTR source = 0x40000;
    constexpr ULONG_PTR data = 0x7000;
    constexpr ULONG_PTR gap = 0x500000;
    const auto bytes = static_cast<size_t>(getpagesize());
    auto page = mmap(reinterpret_cast<void *>(source), bytes, PROT_NONE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (page == MAP_FAILED) return 9;
    int result = reinterpret_cast<ULONG_PTR>(page) == source ? 0 : 9;
    const auto previousLow = DetourSetSystemRegionLowerBound(nullptr);
    const auto previousHigh = DetourSetSystemRegionUpperBound(reinterpret_cast<PVOID>(source + gap));
    constexpr ULONG loads[][2] = {{0xec080000, 0x8c007000}, {0xec500000, 0x9c027000}, {0xec580000, 0xdc027000}};
    constexpr ULONG jumpTarget = (source + 8) >> 2;
    constexpr struct {
        ULONG opcode;
        ULONG emitted;
        ULONG mask;
        ULONG_PTR left;
        bool links;
    } branches[] = {
        {0x10850001, 0x10850000, 0xffff0000, 0, false},
        {0x08000000 | jumpTarget, 0x08000000, 0xfc000000, 0, false},
        {0x0c000000 | jumpTarget, 0x08000000, 0xfc000000, 0, true},
        {0x04110001, 0x10000000, 0xffff0000, 0, true},
        {0x04100000, 0x10000000, 0xffff0000, 0, true},
        {0x0080fc09, 0x00800409, 0xffffffff, source + 8, true},
        {0, 0, 0, 0, false},
    };
    constexpr size_t loadCount = sizeof(loads) / sizeof(loads[0]);
    for (size_t index = 0; index < loadCount * (sizeof(branches) / sizeof(branches[0])); ++index) {
        if (result) break;
        const auto &branch = branches[index / loadCount];
        const auto &test = loads[index % loadCount];
        const bool entryLoad = !branch.opcode;
        const auto relative = test[0] | (entryLoad ? 2u << 21 : 0);
        const auto absolute = test[1] | (entryLoad ? 2u << 16 : 0);
        ULONG load;
        if (mprotect(page, bytes, PROT_READ | PROT_WRITE) ||
            !detour_mips64r6_reencode_pcrel(relative, data, source + (entryLoad ? 0 : 4), load)) {
            result = 10;
            break;
        }
        const ULONG body[] = {entryLoad ? load : branch.opcode, entryLoad ? 0xd81f0000u : load, entryLoad ? 0u : 0xd81f0000u};
        std::memcpy(page, body, sizeof(body));
        __builtin___clear_cache(static_cast<char *>(page), static_cast<char *>(page) + sizeof(body));
        if (mprotect(page, bytes, PROT_READ | PROT_EXEC)) {
            result = 10;
            break;
        }
        const auto entry = reinterpret_cast<Entry>(page);
        auto address = reinterpret_cast<void *>(data);
        original = entry;
        auto alias = reinterpret_cast<PVOID *>(&original);
        const auto hook = reinterpret_cast<PVOID>(replacement);
        const auto faultsAt = [&](bool patched, ULONG_PTR pc, ULONG_PTR left) {
            return faultsAtLoadAddress(entry, address, patched, pc, branch.links ? 31 : -1,
                                       source + 8, left, SEGV_MAPERR);
        };
        const bool originalFault = entryLoad ? faultsAtLoadAddress(entry, address, false, source, 2, 0x5a5a, 0, SEGV_MAPERR)
                                             : faultsAt(false, source, branch.left);
        if (!originalFault || DetourTransactionBegin()) {
            result = 19;
            break;
        }
        const auto attached = DetourAttach(alias, hook);
        if (DetourTransactionCommit() || attached) {
            result = 2;
            break;
        }
        const auto relocated = reinterpret_cast<ULONG_PTR>(original);
        ULONG generated[21];
        std::memcpy(generated, reinterpret_cast<const void *>(original), sizeof(generated));
        ULONG_PTR branchPc = 0;
        for (size_t word = entryLoad ? 0 : 1; word < sizeof(generated) / sizeof(generated[0]); ++word) {
            if (generated[word] == absolute && (entryLoad || (generated[word - 1] & branch.mask) == branch.emitted)) {
                branchPc = relocated + (word - !entryLoad) * sizeof(ULONG);
                break;
            }
        }
        const bool faults = relocated >= source + gap && branchPc && faultsAt(true, branchPc, branch.left) &&
            (branch.opcode != branches[0].opcode || faultsAt(true, branchPc, 1)) &&
            (!entryLoad || faultsAtLoadAddress(original, address, false, branchPc, 2, 0x5a5a, 0, SEGV_MAPERR));
        if (DetourTransactionBegin() || DetourDetach(alias, hook) || DetourTransactionCommit()) result = 5;
        else if (!faults || original != entry || std::memcmp(page, body, sizeof(body))) result = 19;
        if (result) std::fprintf(stderr, "absolute load slot branch %08x, slot %08x\n", branch.opcode, load);
    }
    DetourSetSystemRegionLowerBound(previousLow);
    DetourSetSystemRegionUpperBound(previousHigh);
    if (result) std::fprintf(stderr, "absolute PC-relative load slot failed at stage %d\n", result);
    return munmap(page, bytes) && !result ? 11 : result;
}

static int checkConditionalLoadSlots(bool targetsSlot = false, bool far = false, unsigned dest = 2)
{
    constexpr size_t region = 0x10000;
    const size_t gap = far ? 0x500000 : 0x80000;
    const size_t span = gap * 4 + 0x200000;
    auto mapping = mmap(nullptr, span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (mapping == MAP_FAILED) return 9;
    const auto base = (reinterpret_cast<ULONG_PTR>(mapping) + span / 2) & ~ULONG_PTR{region - 1};
    auto codePage = reinterpret_cast<char *>(base);
    auto source = codePage + (far ? targetsSlot ? 0x4000 : 0xc000 : 0);
    auto dataPage = far && targetsSlot ? codePage - region : codePage + region;
    auto data = far && targetsSlot ? codePage - 8 : dataPage;
    auto hole = codePage - gap - region;
    constexpr ULONG_PTR values[] = {0xffffffff80000001, 0x80000001, 0x1234567880000001};
    constexpr ULONG instructions[] = {0xec480000, 0xec500000, 0xec580000};
    constexpr BranchFixture branches[] = {
        {"BEQ", 0x10850002, 1, 0, true}, {"BNE", 0x14850002, 1, 0, false},
        {"BLEZ", 0x18800002, 1, 0, true}, {"BGTZ", 0x1c800002, 1, 0, false},
        {"BLTZ", 0x04800002, negativeBranchInput, 0, false},
        {"BGEZ", 0x04810002, negativeBranchInput, 0, true},
        {"BC1EQZ", 0x45230002, 1, 0, true}, {"BC1NEZ", 0x45a30002, 1, 0, false},
        {"BZ.V", 0x457f0002, 0, 0, true, false, true}, {"BNZ.V", 0x45ff0002, 0, 0, false, false, true},
        {"BZ.B", 0x471f0002, 0, 0, true, false, true}, {"BNZ.B", 0x479f0002, 0, 0, false, false, true},
        {"BZ.H", 0x473f0002, 0, 0, true, false, true}, {"BNZ.H", 0x47bf0002, 0, 0, false, false, true},
        {"BZ.W", 0x475f0002, 0, 0, true, false, true}, {"BNZ.W", 0x47df0002, 0, 0, false, false, true},
        {"BZ.D", 0x477f0002, 0, 0, true, false, true}, {"BNZ.D", 0x47ff0002, 0, 0, false, false, true},
    };
    constexpr ULONG_PTR ones = ~ULONG_PTR{0};
    alignas(16) const ULONG_PTR vectors[][2] = {{0, 0}, {ones, ones}};
    constexpr size_t loadCount = sizeof(instructions) / sizeof(instructions[0]);
    int result = 0;
    if (mprotect(dataPage, region, PROT_READ | PROT_WRITE)) result = 10;
    if (!result) {
        std::memcpy(data, &values[2], sizeof(values[2]));
        if (mprotect(dataPage, region, PROT_READ) || munmap(hole, region)) result = 10;
    }
    for (size_t index = 0; !result && index < loadCount * (sizeof(branches) / sizeof(branches[0])); ++index) {
        const auto &branch = branches[index / loadCount];
        if (dest == 4 && ((branch.instruction >> 21) & 31) != 4) continue;
        const auto loadIndex = index % loadCount;
        ULONG load;
        const ULONG instruction = (instructions[loadIndex] & ~0x03e00000u) | (dest << 21);
        if (!detour_mips64r6_reencode_pcrel(instruction, reinterpret_cast<ULONG_PTR>(data), reinterpret_cast<ULONG_PTR>(source) + 4, load) ||
            mprotect(codePage, region, PROT_READ | PROT_WRITE)) {
            result = 10;
            break;
        }
        const ULONG body[] = {targetsSlot ? branch.instruction & 0xffff0000 : branch.instruction,
                              load, targetsSlot ? 0u : 0x64000001u | (dest << 21) | (dest << 16),
                              (dest << 21) | 0x102du, 0xd81f0000};
        std::memcpy(source, body, sizeof(body));
        __builtin___clear_cache(source, source + sizeof(body));
        if (mprotect(codePage, region, PROT_READ | PROT_EXEC)) {
            result = 10;
            break;
        }
        const auto entry = reinterpret_cast<Entry>(source);
        const auto mask = loadIndex == 2 ? 0xfffc0000u : 0xfff80000u;
        const auto value = values[loadIndex];
        const auto firstInput = branch.msa ? reinterpret_cast<ULONG_PTR>(vectors[0]) : 0;
        const auto secondInput = branch.msa ? reinterpret_cast<ULONG_PTR>(vectors[1]) : branch.left;
        msaFixture = branch.msa;
        constexpr ULONG entryLoads[] = {0x8f200000, 0x9f200000, 0xdf200000};
        const ULONG expectedSlot = far ? entryLoads[loadIndex] | (dest << 16) | static_cast<uint16_t>(data - source) : load & mask;
        result = check(entry, value + (!targetsSlot && !branch.zeroInputsTaken),
                       value + (!targetsSlot && branch.zeroInputsTaken), true,
                       secondInput, branch.right, gap, firstInput,
                       false, false, expectedSlot, targetsSlot ? body[0] : 0);
        if (!result && !checkLoadFault(entry, data, region, false, far ? gap : 0, secondInput, firstInput, dataPage,
                                       25, 0, dest == 4)) result = 19;
        msaFixture = false;
        if (result) std::fprintf(stderr, "%s PC-relative slot %08x failed at stage %d (own slot: %d)\n",
                                 branch.name, load, result, targetsSlot);
    }
    return munmap(mapping, span) && !result ? 11 : result;
}

static int checkLoadSlotBoundaryHooks()
{
    constexpr size_t region = 0x10000;
    constexpr size_t gap = 0x80000;
    constexpr size_t span = 0x400000;
    constexpr ULONG_PTR reach = 0x100000;
    constexpr struct { ULONG instruction; ULONG_PTR value; ULONG_PTR unit; } loads[] = {
        {0xec480000, 0xffffffff80000001, 4}, {0xec500000, 0x80000001, 4}, {0xec580000, 0x1234567880000001, 8},
    };
    for (const bool negative : {false, true}) {
        auto mapping = mmap(nullptr, span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (mapping == MAP_FAILED) return 9;
        const auto base = (reinterpret_cast<ULONG_PTR>(mapping) + span / 2) & ~ULONG_PTR{region - 1};
        auto source = reinterpret_cast<char *>(base);
        auto hole = reinterpret_cast<void *>(negative ? base + gap : base - gap - region);
        const auto entry = reinterpret_cast<Entry>(source);
        int result = munmap(hole, region) ? 10 : 0;
        for (const auto &load : loads) {
            ULONG_PTR slotPc = 0;
            for (const unsigned phase : {0u, 1u, 2u}) {
                if (result) break;
                const auto slotBase = slotPc & ~(load.unit - 1);
                const auto delta = (phase == 2) ? load.unit : 0;
                const auto address = phase == 0 ? base + region :
                    negative ? slotBase - reach - delta : slotBase + reach - load.unit + delta;
                auto data = reinterpret_cast<void *>(address);
                auto dataPage = reinterpret_cast<void *>(address & ~ULONG_PTR{region - 1});
                ULONG instruction;
                if (!detour_mips64r6_reencode_pcrel(load.instruction, address, base + 4, instruction) ||
                    mprotect(source, region, PROT_READ | PROT_WRITE) ||
                    mprotect(dataPage, region, PROT_READ | PROT_WRITE)) {
                    result = 10;
                    break;
                }
                constexpr ULONG_PTR dataBits = 0x1234567880000001;
                std::memcpy(data, &dataBits, sizeof(dataBits));
                const ULONG body[] = {0x10850002, instruction, 0x64420001, 0xd81f0000};
                std::memcpy(source, body, sizeof(body));
                __builtin___clear_cache(source, source + sizeof(body));
                if (mprotect(source, region, PROT_READ | PROT_EXEC) || mprotect(dataPage, region, PROT_READ)) {
                    result = 10;
                    break;
                }
                const auto expectedSlot = slotPc;
                if (negative && phase == 2) {
                    if (!checkLoadSlotOutOfRange(entry, load.value) || invoke(entry, 1, 0) != load.value + 1) result = 18;
                    continue;
                }
                result = check(entry, load.value, load.value + 1, true, 1, 0, gap, 0,
                               false, false, load.instruction, 0, &slotPc);
                if (!result && phase == 2 && (slotPc & ~(load.unit - 1)) <= slotBase) result = 18;
                if (!result && phase == 1 && (slotPc != expectedSlot ||
                    !checkLoadFault(entry, data, region, false, 0, 1, 0, dataPage))) {
                    result = 19;
                }
            }
            if (result) {
                std::fprintf(stderr, "PC-relative slot %08x at %s boundary failed at stage %d\n",
                             load.instruction, negative ? "negative" : "positive", result);
                break;
            }
        }
        if (munmap(mapping, span) && !result) result = 11;
        if (result) return result;
    }
    return 0;
}

static int checkNearSlots()
{
    constexpr size_t region = 0x10000;
    constexpr size_t span = 4 * region;
    auto mapping = mmap(nullptr, span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) return 9;
    const auto address = (reinterpret_cast<ULONG_PTR>(mapping) + 2 * region) & ~ULONG_PTR{region - 1};
    auto source = reinterpret_cast<char *>(address);
    int result = munmap(source - region, region) ? 10 : 0;
    const struct { const char *name; ULONG slot; ULONG_PTR value; bool expand; } slots[] = {
        {"ADDIUPC", 0xec47ffff, address, true},
        {"LWPC", 0xec480003, 0xffffffff80000001, false},
        {"LWUPC", 0xec500003, 0x80000001, false},
        {"LDPC", 0xec580002, 0x1234567880000001, false},
    };
    for (const auto &test : slots) {
        if (result) break;
        const ULONG code[] = {0x10850002, test.slot, 0x64420001, 0xd81f0000, 0x80000001, 0x12345678};
        if (mprotect(source, region, PROT_READ | PROT_WRITE)) {
            result = 10;
            break;
        }
        std::memcpy(source, code, sizeof(code));
        __builtin___clear_cache(source, source + sizeof(code));
        if (mprotect(source, region, PROT_READ | PROT_EXEC)) {
            result = 10;
            break;
        }
        result = check(reinterpret_cast<Entry>(source), test.value, test.value + 1, true);
        if (result) std::fprintf(stderr, "%s delay slot failed at stage %d\n", test.name, result);
        if (!result && test.expand) {
            constexpr ULONG_PTR gap = 0x500000;
            const auto low = DetourSetSystemRegionLowerBound(reinterpret_cast<PVOID>(address - gap));
            const auto high = DetourSetSystemRegionUpperBound(reinterpret_cast<PVOID>(address + gap));
            result = check(reinterpret_cast<Entry>(source), test.value, test.value + 1, true,
                           1, 0, gap, 0, false, true);
            DetourSetSystemRegionLowerBound(low);
            DetourSetSystemRegionUpperBound(high);
            if (result) std::fprintf(stderr, "%s far delay slot failed at stage %d\n", test.name, result);
        }
    }
    return munmap(mapping, span) && !result ? 11 : result;
}

static ULONG_PTR cop2Replacement(ULONG_PTR, ULONG_PTR) { return 42; }

#ifdef DETOURS_MIPS64_R6_COP2
static int observeCop2(Entry entry, ULONG_PTR branchPc, const uint64_t *inputs)
{
    const auto child = fork();
    if (!child) {
        static volatile ULONG_PTR expected;
        expected = branchPc;
        struct sigaction action{};
        action.sa_flags = SA_SIGINFO;
        action.sa_sigaction = +[](int, siginfo_t *info, void *context) {
            _exit(info->si_code > 0 && static_cast<ucontext_t *>(context)->uc_mcontext.pc == expected ? 77 : 1);
        };
        if (sigemptyset(&action.sa_mask) || sigaction(SIGILL,&action,nullptr)) _exit(1);
        if (inputs) asm volatile("dmtc1 %0,$f3\n\tdmtc1 %1,$f29" : : "r"(inputs[0]), "r"(inputs[1]) : "$f3", "$f29");
        const auto result = entry(0,0);
        _exit(result == 7 || result == 14 ? result : 1);
    }
    int status = 0;
    return child > 0 && waitpid(child,&status,0) == child && WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
#endif

static bool checkCop2Entry(Entry entry, const uint64_t *inputs, int *result)
{
    ULONG saved[2];
    std::memcpy(saved, reinterpret_cast<const void *>(entry), sizeof(saved));
    auto alias = reinterpret_cast<PVOID>(entry);
    const auto hook = reinterpret_cast<PVOID>(cop2Replacement);
#ifdef DETOURS_MIPS64_R6_COP2
    const bool outside = entry == mipsR6Cop2Forward || entry == mipsR6Cop2Backward;
    const bool zero = entry == mipsR6Cop2Zero || entry == mipsR6Cop2Forward;
    const auto baseline = observeCop2(entry, reinterpret_cast<ULONG_PTR>(entry), inputs);
    if (inputs) {
        const bool lowBit = inputs[entry == mipsR6Cop2Nonzero || entry == mipsR6Cop2Forward] & 1;
        const bool taken = zero != lowBit;
        if (baseline != (taken ? 14 : 7)) return false;
    }
    if (baseline == 1) return false;
#endif
    if (DetourTransactionBegin()) return false;
    const auto attach = DetourAttach(&alias, hook);
    const auto commit = DetourTransactionCommit();
#ifdef DETOURS_MIPS64_R6_COP2
    if (attach || commit || alias == reinterpret_cast<PVOID>(entry)) return false;
    ULONG_PTR relocated = 0;
    const auto words = static_cast<const ULONG *>(alias);
    for (unsigned index = 0; index < 7; ++index) {
        const auto branch = words + index;
        if (!outside) {
            if (!std::memcmp(branch, saved, sizeof(saved))) relocated = reinterpret_cast<ULONG_PTR>(branch);
            continue;
        }
        const ULONG head[] = {(saved[0] & 0xffff0000u) | 3, saved[1], 0xc8000002, 0};
        if (std::memcmp(branch, head, sizeof(head)) || (branch[4] >> 26) != 0x32) continue;
        const auto offset = static_cast<int64_t>((branch[4] & 0x03ffffff) ^ 0x02000000) - 0x02000000;
        if (reinterpret_cast<ULONG_PTR>(branch + 5) + offset * 4 == reinterpret_cast<ULONG_PTR>(mipsR6Cop2Taken))
            relocated = reinterpret_cast<ULONG_PTR>(branch);
    }
    Entry volatile call = entry;
    const auto observation = relocated ? observeCop2(reinterpret_cast<Entry>(alias), relocated, inputs) : 1;
    const auto source = reinterpret_cast<ULONG_PTR>(entry), copied = reinterpret_cast<ULONG_PTR>(alias);
    const bool valid = observation == baseline && call(0,0) == 42 &&
        (!outside || (source > copied ? source - copied : copied - source) >= 0x500000);
    if (DetourTransactionBegin() || DetourDetach(&alias, hook) || DetourTransactionCommit() || !valid) return false;
    if (observeCop2(entry, reinterpret_cast<ULONG_PTR>(entry), inputs) != observation) return false;
    if (result) *result = observation;
    std::fprintf(stderr,"%s %s original/trampoline/restored: %s\n", zero ? "BC2EQZ" : "BC2NEZ", outside ? "external" : "own-slot",
                 observation == 77 ? "SIGILL at branch" : observation == 7 ? "not taken" : "taken");
#else
    if (attach != ERROR_INVALID_BLOCK || commit != attach) return false;
#endif
    return alias == reinterpret_cast<PVOID>(entry) && !std::memcmp(saved, reinterpret_cast<const void *>(entry), sizeof(saved));
}

static bool checkCop2Entries(const uint64_t *inputs = nullptr, int *results = nullptr)
{
    if (!checkCop2Entry(mipsR6Cop2Zero, inputs, results) ||
        !checkCop2Entry(mipsR6Cop2Nonzero, inputs, results ? results + 1 : nullptr)) return false;
    for (auto entry : {mipsR6Cop2Forward, mipsR6Cop2Backward}) {
        const auto address = reinterpret_cast<ULONG_PTR>(entry);
        const auto low = DetourSetSystemRegionLowerBound(reinterpret_cast<PVOID>(address - 0x500000));
        const auto high = DetourSetSystemRegionUpperBound(reinterpret_cast<PVOID>(address + 0x500000));
        const bool valid = checkCop2Entry(entry, inputs, results ? results + (entry == mipsR6Cop2Forward ? 2 : 3) : nullptr);
        DetourSetSystemRegionLowerBound(low);
        DetourSetSystemRegionUpperBound(high);
        if (!valid) return false;
    }
    return true;
}

#ifdef DETOURS_MIPS64_R6_COP2
static int checkCop2Execution(const uint64_t *inputs = nullptr)
{
    int results[4];
    if (!checkCop2Entries(inputs, results)) return 1;
    bool unavailable = false;
    for (unsigned index : {0u, 1u}) {
        const int first = results[index], second = results[3 - index];
        if (first == 77 && second == 77) unavailable = true;
        else if (!((first == 7 && second == 14) || (first == 14 && second == 7))) {
            std::fprintf(stderr, "COP2 register %u: non-complementary observations %d/%d\n", index ? 29 : 3, first, second);
            return 1;
        }
    }
    return unavailable ? 77 : 0;
}
#endif

int main(int argc, char **argv)
{
#ifdef DETOURS_MIPS64_R6_COP2
    if (argc == 2 && !std::strcmp(argv[1], "--cop2-execution")) return checkCop2Execution();
    if (argc == 2 && !std::strcmp(argv[1], "--cop2-fpr")) {
        const uint64_t inputs[][2] = {{0,0}, {UINT64_C(0x8000000000000000),UINT64_MAX},
            {1,UINT64_C(0xfffffffffffffffe)}, {UINT64_MAX,1}};
        for (const auto &pair : inputs) {
            if (checkCop2Execution(pair)) return 1;
        }
        return 0;
    }
#endif
    if (argc == 2 && std::strcmp(argv[1], "--msa-only") == 0) {
        if (const auto result = checkMsa()) return result;
        return checkMsa(true);
    }
    if (argc != 1) {
        std::fprintf(stderr, "usage: %s [--msa-only"
#ifdef DETOURS_MIPS64_R6_COP2
                     "|--cop2-execution|--cop2-fpr"
#endif
                     "]\n", argv[0]);
        return 2;
    }
    if (!checkCop2Entries()) {
        std::fputs("R6 COP2 entry transaction failed\n", stderr);
        return 1;
    }
    const auto aligned = reinterpret_cast<ULONG_PTR>(mipsR6AlignedUpper) & ~ULONG_PTR{0xffff};
    const auto address = reinterpret_cast<ULONG_PTR>(mipsR6Address);
    const auto upper = reinterpret_cast<ULONG_PTR>(mipsR6Upper) - 0x10000;
    const struct { const char *name; Entry entry; ULONG_PTR first; ULONG_PTR second; bool pair; } cases[] = {
        {"ADDIUPC", mipsR6Address, address, address, false},
        {"AUIPC", mipsR6Upper, upper, upper, false},
        {"ALUIPC", mipsR6AlignedUpper, aligned - 0x10000, aligned - 0x10000, false},
        {"LWPC", mipsR6Word, 0xffffffff80000001, 0xffffffff80000001, false},
        {"LWUPC", mipsR6UnsignedWord, 0x80000001, 0x80000001, false},
        {"LDPC", mipsR6Double, 0x1234567880000001, 0x1234567880000001, false},
        {"BC", mipsR6Branch, 2, 2, false},
        {"BEQC", mipsR6Equal, 2, 1, false},
        {"BC1EQZ", mipsR6FpZero, 5, 4, true},
        {"BC1NEZ", mipsR6FpNonzero, 3, 6, true},
    };
    for (const auto &test : cases) {
        if (const int result = check(test.entry, test.first, test.second, test.pair)) {
            std::fprintf(stderr, "%s failed at stage %d\n", test.name, result);
            return result;
        }
    }
    constexpr ULONG_PTR gap = 0x500000;
    for (const auto &test : cases) {
        const auto entry = reinterpret_cast<ULONG_PTR>(test.entry);
        const auto previousLow = DetourSetSystemRegionLowerBound(reinterpret_cast<PVOID>(entry - gap));
        const auto previousHigh = DetourSetSystemRegionUpperBound(reinterpret_cast<PVOID>(entry + gap));
        const int result = check(test.entry, test.first, test.second, test.pair, 1, 0, gap);
        DetourSetSystemRegionLowerBound(previousLow);
        DetourSetSystemRegionUpperBound(previousHigh);
        if (result) {
            std::fprintf(stderr, "%s far hook failed at stage %d\n", test.name, result);
            return result;
        }
    }
    const auto slotUpper = ((reinterpret_cast<ULONG_PTR>(mipsR6SlotAlignedUpper) + 4) & ~ULONG_PTR{0xffff}) - 0x10000;
    if (const auto result = check(mipsR6SlotAlignedUpper, slotUpper, slotUpper + 1, true)) {
        std::fprintf(stderr, "ALUIPC delay slot failed at stage %d\n", result);
        return result;
    }
    if (const auto result = checkNearSlots()) return result;
    if (const auto result = checkConditionalLoadSlots()) return result;
    if (const auto result = checkConditionalLoadSlots(true)) return result;
    if (const auto result = checkConditionalLoadSlots(false, true)) return result;
    if (const auto result = checkConditionalLoadSlots(false, true, 25)) return result;
    for (bool far : {false, true}) if (const auto result = checkConditionalLoadSlots(false, far, 4)) return result;
    if (const auto result = checkConditionalLoadSlots(true, true)) return result;
    if (const auto result = checkLoadSlotBoundaryHooks()) return result;
    if (const auto result = checkAbsoluteLoadSlots()) return result;
    const auto slotAuipc = reinterpret_cast<ULONG_PTR>(mipsR6SlotUpper) + 4 - 0x10000;
    if (const auto result = check(mipsR6SlotUpper, slotAuipc, slotAuipc + 1, true, 1, 0, 0, 0, false, true)) {
        std::fprintf(stderr, "AUIPC expanded delay slot failed at stage %d\n", result);
        return result;
    }
    const Entry rejectedEntries[] = {mipsR6Unsupported, mipsR6ZeroPairPop10, mipsR6ZeroPairPop30,
                                     mipsR6SelfLoad, mipsR6OverlapLoad, mipsR6SlotOverlapLoad};
    for (const auto entry : rejectedEntries) {
        original = entry;
        const auto unsupported = reinterpret_cast<const void *>(entry);
        ULONG saved[2];
        std::memcpy(saved, unsupported, sizeof(saved));
        if (DetourTransactionBegin()) return 7;
        const auto rejected = DetourAttach(reinterpret_cast<PVOID *>(&original), reinterpret_cast<PVOID>(replacement));
        if (DetourTransactionAbort() || rejected != ERROR_INVALID_BLOCK || original != entry ||
            std::memcmp(saved, unsupported, sizeof(saved))) return 8;
    }
    if (const auto result = checkBranches()) return result;
    if (const auto result = checkIndirect()) return result;
    for (int offset : {-32768,-32760,32772}) {
        for (unsigned dest : {4u,25u}) if (const auto result = checkIndirectLoadSlots(offset, dest)) return result;
    }
    if (const auto result = checkIndirect(true)) return result;
    if (const auto result = checkIndirect(true, true)) return result;
    if (const auto result = checkFarAliasedSlot()) return result;
    if (const auto result = checkAliasedLoadSlots()) return result;
    if (const auto result = checkMsa()) return result;
    if (const auto result = checkMsa(true)) return result;
    if (const auto result = checkMsa(true, true)) return result;
    if (const auto result = checkDirectJumps()) return result;
    if (const auto result = checkDirectJumps(true)) return result;
    if (const auto result = checkDirectJumps(false, true)) return result;
    if (const auto result = checkDirectJumps(true, true)) return result;
    if (const auto result = checkDirectJumps(false, false, true)) return result;
    if (const auto result = checkDirectJumps(false, false, true, true)) return result;
    if (const auto result = checkDirectJumps(false, false, true, true, 25)) return result;
    if (const auto result = checkDirectJumps(false, false, true, true, 31)) return result;
    if (const auto result = checkDirectReachableRegion()) return result;
    if (const auto result = checkConditionalBeyondBc()) return result;
    if (!checkLoadSlotEncodingLimits()) {
        std::fputs("PC-relative load slot displacement boundary failed\n", stderr);
        return 18;
    }
    if (!checkAbsoluteLoadSlotEncodingLimits()) {
        std::fputs("absolute load slot encoding limits failed\n", stderr);
        return 20;
    }
    if (const auto result = checkGuardPage()) return result;
    if (!checkCompactSelfCopy()) { std::fputs("compact self-branch copy target mismatch\n", stderr); return 14; }
    if (const auto result = checkSingleDelayedCopy()) return result;
    if (const auto result = checkUpperAddressExpansion()) return result;
    for (auto layout : {LoadLayout::nearZero, LoadLayout::farValue, LoadLayout::farZeroBefore, LoadLayout::farZeroAfter,
                        LoadLayout::farV0Before, LoadLayout::farT9After}) {
        if (const auto result = checkPcRelativeLoads(layout)) return result;
    }
    for (bool backward : {false, true}) for (auto form : {FarLinkForm::unconditional, FarLinkForm::argumentCondition, FarLinkForm::linkCondition}) {
        if (const auto result = checkLinkedAcrossRegions(backward, form)) return result;
    }
    return checkBalcBoundary();
}
