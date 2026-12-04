#include "detours_notify.h"

#include <cstring>
#if defined(__mips_hard_float)
#include <sys/auxv.h>
static constexpr unsigned long mipsHwcapMsa = 1UL << 1;
#define DETOURS_TEST_VECTOR_REGS ".irp reg,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31\n"
#define DETOURS_TEST_VECTOR_CLOBBERS \
    "$f0", "$f1", "$f2", "$f3", "$f4", "$f5", "$f6", "$f7", "$f8", "$f9", "$f10", "$f11", "$f12", "$f13", "$f14", "$f15", \
    "$f16", "$f17", "$f18", "$f19", "$f20", "$f21", "$f22", "$f23", "$f24", "$f25", "$f26", "$f27", "$f28", "$f29", "$f30", "$f31"
#endif

#ifdef DETOURS_TEST_NOTIFY_ASM_PARITY
#include "asm/notify_fun_mips64_bytes.h"
UCHAR *DetourGetTrampolinePtr();
ULONG GetTrampolineSize();
#endif

extern "C" ULONG_PTR mipsNotifyTarget(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR,
                                     ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);

asm(".text\n"
    ".set push\n"
    ".set noreorder\n"
    ".globl mipsNotifyTarget\n"
    ".type mipsNotifyTarget,@function\n"
    "mipsNotifyTarget:\n"
    "daddiu $2,$4,3\n"
    "daddu $2,$2,$11\n"
    "ld $12,0($sp)\n"
    "daddu $2,$2,$12\n"
#if defined(__mips_hard_float)
    "dmfc1 $12,$f0\n"
    "dmfc1 $13,$f13\n"
    "dsll $13,$13,1\n"
    "cfc1 $14,$31\n"
    "andi $14,$14,3\n"
    "daddu $2,$2,$12\n"
    "daddu $2,$2,$13\n"
    "daddu $2,$2,$14\n"
#endif
#if __mips_isa_rev >= 6
    "jrc $31\n"
#else
    "mfhi $12\n"
    "mflo $13\n"
    "dsll $13,$13,1\n"
    "daddu $2,$2,$12\n"
    "daddu $2,$2,$13\n"
    "jr $31\n"
    "nop\n"
#endif
    ".size mipsNotifyTarget,.-mipsNotifyTarget\n"
    ".set pop\n");

static ULONG_PTR invokeNotifyTarget(bool msa)
{
    auto volatile entry = mipsNotifyTarget;
#if __mips_isa_rev < 6
    asm volatile("mthi %0; mtlo %1" : : "r"(ULONG_PTR{17}), "r"(ULONG_PTR{29}) : "hi", "lo");
#endif
#if defined(__mips_hard_float)
    ULONG savedFcsr;
    asm volatile("cfc1 %0,$31" : "=r"(savedFcsr));
    const auto rounding = (savedFcsr & ~ULONG{3}) | 1;
    asm volatile("dmtc1 %0,$f0; dmtc1 %1,$f13; ctc1 %2,$31"
                 : : "r"(ULONG_PTR{31}), "r"(ULONG_PTR{41}), "r"(rounding) : "$f0", "$f13");
#endif
#if defined(__mips_hard_float)
    ULONG savedMsa = 0;
    ULONG expectedMsa = 0;
    ULONG observedMsa = 0;
    alignas(16) ULONG_PTR expected[64];
    alignas(16) ULONG_PTR observed[64];
    if (msa) {
        for (size_t lane = 0; lane < 64; ++lane) expected[lane] = 0x123456789abcdef0ULL + lane;
        expected[0] = 31;
        expected[26] = 41;
        asm volatile(".set push\n.set msa\n"
                     "cfcmsa %0,$1\nctcmsa $1,%3\ncfcmsa %1,$1\n"
                     DETOURS_TEST_VECTOR_REGS
                     "ld.d $w\\reg,(16*\\reg)(%2)\n.endr\n.set pop\n"
                     : "=&r"(savedMsa), "=&r"(expectedMsa) : "r"(expected), "r"(ULONG{2})
                     : DETOURS_TEST_VECTOR_CLOBBERS, "memory");
    }
#endif
    const auto result = entry(7, 2, 3, 4, 5, 6, 7, 8, 9);
#if defined(__mips_hard_float)
    if (msa) asm volatile(".set push\n.set msa\n"
                          "cfcmsa %0,$1\nctcmsa $1,%1\n"
                          DETOURS_TEST_VECTOR_REGS
                          "st.d $w\\reg,(16*\\reg)(%2)\n.endr\n.set pop\n"
                          : "=&r"(observedMsa) : "r"(savedMsa), "r"(observed) : "memory");
#else
    (void)msa;
#endif
#if defined(__mips_hard_float)
    asm volatile("ctc1 %0,$31" : : "r"(savedFcsr));
#endif
#if defined(__mips_hard_float)
    if (msa && (expectedMsa != observedMsa || std::memcmp(expected, observed, sizeof(expected)))) return ~ULONG_PTR{0};
#endif
    return result;
}

struct State
{
    unsigned calls = 0;
    bool block = false;
    bool valid = true;
    bool msa = false;
};

static BOOL CALLBACK onNotify(PDETROUS_HOOK_NOTIFY_INFO_STRCUT info)
{
    auto &state = *static_cast<State *>(info->pContext);
    auto &argument = *static_cast<ULONG_PTR *>(info->pParam1);
    auto &lastRegisterArgument = *static_cast<ULONG_PTR *>(info->pParam8);
    auto &stackArgument = *static_cast<ULONG_PTR *>(info->pParam9);
    ++state.calls;
    state.valid = state.valid && argument == 7 && lastRegisterArgument == 8 && stackArgument == 9 &&
        info->pGpr[4] == info->pParam1 && info->pGpr[11] == info->pParam8 && info->SP == info->pParam9;
    argument += 10;
    lastRegisterArgument += 20;
    stackArgument += 30;
#if __mips_isa_rev < 6
    asm volatile("mthi $0; mtlo $0" : : : "hi", "lo");
#endif
#if defined(__mips_hard_float)
    ULONG fcsr;
    asm volatile("cfc1 %0,$31" : "=r"(fcsr));
    fcsr &= ~ULONG{3};
    asm volatile("dmtc1 $0,$f0; dmtc1 $0,$f13; ctc1 %0,$31" : : "r"(fcsr) : "$f0", "$f13");
#endif
#if defined(__mips_hard_float)
    if (state.msa) asm volatile(".set push\n.set msa\nctcmsa $1,$0\n"
                                DETOURS_TEST_VECTOR_REGS
                                "ldi.b $w\\reg,0\n.endr\n.set pop\n"
                                : : : DETOURS_TEST_VECTOR_CLOBBERS);
#endif
    return !state.block;
}

int main()
{
#ifdef DETOURS_TEST_NOTIFY_ASM_PARITY
    if (GetTrampolineSize() != sizeof(hookFunMips64) ||
        std::memcmp(DetourGetTrampolinePtr(), hookFunMips64, sizeof(hookFunMips64))) return 7;
#endif
#if __mips_isa_rev < 6
    constexpr ULONG_PTR integerResult = 102;
#else
    constexpr ULONG_PTR integerResult = 27;
#endif
#if defined(__mips_hard_float)
    constexpr ULONG_PTR unmodified = integerResult + 114;
#else
    constexpr ULONG_PTR unmodified = integerResult;
#endif
    PVOID original = reinterpret_cast<PVOID>(mipsNotifyTarget);
    ULONG saved[2];
    std::memcpy(saved, original, sizeof(saved));
    State state;
#if defined(__mips_hard_float)
    state.msa = (getauxval(AT_HWCAP) & mipsHwcapMsa) != 0;
#endif
    if (invokeNotifyTarget(state.msa) != unmodified) return 1;
    if (DetourNotifyTransactionBegin() || DetourInstallNotify(&original, onNotify, &state) ||
        DetourNotifyTransactionCommit()) return 2;
    if (invokeNotifyTarget(state.msa) != unmodified + 60 || state.calls != 1 || !state.valid) return 3;
    state.block = true;
    if (invokeNotifyTarget(state.msa) != 0 || state.calls != 2 || !state.valid) return 4;
    if (DetourNotifyTransactionBegin() || DetourUnInstallNotify(&original, onNotify) ||
        DetourNotifyTransactionCommit()) return 5;
    return original == reinterpret_cast<PVOID>(mipsNotifyTarget) && invokeNotifyTarget(state.msa) == unmodified && state.calls == 2 &&
        !std::memcmp(saved, original, sizeof(saved)) ? 0 : 6;
}
