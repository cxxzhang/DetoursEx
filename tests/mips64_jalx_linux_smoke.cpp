#define DETOURS_INTERNAL
#include "detours.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

extern "C" int jalx_linux_entry(int, int, const void *);
extern "C" unsigned char jalx_linux_resume[];
extern "C" int jalx_adjust(int,int,const void *), jalx_xor(int,int,const void *), jalx_write_ra(int,int,const void *);
extern "C" unsigned char jalx_adjust_resume[], jalx_xor_resume[], jalx_write_ra_resume[];
extern "C" int jalx_edge(int,int,const void *);
extern "C" unsigned char jalx_edge_resume[], jalx_edge_room[65536];
extern "C" int compressed_branch(), compressed_copy(), compressed_truncated();

using Function = decltype(&jalx_linux_entry);
static PVOID original = reinterpret_cast<PVOID>(jalx_linux_entry);
static unsigned calls;
static bool checkDirectCompressed();

using CompareCall = uint64_t(uint64_t, uint64_t);
extern "C" CompareCall jalx_slt, jalx_sltu, jalx_slti, jalx_sltiu;
extern "C" CompareCall jalx_slt_left, jalx_sltu_right, jalx_sltiu_self;
static uint64_t compareReplacement(uint64_t, uint64_t) { return 42; }

extern "C" CompareCall *const jalx_shift_calls[20];
extern "C" CompareCall *const jalx_hilo_calls[8][2];
extern "C" CompareCall *const jalx_accumulator_calls[4][2];
extern "C" uint64_t invoke_accumulator(CompareCall *, int64_t, int64_t, uint64_t);

template<typename Check>
static bool checkJalxBinaryCall(CompareCall *function, Check matches)
{
    const auto entry = reinterpret_cast<PBYTE>(function);
    PVOID trampoline = entry, hook = reinterpret_cast<PVOID>(compareReplacement);
    BYTE saved[12];
    std::memcpy(saved,entry,sizeof(saved));
    if (!matches(function) || DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) ||
        DetourAttach(&trampoline,hook) || DetourTransactionCommit()) return false;
    const bool valid = function(0,1) == 42 && matches(reinterpret_cast<CompareCall *>(trampoline));
    return !DetourTransactionBegin() && !DetourUpdateThread(GetCurrentThread()) && !DetourDetach(&trampoline,hook) &&
        !DetourTransactionCommit() && valid && trampoline == entry && !std::memcmp(saved,entry,sizeof(saved)) && matches(function);
}

extern "C" CompareCall jalx_seb, jalx_seb_self, jalx_seh, jalx_seh_self, jalx_wsbh, jalx_wsbh_self,
    jalx_dsbh, jalx_dsbh_self, jalx_dshd, jalx_dshd_self, jalx_lui_positive, jalx_lui_negative;

extern "C" CompareCall jalx_clz, jalx_clz_self, jalx_clo, jalx_clo_self, jalx_dclz, jalx_dclz_self, jalx_dclo, jalx_dclo_self;

static bool checkJalxMultiplyDivide()
{
    for (unsigned form = 0; form < ARRAYSIZE(jalx_hilo_calls); ++form) {
        const bool word = form < 4, division = form & 2, unsignedOp = form & 1;
        for (unsigned high = 0; high < 2; ++high) {
            const auto matches = [&](CompareCall *site) {
                const auto operand = [&](uint64_t bits) -> __int128 {
                    if (!unsignedOp) return static_cast<int64_t>(bits);
                    return word ? static_cast<uint32_t>(bits) : bits;
                };
                for (uint64_t left : {UINT64_C(0),UINT64_C(0x123456787fffffff),UINT64_C(0x8000000180000001),UINT64_MAX}) {
                    if (word) left = static_cast<int32_t>(left);
                    for (uint64_t right : {UINT64_C(3),UINT64_C(0x1234567801020304),UINT64_C(0xfffffffffffffffb)}) {
                        if (word) right = static_cast<int32_t>(right);
                        const auto lhs = operand(left), rhs = operand(right);
                        uint64_t expected;
                        if (division) expected = high ? lhs % rhs : lhs / rhs;
                        else {
                            const auto product = static_cast<unsigned __int128>(lhs) * static_cast<unsigned __int128>(rhs);
                            expected = product >> (high ? (word ? 32 : 64) : 0);
                        }
                        if (word) expected = static_cast<int32_t>(expected);
                        if (site(left,right) != expected) return false;
                    }
                }
                return true;
            };
            if (!checkJalxBinaryCall(jalx_hilo_calls[form][high],matches)) return false;
        }
    }
    return true;
}

extern "C" CompareCall jalx_mfhi, jalx_mflo, jalx_mthi, jalx_mtlo;
extern "C" uint64_t invoke_hilo_move(CompareCall *, uint64_t *);

static bool checkJalxHiloMoves()
{
    for (const auto function : {jalx_mfhi,jalx_mflo,jalx_mthi,jalx_mtlo}) {
        const auto link = reinterpret_cast<ULONG_PTR>(function) + 12;
        const auto matches = [&](CompareCall *site) {
            for (uint64_t source : {UINT64_C(0),UINT64_MAX,UINT64_C(0x8123456789abcdef)}) {
                const auto high = source ^ UINT64_C(0x5555aaaa3333cccc), low = ~source;
                uint64_t state[] = {source,high,low};
                const auto result = invoke_hilo_move(site,state);
                if (result != (function == jalx_mfhi ? high : function == jalx_mflo ? low : source) ||
                    state[1] != (function == jalx_mthi ? source : high) || state[2] != (function == jalx_mtlo ? link : low)) return false;
            }
            return true;
        };
        if (!checkJalxBinaryCall(function,matches)) return false;
    }
    return true;
}

static bool checkJalxAccumulator()
{
    for (unsigned form = 0; form < ARRAYSIZE(jalx_accumulator_calls); ++form) {
        for (unsigned high = 0; high < 2; ++high) {
            const auto matches = [&](CompareCall *site) {
                constexpr int64_t operands[] = {0,1,-1,INT32_MIN,INT32_MAX};
                for (auto left : operands) for (auto right : operands) {
                    const uint64_t product = form & 1 ? uint64_t(static_cast<uint32_t>(left)) * static_cast<uint32_t>(right) :
                        static_cast<uint64_t>(left * right);
                    for (auto seed : {UINT64_C(0),UINT64_MAX,UINT64_C(0x12345678ffffffff),UINT64_C(0x89abcdef00000000)}) {
                        const uint64_t sum = form & 2 ? seed - product : seed + product;
                        const uint64_t expected = static_cast<int32_t>(sum >> (high * 32));
                        if (invoke_accumulator(site,left,right,seed) != expected) return false;
                    }
                }
                return true;
            };
            if (!checkJalxBinaryCall(jalx_accumulator_calls[form][high],matches)) return false;
        }
    }
    return true;
}

static bool checkJalxLeadingBits()
{
    const struct { CompareCall *separate, *inPlace; unsigned width; bool ones; } fixtures[] = {
        {jalx_clz,jalx_clz_self,32,false},{jalx_clo,jalx_clo_self,32,true},
        {jalx_dclz,jalx_dclz_self,64,false},{jalx_dclo,jalx_dclo_self,64,true}};
    for (const auto &fixture : fixtures) {
        const auto matches = [&](CompareCall *site) {
            for (unsigned count = 0; count <= fixture.width; ++count) {
                const auto first = count == fixture.width ? UINT64_C(0) : UINT64_C(1) << (fixture.width - 1 - count);
                for (uint64_t tail : {UINT64_C(0),UINT64_MAX,UINT64_C(0xa5a5a5a5a5a5a5a5)}) {
                    uint64_t input = first ? first | ((first - 1) & tail) : 0;
                    if (fixture.ones) input = ~input;
                    if (fixture.width == 32) input = static_cast<int32_t>(input);
                    if (site(input,0) != count) return false;
                }
            }
            return true;
        };
        if (!checkJalxBinaryCall(fixture.separate,matches) || !checkJalxBinaryCall(fixture.inPlace,matches)) return false;
    }
    return true;
}

static bool checkJalxUnary()
{
    for (auto function : {jalx_seb,jalx_seb_self,jalx_seh,jalx_seh_self,jalx_wsbh,jalx_wsbh_self,
                          jalx_dsbh,jalx_dsbh_self,jalx_dshd,jalx_dshd_self,jalx_lui_positive,jalx_lui_negative}) {
        const auto matches = [&](CompareCall *site) {
            for (uint64_t input : {UINT64_C(0x0123456789abcdef),UINT64_C(0xfedcba9876543210),UINT64_C(0x1020807f),UINT64_C(0x807f0080)}) {
                uint64_t expected = 0;
                if (function == jalx_lui_positive) expected = 0x7fff0000;
                else if (function == jalx_lui_negative) expected = UINT64_C(0xffffffff80010000);
                else if (function == jalx_seb || function == jalx_seb_self) expected = static_cast<int8_t>(input);
                else if (function == jalx_seh || function == jalx_seh_self) expected = static_cast<int16_t>(input);
                else if (function == jalx_dshd || function == jalx_dshd_self) {
                    for (unsigned part = 0; part < 4; ++part) expected = (expected << 16) | ((input >> (16 * part)) & 0xffff);
                } else {
                    const bool word = function == jalx_wsbh || function == jalx_wsbh_self;
                    if (word) input = static_cast<int32_t>(input);
                    for (unsigned byte = 0; byte < 8; ++byte) expected |= ((input >> (8 * byte)) & UINT64_C(255)) << (8 * (byte ^ 1));
                    if (word) expected = static_cast<int32_t>(expected);
                }
                if (site(input,0) != expected) return false;
            }
            return true;
        };
        if (!checkJalxBinaryCall(function,matches)) return false;
    }
    return true;
}

extern "C" CompareCall jalx_ext, jalx_ext_full, jalx_dext, jalx_dextm, jalx_dextu, jalx_ins, jalx_dins, jalx_dinsm, jalx_dinsu;

static bool checkJalxBitfields()
{
    const struct { CompareCall *function; unsigned position, width; bool word, insert; } cases[] = {
        {jalx_ext,27,5,true,false},{jalx_ext_full,0,32,true,false},{jalx_dext,30,4,false,false},
        {jalx_dextm,1,63,false,false},{jalx_dextu,63,1,false,false},{jalx_ins,27,5,true,true},
        {jalx_dins,4,9,false,true},{jalx_dinsm,31,33,false,true},{jalx_dinsu,58,6,false,true}};
    for (const auto &fixture : cases) {
        const auto matches = [&](CompareCall *site) {
            constexpr uint64_t values[] = {0,UINT64_MAX,UINT64_C(0x13579bdf2468ace0),UINT64_C(0xeeca8642fdb97531)};
            for (auto source : values) for (auto previous : values) {
                if (fixture.word) {
                    source = static_cast<int32_t>(source);
                    previous = static_cast<int32_t>(previous);
                }
                const auto mask = UINT64_MAX >> (64 - fixture.width);
                uint64_t expected = fixture.insert ? (previous & ~(mask << fixture.position)) | ((source & mask) << fixture.position) :
                    (source >> fixture.position) & mask;
                if (fixture.word) expected = static_cast<int32_t>(expected);
                if (site(source,previous) != expected) return false;
            }
            return true;
        };
        if (!checkJalxBinaryCall(fixture.function,matches)) return false;
    }
    return true;
}

static bool checkJalxShifts()
{
    for (unsigned index = 0; index < ARRAYSIZE(jalx_shift_calls); ++index) {
        const bool word = index < 4 || (index >= 12 && index < 16);
        const unsigned width = word ? 32 : 64;
        const auto matches = [&](CompareCall *site) {
            for (uint64_t bits : {UINT64_C(0x1234567876543210),UINT64_C(0xfedcba9889abcdef)}) {
                const uint64_t input = word ? static_cast<uint64_t>(static_cast<int32_t>(bits)) : bits;
                for (unsigned count = 0; count <= 128; ++count) {
                    const unsigned amount = index >= 12 ? count % width : index >= 8 ? 63 : 31;
                    const uint64_t mask = word ? UINT32_MAX : UINT64_MAX;
                    const auto value = input & mask;
                    uint64_t expected;
                    switch (index % 4) {
                    case 0: expected = value << amount; break;
                    case 1: expected = value >> amount; break;
                    case 2: expected = static_cast<int64_t>(input) >> amount; break;
                    default: expected = (value >> amount) | (value << ((width - amount) % width)); break;
                    }
                    if (word) expected = static_cast<int32_t>(expected);
                    if (site(input,count) != expected) return false;
                }
            }
            return true;
        };
        if (!checkJalxBinaryCall(jalx_shift_calls[index],matches)) return false;
    }
    return true;
}

static bool checkJalxComparisons()
{
    constexpr uint64_t sign = UINT64_C(1) << 63;
    constexpr uint64_t values[] = {0,1,UINT64_C(1) << 32,sign - 1,sign,UINT64_MAX - 2,UINT64_MAX - 1,UINT64_MAX};
    for (const auto function : {jalx_slt,jalx_sltu,jalx_slti,jalx_sltiu,jalx_slt_left,jalx_sltu_right,jalx_sltiu_self}) {
        const bool signedOrder = function == jalx_slt || function == jalx_slti || function == jalx_slt_left;
        const bool immediate = function == jalx_slti || function == jalx_sltiu || function == jalx_sltiu_self;
        const auto matches = [&](CompareCall *site) {
            const auto bias = signedOrder ? sign : 0;
            for (const auto left : values) for (const auto right : values) {
                const auto limit = immediate ? UINT64_MAX - 1 : right;
                if (site(left,right) != ((left ^ bias) < (limit ^ bias))) return false;
            }
            return true;
        };
        if (!checkJalxBinaryCall(function,matches)) return false;
    }
    return true;
}

using MemoryCall = uint64_t(uint64_t, void *);
using OverflowCall = uint64_t(uint64_t, uint64_t, uint64_t);
extern "C" OverflowCall jalx_add, jalx_sub, jalx_dadd, jalx_dsub, jalx_addi, jalx_daddi;
static uint64_t overflowReplacement(uint64_t, uint64_t, uint64_t) { return 42; }

extern "C" OverflowCall jalx_movz, jalx_movn, jalx_movz_condition, jalx_movn_condition;
extern "C" OverflowCall *const jalx_fcc_moves[16];

static bool checkJalxConditionalMoves()
{
    constexpr uint64_t source = UINT64_C(0x123456789abcdef0), previous = ~source;
    OverflowCall *const integerMoves[] = {jalx_movz,jalx_movn,jalx_movz_condition,jalx_movn_condition};
    for (unsigned index = 0; index < ARRAYSIZE(integerMoves) + ARRAYSIZE(jalx_fcc_moves); ++index) {
        const bool fcc = index >= ARRAYSIZE(integerMoves);
        const auto function = fcc ? jalx_fcc_moves[index - ARRAYSIZE(integerMoves)] : integerMoves[index];
        const auto entry = reinterpret_cast<PBYTE>(function);
        const bool alias = function == jalx_movz_condition || function == jalx_movn_condition;
        const bool moveOnZero = function == jalx_movz || function == jalx_movz_condition;
        const auto matches = [&](OverflowCall *site) {
            if (fcc) {
                const unsigned selector = index - ARRAYSIZE(integerMoves);
                const bool moveOnTrue = selector & 1;
                unsigned savedFlags;
                asm volatile("cfc1 %0,$25" : "=r"(savedFlags));
                bool valid = true;
                for (unsigned mask = 0; valid && mask < 256; ++mask) {
                    asm volatile("ctc1 %0,$25\n\tehb" :: "r"(mask) : "memory");
                    const auto result = site(source,0,previous);
                    unsigned after;
                    asm volatile("cfc1 %0,$25" : "=r"(after) :: "memory");
                    const bool taken = bool(mask & (1u << (selector / 2))) == moveOnTrue;
                    const auto moved = moveOnTrue ? reinterpret_cast<ULONG_PTR>(entry + 12) : source;
                    valid = after == mask && result == (taken ? moved : previous);
                }
                asm volatile("ctc1 %0,$25\n\tehb" :: "r"(savedFlags) : "memory");
                return valid;
            }
            const uint64_t conditions[] = {0,1,UINT64_C(1) << 32,UINT64_MAX};
            for (const auto condition : conditions) {
                const auto taken = alias ? reinterpret_cast<ULONG_PTR>(entry + 12) : source;
                const auto unchanged = alias ? condition : previous;
                if (site(source,condition,previous) != ((condition == 0) == moveOnZero ? taken : unchanged)) return false;
            }
            return true;
        };
        PVOID trampoline = entry, hook = reinterpret_cast<PVOID>(overflowReplacement);
        BYTE saved[12];
        std::memcpy(saved,entry,sizeof(saved));
        if (!matches(function) || DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) ||
            DetourAttach(&trampoline,hook) || DetourTransactionCommit()) return false;
        const bool valid = function(source,0,previous) == 42 && matches(reinterpret_cast<OverflowCall *>(trampoline));
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&trampoline,hook) ||
            DetourTransactionCommit() || !valid || trampoline != entry || std::memcmp(saved,entry,sizeof(saved)) || !matches(function)) return false;
    }
    return true;
}

extern "C" OverflowCall jalx_mov_s, jalx_mov_d, jalx_movz_s, jalx_movz_d, jalx_movn_s, jalx_movn_d,
    jalx_movf_s, jalx_movf_d, jalx_movt_s, jalx_movt_d;
extern "C" OverflowCall jalx_mov_ps, jalx_movz_ps, jalx_movn_ps, jalx_movf_ps_0, jalx_movt_ps_0,
    jalx_movf_ps_2, jalx_movt_ps_2, jalx_movf_ps_4, jalx_movt_ps_4, jalx_movf_ps_6, jalx_movt_ps_6;
extern "C" uint64_t invoke_fp_move(PVOID, uint64_t, uint64_t, uint64_t);
extern "C" CompareCall jalx_mfc1, jalx_mfhc1, jalx_dmfc1, jalx_mtc1, jalx_mthc1, jalx_dmtc1, jalx_dmtc1_link;

extern "C" CompareCall jalx_cfc1_0,jalx_cfc1_25,jalx_cfc1_26,jalx_cfc1_28,jalx_cfc1_31,jalx_ctc1_25;

static bool checkJalxFpControl()
{
    for (const auto function : {jalx_cfc1_0,jalx_cfc1_25,jalx_cfc1_26,jalx_cfc1_28,jalx_cfc1_31,jalx_ctc1_25}) {
        const auto matches = [&](CompareCall *site) {
            unsigned saved, fir;
            asm volatile("cfc1 %0,$31" : "=r"(saved));
            asm volatile("cfc1 %0,$0" : "=r"(fir));
            const auto conditions = [](unsigned flags) { return ((flags & 1) << 23) | ((flags & 254) << 24); };
            bool valid = true;
            for (unsigned mask = 0; valid && mask < 256; ++mask) {
                const unsigned mode = mask & 3, sticky = (mask & 31) << 2;
                const unsigned setup = conditions(mask) | mode | sticky;
                unsigned before, after;
                asm volatile("ctc1 %1,$31\n\tehb\n\tcfc1 %0,$31" : "=r"(before) : "r"(setup) : "memory");
                const unsigned next = mask ^ 255;
                const auto result = site(next,0);
                asm volatile("cfc1 %0,$31" : "=r"(after) :: "memory");
                const bool write = function == jalx_ctc1_25;
                const uint32_t expected = write ? next : function == jalx_cfc1_0 ? fir : function == jalx_cfc1_25 ? mask :
                    function == jalx_cfc1_26 ? sticky : function == jalx_cfc1_28 ? mode : before;
                valid = result == static_cast<uint64_t>(static_cast<int32_t>(expected)) &&
                    after == (write ? (before & ~conditions(255)) | conditions(next) : before);
            }
            asm volatile("ctc1 %0,$31\n\tehb" :: "r"(saved) : "memory");
            return valid;
        };
        if (!checkJalxBinaryCall(function,matches)) return false;
    }
    return true;
}

extern "C" CompareCall jalx_ctc1_26,jalx_ctc1_28,jalx_ctc1_31;

static bool checkJalxFpControlWrites()
{
    constexpr unsigned enables = 0x0f80, causes = 0x1f000, sticky = 0x7c;
    const int signals[] = {FPE_FLTRES,FPE_FLTUND,FPE_FLTOVF,FPE_FLTDIV,FPE_FLTINV};
    for (const auto function : {jalx_ctc1_26,jalx_ctc1_28,jalx_ctc1_31}) {
        const bool exceptions = function == jalx_ctc1_26, control = function == jalx_ctc1_28;
        const auto entry = reinterpret_cast<PBYTE>(function);
        uint32_t slot;
        std::memcpy(&slot,entry + 8,sizeof(slot));
        const auto matches = [&](CompareCall *site) {
            ULONG_PTR pc = reinterpret_cast<ULONG_PTR>(entry + 4);
            if (site != function) {
                const uint32_t pair[] = {0x10000001,slot};
                auto code = reinterpret_cast<PBYTE>(site);
                unsigned index = 0;
                while (index <= 13 && std::memcmp(code + 4 * index,pair,sizeof(pair))) ++index;
                if (index > 13) return false;
                pc = reinterpret_cast<ULONG_PTR>(code + 4 * index);
            }
            const auto child = fork();
            if (!child) {
                static ULONG_PTR branch, link;
                static volatile sig_atomic_t seen, expectedSignal, operand;
                branch = pc; link = reinterpret_cast<ULONG_PTR>(entry + 12);
                struct sigaction action{};
                action.sa_flags = SA_SIGINFO;
                action.sa_sigaction = +[](int, siginfo_t *info, void *context) {
                    auto &state = static_cast<ucontext_t *>(context)->uc_mcontext;
                    if (seen || info->si_code != expectedSignal || state.pc != branch || state.gregs[31] != link ||
                        state.gregs[4] != static_cast<unsigned>(operand)) _exit(1);
                    seen = 1;
                    state.gregs[4] = 0;
                };
                if (sigemptyset(&action.sa_mask) || sigaction(SIGFPE,&action,nullptr)) _exit(2);
                const unsigned initial = 0xa4800043, value = exceptions ? causes | sticky : control ? enables | 2 : 0x50801043;
                unsigned before, after;
                asm volatile("ctc1 %1,$31\n\tehb\n\tcfc1 %0,$31" : "=r"(before) : "r"(initial) : "memory");
                if (site(value,0) != value) _exit(3);
                asm volatile("cfc1 %0,$31" : "=r"(after));
                const auto expected = exceptions ? (before & ~(causes | sticky)) | value : control ? (before & ~(enables | 3u)) | value : value;
                if (after != expected || seen) _exit(4);
                for (unsigned index = 0; index < ARRAYSIZE(signals); ++index) {
                    const unsigned enable = 1u << (7 + index), cause = 1u << (12 + index);
                    const unsigned setup = control ? cause : exceptions ? enable : 0;
                    operand = control ? enable : exceptions ? cause : enable | cause;
                    expectedSignal = signals[index]; seen = 0;
                    asm volatile("ctc1 %0,$31\n\tehb" :: "r"(setup) : "memory");
                    if (site(operand,0) || !seen) _exit(5);
                    asm volatile("cfc1 %0,$31" : "=r"(after));
                    if (after != setup) _exit(6);
                }
                _exit(0);
            }
            int status = 0;
            if (child > 0 && waitpid(child,&status,0) == child && WIFEXITED(status) && !WEXITSTATUS(status)) return true;
            std::fprintf(stderr,"JALX CTC1 %p via %p: child status %d\n",entry,site,status);
            return false;
        };
        if (!checkJalxBinaryCall(function,matches)) return false;
    }
    return true;
}

static bool checkJalxFpTransfers()
{
    for (const auto function : {jalx_mfc1,jalx_mfhc1,jalx_dmfc1,jalx_mtc1,jalx_mthc1,jalx_dmtc1,jalx_dmtc1_link}) {
        const uint64_t link = reinterpret_cast<ULONG_PTR>(function) + 12;
        const auto matches = [&](CompareCall *site) {
            for (uint64_t previous : {UINT64_C(0xfedcba9876543210),UINT64_C(0x0123456789abcdef)}) {
                for (uint64_t source : {UINT64_C(0),UINT64_MAX,UINT64_C(0x8123456787654321)}) {
                    uint64_t expected = source, mask = UINT64_MAX;
                    if (function == jalx_mfc1) expected = static_cast<int32_t>(previous);
                    else if (function == jalx_mfhc1) expected = static_cast<int32_t>(previous >> 32);
                    else if (function == jalx_dmfc1) expected = previous;
                    else if (function == jalx_mtc1) mask = UINT32_MAX;
                    else if (function == jalx_mthc1) expected = (source << 32) | static_cast<uint32_t>(previous);
                    else if (function == jalx_dmtc1_link) expected = link;
                    const auto result = invoke_fp_move(reinterpret_cast<PVOID>(site),0,source,previous);
                    if ((result ^ expected) & mask) return false;
                }
            }
            return true;
        };
        if (!checkJalxBinaryCall(function,matches)) return false;
    }
    return true;
}

extern "C" CompareCall jalx_add_s,jalx_sub_s,jalx_mul_s,jalx_div_s,jalx_add_d,jalx_sub_d,jalx_mul_d,jalx_div_d;
extern "C" CompareCall jalx_sqrt_s,jalx_sqrt_d;
extern "C" CompareCall jalx_abs_s,jalx_abs_d,jalx_abs_ps,jalx_neg_s,jalx_neg_d,jalx_neg_ps;

extern "C" CompareCall *const jalx_fp_comparisons[2][3][16];

struct JalxFpTrapCase {
    uint64_t left, right;
    unsigned sourceRegister;
    uint64_t repaired, expected, resultMask;
    int signalCode;
    bool resumeAtLink = false;
};

static bool checkJalxFpTrap(CompareCall *site, CompareCall *function, uint32_t slot, const JalxFpTrapCase &test);

static bool checkJalxFpComparisons()
{
    unsigned features;
    asm volatile("cfc1 %0,$0" : "=r"(features));
    for (bool absolute : {false,true}) for (unsigned format = 0; format < 3; ++format) {
        const bool wide = format == 1, paired = format == 2;
        if (absolute && !(features & (1u << 19))) { std::fputs("SKIP: absolute comparison feature unavailable\n",stderr); continue; }
        if (paired && !(features & (1u << 18))) { std::fputs("SKIP: paired comparison feature unavailable\n",stderr); continue; }
        const uint64_t sign = wide ? UINT64_C(1) << 63 : UINT64_C(1) << 31;
        const uint64_t one = wide ? UINT64_C(0x3ff0000000000000) : 0x3f800000u;
        const uint64_t negativeTwo = wide ? UINT64_C(0xc000000000000000) : 0xc0000000u;
        const uint64_t right = absolute ? (paired ? UINT64_C(0xbf800000bf800000) : sign | one) : 0;
        const uint64_t values[] = {absolute ? sign : sign | one, absolute ? one : sign, absolute ? negativeTwo : one,
            wide ? UINT64_C(0x7ff7ffffffffffff) : 0x7fbfffffu};
        const unsigned relation[] = {4,2,0,1};
        const unsigned lowFlag = 1u << (paired ? 30 : wide ? 31 : 23);
        const unsigned highFlag = paired ? 1u << 31 : 0;
        for (unsigned predicate = 0; predicate < 16; ++predicate) {
            const auto function = jalx_fp_comparisons[absolute][format][predicate];
            uint32_t slot;
            std::memcpy(&slot,reinterpret_cast<PBYTE>(function) + 8,sizeof(slot));
            const auto matches = [&](CompareCall *site) {
                unsigned saved;
                asm volatile("cfc1 %0,$31" : "=r"(saved));
                bool valid = true;
                for (unsigned row = 0; row < 4; ++row) for (unsigned setup : {0x20000007u,0xfe800007u}) {
                    const unsigned other = (row + 1) % 4;
                    const auto source = paired ? values[row] | (values[other] << 32) : values[row];
                    unsigned expected = setup & ~(lowFlag | highFlag);
                    if (predicate & relation[row]) expected |= lowFlag;
                    if (predicate & relation[other]) expected |= highFlag;
                    if ((predicate & 8) && (row == 3 || (paired && other == 3))) expected |= 0x10040;
                    asm volatile("ctc1 %0,$31\n\tehb" :: "r"(setup) : "memory");
                    const auto result = invoke_fp_move(reinterpret_cast<PVOID>(site),source,0,right);
                    valid &= static_cast<uint32_t>(result) == expected;
                }
                asm volatile("ctc1 %0,$31\n\tehb" :: "r"(saved) : "memory");
                const uint64_t nan = predicate & 8 ? values[3] : (wide ? UINT64_C(0x7ff8000000000001) : 0x7fc00001u);
                const uint64_t otherOperand = paired ? (one << 32) | one : one;
                for (unsigned lane = 0; valid && lane < (paired ? 2u : 1u); ++lane) {
                    const unsigned shift = lane * 32;
                    unsigned expected = 1u << 11;
                    if (predicate & 2) expected |= lane ? highFlag : lowFlag;
                    if (paired && (predicate & 4)) expected |= lane ? lowFlag : highFlag;
                    valid = checkJalxFpTrap(site,function,slot,{nan << shift,otherOperand,2,
                        (absolute ? sign | one : one) << shift,expected,UINT32_MAX,FPE_FLTINV});
                }
                return valid;
            };
            if (!checkJalxBinaryCall(function,matches)) {
                std::fprintf(stderr,"JALX %s comparison failed: format %u predicate %u\n",absolute ? "absolute" : "ordinary",format,predicate);
                return false;
            }
        }
    }
    return true;
}

static bool checkJalxFpSigns()
{
    unsigned features;
    asm volatile("cfc1 %0,$0" : "=r"(features));
    for (auto function : {jalx_abs_s,jalx_abs_d,jalx_abs_ps,jalx_neg_s,jalx_neg_d,jalx_neg_ps}) {
        const bool paired = function == jalx_abs_ps || function == jalx_neg_ps;
        if (paired && !(features & (1u << 18))) { std::fputs("SKIP: paired sign feature unavailable\n",stderr); continue; }
        const bool single = function == jalx_abs_s || function == jalx_neg_s;
        const bool negate = function == jalx_neg_s || function == jalx_neg_d || function == jalx_neg_ps;
        const uint64_t signs = paired ? UINT64_C(0x8000000080000000) : single ? UINT64_C(0x80000000) : UINT64_C(0x8000000000000000);
        const auto matches = [&](CompareCall *site) {
            unsigned saved, after;
            asm volatile("cfc1 %0,$31" : "=r"(saved));
            const unsigned setup = 0x84800007;
            bool valid = true;
            for (uint64_t source : {UINT64_C(0),signs,UINT64_C(0xbff800003fc00000),UINT64_C(0x3ff80000bfc00000),
                                    UINT64_C(0x7ff0000000000000),UINT64_C(0xff8000007f800000)}) {
                asm volatile("ctc1 %0,$31\n\tehb" :: "r"(setup) : "memory");
                const auto result = invoke_fp_move(reinterpret_cast<PVOID>(site),source,0,~source);
                asm volatile("cfc1 %0,$31" : "=r"(after) :: "memory");
                const auto expected = negate ? source ^ signs : source & ~signs;
                valid &= !((result ^ expected) & (single ? UINT32_MAX : UINT64_MAX)) && after == setup;
            }
            asm volatile("ctc1 %0,$31\n\tehb" :: "r"(saved) : "memory");
            return valid;
        };
        if (!checkJalxBinaryCall(function,matches)) return false;
    }
    return true;
}

static bool checkJalxFpTrap(CompareCall *site, CompareCall *function, uint32_t slot, const JalxFpTrapCase &test)
{
    const auto entry = reinterpret_cast<ULONG_PTR>(function);
    ULONG_PTR pc = entry + 4;
    if (site != function) {
        const uint32_t pair[] = {0x10000001,slot};
        auto code = reinterpret_cast<PBYTE>(site);
        unsigned index = 0;
        while (index <= 13 && std::memcmp(code + 4 * index,pair,sizeof(pair))) ++index;
        if (index > 13) return false;
        pc = reinterpret_cast<ULONG_PTR>(code + 4 * index);
    }
    const auto child = fork();
    if (!child) {
        static ULONG_PTR branch, link;
        static int signalCode;
        static unsigned repairRegister;
        static uint64_t before, repair, previousDestination;
        static bool resumeAtLink;
        static volatile sig_atomic_t seen;
        repairRegister = test.sourceRegister;
        before = repairRegister == 2 ? test.left : test.right;
        repair = test.repaired;
        previousDestination = test.right;
        resumeAtLink = test.resumeAtLink;
        signalCode = test.signalCode;
        const unsigned enable = signalCode == FPE_FLTINV ? 1u << 11 : 1u << 10;
        branch = pc; link = entry + 12;
        struct sigaction action{};
        action.sa_flags = SA_SIGINFO;
        action.sa_sigaction = +[](int, siginfo_t *info, void *context) {
            auto &state = static_cast<ucontext_t *>(context)->uc_mcontext;
            auto &source = state.fpregs.fp_r.fp_dregs[repairRegister];
            uint64_t original;
            std::memcpy(&original,&source,sizeof(original));
            if (seen || info->si_code != signalCode || state.pc != branch || state.gregs[31] != link || original != before) _exit(1);
            seen = 1;
            if (resumeAtLink) {
                auto &destination = state.fpregs.fp_r.fp_dregs[4];
                uint64_t unchanged;
                std::memcpy(&unchanged,&destination,sizeof(unchanged));
                if (unchanged != previousDestination) _exit(4);
                std::memcpy(&destination,&repair,sizeof(repair));
                state.pc = state.gregs[31];
            } else std::memcpy(&source,&repair,sizeof(repair));
            state.fpc_csr &= ~(signalCode == FPE_FLTINV ? 1u << 16 : 1u << 15);
        };
        if (sigemptyset(&action.sa_mask) || sigaction(SIGFPE,&action,nullptr)) _exit(2);
        asm volatile("ctc1 %0,$31\n\tehb" :: "r"(enable) : "memory");
        const auto result = invoke_fp_move(reinterpret_cast<PVOID>(site),test.left,0,test.right);
        _exit(seen && ((result ^ test.expected) & test.resultMask) == 0 ? 0 : 3);
    }
    int status = 0;
    return child > 0 && waitpid(child,&status,0) == child && WIFEXITED(status) && !WEXITSTATUS(status);
}

static bool checkJalxFpArithmetic()
{
    CompareCall *const functions[] = {jalx_add_s,jalx_sub_s,jalx_mul_s,jalx_div_s,jalx_sqrt_s,
                                      jalx_add_d,jalx_sub_d,jalx_mul_d,jalx_div_d,jalx_sqrt_d};
    for (unsigned index = 0; index < ARRAYSIZE(functions); ++index) {
        const bool wide = index >= 5;
        const unsigned op = index % 5, fraction = wide ? 52 : 23;
        const uint64_t one = wide ? UINT64_C(0x3ff0000000000000) : 0x3f800000u;
        const uint64_t unit = UINT64_C(1) << fraction, mask = wide ? UINT64_MAX : UINT32_MAX;
        const uint64_t negativeZero = mask ^ (mask >> 1);
        const uint64_t third = wide ? UINT64_C(0x3fd5555555555555) : 0x3eaaaaaau;
        uint32_t slot;
        std::memcpy(&slot,reinterpret_cast<PBYTE>(functions[index]) + 8,sizeof(slot));
        const auto matches = [&](CompareCall *site) {
            unsigned saved;
            asm volatile("cfc1 %0,$31" : "=r"(saved));
            bool valid = true;
            const auto check = [&](unsigned mode, uint64_t left, uint64_t right, uint64_t expected, unsigned flags) {
                const unsigned setup = 0x84800000u | mode;
                asm volatile("ctc1 %0,$31\n\tehb" :: "r"(setup) : "memory");
                const auto result = invoke_fp_move(reinterpret_cast<PVOID>(site),left,0,right);
                unsigned after;
                asm volatile("cfc1 %0,$31" : "=r"(after) :: "memory");
                return ((result ^ expected) & mask) == 0 && after == (setup | flags);
            };
            for (unsigned mode = 0; mode < 4 && valid; ++mode) {
                if (op == 4) {
                    const uint64_t lower = wide ? UINT64_C(0x3ff6a09e667f3bcc) : 0x3fb504f3u;
                    const uint64_t legacyQuietNaN = wide ? UINT64_C(0x7ff7ffffffffffff) : 0x7fbfffffu;
                    valid = check(mode,one + 2 * unit,0,one + unit,0) && check(mode,negativeZero,0,negativeZero,0) &&
                        check(mode,one + unit,0,lower + (mode == 2 || (wide && mode == 0)),0x1004) &&
                        check(mode,negativeZero | one,0,legacyQuietNaN,0x10040);
                    continue;
                }
                const uint64_t exact[] = {one + 2 * unit,one,one + unit + unit / 2,one + unit / 2};
                if (op == 2) valid = check(mode,one + unit + unit / 2,one,exact[op],0);
                else valid = check(mode,one + unit + unit / 2,op == 0 ? one : one + unit,exact[op],0);
                const auto left = op == 2 ? one + 1 : one;
                const uint64_t right[] = {one - (fraction + 1) * unit,one - (fraction + 2) * unit,one + 1,one + unit + unit / 2};
                const uint64_t rounded[] = {one + (mode == 2),one - (mode == 1 || mode == 3),one + 2 + (mode == 2),
                                            third + (mode == 2 || (!wide && mode == 0))};
                valid &= check(mode,left,right[op],rounded[op],0x1004);
                if (op == 3) valid &= check(mode,one,0,wide ? UINT64_C(0x7ff0000000000000) : 0x7f800000u,0x8020);
            }
            asm volatile("ctc1 %0,$31\n\tehb" :: "r"(saved) : "memory");
            if (valid && op == 3) return checkJalxFpTrap(site,functions[index],slot,{one,0,4,one,one,mask,FPE_FLTDIV});
            if (valid && op == 4) {
                const uint64_t sentinel = UINT64_C(0x13579bdf2468ace0);
                const uint64_t substitute = negativeZero | (one + unit);
                return checkJalxFpTrap(site,functions[index],slot,
                    {negativeZero | one,sentinel,2,one + 2 * unit,one + unit,mask,FPE_FLTINV}) &&
                    checkJalxFpTrap(site,functions[index],slot,
                    {negativeZero | one,sentinel,2,substitute,substitute,UINT64_MAX,FPE_FLTINV,true});
            }
            return valid;
        };
        if (!checkJalxBinaryCall(functions[index],matches)) return false;
    }
    return true;
}

extern "C" CompareCall jalx_add_ps,jalx_sub_ps,jalx_mul_ps,jalx_addr_ps,jalx_mulr_ps;

static bool checkJalxPairedArithmetic()
{
    unsigned features;
    asm volatile("cfc1 %0,$0" : "=r"(features));
    for (const auto function : {jalx_add_ps,jalx_sub_ps,jalx_mul_ps,jalx_addr_ps,jalx_mulr_ps}) {
        const bool horizontal = function == jalx_addr_ps || function == jalx_mulr_ps;
        if (!(features & (1u << 18)) || (horizontal && !(features & (1u << 19)))) {
            std::fputs("SKIP: paired arithmetic feature unavailable\n",stderr);
            continue;
        }
        const bool multiply = function == jalx_mul_ps || function == jalx_mulr_ps, subtract = function == jalx_sub_ps;
        const auto matches = [&](CompareCall *site) {
            const auto pack = [](uint32_t low, uint32_t high) { return uint64_t(high) << 32 | low; };
            unsigned saved;
            asm volatile("cfc1 %0,$31" : "=r"(saved));
            bool valid = true;
            for (unsigned mode = 0; valid && mode < 4; ++mode) {
                const unsigned setup = 0x84800000u | mode;
                struct Lane { uint32_t left, right, result; };
                const Lane exact = {0xc0000000u,0x40800000u,multiply ? 0xc1000000u : subtract ? 0xc0c00000u : 0x40000000u};
                const Lane other = {0x40400000u,0x40000000u,multiply ? 0x40c00000u : subtract ? 0x3f800000u : 0x40a00000u};
                const Lane rounded = {multiply ? 0x3f800001u : 0x3f800000u,multiply ? 0x3f800001u : subtract ? 0x33000000u : 0x33800000u,
                    multiply ? 0x3f800002u + (mode == 2) : subtract ? 0x3f800000u - (mode == 1 || mode == 3) : 0x3f800000u + (mode == 2)};
                const auto check = [&](Lane low, Lane high, unsigned flags) {
                    const auto left = horizontal ? pack(high.left,high.right) : pack(low.left,high.left);
                    const auto right = horizontal ? pack(low.left,low.right) : pack(low.right,high.right);
                    asm volatile("ctc1 %0,$31\n\tehb" :: "r"(setup) : "memory");
                    const auto result = invoke_fp_move(reinterpret_cast<PVOID>(site),left,0,right);
                    unsigned after;
                    asm volatile("cfc1 %0,$31" : "=r"(after) :: "memory");
                    const auto expected = pack(low.result,high.result);
                    if (result == expected && after == (setup | flags)) return true;
                    std::fprintf(stderr,"paired op %p via %p mode %u: %016llx/%016llx FCSR %08x/%08x\n",function,site,mode,
                        (unsigned long long)result,(unsigned long long)expected,after,setup | flags);
                    return false;
                };
                valid = check(exact,other,0) && check(rounded,exact,0x1004) && check(exact,rounded,0x1004);
            }
            asm volatile("ctc1 %0,$31\n\tehb" :: "r"(saved) : "memory");
            return valid;
        };
        if (!checkJalxBinaryCall(function,matches)) {
            std::fprintf(stderr,"paired arithmetic transaction failed at %p (error %ld)\n",function,long(GetLastError()));
            return false;
        }
    }
    return true;
}

extern "C" CompareCall jalx_pll_ps,jalx_plu_ps,jalx_pul_ps,jalx_puu_ps,jalx_alnv_ps,jalx_alnv_ps_link;

static bool checkJalxPairedPacking()
{
    unsigned features;
    asm volatile("cfc1 %0,$0" : "=r"(features));
    if (!(features & (1u << 18))) { std::fputs("SKIP: paired packing feature unavailable\n",stderr); return true; }
    for (auto function : {jalx_pll_ps,jalx_plu_ps,jalx_pul_ps,jalx_puu_ps,jalx_alnv_ps,jalx_alnv_ps_link}) {
        const auto matches = [&](CompareCall *site) {
            constexpr uint64_t first = UINT64_C(0x800000007fc01234), second = UINT64_C(0xff80000000000001);
            unsigned saved, after;
            asm volatile("cfc1 %0,$31" : "=r"(saved));
            const unsigned setup = 0x84801043;
            asm volatile("ctc1 %0,$31\n\tehb" :: "r"(setup) : "memory");
            bool valid = true;
            for (const auto left : {first,second}) for (uint64_t selection : {UINT64_C(0),UINT64_C(4),UINT64_MAX - 7,UINT64_MAX - 3}) {
                const auto right = left == first ? second : first;
                uint64_t expected;
                if (function == jalx_alnv_ps || function == jalx_alnv_ps_link) {
                    const auto offset = function == jalx_alnv_ps_link ? reinterpret_cast<ULONG_PTR>(function) + 12 : selection;
                    expected = (offset & 4) ? (right << 32) | (left >> 32) : left;
                } else {
                    const bool highLeft = function == jalx_pul_ps || function == jalx_puu_ps;
                    const bool highRight = function == jalx_plu_ps || function == jalx_puu_ps;
                    expected = ((highLeft ? left >> 32 : left) << 32) | static_cast<uint32_t>(highRight ? right >> 32 : right);
                }
                const auto result = invoke_fp_move(reinterpret_cast<PVOID>(site),left,selection,right);
                asm volatile("cfc1 %0,$31" : "=r"(after) :: "memory");
                valid &= result == expected && after == setup;
            }
            asm volatile("ctc1 %0,$31\n\tehb" :: "r"(saved) : "memory");
            return valid;
        };
        if (!checkJalxBinaryCall(function,matches)) return false;
    }
    return true;
}

static bool checkJalxFpMoves()
{
    constexpr uint64_t source = UINT64_C(0x7ff812347fc05678), previous = UINT64_C(0x8000000080000000);
    enum Condition { Always, Zero, Nonzero, False3, True7, FalsePair, TruePair };
    const struct { OverflowCall *function; Condition condition; bool wide; bool paired = false; unsigned cc = 0; } fixtures[] = {
        {jalx_mov_s,Always,false},{jalx_mov_d,Always,true},{jalx_movz_s,Zero,false},{jalx_movz_d,Zero,true},
        {jalx_movn_s,Nonzero,false},{jalx_movn_d,Nonzero,true},{jalx_movf_s,False3,false},{jalx_movf_d,False3,true},
        {jalx_movt_s,True7,false},{jalx_movt_d,True7,true},{jalx_mov_ps,Always,true,true},
        {jalx_movz_ps,Zero,true,true},{jalx_movn_ps,Nonzero,true,true},
        {jalx_movf_ps_0,FalsePair,true,true,0},{jalx_movt_ps_0,TruePair,true,true,0},
        {jalx_movf_ps_2,FalsePair,true,true,2},{jalx_movt_ps_2,TruePair,true,true,2},
        {jalx_movf_ps_4,FalsePair,true,true,4},{jalx_movt_ps_4,TruePair,true,true,4},
        {jalx_movf_ps_6,FalsePair,true,true,6},{jalx_movt_ps_6,TruePair,true,true,6}};
    unsigned features;
    asm volatile("cfc1 %0,$0" : "=r"(features));
    const bool hasPaired = features & (1u << 18);
    if (!hasPaired) std::fputs("SKIP: FIR lacks paired single\n",stderr);
    for (const auto &fixture : fixtures) {
        if (fixture.paired && !hasPaired) continue;
        const auto entry = reinterpret_cast<PBYTE>(fixture.function);
        const auto matches = [&](PVOID site) {
            unsigned savedFlags;
            asm volatile("cfc1 %0,$25" : "=r"(savedFlags));
            bool valid = true;
            for (unsigned mask = 0; mask < 256; ++mask) for (uint64_t condition : {UINT64_C(0),UINT64_C(1) << 32}) {
                asm volatile("ctc1 %0,$25\n\tehb" :: "r"(mask) : "memory");
                const auto result = invoke_fp_move(site,source,condition,previous);
                unsigned flags;
                asm volatile("cfc1 %0,$25" : "=r"(flags) :: "memory");
                const bool move = fixture.condition == Always || (fixture.condition == Zero && !condition) ||
                    (fixture.condition == Nonzero && condition) || (fixture.condition == False3 && !(mask & 8)) ||
                    (fixture.condition == True7 && (mask & 128));
                uint64_t expected = move ? source : previous;
                if (fixture.condition == FalsePair || fixture.condition == TruePair) {
                    const unsigned selected = (fixture.condition == FalsePair ? ~mask : mask) >> fixture.cc;
                    const uint64_t lanes = ((selected & 1) ? UINT64_C(0xffffffff) : 0) |
                        ((selected & 2) ? UINT64_C(0xffffffff00000000) : 0);
                    expected = (source & lanes) | (previous & ~lanes);
                }
                valid &= flags == mask && ((result ^ expected) & (fixture.wide ? UINT64_MAX : UINT32_MAX)) == 0;
            }
            asm volatile("ctc1 %0,$25\n\tehb" :: "r"(savedFlags) : "memory");
            return valid;
        };
        BYTE saved[12];
        std::memcpy(saved,entry,sizeof(saved));
        PVOID trampoline = entry, hook = reinterpret_cast<PVOID>(overflowReplacement);
        if (!matches(entry) || DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) ||
            DetourAttach(&trampoline,hook) || DetourTransactionCommit()) return false;
        const bool valid = invoke_fp_move(entry,source,0,previous) == 42 && matches(trampoline);
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&trampoline,hook) ||
            DetourTransactionCommit() || !valid || trampoline != entry || std::memcmp(saved,entry,sizeof(saved)) || !matches(entry)) return false;
    }
    return true;
}

static bool checkJalxOverflow()
{
    constexpr uint64_t sentinel = UINT64_C(0x56781234abcdef01);
    for (const auto function : {jalx_add,jalx_sub,jalx_dadd,jalx_dsub,jalx_addi,jalx_daddi}) {
        const bool subtract = function == jalx_sub || function == jalx_dsub;
        const bool wide = function == jalx_dadd || function == jalx_dsub || function == jalx_daddi;
        const uint64_t maximum = wide ? INT64_MAX : INT32_MAX;
        const uint64_t operand = subtract ? ~maximum : maximum;
        const auto entry = reinterpret_cast<PBYTE>(function);
        uint32_t saved[3];
        std::memcpy(saved,entry,sizeof(saved));
        const auto matches = [&](OverflowCall *site, ULONG_PTR pc) {
            const auto child = fork();
            if (!child) {
                static ULONG_PTR branch, link;
                static uint64_t left;
                static volatile sig_atomic_t seen;
                branch = pc; link = reinterpret_cast<ULONG_PTR>(entry + 12); left = operand;
                struct sigaction action{};
                action.sa_flags = SA_SIGINFO;
                action.sa_sigaction = +[](int, siginfo_t *info, void *context) {
                    auto &state = static_cast<ucontext_t *>(context)->uc_mcontext;
                    if (seen || info->si_code != FPE_INTOVF || state.pc != branch || state.gregs[31] != link ||
                        state.gregs[4] != left || state.gregs[5] != 1 || state.gregs[6] != sentinel) _exit(1);
                    seen = 1;
                    state.gregs[4] = 11;
                };
                if (sigemptyset(&action.sa_mask) || sigaction(SIGFPE,&action,nullptr)) _exit(2);
                const auto expected = subtract ? 10u : 12u;
                if (site(11,1,sentinel) != expected || seen) _exit(3);
                _exit(site(operand,1,sentinel) == expected && seen ? 0 : 4);
            }
            int status = 0;
            if (child > 0 && waitpid(child,&status,0) == child && WIFEXITED(status) && !WEXITSTATUS(status)) return true;
            std::fprintf(stderr,"JALX overflow %p via %p: child status %d\n",entry,site,status);
            return false;
        };
        PVOID trampoline = entry, hook = reinterpret_cast<PVOID>(overflowReplacement);
        if (!matches(function,reinterpret_cast<ULONG_PTR>(entry + 4)) || DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) ||
            DetourAttach(&trampoline,hook) || DetourTransactionCommit()) return false;
        const uint32_t pair[] = {0x10000001,saved[2]};
        ULONG_PTR branch = 0;
        for (unsigned index = 0; index <= 13; ++index) {
            auto code = static_cast<PBYTE>(trampoline) + index * 4;
            if (!std::memcmp(code,pair,sizeof(pair))) { branch = reinterpret_cast<ULONG_PTR>(code); break; }
        }
        const bool valid = branch && function(operand,1,sentinel) == 42 && matches(reinterpret_cast<OverflowCall *>(trampoline),branch);
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&trampoline,hook) || DetourTransactionCommit() ||
            !valid || trampoline != entry || std::memcmp(saved,entry,sizeof(saved)) || !matches(function,reinterpret_cast<ULONG_PTR>(entry + 4))) return false;
    }
    return true;
}
extern "C" MemoryCall jalx_lb, jalx_lbu, jalx_lh, jalx_lhu, jalx_lw, jalx_lwu, jalx_ld, jalx_sb, jalx_sh, jalx_sw, jalx_sd;
extern "C" MemoryCall jalx_sd_edge;
extern "C" MemoryCall jalx_lwc1, jalx_ldc1, jalx_swc1, jalx_sdc1;
extern "C" uint64_t invoke_fp_memory(MemoryCall *, uint64_t, void *);
extern "C" MemoryCall jalx_lwl, jalx_lwr, jalx_ldl, jalx_ldr, jalx_swl, jalx_swr, jalx_sdl, jalx_sdr;
extern "C" unsigned char jalx_mem_room[65536];
static uint64_t memoryReplacement(uint64_t, void *) { return 42; }

static bool checkJalxMemory()
{
    constexpr uint64_t seed = UINT64_C(0xabcdef019876fe81);
    enum Merge { Plain, Left, Right };
    const struct { MemoryCall *function; unsigned bytes; bool store, sign; Merge merge = Plain; bool fp = false; } cases[] = {
        {jalx_lwc1,4,false,true,Plain,true}, {jalx_ldc1,8,false,false,Plain,true},
        {jalx_swc1,4,true,false,Plain,true}, {jalx_sdc1,8,true,false,Plain,true},
        {jalx_lb,1,false,true}, {jalx_lbu,1,false,false}, {jalx_lh,2,false,true}, {jalx_lhu,2,false,false},
        {jalx_lw,4,false,true}, {jalx_lwu,4,false,false}, {jalx_ld,8,false,false},
        {jalx_sb,1,true,false}, {jalx_sh,2,true,false}, {jalx_sw,4,true,false}, {jalx_sd,8,true,false}, {jalx_sd_edge,8,true,false},
        {jalx_lwl,4,false,true,Left}, {jalx_lwr,4,false,true,Right}, {jalx_ldl,8,false,false,Left}, {jalx_ldr,8,false,false,Right},
        {jalx_swl,4,true,false,Left}, {jalx_swr,4,true,false,Right}, {jalx_sdl,8,true,false,Left}, {jalx_sdr,8,true,false,Right}};
    if (reinterpret_cast<ULONG_PTR>(jalx_sd_edge) != 0xcffffff8u || reinterpret_cast<ULONG_PTR>(jalx_mem_room) != 0xcffe0000u ||
        munmap(jalx_mem_room,sizeof(jalx_mem_room))) return false;
    const auto pageSize = static_cast<size_t>(getpagesize());
    auto data = static_cast<uint64_t *>(mmap(nullptr,pageSize,PROT_READ | PROT_WRITE,MAP_PRIVATE | MAP_ANONYMOUS,-1,0));
    if (data == MAP_FAILED) return false;
    const auto hook = reinterpret_cast<PVOID>(memoryReplacement);
    for (const auto &fixture : cases) {
        const auto entry = reinterpret_cast<PBYTE>(fixture.function);
        const auto link = reinterpret_cast<ULONG_PTR>(entry) + 12;
        unsigned char saved[12];
        std::memcpy(saved, entry, sizeof(saved));
        uint32_t slot;
        std::memcpy(&slot, saved + 8, sizeof(slot));
        const uint64_t mask = UINT64_MAX >> (64 - 8 * fixture.bytes);
        const uint64_t argument = fixture.merge != Plain && fixture.sign ? UINT64_C(0x01020304) : UINT64_C(0x1234567801020304);
        const auto matches = [&](MemoryCall *site, ULONG_PTR pc) {
            const auto invoke = [&](void *address) { return fixture.fp ? invoke_fp_memory(site,argument,address) : site(argument,address); };
            uint64_t expected, memory;
            const unsigned offsets = fixture.merge == Plain ? 1 : fixture.bytes;
            unsigned char *address = nullptr;
            for (unsigned offset = 0; offset < offsets; ++offset) {
                expected = fixture.store ? argument : fixture.sign ? seed | ~mask : seed & mask;
                memory = fixture.store ? (seed & ~mask) | ((fixture.fp ? argument : link) & mask) : seed;
                if (fixture.merge != Plain) {
                    expected = argument;
                    memory = seed;
                    const unsigned first = fixture.merge == Left ? 0 : offset;
                    const unsigned count = fixture.merge == Left ? offset + 1 : fixture.bytes - offset;
                    const unsigned reg = fixture.merge == Left ? fixture.bytes - count : 0;
                    if (fixture.store) std::memcpy(reinterpret_cast<PBYTE>(&memory) + first, reinterpret_cast<const BYTE *>(&link) + reg, count);
                    else {
                        std::memcpy(reinterpret_cast<PBYTE>(&expected) + reg, reinterpret_cast<const BYTE *>(&seed) + first, count);
                        if (fixture.sign) expected = static_cast<int32_t>(expected);
                    }
                }
                address = reinterpret_cast<PBYTE>(data) + offset;
                *data = seed;
                const auto actual = invoke(address);
                if (actual != expected || *data != memory) {
                    std::fprintf(stderr,"JALX slot %08x via %p offset %u: result %llx/%llx memory %llx/%llx\n",slot,site,offset,
                        (unsigned long long)actual,(unsigned long long)expected,(unsigned long long)*data,(unsigned long long)memory);
                    return false;
                }
            }
            if (!fixture.fp && fixture.bytes != 8 && fixture.merge == Plain) return true;
            const auto child = fork();
            if (!child) {
                static uint64_t *faultData;
                static void *faultAddress;
                static size_t faultSize;
                static ULONG_PTR faultPc, faultLink;
                static uint64_t faultArgument;
                static volatile sig_atomic_t seen;
                faultData = data; faultSize = pageSize; faultPc = pc; faultLink = link;
                faultAddress = address;
                faultArgument = argument;
                *data = seed;
                struct sigaction action{};
                action.sa_flags = SA_SIGINFO;
                action.sa_sigaction = +[](int, siginfo_t *info, void *context) {
                    const auto &state = static_cast<ucontext_t *>(context)->uc_mcontext;
                    if (seen || info->si_code != SEGV_ACCERR || info->si_addr != faultAddress || state.pc != faultPc ||
                        state.gregs[31] != faultLink || state.gregs[4] != faultArgument || state.gregs[5] != reinterpret_cast<ULONG_PTR>(faultAddress)) _exit(1);
                    seen = 1;
                    if (mprotect(faultData, faultSize, PROT_READ | PROT_WRITE)) _exit(2);
                };
                if (sigemptyset(&action.sa_mask) || sigaction(SIGSEGV,&action,nullptr) || mprotect(data,pageSize,PROT_NONE)) _exit(3);
                _exit(invoke(address) == expected && *data == memory && seen ? 0 : 4);
            }
            int status = 0;
            if (child > 0 && waitpid(child,&status,0) == child && WIFEXITED(status) && !WEXITSTATUS(status)) return true;
            std::fprintf(stderr,"JALX slot %08x via %p: child status %d\n",slot,site,status);
            return false;
        };
        PVOID trampoline = entry;
        if (!matches(fixture.function,link - 8) || DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) ||
            DetourAttach(&trampoline,hook) || DetourTransactionCommit()) {
            const auto error = GetLastError();
            MEMORY_BASIC_INFORMATION first{}, last{};
            VirtualQuery(entry,&first,sizeof(first)); VirtualQuery(entry+11,&last,sizeof(last));
            std::fprintf(stderr,"JALX memory baseline/attach failed at %p: %08x error %ld, regions %p(%u) %p(%u)\n",entry,slot,
                long(error),first.BaseAddress,unsigned(first.Protect),last.BaseAddress,unsigned(last.Protect));
            return false;
        }
        ULONG_PTR relocated = 0;
        const uint32_t pair[] = {0x10000001,slot};
        for (unsigned index = 0; index <= 13; ++index) {
            auto code = static_cast<PBYTE>(trampoline) + 4 * index;
            if (!std::memcmp(code,pair,sizeof(pair))) { relocated = reinterpret_cast<ULONG_PTR>(code); break; }
        }
        *data = seed;
        const bool valid = relocated && (fixture.function != jalx_sd_edge || (relocated >> 28) == 0xc) &&
            fixture.function(argument,data) == 42 && *data == seed &&
            matches(reinterpret_cast<MemoryCall *>(trampoline), relocated);
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&trampoline,hook) || DetourTransactionCommit() ||
            !valid || trampoline != entry || std::memcmp(saved,entry,sizeof(saved)) || !matches(fixture.function,link - 8)) {
            std::fprintf(stderr,"JALX memory trampoline/detach failed at %p: %08x\n",entry,slot);
            return false;
        }
    }
    return !munmap(data,pageSize);
}

extern "C" MemoryCall jalx_left_before, jalx_right_after;

static bool checkJalxNeighborLoads()
{
    constexpr uint64_t argument = UINT64_C(0x123456789abcdef0);
    const auto hook = reinterpret_cast<PVOID>(memoryReplacement);
    for (auto function : {jalx_left_before,jalx_right_after}) {
        const auto entry = reinterpret_cast<PBYTE>(function);
        const bool before = function == jalx_left_before;
        if ((reinterpret_cast<ULONG_PTR>(entry) & 7) != (before ? 4u : 0u)) return false;
        uint64_t expected = argument;
        if (before) std::memcpy(reinterpret_cast<PBYTE>(&expected) + 4, entry - 4, 4);
        else std::memcpy(&expected, entry + 13, 3);
        unsigned char saved[12];
        std::memcpy(saved,entry,sizeof(saved));
        PVOID trampoline = entry;
        MemoryCall *volatile invoke = function;
        if (invoke(argument,nullptr) != expected || DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) ||
            DetourAttach(&trampoline,hook) || DetourTransactionCommit()) return false;
        const bool valid = invoke(argument,nullptr) == 42 && reinterpret_cast<MemoryCall *>(trampoline)(argument,nullptr) == expected;
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&trampoline,hook) || DetourTransactionCommit() ||
            !valid || trampoline != entry || std::memcmp(saved,entry,sizeof(saved)) || invoke(argument,nullptr) != expected) return false;
    }
    return true;
}

using PcFunction = long (*)();
extern "C" MemoryCall jalx_pair_lw, jalx_pair_lw_rev, jalx_pair_ld, jalx_pair_ld_rev,
    jalx_pair_sw, jalx_pair_sw_rev, jalx_pair_sd, jalx_pair_sd_rev;
extern "C" uint64_t invoke_merge_pair(PVOID, uint64_t, void *);
extern "C" MemoryCall jalx_atomic_word, jalx_atomic_double;

static bool checkJalxAtomicPairs()
{
    constexpr uint64_t seed = UINT64_C(0xdeadbeef89abcdef), desired = UINT64_C(0x1020304050607080);
    for (const auto function : {jalx_atomic_word,jalx_atomic_double}) {
        const bool word = function == jalx_atomic_word;
        const auto entry = reinterpret_cast<PBYTE>(function);
        const auto matches = [&](PVOID site) {
            uint64_t data[] = {seed,0};
            for (unsigned attempt = 0; attempt < 64; ++attempt) {
                const auto success = invoke_merge_pair(site,desired,data);
                if (data[1] != (word ? static_cast<uint64_t>(static_cast<int32_t>(seed)) : seed)) return false;
                if (success == 1) return data[0] == (word ? (seed & ~UINT64_C(0xffffffff)) | static_cast<uint32_t>(desired) : desired);
                if (success || data[0] != seed) return false;
            }
            return false;
        };
        PVOID trampoline = entry, hook = reinterpret_cast<PVOID>(memoryReplacement);
        BYTE saved[12];
        std::memcpy(saved,entry,sizeof(saved));
        if (!matches(entry) || DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) ||
            DetourAttach(&trampoline,hook) || DetourTransactionCommit()) return false;
        uint64_t data[] = {seed,0};
        const bool valid = invoke_merge_pair(entry,desired,data) == 42 && data[0] == seed && !data[1] && matches(trampoline);
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&trampoline,hook) ||
            DetourTransactionCommit() || !valid || trampoline != entry || std::memcmp(saved,entry,sizeof(saved)) || !matches(entry)) return false;
    }
    return true;
}

static bool checkJalxMergePairs()
{
    constexpr uint64_t seed = UINT64_C(0xfe987654f1cdefab), argument = UINT64_C(0xffffffff9abcdef0);
    const auto pageSize = static_cast<size_t>(getpagesize());
    const auto pages = static_cast<PBYTE>(mmap(nullptr,2 * pageSize,PROT_READ | PROT_WRITE,MAP_PRIVATE | MAP_ANONYMOUS,-1,0));
    if (pages == MAP_FAILED) return false;
    const auto data = pages + pageSize - 3;
    const auto hook = reinterpret_cast<PVOID>(memoryReplacement);
    const struct { MemoryCall *function; unsigned bytes; bool store, reverse; } fixtures[] = {
        {jalx_pair_lw,4,false,false}, {jalx_pair_lw_rev,4,false,true}, {jalx_pair_ld,8,false,false}, {jalx_pair_ld_rev,8,false,true},
        {jalx_pair_sw,4,true,false}, {jalx_pair_sw_rev,4,true,true}, {jalx_pair_sd,8,true,false}, {jalx_pair_sd_rev,8,true,true}};
    for (const auto &fixture : fixtures) {
        const auto entry = reinterpret_cast<PBYTE>(fixture.function);
        uint32_t original[3];
        std::memcpy(original,entry,sizeof(original));
        const uint32_t pair[] = {0x10000001,original[2]};
        const auto matches = [&](PVOID site, ULONG_PTR pc) {
            const auto child = fork();
            if (!child) {
                static PBYTE fault, page, alreadyAccessed;
                static size_t size;
                static ULONG_PTR branch, link, base;
                static volatile sig_atomic_t seen;
                fault = fixture.reverse ? data : data + fixture.bytes - 1;
                page = fixture.reverse ? pages : pages + pageSize;
                alreadyAccessed = fixture.reverse ? data + fixture.bytes - 1 : data;
                branch = pc; link = reinterpret_cast<ULONG_PTR>(entry) + 12; base = reinterpret_cast<ULONG_PTR>(data); size = pageSize;
                std::memcpy(data,&seed,sizeof(seed));
                uint64_t memory = seed;
                if (fixture.store) std::memcpy(&memory,&argument,fixture.bytes);
                reinterpret_cast<PBYTE>(&memory)[alreadyAccessed - data] ^= 0xff;
                struct sigaction action{};
                action.sa_flags = SA_SIGINFO;
                action.sa_sigaction = +[](int, siginfo_t *info, void *context) {
                    const auto &state = static_cast<ucontext_t *>(context)->uc_mcontext;
                    if (seen || info->si_code != SEGV_ACCERR || info->si_addr != fault || state.pc != branch ||
                        state.gregs[31] != link || state.gregs[5] != base) _exit(1);
                    seen = 1;
                    *alreadyAccessed ^= 0xff;
                    if (mprotect(page,size,PROT_READ | PROT_WRITE)) _exit(2);
                };
                if (sigemptyset(&action.sa_mask) || sigaction(SIGSEGV,&action,nullptr) || mprotect(page,size,PROT_NONE)) _exit(3);
                const auto result = invoke_merge_pair(site,argument,data);
                const uint64_t expected = fixture.store ? argument : fixture.bytes == 4 ? static_cast<uint64_t>(static_cast<int32_t>(seed)) : seed;
                _exit(seen && result == expected && !std::memcmp(data,&memory,sizeof(memory)) ? 0 : 4);
            }
            int status = 0;
            if (child > 0 && waitpid(child,&status,0) == child && WIFEXITED(status) && !WEXITSTATUS(status)) return true;
            std::fprintf(stderr,"JALX merge pair %p via %p: child status %d\n",entry,site,status);
            return false;
        };
        PVOID trampoline = entry;
        if (!matches(entry,reinterpret_cast<ULONG_PTR>(entry + 4)) || DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) ||
            DetourAttach(&trampoline,hook) || DetourTransactionCommit()) return false;
        ULONG_PTR branch = 0;
        for (unsigned index = 0; index <= 13; ++index) {
            auto code = static_cast<PBYTE>(trampoline) + index * 4;
            if (!std::memcmp(code,pair,sizeof(pair))) { branch = reinterpret_cast<ULONG_PTR>(code); break; }
        }
        const bool valid = branch && invoke_merge_pair(entry,argument,data) == 42 && matches(trampoline,branch);
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&trampoline,hook) || DetourTransactionCommit() ||
            !valid || trampoline != entry || std::memcmp(entry,original,sizeof(original)) || !matches(entry,reinterpret_cast<ULONG_PTR>(entry + 4))) return false;
    }
    return !munmap(pages,2 * pageSize);
}

static PVOID pcOriginal;

static long pcReplacement()
{
    return reinterpret_cast<PcFunction>(pcOriginal)() + 1;
}

static bool checkPcAttach(PcFunction function, long expected, unsigned bytes)
{
    const auto source = reinterpret_cast<PBYTE>(function);
    const auto hook = reinterpret_cast<PVOID>(pcReplacement);
    pcOriginal = source;
    unsigned char saved[18];
    std::memcpy(saved, source - 1, bytes);
    if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourAttach(&pcOriginal, hook) || DetourTransactionCommit()) return false;
    PcFunction volatile invoke = function;
    const bool installed = invoke() == expected + 1 && reinterpret_cast<PcFunction>(pcOriginal)() == expected;
    return !DetourTransactionBegin() && !DetourUpdateThread(GetCurrentThread()) && !DetourDetach(&pcOriginal, hook) && !DetourTransactionCommit() &&
        installed && pcOriginal == source && !std::memcmp(saved, source - 1, bytes) && invoke() == expected;
}

#ifdef DETOURS_TEST_MICROMIPS
extern "C" int compressed_indirect_encodings(), compressed_jr_source(void *), compressed_jr_copy(void *), compressed_standard_callee(int);
extern "C" int compressed_jump_callee(int);
extern "C" int compressed_jr16(int,void *), compressed_jrc(int,void *), compressed_jrhb(int,void *), compressed_jrs(int,void *), compressed_jrshb(int,void *);
extern "C" int compressed_jrstack();
extern "C" ULONG_PTR invoke_micro_stack_return(PVOID, ULONG_PTR);

static bool stackAdjustment(PVOID function, int adjustment)
{
    for (ULONG_PTR initial : {UINT64_C(0x4000), UINT64_C(0x7ffffff8), UINT64_C(0xffffffff80000008), UINT64_C(0xfffffffffffffff8)}) {
        const auto low = static_cast<uint32_t>(initial) + static_cast<uint32_t>(adjustment);
        const ULONG_PTR expected = static_cast<int32_t>(low);
        if (invoke_micro_stack_return(function, initial) != expected) return false;
    }
    return true;
}

static bool checkMicroIndirectCopy()
{
    auto source = reinterpret_cast<PBYTE>(compressed_indirect_encodings);
    const unsigned lengths[] = {2,2,2,4,4,4,4,2,2,4,4};
    for (unsigned index = 0; index < sizeof(lengths) / sizeof(*lengths); ++index) {
        const auto length = lengths[index];
        uint16_t output[] = {0xdead,0xbeef,0xabcd}, expected[] = {0xdead,0xbeef,0xabcd};
        PVOID target = nullptr;
        LONG extra = -1;
        const auto next = DetourCopyInstruction(output, nullptr, source, &target, &extra);
        if (index < 7) {
            std::memcpy(expected, source - 1, length);
            if (next != source + length || target != DETOUR_INSTRUCTION_TARGET_DYNAMIC) return false;
        } else if (next || target || GetLastError() != ERROR_INVALID_BLOCK) return false;
        if (extra || std::memcmp(output, expected, sizeof(output))) return false;
        source += length;
    }
    for (unsigned length : {2u, 4u}) {
        PVOID target = DETOUR_INSTRUCTION_TARGET_DYNAMIC;
        LONG extra = -1;
        if (DetourCopyInstruction(nullptr, nullptr, source, &target, &extra) || target || extra || GetLastError() != ERROR_INVALID_BLOCK) return false;
        source += length;
    }
    const auto entry = reinterpret_cast<PBYTE>(compressed_jr_source);
    const auto code = reinterpret_cast<PBYTE>(compressed_jr_copy) - 1;
    DWORD previous, unused;
    if (!VirtualProtect(code, 4, PAGE_EXECUTE_READWRITE, &previous)) return false;
    const auto next = DetourCopyInstruction(code, nullptr, entry, nullptr, nullptr);
    if (!VirtualProtect(code, 4, previous, &unused) || next != entry + 4 || !FlushInstructionCache(GetCurrentProcess(), code, 4)) return false;
    for (auto function : {compressed_jr_source, compressed_jr_copy}) {
        auto volatile invoke = function;
        if (invoke(reinterpret_cast<PVOID>(compressed_standard_callee)) != 42 || invoke(reinterpret_cast<PVOID>(compressed_jump_callee)) != 42) return false;
    }
    const struct { decltype(&compressed_jr16) function; unsigned length, following; int result; } cases[] = {
        {compressed_jr16,2,2,9}, {compressed_jrc,2,2,42}, {compressed_jrhb,4,4,9}, {compressed_jrs,4,2,9}, {compressed_jrshb,4,2,9}};
    for (const auto &fixture : cases) {
        const auto site = reinterpret_cast<PBYTE>(fixture.function);
        if (!VirtualProtect(code, 8, PAGE_EXECUTE_READWRITE, &previous)) return false;
        const auto after = DetourCopyInstruction(code, nullptr, site, nullptr, nullptr);
        std::memcpy(code + fixture.length, site - 1 + fixture.length, fixture.following);
        if (!VirtualProtect(code, 8, previous, &unused) || after != site + fixture.length || !FlushInstructionCache(GetCurrentProcess(), code, 8)) return false;
        for (auto function : {fixture.function, reinterpret_cast<decltype(fixture.function)>(code + 1)}) {
            auto volatile invoke = function;
            for (auto callee : {compressed_standard_callee, compressed_jump_callee}) {
                if (invoke(40, reinterpret_cast<PVOID>(callee)) != fixture.result) return false;
            }
        }
    }
    const auto stackSite = reinterpret_cast<PBYTE>(compressed_jrstack);
    if (!VirtualProtect(code, 2, PAGE_EXECUTE_READWRITE, &previous)) return false;
    const auto after = DetourCopyInstruction(code, nullptr, stackSite, nullptr, nullptr);
    if (!VirtualProtect(code, 2, previous, &unused) || after != stackSite + 2 || !FlushInstructionCache(GetCurrentProcess(), code, 2)) return false;
    if (!stackAdjustment(stackSite, 12) || !stackAdjustment(code + 1, 12)) return false;
    return true;
}

extern "C" int compressed_micro_b(int,int), compressed_micro_eq(int,int), compressed_micro_ne(int,int), compressed_micro_eq32(int,int), compressed_micro_ne32(int,int);

extern "C" int compressed_micro_bc(int,int), compressed_micro_eqzc(int,int), compressed_micro_nezc(int,int), compressed_micro_ltz(int,int),
    compressed_micro_gez(int,int), compressed_micro_lez(int,int), compressed_micro_gtz(int,int);
extern "C" int compressed_bc(int,const void *), compressed_eqzc(int,const void *), compressed_nezc(int,const void *),
    compressed_ltz(int,const void *), compressed_gez(int,const void *), compressed_lez(int,const void *), compressed_gtz(int,const void *),
    compressed_compact_loop(int,const void *), compressed_jump(int,const void *), compressed_jal(int,const void *), compressed_jals(int,const void *);
extern "C" int compressed_micro_j(int,int), compressed_jump_edge(int), compressed_short_edge(int), compressed_jump_lower(int), compressed_jump_upper(int);
extern "C" int compressed_jal_early(), compressed_jal_badslot(), compressed_jals_badslot(), compressed_link_ra(), compressed_exchange_wrong_mode();
extern "C" int compressed_jal_end(), compressed_tail_midword();
extern "C" int compressed_bal(int,const void *), compressed_bals(int,const void *), compressed_bltzal(int,const void *),
    compressed_bltzals(int,const void *), compressed_bgezal(int,const void *), compressed_bgezals(int,const void *), compressed_jalx(int,const void *);

static bool checkMicroJumpRegion()
{
    if (reinterpret_cast<ULONG_PTR>(compressed_jump_upper) != 0x10011001) return false;
    for (auto function : {compressed_jump_edge, compressed_short_edge}) {
        const auto source = reinterpret_cast<PBYTE>(function);
        const bool jump = function == compressed_jump_edge;
        if (jump && (reinterpret_cast<ULONG_PTR>(source) & 0x7ffffff) != 0x7fffffd) return false;
        if (function(3) != 15) return false;
        for (auto dest : {compressed_jump_lower, compressed_jump_upper}) {
            const auto code = reinterpret_cast<PBYTE>(dest) - 1;
            DWORD previous, unused;
            if (!VirtualProtect(code, 4, PAGE_EXECUTE_READWRITE, &previous)) return false;
            PVOID target = nullptr;
            LONG extra = -1;
            const auto next = DetourCopyInstruction(code, nullptr, source, &target, &extra);
            uint16_t opcode;
            std::memcpy(&opcode, code, 2);
            if (!VirtualProtect(code, 4, previous, &unused) || !FlushInstructionCache(GetCurrentProcess(), code, 4) ||
                next != source + (jump ? 4 : 2) || target != reinterpret_cast<PBYTE>(compressed_jump_edge) + 10 ||
                extra != (jump ? 0 : 2) || (opcode & 0xfc00) != (dest == compressed_jump_lower ? 0x9400 : 0xd400) || dest(-10) != 2) return false;
        }
    }
    return true;
}

extern "C" int compressed_far_bc(int,int), compressed_far_eqzc(int,int), compressed_far_nezc(int,int), compressed_compact_destination(int,int);

static bool checkFarCompactBranches()
{
    const auto code = reinterpret_cast<PBYTE>(reinterpret_cast<ULONG_PTR>(compressed_compact_destination) & ~ULONG_PTR{1});
    const auto lower = reinterpret_cast<PBYTE>(compressed_jump_lower) - 1;
    for (auto function : {compressed_far_bc, compressed_far_eqzc, compressed_far_nezc}) {
        const auto source = reinterpret_cast<PBYTE>(function);
        PVOID target = nullptr, copiedTarget = nullptr;
        LONG extra = -1;
        if (DetourCopyInstruction(nullptr, nullptr, source, &target, &extra) != source + 4 || extra ||
            reinterpret_cast<ULONG_PTR>(code) - reinterpret_cast<ULONG_PTR>(target) <= 65536) return false;
        unsigned char rejected[16];
        std::memcpy(rejected, lower, sizeof(rejected));
        if (DetourCopyInstruction(lower, nullptr, source, &copiedTarget, &extra) || GetLastError() != ERROR_INVALID_BLOCK ||
            copiedTarget || extra || std::memcmp(rejected, lower, sizeof(rejected))) return false;
        unsigned char saved[20];
        std::memcpy(saved, code, sizeof(saved));
        DWORD previous, unused;
        if (!VirtualProtect(code, sizeof(saved), PAGE_EXECUTE_READWRITE, &previous)) return false;
        const auto next = DetourCopyInstruction(code, nullptr, source, &copiedTarget, &extra);
        const unsigned size = function == compressed_far_bc ? 8 : 16;
        bool valid = next == source + 4 && copiedTarget == target && extra == static_cast<LONG>(size - 4) &&
            !std::memcmp(saved + size, code + size, sizeof(saved) - size) && FlushInstructionCache(GetCurrentProcess(), code, size);
        for (int input : {0, 3, -3}) {
            const bool taken = function == compressed_far_bc || (function == compressed_far_eqzc ? input == 0 : input != 0);
            const int expected = taken ? 5 : 13;
            valid = valid && function(input, 3) == expected && compressed_compact_destination(input, 3) == expected;
        }
        std::memcpy(code, saved, sizeof(saved));
        if (!VirtualProtect(code, sizeof(saved), previous, &unused) || !FlushInstructionCache(GetCurrentProcess(), code, sizeof(saved)) || !valid) return false;
    }
    return true;
}

static bool checkMicroBranches()
{
    const auto copy = reinterpret_cast<ULONG_PTR>(compressed_copy) | 1;
    const auto output = reinterpret_cast<PVOID>(copy - 1);
    const struct { decltype(&compressed_micro_b) entry; unsigned length; int zero, three, negative; } fixtures[] = {
        {compressed_micro_b, 2, 14, 14, 14}, {compressed_micro_j, 4, 14, 14, 14}, {compressed_micro_eq, 2, 14, 13, 13}, {compressed_micro_ne, 2, 13, 14, 14},
        {compressed_micro_eq32, 4, 13, 14, 13}, {compressed_micro_ne32, 4, 14, 13, 14},
        {compressed_micro_bc, 4, 5, 5, 5}, {compressed_micro_eqzc, 4, 5, 13, 13}, {compressed_micro_nezc, 4, 13, 5, 5},
        {compressed_micro_ltz, 4, 13, 13, 14}, {compressed_micro_gez, 4, 14, 14, 13},
        {compressed_micro_lez, 4, 14, 13, 14}, {compressed_micro_gtz, 4, 13, 14, 13}};
    for (const auto &fixture : fixtures) {
        const auto source = reinterpret_cast<PBYTE>(fixture.entry);
        PVOID target = nullptr, copiedTarget = nullptr;
        LONG extra = -1;
        if (fixture.entry(0, 3) != fixture.zero || fixture.entry(3, 3) != fixture.three || fixture.entry(-3, 3) != fixture.negative ||
            DetourCopyInstruction(nullptr, nullptr, source, &target, &extra) != source + fixture.length ||
            target != source + fixture.length + 10 || extra) return false;
        uint16_t distant[2] = {0xdead, 0xbeef};
        if (DetourCopyInstruction(distant, nullptr, source, &copiedTarget, &extra) || GetLastError() != ERROR_INVALID_BLOCK ||
            copiedTarget || extra || distant[0] != 0xdead || distant[1] != 0xbeef) return false;
        DWORD previous, unused;
        if (!VirtualProtect(output, 4, PAGE_EXECUTE_READWRITE, &previous)) return false;
        const auto next = DetourCopyInstruction(output, nullptr, source, &copiedTarget, &extra);
        if (!VirtualProtect(output, 4, previous, &unused) || next != source + fixture.length || copiedTarget != target ||
            extra != static_cast<LONG>(4 - fixture.length) || !FlushInstructionCache(GetCurrentProcess(), output, 4)) return false;
        auto relocated = reinterpret_cast<PBYTE>(copy);
        if (DetourCopyInstruction(nullptr, nullptr, relocated, &copiedTarget, &extra) != relocated + 4 || copiedTarget != target || extra) return false;
        decltype(&compressed_micro_b) volatile invoke = reinterpret_cast<decltype(&compressed_micro_b)>(copy);
        if (invoke(0, 3) != fixture.zero || invoke(3, 3) != fixture.three || invoke(-3, 3) != fixture.negative) return false;
    }
    return checkMicroJumpRegion() && checkFarCompactBranches();
}

extern "C" int compressed_fcc_f(), compressed_fcc_t(), compressed_fcc_f7(), compressed_fcc_t0(), invoke_micro_fcc(PVOID, int);
extern "C" int compressed_fcc_any2(), compressed_fcc_reserved();

static int fccReplacement() { return 42; }

extern "C" int compressed_dsp_pos();
extern "C" int compressed_dsp_own_slot(), compressed_dsp_outside(), invoke_micro_dsp(PVOID, int, int);

static bool checkMicroDspAttach(bool execute, bool baseline)
{
    const auto hook = reinterpret_cast<PVOID>(fccReplacement);
    for (auto function : {compressed_dsp_pos, compressed_dsp_own_slot, compressed_dsp_outside}) {
        const auto entry = reinterpret_cast<PBYTE>(function);
        PVOID original = entry;
        unsigned char saved[16];
        std::memcpy(saved, entry - 1, sizeof(saved));
        const auto matches = [&](PVOID site) {
            for (int pos = 0; pos < 64; ++pos) for (int bypass : {0,1}) {
                const int expected = function == compressed_dsp_pos ? (pos >= 32 ? 11 : 13) :
                    function == compressed_dsp_own_slot ? (pos >= 32 ? 5 : 4) : (!bypass && pos >= 32 ? 4 : 6);
                const int actual = invoke_micro_dsp(site, pos, bypass);
                if (actual != expected) {
                    std::fprintf(stderr, "BPOSGE32 %p POS=%d bypass=%d: expected %d, got %d\n", entry, pos, bypass, expected, actual);
                    return false;
                }
            }
            return true;
        };
        if (baseline && !matches(entry)) return false;
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourAttach(&original, hook) || DetourTransactionCommit()) return false;
        const bool valid = function() == 42 && (!execute || matches(original));
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&original, hook) || DetourTransactionCommit() ||
            !valid || original != entry || std::memcmp(saved, entry - 1, sizeof(saved)) || (baseline && !matches(entry))) return false;
    }
    return true;
}
extern "C" int compressed_msa_branches(), compressed_non_msa_branches(), compressed_msa_short_slot();
extern "C" int compressed_cop2_branches();
extern "C" int invoke_micro_msa(PVOID, const void *);
#define MSA_PAIR(name) compressed_msa_##name(), compressed_msa_far_##name()
extern "C" int MSA_PAIR(bzv), MSA_PAIR(bnzv), MSA_PAIR(bzb), MSA_PAIR(bnzb), MSA_PAIR(bzh), MSA_PAIR(bnzh),
    MSA_PAIR(bzw), MSA_PAIR(bnzw), MSA_PAIR(bzd), MSA_PAIR(bnzd);
#undef MSA_PAIR

static bool checkMicroMsaAttach(bool execute, bool compressed, bool baseline = false)
{
    const struct { int (*entries[2])(); uint32_t standard; } cases[] = {
#define MSA_CASE(name, word) {{compressed_msa_##name, compressed_msa_far_##name}, word}
        MSA_CASE(bzv,0x45650000), MSA_CASE(bnzv,0x45e50000), MSA_CASE(bzb,0x47050000), MSA_CASE(bnzb,0x47850000),
        MSA_CASE(bzh,0x47250000), MSA_CASE(bnzh,0x47a50000), MSA_CASE(bzw,0x47450000), MSA_CASE(bnzw,0x47c50000),
        MSA_CASE(bzd,0x47650000), MSA_CASE(bnzd,0x47e50000)};
#undef MSA_CASE
    constexpr uint64_t ones = UINT64_MAX;
    alignas(16) const uint64_t vectors[][2] = {{0,0}, {ones,ones}, {ones ^ 255,ones}, {ones ^ 65535,ones},
                                               {ones ^ UINT32_MAX,ones}, {0,ones}};
    for (unsigned index = 0; index < 10; ++index) for (unsigned outside = 0; outside <= 1; ++outside) {
        const auto entry = reinterpret_cast<PBYTE>(cases[index].entries[outside]);
        PVOID original = entry;
        const auto hook = reinterpret_cast<PVOID>(fccReplacement);
        unsigned char saved[16];
        std::memcpy(saved, entry - 1, sizeof(saved));
        const auto matches = [&](PVOID site, bool maySwitchMode) {
            for (unsigned vector = 0; vector < 6; ++vector) {
                const bool zero = !vector || (index >= 2 && vector >= index / 2 + 1);
                const bool taken = zero != bool(index & 1);
                if ((!outside || !taken || maySwitchMode) && invoke_micro_msa(site, vectors[vector]) != (taken ? 4 : 6)) return false;
            }
            return true;
        };
        if (baseline && !matches(entry, true)) return false;
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourAttach(&original, hook) || DetourTransactionCommit()) return false;
        const uint32_t transfer[] = {(cases[index].standard ^ (outside ? 0x00800000u : 0u)) | (outside ? 4u : 2u), 0x24840001};
        bool encoded = false;
        for (unsigned prefix = 0; prefix <= 6; ++prefix)
            encoded |= !std::memcmp(static_cast<PBYTE>(original) + prefix * 4, transfer, sizeof(transfer));
        const bool valid = encoded && (!compressed || cases[index].entries[outside]() == 42) && (!execute || matches(original, compressed));
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&original, hook) || DetourTransactionCommit() ||
            !valid || original != entry || std::memcmp(saved, entry - 1, sizeof(saved)) || (baseline && !matches(entry, true))) {
            std::fprintf(stderr,"microMIPS MSA fixture %u outside=%u failed (encoding=%d)\n", index, outside, encoded);
            return false;
        }
    }
    return true;
}

static bool checkMicroI16Copy(PBYTE source, PBYTE expected, uint16_t opcode)
{
    const auto copy = reinterpret_cast<PBYTE>(compressed_copy);
    PVOID target = nullptr;
    LONG extra = -1;
    uint16_t distant[] = {0xdead, 0xbeef};
    if (DetourCopyInstruction(nullptr, nullptr, source, &target, &extra) != source + 4 || target != expected || extra ||
        DetourCopyInstruction(distant, nullptr, source, &target, &extra) || target || extra || GetLastError() != ERROR_INVALID_BLOCK ||
        distant[0] != 0xdead || distant[1] != 0xbeef) return false;
    DWORD previous, unused;
    uint16_t following[2];
    std::memcpy(following, copy + 3, sizeof(following));
    if (!VirtualProtect(copy - 1, 4, PAGE_EXECUTE_READWRITE, &previous)) return false;
    const auto next = DetourCopyInstruction(copy - 1, nullptr, source, &target, &extra);
    uint16_t words[2];
    std::memcpy(words, copy - 1, sizeof(words));
    if (!VirtualProtect(copy - 1, 4, previous, &unused) || !FlushInstructionCache(GetCurrentProcess(), copy - 1, 4)) return false;
    const auto dest = reinterpret_cast<ULONG_PTR>(copy);
    return next == source + 4 && target == expected && !extra && words[0] == opcode && !std::memcmp(following, copy + 3, sizeof(following)) &&
        dest + 4 + 2 * static_cast<int16_t>(words[1]) == reinterpret_cast<ULONG_PTR>(expected) &&
        DetourCopyInstruction(nullptr, nullptr, copy, &target, &extra) == copy + 4 && target == expected && !extra;
}

static bool checkMicroExtensionBranches()
{
    const auto dsp = reinterpret_cast<PBYTE>(compressed_dsp_pos);
    if (!checkMicroI16Copy(dsp, dsp + 10, 0x4360)) return false;
    const uint16_t opcodes[] = {0x8160,0x81ff,0x8305,0x8387,0x832b,0x83ad,0x8351,0x83d3,0x8377,0x83fd};
    const auto first = reinterpret_cast<PBYTE>(compressed_msa_branches);
    for (unsigned index = 0; index < sizeof(opcodes) / sizeof(*opcodes); ++index) {
        if (!checkMicroI16Copy(first + index * 8, index & 1 ? first : first + 80, opcodes[index])) return false;
    }
    const auto rejected = reinterpret_cast<PBYTE>(compressed_non_msa_branches);
    const auto cop2 = reinterpret_cast<PBYTE>(compressed_cop2_branches);
    for (unsigned condition = 0; condition < 8; ++condition) {
        if (!checkMicroI16Copy(cop2 + condition * 16, cop2 + 128, 0x4280 + condition * 4) ||
            !checkMicroI16Copy(cop2 + condition * 16 + 8, cop2, 0x42a0 + condition * 4)) return false;
    }
    for (unsigned offset = 0; offset < 28; offset += 4) {
        PVOID target = rejected;
        LONG extra = -1;
        if (DetourCopyInstruction(nullptr, nullptr, rejected + offset, &target, &extra) || target || extra || GetLastError() != ERROR_INVALID_BLOCK) return false;
    }
    return true;
}

static bool checkMicroFcc()
{
    for (auto function : {compressed_fcc_any2, compressed_fcc_reserved}) {
        const auto source = reinterpret_cast<PBYTE>(function) + 10;
        PVOID target = source;
        LONG extra = -1;
        if (DetourCopyInstruction(nullptr, nullptr, source, &target, &extra) || GetLastError() != ERROR_INVALID_BLOCK || target || extra) return false;
    }
    for (auto function : {compressed_fcc_f, compressed_fcc_t, compressed_fcc_f7, compressed_fcc_t0}) {
        const auto entry = reinterpret_cast<PBYTE>(function);
        const auto copy = reinterpret_cast<PBYTE>(compressed_copy);
        const auto hook = reinterpret_cast<PVOID>(fccReplacement);
        const bool reversed = function == compressed_fcc_f7 || function == compressed_fcc_t0;
        const auto matches = [reversed](PVOID site) { return invoke_micro_fcc(site, 0) == (reversed ? 14 : 13) && invoke_micro_fcc(site, 1) == (reversed ? 13 : 14); };
        PVOID target = nullptr, originalEntry = entry;
        LONG extra = -1;
        DWORD previous, unused;
        unsigned char before[18];
        std::memcpy(before, entry - 1, sizeof(before));
        if (!matches(entry) || !VirtualProtect(copy - 1, 4, PAGE_EXECUTE_READWRITE, &previous)) return false;
        const auto next = DetourCopyInstruction(copy - 1, nullptr, entry, &target, &extra);
        if (!VirtualProtect(copy - 1, 4, previous, &unused) || next != entry + 4 || target != entry + 22 || extra ||
            !FlushInstructionCache(GetCurrentProcess(), copy - 1, 4) || !matches(copy)) return false;
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourAttach(&originalEntry, hook) || DetourTransactionCommit()) return false;
        const bool installed = invoke_micro_fcc(entry, 0) == 42 && matches(originalEntry);
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&originalEntry, hook) || DetourTransactionCommit() ||
            !installed || originalEntry != entry || std::memcmp(before, entry - 1, sizeof(before)) || !matches(entry)) return false;
    }
    return true;
}

extern "C" long compressed_pc_zero(), compressed_pc_positive(), compressed_pc_negative(), compressed_pc_copy(), compressed_pc_high_source();

static bool checkMicroPc()
{
    const auto high = reinterpret_cast<PBYTE>(compressed_pc_high_source);
    const auto copy = reinterpret_cast<PBYTE>(compressed_pc_copy);
    if (reinterpret_cast<ULONG_PTR>(high) <= INT32_MAX || reinterpret_cast<ULONG_PTR>(copy) >= INT32_MAX ||
        DetourCopyInstruction(nullptr, nullptr, high, nullptr, nullptr) || GetLastError() != ERROR_INVALID_BLOCK) return false;
    for (auto function : {compressed_pc_zero, compressed_pc_positive, compressed_pc_negative}) {
        auto source = reinterpret_cast<PBYTE>(function);
        const auto pc = reinterpret_cast<ULONG_PTR>(source - 1);
        const int offset = function == compressed_pc_zero ? 0 : function == compressed_pc_positive ? 16777212 : -16777216;
        const long expected = static_cast<int32_t>((pc & ~ULONG_PTR{3}) + offset);
        decltype(function) volatile invoke = function;
        if ((pc & 3) != 2 || invoke() != expected) return false;
        for (auto output : {copy, high}) {
            auto code = output - 1;
            unsigned char saved[10];
            DWORD previous, unused;
            std::memcpy(saved, code, sizeof(saved));
            if (!VirtualProtect(code, sizeof(saved), PAGE_EXECUTE_READWRITE, &previous)) return false;
            PVOID target = source;
            LONG extra = -1;
            const auto next = DetourCopyInstruction(code, nullptr, source, &target, &extra);
            const LONG growth = function == compressed_pc_zero || (output == copy && function == compressed_pc_positive) ? 0 : 4;
            const bool copied = next == source + 4 && !target && extra == growth &&
                !std::memcmp(code + 4 + growth, saved + 4 + growth, sizeof(saved) - 4 - growth) &&
                FlushInstructionCache(GetCurrentProcess(), code, 8) && reinterpret_cast<decltype(function)>(output)() == expected;
            std::memcpy(code, saved, 8);
            if (!VirtualProtect(code, sizeof(saved), previous, &unused) || !FlushInstructionCache(GetCurrentProcess(), code, 8) || !copied) return false;
        }
        if (!checkPcAttach(function, expected, 18)) return false;
    }
    return true;
}
#else
extern "C" long compressed_pc_short_zero(), compressed_pc_short(), compressed_pc_extended(), compressed_pc_minus(), compressed_pc_dshort(), compressed_pc_dext(),
    compressed_pc_low_copy(), compressed_pc_high_copy();

static bool checkMips16Pc()
{
    const struct { PcFunction function; unsigned bytes; int offset; bool wide; } fixtures[] = {
        {compressed_pc_short_zero, 2, 0, false}, {compressed_pc_short, 2, 1020, false}, {compressed_pc_extended, 4, 32767, false}, {compressed_pc_minus, 4, -32768, false},
        {compressed_pc_dshort, 2, 124, true}, {compressed_pc_dext, 4, -32768, true}};
    for (const auto &fixture : fixtures) {
        const auto source = reinterpret_cast<PBYTE>(fixture.function);
        const auto addr = reinterpret_cast<ULONG_PTR>(source - 1);
        const long sum = (addr & ~ULONG_PTR{3}) + fixture.offset;
        const long expected = fixture.wide ? sum : static_cast<int32_t>(sum);
        LONG extra = -1;
        if ((addr & 3) != 2 || (addr > INT32_MAX) != fixture.wide || fixture.function() != expected ||
            DetourCopyInstruction(nullptr, nullptr, source, nullptr, &extra) != source + fixture.bytes || extra) {
            std::fprintf(stderr, "MIPS16 PC baseline: source=%p actual=%lx expected=%lx extra=%d\n", source, fixture.function(), expected, extra);
            return false;
        }
        for (auto dest : {compressed_pc_low_copy, compressed_pc_high_copy}) {
            const auto code = reinterpret_cast<PBYTE>(dest) - 1;
            unsigned char saved[30];
            std::memcpy(saved, code, sizeof(saved));
            DWORD previous, unused;
            if (!VirtualProtect(code, sizeof(saved), PAGE_EXECUTE_READWRITE, &previous)) return false;
            PVOID target = source;
            const auto next = DetourCopyInstruction(code, nullptr, source, &target, &extra);
            const LONG size = static_cast<LONG>(fixture.bytes) + extra;
            const bool far = (dest == compressed_pc_high_copy) != fixture.wide;
            const bool layout = far ? size > 4 : fixture.function == compressed_pc_short_zero ? size == 4 : true;
            const bool copied = layout && next == source + fixture.bytes && !target && size >= static_cast<LONG>(fixture.bytes) && size <= 28 &&
                !std::memcmp(saved + size, code + size, sizeof(saved) - size) && FlushInstructionCache(GetCurrentProcess(), code, size) && dest() == expected;
            std::memcpy(code, saved, 28);
            if (!VirtualProtect(code, sizeof(saved), previous, &unused) || !FlushInstructionCache(GetCurrentProcess(), code, 28) || !copied) {
                std::fprintf(stderr, "MIPS16 PC copy: source=%p destination=%p bytes=%d expected=%lx\n", source, code, size, expected);
                return false;
            }
        }
        const auto oldBound = DetourSetSystemRegionLowerBound(reinterpret_cast<PVOID>(0x7fff0000));
        const bool attached = checkPcAttach(fixture.function, expected, 12);
        DetourSetSystemRegionLowerBound(oldBound);
        if (!attached) {
            std::fprintf(stderr, "MIPS16 PC attach: source=%p error=%u\n", source, GetLastError());
            return false;
        }
    }
    return true;
}

extern "C" long compressed_lw(), compressed_ld(), compressed_lw_ext(), compressed_ld_ext(), compressed_load_overlap();
extern "C" long compressed_return_ext_addiu(), compressed_return_ext_daddiu(), compressed_return_ext_lw(), compressed_return_ext_ld();
extern "C" int compressed_16_jr(PVOID), compressed_16_jrc(PVOID), compressed_16_return(PVOID), compressed_16_returnc(PVOID),
    compressed_16_indirect_copy(PVOID), compressed_16_tail(), compressed_16_early(), compressed_16_longslot();

static bool checkMips16IndirectCopy()
{
    const auto code = reinterpret_cast<PBYTE>(compressed_16_indirect_copy) + 1;
    const auto callee = reinterpret_cast<PVOID>(compressed_16_tail);
    const struct { decltype(&compressed_16_jr) entry; int result; } fixtures[] = {
        {compressed_16_jr, 15}, {compressed_16_jrc, 12}, {compressed_16_return, 8}, {compressed_16_returnc, 5}};
    for (const auto &fixture : fixtures) {
        const auto source = reinterpret_cast<PBYTE>(fixture.entry) + 2;
        if (fixture.entry(callee) != fixture.result) return false;
        DWORD previous, unused;
        if (!VirtualProtect(code, 2, PAGE_EXECUTE_READWRITE, &previous)) return false;
        PVOID target = nullptr;
        LONG extra = -1;
        const auto next = DetourCopyInstruction(code, nullptr, source, &target, &extra);
        if (!VirtualProtect(code, 2, previous, &unused) || next != source + 2 || target != DETOUR_INSTRUCTION_TARGET_DYNAMIC || extra ||
            !FlushInstructionCache(GetCurrentProcess(), code, 2)) return false;
        decltype(&compressed_16_jr) volatile invoke = compressed_16_indirect_copy;
        if (invoke(callee) != fixture.result) return false;
    }
    return true;
}
extern "C" uint64_t compressed_lw_data, compressed_ld_data, compressed_lw_ext_data, compressed_ld_ext_data;
extern "C" long compressed_return_lw(), compressed_return_ld(), compressed_return_dpc(), compressed_return_pc(), compressed_return_overlap();
extern "C" long compressed_call_lw(), compressed_call_ld(), compressed_call_enter_slot();
extern "C" uint64_t compressed_call_lw_data, compressed_call_ld_data;

static bool checkMips16Loads()
{
    for (auto function : {compressed_call_lw, compressed_call_ld}) {
        const bool wide = function == compressed_call_ld;
        auto data = wide ? &compressed_call_ld_data : &compressed_call_lw_data;
        const auto address = reinterpret_cast<ULONG_PTR>(function) & ~ULONG_PTR{1};
        const long expected = wide ? 0x1234567887654321L : static_cast<int32_t>(0x87654321u);
        if ((address & 7) != 4 || reinterpret_cast<ULONG_PTR>(data) != address + 20 ||
            function() != expected || !checkPcAttach(function, expected, 10)) return false;
    }
    for (auto function : {compressed_return_lw, compressed_return_ld, compressed_return_dpc, compressed_return_pc}) {
        const auto address = reinterpret_cast<ULONG_PTR>(function) & ~ULONG_PTR{1};
        const long expected = function == compressed_return_lw ? static_cast<int32_t>(0x87654321u) :
                              function == compressed_return_ld ? 0x1234567887654321L : static_cast<long>((address & ~ULONG_PTR{3}) + 16);
        const long observed = function();
        const auto oldBound = DetourSetSystemRegionLowerBound(reinterpret_cast<PVOID>(0x7fff0000));
        const bool valid = (address & 7) == 2 && observed == expected && checkPcAttach(function, expected, 10);
        DetourSetSystemRegionLowerBound(oldBound);
        if (!valid) {
            std::fprintf(stderr, "MIPS16 return slot: address=%lx observed=%lx expected=%lx\n", address, observed, expected);
            return false;
        }
    }
    const struct { PcFunction function; uint64_t *data; unsigned bytes; bool wide; } fixtures[] = {
        {compressed_lw, &compressed_lw_data, 2, false}, {compressed_ld, &compressed_ld_data, 2, true},
        {compressed_lw_ext, &compressed_lw_ext_data, 4, false}, {compressed_ld_ext, &compressed_ld_ext_data, 4, true}};
    for (const auto &fixture : fixtures) {
        const auto source = reinterpret_cast<PBYTE>(fixture.function);
        const auto output = reinterpret_cast<PBYTE>(compressed_pc_high_copy) - 1;
        const long initial = fixture.wide ? 0x1234567887654321L : static_cast<int32_t>(0x87654321u);
        const uint64_t changed = 0x3456789afe123456ULL;
        const long expected = fixture.wide ? static_cast<long>(changed) : static_cast<int32_t>(changed);
        if (fixture.function() != initial) return false;
        uint16_t sentinel[2] = {0xdead, 0xbeef};
        LONG extra = -1;
        PVOID target = source;
        if (DetourCopyInstruction(sentinel, nullptr, source, &target, &extra) || GetLastError() != ERROR_INVALID_BLOCK || target || extra ||
            sentinel[0] != 0xdead || sentinel[1] != 0xbeef || DetourCopyInstruction(fixture.data, nullptr, source, &target, &extra) ||
            GetLastError() != ERROR_INVALID_BLOCK || target || extra || fixture.function() != initial) return false;
        DWORD previous, unused;
        if (!VirtualProtect(output, 4, PAGE_EXECUTE_READWRITE, &previous)) return false;
        const auto next = DetourCopyInstruction(output, nullptr, source, &target, &extra);
        if (!VirtualProtect(output, 4, previous, &unused) || next != source + fixture.bytes || target || extra != static_cast<LONG>(4 - fixture.bytes) ||
            !FlushInstructionCache(GetCurrentProcess(), output, 4) || compressed_pc_high_copy() != initial) return false;
        auto code = source - 1;
        unsigned char saved[12];
        std::memcpy(saved, code, sizeof(saved));
        pcOriginal = source;
        const auto hook = reinterpret_cast<PVOID>(pcReplacement);
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourAttach(&pcOriginal, hook) || DetourTransactionCommit()) return false;
        if (!VirtualProtect(fixture.data, 8, PAGE_EXECUTE_READWRITE, &previous)) return false;
        std::memcpy(fixture.data, &changed, 8);
        if (!VirtualProtect(fixture.data, 8, previous, &unused)) return false;
        const bool live = fixture.function() == expected + 1 && reinterpret_cast<PcFunction>(pcOriginal)() == expected && compressed_pc_high_copy() == expected;
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&pcOriginal, hook) || DetourTransactionCommit() ||
            !live || pcOriginal != source || std::memcmp(saved, code, sizeof(saved)) || fixture.function() != expected) return false;
    }
    return true;
}
#endif

static bool checkCompressedCopy()
{
    const auto source = reinterpret_cast<ULONG_PTR>(compressed_branch) | 1;
    const auto copy = reinterpret_cast<ULONG_PTR>(compressed_copy) | 1;
    const auto site = reinterpret_cast<PVOID>(source);
    auto output = reinterpret_cast<PVOID>(copy - 1);
    PVOID target = nullptr;
    LONG extra = -1;
    uint16_t sentinel[2] = {0xdead, 0xbeef};
    PVOID rejected = site;
    unsigned char before[10];
    std::memcpy(before, reinterpret_cast<PVOID>(source - 1), sizeof(before));
    PVOID *failed = nullptr;
    if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) ||
        DetourAttach(&rejected, reinterpret_cast<PVOID>(jalx_linux_entry)) != ERROR_INVALID_BLOCK ||
        DetourTransactionCommitEx(&failed) != ERROR_INVALID_BLOCK || failed != &rejected || rejected != site ||
        std::memcmp(before, reinterpret_cast<PVOID>(source - 1), sizeof(before))) return false;
    if (DetourCopyInstruction(sentinel, nullptr, reinterpret_cast<PVOID>(reinterpret_cast<ULONG_PTR>(jalx_linux_entry) | 1),
                              &target, &extra) || GetLastError() != ERROR_INVALID_BLOCK || target || extra ||
        sentinel[0] != 0xdead || sentinel[1] != 0xbeef) return false;
    if (DetourCopyInstruction(sentinel, nullptr, reinterpret_cast<PVOID>(reinterpret_cast<ULONG_PTR>(compressed_truncated) | 1),
                              &target, &extra) || GetLastError() != ERROR_INVALID_BLOCK || target || extra ||
        sentinel[0] != 0xdead || sentinel[1] != 0xbeef) return false;
#ifdef DETOURS_TEST_MICROMIPS
    return !DetourCopyInstruction(sentinel, nullptr, site, &target, &extra) && GetLastError() == ERROR_INVALID_BLOCK &&
        !target && !extra && sentinel[0] == 0xdead && sentinel[1] == 0xbeef && checkMicroIndirectCopy() && checkMicroBranches() && checkMicroPc();
#else
    if (!checkMips16Pc() || !checkMips16Loads() || !checkMips16IndirectCopy()) return false;
    if (DetourCopyInstruction(nullptr, nullptr, site, &target, &extra) != reinterpret_cast<PVOID>(source + 2) ||
        target != reinterpret_cast<PVOID>(source + 10) || extra) return false;
    if (DetourCopyInstruction(site, nullptr, site, &target, &extra) != reinterpret_cast<PVOID>(source + 2) ||
        target != reinterpret_cast<PVOID>(source + 10) || extra) return false;
    DWORD previous = 0;
    if (!VirtualProtect(output, 4, PAGE_EXECUTE_READWRITE, &previous)) return false;
    const bool copied = DetourCopyInstruction(output, nullptr, site, &target, &extra) == reinterpret_cast<PVOID>(source + 2) &&
        target == reinterpret_cast<PVOID>(source + 10) && extra == 2;
    DWORD unused;
    if (!VirtualProtect(output, 4, previous, &unused) || !copied || !FlushInstructionCache(GetCurrentProcess(), output, 4)) return false;
    if (DetourCopyInstruction(nullptr, nullptr, reinterpret_cast<PVOID>(copy), &target, &extra) != reinterpret_cast<PVOID>(copy + 4) ||
        target != reinterpret_cast<PVOID>(source + 10) || extra) return false;
    using Entry = int (*)();
    Entry volatile invoke = reinterpret_cast<Entry>(copy);
    return invoke() == 42;
#endif
}

static int replacement(int first, int value, const void *resume)
{
    ++calls;
    return reinterpret_cast<Function>(original)(first, value, resume) + 100;
}

static bool transact(bool attach)
{
    if (DetourTransactionBegin() != NO_ERROR) return false;
    const auto hook = reinterpret_cast<PVOID>(replacement);
    LONG error = DetourUpdateThread(GetCurrentThread());
    if (!error) error = attach ? DetourAttach(&original, hook) : DetourDetach(&original, hook);
    if (error) {
        std::fprintf(stderr, "JALX %s at %p: %d\n", attach ? "attach" : "detach", original, int(error));
        DetourTransactionAbort();
        return false;
    }
    error = DetourTransactionCommit();
    if (error) std::fprintf(stderr, "JALX commit at %p: %d\n", original, int(error));
    return !error;
}

#ifdef DETOURS_TEST_MICROMIPS
extern "C" long compressed_cop2_false(long), compressed_cop2_true(long), compressed_cop2_control(long);
extern "C" long compressed_cop2_false_outside(long), compressed_cop2_true_outside(long);
extern "C" long compressed_cop2_false_cc3(long), compressed_cop2_true_cc7(long);

static int observeMicroCop2(decltype(&compressed_cop2_false) function, ULONG_PTR branch, long entryAddress)
{
    const pid_t child = fork();
    if (!child) {
        static volatile ULONG_PTR expected;
        expected = branch & ~ULONG_PTR(1);
        struct sigaction action{};
        action.sa_flags = SA_SIGINFO;
        action.sa_sigaction = +[](int, siginfo_t *info, void *context) {
            const auto pc = static_cast<ucontext_t *>(context)->uc_mcontext.pc;
            _exit(info->si_code > 0 && (pc & ~ULONG_PTR(1)) == expected ? 77 : 1);
        };
        if (sigemptyset(&action.sa_mask) || sigaction(SIGILL,&action,nullptr)) _exit(1);
        const long marker = function(entryAddress);
        _exit(marker == 17 || marker == 23 ? marker : 1);
    }
    int status = 0;
    return child > 0 && waitpid(child,&status,0) == child && WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}

static int microCop2PairStatus(int falseResult, int trueResult)
{
    if (falseResult == 77 && trueResult == 77) return 77;
    return ((falseResult == 17 && trueResult == 23) || (falseResult == 23 && trueResult == 17)) ? 0 : 1;
}

#ifdef DETOURS_MIPS64_R2_COP2
static bool checkMicroCop2Entries(int *results = nullptr)
{
    const auto mask = std::getenv("DETOURS_TEST_COP2_CC");
    if (mask && std::strcmp(mask,"55") && std::strcmp(mask,"aa")) return false;
    const auto hook = reinterpret_cast<PVOID>(fccReplacement);
    const struct { decltype(&compressed_cop2_false) function; unsigned cc; bool sense; } fixtures[] = {
        {compressed_cop2_false, 0, false}, {compressed_cop2_true, 0, true},
        {compressed_cop2_false_cc3, 3, false}, {compressed_cop2_true_outside, 3, true},
        {compressed_cop2_false_outside, 7, false}, {compressed_cop2_true_cc7, 7, true},
    };
    for (const auto &fixture : fixtures) {
        const auto function = fixture.function;
        const auto entry = reinterpret_cast<PBYTE>(function);
        const bool outside = fixture.cc != 0;
        const ULONG opcode = 0x49000000u | (fixture.cc << 18) | (static_cast<ULONG>(fixture.sense) << 16);
        BYTE saved[16];
        std::memcpy(saved, entry - 1, sizeof(saved));
        const auto address = reinterpret_cast<ULONG_PTR>(entry);
        const auto baseline = observeMicroCop2(function, address, address);
        if (mask) {
            const bool condition = ((!std::strcmp(mask,"55") ? 0x55 : 0xaa) >> fixture.cc) & 1;
            if (baseline != (condition == fixture.sense ? 17 : 23)) return false;
        }
        PVOID original = entry;
        if (baseline == 1 || DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) ||
            DetourAttach(&original,hook) || DetourTransactionCommit()) return false;
        const ULONG expected[] = {opcode | (outside ? 3u : 2u), 0x24020011, 0x10000004, 0, 0x67390014, 0x03200009, 0x6739ffec};
        const auto words = static_cast<const ULONG *>(original);
        bool valid = false;
        for (unsigned prefix = 0; prefix <= 6; ++prefix) {
            if (std::memcmp(words + prefix, expected, outside ? sizeof(expected) : 2 * sizeof(ULONG))) continue;
            valid = observeMicroCop2(reinterpret_cast<decltype(function)>(original), reinterpret_cast<ULONG_PTR>(words + prefix), address) == baseline;
            break;
        }
        valid = valid && function(0) == 42;
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&original,hook) || DetourTransactionCommit() ||
            !valid || original != entry || std::memcmp(saved, entry - 1, sizeof(saved)) ||
            observeMicroCop2(function, address, address) != baseline) return false;
        std::fprintf(stderr,"microMIPS COP2 %08x original/trampoline/restored: %s\n", opcode,
                     baseline == 77 ? "SIGILL at branch" : baseline == 17 ? "taken" : "not taken");
        if (results) *results++ = baseline;
    }
    return true;
}
#endif

static int diagnoseMicroCop2()
{
    if (compressed_cop2_control(0) != 17 || compressed_cop2_control(1) != 23) return 1;
    int results[2];
    unsigned index = 0;
    for (auto function : {compressed_cop2_false, compressed_cop2_true}) {
        const auto address = reinterpret_cast<ULONG_PTR>(function);
        const int code = observeMicroCop2(function, address, address);
        std::fprintf(stderr,"%s: %s\n", function == compressed_cop2_false ? "BC2F" : "BC2T",
            code == 77 ? "SIGILL at branch" : code == 17 ? "taken" : code == 23 ? "not taken" : "probe failed");
        results[index++] = code;
    }
    return microCop2PairStatus(results[0], results[1]);
}
#endif

int main(int argc, char **argv)
{
#ifdef DETOURS_TEST_MICROMIPS
    if (argc == 2 && !std::strcmp(argv[1], "--cop2-native")) return diagnoseMicroCop2();
#ifdef DETOURS_MIPS64_R2_COP2
    if (argc == 2 && !std::strcmp(argv[1], "--cop2-execution")) {
        int results[6];
        if (compressed_cop2_control(0) != 17 || compressed_cop2_control(1) != 23 || !checkMicroCop2Entries(results)) return 1;
        int status = 0;
        for (unsigned index = 0; index < 6; index += 2) {
            const auto pair = microCop2PairStatus(results[index], results[index + 1]);
            if (pair == 1) return 1;
            if (pair == 77) status = 77;
        }
        return status;
    }
    if (!checkMicroCop2Entries()) { std::fputs("microMIPS COP2 transaction failed\n",stderr); return 11; }
#endif
    if (argc == 2 && !std::strcmp(argv[1], "--msa-trampolines")) return checkMicroMsaAttach(true, false) ? 0 : 9;
    if (argc == 2 && !std::strcmp(argv[1], "--msa-mixed")) return checkMicroMsaAttach(true, true) ? 0 : 9;
    if (argc == 2 && !std::strcmp(argv[1], "--msa-native")) return checkMicroMsaAttach(true, true, true) ? 0 : 9;
    if (argc == 2 && !std::strcmp(argv[1], "--dsp-mixed")) return checkMicroDspAttach(true, false) ? 0 : 10;
    if (argc == 2 && !std::strcmp(argv[1], "--dsp-native")) return checkMicroDspAttach(true, true) ? 0 : 10;
#endif
    if (argc != 1) {
        std::fprintf(stderr, "Unsupported test arguments for %s\n", argv[0]);
        return 2;
    }
#ifdef DETOURS_TEST_MICROMIPS
    if (!checkMicroDspAttach(false, false)) { std::fputs("microMIPS DSP attach failed\n", stderr); return 10; }
    if (!checkMicroMsaAttach(false, true)) { std::fputs("microMIPS MSA attach failed\n", stderr); return 9; }
    if (!checkMicroExtensionBranches()) { std::fputs("microMIPS DSP/MSA/COP2 branch copy failed\n", stderr); return 8; }
    if (!checkMicroFcc()) { std::fputs("microMIPS COP1 branch failed\n", stderr); return 7; }
#endif
    if (!checkDirectCompressed()) {
        std::fputs("Direct compressed transaction failed\n", stderr);
        return 6;
    }
    if (!checkCompressedCopy()) {
        std::fputs("Compressed instruction copy failed\n", stderr);
        return 5;
    }
    const struct { Function function; ULONG_PTR resume; int adjustment; } cases[] = {
        {jalx_linux_entry, reinterpret_cast<ULONG_PTR>(jalx_linux_resume), 0},
        {jalx_adjust, reinterpret_cast<ULONG_PTR>(jalx_adjust_resume), -9},
        {jalx_xor, reinterpret_cast<ULONG_PTR>(jalx_xor_resume), 0},
        {jalx_write_ra, reinterpret_cast<ULONG_PTR>(jalx_write_ra_resume), 0},
        {jalx_edge, reinterpret_cast<ULONG_PTR>(jalx_edge_resume), -9}};
    if (reinterpret_cast<ULONG_PTR>(jalx_edge_resume) != 0xf0000004u || reinterpret_cast<ULONG_PTR>(jalx_edge_room) != 0xeffe0000u ||
        munmap(jalx_edge_room, sizeof(jalx_edge_room))) return 1;
    for (const auto &fixture : cases) {
        Function volatile invoke = fixture.function;
        const auto entry = reinterpret_cast<PVOID>(fixture.function);
        const auto good = reinterpret_cast<PVOID>(fixture.resume + fixture.adjustment);
        const auto bad = fixture.function == jalx_write_ra ? reinterpret_cast<PVOID>(fixture.resume - 4) : nullptr;
        original = entry;
        calls = 0;
        unsigned char saved[12];
        std::memcpy(saved, entry, sizeof(saved));
        if (invoke(0, 5, good) != 12 || invoke(0, 5, bad) != -1) return 1;
        if (!transact(true) || original == entry || !std::memcmp(saved, entry, sizeof(saved))) return 2;
        if (fixture.function == jalx_edge && (reinterpret_cast<ULONG_PTR>(original) >> 28) != 0xe) return 2;
        if (invoke(0, 19, good) != 126 || calls != 1 || reinterpret_cast<Function>(original)(0, -10, good) != -3 ||
            reinterpret_cast<Function>(original)(0, 5, bad) != -1) return 3;
        if (!transact(false) || original != entry || std::memcmp(saved, entry, sizeof(saved)) ||
            invoke(0, 35, good) != 42 || calls != 1) return 4;
    }
    if (!checkJalxComparisons()) { std::fputs("JALX comparison check failed\n",stderr); return 14; }
    if (!checkJalxShifts()) { std::fputs("JALX shift check failed\n",stderr); return 18; }
    if (!checkJalxBitfields()) { std::fputs("JALX bitfield check failed\n",stderr); return 19; }
    if (!checkJalxUnary()) { std::fputs("JALX unary check failed\n",stderr); return 20; }
    if (!checkJalxLeadingBits()) { std::fputs("JALX leading-bit count check failed\n",stderr); return 21; }
    if (!checkJalxMultiplyDivide()) { std::fputs("JALX multiply/divide check failed\n",stderr); return 22; }
    if (!checkJalxAccumulator()) { std::fputs("JALX accumulator check failed\n",stderr); return 23; }
    if (!checkJalxHiloMoves()) { std::fputs("JALX HI/LO move check failed\n",stderr); return 24; }
    if (!checkJalxConditionalMoves()) { std::fputs("JALX conditional move check failed\n",stderr); return 16; }
    if (!checkJalxFpMoves()) { std::fputs("JALX FP move check failed\n",stderr); return 17; }
    if (!checkJalxFpArithmetic()) { std::fputs("JALX FP arithmetic check failed\n",stderr); return 28; }
    if (!checkJalxFpSigns()) { std::fputs("JALX FP sign check failed\n",stderr); return 28; }
    if (!checkJalxFpComparisons()) return 28;
    if (!checkJalxPairedArithmetic()) { std::fputs("JALX paired arithmetic check failed\n",stderr); return 29; }
    if (!checkJalxPairedPacking()) { std::fputs("JALX paired packing check failed\n",stderr); return 30; }
    if (!checkJalxFpTransfers()) { std::fputs("JALX FP transfer check failed\n",stderr); return 25; }
    if (!checkJalxFpControl()) { std::fputs("JALX FP control check failed\n",stderr); return 26; }
    if (!checkJalxFpControlWrites()) { std::fputs("JALX FP control write check failed\n",stderr); return 27; }
    if (!checkJalxOverflow()) { std::fputs("JALX overflow check failed\n",stderr); return 15; }
    if (!checkJalxMemory()) { std::fputs("JALX memory/fault check failed\n",stderr); return 11; }
    if (!checkJalxMergePairs()) { std::fputs("JALX merge pair check failed\n",stderr); return 12; }
    if (!checkJalxAtomicPairs()) { std::fputs("JALX atomic pair check failed\n",stderr); return 12; }
    if (!checkJalxNeighborLoads()) { std::fputs("JALX neighboring bytes check failed\n",stderr); return 13; }
    std::puts("PASS: Linux n64 JALX baseline, replacement, original trampoline and detach");
    return 0;
}

extern "C" int compressed_direct(int, const void *);
extern "C" int compressed_extended(int, const void *), compressed_crossing(int, const void *), compressed_bad_extended();
extern "C" int compressed_cut_extended();
extern "C" long invoke_with_v0(PVOID), return_v0();
static PVOID directOriginal = reinterpret_cast<PVOID>(compressed_direct);

static int directReplacement(int value, const void *entry)
{
    return reinterpret_cast<decltype(&compressed_direct)>(directOriginal)(value, entry) + 100;
}

static bool checkDirectLayout(decltype(&compressed_direct) function, int increment, unsigned overwrite)
{
    const auto entry = reinterpret_cast<PVOID>(function);
    directOriginal = entry;
    const auto code = reinterpret_cast<const void *>(reinterpret_cast<ULONG_PTR>(entry) & ~ULONG_PTR{1});
    unsigned char saved[22];
    std::memcpy(saved, code, sizeof(saved));
    for (unsigned offset = 0; offset < overwrite;) {
#ifdef DETOURS_TEST_MICROMIPS
        const unsigned bytes = saved[offset + 1] < 4 ? 4 : 2;
#else
        const unsigned bytes = (saved[offset + 1] >> 3) == 30 ? 4 : 2;
#endif
        uint16_t copy[3] = {0xcccc, 0xcccc, 0xcccc};
        PVOID target = entry;
        LONG extra = -1;
        const auto source = static_cast<PBYTE>(entry) + offset;
        if (DetourCopyInstruction(copy, nullptr, source, &target, &extra) != source + bytes || target || extra ||
            std::memcmp(copy, saved + offset, bytes) || copy[bytes / 2] != 0xcccc) return false;
        offset += bytes;
    }
    decltype(&compressed_direct) volatile invoke = function;
    const auto hook = reinterpret_cast<PVOID>(directReplacement);
    PVOID resolved = nullptr;
    if (invoke(5, entry) != 5 + increment || invoke(5, nullptr) != 0 || DetourTransactionBegin() ||
        DetourUpdateThread(GetCurrentThread()) || DetourAttachEx(&directOriginal, hook, nullptr, &resolved, nullptr) ||
        resolved != entry || DetourTransactionAbort() || directOriginal != entry || std::memcmp(saved, code, sizeof(saved))) return false;
    if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) ||
        DetourAttach(&directOriginal, hook) || DetourTransactionCommit()) return false;
    const auto patched = static_cast<const unsigned char *>(code);
    const bool installed = directOriginal != entry && std::memcmp(saved, code, overwrite) &&
        !std::memcmp(saved + overwrite, patched + overwrite, sizeof(saved) - overwrite) &&
        (overwrite != 12 || (patched[10] == 0 && patched[11] == 0x65)) && invoke(8, entry) == 108 + increment &&
        reinterpret_cast<decltype(&compressed_direct)>(directOriginal)(-9, entry) == -9 + increment;
    if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&directOriginal, hook) ||
        DetourTransactionCommit() || directOriginal != entry || std::memcmp(saved, code, sizeof(saved)) ||
        invoke(17, entry) != 17 + increment || !installed) return false;
    const auto registerHook = reinterpret_cast<PVOID>(return_v0);
    if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourAttach(&directOriginal, registerHook) ||
        DetourTransactionCommit() || invoke_with_v0(entry) != 0x1234567887654321L) return false;
    return !DetourTransactionBegin() && !DetourUpdateThread(GetCurrentThread()) && !DetourDetach(&directOriginal, registerHook) &&
        !DetourTransactionCommit() && directOriginal == entry && !std::memcmp(saved, code, sizeof(saved));
}

extern "C" int compressed_always(int, const void *), compressed_eq(int, const void *), compressed_ne(int, const void *),
    compressed_teq(int, const void *), compressed_tne(int, const void *), compressed_loop(int, const void *),
    compressed_far(int, const void *), compressed_mid(), compressed_outside();
extern "C" int compressed_eq32(int, const void *), compressed_ne32(int, const void *), compressed_enter_slot(int, const void *),
    compressed_bad_slot(), compressed_slot_target(), compressed_cut_slot();
extern "C" int compressed_16_jal(int,const void *), compressed_16_jal_local(int,const void *), compressed_16_jal_edge(int,const void *), compressed_16_jalx(int,const void *);
extern "C" int compressed_tail_loop16(int,const void *), compressed_tail_loop16_ext(int,const void *), compressed_tail_loop16_mid();
extern "C" int compressed_dual_jal(int,const void *), compressed_dual_jalx(int,const void *);
extern "C" int compressed_dual_own_slot(int,const void *);
extern "C" int compressed_dual_addiu(int,const void *), compressed_dual_daddiu(int,const void *);
extern "C" int compressed_far_forward(int,const void *), compressed_far_backward(int,const void *), compressed_far_exchange(int,const void *),
    compressed_far_conditional(int,const void *), compressed_far_ra_from_t9(int,const void *), compressed_far_lost_link();

extern "C" int compressed_leaf(int,const void *), compressed_leaf_c(int,const void *), compressed_leaf_long(int,const void *),
    compressed_leaf_hb(int,const void *), compressed_leaf_short(int,const void *), compressed_leaf_short_hb(int,const void *), compressed_leaf_stack();
extern "C" int compressed_invoke_leaf(PVOID), compressed_leaf_bad_width(), compressed_leaf_changed_ra(), compressed_leaf_missing_slot(), compressed_leaf_live_tail();
extern "C" int compressed_stack_max(), compressed_stack_min(), compressed_stack_positive(), compressed_stack_negative(), compressed_stack_small(), compressed_stack_release();
extern "C" int compressed_stack_word_min(), compressed_stack_word_max(), compressed_stack_byte_min(), compressed_stack_byte_max(), compressed_stack_bad_t9();
extern "C" int compressed_leaf_saved(int,const void *), compressed_leaf_saved_pc(int,const void *), compressed_leaf_saved_wide_reg(int,const void *),
    compressed_leaf_lost(), compressed_leaf_lost_pc(), compressed_leaf_skipped_copy();

extern "C" int compressed_window_branch(int,const void *), compressed_window_cross(int,const void *);
extern "C" int compressed_leaf_join(int,const void *), compressed_leaf_join_lost();
extern "C" int compressed_leaf_enter_slot(int,const void *), compressed_leaf_falloff();
extern "C" int compressed_leaf_two_returns(int,const void *), compressed_leaf_resume(int,const void *), compressed_leaf_bad_second();
extern "C" int compressed_reenter(int,const void *), compressed_reenter_compact(int,const void *);
extern "C" int compressed_linked_reenter(int,const void *), compressed_linked_reenter_hb(), compressed_linked_reenter_t9();
extern "C" int compressed_linked_reenter_lost_ra();
extern "C" int compressed_reenter_lost_ra(), compressed_reenter_hb(), compressed_addiur2_one(int,const void *), compressed_addiur2_scaled(int,const void *);
extern "C" int compressed_window_join(int,const void *), compressed_leaf_loop(int,const void *), compressed_leaf_loop_lost();
extern "C" int compressed_window_edge(int,const void *);
extern "C" int compressed_window_saved(int,const void *), compressed_window_clobber(), compressed_window_skip();

#ifndef DETOURS_TEST_MICROMIPS
extern "C" int compressed_16_callee(int), compressed_standard_callee(int), compressed_16_truncated_call();
#endif

static bool checkCompressedCallQuery()
{
    const struct { decltype(&compressed_direct) entry; unsigned offset; PVOID target; } fixtures[] = {
#ifdef DETOURS_TEST_MICROMIPS
        {compressed_jal, 10, reinterpret_cast<PBYTE>(compressed_jal) + 40},
        {compressed_jals, 10, reinterpret_cast<PVOID>(compressed_jump_callee)},
        {compressed_jalx, 10, reinterpret_cast<PVOID>(compressed_standard_callee)},
        {compressed_bal, 10, reinterpret_cast<PBYTE>(compressed_bal) + 40},
        {compressed_bltzal, 10, reinterpret_cast<PBYTE>(compressed_bltzal) + 40},
        {compressed_bgezal, 10, reinterpret_cast<PBYTE>(compressed_bgezal) + 40},
        {compressed_bals, 10, reinterpret_cast<PVOID>(compressed_jump_callee)},
        {compressed_bltzals, 10, reinterpret_cast<PVOID>(compressed_jump_callee)},
        {compressed_bgezals, 10, reinterpret_cast<PVOID>(compressed_jump_callee)},
        {compressed_far_conditional, 10, reinterpret_cast<PVOID>(compressed_jump_callee)}};
#else
        {compressed_16_jal, 4, reinterpret_cast<PVOID>(compressed_16_callee)},
        {compressed_16_jalx, 8, reinterpret_cast<PVOID>(compressed_standard_callee)},
        {compressed_16_jal_edge, 6, reinterpret_cast<PVOID>(UINT64_C(0x80000015))}};
#endif
    for (const auto &fixture : fixtures) {
        const auto source = reinterpret_cast<PBYTE>(fixture.entry) + fixture.offset;
        uint16_t saved[2], sentinel[2] = {0xdead, 0xbeef};
        std::memcpy(saved, source - 1, sizeof(saved));
        PVOID target = nullptr;
        LONG extra = -1;
        for (PVOID destination : {PVOID{}, static_cast<PVOID>(source), static_cast<PVOID>(source - 1)}) {
            if (DetourCopyInstruction(destination, nullptr, source, &target, &extra) != source + 4 ||
                target != fixture.target || extra || std::memcmp(saved, source - 1, sizeof(saved))) return false;
        }
        if (DetourCopyInstruction(sentinel, nullptr, source, &target, &extra) || GetLastError() != ERROR_INVALID_BLOCK ||
            target || extra || sentinel[0] != 0xdead || sentinel[1] != 0xbeef) return false;
    }
#ifdef DETOURS_TEST_MICROMIPS
    const auto truncated = compressed_truncated;
#else
    const auto truncated = compressed_16_truncated_call;
#endif
    PVOID target = DETOUR_INSTRUCTION_TARGET_DYNAMIC;
    LONG extra = -1;
    return !DetourCopyInstruction(nullptr, nullptr, reinterpret_cast<PVOID>(truncated), &target, &extra) &&
        GetLastError() == ERROR_INVALID_BLOCK && !target && !extra;
}

static bool checkDirectBranches()
{
    const struct { decltype(&compressed_direct) entry; int zero, three; unsigned bytes; int negative = 0; bool link = false; } fixtures[] = {
#ifdef DETOURS_TEST_MICROMIPS
        {compressed_leaf,9,9,16}, {compressed_leaf_c,6,6,16}, {compressed_leaf_long,9,9,16}, {compressed_leaf_hb,9,9,16},
        {compressed_window_branch,7,10,16},
        {compressed_window_edge,7,10,16},
        {compressed_window_saved,7,10,16},
        {compressed_leaf_join,9,9,16},
        {compressed_leaf_enter_slot,7,10,16},
        {compressed_leaf_two_returns,11,7,16}, {compressed_leaf_resume,13,7,16},
        {compressed_reenter,9,9,16}, {compressed_reenter_compact,9,9,16},
        {compressed_addiur2_one,1,4,16}, {compressed_addiur2_scaled,24,27,16},
        {compressed_linked_reenter,9,9,16,0,true},
        {compressed_leaf_loop,9,9,16}, {compressed_window_join,7,10,18},
        {compressed_leaf_short,9,9,16}, {compressed_leaf_short_hb,9,9,16},
        {compressed_leaf_saved,9,9,16}, {compressed_leaf_saved_pc,5,5,16}, {compressed_leaf_saved_wide_reg,9,9,16},
        {compressed_always, 4, 7, 16}, {compressed_jump, 4, 7, 22}, {compressed_jal, 9, 12, 18, 6, true}, {compressed_jals, 9, 12, 16, 6, true},
        {compressed_bal, 9, 12, 18, 6, true}, {compressed_bals, 9, 12, 16, 6, true},
        {compressed_jalx, 9, 12, 18, 6, true},
        {compressed_far_backward,9,12,16,6,true}, {compressed_far_exchange,9,12,18,6,true},
        {compressed_far_conditional,11,11,16,6,true},
        {compressed_far_ra_from_t9,42,42,16},
        {compressed_bltzal, 11, 11, 18, 6, true}, {compressed_bltzals, 11, 11, 16, 6, true},
        {compressed_bgezal, 9, 12, 18, 11, true}, {compressed_bgezals, 9, 12, 16, 11, true},
        {compressed_eq, 4, 12, 16}, {compressed_ne, 9, 7, 20},
        {compressed_eq32, 9, 7, 22}, {compressed_ne32, 6, 11, 16}, {compressed_enter_slot, 15, 12, 16},
        {compressed_bc, 7, 10, 16, 4}, {compressed_eqzc, 7, 12, 16, 6}, {compressed_nezc, 9, 10, 18, 4},
        {compressed_ltz, 9, 12, 22, 1}, {compressed_gez, 4, 7, 22, 6},
        {compressed_lez, 4, 12, 22, 1}, {compressed_gtz, 9, 7, 22, 6}, {compressed_compact_loop, 7, 10, 18}};
#else
        {compressed_leaf,9,9,10}, {compressed_leaf_c,6,6,10},
        {compressed_window_branch,7,10,10},
        {compressed_window_edge,7,10,10},
        {compressed_window_saved,7,10,10},
        {compressed_leaf_join,9,9,10},
        {compressed_leaf_enter_slot,37,81,10},
        {compressed_leaf_two_returns,11,7,10}, {compressed_leaf_resume,13,7,10},
        {compressed_reenter,9,9,10}, {compressed_reenter_compact,9,9,10},
        {compressed_window_join,7,10,12},
        {compressed_dual_jal,37,81,10}, {compressed_dual_jalx,37,81,10},
        {compressed_dual_own_slot,81,81,10},
        {compressed_dual_addiu,23,27,10}, {compressed_dual_daddiu,23,27,10},
        {compressed_leaf_saved,9,9,10}, {compressed_leaf_saved_pc,5,5,10}, {compressed_leaf_saved_wide_reg,9,9,10},
        {compressed_always, 9, 9, 10}, {compressed_eq, 9, 14, 10}, {compressed_ne, 14, 9, 10}, {compressed_teq, 9, 14, 10},
        {compressed_tne, 14, 9, 10}, {compressed_loop, 7, 10, 10}, {compressed_far, 7, 10, 10},
        {compressed_16_jal, 9, 12, 10, 6, true}, {compressed_16_jal_local, 9, 12, 12, 6, true},
        {compressed_tail_loop16, 14, 20, 10}, {compressed_tail_loop16_ext, 14, 20, 10},
        {compressed_far_forward,9,12,10,6,true}, {compressed_far_backward,9,12,10,6,true}, {compressed_far_exchange,9,12,10,6,true},
        {compressed_16_jal_edge, 9, 12, 12, 6, true}, {compressed_16_jalx, 9, 12, 14, 6, true}};
    if (reinterpret_cast<ULONG_PTR>(compressed_16_jal_edge) != UINT64_C(0x7ffffff7)) return false;
#endif
    if (!checkCompressedCallQuery()) return false;
    for (const auto &fixture : fixtures) {
        decltype(&compressed_direct) volatile invoke = fixture.entry;
        const auto entry = reinterpret_cast<PVOID>(fixture.entry);
        const auto code = static_cast<PBYTE>(entry) - 1;
        unsigned char saved[24];
        std::memcpy(saved, code, fixture.bytes + 2);
        const auto arg = static_cast<PBYTE>(entry) + (fixture.link ? fixture.bytes : 0);
        const bool reserved = reinterpret_cast<ULONG_PTR>(entry) >> 28 == 7;
        const auto oldBound = reserved ? DetourSetSystemRegionLowerBound(reinterpret_cast<PVOID>(0x75a00000)) : nullptr;
        directOriginal = entry;
        const auto hook = reinterpret_cast<PVOID>(directReplacement);
        const int zero = invoke(0, arg), three = invoke(3, arg), negative = fixture.negative ? invoke(-3, arg) : 0;
        const bool baseline = zero == fixture.zero && three == fixture.three && negative == fixture.negative;
        const bool leaf = fixture.entry == compressed_leaf || fixture.entry == compressed_leaf_c || fixture.entry == compressed_leaf_join ||
            fixture.entry == compressed_leaf_saved || fixture.entry == compressed_leaf_saved_pc || fixture.entry == compressed_leaf_saved_wide_reg;
        decltype(&compressed_invoke_leaf) volatile compressedCaller = compressed_invoke_leaf;
        if (leaf && compressedCaller(entry) != fixture.zero) return false;
        LONG status = baseline ? DetourTransactionBegin() : ERROR_INVALID_DATA;
        if (!status) status = DetourUpdateThread(GetCurrentThread());
        if (!status) status = DetourAttach(&directOriginal, hook);
        if (!status) status = DetourTransactionCommit();
        if (reserved) DetourSetSystemRegionLowerBound(oldBound);
        if (!baseline || status) {
            std::fprintf(stderr, "Compressed branch baseline/attach failed at %p (%d/%d/%d, status %d)\n", entry, zero, three, negative, int(status));
            return false;
        }
        const bool installed = invoke(0, arg) == 100 + fixture.zero && invoke(3, arg) == 100 + fixture.three &&
            (!leaf || compressedCaller(directOriginal) == fixture.zero) &&
            (!fixture.negative || invoke(-3, arg) == 100 + fixture.negative) &&
            reinterpret_cast<decltype(&compressed_direct)>(directOriginal)(0, arg) == fixture.zero &&
            !std::memcmp(saved + fixture.bytes, code + fixture.bytes, 2);
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&directOriginal, hook) ||
            DetourTransactionCommit() || !installed || directOriginal != entry || std::memcmp(saved, code, fixture.bytes + 2) ||
            invoke(3, arg) != fixture.three) {
            std::fprintf(stderr, "Compressed branch trampoline/detach failed at %p\n", entry);
            return false;
        }
    }
    return true;
}

extern "C" int invoke_linked_register(PVOID, PVOID, PVOID), replace_linked_register(), compressed_linked_reg(), compressed_linked_reg_short();
extern "C" int compressed_invoke_linked_register(PVOID, PVOID, PVOID);
extern "C" int compressed_linked_reg_unknown(), compressed_linked_reg_early(), compressed_linked_reg_end();
extern "C" int compressed_linked_wide(), compressed_linked_wide_hb(), compressed_linked_short(), compressed_linked_short_hb();
extern "C" int compressed_linked_reenter16();
extern "C" int compressed_linked_same(), compressed_linked_unknown32(), compressed_linked_bad_short(), compressed_linked_bad_wide();

static bool checkLinkedRegisters()
{
    const struct { int (*function)(); unsigned transferBytes; bool observeLink; unsigned link, target; bool barrier; unsigned backedge = 0; } fixtures[] = {
#ifdef DETOURS_TEST_MICROMIPS
        {compressed_linked_reg,6,true,31,6,false}, {compressed_linked_reg_short,4,true,31,6,false},
        {compressed_linked_wide,8,true,31,6,false}, {compressed_linked_wide_hb,8,true,3,6,true},
        {compressed_linked_short,6,false,10,6,false}, {compressed_linked_short_hb,6,false,25,31,true},
        {compressed_linked_reenter16,4,true,31,6,false,8}};
    constexpr unsigned bytes = 16;
#else
        {compressed_linked_reg,4,true,31,6,false}, {compressed_linked_reg_short,2,false,31,6,false},
        {compressed_linked_reenter16,4,true,31,6,false,6}};
    constexpr unsigned bytes = 10;
#endif
    for (const auto &fixture : fixtures) {
        auto entry = reinterpret_cast<PBYTE>(fixture.function);
        const auto resume = entry + bytes;
        PVOID observedSlot = fixture.observeLink ? resume : nullptr;
        PVOID trampoline = entry;
        const auto hook = reinterpret_cast<PVOID>(replace_linked_register);
        unsigned char saved[bytes + 2];
        std::memcpy(saved, entry - 1, sizeof(saved));
        const auto instruction = resume - fixture.transferBytes;
        const unsigned instructionBytes = fixture.function == compressed_linked_reg || fixture.function == compressed_linked_reg_short ||
            fixture.function == compressed_linked_reenter16 ? 2 : 4;
        PVOID target = nullptr;
        LONG extra = -1;
        for (PVOID destination : {PVOID{}, static_cast<PVOID>(instruction), static_cast<PVOID>(instruction - 1)}) {
            if (DetourCopyInstruction(destination, nullptr, instruction, &target, &extra) != instruction + instructionBytes ||
                target != DETOUR_INSTRUCTION_TARGET_DYNAMIC || extra || std::memcmp(saved, entry - 1, sizeof(saved))) return false;
        }
        uint32_t untouched = 0xdeadbeef;
        if (DetourCopyInstruction(&untouched, nullptr, instruction, &target, &extra) || GetLastError() != ERROR_INVALID_BLOCK ||
            target || extra || untouched != 0xdeadbeef) return false;
        const auto matches = [&](PVOID site, int expected) {
            return invoke_linked_register(site, resume, observedSlot) == expected &&
                   compressed_invoke_linked_register(site, resume, observedSlot) == expected;
        };
        if (!matches(entry, 17) || DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) ||
            DetourAttach(&trampoline, hook) || DetourTransactionCommit()) return false;
        const uint32_t transfer[] = {0x67200000u | (fixture.link << 16) | bytes,
                                     fixture.backedge ? 0x10000000u | uint16_t(-fixture.backedge) :
                                     (fixture.target << 21) | (fixture.barrier ? 0x408u : 8u)};
        const unsigned leadingHalfwords = fixture.backedge ? fixture.backedge - 2 : (bytes - fixture.transferBytes) / 2;
        bool encoded = false;
        for (unsigned prefix = 0; prefix <= 6; ++prefix) {
            const auto relocated = static_cast<PBYTE>(trampoline) + (prefix + leadingHalfwords) * sizeof(uint32_t);
            if (!std::memcmp(relocated, transfer, sizeof(transfer))) { encoded = true; break; }
        }
        const bool valid = encoded && matches(trampoline, 17) && matches(entry, 42) &&
            !std::memcmp(saved + bytes, resume - 1, 2);
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&trampoline, hook) || DetourTransactionCommit() ||
            !valid || trampoline != entry || std::memcmp(saved, entry - 1, sizeof(saved)) || !matches(entry, 17)) return false;
    }
    return true;
}

#ifdef DETOURS_TEST_MICROMIPS
extern "C" ULONG_PTR compressed_pic_frame(PVOID), finish_micro_pic_frame();
extern "C" long compressed_tiny2(), compressed_tiny10(), compressed_tiny12(), compressed_tiny14(), invert_v0();
extern "C" long compressed_callback_bad_target(), compressed_callback_bad_slot();
extern "C" long compressed_tail_pcrel(), compressed_tail_self(), compressed_tail_entry_load();
extern "C" long compressed_tail_no_slot(), compressed_tail_compact_extra();
extern "C" long compressed_tiny_below(), compressed_tiny_above();
extern "C" unsigned char micro_lower_room[65536], micro_upper_room[65536];

extern "C" int compressed_split_leaf(int *, int), compressed_split_patch(int *, int);
using SplitLeaf = decltype(&compressed_split_leaf);
static PVOID splitOriginal;

static int splitReplacement(int *words, int value) { return reinterpret_cast<SplitLeaf>(splitOriginal)(words, value) + 100; }

static bool checkSplitMicroEntry()
{
    const auto entry = reinterpret_cast<PBYTE>(compressed_split_leaf);
    const auto code = entry - 1;
    const auto page = code + 8;
    const auto pageSize = static_cast<size_t>(getpagesize());
    const auto splitPatch = reinterpret_cast<PBYTE>(compressed_split_patch);
    const auto patchPage = splitPatch + 1;
    if (reinterpret_cast<ULONG_PTR>(page) % pageSize || reinterpret_cast<ULONG_PTR>(patchPage) % pageSize) return false;
    const auto hook = reinterpret_cast<PVOID>(splitReplacement);
    const auto reject = [&](PBYTE site) {
        unsigned char before[12];
        std::memcpy(before, site - 1, sizeof(before));
        PVOID original = site, *failed = nullptr;
        return !DetourTransactionBegin() && !DetourUpdateThread(GetCurrentThread()) && DetourAttach(&original, hook) == ERROR_INVALID_BLOCK &&
            DetourTransactionCommitEx(&failed) == ERROR_INVALID_BLOCK && failed == &original && original == site && !std::memcmp(before, site - 1, sizeof(before));
    };
    if (mprotect(patchPage, pageSize, PROT_READ | PROT_WRITE | PROT_EXEC) || !reject(splitPatch) ||
        mprotect(patchPage, pageSize, PROT_READ | PROT_EXEC)) return false;
    const auto matches = [](SplitLeaf call, int increment) {
        int words[] = {55, -37, 1, 2, 3, 88};
        const int expected[] = {55, -17, -17, -17, -17, 88};
        return call(words + 1, -17) == -37 + increment && !std::memcmp(words, expected, sizeof(words));
    };
    SplitLeaf volatile invoke = compressed_split_leaf;
    unsigned char saved[14];
    std::memcpy(saved, code, sizeof(saved));
    splitOriginal = entry;
    if (!matches(invoke, 0) || mprotect(page, pageSize, PROT_READ) || !reject(entry) ||
        mprotect(page, pageSize, PROT_READ | PROT_WRITE | PROT_EXEC)) return false;
    const auto split = [&]() {
        MEMORY_BASIC_INFORMATION first{}, second{};
        return VirtualQuery(code, &first, sizeof(first)) && VirtualQuery(page, &second, sizeof(second)) &&
            first.BaseAddress != second.BaseAddress && first.Protect == PAGE_EXECUTE_READ && second.Protect == PAGE_EXECUTE_READWRITE;
    };
    if (!split() || DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread())) return false;
    const auto attach = DetourAttach(&splitOriginal, hook);
    const auto commit = DetourTransactionCommit();
    if (attach || commit) {
        std::fprintf(stderr, "Split microMIPS entry %p: attach=%ld commit=%ld\n", entry, long(attach), long(commit));
        return false;
    }
    PVOID relay = nullptr;
    LONG extra = -1;
    const bool installed = split() && DetourCopyInstruction(nullptr, nullptr, entry, &relay, &extra) == entry + 4 &&
        (reinterpret_cast<ULONG_PTR>(relay) & 1) && !extra && !std::memcmp(saved + 4, code + 4, sizeof(saved) - 4) &&
        matches(invoke, 100) && matches(reinterpret_cast<SplitLeaf>(splitOriginal), 0);
    return !DetourTransactionBegin() && !DetourUpdateThread(GetCurrentThread()) && !DetourDetach(&splitOriginal, hook) &&
        !DetourTransactionCommit() && installed && split() && splitOriginal == entry && !std::memcmp(saved, code, sizeof(saved)) &&
        !mprotect(page, pageSize, PROT_READ | PROT_EXEC) && matches(invoke, 0);
}

static bool checkTinyMicroEntries()
{
    if (reinterpret_cast<ULONG_PTR>(micro_lower_room) != 0x4ffe0000 || reinterpret_cast<ULONG_PTR>(micro_upper_room) != 0x60020000 ||
        munmap(micro_lower_room, sizeof(micro_lower_room)) || munmap(micro_upper_room, sizeof(micro_upper_room))) return false;
    if (!checkSplitMicroEntry()) return false;
    const struct { decltype(&compressed_tiny12) function; unsigned bytes; ULONG_PTR entry, region; } fixtures[] = {
        {compressed_tiny10,4,0x4fff1001,0x40000000}, {compressed_tiny12,12,0,0}, {compressed_tiny14,14,0,0},
        {compressed_tiny_below,12,0x4ffffff7,0x40000000}, {compressed_tiny_above,14,0x5ffffff9,0x60000000}};
    for (const auto &fixture : fixtures) {
        const auto entry = reinterpret_cast<PBYTE>(fixture.function);
        if (fixture.entry && reinterpret_cast<ULONG_PTR>(entry) != fixture.entry) return false;
        unsigned char saved[16];
        std::memcpy(saved, entry - 1, sizeof(saved));
        const auto hook = reinterpret_cast<PVOID>(invert_v0);
        PVOID original = entry;
        constexpr long value = 0x1234567887654321L;
        if (fixture.region) {
            const auto low = DetourSetSystemRegionLowerBound(reinterpret_cast<PVOID>(fixture.bytes == 4 ? fixture.entry - 0x10001 : fixture.region));
            const auto high = DetourSetSystemRegionUpperBound(reinterpret_cast<PVOID>(fixture.bytes == 4 ? fixture.entry + 0x10003 : fixture.region + 0xfffffff));
            PVOID *failed = nullptr;
            const bool rejected = !DetourTransactionBegin() && !DetourUpdateThread(GetCurrentThread()) &&
                DetourAttach(&original, hook) == ERROR_NOT_ENOUGH_MEMORY && DetourTransactionCommitEx(&failed) == ERROR_NOT_ENOUGH_MEMORY &&
                failed == &original && original == entry && !std::memcmp(saved, entry - 1, sizeof(saved));
            DetourSetSystemRegionUpperBound(high);
            DetourSetSystemRegionLowerBound(low);
            if (!rejected) {
                std::fprintf(stderr, "Short patch region exclusion: entry=%p error=%u\n", entry, GetLastError());
                return false;
            }
        }
        if (invoke_with_v0(entry) != value || DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) ||
            DetourAttach(&original, hook) || DetourTransactionCommit()) {
            std::fprintf(stderr, "Short patch attach: entry=%p error=%u\n", entry, GetLastError());
            return false;
        }
        PVOID relay = nullptr;
        LONG extra = -1;
        const bool transfer = fixture.bytes == 4 ? DetourCopyInstruction(nullptr, nullptr, entry, &relay, &extra) == entry + 4 && !extra &&
            (reinterpret_cast<ULONG_PTR>(relay) & 1) && reinterpret_cast<ULONG_PTR>(relay) - fixture.entry - 4 + 65536 < 131072 :
            !fixture.region || (reinterpret_cast<ULONG_PTR>(original) & ~ULONG_PTR{0xfffffff}) == fixture.region;
        const bool installed = transfer &&
            invoke_with_v0(entry) == ~value && invoke_with_v0(original) == value &&
            !std::memcmp(saved + fixture.bytes, entry - 1 + fixture.bytes, sizeof(saved) - fixture.bytes);
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&original, hook) || DetourTransactionCommit() ||
            !installed || original != entry || std::memcmp(saved, entry - 1, sizeof(saved)) || invoke_with_v0(entry) != value) return false;
    }
    return true;
}

static bool checkMicroPicFrame()
{
    const auto entry = reinterpret_cast<PBYTE>(compressed_pic_frame);
    PVOID original = entry;
    const auto hook = reinterpret_cast<PVOID>(return_v0);
    unsigned char saved[16];
    std::memcpy(saved, entry - 1, sizeof(saved));
    for (unsigned offset = 0; offset < sizeof(saved); offset += 4) {
        uint16_t copy[3] = {0, 0, 0xbeef};
        PVOID target = entry;
        LONG extra = -1;
        if (DetourCopyInstruction(copy, nullptr, entry + offset, &target, &extra) != entry + offset + 4 ||
            target || extra || copy[2] != 0xbeef || std::memcmp(copy, saved + offset, 4)) return false;
    }
    if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourAttach(&original, hook) || DetourTransactionCommit()) return false;
    const auto result = reinterpret_cast<decltype(&compressed_pic_frame)>(original)(reinterpret_cast<PVOID>(finish_micro_pic_frame));
    return !DetourTransactionBegin() && !DetourUpdateThread(GetCurrentThread()) && !DetourDetach(&original, hook) && !DetourTransactionCommit() &&
        result == reinterpret_cast<ULONG_PTR>(entry) + UINT64_C(0xffffffff80010000) && original == entry && !std::memcmp(saved, entry - 1, sizeof(saved));
}
#endif

#ifndef DETOURS_TEST_MICROMIPS
extern "C" long compressed_16_caller(long), compressed_16_caller_twice(long), compressed_16_large_frame(long);
extern "C" long compressed_16_stack_short(long), compressed_16_stack_extended(long);
using FrameEntry = decltype(&compressed_16_caller);
extern "C" long compressed_16_frame_sink(long);
extern "C" unsigned char mips16_callback_room[65536];
extern "C" long compressed_16_callback_once(FrameEntry, long), compressed_16_callback_twice(FrameEntry, long);
using CallbackEntry = decltype(&compressed_16_callback_twice);
static PVOID callbackOriginal;

static long standardSink(long value) { return value - 3; }

static long callbackReplacement(FrameEntry target, long value)
{
    return reinterpret_cast<CallbackEntry>(callbackOriginal)(target, value) + 100;
}

static bool checkMips16Callbacks()
{
    if (reinterpret_cast<ULONG_PTR>(mips16_callback_room) != 0x98030000 || munmap(mips16_callback_room, sizeof(mips16_callback_room))) return false;
    for (const bool twice : {false, true}) {
        CallbackEntry volatile invoke = twice ? compressed_16_callback_twice : compressed_16_callback_once;
        const auto entry = reinterpret_cast<PBYTE>(invoke);
        unsigned char saved[32];
        const size_t size = twice ? 32 : 18;
        std::memcpy(saved, entry - 1, size);
        const auto check = [&](CallbackEntry call, long increment) {
            for (const long input : {-21L, 0x100000002L}) {
                if (call(compressed_16_frame_sink, input) != (twice ? 2 * input + 14 : input + 14) + increment ||
                    call(standardSink, input) != (twice ? 2 * input - 6 : input + 4) + increment) return false;
            }
            return true;
        };
        callbackOriginal = entry;
        const auto hook = reinterpret_cast<PVOID>(callbackReplacement);
        if (!check(invoke, 0) || DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread())) return false;
        if (!twice) {
            const auto low = DetourSetSystemRegionLowerBound(reinterpret_cast<PVOID>(0x98000000));
            const auto high = DetourSetSystemRegionUpperBound(reinterpret_cast<PVOID>(0x98040000));
            PVOID *failed = nullptr;
            const auto status = DetourAttach(&callbackOriginal, hook);
            const auto commit = DetourTransactionCommitEx(&failed);
            DetourSetSystemRegionUpperBound(high);
            DetourSetSystemRegionLowerBound(low);
            if (status != ERROR_NOT_ENOUGH_MEMORY || commit != status || failed != &callbackOriginal || callbackOriginal != entry ||
                std::memcmp(saved, entry - 1, size) || !check(invoke, 0) || DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread())) {
                std::fprintf(stderr, "MIPS16 callback reserved relay: attach=%ld commit=%ld at %p\n", long(status), long(commit), entry);
                return false;
            }
        }
        const auto attached = DetourAttach(&callbackOriginal, hook);
        if (attached || DetourTransactionCommit()) {
            std::fprintf(stderr, "MIPS16 callback attach=%ld at %p\n", long(attached), entry);
            return false;
        }
        const unsigned bytes = twice ? 10 : 4;
        PVOID relay = nullptr;
        LONG extra = -1;
        const bool nearPatch = twice || (DetourCopyInstruction(nullptr, nullptr, entry, &relay, &extra) == entry + 4 && !extra &&
            (reinterpret_cast<ULONG_PTR>(relay) & 1) && reinterpret_cast<ULONG_PTR>(relay) - reinterpret_cast<ULONG_PTR>(mips16_callback_room) < sizeof(mips16_callback_room));
        const bool installed = nearPatch && check(invoke, 100) && check(reinterpret_cast<CallbackEntry>(callbackOriginal), 0) &&
            !std::memcmp(saved + bytes, entry - 1 + bytes, size - bytes);
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&callbackOriginal, hook) ||
            DetourTransactionCommit() || !installed) return false;
        if (callbackOriginal != entry || std::memcmp(saved, entry - 1, size) || !check(invoke, 0)) return false;
    }
    return true;
}

static PVOID frameOriginal;

static long frameReplacement(long value)
{
    return reinterpret_cast<FrameEntry>(frameOriginal)(value) + 100;
}

extern "C" long compressed_16_literal(long), compressed_16_add_literal(long), compressed_16_word_literal(long), compressed_16_bad_literal(long);
extern "C" long compressed_16_scale_literal(long), compressed_16_shift8_literal(long);
extern "C" long compressed_16_shift17(long), compressed_16_shift40(long);
extern "C" long compressed_16_shift_reserved(long);
extern "C" long compressed_16_slti_bad(long), compressed_16_sltiu_bad(long);
extern "C" long compressed_16_complement(long), compressed_16_shift_bad_target(long);
extern "C" long compressed_16_native_ten(long), compressed_16_native_full(long), compressed_16_native_overflow(long), compressed_16_native_reads_entry(long);
extern "C" long compressed_16_native_extended_branch(long), compressed_16_native_branch_midword(long), compressed_16_native_branch_slot(long), compressed_16_native_branch_end(long);
extern "C" long compressed_16_native_dead_return(long), compressed_16_native_falloff(long), compressed_16_native_missing_slot(long);

static bool checkMips16NativeLeaves()
{
    for (auto function : {compressed_16_shift40, compressed_16_complement, compressed_16_native_ten, compressed_16_native_full, compressed_16_native_extended_branch}) {
        FrameEntry volatile invoke = function;
        const auto entry = reinterpret_cast<PBYTE>(invoke);
        const unsigned patch = function == compressed_16_shift40 || function == compressed_16_complement ? 4 : 10;
        const unsigned bytes = function == compressed_16_native_full ? 146 : patch + 4;
        unsigned char saved[146];
        std::memcpy(saved, entry - 1, bytes);
        const long inputs[] = {1, 0, 0x100000002L};
        long baseline[3];
        for (unsigned index = 0; index < 3; ++index) {
            baseline[index] = invoke(inputs[index]);
            if ((function == compressed_16_complement || function == compressed_16_native_full) && baseline[index] != ~inputs[index]) return false;
            if (function == compressed_16_native_ten && baseline[index] != inputs[index]) return false;
            if (function == compressed_16_native_extended_branch && baseline[index] != (inputs[index] ? ~(inputs[index] << 17) : 0)) return false;
        }
        if (function == compressed_16_shift40 && baseline[0] != 256 && baseline[0] != (1L << 40)) return false;
        const auto check = [&](FrameEntry call, long add) {
            for (unsigned index = 0; index < 3; ++index) if (call(inputs[index]) != baseline[index] + add) return false;
            return true;
        };
        frameOriginal = entry;
        const auto hook = reinterpret_cast<PVOID>(frameReplacement);
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourAttach(&frameOriginal, hook) || DetourTransactionCommit()) return false;
        const bool installed = frameOriginal != entry && !std::memcmp(saved + patch, entry - 1 + patch, bytes - patch) &&
            check(invoke, 100) && check(reinterpret_cast<FrameEntry>(frameOriginal), 0);
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&frameOriginal, hook) || DetourTransactionCommit() ||
            !installed || frameOriginal != entry || std::memcmp(saved, entry - 1, bytes) || !check(invoke, 0)) return false;
    }
    return true;
}

static bool checkMips16ShiftCopy()
{
    const auto bad = reinterpret_cast<PBYTE>(compressed_16_shift_reserved);
    uint16_t sentinel[2] = {0xdead, 0xbeef};
    PVOID target;
    LONG extra;
    for (auto site : {bad, bad + 4, bad + 8, bad + 12, reinterpret_cast<PBYTE>(compressed_16_slti_bad), reinterpret_cast<PBYTE>(compressed_16_sltiu_bad)}) {
        if (DetourCopyInstruction(sentinel, nullptr, site, &target, &extra) || GetLastError() != ERROR_INVALID_BLOCK ||
            target || extra || sentinel[0] != 0xdead || sentinel[1] != 0xbeef) return false;
    }
    FrameEntry volatile original = compressed_16_shift40, copy = compressed_16_shift17;
    const auto source = reinterpret_cast<PBYTE>(original);
    const auto code = reinterpret_cast<PBYTE>(copy) - 1;
    unsigned char saved[6];
    std::memcpy(saved, code, sizeof(saved));
    DWORD previous, unused;
    if (DetourCopyInstruction(nullptr, nullptr, source, &target, &extra) != source + 4 || target || extra ||
        !VirtualProtect(code, 4, PAGE_EXECUTE_READWRITE, &previous)) return false;
    const auto next = DetourCopyInstruction(code, nullptr, source, &target, &extra);
    bool valid = next == source + 4 && !target && !extra && !std::memcmp(code, source - 1, 4) &&
        !std::memcmp(code + 4, saved + 4, 2) && FlushInstructionCache(GetCurrentProcess(), code, 4);
    for (long value : {1L, -21L, 0x100000002L}) valid = valid && copy(value) == original(value);
    std::memcpy(code, saved, 4);
    return VirtualProtect(code, 4, previous, &unused) && FlushInstructionCache(GetCurrentProcess(), code, 4) && valid;
}

static bool checkMips16LiteralLeaves()
{
    for (auto function : {compressed_16_literal, compressed_16_add_literal, compressed_16_word_literal, compressed_16_scale_literal, compressed_16_shift8_literal}) {
        FrameEntry volatile invoke = function;
        const auto entry = reinterpret_cast<PBYTE>(function);
        const auto code = entry - 1;
        unsigned char saved[16];
        std::memcpy(saved, code, sizeof(saved));
        const auto check = [&](FrameEntry call, uint64_t literal, long increment) {
            const long loaded = function == compressed_16_word_literal ? static_cast<int32_t>(literal) : static_cast<long>(literal);
            for (long input : {-21L, 0x100000002L}) {
                uint64_t expected = loaded;
                if (function != compressed_16_literal && function != compressed_16_word_literal) expected += input;
                if (function == compressed_16_scale_literal) expected <<= 1;
                if (function == compressed_16_shift8_literal) expected <<= 8;
                if (static_cast<uint64_t>(call(input)) != expected + increment) return false;
            }
            return true;
        };
        constexpr uint64_t initial = 0x1234567887654321, changed = 0x234567899abcdef0;
        const auto hook = reinterpret_cast<PVOID>(frameReplacement);
        frameOriginal = entry;
        if (!check(invoke, initial, 0) || DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) ||
            DetourAttach(&frameOriginal, hook) || DetourTransactionCommit()) return false;
        const bool installed = !std::memcmp(code + 4, saved + 4, 12) && check(invoke, initial, 100) &&
            check(reinterpret_cast<FrameEntry>(frameOriginal), initial, 0);
        DWORD previous, unused;
        if (!VirtualProtect(code + 8, sizeof(changed), PAGE_EXECUTE_READWRITE, &previous)) return false;
        std::memcpy(code + 8, &changed, sizeof(changed));
        if (!VirtualProtect(code + 8, sizeof(changed), previous, &unused)) return false;
        const bool live = check(invoke, changed, 100) && check(reinterpret_cast<FrameEntry>(frameOriginal), changed, 0);
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&frameOriginal, hook) || DetourTransactionCommit() ||
            !installed || !live || frameOriginal != entry || std::memcmp(code, saved, 8) || !check(invoke, changed, 0)) return false;
        if (!VirtualProtect(code + 8, sizeof(changed), PAGE_EXECUTE_READWRITE, &previous)) return false;
        std::memcpy(code + 8, saved + 8, sizeof(changed));
        if (!VirtualProtect(code + 8, sizeof(changed), previous, &unused) || !check(invoke, initial, 0)) return false;
    }
    return true;
}

static bool checkMips16Frames()
{
    const struct { FrameEntry entry; unsigned bytes; long calls, add; } fixtures[] = {
        {compressed_16_caller,10,1,8}, {compressed_16_caller_twice,12,2,14}, {compressed_16_large_frame,14,1,8},
        {compressed_16_stack_short,10,1,0}, {compressed_16_stack_extended,12,1,0}, {compressed_16_shift17,4,131072,0}};
    for (const auto &fixture : fixtures) {
        FrameEntry volatile invoke = fixture.entry;
        const auto entry = reinterpret_cast<PBYTE>(invoke);
        unsigned char saved[16];
        std::memcpy(saved, entry - 1, fixture.bytes + 2);
        const auto check = [&](FrameEntry call, long increment) {
            for (long input : {-21L, 0x100000002L}) {
                const long expected = fixture.calls * input + fixture.add;
                if (call(input) != expected + increment) return false;
            }
            return true;
        };
        frameOriginal = entry;
        const auto hook = reinterpret_cast<PVOID>(frameReplacement);
        if (!check(invoke, 0) || DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) ||
            DetourAttach(&frameOriginal, hook) || DetourTransactionCommit()) return false;
        const bool installed = check(invoke, 100) && check(reinterpret_cast<FrameEntry>(frameOriginal), 0) &&
            !std::memcmp(saved + fixture.bytes, entry - 1 + fixture.bytes, 2);
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&frameOriginal, hook) || DetourTransactionCommit() ||
            !installed || frameOriginal != entry || std::memcmp(saved, entry - 1, fixture.bytes + 2) || !check(invoke, 0)) return false;
    }
    return true;
}

extern "C" long compressed_16_fill_words(int *, long), compressed_16_offset_words(int *, long);
extern "C" long compressed_16_order_words(int *, long), compressed_16_adjust_words(int *, long);
using WordEntry = decltype(&compressed_16_fill_words);
static PVOID wordOriginal;

static long wordReplacement(int *words, long value)
{
    return reinterpret_cast<WordEntry>(wordOriginal)(words, value) + 100;
}

extern "C" long compressed_16_update_longs(long *, long), compressed_16_update_longs_extended(long *, long);
extern "C" long compressed_16_read_long(long *, long), compressed_16_exchange_long(long *, long), compressed_16_accumulate_long(long *, long);
extern "C" int compressed_16_missing_return_slot(), compressed_16_too_short(), compressed_16_tiny_falloff();
using LongEntry = decltype(&compressed_16_update_longs);
extern "C" long compressed_16_store_literal(long *, long);
extern "C" long compressed_16_link_sb(long *, long), compressed_16_link_sh(long *, long), compressed_16_link_lbu(long *, long);
extern "C" int compressed_16_literal_missing_slot();
extern "C" int compressed_16_late_literal_missing_slot(), compressed_16_late_literal_branch();
static PVOID longOriginal;

static long longReplacement(long *words, long value)
{
    return reinterpret_cast<LongEntry>(longOriginal)(words, value) + 100;
}

static bool checkMips16LongEntries()
{
    const struct { LongEntry function; unsigned bytes; } tiny[] = {
        {compressed_16_read_long,4}, {compressed_16_exchange_long,6}, {compressed_16_accumulate_long,8}, {compressed_16_store_literal,16},
        {compressed_16_link_sb,8}, {compressed_16_link_sh,8}};
    for (const auto &fixture : tiny) {
        LongEntry volatile invoke = fixture.function;
        const auto entry = reinterpret_cast<PBYTE>(invoke);
        unsigned char saved[18];
        std::memcpy(saved, entry - 1, fixture.bytes + 2);
        const auto check = [&](LongEntry call, long increment) {
            const long previous = 0x200000003L, value = -0x100000002L;
            long words[] = {55, previous, 77};
            if (fixture.function == compressed_16_link_sb || fixture.function == compressed_16_link_sh) {
                const long mask = fixture.function == compressed_16_link_sb ? 255 : 65535;
                const long link = call(words + 1, value) - increment;
                return link && words[1] == ((previous & ~mask) | (link & mask)) && words[0] == 55 && words[2] == 77;
            }
            if (fixture.function == compressed_16_store_literal) {
                const long literal = 0x1234567887654321L;
                return call(words + 1, value) == literal + value + increment && words[0] == 55 && words[1] == literal && words[2] == 77;
            }
            const long result = fixture.function == compressed_16_accumulate_long ? previous + value : previous;
            const long stored = fixture.function == compressed_16_exchange_long ? value : result;
            return call(words + 1, value) == result + increment && words[0] == 55 && words[1] == stored && words[2] == 77;
        };
        longOriginal = entry;
        const auto hook = reinterpret_cast<PVOID>(longReplacement);
        if (!check(invoke, 0) || DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) ||
            DetourAttach(&longOriginal, hook) || DetourTransactionCommit()) return false;
        const bool installed = !std::memcmp(saved + 4, entry + 3, fixture.bytes - 2) &&
            check(invoke, 100) && check(reinterpret_cast<LongEntry>(longOriginal), 0);
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&longOriginal, hook) ||
            DetourTransactionCommit() || !installed || longOriginal != entry || std::memcmp(saved, entry - 1, fixture.bytes + 2) || !check(invoke, 0)) return false;
    }
    for (auto function : {compressed_16_update_longs, compressed_16_update_longs_extended}) {
        LongEntry volatile invoke = function;
        const auto entry = reinterpret_cast<PBYTE>(function);
        const bool extended = function == compressed_16_update_longs_extended;
        const unsigned patch = extended ? 12 : 10;
        unsigned char saved[16];
        std::memcpy(saved, entry - 1, sizeof(saved));
        const auto check = [&](LongEntry call, long increment) {
            long words[134], expected[134];
            for (unsigned index = 0; index < 134; ++index) words[index] = 0x1234567800000000L + index;
            const long previous = words[extended ? 1 : 4], value = -0x100000007L;
            std::memcpy(expected, words, sizeof(words));
            expected[5] = extended ? previous - value : previous + value;
            if (!extended) expected[6] = previous - value;
            expected[132] = extended ? previous + value : value;
            return call(words + 4, value) == previous + increment && !std::memcmp(words, expected, sizeof(words));
        };
        longOriginal = entry;
        const auto hook = reinterpret_cast<PVOID>(longReplacement);
        if (!check(invoke, 0) || DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) ||
            DetourAttach(&longOriginal, hook) || DetourTransactionCommit()) return false;
        const bool installed = check(invoke, 100) && check(reinterpret_cast<LongEntry>(longOriginal), 0) &&
            !std::memcmp(saved + patch, entry - 1 + patch, sizeof(saved) - patch);
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&longOriginal, hook) ||
            DetourTransactionCommit() || !installed || longOriginal != entry || std::memcmp(saved, entry - 1, sizeof(saved)) || !check(invoke, 0)) return false;
    }
    return true;
}

static bool checkMips16WordEntries()
{
    for (auto function : {compressed_16_fill_words, compressed_16_offset_words, compressed_16_order_words, compressed_16_adjust_words}) {
        WordEntry volatile invoke = function;
        const auto entry = reinterpret_cast<PBYTE>(invoke);
        const bool extended = function == compressed_16_offset_words;
        const unsigned bytes = function == compressed_16_fill_words ? 12 : 10;
        unsigned char saved[12];
        std::memcpy(saved, entry - 1, bytes);
        const auto check = [function, extended](WordEntry call, long increment) {
            if (function == compressed_16_order_words || function == compressed_16_adjust_words) {
                for (int previous : {-7, 5, 9}) {
                    int words[] = {55, previous, 44, 66, 77, 88};
                    int expected[] = {55, previous, previous + 5, 66, 77, 88};
                    if (function == compressed_16_order_words) {
                        expected[2] = previous < 5 ? previous + 5 : previous - 5;
                        expected[3] = previous < 5 ? previous - 5 : previous + 5;
                    } else if (previous != 5) {
                        expected[3] = previous - 5;
                        expected[4] = previous + 5;
                    }
                    if (call(words + 1, 5) != previous + increment || std::memcmp(words, expected, sizeof(words))) return false;
                }
                return true;
            }
            int words[36] = {}, expected[36] = {};
            words[extended ? 0 : 1] = -37;
            std::memcpy(expected, words, sizeof(words));
            if (extended) expected[33] = -17;
            else for (unsigned index = 1; index <= 4; ++index) expected[index] = -17;
            return call(words + 1, 0x12345678ffffffefL) == -37 + increment && !std::memcmp(words, expected, sizeof(words));
        };
        wordOriginal = entry;
        const auto hook = reinterpret_cast<PVOID>(wordReplacement);
        if (!check(invoke, 0) || DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) ||
            DetourAttach(&wordOriginal, hook) || DetourTransactionCommit()) return false;
        const bool installed = check(invoke, 100) && check(reinterpret_cast<WordEntry>(wordOriginal), 0);
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&wordOriginal, hook) || DetourTransactionCommit() ||
            !installed || wordOriginal != entry || std::memcmp(saved, entry - 1, bytes) || !check(invoke, 0)) return false;
    }
    return true;
}
#endif

static bool checkDirectCompressed()
{
    if (!checkLinkedRegisters()) return false;
    const struct { PVOID entry; unsigned bytes; } invalid[] = {
        {reinterpret_cast<PVOID>(compressed_window_cross), 16},
        {reinterpret_cast<PVOID>(compressed_leaf_join_lost), 16},
        {reinterpret_cast<PVOID>(compressed_leaf_falloff), 10},
        {reinterpret_cast<PVOID>(compressed_leaf_bad_second), 16},
        {reinterpret_cast<PVOID>(compressed_linked_reg_unknown), 10}, {reinterpret_cast<PVOID>(compressed_linked_reg_early), 10},
        {reinterpret_cast<PVOID>(compressed_linked_reg_end), 10},
        {reinterpret_cast<PVOID>(compressed_reenter_lost_ra), 16},
        {reinterpret_cast<PVOID>(compressed_window_clobber), 16}, {reinterpret_cast<PVOID>(compressed_window_skip), 16},
        {reinterpret_cast<PVOID>(compressed_leaf_lost), 10}, {reinterpret_cast<PVOID>(compressed_leaf_lost_pc), 10},
        {reinterpret_cast<PVOID>(compressed_leaf_skipped_copy), 10},
        {reinterpret_cast<PVOID>(compressed_leaf_live_tail), 10}, {reinterpret_cast<PVOID>(compressed_leaf_missing_slot), 10},
#ifdef DETOURS_TEST_MICROMIPS
        {reinterpret_cast<PVOID>(compressed_leaf_changed_ra), 18}, {reinterpret_cast<PVOID>(compressed_leaf_bad_width), 18},
        {reinterpret_cast<PVOID>(compressed_non_msa_branches), 18}, {reinterpret_cast<PVOID>(compressed_msa_short_slot), 18},
        {reinterpret_cast<PVOID>(compressed_linked_same), 18}, {reinterpret_cast<PVOID>(compressed_linked_unknown32), 18},
        {reinterpret_cast<PVOID>(compressed_linked_bad_short), 18}, {reinterpret_cast<PVOID>(compressed_linked_bad_wide), 18},
        {reinterpret_cast<PVOID>(compressed_leaf_loop_lost), 16},
        {reinterpret_cast<PVOID>(compressed_stack_bad_t9), 16},
        {reinterpret_cast<PVOID>(compressed_reenter_hb), 16},
        {reinterpret_cast<PVOID>(compressed_linked_reenter_hb), 18}, {reinterpret_cast<PVOID>(compressed_linked_reenter_t9), 18},
        {reinterpret_cast<PVOID>(compressed_linked_reenter_lost_ra), 18},
        {reinterpret_cast<PVOID>(compressed_cut_extended), 16}, {reinterpret_cast<PVOID>(compressed_bad_slot), 16},
        {reinterpret_cast<PVOID>(compressed_slot_target), 16}, {reinterpret_cast<PVOID>(compressed_cut_slot), 18},
        {reinterpret_cast<PVOID>(compressed_jal_early), 18}, {reinterpret_cast<PVOID>(compressed_jal_badslot), 18},
        {reinterpret_cast<PVOID>(compressed_jal_end), 16},
        {reinterpret_cast<PVOID>(compressed_tail_midword), 16},
        {reinterpret_cast<PVOID>(compressed_tiny2), 2},
        {reinterpret_cast<PVOID>(compressed_callback_bad_target), 16}, {reinterpret_cast<PVOID>(compressed_callback_bad_slot), 16},
        {reinterpret_cast<PVOID>(compressed_tail_pcrel), 8}, {reinterpret_cast<PVOID>(compressed_tail_self), 8},
        {reinterpret_cast<PVOID>(compressed_tail_entry_load), 10},
        {reinterpret_cast<PVOID>(compressed_tail_no_slot), 4}, {reinterpret_cast<PVOID>(compressed_tail_compact_extra), 6},
#ifndef DETOURS_MIPS64_R2_COP2
        {reinterpret_cast<PVOID>(compressed_cop2_false), 16}, {reinterpret_cast<PVOID>(compressed_cop2_true), 16},
#endif
        {reinterpret_cast<PVOID>(compressed_jals_badslot), 18}, {reinterpret_cast<PVOID>(compressed_link_ra), 18},
        {reinterpret_cast<PVOID>(compressed_fcc_any2), 18}, {reinterpret_cast<PVOID>(compressed_fcc_reserved), 18},
        {reinterpret_cast<PVOID>(compressed_exchange_wrong_mode), 18}};
#else
        {reinterpret_cast<PVOID>(compressed_bad_extended), 12}, {reinterpret_cast<PVOID>(compressed_cut_extended), 10},
        {reinterpret_cast<PVOID>(compressed_16_missing_return_slot), 4}, {reinterpret_cast<PVOID>(compressed_16_too_short), 2},
        {reinterpret_cast<PVOID>(compressed_16_tiny_falloff), 4},
        {reinterpret_cast<PVOID>(compressed_16_bad_literal), 16},
        {reinterpret_cast<PVOID>(compressed_16_shift_bad_target), 6},
        {reinterpret_cast<PVOID>(compressed_16_slti_bad), 8}, {reinterpret_cast<PVOID>(compressed_16_sltiu_bad), 8},
        {reinterpret_cast<PVOID>(compressed_16_link_lbu), 8},
        {reinterpret_cast<PVOID>(compressed_16_native_overflow), 146}, {reinterpret_cast<PVOID>(compressed_16_native_reads_entry), 10},
        {reinterpret_cast<PVOID>(compressed_16_native_branch_midword), 12}, {reinterpret_cast<PVOID>(compressed_16_native_branch_slot), 12},
        {reinterpret_cast<PVOID>(compressed_16_native_branch_end), 12},
        {reinterpret_cast<PVOID>(compressed_16_native_dead_return), 10}, {reinterpret_cast<PVOID>(compressed_16_native_falloff), 10},
        {reinterpret_cast<PVOID>(compressed_16_native_missing_slot), 10},
        {reinterpret_cast<PVOID>(compressed_16_literal_missing_slot), 16},
        {reinterpret_cast<PVOID>(compressed_16_late_literal_missing_slot), 16}, {reinterpret_cast<PVOID>(compressed_16_late_literal_branch), 16},
        {reinterpret_cast<PVOID>(compressed_tail_loop16_mid), 10},
        {reinterpret_cast<PVOID>(compressed_mid), 10}, {reinterpret_cast<PVOID>(compressed_outside), 12},
        {reinterpret_cast<PVOID>(compressed_load_overlap), 12}, {reinterpret_cast<PVOID>(compressed_return_overlap), 10},
        {reinterpret_cast<PVOID>(compressed_call_enter_slot), 10},
        {reinterpret_cast<PVOID>(compressed_far_lost_link), 10},
        {reinterpret_cast<PVOID>(compressed_return_ext_addiu), 6}, {reinterpret_cast<PVOID>(compressed_return_ext_daddiu), 6},
        {reinterpret_cast<PVOID>(compressed_return_ext_lw), 6}, {reinterpret_cast<PVOID>(compressed_return_ext_ld), 6},
        {reinterpret_cast<PVOID>(compressed_16_early), 12},
        {reinterpret_cast<PVOID>(compressed_16_longslot), 14}};
#endif
    for (auto fixture : invalid) {
        PVOID rejected = fixture.entry;
        const auto code = reinterpret_cast<const void *>(reinterpret_cast<ULONG_PTR>(rejected) & ~ULONG_PTR{1});
        unsigned char saved[146];
        std::memcpy(saved, code, fixture.bytes);
        PVOID *failed = nullptr;
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) ||
            DetourAttach(&rejected, reinterpret_cast<PVOID>(directReplacement)) != ERROR_INVALID_BLOCK ||
            DetourTransactionCommitEx(&failed) != ERROR_INVALID_BLOCK || failed != &rejected || rejected != fixture.entry ||
            std::memcmp(saved, code, fixture.bytes)) return false;
    }
#ifdef DETOURS_TEST_MICROMIPS
    const auto replacement = reinterpret_cast<PVOID>(return_v0);
    const struct { int (*function)(); int delta; } stacks[] = {
        {compressed_leaf_stack,12}, {compressed_stack_max,1152}, {compressed_stack_min,-1032}, {compressed_stack_positive,1024},
        {compressed_stack_negative,-1028}, {compressed_stack_small,8}, {compressed_stack_release,0},
        {compressed_stack_word_min,-1024}, {compressed_stack_word_max,1020}, {compressed_stack_byte_min,-8}, {compressed_stack_byte_max,7}};
    for (const auto &fixture : stacks) {
        const auto entry = reinterpret_cast<PVOID>(fixture.function);
        PVOID stackOriginal = entry;
        const auto code = static_cast<PBYTE>(entry) - 1;
        unsigned char saved[16];
        std::memcpy(saved, code, sizeof(saved));
        uint16_t copied[2] = {0,0xbeef};
        PVOID target = entry;
        LONG extra = -1;
        if (DetourCopyInstruction(copied, nullptr, entry, &target, &extra) != code + 3 || extra || copied[1] != 0xbeef ||
            std::memcmp(saved, copied, 2) || target != (fixture.function == compressed_leaf_stack ? DETOUR_INSTRUCTION_TARGET_DYNAMIC : nullptr)) return false;
        if (!stackAdjustment(entry, fixture.delta) || DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) ||
            DetourAttach(&stackOriginal, replacement) || DetourTransactionCommit()) return false;
        const bool valid = stackAdjustment(entry, 0) && stackAdjustment(stackOriginal, fixture.delta);
        if (DetourTransactionBegin() || DetourUpdateThread(GetCurrentThread()) || DetourDetach(&stackOriginal, replacement) || DetourTransactionCommit() ||
            !valid || stackOriginal != entry || std::memcmp(saved, code, sizeof(saved)) || !stackAdjustment(entry, fixture.delta)) return false;
    }
    return checkTinyMicroEntries() && checkMicroPicFrame() && checkDirectBranches() && checkDirectLayout(compressed_direct, 1, 16) && checkDirectLayout(compressed_crossing, 1, 18);
#else
    return checkMips16Callbacks() && checkMips16ShiftCopy() && checkMips16NativeLeaves() && checkMips16LiteralLeaves() && checkMips16Frames() && checkMips16LongEntries() && checkMips16WordEntries() && checkDirectBranches() && checkDirectLayout(compressed_direct, 7, 10) &&
        checkDirectLayout(compressed_extended, 0xfedc - 0x1234, 10) && checkDirectLayout(compressed_crossing, 0x6bcd - 0x7edc, 12);
#endif
}
