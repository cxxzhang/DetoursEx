using ULONG = unsigned int;
using ULONG_PTR = unsigned long;
using LONG = int;
using LONG64 = long long;
using PBYTE = unsigned char *;

#ifdef DETOURS_MIPS64_PROBE_R6_PCREL
#include <stddef.h>
#include "mips64r6_compact.h"
#include "mips64r6_pcrel.h"
#else
#include "mips64.h"
#endif

extern "C" void *memcpy(void *destination, const void *source, size_t bytes)
{
    auto output = static_cast<unsigned char *>(destination);
    auto input = static_cast<const unsigned char *>(source);
    for (size_t index = 0; index < bytes; ++index) output[index] = input[index];
    return destination;
}

static long syscallN64(long number, ULONG_PTR first, ULONG_PTR second = 0, ULONG_PTR third = 0)
{
    register long result asm("$2") = number;
    register ULONG_PTR argument0 asm("$4") = first;
    register ULONG_PTR argument1 asm("$5") = second;
    register ULONG_PTR argument2 asm("$6") = third;
    register ULONG_PTR error asm("$7");
    asm volatile("syscall" : "+r"(result), "=r"(error)
                 : "r"(argument0), "r"(argument1), "r"(argument2) : "memory");
    return error ? -result : result;
}

#ifdef DETOURS_MIPS64_PROBE_R6_PCREL
alignas(1 << 20) static unsigned char code[7 << 20];
#else
alignas(1 << 20) static unsigned char code[1 << 20];
#endif

#ifdef DETOURS_MIPS64_PROBE_MSA
extern "C" ULONG_PTR invokeMsa(PBYTE entry, const ULONG_PTR *vector);

asm(".text\n"
    ".set push\n"
    ".set noreorder\n"
    ".set msa\n"
    ".globl invokeMsa\n"
    "invokeMsa:\n"
    "ld.b $w31, 0($5)\n"
    "jalr $0, $4\n"
    "nop\n"
    ".set pop\n");
#endif

#ifdef DETOURS_MIPS64_PROBE_R6_PCREL
static int verifyCompact26()
{
    for (unsigned link = 0; link < 2; ++link) {
        auto base = code + 0x230000 + link * 128;
        auto nearEntry = base + 64;
        const ULONG instruction = (link ? 0xe8000000 : 0xc8000000) | 3;
        const ULONG prefix[] = {0x03e04025, 0x341f1234};
        const ULONG original[] = {instruction, 0x0000f825, 0, 0, 0x03e01025, 0x01000009, 0};
        memcpy(base, prefix, sizeof(prefix));
        memcpy(nearEntry, prefix, sizeof(prefix));
        memcpy(base + sizeof(prefix), original, sizeof(original));
        const auto source = reinterpret_cast<uint64_t>(base + sizeof(prefix));
        const auto destination = reinterpret_cast<uint64_t>(nearEntry + sizeof(prefix));
        uint64_t target;
        if (!detour_mips64r6_compact26_target(instruction, source, target) || target != source + 16) return 12;
        ULONG words[7];
        const auto count = detour_mips64r6_copy_compact26(instruction, source, destination, target, words);
        if (!count) return 13;
        memcpy(nearEntry + sizeof(prefix), words, count * sizeof(ULONG));
        const ULONG clearLink = 0x0000f825;
        memcpy(nearEntry + sizeof(prefix) + count * sizeof(ULONG), &clearLink, sizeof(clearLink));
        using Function = ULONG_PTR (*)();
        const auto expected = link ? source + 4 : 0x1234;
        if (reinterpret_cast<Function>(base)() != expected) return 14;
        if (reinterpret_cast<Function>(nearEntry)() != expected) return 15;

        constexpr uint64_t limit = UINT64_C(1) << 27;
        const auto next = destination + count * 4;
        if (!detour_mips64r6_copy_compact26(instruction, source, destination, next + limit - 4, words) ||
            !detour_mips64r6_copy_compact26(instruction, source, destination, next - limit, words) ||
            detour_mips64r6_copy_compact26(instruction, source, destination, next + limit, words) ||
            detour_mips64r6_copy_compact26(instruction, source, destination, next - limit - 4, words)) return 16;
    }
    return 0;
}

static int verifyIndirectCompact()
{
    constexpr ULONG instructions[] = {0xd804fffc, 0xf8040004, 0xf81ffffc, 0xf81f0000, 0xf81f0004};
    for (size_t index = 0; index < sizeof(instructions) / sizeof(instructions[0]); ++index) {
        auto base = code + 0x240000 + index * 128;
        auto nearEntry = base + 64;
        auto target = base + 32;
        const auto instruction = instructions[index];
        const LONG offset = static_cast<LONG>((instruction & 0xffff) ^ 0x8000) - 0x8000;
        const ULONG prefix[] = {0x03e04025, index >= 2 ? 0x0080f825u : 0x341f1234u};
        const ULONG targetWords[] = {0x03e01025, 0x01000009, 0};
        const ULONG clearLink = 0x0000f825;
        memcpy(base, prefix, sizeof(prefix));
        memcpy(nearEntry, prefix, sizeof(prefix));
        memcpy(base + sizeof(prefix), &instruction, sizeof(instruction));
        memcpy(base + sizeof(prefix) + sizeof(ULONG), &clearLink, sizeof(clearLink));
        memcpy(target, targetWords, sizeof(targetWords));
        const auto source = reinterpret_cast<uint64_t>(base + sizeof(prefix));
        const auto destination = reinterpret_cast<uint64_t>(nearEntry + sizeof(prefix));
        ULONG words[7];
        const auto count = detour_mips64r6_copy_indirect_compact(instruction, source, destination, words);
        if (!count) return 17;
        memcpy(nearEntry + sizeof(prefix), words, count * sizeof(ULONG));
        memcpy(nearEntry + sizeof(prefix) + count * sizeof(ULONG), &clearLink, sizeof(clearLink));
        using Function = ULONG_PTR (*)(ULONG_PTR);
        const auto input = reinterpret_cast<ULONG_PTR>(target) - offset;
        const auto expected = index ? source + 4 : 0x1234;
        if (reinterpret_cast<Function>(base)(input) != expected) return 18;
        if (reinterpret_cast<Function>(nearEntry)(input) != expected) return 19;
        if (index >= 2 && detour_mips64r6_copy_indirect_compact(instruction, source, destination + 0x200000, words)) return 20;
    }
    ULONG words[7];
    if (detour_mips64r6_copy_indirect_compact(0xf8240000, 0x1000, 0x2000, words)) return 21;
    return 0;
}

static int verifyCompare()
{
    constexpr ULONG instructions[] = {
        0x20850003, 0x60850003, 0x5c850003, 0x58850003, 0x1c850003, 0x18850003,
        0xd8800003, 0xf8800003, 0x5c840003, 0x58840003, 0x58040003, 0x5c040003,
        0x20a40003, 0x60a40003, 0x20840003, 0x60840003, 0x20800003, 0x60800003,
    };
    constexpr LONG64 values[] = {-0x80000001LL, -0x80000000LL, -1, 0, 1, 0x7fffffff, 0x80000000LL};
    const auto outsideWord = [](LONG64 value) { return value < -0x80000000LL || value > 0x7fffffff; };
    for (size_t index = 0; index < sizeof(instructions) / sizeof(instructions[0]); ++index) {
        auto source = code + index * 64 + 0x250000;
        auto nearEntry = source + 32;
        auto farEntry = source + 0x410000;
        const ULONG fallthrough[] = {0x34020001, 0x03e00009, 0};
        const ULONG taken[] = {0x34020002, 0x03e00009, 0};
        memcpy(source, &instructions[index], sizeof(ULONG));
        memcpy(source + 4, fallthrough, sizeof(fallthrough));
        memcpy(source + 16, taken, sizeof(taken));
        uint64_t target;
        if (!detour_mips64r6_compare_target(instructions[index], reinterpret_cast<uint64_t>(source), target) ||
            target != reinterpret_cast<uint64_t>(source + 16)) return 22;
        ULONG words[7];
        unsigned char *const entries[] = {nearEntry, farEntry};
        for (auto entry : entries) {
            const auto count = detour_mips64r6_copy_compare(instructions[index], reinterpret_cast<uint64_t>(entry), target, words);
            if (count != (entry == nearEntry ? 2u : 5u)) return 23;
            memcpy(entry, words, count * sizeof(ULONG));
            memcpy(entry + count * sizeof(ULONG), fallthrough, sizeof(fallthrough));
        }
        using Function = ULONG_PTR (*)(LONG64, LONG64);
        for (const auto lhs : values) {
            for (const auto rhs : values) {
                const bool overflow = outsideWord(lhs) || outsideWord(rhs) || outsideWord(lhs + rhs);
                const bool overflowSame = outsideWord(lhs) || outsideWord(lhs + lhs);
                const bool conditions[] = {
                    lhs == rhs, lhs != rhs, lhs < rhs, lhs >= rhs,
                    static_cast<ULONG_PTR>(lhs) < static_cast<ULONG_PTR>(rhs),
                    static_cast<ULONG_PTR>(lhs) >= static_cast<ULONG_PTR>(rhs),
                    lhs == 0, lhs != 0, lhs < 0, lhs >= 0, lhs <= 0, lhs > 0,
                    overflow, !overflow, overflowSame, !overflowSame, outsideWord(lhs), !outsideWord(lhs),
                };
                const auto expected = conditions[index] ? 2u : 1u;
                if (reinterpret_cast<Function>(source)(lhs, rhs) != expected) return 24;
                if (reinterpret_cast<Function>(nearEntry)(lhs, rhs) != expected) return 25;
                if (reinterpret_cast<Function>(farEntry)(lhs, rhs) != expected) return 26;
            }
        }
    }
    uint64_t target;
    if (detour_mips64r6_compare_target(0x20000003, 0x1000, target) ||
        detour_mips64r6_compare_target(0x60000003, 0x1000, target)) return 27;
    return 0;
}

static int verifyCompactLink()
{
    constexpr ULONG instructions[] = {0x20040003, 0x60040003, 0x1c840003, 0x18840003, 0x18040003, 0x1c040003};
    constexpr LONG64 values[] = {-1, 0, 1};
    for (size_t index = 0; index < sizeof(instructions) / sizeof(instructions[0]); ++index) {
        auto base = code + 0x260000 + index * 256;
        unsigned char *const entries[] = {base + 96, base + 0x410000};
        const ULONG prefix = 0x03e04025;
        const ULONG fallthrough[] = {0x67e20000, 0x01000009, 0};
        const ULONG taken[] = {0x67e20001, 0x01000009, 0};
        memcpy(base, &prefix, sizeof(prefix));
        memcpy(base + 4, &instructions[index], sizeof(ULONG));
        memcpy(base + 8, fallthrough, sizeof(fallthrough));
        memcpy(base + 20, taken, sizeof(taken));
        const auto source = reinterpret_cast<uint64_t>(base + 4);
        for (auto entry : entries) {
            ULONG words[DETOUR_MIPS64R6_RELOCATE_MAX_WORDS];
            const auto count = detour_mips64r6_copy_compact_link(instructions[index], source,
                                                               reinterpret_cast<uint64_t>(entry + 4), source + 16, words);
            if (!count) return 28;
            memcpy(entry, &prefix, sizeof(prefix));
            memcpy(entry + 4, words, count * sizeof(ULONG));
            memcpy(entry + 4 + count * sizeof(ULONG), fallthrough, sizeof(fallthrough));
        }
        using Function = ULONG_PTR (*)(LONG64);
        for (const auto value : values) {
            const bool conditions[] = {value == 0, value != 0, value < 0, value >= 0, value <= 0, value > 0};
            const auto expected = source + 4 + conditions[index];
            if (reinterpret_cast<Function>(base)(value) != expected) return 29;
            for (auto entry : entries) {
                if (reinterpret_cast<Function>(entry)(value) != expected) return 30;
            }
        }
    }
    return 0;
}

static int verifyFpZero()
{
    constexpr ULONG instructions[] = {0x45230005, 0x45a30005};
    constexpr ULONG prefix[] = {0x44a41800, 0x00001025};
    constexpr ULONG slot = 0x24420001;
    constexpr ULONG fallthrough[] = {0x24420002, 0x03e00009, 0};
    constexpr ULONG taken[] = {0x24420004, 0x03e00009, 0};
    constexpr ULONG_PTR inputs[] = {0, 1, 2, 3, 0x8000000000000000, 0x8000000000000001};
    for (size_t index = 0; index < 2; ++index) {
        auto base = code + 0x270000 + index * 128;
        auto source = base + sizeof(prefix);
        auto target = source + 24;
        unsigned char *const entries[] = {base + 64, base + 0x410000};
        memcpy(base, prefix, sizeof(prefix));
        memcpy(source, &instructions[index], sizeof(ULONG));
        memcpy(source + 4, &slot, sizeof(slot));
        memcpy(source + 8, fallthrough, sizeof(fallthrough));
        memcpy(target, taken, sizeof(taken));
        for (auto entry : entries) {
            ULONG words[7];
            const auto count = detour_mips64r6_copy_fp_zero(instructions[index], slot,
                reinterpret_cast<uint64_t>(entry + sizeof(prefix)), reinterpret_cast<uint64_t>(target), words);
            if (count != (entry == entries[0] ? 2u : 5u)) return 31;
            memcpy(entry, prefix, sizeof(prefix));
            memcpy(entry + sizeof(prefix), words, count * sizeof(ULONG));
            memcpy(entry + sizeof(prefix) + count * sizeof(ULONG), fallthrough, sizeof(fallthrough));
        }
        using Function = ULONG_PTR (*)(ULONG_PTR);
        for (auto input : inputs) {
            const auto expected = (input & 1) == index ? 5u : 3u;
            if (reinterpret_cast<Function>(base)(input) != expected) return 32;
            for (auto entry : entries) {
                if (reinterpret_cast<Function>(entry)(input) != expected) return 33;
            }
        }
    }
    return 0;
}
#endif

static int verify()
{
    if (syscallN64(5010, reinterpret_cast<ULONG_PTR>(code), sizeof(code), 7)) return 1;
#ifdef DETOURS_MIPS64_PROBE_R6_PCREL
    constexpr ULONG instructions[] = {
        0xec47ffff, 0xec5effff, 0xec5fffff, 0xec4ffff0, 0xec57fff0, 0xec5bfff8,
    };
    using Function = ULONG_PTR (*)();
    for (size_t index = 0; index < sizeof(instructions) / sizeof(instructions[0]); ++index) {
        auto base = code + index * 128;
        auto source = base + 64 + (index == 5 ? 4 : 0);
        auto nearEntry = base + 0x10040;
        auto farEntry = base + 0x210044;
        const uint64_t data = UINT64_C(0x1234567880000001);
        memcpy(base, &data, sizeof(data));
        const ULONG returnWords[] = {0x03e00009, 0};
        memcpy(source, &instructions[index], sizeof(ULONG));
        memcpy(source + sizeof(ULONG), returnWords, sizeof(returnWords));
        ULONG relocated = 0;
        const auto address = reinterpret_cast<ULONG_PTR>(source);
        const auto destination = reinterpret_cast<ULONG_PTR>(nearEntry);
        if (!detour_mips64r6_reencode_pcrel(instructions[index], address, destination, relocated)) return 2;
        memcpy(nearEntry, &relocated, sizeof(relocated));
        memcpy(nearEntry + sizeof(ULONG), returnWords, sizeof(returnWords));
        const ULONG_PTR expected[] = {address - 4, address - 0x10000, (address & ~ULONG_PTR{0xffff}) - 0x10000,
                                      0xffffffff80000001, 0x80000001, data};
        if (reinterpret_cast<Function>(source)() != expected[index]) return 3;
        if (reinterpret_cast<Function>(nearEntry)() != expected[index]) return 4;
        ULONG expanded[DETOUR_MIPS64R6_PCREL_MAX_WORDS];
        const auto count = detour_mips64r6_expand_pcrel(instructions[index], address, expanded);
        if (!count) return 6;
        memcpy(farEntry, expanded, count * sizeof(ULONG));
        memcpy(farEntry + count * sizeof(ULONG), returnWords, sizeof(returnWords));
        if (reinterpret_cast<Function>(farEntry)() != expected[index]) return 7;
        if (index >= 3) {
            const uint64_t changed = 7;
            memcpy(base, &changed, sizeof(changed));
            if (reinterpret_cast<Function>(farEntry)() != changed) return 8;
        }
    }
    ULONG relocated = 0;
    if (detour_mips64r6_reencode_pcrel(0xec5e0000, 0x10000, 0x10004, relocated) ||
        detour_mips64r6_reencode_pcrel(0xec400000, 0x100000, 0x200004, relocated) ||
        detour_mips64r6_reencode_pcrel(0xec5c0000, 0x10000, 0x10004, relocated)) return 5;
    ULONG expanded[DETOUR_MIPS64R6_PCREL_MAX_WORDS];
    if (detour_mips64r6_expand_pcrel(0xec080000, 0x10000, expanded) ||
        detour_mips64r6_expand_pcrel(0xec080000, 0x1000, expanded) != 1 || expanded[0] != 0x8c001000 ||
        detour_mips64r6_expand_pcrel(0xec000000, 0x10000, expanded) != 1 || expanded[0]) return 9;
    constexpr uint64_t fullAddress = UINT64_C(0xfedcba9876543210);
    const auto count = detour_mips64r6_expand_pcrel(0xec400000, fullAddress, expanded);
    if (count != 6) return 10;
    auto fullEntry = code + 0x220000;
    const ULONG returnWords[] = {0x03e00009, 0};
    memcpy(fullEntry, expanded, count * sizeof(ULONG));
    memcpy(fullEntry + count * sizeof(ULONG), returnWords, sizeof(returnWords));
    if (reinterpret_cast<Function>(fullEntry)() != fullAddress) return 11;
    if (const auto result = verifyCompact26()) return result;
    if (const auto result = verifyIndirectCompact()) return result;
    if (const auto result = verifyCompare()) return result;
    if (const auto result = verifyCompactLink()) return result;
    return verifyFpZero();
#else
#ifdef DETOURS_MIPS64_PROBE_MSA
    constexpr ULONG instructions[] = {
        0x457f0003, 0x45ff0003, 0x471f0003, 0x479f0003, 0x473f0003,
        0x47bf0003, 0x475f0003, 0x47df0003, 0x477f0003, 0x47ff0003,
    };
#else
    constexpr ULONG instructions[] = {0xc8850003, 0xd8850003, 0xe8850003, 0xf8850003};
    using Function = ULONG_PTR (*)(ULONG_PTR);
#endif
    for (size_t index = 0; index < sizeof(instructions) / sizeof(instructions[0]); ++index) {
        const ULONG instruction = instructions[index];
        auto source = code + index * 64;
        auto nearEntry = source + 32;
        auto farEntry = source + 0x21000;
        auto output = source;
        detour_mips64_emit(output, instruction);
        detour_mips64_emit(output, 0x24020001);
        detour_mips64_emit(output, 0x03e00009);
        detour_mips64_emit(output, 0);
        detour_mips64_emit(output, 0x03e00009);
        detour_mips64_emit(output, 0x24420002);
        output = nearEntry;
        if (!detour_mips64_copy_branch_pair(output, source, instruction) || output != nearEntry + 8) return 2;
        detour_mips64_jump(output, source + 8);
        output = farEntry;
        if (!detour_mips64_copy_branch_pair(output, source, instruction) || output != farEntry + 16) return 3;
        detour_mips64_jump(output, source + 8);
#ifdef DETOURS_MIPS64_PROBE_MSA
        constexpr ULONG_PTR all = ~ULONG_PTR{0};
        alignas(16) const ULONG_PTR vectors[][2] = {
            {0, 0}, {all, all}, {all ^ 0xff, all}, {all ^ 0xffff, all},
            {all ^ 0xffffffff, all}, {0, all},
        };
        const bool whole = (instruction & 0xff000000) == 0x45000000;
        const bool nonzero = (instruction & 0x00800000) != 0;
        const ULONG format = (instruction >> 21) & 3;
        for (size_t vector = 0; vector < sizeof(vectors) / sizeof(vectors[0]); ++vector) {
            const bool zeroCondition = vector == 0 || (!whole && vector >= format + 2);
            const auto expected = zeroCondition != nonzero ? 3u : 1u;
            if (invokeMsa(source, vectors[vector]) != expected) return 4;
            if (invokeMsa(nearEntry, vectors[vector]) != expected) return 5;
            if (invokeMsa(farEntry, vectors[vector]) != expected) return 6;
        }
#else
        const ULONG_PTR bit = ULONG_PTR{1} << ((instruction & 0x10000000) ? 37 : 5);
        const ULONG_PTR inputs[] = {0, bit, bit >> 1, ~ULONG_PTR{0}};
        for (const auto input : inputs) {
            const bool taken = ((input & bit) != 0) == ((instruction & 0x20000000) != 0);
            const auto expected = taken ? 3u : 1u;
            if (reinterpret_cast<Function>(source)(input) != expected) return 4;
            if (reinterpret_cast<Function>(nearEntry)(input) != expected) return 5;
            if (reinterpret_cast<Function>(farEntry)(input) != expected) return 6;
        }
#endif
    }
    return 0;
#endif
}

asm(".text\n"
    ".set push\n"
    ".set noreorder\n"
    ".option pic0\n"
    ".globl _start\n"
    "_start:\n"
    "dla $25, mips_probe_start\n"
    "jalr $0, $25\n"
    "nop\n"
    ".set pop\n");

extern "C" [[noreturn]] void mips_probe_start()
{
    syscallN64(5058, verify());
    __builtin_unreachable();
}
