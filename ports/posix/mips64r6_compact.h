#pragma once

#include "mips64r6_pcrel.h"

inline bool detour_mips64r6_compact26_target(uint32_t instruction, uint64_t source, uint64_t &target)
{
    const auto opcode = instruction >> 26;
    if ((opcode != 0x32 && opcode != 0x3a) || (source & 3)) return false;
    const auto offset = static_cast<int64_t>((instruction & 0x03ffffff) ^ 0x02000000) - 0x02000000;
    target = source + 4 + static_cast<uint64_t>(offset * 4);
    return true;
}

inline unsigned detour_mips64r6_copy_compact26(uint32_t instruction, uint64_t source,
                                             uint64_t destination, uint64_t target, uint32_t (&words)[7])
{
    const auto opcode = instruction >> 26;
    if ((opcode != 0x32 && opcode != 0x3a) || ((source | destination | target) & 3)) return 0;

    unsigned count = 0;
    uint32_t linkWords[6];
    if (opcode == 0x3a) count = detour_mips64r6_materialize(source + 4, 31, linkWords);

    const uint64_t delta = target - (destination + (count + 1) * 4);
    constexpr uint64_t limit = UINT64_C(1) << 27;
    if (delta >= limit && delta < UINT64_C(0) - limit) return 0;
    for (unsigned index = 0; index < count; ++index) words[index] = linkWords[index];
    words[count++] = 0xc8000000 | (static_cast<uint32_t>(delta >> 2) & 0x03ffffff);
    return count;
}

inline unsigned detour_mips64r6_copy_transfer(uint64_t destination, uint64_t target, uint32_t (&words)[7])
{
    if (detour_mips64r6_copy_compact26(0xc8000000, destination, destination, target, words)) return 1;
    if (((destination | target) & 3) || ((target ^ (destination + 4)) >> 28)) return 0;
    words[0] = 0x08000000 | ((target >> 2) & 0x03ffffff);
    words[1] = 0;
    return 2;
}

inline unsigned detour_mips64r6_copy_indirect_compact(uint32_t instruction, uint64_t source,
                                                     uint64_t destination, uint32_t (&words)[7], bool entryTrampoline = false)
{
    const auto opcode = instruction >> 26;
    if ((opcode != 0x36 && opcode != 0x3e) || (instruction & 0x03e00000) || ((source | destination) & 3)) return 0;
    if (opcode == 0x36) {
        words[0] = instruction;
        return 1;
    }

    if (((instruction >> 16) & 31) != 31) {
        unsigned count = detour_mips64r6_materialize(source + 4, 31, words);
        words[count++] = instruction ^ 0x20000000;
        return count;
    }

    const auto offset = instruction & 0xffff;
    const unsigned prefix = offset ? 1 : 0;
    uint32_t link;
    if (!detour_mips64r6_encode_address(31, source + 4, destination + (prefix + 1) * 4, link)) {
        if (!entryTrampoline) return 0;
        link = 0x673f0004;
    }
    if (prefix) words[0] = 0x67ff0000 | offset;
    words[prefix] = 0x03e00009;
    words[prefix + 1] = link;
    return prefix + 2;
}

inline unsigned detour_mips64r6_compare_bits(uint32_t instruction)
{
    const auto opcode = instruction >> 26;
    const auto rs = (instruction >> 21) & 31;
    const auto rt = (instruction >> 16) & 31;
    switch (opcode) {
    case 0x08:
    case 0x18:
        return rs ? 16 : 0;
    case 0x06:
    case 0x07:
        return rs && rt && rs != rt ? 16 : 0;
    case 0x16:
    case 0x17:
        return rt ? 16 : 0;
    case 0x36:
    case 0x3e:
        return rs ? 21 : 0;
    default:
        return 0;
    }
}

inline bool detour_mips64r6_compare_target(uint32_t instruction, uint64_t source, uint64_t &target)
{
    const auto bits = detour_mips64r6_compare_bits(instruction);
    if (!bits || (source & 3)) return false;
    const uint32_t sign = UINT32_C(1) << (bits - 1);
    const auto offset = static_cast<int64_t>((instruction & ((sign << 1) - 1)) ^ sign) - sign;
    target = source + 4 + static_cast<uint64_t>(offset * 4);
    return true;
}

inline unsigned detour_mips64r6_copy_condition(uint32_t instruction, unsigned bits, uint32_t slot,
                                             uint64_t destination, uint64_t target, uint32_t (&words)[7])
{
    if (!bits || ((destination | target) & 3)) return 0;
    const uint32_t mask = (UINT32_C(1) << bits) - 1;
    const uint64_t limit = UINT64_C(1) << (bits + 1);
    const uint64_t delta = target - (destination + 4);
    if (delta < limit || delta >= UINT64_C(0) - limit) {
        words[0] = (instruction & ~mask) | (static_cast<uint32_t>(delta >> 2) & mask);
        words[1] = slot;
        return 2;
    }

    uint32_t transfer[7];
    const auto size = detour_mips64r6_copy_transfer(destination + 16, target, transfer);
    if (!size) return 0;
    words[0] = (instruction & ~mask) | 3;
    words[1] = slot;
    words[2] = 0xc8000000 | (size + 1);
    words[3] = 0;
    for (unsigned index = 0; index < size; ++index) words[4 + index] = transfer[index];
    return 4 + size;
}

inline unsigned detour_mips64r6_copy_compare(uint32_t instruction, uint64_t destination,
                                           uint64_t target, uint32_t (&words)[7])
{
    return detour_mips64r6_copy_condition(instruction, detour_mips64r6_compare_bits(instruction), 0,
                                         destination, target, words);
}

inline unsigned detour_mips64r6_copy_fp_zero(uint32_t instruction, uint32_t relocatedSlot,
                                           uint64_t destination, uint64_t target, uint32_t (&words)[7])
{
    const auto format = instruction & 0xffe00000;
    if (format != 0x45200000 && format != 0x45a00000) return 0;
    return detour_mips64r6_copy_condition(instruction, 16, relocatedSlot, destination, target, words);
}

inline bool detour_mips64r6_is_compact_link(uint32_t instruction)
{
    const auto rs = (instruction >> 21) & 31;
    const auto rt = (instruction >> 16) & 31;
    if (!rt) return false;
    switch (instruction >> 26) {
    case 0x08:
    case 0x18:
        return !rs;
    case 0x06:
    case 0x07:
        return !rs || rs == rt;
    default:
        return false;
    }
}

constexpr unsigned DETOUR_MIPS64R6_RELOCATE_MAX_WORDS = 18;

inline unsigned detour_mips64r6_entry_link_transfer(uint64_t target, uint32_t *words)
{
    auto count = detour_mips64r6_materialize(target, 31, words);
    words[count++] = 0x03e00009;
    words[count++] = 0x673f0004;
    return count;
}

inline unsigned detour_mips64r6_copy_compact_link(uint32_t instruction, uint64_t source,
                                                uint64_t destination, uint64_t target,
                                                uint32_t (&words)[DETOUR_MIPS64R6_RELOCATE_MAX_WORDS], bool entryTrampoline = false)
{
    if (!detour_mips64r6_is_compact_link(instruction) || ((source | destination | target) & 3)) return 0;
    uint32_t link[6];
    const auto count = detour_mips64r6_materialize(source + 4, 31, link);
    const auto taken = 4 + count;
    const auto transfer = taken + count;
    uint32_t branch[7];
    const auto size = detour_mips64r6_copy_transfer(destination + transfer * 4, target, branch);
    if (!size) {
        if (!entryTrampoline) return 0;
        constexpr unsigned targetStart = 5;
        const auto end = targetStart + detour_mips64r6_entry_link_transfer(target, words + targetStart);
        words[0] = (instruction & 0xffff0000) | (targetStart - 1);
        words[1] = 0;
        words[2] = 0x673f0004;
        words[3] = 0xc8000000 | (end - 4);
        words[4] = 0;
        return end;
    }
    if (transfer + size > DETOUR_MIPS64R6_RELOCATE_MAX_WORDS) return 0;

    words[0] = (instruction & 0xffff0000) | (taken - 1);
    words[1] = 0;
    for (unsigned index = 0; index < count; ++index) {
        words[2 + index] = link[index];
        words[taken + index] = link[index];
    }
    words[2 + count] = 0xc8000000 | (count + size + 1);
    words[3 + count] = 0;
    for (unsigned index = 0; index < size; ++index) words[transfer + index] = branch[index];
    return transfer + size;
}
