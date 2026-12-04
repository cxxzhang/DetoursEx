#pragma once

#include <stdint.h>

struct DetourMips64r6PcRelative
{
    uint64_t target;
    uint64_t baseMask;
    uint32_t mask;
    unsigned shift;
    uint32_t load;
};

inline bool detour_mips64r6_decode_pcrel(uint32_t instruction, uint64_t source,
                                       DetourMips64r6PcRelative &decoded)
{
    if ((instruction >> 26) != 0x3b || (source & 3)) return false;

    const auto selector = (instruction >> 16) & 31;
    unsigned bits = 19;
    unsigned shift = 2;
    uint64_t baseMask = UINT64_MAX;
    uint32_t load = 0;
    if (selector >= 30) {
        bits = 16;
        shift = 16;
        if (selector == 31) baseMask = ~UINT64_C(0xffff);
    } else if (selector >= 24) {
        if (selector >= 28) return false;
        bits = 18;
        shift = 3;
        baseMask = ~UINT64_C(7);
        load = 0xdc000000;
    } else if (selector >= 8) {
        load = selector < 16 ? 0x8c000000 : 0x9c000000;
    }

    const uint32_t sign = UINT32_C(1) << (bits - 1);
    const uint32_t mask = (sign << 1) - 1;
    const auto immediate = static_cast<int64_t>((instruction & mask) ^ sign) - sign;
    const uint64_t unit = UINT64_C(1) << shift;
    decoded = {(source & baseMask) + static_cast<uint64_t>(immediate) * unit, baseMask, mask, shift, load};
    return true;
}

inline bool detour_mips64r6_load_overlaps(uint32_t instruction, uint64_t source, uint64_t patch, unsigned bytes)
{
    DetourMips64r6PcRelative decoded;
    if (!detour_mips64r6_decode_pcrel(instruction, source, decoded) || !decoded.load) return false;
    const uint64_t width = decoded.load == 0xdc000000 ? 8 : 4;
    return decoded.target >= patch ? decoded.target - patch < bytes : patch - decoded.target < width;
}

inline bool detour_mips64r6_reencode_pcrel(uint32_t instruction, uint64_t source,
                                         uint64_t destination, uint32_t &relocated)
{
    DetourMips64r6PcRelative decoded;
    if ((destination & 3) || !detour_mips64r6_decode_pcrel(instruction, source, decoded)) return false;
    const uint64_t unit = UINT64_C(1) << decoded.shift;
    const uint64_t delta = decoded.target - (destination & decoded.baseMask);
    const uint64_t limit = ((decoded.mask + 1) >> 1) * unit;
    if ((delta & (unit - 1)) || (delta >= limit && delta < UINT64_C(0) - limit)) return false;
    relocated = (instruction & ~decoded.mask) | (static_cast<uint32_t>(delta >> decoded.shift) & decoded.mask);
    return true;
}

inline bool detour_mips64r6_encode_address(uint32_t reg, uint64_t target, uint64_t destination, uint32_t &output)
{
    const auto instruction = 0xec000000 | (reg << 21);
    if (detour_mips64r6_reencode_pcrel(instruction, target, destination, output)) return true;
    if (!(target & 0xffff) &&
        detour_mips64r6_reencode_pcrel(instruction | 0x001f0000, target, destination, output)) return true;
    return detour_mips64r6_reencode_pcrel(instruction | 0x001e0000, target, destination, output);
}

constexpr unsigned DETOUR_MIPS64R6_PCREL_MAX_WORDS = 7;

inline bool detour_mips64r6_absolute_load_address(uint64_t address)
{
    return address <= 0x7fff || address >= UINT64_MAX - 0x7fff;
}

inline unsigned detour_mips64r6_materialize(uint64_t value, uint32_t reg, uint32_t *words)
{
    const uint32_t rt = reg << 16;
    const uint32_t rs = reg << 21;
    unsigned count = 0;
    words[count++] = 0x3c000000 | rt | (value >> 48);
    words[count++] = 0x34000000 | rs | rt | ((value >> 32) & 0xffff);
    for (unsigned shift = 16;; shift -= 16) {
        words[count++] = 0x438 | rt | (reg << 11);
        const auto chunk = (value >> shift) & 0xffff;
        if (chunk) words[count++] = 0x34000000 | rs | rt | chunk;
        if (!shift) break;
    }
    return count;
}

inline bool detour_mips64r6_encode_base_load(const DetourMips64r6PcRelative &relative, unsigned dest,
                                           unsigned reg, uint64_t base, uint32_t &word)
{
    const uint64_t delta = relative.target - base;
    if (!relative.load || delta + 32768 >= 65536) return false;
    word = relative.load | (reg << 21) | (dest << 16) | static_cast<uint16_t>(delta);
    return true;
}

inline unsigned detour_mips64r6_expand_pcrel(uint32_t instruction, uint64_t source,
                                            uint32_t (&words)[DETOUR_MIPS64R6_PCREL_MAX_WORDS], bool entryTrampoline = false)
{
    DetourMips64r6PcRelative decoded;
    if (!detour_mips64r6_decode_pcrel(instruction, source, decoded)) return 0;
    const auto reg = (instruction >> 21) & 31;
    if (decoded.load && detour_mips64r6_absolute_load_address(decoded.target)) {
        words[0] = decoded.load | (reg << 16) | (decoded.target & 0xffff);
        return 1;
    }
    if (entryTrampoline && detour_mips64r6_encode_base_load(decoded, reg, 25, source, words[0])) return 1;
    if (!reg) {
        if (decoded.load) return 0;
        words[0] = 0;
        return 1;
    }

    unsigned count = detour_mips64r6_materialize(decoded.target, reg, words);
    if (decoded.load) words[count++] = decoded.load | (reg << 21) | (reg << 16);
    return count;
}
