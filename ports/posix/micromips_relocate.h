#pragma once

#include <stdint.h>

inline uint32_t detour_micromips_pic_word(uint16_t first, uint16_t last)
{
    const unsigned major = first >> 10;
    const unsigned base = first & 31u;
    const unsigned reg = (first >> 5) & 31u;
    if (major == 0x36 || (major == 0x17 && reg != 25)) {
        return (major == 0x36 ? 0xfc000000u : 0x64000000u) | (base << 21) | (reg << 16) | last;
    }
    if ((first & 0xffe0) == 0x41a0 && base != 25) return 0x3c000000u | (base << 16) | last;
    if (major == 0x16 && (last & 0x7ff) == 0x150 && (last >> 11) != 25) {
        return (base << 21) | (reg << 16) | (last & 0xf800) | 0x2d;
    }
    return 0;
}

template <unsigned capacity>
inline unsigned detour_micromips_copy_i16(const uint16_t (&input)[2], uint64_t source, uint64_t destination,
                                          uint16_t (&output)[capacity], uint64_t *branchTarget)
{
    static_assert(capacity >= 2);
    const int offset = static_cast<int>(input[1] ^ 0x8000u) - 0x8000;
    const auto target = source + 4 + 2 * offset;
    const auto delta = target - (destination + 4);
    if ((delta & 1) || delta + 65536 >= 131072) return 0;
    *branchTarget = target;
    output[0] = input[0];
    output[1] = static_cast<uint16_t>(delta >> 1);
    return 2;
}
