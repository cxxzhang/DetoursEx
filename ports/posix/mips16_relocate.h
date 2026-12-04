#pragma once

#include <stdint.h>

inline uint64_t detour_mips16_call_target(const uint16_t *input, uint64_t pc)
{
    const uint64_t index = ((input[0] & 31u) << 21) | ((input[0] & 0x3e0u) << 11) | input[1];
    return ((pc + 4) & ~UINT64_C(0xfffffff)) | (index << 2);
}

inline uint16_t detour_mips16_extended_immediate(uint16_t prefix, uint16_t opcode)
{
    return ((prefix & 31u) << 11) | (prefix & 0x7e0u) | (opcode & 31u);
}

inline unsigned detour_mips16_branch_bits(uint16_t instruction)
{
    switch (instruction >> 11) {
    case 2: return 11;
    case 4: case 5: return 8;
    case 12: return (instruction & 0x0700) <= 0x0100 ? 8 : 0;
    default: return 0;
    }
}

template <unsigned capacity>
inline unsigned detour_mips16_copy_branch(const uint16_t *input, unsigned available, uint64_t source,
                                         uint64_t destination, uint16_t (&output)[capacity], uint64_t *branchTarget = nullptr)
{
    static_assert(capacity >= 2);
    if (!available || !input || ((source | destination) & 1)) return 0;
    const uint16_t first = input[0];
    const bool extended = (first >> 11) == 30;
    if (extended && available < 2) return 0;
    const uint16_t opcode = extended ? input[1] : first;
    const auto bits = detour_mips16_branch_bits(opcode);
    if (!bits) return 0;
    const unsigned mask = (1u << bits) - 1;
    if (extended && (opcode & mask & ~31u)) return 0;
    const unsigned immediate = extended ? detour_mips16_extended_immediate(first, opcode) : opcode & mask;
    const unsigned sign = extended ? 0x8000 : (mask + 1) / 2;
    const auto offset = static_cast<int>(immediate ^ sign) - static_cast<int>(sign);
    const uint64_t target = source + (extended ? 4 : 2) + offset * 2;
    if (branchTarget) *branchTarget = target;
    const uint64_t delta = target - (destination + 2);
    const uint64_t limit = mask + 1;
    if (!extended && (delta < limit || delta >= uint64_t{0} - limit)) {
        output[0] = static_cast<uint16_t>((opcode & ~mask) | ((delta >> 1) & mask));
        return 1;
    }
    const uint64_t longDelta = target - (destination + 4);
    if (longDelta >= 65536 && longDelta < uint64_t{0} - 65536) return 0;
    const auto encoded = static_cast<uint16_t>(longDelta >> 1);
    output[0] = static_cast<uint16_t>(0xf000 | (encoded >> 11) | (encoded & 0x7e0));
    output[1] = static_cast<uint16_t>((opcode & ~mask) | (encoded & 31));
    return 2;
}

inline bool detour_mips16_copy_short_branch(uint16_t instruction, uint64_t source,
                                           uint64_t destination, uint16_t &output)
{
    uint16_t words[2];
    if (detour_mips16_copy_branch(&instruction, 1, source, destination, words) != 1) return false;
    output = words[0];
    return true;
}
