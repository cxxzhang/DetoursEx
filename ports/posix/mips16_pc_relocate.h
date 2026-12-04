#pragma once

#include "mips16_relocate.h"

inline bool detour_compressed_word_pc(uint64_t pc)
{
    return pc <= INT32_MAX || pc >= UINT64_MAX - INT32_MAX;
}

struct DetourMips16Pc {
    unsigned field;
    bool wide;
    unsigned loadBytes;
    uint64_t value;
};

inline bool detour_mips16_pc(const uint16_t (&input)[2], unsigned length, uint64_t pc, DetourMips16Pc &result)
{
    const uint16_t opcode = input[length - 1];
    result.loadBytes = (opcode & 0xf800) == 0xb000 ? 4 : (opcode & 0xff00) == 0xfc00 ? 8 : 0;
    result.wide = (opcode & 0xff00) == 0xfe00 || result.loadBytes == 8;
    if (!result.loadBytes && !result.wide && ((opcode & 0xf800) != 0x0800 || !detour_compressed_word_pc(pc))) return false;
    if (!result.wide && length == 2 && (opcode & 0xe0)) return false;
    result.field = (opcode >> (result.wide ? 5 : 8)) & 7;
    const unsigned scale = result.loadBytes == 8 ? 8 : 4;
    const int offset = length == 2 ? static_cast<int16_t>(detour_mips16_extended_immediate(input[0], opcode)) :
                                    static_cast<int>((opcode & (result.wide ? 31 : 255)) * scale);
    result.value = (pc & ~uint64_t(scale - 1)) + offset;
    if (!result.wide && !result.loadBytes) result.value = static_cast<int32_t>(result.value);
    return true;
}

inline bool detour_mips16_entry_pc_slot(uint16_t halfword, uint64_t pc, uint64_t entry, uint32_t &word,
                                       DetourMips16Pc &relative)
{
    const uint16_t input[2] = {halfword, 0};
    if (!detour_mips16_pc(input, 1, pc, relative)) return false;
    const uint64_t base = entry + 1;
    const uint64_t delta = !relative.loadBytes && !relative.wide ?
        static_cast<uint64_t>(static_cast<int32_t>(relative.value - base)) : relative.value - base;
    if (delta + 32768 >= 65536) return false;
    const unsigned reg = relative.field < 2 ? relative.field + 16 : relative.field;
    const uint32_t opcode = relative.loadBytes == 8 ? 0xdc000000 : relative.loadBytes ? 0x8c000000 :
                            relative.wide ? 0x64000000 : 0x24000000;
    word = opcode | (25u << 21) | (reg << 16) | static_cast<uint16_t>(delta);
    return true;
}

inline unsigned detour_mips16_copy_pc(const DetourMips16Pc &relative, unsigned length, uint64_t dest, uint16_t (&words)[14])
{
    const auto encode = [](uint16_t *output, unsigned opcode, uint16_t immediate) {
        output[0] = 0xf000 | ((immediate >> 11) & 31) | (immediate & 0x7e0);
        output[1] = opcode | (immediate & 31);
    };
    uint64_t value = relative.value;
    const unsigned field = relative.field;
    if (relative.loadBytes || relative.wide || detour_compressed_word_pc(dest)) {
        const unsigned opcode = relative.wide ? (relative.loadBytes ? 0xfc00 : 0xfe00) | (field << 5) :
                                                (relative.loadBytes ? 0xb000 : 0x0800) | (field << 8);
        const unsigned scale = relative.loadBytes == 8 ? 8 : 4;
        auto delta = value - (dest & ~uint64_t(scale - 1));
        if (!relative.wide && !relative.loadBytes) delta = static_cast<int32_t>(delta);
        if (length == 1 && !(delta & (scale - 1)) && delta / scale <= (relative.wide ? 31u : 255u)) {
            words[0] = opcode | (delta / scale);
            return 1;
        }
        if (delta + 32768 < 65536) {
            encode(words, opcode, static_cast<uint16_t>(delta));
            return 2;
        }
    }
    if (relative.loadBytes) return 0;
    uint16_t digits[3];
    unsigned count = 0;
    while (value > 0xffff && count < 3) {
        digits[count++] = static_cast<uint16_t>(value);
        value = (value >> 16) + ((value >> 15) & 1);
    }
    encode(words, 0x6800 | (field << 8), static_cast<uint16_t>(value));
    unsigned used = 2;
    while (count) {
        words[used++] = 0xf400;
        words[used++] = 0x3001 | (field << 8) | (field << 5);
        if (const auto digit = digits[--count]) {
            encode(words + used, 0xfd00 | (field << 5), digit);
            used += 2;
        }
    }
    return used;
}
