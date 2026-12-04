#pragma once

#include "mips64r6_compact.h"

inline bool detour_mips64r6_plain(uint32_t instruction)
{
    const auto opcode = instruction >> 26;
    if (opcode == 0) {
        switch (instruction & 63) {
        case 0x00: case 0x02: case 0x03: case 0x04: case 0x06: case 0x07:
        case 0x0f: case 0x14: case 0x16: case 0x17:
        case 0x21: case 0x23: case 0x24: case 0x25: case 0x26: case 0x27:
        case 0x2a: case 0x2b: case 0x2d: case 0x2f:
        case 0x38: case 0x3a: case 0x3b: case 0x3c: case 0x3e: case 0x3f:
            return true;
        default:
            return false;
        }
    }
    return (opcode >= 0x09 && opcode <= 0x0f) || opcode == 0x19 ||
        (opcode >= 0x20 && opcode <= 0x21) || (opcode >= 0x23 && opcode <= 0x27) ||
        opcode == 0x28 || opcode == 0x29 || opcode == 0x2b || opcode == 0x37 || opcode == 0x3f;
}

inline bool detour_mips64r6_jalr(uint32_t instruction)
{
    const auto opcode = instruction & 0xfc1f07ff;
    return opcode == 0x00000009 || opcode == 0x00000409;
}

inline bool detour_mips64r6_jump_target(uint32_t instruction, uint64_t source, uint64_t &target)
{
    const auto opcode = instruction >> 26;
    if ((opcode != 2 && opcode != 3) || (source & 3)) return false;
    target = ((source + 4) & ~UINT64_C(0x0fffffff)) | ((instruction & 0x03ffffff) << 2);
    return true;
}

inline bool detour_mips64r6_delayed_integer(uint32_t instruction)
{
    const auto opcode = instruction >> 26;
    const auto selector = (instruction >> 16) & 31;
    return opcode == 4 || opcode == 5 || ((opcode == 6 || opcode == 7) && !selector) ||
        (opcode == 1 && selector <= 1);
}

inline bool detour_mips64r6_bal(uint32_t instruction)
{
    return (instruction & 0xffff0000) == 0x04110000;
}

inline bool detour_mips64r6_nal(uint32_t instruction)
{
    return (instruction & 0xffff0000) == 0x04100000;
}

inline bool detour_mips64r6_cop2_branch(uint32_t instruction)
{
    const auto format = instruction & 0xffe00000;
    return format == 0x49200000 || format == 0x49a00000;
}

inline unsigned detour_mips64r6_source_words(uint32_t instruction)
{
    const auto format = instruction & 0xffe00000;
    const bool msa = (instruction & 0xff600000) == 0x45600000 || (instruction & 0xff000000) == 0x47000000;
    const auto opcode = instruction >> 26;
#ifdef DETOURS_MIPS64_R6_COP2
    if (detour_mips64r6_cop2_branch(instruction)) return 2;
#endif
    return format == 0x45200000 || format == 0x45a00000 || msa ||
        detour_mips64r6_jalr(instruction) || detour_mips64r6_delayed_integer(instruction) ||
        detour_mips64r6_bal(instruction) || detour_mips64r6_nal(instruction) ||
        opcode == 2 || opcode == 3 ? 2 : 1;
}

using DetourMips64r6Words = uint32_t[DETOUR_MIPS64R6_RELOCATE_MAX_WORDS];

inline bool detour_mips64r6_relocate_slot(uint32_t &slot, uint64_t source, uint64_t destination)
{
    if (detour_mips64r6_plain(slot) || detour_mips64r6_reencode_pcrel(slot, source, destination, slot)) return true;
    DetourMips64r6PcRelative decoded;
    if ((destination & 3) || !detour_mips64r6_decode_pcrel(slot, source, decoded) || !decoded.load ||
        !detour_mips64r6_absolute_load_address(decoded.target)) return false;
    slot = decoded.load | (((slot >> 21) & 31) << 16) | (decoded.target & 0xffff);
    return true;
}

inline bool detour_mips64r6_reencode_address_slot(uint32_t &slot, uint64_t source, uint64_t destination)
{
    DetourMips64r6PcRelative decoded;
    if (!detour_mips64r6_decode_pcrel(slot, source, decoded) || decoded.load) return false;
    return detour_mips64r6_encode_address((slot >> 21) & 31, decoded.target, destination, slot);
}

inline bool detour_mips64r6_jalr_entry_address(uint32_t branch, uint32_t slot, uint64_t entry, uint32_t &word)
{
    DetourMips64r6PcRelative relative;
    if (!detour_mips64r6_jalr(branch) || !detour_mips64r6_decode_pcrel(slot, entry + 4, relative) || relative.load) return false;
    const unsigned link = (branch >> 11) & 31;
    const unsigned dest = (slot >> 21) & 31;
    const auto encode = [&](unsigned base, uint64_t value) {
        const uint64_t delta = relative.target - value;
        if (delta + 32768 >= 65536) return false;
        word = 0x64000000 | (base << 21) | (dest << 16) | static_cast<uint16_t>(delta);
        return true;
    };
    return (link != 25 && encode(25, entry)) || (link && encode(link, entry + 8));
}

inline unsigned detour_mips64r6_expand_address_slot(uint32_t slot, uint64_t source, uint32_t *output)
{
    DetourMips64r6PcRelative decoded;
    if (!detour_mips64r6_decode_pcrel(slot, source, decoded) || decoded.load) return 0;
    const auto reg = (slot >> 21) & 31;
    if (reg) return detour_mips64r6_materialize(decoded.target, reg, output);
    output[0] = 0;
    return 1;
}

inline unsigned detour_mips64r6_expand_condition_slot(uint32_t instruction, uint32_t slot,
                                                      uint64_t source, uint64_t destination,
                                                      uint64_t target, DetourMips64r6Words &output)
{
    uint32_t expanded[DETOUR_MIPS64R6_PCREL_MAX_WORDS];
    const auto size = detour_mips64r6_expand_address_slot(slot, source + 4, expanded);
    if (!size) return 0;
    if (target == source + 4) {
        output[0] = (instruction & 0xffff0000) | 1;
        output[1] = 0;
        for (unsigned index = 0; index < size; ++index) output[2 + index] = expanded[index];
        return size + 2;
    }
    const auto taken = size + 4;
    const auto transfer = taken + size;
    uint32_t jump[7];
    const auto jumpSize = detour_mips64r6_copy_transfer(destination + transfer * 4, target, jump);
    if (!jumpSize || transfer + jumpSize > DETOUR_MIPS64R6_RELOCATE_MAX_WORDS) return 0;

    output[0] = (instruction & 0xffff0000) | (taken - 1);
    output[1] = 0;
    for (unsigned index = 0; index < size; ++index) {
        output[2 + index] = expanded[index];
        output[taken + index] = expanded[index];
    }
    output[taken - 2] = 0xc8000000 | (size + jumpSize + 1);
    output[taken - 1] = 0;
    for (unsigned index = 0; index < jumpSize; ++index) output[transfer + index] = jump[index];
    return transfer + jumpSize;
}

inline bool detour_mips64r6_load_from_register(uint32_t instruction, uint64_t pc, unsigned reg, uint64_t base, uint32_t &word)
{
    DetourMips64r6PcRelative relative;
    return detour_mips64r6_decode_pcrel(instruction, pc, relative) &&
        detour_mips64r6_encode_base_load(relative, (instruction >> 21) & 31, reg, base, word);
}

inline bool detour_mips64r6_entry_slot_load(uint32_t branch, uint32_t slot, uint64_t entry, uint32_t &word)
{
    const unsigned dest = (slot >> 21) & 31;
    unsigned link = 0;
    if (detour_mips64r6_jalr(branch)) {
        link = (branch >> 11) & 31;
        if (link && link == ((branch >> 21) & 31)) return false;
    } else if ((branch >> 26) == 3 || detour_mips64r6_bal(branch) || detour_mips64r6_nal(branch)) {
        link = 31;
    }
    if (dest != 25 && link != 25 && detour_mips64r6_load_from_register(slot, entry + 4, 25, entry, word)) return true;
    if (link && dest != link && detour_mips64r6_load_from_register(slot, entry + 4, link, entry + 8, word)) return true;
    uint64_t target;
    const unsigned offset = branch & 0xffff;
    const bool singleSlot = detour_mips64r6_jump_target(branch, entry, target) ? target != entry && target != entry + 4 :
        detour_mips64r6_nal(branch) || (!detour_mips64r6_jalr(branch) && detour_mips64r6_source_words(branch) == 2 &&
                                        offset != 0xffff && offset != 0);
    if (!singleSlot) return false;
    if (dest == 25) return detour_mips64r6_load_from_register(slot, entry + 4, 25, entry, word);
    return link && dest == link && detour_mips64r6_load_from_register(slot, entry + 4, link, entry + 8, word);
}

inline unsigned detour_mips64r6_relocate(uint32_t instruction, uint32_t slot, uint64_t source,
                                        uint64_t destination, DetourMips64r6Words &output, bool entryTrampoline = false)
{
    if ((source | destination) & 3) return 0;
    const auto relocateSlot = [&](uint64_t slotPc) {
        return detour_mips64r6_relocate_slot(slot, source + 4, slotPc) ||
            (entryTrampoline && detour_mips64r6_entry_slot_load(instruction, slot, source, slot));
    };
    if (detour_mips64r6_plain(instruction)) {
        output[0] = instruction;
        return 1;
    }
    if (detour_mips64r6_jalr(instruction)) {
        const auto link = (instruction >> 11) & 31;
        const auto base = (instruction >> 21) & 31;
        if (link && link == base) return 0;
        unsigned count = link ? detour_mips64r6_materialize(source + 8, link, output) : 0;
        const auto slotAddress = destination + (count + 1) * 4;
        if (!relocateSlot(slotAddress)) {
            if (base && ((slot >> 21) & 31) == base) {
                if (!detour_mips64r6_reencode_address_slot(slot, source + 4, slotAddress) &&
                    !(entryTrampoline && detour_mips64r6_jalr_entry_address(instruction, slot, source, slot))) return 0;
            } else {
                const auto expanded = detour_mips64r6_expand_address_slot(slot, source + 4, output + count);
                if (!expanded) return 0;
                count += expanded;
                slot = 0;
            }
        }
        output[count++] = instruction & ~0xf800u;
        output[count++] = slot;
        return count;
    }
    if ((instruction >> 26) == 0x3b) {
        if (detour_mips64r6_reencode_pcrel(instruction, source, destination, output[0])) return 1;
        uint32_t expanded[DETOUR_MIPS64R6_PCREL_MAX_WORDS];
        const auto count = detour_mips64r6_expand_pcrel(instruction, source, expanded, entryTrampoline);
        for (unsigned index = 0; index < count; ++index) output[index] = expanded[index];
        return count;
    }

    uint32_t words[7];
    uint64_t target;
    unsigned count;
    if (detour_mips64r6_bal(instruction) || detour_mips64r6_nal(instruction)) {
        count = detour_mips64r6_materialize(source + 8, 31, output);
        const bool branch = detour_mips64r6_bal(instruction);
        if (branch && !(instruction & 0xffff)) {
            if (!relocateSlot(destination + (count + 1) * 4)) {
                const auto expanded = detour_mips64r6_expand_address_slot(slot, source + 4, output + count);
                return expanded ? count + expanded : 0;
            }
            output[count++] = 0x10000000;
            output[count++] = slot;
            return count;
        }
        DetourMips64r6PcRelative relativeSlot;
        const bool loadSlot = detour_mips64r6_decode_pcrel(slot, source + 4, relativeSlot) && relativeSlot.load;
        if (loadSlot) {
            if (!relocateSlot(destination + (count + 1) * 4)) return 0;
            output[count++] = 0x10000001;
            output[count++] = slot;
        } else if (relocateSlot(destination + count * 4)) {
            output[count++] = slot;
        } else {
            const auto expanded = detour_mips64r6_expand_address_slot(slot, source + 4, output + count);
            if (!expanded) return 0;
            count += expanded;
        }
        if (branch) {
            const auto offset = static_cast<int64_t>((instruction & 0xffff) ^ 0x8000) - 0x8000;
            target = source + 4 + static_cast<uint64_t>(offset * 4);
            if (target == source) target = destination;
            const auto size = detour_mips64r6_copy_transfer(destination + count * 4, target, words);
            if (!size) return 0;
            for (unsigned index = 0; index < size; ++index) output[count++] = words[index];
        }
        return count;
    }
    if (detour_mips64r6_jump_target(instruction, source, target)) {
        const bool targetsSlot = target == source + 4;
        count = (instruction >> 26) == 3 ? detour_mips64r6_materialize(source + 8, 31, output) : 0;
        if (target == source) target = destination;
        const auto jump = destination + count * 4;
        if (targetsSlot) target = jump + 4;
        const bool sameRegion = !((target ^ (jump + 4)) >> 28);
        DetourMips64r6PcRelative relativeSlot;
        if (!sameRegion && detour_mips64r6_decode_pcrel(slot, source + 4, relativeSlot) && relativeSlot.load) {
            if (!relocateSlot(jump + 4) ||
                !detour_mips64r6_copy_compact26(0xc8000000, source, jump + 8, target, words)) return 0;
            output[count++] = 0x10000001;
            output[count++] = slot;
            output[count++] = words[0];
            return count;
        }
        if (relocateSlot(jump + (sameRegion ? 4 : 0))) {
            if (sameRegion) {
                output[count++] = 0x08000000 | ((target >> 2) & 0x03ffffff);
                output[count++] = slot;
                return count;
            }
            output[count++] = slot;
        } else {
            const auto expanded = detour_mips64r6_expand_address_slot(slot, source + 4, output + count);
            if (!expanded) return 0;
            count += expanded;
            if (targetsSlot) return count;
        }
        const auto transfer = destination + count * 4;
        if (!((target ^ (transfer + 4)) >> 28)) {
            output[count++] = 0x08000000 | ((target >> 2) & 0x03ffffff);
            output[count++] = 0;
        } else {
            if (!detour_mips64r6_copy_compact26(0xc8000000, source, transfer, target, words)) return 0;
            output[count++] = words[0];
        }
        return count;
    } else if (detour_mips64r6_compact26_target(instruction, source, target)) {
        count = (instruction >> 26) == 0x3a ? detour_mips64r6_materialize(source + 4, 31, output) : 0;
        const auto size = detour_mips64r6_copy_transfer(destination + count * 4,
                                                        entryTrampoline && target == source ? destination : target, words);
        if (!size) {
            if (!entryTrampoline || !count) return 0;
            return detour_mips64r6_entry_link_transfer(target, output);
        }
        for (unsigned index = 0; index < size; ++index) output[count + index] = words[index];
        return count + size;
    } else if (detour_mips64r6_compare_target(instruction, source, target)) {
        count = detour_mips64r6_copy_compare(instruction, destination, entryTrampoline && target == source ? destination : target, words);
    } else if (detour_mips64r6_is_compact_link(instruction)) {
        const auto offset = static_cast<int64_t>((instruction & 0xffff) ^ 0x8000) - 0x8000;
        target = source + 4 + static_cast<uint64_t>(offset * 4);
        return detour_mips64r6_copy_compact_link(instruction, source, destination,
                                                 entryTrampoline && target == source ? destination : target, output, entryTrampoline);
    } else if (detour_mips64r6_source_words(instruction) == 2) {
        const auto offset = static_cast<int64_t>((instruction & 0xffff) ^ 0x8000) - 0x8000;
        target = source + 4 + static_cast<uint64_t>(offset * 4);
        const bool targetsSlot = target == source + 4;
        if (target == source) target = destination;
        if (!relocateSlot(destination + 4)) {
            return detour_mips64r6_expand_condition_slot(instruction, slot, source, destination, target, output);
        }
        if (targetsSlot) target = destination + 4;
        count = detour_mips64r6_copy_condition(instruction, 16, slot, destination, target, words);
    } else {
        count = detour_mips64r6_copy_indirect_compact(instruction, source, destination, words, entryTrampoline);
    }
    for (unsigned index = 0; index < count; ++index) output[index] = words[index];
    return count;
}

inline unsigned detour_mips64r6_relocate_entry(uint32_t instruction, uint32_t slot, uint64_t entry,
                                              uint64_t destination, DetourMips64r6Words &output)
{
    return detour_mips64r6_relocate(instruction, slot, entry, destination, output, true);
}
