#pragma once

#include <stdint.h>
#include <string.h>

#if !defined(__MIPSEL__) || !defined(__mips64) || \
    !defined(__mips_isa_rev) || (__mips_isa_rev >= 6 && !defined(DETOURS_MIPS64_R6_EXPERIMENTAL))
#error MIPS detours require little-endian MIPS64 with delay slots
#endif

#if !defined(__mips_hard_float) && !(defined(DETOURS_MIPS64_OCTEON) && defined(__mips_soft_float) && __mips_isa_rev < 6)
#error Soft-float MIPS64 detours require the experimental Octeon backend
#endif

#if __mips_isa_rev >= 6
#define DETOURS_MIPS64_R6
#include "mips64r6_relocate.h"
#elif defined(DETOURS_MIPS64_R6_EXPERIMENTAL)
#error The experimental R6 backend requires a MIPS64 Release 6 compiler target
#endif

inline ULONG detour_mips64_read(PBYTE address)
{
    ULONG instruction;
    memcpy(&instruction, address, sizeof(instruction));
    return instruction;
}

#if defined(__GLIBC__) && !defined(DETOURS_MIPS64_R6) && !defined(DETOURS_MIPS64_OCTEON)
#define DETOURS_MIPS_COMPRESSED_ENTRY
constexpr size_t DETOUR_MIPS16_PATCH_BYTES = 10;
constexpr size_t DETOUR_COMPRESSED_NEAR_PATCH_BYTES = 4;
constexpr size_t DETOUR_MICROMIPS_SHORT_PATCH_BYTES = 12;
constexpr size_t DETOUR_MICROMIPS_PATCH_BYTES = 16;
constexpr size_t DETOUR_MICROMIPS_RESTORE_BYTES = DETOUR_MICROMIPS_PATCH_BYTES + 6;
struct DetourCompressedEntry
{
    bool micro;
    unsigned nativeBytes;
    unsigned bytes;
    unsigned resumeOffset;
    unsigned count;
    ULONG words[5 * (DETOUR_MIPS16_PATCH_BYTES / 2) + 2];
};
bool detour_compressed_decode_entry(PBYTE source, DetourCompressedEntry &entry);

inline bool detour_compressed_near_reachable(ULONG_PTR entry, ULONG_PTR relay)
{
    const auto delta = relay - (entry + 4);
    return !(delta & 1) && delta + 65536 < 131072;
}

inline bool detour_compressed_near_patch(ULONG_PTR entry, ULONG_PTR relay, bool micro, uint16_t (&patch)[2])
{
    if (!detour_compressed_near_reachable(entry, relay)) return false;
    const auto immediate = static_cast<uint16_t>((relay - (entry + 4)) >> 1);
    patch[0] = micro ? 0x40e0 : 0xf000 | (immediate >> 11) | (immediate & 0x7e0);
    patch[1] = micro ? immediate : 0x1000 | (immediate & 31);
    return true;
}

inline void detour_compressed_patch_entry(PBYTE entry, PBYTE veneer, unsigned bytes, bool micro)
{
    const auto index = reinterpret_cast<ULONG_PTR>(veneer) >> 2;
    if (micro && bytes < DETOUR_MICROMIPS_PATCH_BYTES) {
        const uint16_t patch[] = {0x0f22, 0x0c5f, static_cast<uint16_t>(0xf000 | ((index >> 16) & 0x3ff)),
                                  static_cast<uint16_t>(index), 0x0002, 0xfa90, 0x0c00};
        memcpy(entry, patch, bytes);
        return;
    }
    if (micro) {
        const uint16_t patch[] = {0x0002, 0xca90, 0x001f, 0x1290, static_cast<uint16_t>(0xf000 | ((index >> 16) & 0x3ff)),
                                  static_cast<uint16_t>(index), 0x0002, 0xfa90, 0x0c00, 0x0c00, 0x0c00};
        static_assert(sizeof(patch) == DETOUR_MICROMIPS_RESTORE_BYTES);
        memcpy(entry, patch, bytes);
        return;
    }
    const uint16_t patch[] = {0x653a, 0x675f, static_cast<uint16_t>(0x1c00 | ((index >> 11) & 0x3e0) | ((index >> 21) & 31)),
                              static_cast<uint16_t>(index), 0x65fa, 0x6500, 0x6500};
    memcpy(entry, patch, bytes);
}
#endif

inline bool detour_mips64_syscall_entry(PBYTE entry)
{
    const ULONG instruction = detour_mips64_read(entry);
    const ULONG number = instruction & 0xffff;
    return (instruction >> 16) == 0x2402 && number >= 5000 && number < 6000 &&
        detour_mips64_read(entry + sizeof(ULONG)) == 0x0000000c;
}

inline bool detour_mips64_can_copy(ULONG instruction)
{
    const ULONG opcode = instruction >> 26;
    if (opcode == 0) {
        const ULONG function = instruction & 63;
        const bool conditionalTrap = (function >= 0x30 && function <= 0x34) || function == 0x36;
        return function != 8 && function != 9 && function != 12 && function != 13 && !conditionalTrap;
    }
#if __mips_isa_rev >= 2
    if (opcode == 1) return ((instruction >> 16) & 31) == 31;
#endif
    if (opcode == 17) {
        const ULONG format = (instruction >> 21) & 31;
        return format <= 7 || format == 16 || format == 17 || (format >= 20 && format <= 22);
    }
    if (opcode == 19) {
        const ULONG function = instruction & 63;
        const ULONG format = function & 7;
        return function == 0 || function == 1 || function == 5 || function == 8 || function == 9 ||
            function == 13 || function == 15 || function == 30 ||
            (function >= 32 && (format <= 1 || format == 6));
    }
    if (opcode == 28) return (instruction & 63) != 63;
#ifndef DETOURS_MIPS64_OCTEON
    if (opcode == 30) return (instruction & 0xff80003fu) == 0x7b000007u;
#endif
    return (opcode >= 8 && opcode <= 15) || (opcode >= 24 && opcode <= 27) ||
           opcode == 31 ||
           (opcode >= 32 && opcode <= 63 && opcode != 50 && opcode != 54 &&
            opcode != 58 && opcode != 62);
}

inline void detour_mips64_emit(PBYTE &code, ULONG instruction)
{
    memcpy(code, &instruction, sizeof(instruction));
    code += sizeof(instruction);
}

constexpr size_t DETOUR_MIPS64_LOAD_MAX_BYTES = 6 * sizeof(ULONG);
constexpr size_t DETOUR_MIPS64_TRAMPOLINE_CODE_BYTES = 44 * sizeof(ULONG);
#ifdef DETOURS_MIPS_COMPRESSED_ENTRY
constexpr size_t DETOUR_COMPRESSED_NATIVE_BODY_OFFSET = DETOUR_MIPS64_LOAD_MAX_BYTES + 2 * sizeof(ULONG);
constexpr size_t DETOUR_MIPS16_NATIVE_BODY_BYTES = DETOUR_MIPS64_TRAMPOLINE_CODE_BYTES - DETOUR_COMPRESSED_NATIVE_BODY_OFFSET;
static_assert(sizeof(DetourCompressedEntry::words) + 2 * DETOUR_MIPS64_LOAD_MAX_BYTES + 8 <= DETOUR_MIPS64_TRAMPOLINE_CODE_BYTES);
#endif

inline void detour_mips64_load_address(PBYTE &code, ULONG reg, PBYTE target)
{
    const ULONG_PTR address = reinterpret_cast<ULONG_PTR>(target);
    const ULONG rt = reg << 16;
    const ULONG ori = 0x34000000 | (reg << 21) | rt;
    const ULONG lui = 0x3c000000 | rt;
    const ULONG shiftFields = rt | (reg << 11);
    if (address <= 0xffff) {
        detour_mips64_emit(code, 0x34000000 | rt | address);
        return;
    }
    if (address >= ~ULONG_PTR{0x7fff}) {
        detour_mips64_emit(code, 0x64000000 | rt | (address & 0xffff));
        return;
    }
    if (address <= 0x7fffffff || address >= ~ULONG_PTR{0x7fffffff}) {
        detour_mips64_emit(code, lui | ((address >> 16) & 0xffff));
        if (address & 0xffff) detour_mips64_emit(code, ori | (address & 0xffff));
        return;
    }
    if ((address >> 32 && address <= 0x7fffffffffff && (address & 0xffff0000)) ||
        address >= ~ULONG_PTR{0x7fffffffffff}) {
        detour_mips64_emit(code, lui | ((address >> 32) & 0xffff));
        const auto middle = (address >> 16) & 0xffff;
        if (middle) detour_mips64_emit(code, ori | middle);
        detour_mips64_emit(code, shiftFields | 0x438);
        if (address & 0xffff) detour_mips64_emit(code, ori | (address & 0xffff));
        return;
    }
    unsigned shift = address >> 32 ? 32 : 16;
    if (address >> 48) {
        detour_mips64_emit(code, lui | (address >> 48));
        const auto chunk = (address >> 32) & 0xffff;
        if (chunk) detour_mips64_emit(code, ori | chunk);
    } else {
        detour_mips64_emit(code, 0x34000000 | rt | (address >> shift));
    }
    if (shift == 32 && !(address & 0xffff0000)) {
        detour_mips64_emit(code, shiftFields | 0x3c);
        if (address & 0xffff) detour_mips64_emit(code, ori | (address & 0xffff));
        return;
    }
    for (; shift != 0; shift -= 16) {
        detour_mips64_emit(code, shiftFields | 0x438);
        const auto chunk = (address >> (shift - 16)) & 0xffff;
        if (chunk) detour_mips64_emit(code, ori | chunk);
    }
}

inline void detour_mips64_load_t9(PBYTE &code, PBYTE target)
{
    detour_mips64_load_address(code, 25, target);
}

inline void detour_mips64_jump(PBYTE code, PBYTE target)
{
    detour_mips64_emit(code, 0x08000000 | ((reinterpret_cast<ULONG_PTR>(target) >> 2) & 0x03ffffff));
    detour_mips64_emit(code, 0);
}

inline bool detour_mips64_integer_branch(ULONG opcode, ULONG selector)
{
    return opcode == 4 || opcode == 5 || opcode == 20 || opcode == 21 ||
        (!selector && (opcode == 6 || opcode == 7 || opcode == 22 || opcode == 23)) ||
        (opcode == 1 && (selector <= 3 || (selector >= 16 && selector <= 19)));
}

inline bool detour_mips64_fp_any_branch(ULONG instruction)
{
    const auto encoding = instruction & 0xffe20000;
    return encoding == 0x45200000 || encoding == 0x45400000;
}

inline bool detour_mips64_fp_branch(ULONG instruction)
{
    return (instruction & 0xffe00000) == 0x45000000 || detour_mips64_fp_any_branch(instruction);
}

inline bool detour_mips64_dsp_branch(ULONG instruction)
{
    const auto encoding = instruction & 0xffff0000;
    return encoding == 0x041c0000 || encoding == 0x041d0000;
}

inline bool detour_mips64_cop2_branch(ULONG instruction)
{
    return (instruction & 0xffe00000) == 0x49000000;
}

inline bool detour_mips64_preserve_condition(ULONG instruction)
{
#ifdef DETOURS_MIPS64_R2_COP2
#if __mips_isa_rev < 2
#error R2 COP2 entry trampolines require at least MIPS64 Release 2
#endif
    if (detour_mips64_cop2_branch(instruction)) return true;
#endif
    return detour_mips64_fp_any_branch(instruction) || detour_mips64_dsp_branch(instruction);
}

inline bool detour_mips64_bit_branch(ULONG instruction)
{
#ifdef DETOURS_MIPS64_OCTEON
    return (instruction & 0xcc000000) == 0xc8000000;
#else
    (void)instruction;
    return false;
#endif
}

inline bool detour_mips64_msa_branch(ULONG instruction)
{
    return (instruction & 0xff600000) == 0x45600000 || (instruction & 0xff000000) == 0x47000000;
}

inline bool detour_mips64_relative_branch(ULONG instruction)
{
    return detour_mips64_integer_branch(instruction >> 26, (instruction >> 16) & 31) ||
        (instruction & 0xffe00000) == 0x45000000 || detour_mips64_preserve_condition(instruction) ||
        detour_mips64_bit_branch(instruction) || detour_mips64_msa_branch(instruction);
}

inline ULONG_PTR detour_mips64_static_target(PBYTE source, ULONG instruction)
{
    const auto next = reinterpret_cast<ULONG_PTR>(source) + sizeof(ULONG);
    const ULONG opcode = instruction >> 26;
    if (opcode == 2 || opcode == 3 || opcode == 29) {
        return (next & ~ULONG_PTR{0x0fffffff}) | ((instruction & 0x03ffffff) << 2) | (opcode == 29);
    }
    const LONG offset = (static_cast<LONG>((instruction & 0xffff) ^ 0x8000) - 0x8000) * 4;
    return next + offset;
}

inline bool detour_mips64_encode_transfer(ULONG_PTR next, ULONG_PTR target, ULONG &instruction)
{
    if (target & 3) return false;
    if (!((target ^ next) >> 28)) {
        instruction = 0x08000000 | ((target >> 2) & 0x03ffffff);
        return true;
    }
    const auto delta = static_cast<LONG64>(target - next);
    if (delta < -0x20000 || delta > 0x1fffc || delta % 4) return false;
    instruction = 0x10000000 | (static_cast<ULONG>(delta / 4) & 0xffff);
    return true;
}

inline bool detour_mips64_indirect_branch(ULONG instruction)
{
    return (instruction & 0xfc1ffbffu) == 8 || (instruction & 0xfc1f03ffu) == 9;
}

inline bool detour_mips64_can_relocate_branch(ULONG instruction)
{
    const ULONG opcode = instruction >> 26;
    const ULONG selector = (instruction >> 16) & 31;
    const ULONG base = (instruction >> 21) & 31;
    if (opcode == 0) {
        const ULONG function = instruction & 63;
        const ULONG link = (instruction >> 11) & 31;
        return detour_mips64_indirect_branch(instruction) && (function == 8 || !link || link != base);
    }
    const bool conditionalLink = opcode == 1 && selector >= 16 && selector <= 19;
    if (conditionalLink && base == 31) return false;
    return opcode == 2 || opcode == 3 || opcode == 29 || detour_mips64_relative_branch(instruction);
}

inline bool detour_mips64_jalx_shift(ULONG slot)
{
    const unsigned selector = (slot >> 21) & 31, amount = (slot >> 6) & 31;
#if __mips_isa_rev >= 2
    constexpr unsigned maxRotate = 1;
#else
    constexpr unsigned maxRotate = 0;
#endif
    switch (slot & 63) {
    case 0: case 3: case 0x38: case 0x3b: case 0x3c: case 0x3f: return selector == 0;
    case 2: case 0x3a: case 0x3e: return selector <= maxRotate;
    case 4: case 7: case 0x14: case 0x17: return amount == 0;
    case 6: case 0x16: return amount <= maxRotate;
    default: return false;
    }
}

inline unsigned detour_mips64_jalx_slot_destination(ULONG slot, bool *needsPrefix = nullptr)
{
    const unsigned opcode = slot >> 26;
    const unsigned left = (slot >> 21) & 31, right = (slot >> 16) & 31;
    unsigned dest;
    bool preserveDestination = opcode == 8 || opcode == 24;
#if __mips_isa_rev >= 2
    if (opcode == 31 && (slot & 63) < 8) {
        const unsigned form = slot & 7, low = (slot >> 6) & 31, field = (slot >> 11) & 31;
        preserveDestination = form >= 4;
        if ((!preserveDestination && form != 3 && low + field > 31) ||
            (preserveDestination && form != 5 && low > field)) return 0;
        dest = right;
    } else if (opcode == 31 && !left) {
        switch (slot & 0x7ff) {
        case 0x0a0: case 0x420: case 0x620: case 0x0a4: case 0x164: break;
        default: return 0;
        }
        dest = (slot >> 11) & 31;
        preserveDestination = dest == right;
    } else
#endif
    if (!opcode && detour_mips64_jalx_shift(slot)) {
        dest = (slot >> 11) & 31;
    } else if (!opcode && !(slot & 0x7c0)) {
        switch (slot & 63) {
        case 0x10: case 0x12:
            if (left || right) return 0;
            break;
        case 0x01:
            if (right & 2) return 0;
            preserveDestination = true;
            break;
        case 0x0a: case 0x0b: case 0x20: case 0x22: case 0x2c: case 0x2e: preserveDestination = true; break;
        case 0x21: case 0x23: case 0x24: case 0x25: case 0x26: case 0x27:
        case 0x2a: case 0x2b: case 0x2d: case 0x2f: break;
        default: return 0;
        }
        dest = (slot >> 11) & 31;
    } else if (opcode == 28) {
        switch (slot & 0x7ff) {
        case 0x20: case 0x21: case 0x24: case 0x25: break;
        default: return 0;
        }
        dest = (slot >> 11) & 31;
        if (dest != right) return 0;
    } else if ((opcode >= 8 && opcode <= 14) || (opcode == 15 && !left) || opcode == 24 || opcode == 25) {
        dest = right;
    } else return 0;
    const bool overlap = dest == left || (!opcode && dest == right);
    if (!dest || dest == 29 || dest == 26 || dest == 27 || ((overlap || preserveDestination) && dest == 31)) return 0;
    if (needsPrefix) *needsPrefix = overlap || preserveDestination;
    return dest;
}

inline bool detour_mips64_jalx_fp_operation(ULONG slot)
{
    if ((slot & 0xfc00003fu) == 0x4c00001eu) return true;
    const bool paired = (slot >> 21) == (0x46c00000u >> 21);
    if (!paired && (slot >> 22) != (0x46000000u >> 22)) return false;
    if ((slot & 0x30) == 0x30) return !(slot & (paired ? 0x180 : 0x80));
    const unsigned selector = (slot >> 16) & 31;
    switch (slot & 63) {
    case 0: case 1: case 2: return true;
    case 3: return !paired;
    case 4: return !paired && selector == 0;
    case 24: case 26: case 44: case 45: case 46: case 47: return paired;
    case 5: case 6: case 7: return selector == 0;
    case 17: return !(selector & (paired ? 6 : 2));
    case 18: case 19: return true;
    default: return false;
    }
}

inline bool detour_mips64_jalx_prefix_only(ULONG slot)
{
    const unsigned control = (slot >> 11) & 31;
    switch (slot & 0xffe007ffu) {
    case 0x44400000:
        if (control != 0 && control != 31
#if __mips_isa_rev >= 2
            && control != 25 && control != 26 && control != 28
#endif
            ) return false;
        return ((slot >> 16) & 31) != 31;
    case 0x44c00000:
#if __mips_isa_rev >= 2
        if (control == 25 || control == 26 || control == 28) return true;
#endif
        return control == 31;
    case 0x44000000: case 0x44200000:
#if __mips_isa_rev >= 2
    case 0x44600000:
#endif
        return ((slot >> 16) & 31) != 31;
    case 0x44800000: case 0x44a00000:
#if __mips_isa_rev >= 2
    case 0x44e00000:
#endif
        return true;
    }
    return (slot & 0xfc1ffffdu) == 0x11 || (slot & 0xfc00fff8u) == 0x18 ||
        (slot & 0xfc00fffau) == 0x70000000u || detour_mips64_jalx_fp_operation(slot);
}

inline unsigned detour_mips64_jalx_memory_span(ULONG slot, ULONG_PTR *first = nullptr)
{
    const unsigned opcode = slot >> 26;
    if (((slot >> 16) & 31) == 31 && (opcode < 40 || opcode == 55 || opcode == 56 || opcode == 60)) return 0;
    const auto merge = [first](unsigned width, bool left) {
        if (!first) return width;
        const unsigned offset = *first & (width - 1);
        if (!left) return width - offset;
        *first -= offset;
        return offset + 1;
    };
    switch (opcode) {
    case 32: case 36: case 40: return 1;
    case 33: case 37: case 41: return 2;
    case 35: case 39: case 43: case 49: case 56: case 57: return 4;
    case 53: case 55: case 60: case 61: case 63: return 8;
    case 34: case 42: return merge(4, true);
    case 38: case 46: return merge(4, false);
    case 26: case 44: return merge(8, true);
    case 27: case 45: return merge(8, false);
    default: return 0;
    }
}

inline bool detour_mips64_jalx_pair_valid(PBYTE source, ULONG instruction, ULONG slot, bool hasPrevious)
{
    const auto start = reinterpret_cast<ULONG_PTR>(source) - (hasPrevious ? sizeof(ULONG) : 0);
    const auto target = detour_mips64_static_target(source, instruction) & ~ULONG_PTR{1};
    if (target >= start && target < reinterpret_cast<ULONG_PTR>(source) + 2 * sizeof(ULONG)) return false;
    if (detour_mips64_jalx_memory_span(slot)) {
        const unsigned base = (slot >> 21) & 31;
        const unsigned opcode = slot >> 26;
        if (opcode == 56 || opcode == 60) {
            if (!hasPrevious || base == 31) return false;
            const auto linked = detour_mips64_read(source - sizeof(ULONG));
            if ((linked >> 26) != opcode - 8 || ((linked ^ slot) & 0x03e0ffff) ||
                (base && ((linked >> 16) & 31) == base)) return false;
        }
        if (base != 31 && base != 0 && base != 25) return true;
        const auto end = reinterpret_cast<ULONG_PTR>(source) + 2 * sizeof(ULONG);
        auto data = (base == 31 ? end : base == 25 ? start : 0) + static_cast<short>(slot);
        const auto width = detour_mips64_jalx_memory_span(slot, &data);
        return data - start >= end - start && start - data >= width;
    }
    const auto move = slot & ~0xf800u;
    return !slot || move == 0x03e00025 || move == 0x03e0002d || detour_mips64_jalx_slot_destination(slot) || detour_mips64_jalx_prefix_only(slot);
}

inline bool detour_mips64_copy_branch_pair(PBYTE &code, PBYTE source, ULONG instruction,
                                          PBYTE previousRelocated = nullptr, bool emit = true)
{
    if (!detour_mips64_can_relocate_branch(instruction)) return false;
    const ULONG opcode = instruction >> 26;
    const ULONG selector = (instruction >> 16) & 31;
    const bool jalr = opcode == 0 && (instruction & 63) == 9;
    const bool indirect = jalr || (opcode == 0 && (instruction & 63) == 8);
    const bool direct = opcode == 2 || opcode == 3;
    const bool fpBranch = detour_mips64_fp_branch(instruction);
    const bool preserveCondition = detour_mips64_preserve_condition(instruction);
    const bool conditionalLink = opcode == 1 && selector >= 16 && selector <= 19;
    const bool likely = (opcode >= 20 && opcode <= 23) ||
        ((fpBranch || opcode == 1) && (selector & 2));
    const ULONG slot = detour_mips64_read(source + sizeof(ULONG));
    if (!detour_mips64_can_copy(slot)) return false;
    ULONG linkCode[DETOUR_MIPS64_LOAD_MAX_BYTES / sizeof(ULONG)];
    auto linkStart = reinterpret_cast<PBYTE>(linkCode);
    auto linkEnd = linkStart;
    const auto write = [&](ULONG word) {
        if (emit) detour_mips64_emit(code, word);
        else code += sizeof(ULONG);
    };
    const auto writeLink = [&] {
        if (linkEnd == linkStart) return;
        if (emit) memcpy(code, linkStart, linkEnd - linkStart);
        code += linkEnd - linkStart;
    };
    if (opcode == 29) {
        if (!detour_mips64_jalx_pair_valid(source, instruction, slot, previousRelocated != nullptr)) return false;
        const auto link = source + 2 * sizeof(ULONG);
        const auto target = detour_mips64_static_target(source, instruction);
        const auto move = slot & ~0xf800u;
        const bool copiesLink = move == 0x03e00025 || move == 0x03e0002d;
        bool aluPrefix = false;
        const auto destination = detour_mips64_jalx_slot_destination(slot, &aluPrefix);
        const bool prefixSlot = detour_mips64_jalx_memory_span(slot) != 0 || aluPrefix || detour_mips64_jalx_prefix_only(slot);
        const auto reg = (slot >> 11) & 31;
        if (prefixSlot) detour_mips64_load_address(linkEnd, 31, link);
        else if (copiesLink && reg && reg != 31) detour_mips64_load_address(linkEnd, reg, link);
        const auto writePrefix = [&] {
            writeLink();
            if (prefixSlot) {
                write(0x10000001);
                write(slot);
            }
        };
        const auto next = reinterpret_cast<ULONG_PTR>(code) + (linkEnd - linkStart) + (prefixSlot ? 3 : 1) * sizeof(ULONG);
        if ((slot && !copiesLink && !prefixSlot) || ((target ^ next) >> 28)) {
            const auto scratch = aluPrefix ? 0u : destination;
            ULONG delay = slot;
            if (!scratch) {
                if (!prefixSlot && slot && (!copiesLink || (reg && reg != 31))) return false;
                const auto resume = reinterpret_cast<ULONG_PTR>(link);
                const auto delta = resume - target;
                if (delta + 32768 < 65536) delay = 0x67ff0000 | (delta & 0xffff);
                else if ((resume ^ target) <= 0xffff) delay = 0x3bff0000 | (resume ^ target);
                else return false;
            }
            if (prefixSlot) writePrefix();
            linkEnd = linkStart;
            if (scratch && scratch != 31) detour_mips64_load_address(linkEnd, 31, link);
            writeLink();
            linkEnd = linkStart;
            const unsigned base = scratch ? scratch : 31;
            detour_mips64_load_address(linkEnd, base, reinterpret_cast<PBYTE>(target));
            writeLink();
            write((base << 21) | 8);
            write(delay);
            return true;
        }
        writePrefix();
        write(instruction);
        const bool pad = (next + sizeof(ULONG)) & 7;
        write(0xdfff0000 | (pad ? 4 : 0));
        if (pad) write(0);
        const auto address = reinterpret_cast<ULONG_PTR>(link);
        write(static_cast<ULONG>(address));
        write(static_cast<ULONG>(address >> 32));
        return true;
    }
    if (indirect) {
        const ULONG link = jalr ? (instruction >> 11) & 31 : 0;
        const ULONG base = (instruction >> 21) & 31;
#if __mips_isa_rev >= 2
        if (!link && base && base != 29) {
            const auto slotAddress = reinterpret_cast<ULONG_PTR>(source + sizeof(ULONG));
            const auto toggleTarget = [&] {
                for (unsigned shift = 0; shift < 64; shift += 16) {
                    write(0x38000000 | (base << 21) | (base << 16) | ((slotAddress >> shift) & 0xffff));
                    write(0x0020043a | (base << 16) | (base << 11));
                }
            };
            const auto loadBase = [&](PBYTE address) {
                auto loadEnd = linkStart;
                detour_mips64_load_address(loadEnd, base, address);
                for (auto word = linkStart; word != loadEnd; word += sizeof(ULONG)) write(detour_mips64_read(word));
            };
            toggleTarget();
            write(0x1000000b | (base << 21));
            write(0);
            toggleTarget();
            write(instruction);
            write(slot);
            if (instruction & 0x400) {
                auto local = code + DETOUR_MIPS64_LOAD_MAX_BYTES + 2 * sizeof(ULONG);
                loadBase(local);
                while (code != local - 2 * sizeof(ULONG)) write(0);
                write(0x00000409 | (base << 21));
                write(0);
            }
            loadBase(source + sizeof(ULONG));
            write(0x10000000);
            write(slot);
            return true;
        }
#endif
        if (link) {
            detour_mips64_load_address(linkEnd, link, source + sizeof(ULONG));
            writeLink();
            write(0x10000003 | (base << 21) | (link << 16));
            write(0x64000004 | (link << 21) | (link << 16));
        }
        write(jalr ? instruction & ~0xf800u : instruction);
        write(slot);
        if (link) {
            if (instruction & 0x400) {
                auto local = code + DETOUR_MIPS64_LOAD_MAX_BYTES + 2 * sizeof(ULONG);
                auto loadEnd = linkStart;
                detour_mips64_load_address(loadEnd, link, local);
                for (auto word = linkStart; word != loadEnd; word += sizeof(ULONG)) {
                    write(detour_mips64_read(word));
                }
                while (code != local - 2 * sizeof(ULONG)) write(0);
                write(0x00000409 | (link << 21));
                write(0x64000004 | (base << 21) | (link << 16));
            }
            write(0x10000000);
            write(slot);
        }
        return true;
    }
    const auto address = detour_mips64_static_target(source, instruction);
    const auto target = address == reinterpret_cast<ULONG_PTR>(source) ? code
        : previousRelocated && address == reinterpret_cast<ULONG_PTR>(source) - sizeof(ULONG) ? previousRelocated
        : reinterpret_cast<PBYTE>(address);
    if (opcode == 3 || conditionalLink) detour_mips64_load_address(linkEnd, 31, source + 2 * sizeof(ULONG));
    const ULONG unlink = conditionalLink ? (1u << 20) : 0;
    const auto next = reinterpret_cast<ULONG_PTR>(code) + (linkEnd - linkStart) + sizeof(ULONG);
    const auto targetAddress = address == reinterpret_cast<ULONG_PTR>(source + sizeof(ULONG))
        ? next : reinterpret_cast<ULONG_PTR>(target);
    const auto displacement = static_cast<LONG64>(targetAddress - next);
    const bool compact = !direct && displacement >= -0x20000 && displacement <= 0x1fffc && displacement % 4 == 0;
    ULONG transfer;
    const auto transferOffset = direct ? 0 : (preserveCondition ? 4 : 2) * sizeof(ULONG);
    if (!compact && !detour_mips64_encode_transfer(next + transferOffset,
                                                    targetAddress, transfer)) return false;
    writeLink();
    if (compact) {
        write(((instruction ^ unlink) & 0xffff0000) | (static_cast<ULONG>(displacement / 4) & 0xffff));
        write(slot);
        return true;
    }
    if (preserveCondition) {
        write((instruction & 0xffff0000) | 3);
        write(slot);
        write(0x10000003);
        write(0);
    } else if (!direct) {
        const bool registerSelector = fpBranch || opcode == 1;
        const ULONG invert = detour_mips64_msa_branch(instruction) ? (1u << 23)
            : detour_mips64_bit_branch(instruction) ? (1u << 29)
            : registerSelector ? (1u << 16) : (1u << 26);
        const ULONG annul = !likely ? 0 : registerSelector ? (1u << 17) : (1u << 30);
        write(((instruction ^ invert ^ annul ^ unlink) & 0xffff0000) | 3);
        write(likely ? 0 : slot);
    }
    write(transfer);
    write(direct || likely ? slot : 0);
    return true;
}
