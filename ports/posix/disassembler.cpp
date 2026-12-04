#define DETOURS_INTERNAL
#include "detours.h"
#ifdef DETOURS_MIPS64
#include "mips64.h"

#if defined(__GLIBC__) && !defined(DETOURS_MIPS64_R6) && !defined(DETOURS_MIPS64_OCTEON)
#include <bitset>
#include <dlfcn.h>
#include <elf.h>
#include "mips16_pc_relocate.h"
#include "micromips_relocate.h"

static bool detour_mips64_image_readable(ULONG_PTR address, size_t size, bool code)
{
    MEMORY_BASIC_INFORMATION region{};
    int readable = 0, writable = 0, executable = 0;
    if (!VirtualQuery(reinterpret_cast<PVOID>(address), &region, sizeof(region)) || region.State != MEM_COMMIT ||
        !WinProtToRWX(region.Protect, &readable, &writable, &executable) || !readable || (code && !executable)) return false;
    const auto offset = address - reinterpret_cast<ULONG_PTR>(region.BaseAddress);
    return offset < region.RegionSize && region.RegionSize - offset >= size;
}

static size_t detour_compressed_symbol_bytes(PVOID source, bool entryOnly, bool &micro)
{
    const auto address = reinterpret_cast<ULONG_PTR>(source) - 1;
    Dl_info info{};
    void *symbol = nullptr;
    if (!(reinterpret_cast<ULONG_PTR>(source) & 1) || !dladdr1(source, &info, &symbol, RTLD_DL_SYMENT) ||
        !symbol || !info.dli_saddr) return 0;
    const auto &entry = *static_cast<const Elf64_Sym *>(symbol);
    const auto start = reinterpret_cast<ULONG_PTR>(info.dli_saddr) & ~ULONG_PTR{1};
    if (ELF64_ST_TYPE(entry.st_info) != STT_FUNC || address < start || (entryOnly && start != address) ||
        address - start >= entry.st_size) return 0;
    constexpr unsigned symbolMips16 = 0xf0, symbolIsaMask = 0xc0;
    constexpr unsigned elfMips16 = 0x04000000, elfMicroMips = 0x02000000;
    micro = (entry.st_other & symbolIsaMask) == 0x80;
    if (!micro && (entry.st_other & symbolMips16) != symbolMips16) {
        if (!(entry.st_value & 1) || (entry.st_other & symbolIsaMask) ||
            !detour_mips64_image_readable(reinterpret_cast<ULONG_PTR>(info.dli_fbase), sizeof(Elf64_Ehdr), false)) return 0;
        const auto &header = *static_cast<const Elf64_Ehdr *>(info.dli_fbase);
        if (memcmp(header.e_ident, ELFMAG, SELFMAG) || header.e_ident[EI_CLASS] != ELFCLASS64 ||
            header.e_ident[EI_DATA] != ELFDATA2LSB || header.e_machine != EM_MIPS) return 0;
        const auto isa = header.e_flags & (elfMips16 | elfMicroMips);
        if (isa != elfMips16 && isa != elfMicroMips) return 0;
        micro = isa == elfMicroMips;
    }
    return entry.st_size - (address - start);
}

static bool detour_standard_mips_entry(uint64_t address)
{
    Dl_info info{};
    void *symbol = nullptr;
    const auto code = reinterpret_cast<PVOID>(address);
    if ((address & 3) || !dladdr1(code, &info, &symbol, RTLD_DL_SYMENT) || !symbol || info.dli_saddr != code) return false;
    const auto &entry = *static_cast<const Elf64_Sym *>(symbol);
    return ELF64_ST_TYPE(entry.st_info) == STT_FUNC && entry.st_size >= 4 && !(entry.st_value & 1) && !(entry.st_other & 0xc0) &&
        detour_mips64_image_readable(address, 4, true);
}

static bool detour_standard_mips_pic_stub(uint64_t address)
{
    if ((address & 3) || !detour_mips64_image_readable(address, 12, true) || !detour_standard_mips_entry(address + 8)) return false;
    uint32_t words[2];
    memcpy(words, reinterpret_cast<const void *>(address), sizeof(words));
    if ((words[0] >> 16) != 0x3c19 || (words[1] >> 16) != 0x2739) return false;
    const uint32_t value = (words[0] << 16) + static_cast<int16_t>(words[1]);
    return static_cast<uint64_t>(static_cast<int32_t>(value)) == address + 8;
}

static bool detour_mips16_extended_dsll(uint16_t first, uint16_t last)
{
    return (first & 0xf81f) == 0xf000 && (last & 0xf81f) == 0x3001;
}

static bool detour_mips16_native_alu(const uint16_t (&input)[2], unsigned length)
{
    if (length == 2) return detour_mips16_extended_dsll(input[0], input[1]);
    if ((input[0] >> 8) == 0x67) {
        const unsigned source = input[0] & 31;
        return (source >= 2 && source <= 7) || source == 16 || source == 17;
    }
    return (input[0] >> 11) == 6 || (input[0] >> 11) == 28 || (input[0] & 0xf81c) == 0xe80c;
}

static bool detour_mips16_plain_word(uint16_t first, uint16_t last, ULONG &word)
{
    const bool extended = (first >> 11) == 30;
    const auto instruction = extended ? last : first;
    const auto opcode = instruction >> 11;
    const auto compactReg = [](unsigned field) { return field < 2 ? field + 16 : field; };
    const auto reg = compactReg((instruction >> 8) & 7);
    if (opcode == 31 && ((instruction >> 8) & 7) < 4) {
        const unsigned form = (instruction >> 8) & 3;
        if (extended && form >= 2 && (instruction & 0xe0)) return false;
        const unsigned data = form < 2 ? compactReg((instruction >> 5) & 7) : form == 2 ? 31 : 29;
        const uint16_t offset = extended ? detour_mips16_extended_immediate(first, last) : form == 3 ?
            static_cast<uint16_t>(static_cast<int8_t>(instruction) * 8) : (instruction & (form == 2 ? 255u : 31u)) * 8;
        word = (form == 3 ? 0x67a00000u : form == 0 ? 0xdfa00000u : 0xffa00000u) | (data << 16) | offset;
        return true;
    }
    const bool doubleword = opcode == 7 || opcode == 15;
    const bool narrow = (opcode & ~1) == 16 || (opcode & ~1) == 20 || (opcode & ~1) == 24;
    if (doubleword || narrow || opcode == 19 || opcode == 27) {
        const auto data = compactReg((instruction >> 5) & 7);
        const unsigned scale = doubleword ? 3 : narrow ? opcode & 1 : 2;
        const auto offset = extended ? detour_mips16_extended_immediate(first, last) : (instruction & 31u) << scale;
        const unsigned standard = opcode + (doubleword ? 48 : 16);
        word = (standard << 26) | (reg << 21) | (data << 16) | offset;
        return true;
    }
    if (opcode == 6 && !(instruction & 2)) {
        if (extended && ((first & 0x3f) || (instruction & 0x1c))) return false;
        const unsigned source = compactReg((instruction >> 5) & 7), amount = (instruction >> 2) & 7;
        const unsigned shift = extended ? (first >> 6) & 31 : amount ? amount : 8;
        word = (source << 16) | (reg << 11) | (shift << 6) | ((instruction & 1) ? 0x38 : 0);
        return true;
    }
    if (opcode == 10 || opcode == 11) {
        if (extended && (instruction & 0xe0)) return false;
        const unsigned immediate = extended ? detour_mips16_extended_immediate(first, last) : instruction & 255;
        word = (opcode << 26) | (reg << 21) | (24u << 16) | immediate;
        return true;
    }
    if (extended && ((instruction & 0xe0) || (opcode != 13 && opcode != 9 && opcode != 14))) return false;
    if (opcode == 13 || opcode == 9) {
        const uint16_t immediate = extended ? detour_mips16_extended_immediate(first, last) :
            opcode == 13 ? static_cast<uint16_t>(instruction & 255) : static_cast<uint16_t>(static_cast<int8_t>(instruction));
        word = (opcode == 13 ? 0x34000000 : 0x24000000 | (reg << 21)) | (reg << 16) | immediate;
    } else if (opcode == 14) {
        word = 0x38180000 | (reg << 21) | (extended ? detour_mips16_extended_immediate(first, last) : instruction & 255);
    } else if (opcode == 28) {
        const unsigned right = compactReg((instruction >> 5) & 7), dest = compactReg((instruction >> 2) & 7);
        word = (reg << 21) | (right << 16) | (dest << 11) | ((instruction & 1) ? 0x21 : 0x2d) | (instruction & 2);
    } else if (opcode == 29 && ((instruction & 30) == 2 || (instruction & 31) == 10)) {
        const unsigned right = compactReg((instruction >> 5) & 7);
        word = (reg << 21) | (right << 16) | (24u << 11) | ((instruction & 8) ? 0x26 : 0x2a + (instruction & 1));
    } else if (opcode == 29 && (instruction & 0x5f) == 0x11) {
        const bool half = (instruction & 0x20) != 0;
        if (instruction & 0x80) {
#if __mips_isa_rev >= 2
            word = (half ? 0x7c000620u : 0x7c000420u) | (reg << 16) | (reg << 11);
#else
            return false;
#endif
        } else {
            word = 0x30000000 | (reg << 21) | (reg << 16) | (half ? 0xffff : 0xff);
        }
    } else if ((instruction >> 8) == 0x67) {
        word = ((instruction & 31u) << 21) | (compactReg((instruction >> 5) & 7) << 11) | 0x25;
    } else if (instruction == 0x6500) {
        word = 0;
    } else if ((instruction >> 8) == 0x65) {
        const unsigned dest = (instruction & 0x18) | ((instruction >> 5) & 7);
        if (dest == 25) return false;
        word = (compactReg(instruction & 7) << 21) | (dest << 11) | 0x25;
    } else {
        return false;
    }
    return true;
}

static bool detour_mips16_branch_word(const uint16_t (&input)[2], unsigned length, uint64_t pc, uint64_t &target, ULONG &word)
{
    uint16_t unused[2];
    if (!detour_mips16_copy_branch(input, length, pc, pc, unused, &target)) return false;
    const unsigned instruction = input[length - 1], opcode = instruction >> 11, field = (instruction >> 8) & 7;
    const unsigned reg = opcode == 2 ? 0 : opcode == 12 ? 24 : field < 2 ? field + 16 : field;
    word = ((opcode == 5 || (opcode == 12 && field == 1)) ? 0x14000000 : 0x10000000) | (reg << 21);
    return true;
}

static bool detour_compressed_long(bool micro, uint16_t first)
{
    return micro ? ((first >> 10) & 7) == 0 || ((first >> 10) & 7) >= 4 : (first >> 11) == 30 || (first >> 11) == 3;
}

static bool detour_compressed_plain_word(bool micro, uint16_t first, uint16_t last, ULONG &word)
{
    if (!micro) return detour_mips16_plain_word(first, last, word);
    word = detour_micromips_pic_word(first, last);
    if (word) return true;
    if (first == 0x0c00 || (!first && !last)) word = 0;
    else if ((first & 0xfc00) == 0x0c00 && ((first >> 5) & 31) != 25) {
        word = (static_cast<ULONG>(first & 31) << 21) | (((first >> 5) & 31) << 11) | 0x25;
    }
    else if ((first & 0xfc00) == 0xec00) {
        const unsigned reg = (first >> 7) & 7;
        const unsigned imm = first & 127;
        word = 0x24000000 | ((reg < 2 ? reg + 16 : reg) << 16) | (imm == 127 ? 0xffff : imm);
    } else if ((first & 0xfc00) == 0x3000 && ((first >> 5) & 31) != 25) {
        word = 0x24000000 | (static_cast<ULONG>(first & 31) << 21) | (((first >> 5) & 31) << 16) | last;
    } else if ((first & 0xff00) == 0x4400) {
        const unsigned operation = (first >> 6) & 3;
        const unsigned srcField = first & 7, destField = (first >> 3) & 7;
        const unsigned src = srcField < 2 ? srcField + 16 : srcField;
        const unsigned dest = destField < 2 ? destField + 16 : destField;
        constexpr unsigned functions[] = {0x27, 0x26, 0x24, 0x25};
        word = (src << 21) | ((operation ? dest : 0) << 16) | (dest << 11) | functions[operation];
    } else if ((first & 0xfc00) == 0x0400) {
        const auto reg = [first](unsigned shift) {
            const unsigned field = (first >> shift) & 7;
            return field < 2 ? field + 16 : field;
        };
        word = (reg(1) << 21) | (reg(4) << 16) | (reg(7) << 11) | ((first & 1) ? 0x23 : 0x21);
    } else if ((first & 0x7c00) == 0x6800) {
        const bool store = first & 0x8000;
        const unsigned base = (first >> 4) & 7, reg = (first >> 7) & 7;
        const unsigned sourceOrDest = store && !reg ? 0 : reg < 2 ? reg + 16 : reg;
        word = (store ? 0xac000000u : 0x8c000000u) | ((base < 2 ? base + 16 : base) << 21) |
               (sourceOrDest << 16) | ((first & 15u) << 2);
    } else if ((first & 0xfc01) == 0x6c00) {
        const unsigned dest = (first >> 7) & 7, src = (first >> 4) & 7, imm = (first >> 1) & 7;
        word = 0x24000000 | ((src < 2 ? src + 16 : src) << 21) | ((dest < 2 ? dest + 16 : dest) << 16) |
               (imm == 7 ? 0xffff : imm ? imm * 4 : 1);
    } else if ((first & 0xfc01) == 0x4c01) {
        const int field = (first >> 1) & 511;
        const int units = field < 2 ? field + 256 : field < 256 ? field : field < 510 ? field - 512 : field - 768;
        word = 0x27bd0000 | static_cast<uint16_t>(units * 4);
    } else if ((first & 0xfc01) == 0x4c00 && ((first >> 5) & 31) != 25) {
        const unsigned reg = (first >> 5) & 31;
        const int field = (first >> 1) & 15;
        word = 0x24000000 | (reg << 21) | (reg << 16) | static_cast<uint16_t>(field < 8 ? field : field - 16);
    } else if ((first & 0xfc00) == 0 && (last >> 11) != 25) {
        unsigned function;
        switch (last & 0x7ff) {
        case 0x018: function = 0x0b; break;
        case 0x058: function = 0x0a; break;
        case 0x290: function = 0x25; break;
        case 0x350: function = 0x2a; break;
        default: return false;
        }
        word = (static_cast<ULONG>(first & 31) << 21) | ((first >> 5) << 16) | (last & 0xf800) | function;
    } else return false;
    return true;
}

struct DetourMicroBranch {
    unsigned mask;
    uint16_t wide;
    ULONG standard;
    bool hasSlot;
    unsigned linkSlotHalfwords;
    bool indexed;
};

static uint64_t detour_micromips_jump_target(const uint16_t (&input)[2], uint64_t source)
{
    const unsigned shift = (input[0] & 0xfc00) == 0xf000 ? 2 : 1;
    const uint64_t index = (static_cast<uint64_t>(input[0] & 0x3ff) << 16) | input[1];
    return ((source + 4) & (~UINT64_C(0) << (26 + shift))) | (index << shift);
}

static bool detour_micromips_branch_fields(uint16_t first, DetourMicroBranch &branch)
{
    const unsigned opcode = first & 0xfc00;
    branch.hasSlot = true;
    branch.mask = 0xffff;
    branch.wide = first;
    branch.linkSlotHalfwords = 0;
    branch.indexed = opcode == 0xd400 || opcode == 0xf400 || opcode == 0x7400 || opcode == 0xf000;
    if (branch.indexed) {
        branch.standard = 0x10000000;
        branch.linkSlotHalfwords = opcode == 0xd400 ? 0 : opcode == 0x7400 ? 1 : 2;
        return true;
    } else if (opcode == 0xcc00) {
        branch.mask = 0x3ff;
        branch.wide = 0x9400;
    } else if (opcode == 0x8c00 || opcode == 0xac00) {
        branch.mask = 0x7f;
        const unsigned field = (first >> 7) & 7;
        branch.wide = (opcode == 0xac00 ? 0xb400 : 0x9400) | (field < 2 ? field + 16 : field);
    } else if (first == 0x4360) {
        branch.standard = 0x041c0000;
        return true;
    } else if ((first & 0xffc3) == 0x4380) {
        branch.standard = 0x45000000 | (static_cast<ULONG>(first & 0x1c) << 16) | (static_cast<ULONG>(first & 0x20) << 11);
        return true;
#ifdef DETOURS_MIPS64_R2_COP2
    } else if ((first & 0xffc3) == 0x4280) {
        branch.standard = 0x49000000 | (static_cast<ULONG>(first & 0x1c) << 16) | (static_cast<ULONG>(first & 0x20) << 11);
        return true;
#endif
    } else if ((first & 0xff60) == 0x8160) {
        branch.standard = 0x45600000 | (static_cast<ULONG>(first & 0x9f) << 16);
        return true;
    } else if ((first & 0xff00) == 0x8300) {
        branch.standard = 0x47000000 | (static_cast<ULONG>(first & 0xff) << 16);
        return true;
    } else if (opcode == 0x4000) {
        switch (first & 0xffe0) {
        case 0x4000: branch.standard = 0x04000000; break;
        case 0x4040: branch.standard = 0x04010000; break;
        case 0x4020: case 0x4060: case 0x4220: case 0x4260:
            if ((first & 31) == 31) return false;
            branch.standard = first & 0x40 ? 0x04010000 : 0x04000000;
            branch.linkSlotHalfwords = first & 0x200 ? 1 : 2;
            break;
        case 0x4080: branch.standard = 0x18000000; break;
        case 0x40c0: branch.standard = 0x1c000000; break;
        case 0x40a0: branch.standard = 0x14000000; branch.hasSlot = false; break;
        case 0x40e0: branch.standard = 0x10000000; branch.hasSlot = false; break;
        default: return false;
        }
        branch.standard |= static_cast<ULONG>(first & 31) << 21;
        return true;
    } else if (opcode != 0x9400 && opcode != 0xb400) return false;
    branch.standard = ((branch.wide & 0x2000) ? 0x14000000 : 0x10000000) |
        (static_cast<ULONG>(branch.wide & 31) << 21) | (((branch.wide >> 5) & 31) << 16);
    return true;
}

static bool detour_micromips_addiupc(const uint16_t (&input)[2], uint64_t pc, unsigned &reg, uint32_t &value)
{
    if ((input[0] & 0xfc00) != 0x7800 || !detour_compressed_word_pc(pc)) return false;
    const unsigned field = (input[0] >> 7) & 7;
    reg = field < 2 ? field + 16 : field;
    const uint32_t immediate = ((input[0] & 127u) << 16) | input[1];
    value = (static_cast<uint32_t>(pc) & ~3u) + ((immediate ^ 0x400000u) - 0x400000u) * 4;
    return true;
}

static int detour_compressed_jump_reg(bool micro, const uint16_t (&input)[2], unsigned length, unsigned &link)
{
    const auto first = input[0];
    link = length == 1 && (micro ? (first & 0xffc0) == 0x45c0 : (first & 0xf87f) == 0xe840) ? 31 : 0;
    if (micro) {
        if (length == 2 && first < 0x400 && (input[1] & 0xafff) == 0x0f3c) {
            link = first >> 5;
            return first & 31;
        }
        if (link) return first & 31;
        if (length == 1 && (first & 0xffe0) == 0x4700) return 31;
        if (length == 1 && (first & 0xffc0) == 0x4580) return first & 31;
    } else if (length == 1) {
        if ((first & 0xff7f) == 0xe820) return 31;
        if (link || (first & 0xf87f) == 0xe800) {
            const unsigned field = (first >> 8) & 7;
            return field < 2 ? field + 16 : field;
        }
    }
    return -1;
}

static uint32_t detour_compressed_track_copies(uint32_t incoming, ULONG word)
{
    const unsigned opcode = word >> 26;
    if (opcode == 0x28 || opcode == 0x29 || opcode == 0x2b || opcode == 0x3f) return incoming;
    const unsigned dest = word >> 26 ? (word >> 16) & 31 : (word >> 11) & 31;
    if (!dest) return incoming;
    const uint32_t destBit = uint32_t{1} << dest;
    if ((word & 0xfc00003f) == 0x25) {
        const unsigned left = (word >> 21) & 31, right = (word >> 16) & 31;
        const uint32_t allowed = incoming | 1u;
        if ((left || right) && ((allowed >> left) & (allowed >> right) & 1u)) return incoming | destBit;
    }
    return incoming & ~destBit;
}

bool detour_compressed_decode_entry(PBYTE source, DetourCompressedEntry &entry)
{
    const auto available = detour_compressed_symbol_bytes(source + 1, true, entry.micro);
    const auto normalPatch = !entry.micro ? DETOUR_MIPS16_PATCH_BYTES : available < DETOUR_MICROMIPS_PATCH_BYTES ?
        DETOUR_MICROMIPS_SHORT_PATCH_BYTES : DETOUR_MICROMIPS_PATCH_BYTES;
    const auto address = reinterpret_cast<ULONG_PTR>(source);
    bool shortLeaf = available < normalPatch || !detour_mips64_image_readable(address, normalPatch, true);
    if (shortLeaf && (available < DETOUR_COMPRESSED_NEAR_PATCH_BYTES || (available & 1) ||
        available > (entry.micro ? DETOUR_MICROMIPS_PATCH_BYTES : DETOUR_MIPS16_PATCH_BYTES) ||
        !detour_mips64_image_readable(address, DETOUR_COMPRESSED_NEAR_PATCH_BYTES, true))) return false;
    auto required = shortLeaf ? available : normalPatch;
    auto codeLimit = available;
    bool literalLeaf = false;
    entry.bytes = entry.count = entry.nativeBytes = 0;
    struct Operation { unsigned start; ULONG word; ULONG second; unsigned slotStart; ULONG slot; uint16_t pcSlot; uint64_t target; bool branch; unsigned loadBytes; uint64_t loadAddress; unsigned linkResume; unsigned linkReg; bool exchange; bool indirectJump; };
    Operation operations[DETOUR_MICROMIPS_PATCH_BYTES / 2]{};
    unsigned count = 0;
    const bool nativeFits = !entry.micro && available <= DETOUR_MIPS16_NATIVE_BODY_BYTES;
    const bool contiguous = nativeFits && detour_mips64_image_readable(address, available, true);
    const auto readAt = [&](unsigned &start, uint16_t (&input)[2], unsigned &length) {
        if (codeLimit < start + 2 || (!contiguous && !detour_mips64_image_readable(address + start, 2, true))) return false;
        memcpy(input, source + start, 2);
        length = detour_compressed_long(entry.micro, input[0]) ? 2 : 1;
        if (length == 2) {
            if (codeLimit < start + 4 || (!contiguous && !detour_mips64_image_readable(address + start + 2, 2, true))) return false;
            memcpy(input + 1, source + start + 2, 2);
        }
        start += length * 2;
        return true;
    };
    const auto read = [&](uint16_t (&input)[2], unsigned &length) { return readAt(entry.bytes, input, length); };
    if (entry.micro && shortLeaf && available <= 10) {
        unsigned cursor = 0, length;
        uint16_t input[2];
        if (!readAt(cursor, input, length)) return false;
        const bool movesArgument = input[0] >= 0x0f24 && input[0] <= 0x0f2b;
        const bool loadsFromArgument = input[0] >= 0xdf24 && input[0] <= 0xdf2b;
        if ((movesArgument || loadsFromArgument) && readAt(cursor, input, length) && length == 1) {
            ULONG slot;
            const bool terminal = input[0] == 0x45b9 || (input[0] == 0x4599 && readAt(cursor, input, length) &&
                detour_compressed_plain_word(true, input[0], input[length - 1], slot));
            if (terminal && cursor == available) {
                entry.nativeBytes = available;
                entry.bytes = DETOUR_COMPRESSED_NEAR_PATCH_BYTES;
                return true;
            }
        }
    }
    if (nativeFits && (shortLeaf || contiguous)) {
        unsigned cursor = 0, length, patchBytes = 0;
        std::bitset<DETOUR_MIPS16_NATIVE_BODY_BYTES / 2> starts, targets;
        uint16_t input[2];
        while (cursor < available && readAt(cursor, input, length)) {
            const auto start = cursor - length * 2;
            starts[start / 2] = true;
            const auto opcode = input[length - 1] >> 11;
            if (opcode == 4 || opcode == 5) {
                uint64_t target;
                uint16_t unused[2];
                if (!detour_mips16_copy_branch(input, length, start, start, unused, &target) || target >= available) break;
                targets[target / 2] = true;
            } else if (!detour_mips16_native_alu(input, length)) {
                if (length != 1 || (input[0] != 0xe8a0 && input[0] != 0xe820)) break;
                if (input[0] == 0xe820 && (!readAt(cursor, input, length) || length != 1 || !detour_mips16_native_alu(input, length))) break;
                if (cursor == available) {
                    if ((targets & ~starts).any()) break;
                    entry.nativeBytes = cursor;
                    if (patchBytes < normalPatch) patchBytes = cursor;
                    entry.bytes = shortLeaf ? DETOUR_COMPRESSED_NEAR_PATCH_BYTES : patchBytes;
                    return true;
                }
                if (!targets[cursor / 2]) break;
            }
            if (patchBytes < normalPatch) patchBytes = cursor;
        }
    }
    const auto decodeSlot = [&](Operation &operation, const uint16_t (&input)[2], unsigned length) {
        if (detour_compressed_plain_word(entry.micro, input[0], input[length - 1], operation.slot)) return true;
        DetourMips16Pc relative;
        if (entry.micro || length != 1 || !detour_mips16_entry_pc_slot(input[0], address + operation.start, address, operation.slot, relative)) return false;
        operation.pcSlot = input[0];
        operation.loadBytes = relative.loadBytes;
        operation.loadAddress = relative.value;
        return true;
    };
    while (entry.bytes < required) {
        auto &operation = operations[count++];
        operation.start = entry.bytes;
        uint16_t input[2]{};
        unsigned length;
        if (!read(input, length)) return false;
        const auto instruction = input[length - 1];
        if (detour_compressed_plain_word(entry.micro, input[0], instruction, operation.word)) {
            continue;
        }
        if (entry.micro && available == 12 && operation.start == DETOUR_COMPRESSED_NEAR_PATCH_BYTES &&
            count == 2 && (operations[0].word >> 26) == 0x3f && length == 1 && (instruction & 0xffe0) == 0x0f20) {
            unsigned cursor = entry.bytes;
            if (!readAt(cursor, input, length) || length != 1 || input[0] != 0x4599 ||
                !readAt(cursor, input, length) || length != 2 ||
                !detour_compressed_plain_word(true, input[0], input[1], operation.slot)) return false;
            entry.words[0] = operations[0].word;
            entry.count = 1;
            entry.bytes = entry.resumeOffset = DETOUR_COMPRESSED_NEAR_PATCH_BYTES;
            return true;
        }
        if (entry.micro && !shortLeaf && length == 1 && (instruction & 0xffe0) == 0x0f20 && count >= 2 &&
            operations[1].start == DETOUR_COMPRESSED_NEAR_PATCH_BYTES && (operations[0].word & 0xffff8000u) == 0x67bd8000u) {
            for (unsigned prior = 0; prior + 1 < count; ++prior) {
                const auto &prefix = operations[prior];
                if (prefix.indirectJump || prefix.branch || prefix.second || prefix.loadBytes) return false;
            }
            unsigned cursor = entry.bytes;
            while (cursor - operation.start < DETOUR_MICROMIPS_PATCH_BYTES) {
                if (!readAt(cursor, input, length)) return false;
                if (length == 2 && (input[0] & 0xfc1f) == 0xd81d) continue;
                if (length != 1 || input[0] != 0x45d9 || !readAt(cursor, input, length) || length != 2 ||
                    !detour_compressed_plain_word(true, input[0], input[1], operation.slot) || available < cursor + 2) return false;
                entry.words[0] = operations[0].word;
                entry.count = 1;
                entry.bytes = entry.resumeOffset = DETOUR_COMPRESSED_NEAR_PATCH_BYTES;
                return true;
            }
            return false;
        }
        unsigned linkedRegister;
        const int jumpReg = detour_compressed_jump_reg(entry.micro, input, length, linkedRegister);
        if (jumpReg >= 0) {
            if (linkedRegister && static_cast<unsigned>(jumpReg) == linkedRegister) return false;
            operation.word = (static_cast<ULONG>(jumpReg) << 21) | 8 | (length == 2 && (instruction & 0x1000) ? 0x400 : 0);
            if (entry.micro && (input[0] & 0xffe0) == 0x4700) operation.slot = 0x27bd0000 | ((input[0] & 31) << 2);
            else if (length == 2 || (entry.micro && linkedRegister) || !(input[0] & (entry.micro ? 0x20 : 0x80))) {
                const unsigned expected = length == 2 ? (instruction & 0x4000 ? 1 : 2) : !entry.micro ? 1 :
                    linkedRegister ? (instruction & 0x20 ? 1 : 2) : 0;
                operation.slotStart = entry.bytes;
                if (!read(input, length) || (expected && length != expected) || !decodeSlot(operation, input, length)) return false;
            }
            if (linkedRegister) {
                if (entry.bytes < required || available < entry.bytes + 2) return false;
                operation.linkResume = entry.bytes;
                operation.linkReg = linkedRegister;
            }
            operation.indirectJump = true;
            if (literalLeaf && !linkedRegister) break;
            continue;
        }
        unsigned reg;
        uint32_t value;
        DetourMips16Pc relative;
        const bool mips16Link = !entry.micro && (input[0] >> 11) == 3;
        if (!entry.micro && !mips16Link && detour_mips16_pc(input, length, address + operation.start, relative)) {
            reg = relative.field < 2 ? relative.field + 16 : relative.field;
            if (relative.loadBytes) {
                const auto delta = relative.value - (address + 1);
                if (delta + 32768 >= 65536) return false;
                operation.word = (relative.loadBytes == 8 ? 0xdf200000 : 0x8f200000) | (reg << 16) | static_cast<uint16_t>(delta);
                operation.loadBytes = relative.loadBytes;
                operation.loadAddress = relative.value;
                const auto offset = relative.value - address;
                if (offset >= entry.bytes && offset >= DETOUR_COMPRESSED_NEAR_PATCH_BYTES && offset < required && relative.loadBytes <= available - offset) {
                    required = codeLimit = offset;
                    literalLeaf = true;
                    shortLeaf = true;
                }
                continue;
            }
            if (relative.wide) {
                const auto delta = static_cast<int64_t>(relative.value - (address + 1));
                const int first = delta < -32768 ? -32768 : delta > 32767 ? 32767 : static_cast<int>(delta);
                operation.word = 0x67200000 | (reg << 16) | static_cast<uint16_t>(first);
                if (delta != first) operation.second = 0x64000000 | (reg << 21) | (reg << 16) | static_cast<uint16_t>(delta - first);
                continue;
            }
            value = static_cast<uint32_t>(relative.value);
        } else if (!entry.micro || !detour_micromips_addiupc(input, address + operation.start, reg, value)) {
            reg = 0;
        }
        if (reg) {
            operation.word = 0x3c000000 | (reg << 16) | (value >> 16);
            if (value & 0xffff) operation.second = 0x34000000 | (reg << 21) | (reg << 16) | (value & 0xffff);
            continue;
        }
        uint64_t target;
        if (entry.micro) {
            DetourMicroBranch branch;
            if (!detour_micromips_branch_fields(input[0], branch)) return false;
            operation.exchange = (input[0] & 0xfc00) == 0xf000;
            const unsigned sign = (branch.mask + 1) / 2;
            target = branch.indexed ? detour_micromips_jump_target(input, address + operation.start) :
                address + entry.bytes + 2 * (static_cast<int>((instruction & branch.mask) ^ sign) - static_cast<int>(sign));
            operation.word = branch.standard;
            if (branch.hasSlot) {
                operation.slotStart = entry.bytes;
                if (!read(input, length) || !detour_compressed_plain_word(true, input[0], input[length - 1], operation.slot)) return false;
                if (detour_mips64_msa_branch(operation.word) && length != 2) return false;
                if (branch.linkSlotHalfwords) {
                    if (length != branch.linkSlotHalfwords || entry.bytes < required) return false;
                    operation.linkResume = entry.bytes;
                }
            }
        } else if (mips16Link) {
            target = detour_mips16_call_target(input, address + operation.start);
            operation.exchange = (input[0] & 0x400) != 0;
            operation.word = 0x10000000;
            operation.slotStart = entry.bytes;
            if (!read(input, length) || length != 1 || entry.bytes < required || !decodeSlot(operation, input, length)) return false;
            operation.linkResume = entry.bytes;
        } else {
            if (!detour_mips16_branch_word(input, length, address + operation.start, target, operation.word)) return false;
        }
        const auto delta = target - address;
        if (operation.linkResume && available < operation.linkResume + 2) return false;
        if (operation.linkResume && (operation.exchange || delta >= available)) {
            if (operation.exchange) {
                if (delta < available || (!detour_standard_mips_entry(target) && (entry.micro || !detour_standard_mips_pic_stub(target)))) return false;
            } else {
                bool micro = false;
                if (!detour_compressed_symbol_bytes(reinterpret_cast<PVOID>(target | 1), true, micro) || micro != entry.micro) return false;
            }
        } else if (delta >= available) return false;
        operation.target = delta;
        operation.branch = true;
    }
    const auto overlapsPatch = [&](uint64_t data, unsigned bytes) {
        return bytes && (data - address < entry.bytes || address - data < bytes);
    };
    if (shortLeaf) {
        for (unsigned index = 0; index < count; ++index) {
            const auto &operation = operations[index];
            if (operation.branch || operation.linkResume || operation.indirectJump != (index + 1 == count)) return false;
        }
    }
    unsigned offsets[DETOUR_MICROMIPS_RESTORE_BYTES / 2 + 1]{};
    constexpr uint32_t entryBit = uint32_t{1} << 25;
    constexpr uint32_t linkBit = uint32_t{1} << 31;
    constexpr unsigned capacity = sizeof(entry.words) / sizeof(entry.words[0]);
    struct Copies { uint32_t entry, link; bool reached; };
    const auto reenters = [](const Operation &operation, Copies state) {
        const uint32_t target = uint32_t{1} << ((operation.word >> 21) & 31);
        return operation.indirectJump && (state.entry & target) && !(operation.word & 0x400) && operation.linkReg != 25;
    };
    Copies incoming[DETOUR_MICROMIPS_RESTORE_BYTES / 2 + 1]{};
    incoming[0] = {entryBit, linkBit, true};
    const auto written = [](Copies state, ULONG word) {
        state.entry = detour_compressed_track_copies(state.entry, word);
        state.link = detour_compressed_track_copies(state.link, word);
        return state;
    };
    bool changed;
    do {
        changed = false;
        const auto merge = [&](unsigned offset, Copies state) {
            auto &previous = incoming[offset / 2];
            if (previous.reached) {
                state.entry &= previous.entry;
                state.link &= previous.link;
                if (state.entry == previous.entry && state.link == previous.link) return;
            }
            previous = state;
            changed = true;
        };
        for (unsigned index = 0; index < count; ++index) {
            const auto &operation = operations[index];
            const unsigned next = index + 1 < count ? operations[index + 1].start : entry.bytes;
            if (operation.slotStart && incoming[operation.slotStart / 2].reached)
                merge(next, written(incoming[operation.slotStart / 2], operation.slot));
            auto state = incoming[operation.start / 2];
            if (!state.reached) continue;
            if (operation.indirectJump) {
                if (reenters(operation, state)) {
                    const uint32_t link = uint32_t{1} << operation.linkReg;
                    state.entry &= ~link;
                    state.link &= ~link;
                    merge(0, written(state, operation.slot));
                }
                continue;
            }
            if (operation.branch) {
                if (operation.linkResume) {
                    state.entry &= ~linkBit;
                    state.link &= ~linkBit;
                }
                state = written(state, operation.slot);
                if (operation.target <= entry.bytes) merge(static_cast<unsigned>(operation.target), state);
                if (operation.word != 0x10000000) merge(next, state);
            } else {
                merge(next, written(written(state, operation.word), operation.second));
            }
        }
    } while (changed);
    bool pastIndirectJump = false;
    for (unsigned index = 0; index < count; ++index) {
        const auto &operation = operations[index];
        const auto state = incoming[operation.start / 2];
        if (pastIndirectJump && !state.reached && operation.word) return false;
        const uint32_t jumpReg = uint32_t{1} << ((operation.word >> 21) & 31);
        const bool reenter = reenters(operation, state);
        if (shortLeaf && reenter) return false;
        if (operation.indirectJump && !reenter && !(state.link & jumpReg)) {
            if (entry.micro || !operation.linkResume || index + 1 != count || operation.start < DETOUR_COMPRESSED_NEAR_PATCH_BYTES ||
                (operations[0].word & 0xffff8000u) != 0x67bd8000u) return false;
            unsigned prefix = 0;
            for (unsigned prior = 0; prior < index; ++prior) {
                const auto &plain = operations[prior];
                if (plain.indirectJump || plain.branch || plain.second || plain.loadBytes) return false;
                if (plain.start < DETOUR_COMPRESSED_NEAR_PATCH_BYTES) {
                    if (operations[prior + 1].start > DETOUR_COMPRESSED_NEAR_PATCH_BYTES) return false;
                    entry.words[prefix++] = plain.word;
                }
            }
            entry.count = prefix;
            entry.bytes = entry.resumeOffset = DETOUR_COMPRESSED_NEAR_PATCH_BYTES;
            return true;
        }
        pastIndirectJump |= operation.indirectJump;
        uint32_t entryCopies = state.entry;
        if (overlapsPatch(operation.loadAddress, operation.loadBytes)) return false;
        offsets[operation.start / 2] = entry.count + 1;
        bool slotTarget = false;
        for (unsigned other = 0; other < count; ++other) {
            if (!operations[other].branch) continue;
            slotTarget |= operation.slotStart && operations[other].target == operation.slotStart;
        }
        const bool outside = operation.branch && operation.target > entry.bytes;
        const bool preserveCondition = outside && detour_mips64_preserve_condition(operation.word);
        const unsigned minimumWords = outside ? 5u + 2u * preserveCondition + slotTarget :
            1u + operation.indirectJump + (operation.second != 0) + operation.branch + (slotTarget && operation.pcSlot);
        if (entry.count + minimumWords + (operation.linkResume != 0) > capacity) return false;
        if (operation.linkResume) {
            const unsigned reg = operation.indirectJump ? operation.linkReg : 31;
            entry.words[entry.count++] = 0x67200000 | (reg << 16) | operation.linkResume;
            entryCopies &= ~(uint32_t{1} << reg);
        }
        ULONG standalone = operation.slot;
        if (slotTarget && operation.pcSlot) {
            DetourMips16Pc relative;
            if (!detour_mips16_entry_pc_slot(operation.pcSlot, address + operation.slotStart, address, standalone, relative) ||
                overlapsPatch(relative.value, relative.loadBytes)) return false;
        }
        if (outside) {
            const unsigned opcode = operation.word >> 26;
            const ULONG invert = detour_mips64_msa_branch(operation.word) ? 0x00800000 :
                opcode == 1 || opcode == 0x11 ? 0x00010000 : 0x04000000;
            unsigned condition = entry.count++;
            entry.words[entry.count++] = operation.slot;
            ULONG skip = operation.word ^ invert;
            if (preserveCondition) {
                entry.words[condition] = operation.word | 3;
                condition = entry.count++;
                entry.words[entry.count++] = 0;
                skip = 0x10000000;
            }
            const uint64_t transferDelta = operation.target - static_cast<unsigned>(operation.exchange);
            const uint64_t entryPointer = address + 1;
            const uint64_t targetPointer = entryPointer + transferDelta;
            const uint64_t changedBits = entryPointer ^ targetPointer;
            ULONG restore;
            if (transferDelta + 32767 <= 65534) {
                entry.words[entry.count++] = 0x67390000 | static_cast<uint16_t>(transferDelta);
                restore = 0x67390000 | static_cast<uint16_t>(-transferDelta);
            } else if (changedBits <= UINT16_MAX) {
                restore = 0x3b390000 | static_cast<uint16_t>(changedBits);
                entry.words[entry.count++] = restore;
            } else if (transferDelta == 32768) {
                if (entry.count + 4 + slotTarget > capacity) return false;
                entry.words[entry.count++] = 0x67397fff;
                entry.words[entry.count++] = 0x67390001;
                restore = 0x67398000;
            } else {
                if (operation.linkResume && (detour_compressed_track_copies(linkBit, operation.slot) & linkBit)) {
                    restore = 0x67f90000 | static_cast<uint16_t>(-operation.linkResume);
                } else {
                    const uint32_t copies = detour_compressed_track_copies(entryCopies, operation.slot) & ~entryBit;
                    if (!copies) return false;
                    const unsigned base = __builtin_ctz(copies);
                    restore = 0x64190000 | (base << 21);
                }
                ULONG materialized[DETOUR_MIPS64_LOAD_MAX_BYTES / sizeof(ULONG)];
                auto begin = reinterpret_cast<PBYTE>(materialized);
                auto end = begin;
                detour_mips64_load_t9(end, reinterpret_cast<PBYTE>(targetPointer));
                const unsigned words = (end - begin) / sizeof(ULONG);
                if (entry.count + words + 2 + slotTarget > capacity) return false;
                memcpy(entry.words + entry.count, materialized, end - begin);
                entry.count += words;
            }
            entry.words[entry.count++] = 0x03200009;
            entry.words[entry.count++] = restore;
            if (slotTarget) {
                offsets[operation.slotStart / 2] = entry.count + 1;
                entry.words[entry.count++] = standalone;
            }
            entry.words[condition] = skip | (entry.count - condition - 1);
        } else {
            const ULONG word = reenter ? 0x10000000 | static_cast<uint16_t>(-entry.count - 1) : operation.word;
            entry.words[entry.count++] = word;
            if (operation.second) entry.words[entry.count++] = operation.second;
            if (operation.branch || operation.indirectJump) {
                if (operation.slotStart) offsets[operation.slotStart / 2] = entry.count + 1;
                entry.words[entry.count++] = operation.slot;
                if (slotTarget && operation.pcSlot) {
                    offsets[operation.slotStart / 2] = entry.count + 1;
                    entry.words[entry.count++] = standalone;
                }
            }
        }
    }
    offsets[entry.bytes / 2] = entry.count + 1;
    for (unsigned index = 0; index < count; ++index) {
        const auto &operation = operations[index];
        if (!operation.branch || operation.target > entry.bytes) continue;
        const unsigned label = offsets[operation.target / 2];
        if (!label) return false;
        const unsigned origin = offsets[operation.start / 2] - 1 + (operation.linkResume != 0);
        entry.words[origin] |= static_cast<uint16_t>(label - origin - 2);
    }
    entry.resumeOffset = entry.bytes;
    if (shortLeaf) {
        if (incoming[entry.bytes / 2].reached) return false;
        entry.bytes = DETOUR_COMPRESSED_NEAR_PATCH_BYTES;
        return true;
    }
    if (!incoming[entry.bytes / 2].reached) return true;
    if (available < entry.bytes + 2) return false;
    for (unsigned index = 0; index < count; ++index) {
        if (operations[index].branch || operations[index].indirectJump) return true;
    }
    unsigned cursor = entry.bytes, emitted = entry.count;
    for (unsigned lookahead = 0; lookahead < capacity; ++lookahead) {
        uint16_t input[2]{};
        unsigned length;
        const unsigned start = cursor;
        if (!readAt(cursor, input, length)) break;
        ULONG word;
        if (detour_compressed_plain_word(entry.micro, input[0], input[length - 1], word)) {
            if (emitted < capacity) entry.words[emitted] = word;
            ++emitted;
            continue;
        }
        uint64_t target;
        bool hasSlot = false;
        if (entry.micro) {
            DetourMicroBranch branch;
            if (!detour_micromips_branch_fields(input[0], branch) || branch.indexed || branch.linkSlotHalfwords) break;
            const unsigned sign = (branch.mask + 1) / 2;
            const int offset = static_cast<int>((input[length - 1] & branch.mask) ^ sign) - static_cast<int>(sign);
            target = address + cursor + 2 * offset;
            word = branch.standard;
            hasSlot = branch.hasSlot;
        } else if (!detour_mips16_branch_word(input, length, address + start, target, word)) break;
        target -= address;
        if (target >= entry.bytes) break;
        if ((word >> 26) != 4 && (word >> 26) != 5) return false;
        const unsigned label = offsets[target / 2];
        if (!label || emitted + 2 > capacity) return false;
        ULONG slot = 0;
        if (hasSlot && (!readAt(cursor, input, length) ||
            !detour_compressed_plain_word(true, input[0], input[length - 1], slot))) return false;
        if (word != 0x10000000 && available < cursor + 2) return false;
        entry.words[emitted] = word | static_cast<uint16_t>(label - emitted - 2);
        entry.words[emitted + 1] = slot;
        entry.count = emitted + 2;
        entry.resumeOffset = cursor;
        break;
    }
    return true;
}

static unsigned detour_micromips_copy_branch(const uint16_t (&input)[2], unsigned length, uint64_t source,
                                            uint64_t destination, uint16_t (&output)[8], uint64_t *branchTarget)
{
    if (length == 2 && (input[0] & 0xffc3) == 0x4280)
        return detour_micromips_copy_i16(input, source, destination, output, branchTarget);
    DetourMicroBranch branch;
    if (!detour_micromips_branch_fields(input[0], branch)) return 0;
    if (branch.linkSlotHalfwords && destination != source) return 0;
    if (length == 2 && branch.hasSlot && !branch.linkSlotHalfwords && !branch.indexed && branch.standard != 0x10000000)
        return detour_micromips_copy_i16(input, source, destination, output, branchTarget);
    const auto mask = branch.mask;
    const unsigned immediate = input[length - 1] & mask;
    const unsigned sign = (mask + 1) / 2;
    const int offset = static_cast<int>(immediate ^ sign) - static_cast<int>(sign);
    const bool jump = branch.indexed;
    const auto target = jump ? detour_micromips_jump_target(input, source) : source + 2 * length + 2 * offset;
    *branchTarget = target;
    if (branch.linkSlotHalfwords) return length;
    const auto delta = target - (destination + 2);
    if (length == 1 && delta + mask + 1 < 2 * (mask + 1)) {
        output[0] = (input[0] & ~mask) | ((delta >> 1) & mask);
        return 1;
    }
    const auto wideDelta = target - (destination + 4);
    if (!branch.hasSlot && wideDelta + 65536 >= 131072) {
        const unsigned jumpIndex = branch.standard == 0x10000000 ? 0 : 4;
        if ((target ^ (destination + 2 * jumpIndex + 4)) >> 27) return 0;
        if (jumpIndex) {
            output[0] = ((input[0] & 0x40) ? 0xb400 : 0x9400) | (input[0] & 31);
            output[1] = 6;
            output[2] = output[3] = 0;
        }
        output[jumpIndex] = 0xd400 | ((target >> 17) & 0x3ff);
        output[jumpIndex + 1] = static_cast<uint16_t>(target >> 1);
        output[jumpIndex + 2] = output[jumpIndex + 3] = 0;
        return jumpIndex + 4;
    }
    if ((jump || (branch.standard == 0x10000000 && branch.hasSlot && wideDelta + 65536 >= 131072)) &&
        ((target ^ (destination + 4)) >> 27) == 0) {
        output[0] = 0xd400 | ((target >> 17) & 0x3ff);
        output[1] = static_cast<uint16_t>(target >> 1);
        return 2;
    }
    if (wideDelta + 65536 >= 131072) return 0;
    output[0] = jump ? 0x9400 : branch.wide;
    output[1] = static_cast<uint16_t>(wideDelta >> 1);
    return 2;
}

static PVOID detour_compressed_copy_instruction(PVOID destination, PVOID source, PVOID *target, LONG *extra)
{
    const auto address = reinterpret_cast<ULONG_PTR>(source) - 1;
    const auto dest = !destination || destination == source ? address : reinterpret_cast<ULONG_PTR>(destination);
    if (dest & 1) return nullptr;
    bool micro = false;
    const auto remaining = detour_compressed_symbol_bytes(source, false, micro);
    uint16_t input[2] = {};
    if (remaining < 2 || !detour_mips64_image_readable(address, 2, true)) return nullptr;
    memcpy(input, reinterpret_cast<PVOID>(address), 2);
    const unsigned length = detour_compressed_long(micro, input[0]) ? 2 : 1;
    if (length == 2) {
        if (remaining < 4 || !detour_mips64_image_readable(address + 2, 2, true)) return nullptr;
        memcpy(input + 1, reinterpret_cast<PVOID>(address + 2), 2);
    }
    ULONG translated;
    if (!micro && (input[0] >> 11) == 3) {
        if (dest != address) return nullptr;
        if (target) *target = reinterpret_cast<PVOID>(detour_mips16_call_target(input, address) | !(input[0] & 0x400));
        return static_cast<PBYTE>(source) + 4;
    }
    unsigned linkedRegister;
    const int jumpRegister = detour_compressed_jump_reg(micro, input, length, linkedRegister);
    if (jumpRegister >= 0) {
        if (linkedRegister && (dest != address || linkedRegister == static_cast<unsigned>(jumpRegister))) return nullptr;
        if (target) *target = DETOUR_INSTRUCTION_TARGET_DYNAMIC;
        if (destination && dest != address) memcpy(destination, input, length * sizeof(uint16_t));
        return static_cast<PBYTE>(source) + length * sizeof(uint16_t);
    }
    DetourMips16Pc relative;
    if (!micro && detour_mips16_pc(input, length, address, relative)) {
        uint16_t words[14];
        const unsigned count = detour_mips16_copy_pc(relative, length, dest, words);
        if (!count) return nullptr;
        if (relative.loadBytes && dest != address && (relative.value - dest < count * 2 || dest - relative.value < relative.loadBytes)) return nullptr;
        if (destination && dest != address) memcpy(destination, words, count * sizeof(uint16_t));
        if (extra) *extra = (count - length) * sizeof(uint16_t);
        return static_cast<PBYTE>(source) + length * sizeof(uint16_t);
    }
    unsigned reg;
    uint32_t value;
    if (micro && detour_micromips_addiupc(input, address, reg, value)) {
        const uint32_t delta = value - (static_cast<uint32_t>(dest) & ~3u);
        uint16_t words[4];
        unsigned bytes = 4;
        if (detour_compressed_word_pc(dest) && delta + 0x1000000u < 0x2000000u) {
            words[0] = (input[0] & 0xff80) | ((delta >> 18) & 127);
            words[1] = static_cast<uint16_t>(delta >> 2);
        } else {
            words[0] = 0x41a0 | reg;
            words[1] = static_cast<uint16_t>(value >> 16);
            if (value & 0xffff) {
                words[2] = 0x5000 | (reg << 5) | reg;
                words[3] = static_cast<uint16_t>(value);
                bytes = 8;
            }
        }
        if (destination && dest != address) memcpy(destination, words, bytes);
        if (extra) *extra = bytes - 4;
        return static_cast<PBYTE>(source) + 4;
    }
    if ((!micro && detour_mips16_native_alu(input, length)) ||
        detour_compressed_plain_word(micro, input[0], input[1], translated)) {
        if (destination && dest != address) memcpy(destination, input, length * sizeof(uint16_t));
        return static_cast<PBYTE>(source) + length * sizeof(uint16_t);
    }
    uint16_t output[8];
    uint64_t branchTarget;
    const auto count = micro ? detour_micromips_copy_branch(input, length, address, dest, output, &branchTarget) :
                               detour_mips16_copy_branch(input, length, address, dest, output, &branchTarget);
    if (!count) return nullptr;
    if (target) *target = reinterpret_cast<PVOID>(branchTarget | !(micro && (input[0] & 0xfc00) == 0xf000));
    if (destination && dest != address) {
        memcpy(destination, output, count * sizeof(uint16_t));
        if (extra) *extra = static_cast<LONG>((count - length) * sizeof(uint16_t));
    }
    return static_cast<PBYTE>(source) + length * sizeof(uint16_t);
}
#endif

PVOID WINAPI DetourCopyInstruction(PVOID destination, PVOID *, PVOID source,
                                   PVOID *target, LONG *extra)
{
    if (target) *target = DETOUR_INSTRUCTION_TARGET_NONE;
    if (extra) *extra = 0;
    if (!source) return NULL;
    auto src = static_cast<PBYTE>(source);
#if defined(__GLIBC__) && !defined(DETOURS_MIPS64_R6) && !defined(DETOURS_MIPS64_OCTEON)
    if (reinterpret_cast<ULONG_PTR>(src) & 1) {
        auto next = detour_compressed_copy_instruction(destination, source, target, extra);
        if (!next) SetLastError(ERROR_INVALID_BLOCK);
        return next;
    }
#endif
    if ((reinterpret_cast<ULONG_PTR>(src) | reinterpret_cast<ULONG_PTR>(destination)) & (sizeof(ULONG) - 1)) {
        SetLastError(ERROR_INVALID_BLOCK);
        return NULL;
    }
    ULONG instruction = detour_mips64_read(src);
#ifdef DETOURS_MIPS64_R6
    const auto address = reinterpret_cast<ULONG_PTR>(src);
    uint64_t branchTarget = 0;
    const bool bposge32c = (instruction & 0xffff0000u) == 0x04180000u;
    const bool delayed = detour_mips64r6_source_words(instruction) == 2 || detour_mips64r6_cop2_branch(instruction);
    const bool jump = detour_mips64r6_jump_target(instruction, address, branchTarget);
    const bool jalr = detour_mips64r6_jalr(instruction);
    const bool delayedLink = (instruction >> 26) == 3 || detour_mips64r6_bal(instruction) ||
        detour_mips64r6_nal(instruction) || (jalr && (instruction & 0xf800));
    if (jump ||
        detour_mips64r6_compact26_target(instruction, address, branchTarget) ||
        detour_mips64r6_compare_target(instruction, address, branchTarget)) {
        if (target) *target = reinterpret_cast<PVOID>(branchTarget);
    } else if (jalr) {
        if (target) *target = DETOUR_INSTRUCTION_TARGET_DYNAMIC;
    } else if (bposge32c || (delayed && !detour_mips64r6_nal(instruction)) || detour_mips64r6_is_compact_link(instruction)) {
        const auto offset = static_cast<int64_t>((instruction & 0xffff) ^ 0x8000) - 0x8000;
        branchTarget = address + 4 + static_cast<uint64_t>(offset * 4);
        if (target) *target = reinterpret_cast<PVOID>(branchTarget);
    } else if (((instruction >> 26) == 0x36 || (instruction >> 26) == 0x3e) && !(instruction & 0x03e00000)) {
        if (target) *target = DETOUR_INSTRUCTION_TARGET_DYNAMIC;
    }
    if (delayed || bposge32c) {
        if (!destination || destination == source) return src + sizeof(ULONG);
        const auto next = reinterpret_cast<ULONG_PTR>(destination) + sizeof(ULONG);
        const auto delta = branchTarget - next;
        if (delayedLink || (jump && ((branchTarget ^ next) >> 28)) ||
            (!jump && !jalr && delta >= 0x20000 && delta < UINT64_C(0) - 0x20000)) {
            SetLastError(ERROR_INVALID_BLOCK);
            return NULL;
        }
        if (!jump && !jalr) instruction = (instruction & 0xffff0000) | ((delta >> 2) & 0xffff);
        memcpy(destination, &instruction, sizeof(instruction));
        return src + sizeof(ULONG);
    }
    DetourMips64r6Words words;
    const auto count = detour_mips64r6_relocate(instruction, 0, address,
        destination ? reinterpret_cast<ULONG_PTR>(destination) : address, words);
    if (!count) {
        SetLastError(ERROR_INVALID_BLOCK);
        return NULL;
    }
    if (destination && destination != source) {
        memcpy(destination, words, count * sizeof(ULONG));
        if (extra) *extra = static_cast<LONG>((count - 1) * sizeof(ULONG));
    }
#else
    if (!detour_mips64_can_copy(instruction)) {
        const ULONG opcode = instruction >> 26;
        const ULONG selector = (instruction >> 16) & 31;
        const ULONG function = instruction & 63;
        bool relative = detour_mips64_relative_branch(instruction);
#if __mips_isa_rev >= 2 && !defined(DETOURS_MIPS64_OCTEON)
        relative |= detour_mips64_cop2_branch(instruction);
#endif
        const bool direct = opcode == 2 || opcode == 3 || opcode == 29;
        const bool indirect = detour_mips64_indirect_branch(instruction);
        if (target) *target = DETOUR_INSTRUCTION_TARGET_DYNAMIC;
        if (!relative && !direct && !indirect) {
            SetLastError(ERROR_INVALID_BLOCK);
            return NULL;
        }
        const auto address = indirect ? 0 : detour_mips64_static_target(src, instruction);
        if (target && !indirect) *target = reinterpret_cast<PVOID>(address);
        if (destination) {
            const bool link = opcode == 3 || opcode == 29 || (opcode == 1 && selector >= 16 && selector <= 19) ||
                (indirect && function == 9 && (instruction & 0xf800));
            const auto dest = reinterpret_cast<ULONG_PTR>(destination);
            const auto next = dest + sizeof(ULONG);
            const auto delta = static_cast<LONG64>(address - next);
            if ((link && destination != source) ||
                (direct && ((address ^ next) >> 28)) ||
                (relative && (delta < -0x20000 || delta > 0x1fffc || delta % 4 != 0))) {
                SetLastError(ERROR_INVALID_BLOCK);
                return NULL;
            }
            if (relative) instruction = (instruction & 0xffff0000) | (static_cast<ULONG>(delta / 4) & 0xffff);
        }
    }
    if (destination && destination != source) memcpy(destination, &instruction, sizeof(instruction));
#endif
    return src + sizeof(instruction);
}

BOOL WINAPI DetourSetCodeModule(HMODULE, BOOL)
{
    return TRUE;
}
#elif defined(DETOURS_LOONGARCH64)
#include "loongarch64.h"

static LONG64 signExtend(ULONG value, ULONG bits)
{
    const ULONG sign = 1u << (bits - 1);
    return static_cast<LONG64>(value ^ sign) - sign;
}

static PVOID detour_loongarch_copy(PBYTE dst, PBYTE src, PVOID *target, LONG *extra, bool emit)
{
    if (target) *target = DETOUR_INSTRUCTION_TARGET_NONE;
    if (extra) *extra = 0;
    if (!src) return NULL;
    const auto destination = dst;
    if ((reinterpret_cast<ULONG_PTR>(src) | reinterpret_cast<ULONG_PTR>(dst)) & (sizeof(ULONG) - 1)) {
        if (emit) SetLastError(ERROR_INVALID_BLOCK);
        return NULL;
    }
    const ULONG instruction = detour_loongarch_read(src);
    const ULONG major = instruction >> 26;
    const ULONG opcode = instruction >> 25;
#ifdef DETOURS_LOONGARCH_LBT_JISCR0
    if ((instruction & 0xfc0003e0) == 0x48000200 && detour_loongarch_allows_jiscr0()) {
        if (target) *target = DETOUR_INSTRUCTION_TARGET_DYNAMIC;
        if (dst && dst != src && emit) detour_loongarch_emit(dst, instruction);
        return src + sizeof(ULONG);
    }
#endif
    const ULONG trap = instruction & 0xffff8000;
    const ULONG assertion = instruction & 0xffff801f;
    const bool mayAssert = assertion == 0x00018000 ||
        (assertion == 0x00010000 && ((instruction >> 5) & 31) != ((instruction >> 10) & 31));
    const bool unsupportedBranch = major == 0x12 && (instruction & 0x200);
    const bool explicitTrap = trap == 0x002a0000 || trap == 0x002a8000 || trap == 0x002b0000 || trap == 0x002b8000;
    if (explicitTrap || mayAssert || unsupportedBranch) {
        if (dst == src) return src + sizeof(ULONG);
        if (emit) SetLastError(ERROR_INVALID_BLOCK);
        return nullptr;
    }
    const auto write = [&](ULONG word) {
        if (emit) detour_loongarch_emit(dst, word);
        else dst += sizeof(ULONG);
    };
    const auto loadAddress = [&](ULONG reg, PBYTE address) {
        if (emit) detour_loongarch_load_pc_address(dst, reg, address);
        else dst += detour_loongarch_address_size(dst, address);
    };

    if (opcode >= 0x0c && opcode <= 0x0f && (instruction & 31) != 0) {
        if (dst == src) return src + sizeof(ULONG);
        constexpr ULONG immediateMask = 0xfffff;
        const LONG64 immediate = signExtend((instruction >> 5) & immediateMask, 20);
        const ULONG shift = opcode == 0x0c ? 2 : (opcode == 0x0f ? 18 : 12);
        const LONG64 scale = LONG64{1} << shift;
        ULONG_PTR address = reinterpret_cast<ULONG_PTR>(src) + immediate * scale;
        if (opcode == 0x0d) address &= ~ULONG_PTR{0xfff};
        if (dst) {
            auto targetAddress = reinterpret_cast<PBYTE>(address);
            const auto pc = reinterpret_cast<ULONG_PTR>(dst);
            const auto base = opcode == 0x0d ? pc & ~ULONG_PTR{0xfff} : pc;
            const auto delta = static_cast<LONG64>(address - base);
            constexpr LONG64 limit = LONG64{1} << 19;
            if (detour_loongarch_address_size(dst, targetAddress) > sizeof(ULONG) &&
                delta >= -limit * scale && delta < limit * scale && delta % scale == 0) {
                const auto encoded = static_cast<ULONG>(delta / scale) & immediateMask;
                write((instruction & ~(immediateMask << 5)) | (encoded << 5));
            } else {
                loadAddress(instruction & 31, targetAddress);
            }
        }
    }
    else if ((major >= 0x10 && major <= 0x12) || (major >= 0x14 && major <= 0x1b)) {
        const ULONG bits = major <= 0x12 ? 21 : (major <= 0x15 ? 26 : 16);
        const ULONG highMask = (1u << (bits - 16)) - 1;
        const ULONG words = ((instruction & highMask) << 16) | ((instruction >> 10) & 0xffff);
        const auto address = reinterpret_cast<ULONG_PTR>(src) + signExtend(words, bits) * 4;
        auto branchTarget = reinterpret_cast<PBYTE>(address);
        if (target) *target = branchTarget;
        if (dst == src) return src + sizeof(ULONG);
        if (dst) {
            const bool link = major == 0x15;
            auto branchSite = link ? dst + detour_loongarch_address_size(dst, src + 4) : dst;
            auto relocatedTarget = branchTarget == src ? destination : branchTarget;
            const LONG64 delta = detour_loongarch_delta(branchSite, relocatedTarget);
            if (detour_loongarch_fits(delta, bits)) {
                if (link) loadAddress(1, src + 4);
                write(detour_loongarch_branch(link ? 0x50000000 : instruction, delta, bits));
            }
            else if (link && detour_loongarch_fits(detour_loongarch_delta(src + 4, relocatedTarget), 16)) {
                const auto fromLink = detour_loongarch_delta(src + 4, relocatedTarget);
                loadAddress(1, src + 4);
                write(detour_loongarch_branch(0x4c000020, fromLink, 16));
            }
            else if (bits != 26 && detour_loongarch_fits(detour_loongarch_delta(dst + 4, relocatedTarget), 26)) {
                const ULONG invert = major == 0x12 ? (1u << 8) : (1u << 26);
                write(detour_loongarch_branch(instruction ^ invert, 8, bits));
                write(detour_loongarch_branch(0x50000000, detour_loongarch_delta(dst, relocatedTarget), 26));
            }
            else {
                if (emit) SetLastError(ERROR_INVALID_BLOCK);
                return NULL;
            }
        }
    }
    else if (major == 0x13) {
        if (target) *target = DETOUR_INSTRUCTION_TARGET_DYNAMIC;
        if (dst == src) return src + sizeof(ULONG);
        const ULONG link = instruction & 31;
        const ULONG base = (instruction >> 5) & 31;
        if (link && link == base) {
            if (emit) SetLastError(ERROR_INVALID_BLOCK);
            return NULL;
        }
        if (dst) {
            if (link) loadAddress(link, src + 4);
            write(instruction & ~31u);
        }
    }
    else if (dst && destination != src) {
        write(instruction);
    }
    if (extra && dst && destination != src) *extra = static_cast<LONG>(dst - destination) - 4;
    return src + 4;
}

size_t detour_loongarch_copy_size(PBYTE destination, PBYTE source)
{
    LONG extra = 0;
    return detour_loongarch_copy(destination, source, nullptr, &extra, false) ? sizeof(ULONG) + extra : 0;
}

PVOID WINAPI DetourCopyInstruction(PVOID destination, PVOID *, PVOID source, PVOID *target, LONG *extra)
{
    return detour_loongarch_copy(static_cast<PBYTE>(destination), static_cast<PBYTE>(source), target, extra, true);
}

BOOL WINAPI DetourSetCodeModule(HMODULE, BOOL)
{
    return TRUE;
}
#elif defined(DETOURS_ARM64)
#include "../../extensions/notify/asm/notify_arm64_layout.h"
#include "pointer_auth.h"

#define DetourCopyInstruction DetourCopyInstructionArm64Vendor
#include "../../vendor/Detours/src/disasm.cpp"
#undef DetourCopyInstruction

PVOID WINAPI DetourCopyInstruction(PVOID destination, PVOID *pool, PVOID source,
                                   PVOID *target, LONG *extra)
{
    if (target) *target = DETOUR_INSTRUCTION_TARGET_NONE;
    if (extra) *extra = 0;
    if (!source) return nullptr;
    if ((reinterpret_cast<ULONG_PTR>(source) | reinterpret_cast<ULONG_PTR>(destination)) & (sizeof(ULONG) - 1)) {
        SetLastError(ERROR_INVALID_BLOCK);
        return nullptr;
    }

    source = detour_code_pointer(source);

    ULONG instruction;
    memcpy(&instruction, source, sizeof(instruction));
#ifdef _LINUX
    const bool unconditional = (instruction & 0x7c000000) == 0x14000000;
#else
    const bool unconditional = (instruction & 0xfc000000) == 0x14000000;
#endif
    const bool conditional = (instruction & 0xff000000) == 0x54000000;
    const bool consistent = conditional && (instruction & 0x10) != 0;
    const bool compare = (instruction & 0x7e000000) == 0x34000000;
    const bool bitTest = (instruction & 0x7e000000) == 0x36000000;
    if (consistent || (destination && (unconditional || conditional || compare || bitTest))) {
        const unsigned width = unconditional ? 26 : bitTest ? 14 : 19;
        const ULONG sign = 1u << (width - 1);
        const ULONG immediate = (instruction >> (unconditional ? 0 : 5)) & (2 * sign - 1);
        const LONG offset = (static_cast<LONG>(immediate ^ sign) - static_cast<LONG>(sign)) * 4;
        const auto address = reinterpret_cast<ULONG_PTR>(source) + offset;
        if (!destination) {
            if (target) *target = reinterpret_cast<PVOID>(address);
            return static_cast<PBYTE>(source) + sizeof(ULONG);
        }
        const auto destAddress = reinterpret_cast<ULONG_PTR>(destination);
        constexpr LONG64 branchLimit = 1 << 27;
        const bool always = conditional && (instruction & 0xe) == 0xe;
        const auto delta = static_cast<LONG64>(address - destAddress);
        if (bitTest && delta >= -(1 << 15) && delta < (1 << 15)) {
            constexpr ULONG bitTestMask = 0x3fff;
            const ULONG direct = (instruction & ~(bitTestMask << 5)) |
                ((static_cast<ULONG>(delta / 4) & bitTestMask) << 5);
            memcpy(destination, &direct, sizeof(direct));
            if (target) *target = reinterpret_cast<PVOID>(address);
            return static_cast<PBYTE>(source) + sizeof(ULONG);
        }
        constexpr LONG64 conditionalLimit = 1 << 20;
        constexpr ULONG conditionalMask = 0x7ffff;
        if (consistent && delta >= -conditionalLimit && delta < conditionalLimit && delta % 4 == 0) {
            const ULONG direct = (instruction & ~(conditionalMask << 5)) |
                ((static_cast<ULONG>(delta / 4) & conditionalMask) << 5);
            memcpy(destination, &direct, sizeof(direct));
            if (target) *target = reinterpret_cast<PVOID>(address);
            return static_cast<PBYTE>(source) + sizeof(ULONG);
        }
        const auto branchDelta = delta - (unconditional || always ? 0 : 4);
        if (branchDelta < -branchLimit || branchDelta >= branchLimit || branchDelta % 4 != 0) {
            SetLastError(ERROR_INVALID_BLOCK);
            return nullptr;
        }
        if (always) {
            const ULONG direct = 0x14000000 | (static_cast<ULONG>(delta / 4) & 0x03ffffff);
            memcpy(destination, &direct, sizeof(direct));
            if (target) *target = reinterpret_cast<PVOID>(address);
            return static_cast<PBYTE>(source) + sizeof(ULONG);
        }
        if (consistent) {
            const ULONG code[] = {
                ((instruction & ~(conditionalMask << 5)) ^ 1u) | (2u << 5),
                0x14000000 | (static_cast<ULONG>(branchDelta / 4) & 0x03ffffff),
            };
            memcpy(destination, code, sizeof(code));
            if (target) *target = reinterpret_cast<PVOID>(address);
            if (extra) *extra = sizeof(ULONG);
            return static_cast<PBYTE>(source) + sizeof(ULONG);
        }
    }
    if ((instruction & 0x3b000000) != 0x18000000) {
        return DetourCopyInstructionArm64Vendor(destination, pool, source, target, extra);
    }

    const bool vector = (instruction & 0x04000000) != 0;
    const ULONG operation = instruction >> 30;
    if (vector && operation == 3) {
        SetLastError(ERROR_INVALID_BLOCK);
        return nullptr;
    }
    constexpr ULONG immediateMask = 0x7ffff;
    const ULONG immediate = (instruction >> 5) & immediateMask;
    const LONG offset = (static_cast<LONG>(immediate ^ 0x40000) - 0x40000) * 4;
    const auto address = reinterpret_cast<ULONG_PTR>(source) + offset;
    const auto delta = static_cast<LONG64>(address - reinterpret_cast<ULONG_PTR>(destination));
    constexpr LONG64 limit = 1 << 20;
    ULONG code[7];
    size_t count = 0;
    if (destination && delta >= -limit && delta < limit && delta % 4 == 0) {
        code[count++] = (instruction & ~(immediateMask << 5)) |
            ((static_cast<ULONG>(delta / 4) & immediateMask) << 5);
    } else {
        const ULONG reg = instruction & 31;
        const bool preserve = vector || operation == 3 || reg == 31;
        const ULONG base = preserve ? 17 : reg;
        constexpr ULONG stackBytes = 16 + DETOURS_NOTIFY_ARM64_RED_ZONE;
        static_assert(stackBytes <= 255 && stackBytes % 16 == 0, "ARM64 scratch stack frame");
        if (preserve) code[count++] = 0xf8000ff1 | (((0u - stackBytes) & 0x1ff) << 12);
        for (ULONG halfword = 0; halfword < 4; ++halfword) {
            const auto value = static_cast<ULONG>((address >> (16 * halfword)) & 0xffff);
            code[count++] = (halfword ? 0xf2800000 : 0xd2800000) |
                (halfword << 21) | (value << 5) | base;
        }
        constexpr ULONG scalarLoads[] = {0xb9400000, 0xf9400000, 0xb9800000, 0xf9800000};
        constexpr ULONG vectorLoads[] = {0xbd400000, 0xfd400000, 0x3dc00000};
        code[count++] = (vector ? vectorLoads[operation] : scalarLoads[operation]) | (base << 5) | reg;
        if (preserve) code[count++] = 0xf84007f1 | (stackBytes << 12);
    }
    if (destination) memcpy(destination, code, count * sizeof(ULONG));
    if (extra) *extra = static_cast<LONG>((count - 1) * sizeof(ULONG));
    return static_cast<PBYTE>(source) + sizeof(ULONG);
}
#else
#include "disasm_detours.inc"
#endif
