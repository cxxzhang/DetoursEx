#include "mips16_relocate.h"
#ifdef DETOURS_GNU_SIM_N64
#include "mips16_pc_relocate.h"
extern "C" uint64_t original_ldpc(), copy_ldpc();
#endif

#define DECLARE_PAIR(name) extern "C" int original_##name(int), copy_##name(int), \
    original_##name##_widen(int), copy_##name##_widen(int), original_##name##_extended(int), copy_##name##_extended(int)
DECLARE_PAIR(always);
DECLARE_PAIR(eqz);
DECLARE_PAIR(nez);
DECLARE_PAIR(teqz);
DECLARE_PAIR(tnez);

extern "C" int verify_mips16()
{
#ifdef DETOURS_GNU_SIM_N64
    const auto pc = reinterpret_cast<uintptr_t>(original_ldpc) & ~uintptr_t{1};
    const auto copyPc = reinterpret_cast<uintptr_t>(copy_ldpc) & ~uintptr_t{1};
    auto destination = reinterpret_cast<volatile uint16_t *>(copyPc);
    const uint16_t input[2] = {*reinterpret_cast<const uint16_t *>(pc), 0};
    uint16_t output[14];
    DetourMips16Pc load;
    if (pc % 8 != 6 || copyPc % 8 != 0 || !detour_mips16_pc(input, 1, pc, load) || !load.wide || load.loadBytes != 8 ||
        detour_mips16_copy_pc(load, 1, copyPc, output) != 2 || output[0] != destination[0] || output[1] != destination[1]) return 10;
    destination[0] = output[0];
    destination[1] = output[1];
    decltype(&original_ldpc) volatile originalLoad = original_ldpc, copiedLoad = copy_ldpc;
    if (originalLoad() != UINT64_C(0x1234567887654321) || copiedLoad() != UINT64_C(0x1234567887654321)) return 11;
#endif
    using Function = int (*)(int);
#define PAIRS(name) {{original_##name, copy_##name}, {original_##name##_widen, copy_##name##_widen}, \
                     {original_##name##_extended, copy_##name##_extended}}
    const Function pairs[][3][2] = {PAIRS(always), PAIRS(eqz), PAIRS(nez), PAIRS(teqz), PAIRS(tnez)};
    for (unsigned index = 0; index < 5; ++index) {
        for (unsigned form = 0; form < 3; ++form) {
            const auto &entries = pairs[index][form];
            auto source = reinterpret_cast<const uint16_t *>((reinterpret_cast<uintptr_t>(entries[0]) & ~uintptr_t{1}) + 2);
            auto destination = reinterpret_cast<volatile uint16_t *>((reinterpret_cast<uintptr_t>(entries[1]) & ~uintptr_t{1}) + 2);
            uint16_t words[2] = {};
            const auto size = detour_mips16_copy_branch(source, form == 2 ? 2 : 1, reinterpret_cast<uintptr_t>(source),
                                                        reinterpret_cast<uintptr_t>(destination), words);
            if (size != (form ? 2u : 1u)) return 1;
            for (unsigned word = 0; word < size; ++word) {
                if (destination[word] != words[word]) return 5;
                destination[word] = words[word];
            }
            if (form == 2) {
                uint16_t restored[2];
                if (detour_mips16_copy_branch(words, 2, reinterpret_cast<uintptr_t>(destination),
                        reinterpret_cast<uintptr_t>(source), restored) != 2 ||
                    restored[0] != source[0] || restored[1] != source[1]) return 8;
            }
            for (int input = 0; input <= 1; ++input) {
                const bool taken = !index || ((index == 1 || index == 3) == !input);
                for (auto entry : entries) if (entry(input) != (taken ? 2 : 1)) return 2;
            }
        }
        const auto source = reinterpret_cast<const uint16_t *>((reinterpret_cast<uintptr_t>(pairs[index][0][0]) & ~uintptr_t{1}) + 2);
        uint16_t instruction = 0;
        const uint64_t site = UINT64_C(0x120001000);
        const uint64_t limit = index ? 256 : 2048;
        const uint16_t base = *source & (index ? 0xff00 : 0xf800);
        if (!detour_mips16_copy_short_branch(base, site, site + limit, instruction) ||
            instruction != (base | (limit / 2)) ||
            !detour_mips16_copy_short_branch(base, site, site - limit + 2, instruction) ||
            instruction != (base | (limit / 2 - 1))) return 3;
        instruction = 0xdead;
        if (detour_mips16_copy_short_branch(base, site, site + limit + 2, instruction) ||
            detour_mips16_copy_short_branch(base, site, site - limit, instruction) ||
            detour_mips16_copy_short_branch(base, site | 1, site, instruction) ||
            detour_mips16_copy_short_branch(base, site, site | 1, instruction) ||
            detour_mips16_copy_short_branch(0xf000, site, site, instruction) ||
            detour_mips16_copy_short_branch(0x6200, site, site, instruction) || instruction != 0xdead) return 4;
        uint16_t encoded[2] = {0xf000, base};
        uint16_t words[2] = {0xdead, 0xbeef};
        if (detour_mips16_copy_branch(encoded, 1, site, site, words) ||
            detour_mips16_copy_branch(encoded, 2, site, site + 65538, words) ||
            detour_mips16_copy_branch(encoded, 2, site, site - 65536, words) ||
            words[0] != 0xdead || words[1] != 0xbeef) return 6;
        if (detour_mips16_copy_branch(encoded, 2, site, site + 65536, words) != 2 ||
            words[0] != 0xf010 || words[1] != base ||
            detour_mips16_copy_branch(encoded, 2, site, site - 65534, words) != 2 ||
            words[0] != 0xf7ef || words[1] != (base | 31)) return 7;
        encoded[1] |= 0x20;
        if (detour_mips16_copy_branch(encoded, 2, site, site, words) ||
            words[0] != 0xf7ef || words[1] != (base | 31)) return 9;
    }
    return 0;
}
