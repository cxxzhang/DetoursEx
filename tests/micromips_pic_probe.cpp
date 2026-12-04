#include "micromips_relocate.h"

extern "C" int prepare_pic_prefix(uintptr_t entry, uint32_t *output, unsigned words)
{
    const auto code = reinterpret_cast<const uint16_t *>(entry & ~uintptr_t{1});
    for (unsigned index = 0; index < words; ++index) {
        const auto word = detour_micromips_pic_word(code[index * 2], code[index * 2 + 1]);
        if (!word) return 0;
        output[index] = word;
    }
    return 1;
}
