#include "micromips_relocate.h"

extern "C" unsigned char original_dsp_branch[], copied_dsp_branch[];

extern "C" int prepare_dsp_copy()
{
    const auto source = reinterpret_cast<uintptr_t>(original_dsp_branch) & ~uintptr_t{1};
    const auto dest = reinterpret_cast<uintptr_t>(copied_dsp_branch) & ~uintptr_t{1};
    const auto code = reinterpret_cast<const uint16_t *>(source);
    const uint16_t input[] = {code[0], code[1]};
    uint16_t output[2];
    uint64_t target;
    const uint16_t limits[][2] = {{0x4360, 0x8000}, {0x4360, 0x7fff}};
    for (const auto &limit : limits) {
        const bool negative = limit[1] == 0x8000;
        if (detour_micromips_copy_i16(limit, source, source, output, &target) != 2 || output[1] != limit[1] ||
            target != (negative ? source + 4 - 65536 : source + 4 + 65534) ||
            detour_micromips_copy_i16(limit, source, negative ? source + 2 : source - 2, output, &target)) return 0;
    }
    if (input[0] != 0x4360 || detour_micromips_copy_i16(input, source, dest, output, &target) != 2 ||
        target <= source || target >= dest || output[1] == input[1]) return 0;
    auto copy = reinterpret_cast<volatile uint16_t *>(dest);
    copy[0] = output[0];
    copy[1] = output[1];
    return 1;
}
