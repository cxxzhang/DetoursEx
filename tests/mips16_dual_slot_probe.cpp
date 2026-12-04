#include "mips16_pc_relocate.h"

extern "C" int prepare_dual_slot(uintptr_t tagged, uint32_t *delayed, uint32_t *standalone)
{
    const auto entry = tagged & ~uintptr_t{1};
    if ((entry & 7) != 2) return 0;
    const auto slot = *reinterpret_cast<const uint16_t *>(entry + 8);
    DetourMips16Pc relative;
    return detour_mips16_entry_pc_slot(slot, entry + 4, entry, *delayed, relative) &&
           detour_mips16_entry_pc_slot(slot, entry + 8, entry, *standalone, relative);
}
