#pragma once

static inline SIZE_T detour_x86_readable(const BYTE *code, SIZE_T limit, LONG *queryError = nullptr)
{
    SIZE_T available = 0;
    const auto start = reinterpret_cast<ULONG_PTR>(code);
    if (limit > UINTPTR_MAX - start) limit = UINTPTR_MAX - start;
    while (available < limit) {
        const auto address = start + available;
        MEMORY_BASIC_INFORMATION region{};
        int readable = 0, writable = 0, executable = 0;
        if (!VirtualQuery(reinterpret_cast<PVOID>(address), &region, sizeof(region))) {
            if (queryError) {
#ifdef _DARWIN
                if (GetLastError() != ERROR_MACH_FAIL_BASE + KERN_INVALID_ADDRESS)
#endif
                    *queryError = GetLastError();
            }
            break;
        }
        if (region.State != MEM_COMMIT || !WinProtToRWX(region.Protect, &readable, &writable, &executable) ||
            !readable) break;
        const auto offset = address - reinterpret_cast<ULONG_PTR>(region.BaseAddress);
        if (offset >= region.RegionSize) break;
        const auto span = region.RegionSize - offset;
        available += span < limit - available ? span : limit - available;
    }
    return available;
}
