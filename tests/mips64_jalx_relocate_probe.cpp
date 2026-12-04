using ULONG = unsigned int;
using ULONG_PTR = unsigned long;
using LONG = int;
using LONG64 = long long;
using PBYTE = unsigned char *;

#include "mips64.h"

extern "C" void *memcpy(void *destination, const void *source, size_t size)
{
    auto output = static_cast<PBYTE>(destination);
    auto input = static_cast<const unsigned char *>(source);
    for (size_t index = 0; index < size; ++index) output[index] = input[index];
    return destination;
}

extern "C" PBYTE prepare_jalx(PBYTE source, PBYTE destination)
{
    const auto instruction = detour_mips64_read(source);
    auto end = destination;
    if (!detour_mips64_copy_branch_pair(end, source, instruction, nullptr, false)) return nullptr;
    for (auto byte = destination; byte != end; ++byte) if (*byte) return nullptr;
    auto output = destination;
    if (!detour_mips64_copy_branch_pair(output, source, instruction) || output != end) return nullptr;
    return destination;
}

extern "C" int reject_jalx(PBYTE source, PBYTE destination)
{
    const auto instruction = detour_mips64_read(source);
    auto dry = destination, output = destination;
    if (detour_mips64_copy_branch_pair(dry, source, instruction, nullptr, false) || dry != destination ||
        detour_mips64_copy_branch_pair(output, source, instruction) || output != destination) return 1;
    for (unsigned index = 0; index < 128; ++index) if (destination[index]) return 1;
    return 0;
}
