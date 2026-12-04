#pragma once

#include <string.h>
#if defined(DETOURS_LOONGARCH_LBT_AUTO) || defined(DETOURS_LOONGARCH_OLDWORLD_TRAP)
#if __has_include(<asm/hwcap.h>)
#include <asm/hwcap.h>
#endif
#include <sys/auxv.h>
#endif

#ifndef __loongarch64
#error LoongArch detours require the LoongArch64 instruction set
#endif

size_t detour_loongarch_copy_size(PBYTE destination, PBYTE source);

#ifdef DETOURS_LOONGARCH_LBT_JISCR0
inline bool detour_loongarch_allows_jiscr0()
{
#ifdef DETOURS_LOONGARCH_LBT_AUTO
#ifdef HWCAP_LOONGARCH_LBT_X86
    return (getauxval(AT_HWCAP) & HWCAP_LOONGARCH_LBT_X86) != 0;
#else
    return false;
#endif
#else
    return true;
#endif
}
#endif

inline ULONG detour_loongarch_read(PBYTE code)
{
    ULONG instruction;
    memcpy(&instruction, code, sizeof(instruction));
    return instruction;
}

inline void detour_loongarch_emit(PBYTE &code, ULONG instruction)
{
    memcpy(code, &instruction, sizeof(instruction));
    code += sizeof(instruction);
}

inline void detour_loongarch_load(PBYTE &code, ULONG reg, ULONG_PTR address)
{
    detour_loongarch_emit(code, 0x14000000 | ((address >> 12) & 0xfffff) << 5 | reg);
    detour_loongarch_emit(code, 0x03800000 | (address & 0xfff) << 10 | reg << 5 | reg);
    detour_loongarch_emit(code, 0x16000000 | ((address >> 32) & 0xfffff) << 5 | reg);
    detour_loongarch_emit(code, 0x03000000 | ((address >> 52) & 0xfff) << 10 | reg << 5 | reg);
}

inline LONG64 detour_loongarch_delta(PBYTE destination, PBYTE target)
{
    return static_cast<LONG64>(reinterpret_cast<ULONG_PTR>(target) -
                               reinterpret_cast<ULONG_PTR>(destination));
}

inline bool detour_loongarch_fits(LONG64 delta, ULONG bits)
{
    const LONG64 reach = LONG64{1} << (bits + 1);
    return delta >= -reach && delta < reach && (delta & 3) == 0;
}

inline bool detour_loongarch_fits_address_pair(LONG64 delta)
{
    constexpr LONG64 reach = LONG64{1} << 31;
    constexpr LONG64 halfPage = 1 << 11;
    return delta >= -reach - halfPage && delta < reach - halfPage;
}

inline ULONG detour_loongarch_pc_address_instruction(PBYTE code, PBYTE address)
{
    constexpr struct {
        ULONG opcode;
        LONG64 scale;
    } encodings[] = {{0x18000000, 1 << 2}, {0x1c000000, 1 << 12}, {0x1e000000, 1 << 18}};
    const auto delta = detour_loongarch_delta(code, address);
    for (const auto &encoding : encodings) {
        const auto reach = (LONG64{1} << 19) * encoding.scale;
        if (delta >= -reach && delta < reach && delta % encoding.scale == 0) {
            return encoding.opcode | ((static_cast<ULONG>(delta / encoding.scale) & 0xfffff) << 5);
        }
    }
    constexpr ULONG_PTR pageMask = (1 << 12) - 1;
    const auto target = reinterpret_cast<ULONG_PTR>(address);
    if ((target & pageMask) == 0) {
        const auto base = reinterpret_cast<ULONG_PTR>(code) & ~pageMask;
        const auto pageDelta = static_cast<LONG64>(target - base);
        constexpr LONG64 reach = LONG64{1} << 31;
        if (pageDelta >= -reach && pageDelta < reach) {
            return 0x1a000000 | ((static_cast<ULONG>(pageDelta / (1 << 12)) & 0xfffff) << 5);
        }
    }
    return 0;
}

inline size_t detour_loongarch_address_size(PBYTE code, PBYTE address)
{
    const auto delta = detour_loongarch_delta(code, address);
    if (detour_loongarch_pc_address_instruction(code, address)) return sizeof(ULONG);
    return (detour_loongarch_fits_address_pair(delta) ? 2 : 4) * sizeof(ULONG);
}

inline void detour_loongarch_load_pc_address(PBYTE &code, ULONG reg, PBYTE address)
{
    const auto delta = detour_loongarch_delta(code, address);
    if (const auto instruction = detour_loongarch_pc_address_instruction(code, address)) {
        detour_loongarch_emit(code, instruction | reg);
    } else if (detour_loongarch_fits_address_pair(delta)) {
        constexpr LONG64 pageSize = 1 << 12;
        constexpr LONG64 reach = LONG64{1} << 31;
        const auto high = (delta + reach + pageSize / 2) / pageSize - reach / pageSize;
        const auto low = delta - high * pageSize;
        detour_loongarch_emit(code, 0x1c000000 | ((static_cast<ULONG>(high) & 0xfffff) << 5) | reg);
        detour_loongarch_emit(code, 0x02c00000 | ((static_cast<ULONG>(low) & 0xfff) << 10) | (reg << 5) | reg);
    } else {
        detour_loongarch_load(code, reg, reinterpret_cast<ULONG_PTR>(address));
    }
}

inline ULONG detour_loongarch_branch(ULONG instruction, LONG64 delta, ULONG bits)
{
    const ULONG words = static_cast<ULONG>(delta / 4);
    const ULONG highMask = (1u << (bits - 16)) - 1;
    return (instruction & ~(0x03fffc00u | highMask)) |
           ((words & 0xffff) << 10) | ((words >> 16) & highMask);
}

inline void detour_loongarch_jump(PBYTE code, PBYTE target)
{
    detour_loongarch_emit(code, detour_loongarch_branch(0x50000000, detour_loongarch_delta(code, target), 26));
}

inline bool detour_loongarch_pc_jump(PBYTE &code, PBYTE target, ULONG scratch)
{
    constexpr LONG64 step = LONG64{1} << 18;
    constexpr LONG64 reach = LONG64{1} << 37;
    const auto delta = detour_loongarch_delta(code, target);
    if ((delta & 3) || delta < -reach - step / 2 || delta >= reach - step / 2) return false;
    const auto high = (delta + reach + step / 2) / step - reach / step;
    const auto low = (delta - high * step) / 4;
    detour_loongarch_emit(code, 0x1e000000 | ((static_cast<ULONG>(high) & 0xfffff) << 5) | scratch);
    detour_loongarch_emit(code, 0x4c000000 | ((static_cast<ULONG>(low) & 0xffff) << 10) | (scratch << 5));
    return true;
}
