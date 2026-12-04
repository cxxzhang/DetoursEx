#pragma once

#if defined(__APPLE__) && defined(__aarch64__)
#define DETOURS_ARM64_PTRAUTH 1
#endif

#if defined(__APPLE__) && defined(__arm64e__)
#include <ptrauth.h>
#define DETOURS_ARM64E 1
#endif

static inline void *detour_strip_code_pointer(void *pointer)
{
#ifdef DETOURS_ARM64_PTRAUTH
    __asm__("xpaci %0" : "+r"(pointer));
#endif
    return pointer;
}

static inline void *detour_code_pointer(void *pointer)
{
#ifdef DETOURS_ARM64_PTRAUTH
    // Accept raw code addresses as well as standard discriminator-0 function
    // pointers. Authenticate signed input instead of silently stripping its PAC.
    if (pointer != detour_strip_code_pointer(pointer)) {
        __asm__("autiza %0" : "+r"(pointer));
    }
#endif
    return pointer;
}

static inline void *detour_branch_pointer(void *address)
{
#ifdef DETOURS_ARM64_PTRAUTH
    // PAC execution follows the host process mode, including when this unit is
    // arm64e code loaded by an arm64 process.
    if (address) __asm__("paciza %0" : "+r"(address));
#endif
    return address;
}

static inline void *detour_callable_pointer(void *address)
{
#ifdef DETOURS_ARM64E
    // C++ indirect calls follow this compilation unit's ABI.
    return detour_branch_pointer(address);
#else
    return address;
#endif
}

static inline void *detour_pointer_like(void *address, void *representation)
{
#ifdef DETOURS_ARM64_PTRAUTH
    // Public slots belong to the caller, which may use a different ARM64 ABI.
    if (representation != detour_strip_code_pointer(representation)) return detour_branch_pointer(address);
#endif
    return address;
}
