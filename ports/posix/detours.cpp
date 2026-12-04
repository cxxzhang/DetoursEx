//////////////////////////////////////////////////////////////////////////////
//
//  Core Detours Functionality (detours.cpp of detours.lib)
//
//  Microsoft Research Detours Package, Version 4.0.1
//
//  Copyright (c) Microsoft Corporation.  All rights reserved.
//


//#define DETOUR_DEBUG 1
#define DETOURS_INTERNAL
#include "detours.h"
#ifdef DETOURS_MIPS64
#include "mips64.h"
#elif defined(DETOURS_LOONGARCH64)
#include "loongarch64.h"
#endif
#include <atomic>
#include <new>
#if defined(_DARWIN) && defined(DETOURS_ARM64)
#include <dlfcn.h>
#endif
#ifdef DETOURS_LOONGARCH_OLDWORLD_TRAP
#include <ucontext.h>
#endif
#include "transaction_internal.h"
#include "pointer_auth.h"
#ifdef DETOURS_ARM64
#include "../../extensions/notify/asm/notify_arm64_layout.h"
#endif

#if DETOURS_VERSION != 0x4c0c1   // 0xMAJORcMINORcPATCH
#error detours.h version mismatch
#endif

#ifndef _DARWIN
#define detour_gen_jmp_immediate_ detour_gen_jmp_immediate
#define detour_gen_jmp_indirect_ detour_gen_jmp_indirect
#define detour_gen_brk_ detour_gen_brk
#endif

//////////////////////////////////////////////////////////////////////////////
//

#if defined(_WIN32) && defined(_DEBUG)
extern "C" IMAGE_DOS_HEADER __ImageBase;
int Detour_AssertExprWithFunctionName(int reportType, const char* filename, int linenumber, const char* FunctionName, const char* msg)
{
    // int nRet = 0;
    // DWORD dwLastError = GetLastError();
    // CHAR szModuleNameWithFunctionName[MAX_PATH * 2];
    // szModuleNameWithFunctionName[0] = 0;
    // GetModuleFileNameA((HMODULE)&__ImageBase, szModuleNameWithFunctionName, ARRAYSIZE(szModuleNameWithFunctionName));
    // StringCchCatNA(szModuleNameWithFunctionName, ARRAYSIZE(szModuleNameWithFunctionName), ",", ARRAYSIZE(szModuleNameWithFunctionName) - strlen(szModuleNameWithFunctionName) - 1);
    // StringCchCatNA(szModuleNameWithFunctionName, ARRAYSIZE(szModuleNameWithFunctionName), FunctionName, ARRAYSIZE(szModuleNameWithFunctionName) - strlen(szModuleNameWithFunctionName) - 1);
    // SetLastError(dwLastError);
    // nRet = _CrtDbgReport(reportType, filename, linenumber, szModuleNameWithFunctionName, msg);
    // SetLastError(dwLastError);
    // return nRet;
    return 1;
}
#endif// _DEBUG

//////////////////////////////////////////////////////////////////////////////
//
struct _DETOUR_ALIGN
{
#ifdef DETOURS_MIPS64
    BYTE    obTarget;
    BYTE    obTrampoline;
#else
    BYTE    obTarget        : 3;
    BYTE    obTrampoline    : 5;
#endif
};

#ifndef DETOURS_MIPS64
C_ASSERT(sizeof(_DETOUR_ALIGN) == 1);
#endif

//////////////////////////////////////////////////////////////////////////////
//
// Region reserved for system DLLs, which cannot be used for trampolines.
//
static std::atomic<PVOID> s_pSystemRegionLowerBound{(PVOID)(ULONG_PTR)0x70000000};
static std::atomic<PVOID> s_pSystemRegionUpperBound{(PVOID)(ULONG_PTR)0x80000000};

//////////////////////////////////////////////////////////////////////////////
//
static bool detour_is_imported(PBYTE pbCode, PBYTE pbAddress)
{
#ifdef _WIN32
    MEMORY_BASIC_INFORMATION mbi;
    VirtualQuery((PVOID)pbCode, &mbi, sizeof(mbi));
    __try {
        PIMAGE_DOS_HEADER pDosHeader = (PIMAGE_DOS_HEADER)mbi.AllocationBase;
        if (pDosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
            return false;
        }

        PIMAGE_NT_HEADERS pNtHeader = (PIMAGE_NT_HEADERS)((PBYTE)pDosHeader +
                                                          pDosHeader->e_lfanew);
        if (pNtHeader->Signature != IMAGE_NT_SIGNATURE) {
            return false;
        }

        if (pbAddress >= ((PBYTE)pDosHeader +
                          pNtHeader->OptionalHeader
                          .DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].VirtualAddress) &&
            pbAddress < ((PBYTE)pDosHeader +
                         pNtHeader->OptionalHeader
                         .DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].VirtualAddress +
                         pNtHeader->OptionalHeader
                         .DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].Size)) {
            return true;
        }
    }
#pragma prefast(suppress:28940, "A bad pointer means this probably isn't a PE header.")
    __except(GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ?
             EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        return false;
    }
#endif // _WIN32
    return false;
}

inline ULONG_PTR detour_2gb_below(ULONG_PTR address)
{
    return (address > (ULONG_PTR)0x7ff80000) ? address - 0x7ff80000 : 0x80000;
}

inline ULONG_PTR detour_2gb_above(ULONG_PTR address)
{
#if defined(DETOURS_64BIT)
    return (address < (ULONG_PTR)0xffffffff80000000) ? address + 0x7ff80000 : (ULONG_PTR)0xfffffffffff80000;
#else
    return (address < (ULONG_PTR)0x80000000) ? address + 0x7ff80000 : (ULONG_PTR)0xfff80000;
#endif
}

#if defined(DETOURS_X86) || defined(DETOURS_X64)
template<typename Value>
static Value detour_read_unaligned(const void *source)
{
    Value value;
    memcpy(&value, source, sizeof(value));
    return value;
}

#include "x86_readable.h"

static bool detour_x86_entry_readable(PBYTE code, LONG error = ERROR_INVALID_BLOCK)
{
    const auto bytes = detour_x86_readable(code, 6, &error);
    if (bytes && (code[0] != 0xeb || bytes >= 2) && (code[0] != 0xe9 || bytes >= 5) &&
        (code[0] != 0xff || (bytes >= 2 && (code[1] != 0x25 || bytes >= 6)))) return true;
    SetLastError(error);
    return false;
}

static PBYTE detour_skip_jmp(PBYTE code, PVOID *globals)
{
    if (globals) *globals = nullptr;
    if (!detour_x86_entry_readable(code)) return nullptr;
    if (code[0] == 0xeb) {
        code += 2 + static_cast<signed char>(code[1]);
        if (!detour_x86_entry_readable(code)) return nullptr;
        if (code[0] == 0xe9) {
            code += 5LL + detour_read_unaligned<INT32>(code + 1);
            if (!detour_x86_entry_readable(code)) return nullptr;
        }
    }
    return code;
}

static PBYTE detour_write_imm32(PBYTE destination, ULONG_PTR value)
{
    const auto immediate = static_cast<UINT32>(value);
    memcpy(destination, &immediate, sizeof(immediate));
    return destination + sizeof(immediate);
}
#endif

///////////////////////////////////////////////////////////////////////// X86.
//
#ifdef DETOURS_X86

struct _DETOUR_TRAMPOLINE
{
    BYTE            rbCode[30];     // target code + jmp to pbRemain
    BYTE            cbCode;         // size of moved target code.
    BYTE            cbCodeBreak;    // padding to make debugging easier.
    BYTE            rbRestore[22];  // original target code.
    BYTE            cbRestore;      // size of original target code.
    BYTE            cbRestoreBreak; // padding to make debugging easier.
    _DETOUR_ALIGN   rAlign[8];      // instruction alignment array.
    PBYTE           pbRemain;       // first instruction after moved code. [free list]
    PBYTE           pbDetour;       // first instruction of detour function.
};

C_ASSERT(sizeof(_DETOUR_TRAMPOLINE) == 72);

#ifdef _LINUX
static bool detour_copy_x86_pc_thunk(PBYTE dst, PBYTE src)
{
    if (detour_x86_readable(src, 5) != 5 || src[0] != 0xe8) return false;

    UINT32 offset;
    memcpy(&offset, src + 1, sizeof(offset));
    const auto returnAddress = reinterpret_cast<ULONG_PTR>(src + 5);
    if (offset == 0) {
        dst[0] = 0x68;
        detour_write_imm32(dst + 1, returnAddress);
        return true;
    }
    const auto thunk = reinterpret_cast<PBYTE>(returnAddress + offset);
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(thunk, &mbi, sizeof(mbi)) || mbi.State != MEM_COMMIT ||
        (mbi.AllocationProtect != PAGE_EXECUTE_READ &&
         mbi.AllocationProtect != PAGE_EXECUTE_READWRITE) ||
        mbi.RegionSize - (reinterpret_cast<ULONG_PTR>(thunk) -
                          reinterpret_cast<ULONG_PTR>(mbi.BaseAddress)) < 4) {
        return false;
    }

    if (thunk[0] != 0x8b || (thunk[1] & 0xc7) != 0x04 ||
        thunk[2] != 0x24 || thunk[3] != 0xc3) return false;
    const BYTE reg = (thunk[1] >> 3) & 7;
    if (reg == 4) return false;

    dst[0] = 0xb8 | reg;
    memcpy(dst + 1, &returnAddress, sizeof(returnAddress));
    return true;
}
#endif

enum {
    SIZE_OF_JMP = 5
};

inline PBYTE detour_gen_jmp_immediate(PBYTE pbCode, PBYTE pbJmpVal)
{
    PBYTE pbJmpSrc = pbCode + 5;
    *pbCode++ = 0xE9;   // jmp +imm32
    return detour_write_imm32(pbCode, reinterpret_cast<ULONG_PTR>(pbJmpVal) -
                             reinterpret_cast<ULONG_PTR>(pbJmpSrc));
}

inline PBYTE detour_gen_jmp_indirect(PBYTE pbCode, PBYTE *ppbJmpVal)
{
    *pbCode++ = 0xff;   // jmp [+imm32]
    *pbCode++ = 0x25;
    return detour_write_imm32(pbCode, reinterpret_cast<ULONG_PTR>(ppbJmpVal));
}

inline PBYTE detour_gen_brk(PBYTE pbCode, PBYTE pbLimit)
{
    while (pbCode < pbLimit) {
        *pbCode++ = 0xcc;   // brk;
    }
    return pbCode;
}

inline void detour_find_jmp_bounds(PBYTE pbCode,
                                   PDETOUR_TRAMPOLINE *ppLower,
                                   PDETOUR_TRAMPOLINE *ppUpper)
{
    // We have to place trampolines within +/- 2GB of code.
    ULONG_PTR lo = detour_2gb_below((ULONG_PTR)pbCode);
    ULONG_PTR hi = detour_2gb_above((ULONG_PTR)pbCode);
    DETOUR_TRACE(("[%p..%p..%p]\n", (PVOID)lo, pbCode, (PVOID)hi));

    // And, within +/- 2GB of relative jmp targets.
    if (pbCode[0] == 0xe9) {   // jmp +imm32
        PBYTE pbNew = pbCode + 5 + detour_read_unaligned<INT32>(pbCode + 1);

        if (pbNew < pbCode) {
            hi = detour_2gb_above((ULONG_PTR)pbNew);
        }
        else {
            lo = detour_2gb_below((ULONG_PTR)pbNew);
        }
        DETOUR_TRACE(("[%p..%p..%p] +imm32\n", (PVOID)lo, pbCode, (PVOID)hi));
    }

    *ppLower = (PDETOUR_TRAMPOLINE)lo;
    *ppUpper = (PDETOUR_TRAMPOLINE)hi;
}

inline BOOL detour_does_code_end_function(PBYTE pbCode)
{
    if (pbCode[0] == 0xeb ||    // jmp +imm8
        pbCode[0] == 0xe9 ||    // jmp +imm32
        pbCode[0] == 0xc2 ||    // ret +imm8
        pbCode[0] == 0xc3 ||    // ret
        pbCode[0] == 0xcc) {    // brk
        return TRUE;
    }
    else if (pbCode[0] == 0xf3 && pbCode[1] == 0xc3) {  // rep ret
        return TRUE;
    }
    else if (pbCode[0] == 0xff && (pbCode[1] & 0x38) == 0x20) {
        return TRUE;
    }
    else if ((pbCode[0] == 0x26 ||      // jmp es:
              pbCode[0] == 0x2e ||      // jmp cs:
              pbCode[0] == 0x36 ||      // jmp ss:
              pbCode[0] == 0x3e ||      // jmp ds:
              pbCode[0] == 0x64 ||      // jmp fs:
              pbCode[0] == 0x65) &&     // jmp gs:
             pbCode[1] == 0xff &&       // jmp [+imm32]
             (pbCode[2] & 0x38) == 0x20) {
        return TRUE;
    }
    return FALSE;
}



#endif // DETOURS_X86

///////////////////////////////////////////////////////////////////////// X64.
//
#ifdef DETOURS_X64

struct _DETOUR_TRAMPOLINE
{
    // An X64 instuction can be 15 bytes long.
    // In practice 11 seems to be the limit.
    BYTE            rbCode[30];     // target code + jmp to pbRemain.
    BYTE            cbCode;         // size of moved target code.
    BYTE            cbCodeBreak;    // padding to make debugging easier.
    BYTE            rbRestore[30];  // original target code.
    BYTE            cbRestore;      // size of original target code.
    BYTE            cbRestoreBreak; // padding to make debugging easier.
    _DETOUR_ALIGN   rAlign[8];      // instruction alignment array.
    PBYTE           pbRemain;       // first instruction after moved code. [free list]
    PBYTE           pbDetour;       // first instruction of detour function.
    BYTE            rbCodeIn[8];    // jmp [pbDetour]
};

C_ASSERT(sizeof(_DETOUR_TRAMPOLINE) == 96);

enum {
    SIZE_OF_JMP = 5
};

inline PBYTE detour_gen_jmp_immediate(PBYTE pbCode, PBYTE pbJmpVal)
{
    PBYTE pbJmpSrc = pbCode + 5;
    *pbCode++ = 0xE9;   // jmp +imm32
    return detour_write_imm32(pbCode, reinterpret_cast<ULONG_PTR>(pbJmpVal) -
                             reinterpret_cast<ULONG_PTR>(pbJmpSrc));
}

inline PBYTE detour_gen_jmp_indirect(PBYTE pbCode, PBYTE *ppbJmpVal)
{
    PBYTE pbJmpSrc = pbCode + 6;
    *pbCode++ = 0xff;   // jmp [+imm32]
    *pbCode++ = 0x25;
    return detour_write_imm32(pbCode, reinterpret_cast<ULONG_PTR>(ppbJmpVal) -
                             reinterpret_cast<ULONG_PTR>(pbJmpSrc));
}

inline PBYTE detour_gen_brk(PBYTE pbCode, PBYTE pbLimit)
{
    while (pbCode < pbLimit) {
        *pbCode++ = 0xcc;   // brk;
    }
    return pbCode;
}

inline void detour_find_jmp_bounds(PBYTE pbCode,
                                   PDETOUR_TRAMPOLINE *ppLower,
                                   PDETOUR_TRAMPOLINE *ppUpper)
{
    // We have to place trampolines within +/- 2GB of code.
    ULONG_PTR lo = detour_2gb_below((ULONG_PTR)pbCode);
    ULONG_PTR hi = detour_2gb_above((ULONG_PTR)pbCode);
    DETOUR_TRACE(("[%p..%p..%p]\n", (PVOID)lo, pbCode, (PVOID)hi));

    // And, within +/- 2GB of relative jmp vectors.
    if (pbCode[0] == 0xff && pbCode[1] == 0x25) {   // jmp [+imm32]
        PBYTE pbNew = pbCode + 6 + detour_read_unaligned<INT32>(pbCode + 2);

        if (pbNew < pbCode) {
            hi = detour_2gb_above((ULONG_PTR)pbNew);
        }
        else {
            lo = detour_2gb_below((ULONG_PTR)pbNew);
        }
        DETOUR_TRACE(("[%p..%p..%p] [+imm32]\n", (PVOID)lo, pbCode, (PVOID)hi));
    }
    // And, within +/- 2GB of relative jmp targets.
    else if (pbCode[0] == 0xe9) {   // jmp +imm32
        PBYTE pbNew = pbCode + 5 + detour_read_unaligned<INT32>(pbCode + 1);

        if (pbNew < pbCode) {
            hi = detour_2gb_above((ULONG_PTR)pbNew);
        }
        else {
            lo = detour_2gb_below((ULONG_PTR)pbNew);
        }
        DETOUR_TRACE(("[%p..%p..%p] +imm32\n", (PVOID)lo, pbCode, (PVOID)hi));
    }

    *ppLower = (PDETOUR_TRAMPOLINE)lo;
    *ppUpper = (PDETOUR_TRAMPOLINE)hi;
}

inline BOOL detour_does_code_end_function(PBYTE pbCode)
{
    if (pbCode[0] == 0xeb ||    // jmp +imm8
        pbCode[0] == 0xe9 ||    // jmp +imm32
        pbCode[0] == 0xc2 ||    // ret +imm8
        pbCode[0] == 0xc3 ||    // ret
        pbCode[0] == 0xcc) {    // brk
        return TRUE;
    }
    else if (pbCode[0] == 0xf3 && pbCode[1] == 0xc3) {  // rep ret
        return TRUE;
    }
    else if (pbCode[0] == 0xff && (pbCode[1] & 0x38) == 0x20) {
        return TRUE;
    }
    else if ((pbCode[0] == 0x26 ||      // jmp es:
              pbCode[0] == 0x2e ||      // jmp cs:
              pbCode[0] == 0x36 ||      // jmp ss:
              pbCode[0] == 0x3e ||      // jmp ds:
              pbCode[0] == 0x64 ||      // jmp fs:
              pbCode[0] == 0x65) &&     // jmp gs:
             pbCode[1] == 0xff &&       // jmp [+imm32]
             (pbCode[2] & 0x38) == 0x20) {
        return TRUE;
    }
    return FALSE;
}



#endif // DETOURS_X64

#if defined(DETOURS_X86) || defined(DETOURS_X64)
static ULONG detour_is_code_filler(PBYTE code)
{
    static const BYTE nops[][11] = {
        {0x90}, {0x66, 0x90}, {0x0f, 0x1f, 0x00}, {0x0f, 0x1f, 0x40, 0x00},
        {0x0f, 0x1f, 0x44, 0x00, 0x00}, {0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00},
        {0x0f, 0x1f, 0x80}, {0x0f, 0x1f, 0x84}, {0x66, 0x0f, 0x1f, 0x84},
        {0x66, 0x66, 0x0f, 0x1f, 0x84}, {0x66, 0x66, 0x66, 0x0f, 0x1f, 0x84}
    };
    const auto available = detour_x86_readable(code, sizeof(nops[0]));
    if (available && code[0] == 0xcc) return 1;
    for (ULONG length = 1; length <= available; ++length) {
        if (memcmp(code, nops[length - 1], length) == 0) return length;
    }
    return 0;
}
#endif

//////////////////////////////////////////////////////////////////////// IA64.
//
#ifdef DETOURS_IA64

struct _DETOUR_TRAMPOLINE
{
    // On the IA64, a trampoline is used for both incoming and outgoing calls.
    //
    // The trampoline contains the following bundles for the outgoing call:
    //      movl gp=target_gp;
    //      <relocated target bundle>
    //      brl  target_code;
    //
    // The trampoline contains the following bundles for the incoming call:
    //      alloc  r41=ar.pfs, b, 0, 8, 0
    //      mov    r40=rp
    //
    //      adds   r50=0, r39
    //      adds   r49=0, r38
    //      adds   r48=0, r37 ;;
    //
    //      adds   r47=0, r36
    //      adds   r46=0, r35
    //      adds   r45=0, r34
    //
    //      adds   r44=0, r33
    //      adds   r43=0, r32
    //      adds   r42=0, gp ;;
    //
    //      movl   gp=ffffffff`ffffffff ;;
    //
    //      brl.call.sptk.few rp=disas!TestCodes+20e0 (00000000`00404ea0) ;;
    //
    //      adds   gp=0, r42
    //      mov    rp=r40, +0 ;;
    //      mov.i  ar.pfs=r41
    //
    //      br.ret.sptk.many rp ;;
    //
    // This way, we only have to relocate a single bundle.
    //
    // The complicated incoming trampoline is required because we have to
    // create an additional stack frame so that we save and restore the gp.
    // We must do this because gp is a caller-saved register, but not saved
    // if the caller thinks the target is in the same DLL, which changes
    // when we insert a detour.
    //
    DETOUR_IA64_BUNDLE  bMovlTargetGp;  // Bundle which sets target GP
    BYTE                rbCode[sizeof(DETOUR_IA64_BUNDLE)]; // moved bundle.
    DETOUR_IA64_BUNDLE  bBrlRemainEip;  // Brl to pbRemain
    // This must be adjacent to bBranchIslands.

    // Each instruction in the moved bundle could be a IP-relative chk or branch or call.
    // Any such instructions are changed to point to a brl in bBranchIslands.
    // This must be adjacent to bBrlRemainEip -- see "pbPool".
    DETOUR_IA64_BUNDLE bBranchIslands[DETOUR_IA64_INSTRUCTIONS_PER_BUNDLE];

    // Target of brl inserted in target function
    DETOUR_IA64_BUNDLE  bAllocFrame;    // alloc frame
    DETOUR_IA64_BUNDLE  bSave37to39;    // save r37, r38, r39.
    DETOUR_IA64_BUNDLE  bSave34to36;    // save r34, r35, r36.
    DETOUR_IA64_BUNDLE  bSaveGPto33;    // save gp, r32, r33.
    DETOUR_IA64_BUNDLE  bMovlDetourGp;  // set detour GP.
    DETOUR_IA64_BUNDLE  bCallDetour;    // call detour.
    DETOUR_IA64_BUNDLE  bPopFrameGp;    // pop frame and restore gp.
    DETOUR_IA64_BUNDLE  bReturn;        // return to caller.

    PLABEL_DESCRIPTOR   pldTrampoline;

    BYTE                rbRestore[sizeof(DETOUR_IA64_BUNDLE)]; // original target bundle.
    BYTE                cbRestore;      // size of original target code.
    BYTE                cbCode;         // size of moved target code.
    _DETOUR_ALIGN       rAlign[14];     // instruction alignment array.
    PBYTE               pbRemain;       // first instruction after moved code. [free list]
    PBYTE               pbDetour;       // first instruction of detour function.
    PPLABEL_DESCRIPTOR  ppldDetour;     // [pbDetour,gpDetour]
    PPLABEL_DESCRIPTOR  ppldTarget;     // [pbTarget,gpDetour]
};

C_ASSERT(sizeof(DETOUR_IA64_BUNDLE) == 16);
C_ASSERT(sizeof(_DETOUR_TRAMPOLINE) == 256 + DETOUR_IA64_INSTRUCTIONS_PER_BUNDLE * 16);

enum {
    SIZE_OF_JMP = sizeof(DETOUR_IA64_BUNDLE)
};

inline PBYTE detour_skip_jmp(PBYTE pPointer, PVOID *ppGlobals)
{
    PBYTE pGlobals = NULL;
    PBYTE pbCode = NULL;

    if (pPointer != NULL) {
        PPLABEL_DESCRIPTOR ppld = (PPLABEL_DESCRIPTOR)pPointer;
        pbCode = (PBYTE)ppld->EntryPoint;
        pGlobals = (PBYTE)ppld->GlobalPointer;
    }
    if (ppGlobals != NULL) {
        *ppGlobals = pGlobals;
    }
    if (pbCode == NULL) {
        return NULL;
    }

    DETOUR_IA64_BUNDLE *pb = (DETOUR_IA64_BUNDLE *)pbCode;

    // IA64 Local Import Jumps look like:
    //      addl   r2=ffffffff`ffe021c0, gp ;;
    //      ld8    r2=[r2]
    //      nop.i  0 ;;
    //
    //      ld8    r3=[r2], 8 ;;
    //      ld8    gp=[r2]
    //      mov    b6=r3, +0
    //
    //      nop.m  0
    //      nop.i  0
    //      br.cond.sptk.few b6
    //

    //                     002024000200100b
    if ((pb[0].wide[0] & 0xfffffc000603ffff) == 0x002024000200100b &&
        pb[0].wide[1] == 0x0004000000203008 &&
        pb[1].wide[0] == 0x001014180420180a &&
        pb[1].wide[1] == 0x07000830c0203008 &&
        pb[2].wide[0] == 0x0000000100000010 &&
        pb[2].wide[1] == 0x0080006000000200) {

        ULONG64 offset =
            ((pb[0].wide[0] & 0x0000000001fc0000) >> 18) |  // imm7b
            ((pb[0].wide[0] & 0x000001ff00000000) >> 25) |  // imm9d
            ((pb[0].wide[0] & 0x00000000f8000000) >> 11);   // imm5c
        if (pb[0].wide[0] & 0x0000020000000000) {           // sign
            offset |= 0xffffffffffe00000;
        }
        PBYTE pbTarget = pGlobals + offset;
        DETOUR_TRACE(("%p: potential import jump, target=%p\n", pb, pbTarget));

        if (detour_is_imported(pbCode, pbTarget) && *(PBYTE*)pbTarget != NULL) {
            DETOUR_TRACE(("%p: is import jump, label=%p\n", pb, *(PBYTE *)pbTarget));

            PPLABEL_DESCRIPTOR ppld = (PPLABEL_DESCRIPTOR)*(PBYTE *)pbTarget;
            pbCode = (PBYTE)ppld->EntryPoint;
            pGlobals = (PBYTE)ppld->GlobalPointer;
            if (ppGlobals != NULL) {
                *ppGlobals = pGlobals;
            }
        }
    }
    return pbCode;
}


inline void detour_find_jmp_bounds(PBYTE pbCode,
                                   PDETOUR_TRAMPOLINE *ppLower,
                                   PDETOUR_TRAMPOLINE *ppUpper)
{
    (void)pbCode;
    *ppLower = (PDETOUR_TRAMPOLINE)(ULONG_PTR)0x0000000000080000;
    *ppUpper = (PDETOUR_TRAMPOLINE)(ULONG_PTR)0xfffffffffff80000;
}

inline BOOL detour_does_code_end_function(PBYTE pbCode)
{
    // Routine not needed on IA64.
    (void)pbCode;
    return FALSE;
}

inline ULONG detour_is_code_filler(PBYTE pbCode)
{
    // Routine not needed on IA64.
    (void)pbCode;
    return 0;
}

#endif // DETOURS_IA64

#ifdef DETOURS_ARM

struct _DETOUR_TRAMPOLINE
{
    // A Thumb-2 instruction can be 2 or 4 bytes long.
    BYTE            rbCode[62];     // target code + jmp to pbRemain
    BYTE            cbCode;         // size of moved target code.
    BYTE            cbCodeBreak;    // padding to make debugging easier.
    BYTE            rbRestore[22];  // original target code.
    BYTE            cbRestore;      // size of original target code.
    BYTE            cbRestoreBreak; // padding to make debugging easier.
    _DETOUR_ALIGN   rAlign[8];      // instruction alignment array.
    PBYTE           pbRemain;       // first instruction after moved code. [free list]
    PBYTE           pbDetour;       // first instruction of detour function.
};

C_ASSERT(sizeof(_DETOUR_TRAMPOLINE) == 104);

enum {
    SIZE_OF_JMP = 8
};

inline PBYTE align4(PBYTE pValue)
{
    return (PBYTE)(((ULONG)pValue) & ~(ULONG)3u);
}

static bool detour_readable_range(LPCVOID pointer, SIZE_T size, LONG invalid);

static bool detour_thumb_instruction_readable(PBYTE code)
{
    return detour_readable_range(code, sizeof(UINT16), ERROR_INVALID_BLOCK) &&
        (*reinterpret_cast<UINT16 *>(code) < 0xe800 || detour_readable_range(code, sizeof(ULONG), ERROR_INVALID_BLOCK));
}

inline ULONG fetch_thumb_opcode(PBYTE pbCode)
{
    ULONG Opcode = *(UINT16 *)&pbCode[0];
    if (Opcode >= 0xe800) {
        Opcode = (Opcode << 16) | *(UINT16 *)&pbCode[2];
    }
    return Opcode;
}

inline void write_thumb_opcode(PBYTE &pbCode, ULONG Opcode)
{
    if (Opcode >= 0x10000) {
        *((UINT16*&)pbCode)++ = Opcode >> 16;
    }
    *((UINT16*&)pbCode)++ = (UINT16)Opcode;
}

PBYTE detour_gen_jmp_immediate(PBYTE pbCode, PBYTE *ppPool, PBYTE pbJmpVal)
{
    const auto target = reinterpret_cast<ULONG_PTR>(pbJmpVal);
    if (ppPool && (target & 1)) {
        const auto delta = static_cast<LONG>((target & ~ULONG_PTR{1}) -
                                            (reinterpret_cast<ULONG_PTR>(pbCode) + 4));
        const auto bits = static_cast<ULONG>(delta);
        if (delta >= -0x800 && delta < 0x800) {
            write_thumb_opcode(pbCode, 0xe000 | ((bits >> 1) & 0x7ff));
            return pbCode;
        }
        if (delta >= -0x1000000 && delta < 0x1000000) {
            const ULONG sign = (bits >> 24) & 1;
            const ULONG j1 = 1 ^ sign ^ ((bits >> 23) & 1);
            const ULONG j2 = 1 ^ sign ^ ((bits >> 22) & 1);
            const ULONG first = 0xf000 | (sign << 10) | ((bits >> 12) & 0x3ff);
            const ULONG second = 0x9000 | (j1 << 13) | (j2 << 11) | ((bits >> 1) & 0x7ff);
            write_thumb_opcode(pbCode, (first << 16) | second);
            return pbCode;
        }
    }

    PBYTE pbLiteral;
    if (ppPool != NULL) {
        *ppPool = align4(*ppPool) - 4;
        pbLiteral = *ppPool;
    }
    else {
        pbLiteral = align4(pbCode + 6);
    }

    memcpy(pbLiteral, &pbJmpVal, sizeof(pbJmpVal));
    LONG delta = pbLiteral - align4(pbCode + 4);

    write_thumb_opcode(pbCode, 0xf8dff000 | delta);     // LDR PC,[PC+n]

    if (ppPool == NULL) {
        if (((ULONG)pbCode & 2) != 0) {
            write_thumb_opcode(pbCode, 0xdefe);         // BREAK
        }
        pbCode += 4;
    }
    return pbCode;
}

inline PBYTE detour_gen_brk(PBYTE pbCode, PBYTE pbLimit)
{
    while (pbCode < pbLimit) {
        write_thumb_opcode(pbCode, 0xdefe);
    }
    return pbCode;
}

static PBYTE detour_arm_code_pointer(PBYTE pbCode, PVOID *ppGlobals, bool preserveState)
{
    if (pbCode == NULL) {
        return NULL;
    }
    if (ppGlobals != NULL) {
        *ppGlobals = NULL;
    }

    // Skip over the import jump if there is one.
    if (preserveState && !(reinterpret_cast<ULONG_PTR>(pbCode) & 1)) return pbCode;
    pbCode = (PBYTE)DETOURS_PFUNC_TO_PBYTE(pbCode);
    if (!pbCode || !detour_thumb_instruction_readable(pbCode)) return nullptr;
    ULONG Opcode = fetch_thumb_opcode(pbCode);

    if ((Opcode & 0xfbf08f00) == 0xf2400c00 && detour_thumb_instruction_readable(pbCode + 4)) {
        ULONG Opcode2 = fetch_thumb_opcode(pbCode+4);

        if ((Opcode2 & 0xfbf08f00) == 0xf2c00c00 && detour_thumb_instruction_readable(pbCode + 8)) {
            ULONG Opcode3 = fetch_thumb_opcode(pbCode+8);
            if (Opcode3 == 0xf8dcf000) {                 // ldr  pc,[r12]
                PBYTE pbTarget = (PBYTE)(((Opcode2 << 12) & 0xf7000000) |
                                         ((Opcode2 <<  1) & 0x08000000) |
                                         ((Opcode2 << 16) & 0x00ff0000) |
                                         ((Opcode  >>  4) & 0x0000f700) |
                                         ((Opcode  >> 15) & 0x00000800) |
                                         ((Opcode  >>  0) & 0x000000ff));
                if (detour_is_imported(pbCode, pbTarget) &&
                    detour_readable_range(pbTarget, sizeof(PBYTE), ERROR_INVALID_BLOCK)) {
                    PBYTE pbNew = *(PBYTE *)pbTarget;
                    if (!preserveState) pbNew = DETOURS_PFUNC_TO_PBYTE(pbNew);
                    DETOUR_TRACE(("%p->%p: skipped over import table.\n", pbCode, pbNew));
                    return pbNew;
                }
            }
        }
    }
    return preserveState ? DETOURS_PBYTE_TO_PFUNC(pbCode) : pbCode;
}

inline PBYTE detour_skip_jmp(PBYTE pbCode, PVOID *ppGlobals)
{
    return detour_arm_code_pointer(pbCode, ppGlobals, false);
}

inline void detour_find_jmp_bounds(PBYTE pbCode,
                                   PDETOUR_TRAMPOLINE *ppLower,
                                   PDETOUR_TRAMPOLINE *ppUpper)
{
    // We have to place trampolines within +/- 2GB of code.
    ULONG_PTR lo = detour_2gb_below((ULONG_PTR)pbCode);
    ULONG_PTR hi = detour_2gb_above((ULONG_PTR)pbCode);
    DETOUR_TRACE(("[%p..%p..%p]\n", (PVOID)lo, pbCode, (PVOID)hi));

    *ppLower = (PDETOUR_TRAMPOLINE)lo;
    *ppUpper = (PDETOUR_TRAMPOLINE)hi;
}


inline BOOL detour_does_code_end_function(PBYTE pbCode)
{
    ULONG Opcode = fetch_thumb_opcode(pbCode);
    if ((Opcode & 0xffffff87) == 0x4700 ||          // bx <reg>
        (Opcode & 0xfffff800) == 0xe000 ||          // b.n
        (Opcode & 0xf800d000) == 0xf0009000 ||      // b.w
        (Opcode & 0xff7ff000) == 0xf85ff000) {
        return TRUE;
    }
    if ((Opcode & 0xffff8000) == 0xe8bd8000) {      // pop {...,pc}
        __debugbreak();
        return TRUE;
    }
    if ((Opcode & 0xffffff00) == 0x0000bd00) {      // pop {...,pc}
        __debugbreak();
        return TRUE;
    }
    return FALSE;
}

inline ULONG detour_is_code_filler(PBYTE pbCode)
{
    if (pbCode[0] == 0x00 && pbCode[1] == 0xbf) { // nop.
        return 2;
    }
    if (pbCode[0] == 0x00 && pbCode[1] == 0x00) { // zero-filled padding.
        return 2;
    }
    return 0;
}

#endif // DETOURS_ARM

#ifdef DETOURS_ARM64

static bool detour_readable_range(LPCVOID pointer, SIZE_T size, LONG invalid);

struct _DETOUR_TRAMPOLINE
{
    // An ARM64 instruction is 4 bytes long.
    //
    // The overwrite is always composed of 3 instructions (12 bytes) which perform an indirect jump
    // using _DETOUR_TRAMPOLINE::pbDetour as the address holding the target location.
    //
    // Copied instructions can expand.
    //
    // The scheme using MovImmediate can cause an instruction
    // to grow as much as 6 times.
    // That would be Bcc or Tbz with a large address space:
    //   4 instructions to form immediate
    //   inverted tbz/bcc
    //   br
    //
    // An expansion of 4 is not uncommon -- bl/blr and small address space:
    //   3 instructions to form immediate
    //   br or brl
    //
    // A theoretical maximum for rbCode is thefore 4*4*6 + 16 = 112 (another 16 for jmp to pbRemain).
    //
    // With literals, the maximum expansion is 5, including the literals: 4*4*5 + 16 = 96.
    //
    // The number is rounded up to 128. m_rbScratchDst should match this.
    //
    BYTE            rbCode[128];    // target code + jmp to pbRemain
    BYTE            cbCode;         // size of moved target code.
    BYTE            cbCodeBreak[3]; // padding to make debugging easier.
    BYTE            rbRestore[24];  // original target code.
    BYTE            cbRestore;      // size of original target code.
    BYTE            cbRestoreBreak[3]; // padding to make debugging easier.
    _DETOUR_ALIGN   rAlign[8];      // instruction alignment array.
    PBYTE           pbRemain;       // first instruction after moved code. [free list]
    PBYTE           pbDetour;       // first instruction of detour function.
    BYTE            rbNotifyIn[16];
    BYTE            rbNotifyResume[8];
};

C_ASSERT(sizeof(_DETOUR_TRAMPOLINE) == 208);

enum {
    SIZE_OF_JMP = 12
};

inline ULONG fetch_opcode(PBYTE pbCode)
{
    return *(ULONG *)pbCode;
}

static bool detour_arm64_instruction_aligned(LPCVOID address)
{
    return reinterpret_cast<ULONG_PTR>(address) % sizeof(ULONG) == 0;
}

inline void write_opcode(PBYTE &pbCode, ULONG Opcode)
{
    *(ULONG *)pbCode = Opcode;
    pbCode += 4;
}

static ULONG detour_arm64_branch_opcode(PBYTE code, PBYTE target)
{
    const LONG64 delta = static_cast<LONG64>(reinterpret_cast<ULONG_PTR>(target) -
                                             reinterpret_cast<ULONG_PTR>(code));
    return 0x14000000 | (static_cast<ULONG>(delta / 4) & 0x03ffffff);
}

static PBYTE detour_arm64_branch(PBYTE code, PBYTE target)
{
    write_opcode(code, detour_arm64_branch_opcode(code, target));
    return code;
}

static PBYTE detour_arm64_patch_entry(PBYTE code, PBYTE target)
{
#ifdef _DARWIN
    auto patch = new DetourMemoryOpWrapper;
    patch->pbCode = code;
    patch->iCodeSize = sizeof(ULONG);
    const ULONG opcode = detour_arm64_branch_opcode(code, target);
    memcpy(patch->rbCode, &opcode, sizeof(opcode));
    push_op(patch);
    code += sizeof(opcode);
#else
    code = detour_arm64_branch(code, target);
#endif
    return code;
}

struct ARM64_INDIRECT_JMP {
    struct {
        ULONG Rd : 5;
        ULONG immhi : 19;
        ULONG iop : 5;
        ULONG immlo : 2;
        ULONG op : 1;
    } ardp;

    struct {
        ULONG Rt : 5;
        ULONG Rn : 5;
        ULONG imm : 12;
        ULONG opc : 2;
        ULONG iop1 : 2;
        ULONG V : 1;
        ULONG iop2 : 3;
        ULONG size : 2;
    } ldr;

    ULONG br;
};
C_ASSERT(sizeof(ARM64_INDIRECT_JMP) == 12);

#pragma warning(push)
#pragma warning(disable:4201)

union ARM64_INDIRECT_IMM {
    struct {
        ULONG64 pad : 12;
        ULONG64 adrp_immlo : 2;
        ULONG64 adrp_immhi : 19;
    };

    LONG64 value;
};

#pragma warning(pop)

PBYTE detour_gen_jmp_indirect(BYTE *pbCode, ULONG64 *pbJmpVal)
{
    // adrp x17, [jmpval]
    // ldr x17, [x17, jmpval]
    // br x17

    struct ARM64_INDIRECT_JMP *pIndJmp;
    union ARM64_INDIRECT_IMM jmpIndAddr;

    jmpIndAddr.value = (((LONG64)pbJmpVal) & 0xFFFFFFFFFFFFF000) - 
                       (((LONG64)pbCode) & 0xFFFFFFFFFFFFF000);

    pIndJmp = (struct ARM64_INDIRECT_JMP *)pbCode;
    pbCode = (BYTE *)(pIndJmp + 1);

    pIndJmp->ardp.Rd = 17;
    pIndJmp->ardp.immhi = jmpIndAddr.adrp_immhi;
    pIndJmp->ardp.iop = 0x10;
    pIndJmp->ardp.immlo = jmpIndAddr.adrp_immlo;
    pIndJmp->ardp.op = 1;

    pIndJmp->ldr.Rt = 17;
    pIndJmp->ldr.Rn = 17;
    pIndJmp->ldr.imm = (((ULONG64)pbJmpVal) & 0xFFF) / 8;
    pIndJmp->ldr.opc = 1;
    pIndJmp->ldr.iop1 = 1;
    pIndJmp->ldr.V = 0;
    pIndJmp->ldr.iop2 = 7;
    pIndJmp->ldr.size = 3;

#ifdef DETOURS_ARM64_PTRAUTH
    pIndJmp->br = 0xd61f0a3f;
#else
    pIndJmp->br = 0xD61F0220;
#endif

    return pbCode;
}

PBYTE detour_gen_jmp_immediate(PBYTE pbCode, PBYTE *ppPool, PBYTE pbJmpVal)
{
    PBYTE pbLiteral;
    if (ppPool != NULL) {
        *ppPool = *ppPool - 8;
        pbLiteral = *ppPool;
    }
    else {
        pbLiteral = pbCode + 8;
    }

    const auto destination = detour_branch_pointer(pbJmpVal);
    CopyMemory(pbLiteral, &destination, sizeof(destination));
    const auto delta = (static_cast<ULONG>((pbLiteral - pbCode) / 4) & 0x7ffffu) << 5;

    write_opcode(pbCode, 0x58000011 | delta);              // LDR X17,[PC+n]
#ifdef DETOURS_ARM64_PTRAUTH
    write_opcode(pbCode, 0xd61f0a3f);
#else
    write_opcode(pbCode, 0xd61f0000 | (17 << 5));           // BR X17
#endif

    if (ppPool == NULL) {
        pbCode += 8;
    }
    return pbCode;
}

inline PBYTE detour_gen_brk(PBYTE pbCode, PBYTE pbLimit)
{
    while (pbCode < pbLimit) {
        write_opcode(pbCode, 0xd4100000 | (0xf000 << 5));
    }
    return pbCode;
}

inline PBYTE detour_skip_jmp(PBYTE pbCode, PVOID *ppGlobals)
{
    if (pbCode == NULL) {
        return NULL;
    }
    if (ppGlobals != NULL) {
        *ppGlobals = NULL;
    }

    // Skip over the import jump if there is one.
    if (!detour_arm64_instruction_aligned(pbCode)) {
        SetLastError(ERROR_INVALID_BLOCK);
        return nullptr;
    }
    if (!detour_readable_range(pbCode, sizeof(ULONG), ERROR_INVALID_BLOCK)) return nullptr;
    ULONG Opcode = fetch_opcode(pbCode);

    if ((Opcode & 0x9f00001f) == 0x90000010 &&
        detour_readable_range(pbCode + 4, sizeof(ULONG), ERROR_INVALID_BLOCK)) {
        ULONG Opcode2 = fetch_opcode(pbCode + 4);

        if ((Opcode2 & 0xffe003ff) == 0xf9400210 &&
            detour_readable_range(pbCode + 8, sizeof(ULONG), ERROR_INVALID_BLOCK)) {
            ULONG Opcode3 = fetch_opcode(pbCode + 8);

            if (Opcode3 == 0xd61f0200) {                 // br    x16

/* https://static.docs.arm.com/ddi0487/bb/DDI0487B_b_armv8_arm.pdf
    The ADRP instruction shifts a signed, 21-bit immediate left by 12 bits, adds it to the value of the program counter with
    the bottom 12 bits cleared to zero, and then writes the result to a general-purpose register. This permits the
    calculation of the address at a 4KB aligned memory region. In conjunction with an ADD (immediate) instruction, or
    a Load/Store instruction with a 12-bit immediate offset, this allows for the calculation of, or access to, any address
    within +/- 4GB of the current PC.
PC-rel. addressing
    This section describes the encoding of the PC-rel. addressing instruction class. The encodings in this section are
    decoded from Data Processing -- Immediate on page C4-226.
    Add/subtract (immediate)
    This section describes the encoding of the Add/subtract (immediate) instruction class. The encodings in this section
    are decoded from Data Processing -- Immediate on page C4-226.
    Decode fields
    Instruction page
    op
    0 ADR
    1 ADRP
C6.2.10 ADRP
    Form PC-relative address to 4KB page adds an immediate value that is shifted left by 12 bits, to the PC value to
    form a PC-relative address, with the bottom 12 bits masked out, and writes the result to the destination register.
    ADRP <Xd>, <label>
    imm = SignExtend(immhi:immlo:Zeros(12), 64);

    31  30 29 28 27 26 25 24 23 5    4 0
    1   immlo  1  0  0  0  0  immhi  Rd
         9             0

Rd is hardcoded as 0x10 above.
Immediate is 21 signed bits split into 2 bits and 19 bits, and is scaled by 4K.
*/
                UINT64 const pageLow2 = (Opcode >> 29) & 3;
#ifdef _WIN32
                UINT64 const pageHigh19 = (Opcode >> 5) & ~(~0ui64 << 19);
#else
				UINT64 const pageHigh19 = (Opcode >> 5) & ~(~0ul << 19);
#endif
                const INT64 immediate = (pageHigh19 << 2) | pageLow2;
                const INT64 page = ((immediate ^ 0x100000) - 0x100000) * 4096;

/* https://static.docs.arm.com/ddi0487/bb/DDI0487B_b_armv8_arm.pdf

    C6.2.101 LDR (immediate)
    Load Register (immediate) loads a word or doubleword from memory and writes it to a register. The address that is
    used for the load is calculated from a base register and an immediate offset.
    The Unsigned offset variant scales the immediate offset value by the size of the value accessed before adding it
    to the base register value.

Unsigned offset
64-bit variant Applies when size == 11.
    31 30 29 28  27 26 25 24  23 22  21   10   9 5   4 0
     1  x  1  1   1  0  0  1   0  1  imm12      Rn    Rt
         F             9        4              200    10

That is, two low 5 bit fields are registers, hardcoded as 0x10 and 0x10 << 5 above,
then unsigned size-unscaled (8) 12-bit offset, then opcode bits 0xF94.
*/
#ifdef _WIN32
                UINT64 const offset = ((Opcode2 >> 10) & ~(~0ui64 << 12)) << 3;
#else
				UINT64 const offset = ((Opcode2 >> 10) & ~(~0ul << 12)) << 3;
#endif

                PBYTE const pbTarget = (PBYTE)((ULONG64)pbCode & 0xfffffffffffff000ULL) + page + offset;

                if (detour_is_imported(pbCode, pbTarget) &&
                    detour_readable_range(pbTarget, sizeof(PBYTE), ERROR_INVALID_BLOCK)) {
                    PBYTE pbNew = *(PBYTE *)pbTarget;
                    DETOUR_TRACE(("%p->%p: skipped over import table.\n", pbCode, pbNew));
                    return pbNew;
                }
            }
        }
    }
    return pbCode;
}

inline void detour_find_jmp_bounds(PBYTE pbCode,
                                   PDETOUR_TRAMPOLINE *ppLower,
                                   PDETOUR_TRAMPOLINE *ppUpper)
{
    // The encoding used by detour_gen_jmp_indirect actually enables a
    // displacement of +/- 4GiB. In the future, this could be changed to
    // reflect that. For now, just reuse the x86 logic which is plenty.

    ULONG_PTR lo = detour_2gb_below((ULONG_PTR)pbCode);
    ULONG_PTR hi = detour_2gb_above((ULONG_PTR)pbCode);
    DETOUR_TRACE(("[%p..%p..%p]\n", (PVOID)lo, pbCode, (PVOID)hi));

    *ppLower = (PDETOUR_TRAMPOLINE)lo;
    *ppUpper = (PDETOUR_TRAMPOLINE)hi;
}

inline BOOL detour_does_code_end_function(PBYTE pbCode)
{
    ULONG Opcode = fetch_opcode(pbCode);
    if ((Opcode & 0xfffffc1f) == 0xd61f0000 ||
        (Opcode & 0xfffffc1f) == 0xd65f0000 ||
        (Opcode & 0xfffff81f) == 0xd61f081f ||
        (Opcode & 0xfffff800) == 0xd71f0800 ||
        Opcode == 0xd65f0bff || Opcode == 0xd65f0fff ||
        (Opcode & 0xfc000000) == 0x14000000) {      // b <imm26>
        return TRUE;
    }
    return FALSE;
}

inline ULONG detour_is_code_filler(PBYTE pbCode)
{
    if (*(ULONG *)pbCode == 0xd503201f) {   // nop.
        return 4;
    }
    if (*(ULONG *)pbCode == 0x00000000) {   // zero-filled padding.
        return 4;
    }
    return 0;
}

#endif // DETOURS_ARM64

#if defined(DETOURS_MIPS64) || defined(DETOURS_LOONGARCH64)
struct _DETOUR_TRAMPOLINE
{
#ifdef DETOURS_MIPS64
#ifdef DETOURS_MIPS64_R6
    BYTE rbCode[DETOUR_MIPS64_LOAD_MAX_BYTES + (DETOUR_MIPS64R6_RELOCATE_MAX_WORDS + 1) * sizeof(ULONG)];
#else
    BYTE rbCode[DETOUR_MIPS64_TRAMPOLINE_CODE_BYTES];
#endif
#ifdef DETOURS_MIPS_COMPRESSED_ENTRY
    BYTE rbCodeIn[36];
    BYTE rbCompressedRelay[DETOUR_MICROMIPS_SHORT_PATCH_BYTES];
    uint16_t compressedNearPatch[2];
    BYTE rbRestore[DETOUR_MICROMIPS_RESTORE_BYTES];
#else
    BYTE rbCodeIn[32];
    BYTE rbRestore[3 * sizeof(ULONG)];
#endif
#else
#ifdef DETOURS_LOONGARCH_OLDWORLD_TRAP
    BYTE rbCode[64];
#else
    BYTE rbCode[48];
#endif
    BYTE rbCodeIn[32];
    BYTE rbRestore[8];
#endif
    BYTE cbCode;
    BYTE cbRestore;
    _DETOUR_ALIGN rAlign[2];
#ifdef DETOURS_MIPS_COMPRESSED_ENTRY
    bool compressedEntryMode;
    bool microEntryMode;
#endif
    PBYTE pbRemain;
    PBYTE pbDetour;
};

#ifdef DETOURS_MIPS64
#ifdef DETOURS_MIPS64_R6
enum { SIZE_OF_JMP = 4 };
static_assert(sizeof(_DETOUR_TRAMPOLINE::rbCode) >= DETOUR_MIPS64_LOAD_MAX_BYTES +
              (DETOUR_MIPS64R6_RELOCATE_MAX_WORDS + 1) * sizeof(ULONG), "R6 trampoline too small");
#else
enum { SIZE_OF_JMP = 8 };
static_assert(sizeof(_DETOUR_TRAMPOLINE::rbCode) >= 2 * DETOUR_MIPS64_LOAD_MAX_BYTES + 3 * SIZE_OF_JMP + sizeof(ULONG),
              "MIPS64 trampoline must hold both address loads, the relocated pair and the return jump");
static_assert(sizeof(_DETOUR_TRAMPOLINE::rbCodeIn) >= DETOUR_MIPS64_LOAD_MAX_BYTES + SIZE_OF_JMP,
              "MIPS64 entry trampoline must hold the T9 load and detour jump");
#endif
#else
enum { SIZE_OF_JMP = 4 };
#endif

inline PBYTE detour_skip_jmp(PBYTE code, PVOID *globals)
{
    if (globals) *globals = NULL;
    return code;
}

inline void detour_find_jmp_bounds(PBYTE code, PDETOUR_TRAMPOLINE *lower,
                                  PDETOUR_TRAMPOLINE *upper)
{
#if defined(DETOURS_MIPS64) && !defined(DETOURS_MIPS64_R6)
    const ULONG_PTR base = (reinterpret_cast<ULONG_PTR>(code) + 4) & ~ULONG_PTR(0x0fffffff);
    *lower = reinterpret_cast<PDETOUR_TRAMPOLINE>(base);
    *upper = reinterpret_cast<PDETOUR_TRAMPOLINE>(base + 0x10000000 - sizeof(DETOUR_TRAMPOLINE));
#else
    const ULONG_PTR address = reinterpret_cast<ULONG_PTR>(code);
    const ULONG_PTR range = 0x07ff0000;
    *lower = reinterpret_cast<PDETOUR_TRAMPOLINE>(address > range ? address - range : 0);
    *upper = reinterpret_cast<PDETOUR_TRAMPOLINE>(address + range);
#endif
}

inline BOOL detour_does_code_end_function(PBYTE)
{
    return FALSE;
}

inline ULONG detour_is_code_filler(PBYTE)
{
    return 0;
}
#endif

//////////////////////////////////////////////// Trampoline Memory Management.
//
struct DETOUR_REGION
{
    ULONG               dwSignature;
    ULONG               freeCount;
    DETOUR_REGION *     pNext;  // Next region in list of regions.
    DETOUR_TRAMPOLINE * pFree;  // List of free trampolines in this region.
#if defined(_DARWIN) && defined(DETOURS_ARM64)
    bool                restoreReservation;
#endif
};
typedef DETOUR_REGION * PDETOUR_REGION;

const ULONG DETOUR_REGION_SIGNATURE = 1383238612;
static ULONG detour_region_size()
{
#ifdef _DARWIN
    static const auto pageSize = static_cast<ULONG>(getpagesize());
    return pageSize;
#else
    return 0x10000;
#endif
}

static ULONG detour_trampolines_per_region()
{
    return detour_region_size() / sizeof(DETOUR_TRAMPOLINE) - 1;
}
static_assert(sizeof(DETOUR_REGION) <= sizeof(DETOUR_TRAMPOLINE), "Trampoline region header overlaps a slot");
static PDETOUR_REGION s_pRegions = NULL;            // List of all regions.
static PDETOUR_REGION s_pRegion = NULL;             // Default region.

#ifdef _DARWIN
static constexpr DWORD kWritableTrampolineProtection = PAGE_READWRITE;
#else
static constexpr DWORD kWritableTrampolineProtection = PAGE_EXECUTE_READWRITE;
#endif

static BOOL detour_protect_trampoline_region(PDETOUR_REGION region, bool writable)
{
#ifdef _LINUX
    const int protection = PROT_READ | PROT_EXEC | (writable ? PROT_WRITE : 0);
    if (mprotect(region, detour_region_size(), protection) == 0) return TRUE;
    SetLastError(ERROR_ERRNO_FAIL_BASE + errno);
    return FALSE;
#else
    DWORD old;
    return VirtualProtect(region, detour_region_size(), writable ? kWritableTrampolineProtection : PAGE_EXECUTE_READ, &old);
#endif
}

static DWORD detour_writable_trampoline_regions()
{
    // Mark all of the regions as writable.
    for (PDETOUR_REGION pRegion = s_pRegions; pRegion != NULL; pRegion = pRegion->pNext) {
        if (!detour_protect_trampoline_region(pRegion, true)) {
            return GetLastError();
        }
    }
    return NO_ERROR;
}

static BOOL detour_runnable_trampoline_regions()
{
    HANDLE hProcess = GetCurrentProcess();
    BOOL restored = TRUE;

    // Mark all of the regions as executable.
    for (PDETOUR_REGION pRegion = s_pRegions; pRegion != NULL; pRegion = pRegion->pNext) {
        if (!detour_protect_trampoline_region(pRegion, false)) {
            restored = FALSE;
        }
        FlushInstructionCache(hProcess, pRegion, detour_region_size());
    }
    return restored;
}

// Starting at pbLo, try to allocate a memory region, continue until pbHi.
#ifndef ERROR_DYNAMIC_CODE_BLOCKED
#define ERROR_DYNAMIC_CODE_BLOCKED       1655L
#endif
static LONG detour_region_query_error()
{
    const LONG error = GetLastError();
#ifdef _DARWIN
    if (error == ERROR_MACH_FAIL_BASE + KERN_INVALID_ADDRESS) return NO_ERROR;
#endif
    return error;
}

#if defined(_DARWIN) && defined(DETOURS_ARM64)
static PVOID detour_alloc_shared_cache_region(PBYTE target, PDETOUR_TRAMPOLINE lower,
                                             PDETOUR_TRAMPOLINE upper)
{
    using CacheRange = const void *(*)(size_t *);
    const auto cacheRange = reinterpret_cast<CacheRange>(detour_callable_pointer(
        detour_code_pointer(dlsym(RTLD_DEFAULT, "_dyld_get_shared_cache_range"))));
    if (!cacheRange) return nullptr;
    size_t cacheSize = 0;
    const auto cache = reinterpret_cast<uintptr_t>(cacheRange(&cacheSize));
    const auto entry = reinterpret_cast<uintptr_t>(target);
    if (!cache || entry < cache || entry - cache >= cacheSize) return nullptr;

    const auto size = detour_region_size();
    static const uintptr_t reservationStart = [cache, size]() -> uintptr_t {
        if (cache < size) return 0;
        mach_vm_address_t address = cache - size;
        mach_vm_size_t bytes = 0;
        natural_t depth = 0;
        vm_region_submap_info_data_64_t info{};
        do {
            mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
            if (mach_vm_region_recurse(mach_task_self(), &address, &bytes, &depth,
                    reinterpret_cast<vm_region_recurse_info_t>(&info), &count) != KERN_SUCCESS ||
                address > cache - size) return 0;
            if (!info.is_submap) break;
            ++depth;
            address = cache - size;
        } while (true);
        return depth && info.protection == VM_PROT_NONE && info.max_protection == VM_PROT_NONE &&
               bytes == cache - address ? address : 0;
    }();
    if (!reservationStart) return nullptr;
    auto limit = reinterpret_cast<uintptr_t>(upper);
    if (limit > cache) limit = cache;
    if (limit < size) return nullptr;
    auto cursor = (limit - size) & ~(uintptr_t(size) - 1);
    auto first = reinterpret_cast<uintptr_t>(lower);
    if (first < reservationStart) first = reservationStart;
    const auto systemLow = reinterpret_cast<uintptr_t>(s_pSystemRegionLowerBound.load());
    const auto systemHigh = reinterpret_cast<uintptr_t>(s_pSystemRegionUpperBound.load());
    while (cursor >= first) {
        mach_vm_address_t address = cursor;
        mach_vm_size_t regionSize = 0;
        natural_t depth = 0;
        vm_region_submap_info_data_64_t info{};
        auto query = [&]() {
            mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
            return mach_vm_region_recurse(mach_task_self(), &address, &regionSize, &depth,
                reinterpret_cast<vm_region_recurse_info_t>(&info), &count);
        };
        if (query() != KERN_SUCCESS || address > cursor) return nullptr;
        while (info.is_submap) {
            ++depth;
            address = cursor;
            if (query() != KERN_SUCCESS || address > cursor) return nullptr;
        }
        if (info.protection == VM_PROT_NONE && info.max_protection == VM_PROT_NONE &&
            cursor - address < regionSize && regionSize - (cursor - address) >= size &&
            (systemLow > systemHigh || cursor > systemHigh ||
             (cursor < systemLow && size <= systemLow - cursor))) {
            mach_vm_address_t allocation = cursor;
            const auto result = mach_vm_allocate(mach_task_self(), &allocation, size,
                                                 VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE);
            if (result == KERN_SUCCESS) return reinterpret_cast<PVOID>(allocation);
            SetLastError(ERROR_MACH_FAIL_BASE + result);
            return nullptr;
        }
        if (address < size) break;
        cursor = (address - size) & ~(uintptr_t(size) - 1);
    }
    return nullptr;
}
#endif

template <typename RegionReachable>
static PVOID detour_alloc_region_from_lo(PBYTE pbLo, PBYTE pbHi, LONG& error, const RegionReachable &reachable, DWORD protection)
{
    const auto size = detour_region_size();
    const ULONG_PTR mask = size - 1;
    const auto limit = reinterpret_cast<ULONG_PTR>(pbHi);
    auto cursor = reinterpret_cast<ULONG_PTR>(pbLo);

    while (cursor < limit && size <= limit - cursor) {
        if (cursor > UINTPTR_MAX - mask) break;
        cursor = (cursor + mask) & ~mask;
        if (size > limit - cursor) break;
        auto pbTry = reinterpret_cast<PBYTE>(cursor);
        MEMORY_BASIC_INFORMATION mbi;

        ZeroMemory(&mbi, sizeof(mbi));
        if (!VirtualQuery(pbTry, &mbi, sizeof(mbi))) {
            error = detour_region_query_error();
            break;
        }

        DETOUR_TRACE(("  Try %p => %p..%p %6lx\n",
                      pbTry,
                      mbi.BaseAddress,
                      (PBYTE)mbi.BaseAddress + mbi.RegionSize - 1,
                      (unsigned long)mbi.State));

        const auto base = reinterpret_cast<ULONG_PTR>(mbi.BaseAddress);
        const auto offset = cursor - base;
        if (mbi.State == MEM_FREE && offset <= mbi.RegionSize &&
            mbi.RegionSize - offset >= size) {
            if (!reachable(cursor)) {
                cursor += size;
                continue;
            }

            PVOID pv = VirtualAlloc(pbTry,
                                    detour_region_size(),
                                    MEM_COMMIT|MEM_RESERVE,
                                    protection);
            if (pv != NULL) {
                return pv;
            }
            else if (GetLastError() == ERROR_DYNAMIC_CODE_BLOCKED) {
                error = ERROR_DYNAMIC_CODE_BLOCKED;
                return NULL;
            }
            cursor += size;
        }
        else {
            if (base > cursor || offset >= mbi.RegionSize || mbi.RegionSize > UINTPTR_MAX - base) break;
            cursor = base + mbi.RegionSize;
        }
    }
    return NULL;
}

// Starting at pbHi, try to allocate a memory region, continue until pbLo.

template <typename RegionReachable>
static PVOID detour_alloc_region_from_hi(PBYTE pbLo, PBYTE pbHi, LONG& error, const RegionReachable &reachable, DWORD protection)
{
    const auto size = detour_region_size();
    const ULONG_PTR mask = size - 1;
    const auto first = reinterpret_cast<ULONG_PTR>(pbLo);
    const auto limit = reinterpret_cast<ULONG_PTR>(pbHi);
    auto cursor = (limit - size) & ~mask;

    while (cursor >= first) {
        auto pbTry = reinterpret_cast<PBYTE>(cursor);
        MEMORY_BASIC_INFORMATION mbi;

        DETOUR_TRACE(("  Try %p\n", pbTry));
        ZeroMemory(&mbi, sizeof(mbi));
        if (!VirtualQuery(pbTry, &mbi, sizeof(mbi))) {
            error = detour_region_query_error();
            break;
        }

        DETOUR_TRACE(("  Try %p => %p..%p %6lx\n",
                      pbTry,
                      mbi.BaseAddress,
                      (PBYTE)mbi.BaseAddress + mbi.RegionSize - 1,
                      (unsigned long)mbi.State));

        const auto base = reinterpret_cast<ULONG_PTR>(mbi.BaseAddress);
        const auto offset = cursor - base;
        if (mbi.State == MEM_FREE && offset <= mbi.RegionSize &&
            mbi.RegionSize - offset >= detour_region_size() && reachable(cursor)) {

            PVOID pv = VirtualAlloc(pbTry,
                                    detour_region_size(),
                                    MEM_COMMIT|MEM_RESERVE,
                                    protection);
            if (pv != NULL) {
                return pv;
            }
            else if (GetLastError() == ERROR_DYNAMIC_CODE_BLOCKED) {
                error = ERROR_DYNAMIC_CODE_BLOCKED;
                return NULL;
            }
        }
        const auto boundary = mbi.State == MEM_FREE ? cursor : base;
        if (boundary > cursor || boundary < size) break;
        cursor = (boundary - size) & ~mask;
    }
    return NULL;
}

struct DetourAnyRegion
{
    bool operator()(ULONG_PTR) const { return true; }
};

template <typename RegionReachable = DetourAnyRegion>
static PVOID detour_alloc_trampoline_allocate_new(PBYTE pbTarget,
                                                  PDETOUR_TRAMPOLINE pLo,
                                                  PDETOUR_TRAMPOLINE pHi,
                                                  bool nearTarget = false,
                                                  const RegionReachable &reachable = {}, DWORD protection = kWritableTrampolineProtection)
{
    SetLastError(NO_ERROR);
    LONG error = NO_ERROR;
    PVOID pbTry = NULL;
    const auto boundLow = reinterpret_cast<ULONG_PTR>(pLo);
    const auto boundHigh = reinterpret_cast<ULONG_PTR>(pHi);
    const auto systemLow = reinterpret_cast<ULONG_PTR>(s_pSystemRegionLowerBound.load());
    const auto systemHigh = reinterpret_cast<ULONG_PTR>(s_pSystemRegionUpperBound.load());
    auto search = [=, &error, &reachable](PBYTE from, PBYTE to, bool descending) -> PVOID {
        auto low = reinterpret_cast<ULONG_PTR>(from);
        auto high = reinterpret_cast<ULONG_PTR>(to);
        if (low < boundLow) low = boundLow;
        if (high > boundHigh) high = boundHigh;
        auto searchRange = [descending, &error, &reachable, protection](ULONG_PTR first, ULONG_PTR limit) -> PVOID {
            if (error != NO_ERROR) return nullptr;
            if (limit <= first || limit - first < detour_region_size()) return nullptr;
            auto lower = reinterpret_cast<PBYTE>(first);
            auto upper = reinterpret_cast<PBYTE>(limit);
            return descending ? detour_alloc_region_from_hi(lower, upper, error, reachable, protection) :
                detour_alloc_region_from_lo(lower, upper, error, reachable, protection);
        };
        if (systemLow > systemHigh || systemHigh < low || systemLow >= high) {
            return searchRange(low, high);
        }
        const auto below = systemLow;
        const auto above = systemHigh >= high ? high : systemHigh + 1;
        if (descending) {
            if (auto result = searchRange(above, high)) return result;
            return searchRange(low, below);
        }
        if (auto result = searchRange(low, below)) return result;
        return searchRange(above, high);
    };

    // NB: We must always also start the search at an offset from pbTarget
    //     in order to maintain ASLR entropy.

#if defined(DETOURS_64BIT) && !defined(DETOURS_MIPS64) && !defined(DETOURS_LOONGARCH64)
    // Try looking 1GB below or lower.
    if (!nearTarget && pbTry == NULL && pbTarget > (PBYTE)0x40000000) {
        pbTry = search((PBYTE)pLo, pbTarget - 0x40000000, true);
    }
    // Try looking 1GB above or higher.
    if (!nearTarget && pbTry == NULL && pbTarget < (PBYTE)0xffffffff40000000) {
        pbTry = search(pbTarget + 0x40000000, (PBYTE)pHi, false);
    }
    // Try looking 1GB below or higher.
    if (!nearTarget && pbTry == NULL && pbTarget > (PBYTE)0x40000000) {
        pbTry = search(pbTarget - 0x40000000, pbTarget, false);
    }
    // Try looking 1GB above or lower.
    if (!nearTarget && pbTry == NULL && pbTarget < (PBYTE)0xffffffff40000000) {
        pbTry = search(pbTarget, pbTarget + 0x40000000, true);
    }
#endif

    // Try anything below.
    if (pbTry == NULL) {
        pbTry = search((PBYTE)pLo, pbTarget, true);
    }
    // try anything above.
    if (pbTry == NULL) {
        pbTry = search(pbTarget, (PBYTE)pHi, false);
    }

    if (!pbTry) SetLastError(error == NO_ERROR ? ERROR_NOT_ENOUGH_MEMORY : error);
    return pbTry;
}

#if defined(DETOURS_X64) || defined(DETOURS_MIPS64) || defined(DETOURS_LOONGARCH64) || defined(DETOURS_ARM) || defined(DETOURS_ARM64)
static bool detour_readable_range(LPCVOID pointer, SIZE_T size, LONG invalid = ERROR_INVALID_PARAMETER)
{
    SetLastError(invalid);
    auto address = reinterpret_cast<ULONG_PTR>(pointer);
    if (size > UINTPTR_MAX - address) return false;
    while (size) {
        MEMORY_BASIC_INFORMATION region{};
        if (!VirtualQuery(reinterpret_cast<LPCVOID>(address), &region, sizeof(region)) ||
            region.State != MEM_COMMIT) return false;
        int readable = 0, writable = 0, executable = 0;
        if (!WinProtToRWX(region.Protect, &readable, &writable, &executable) || !readable) return false;
        const auto offset = address - reinterpret_cast<ULONG_PTR>(region.BaseAddress);
        if (offset >= region.RegionSize) return false;
        const auto available = region.RegionSize - offset;
        if (available >= size) return true;
        address += available;
        size -= available;
    }
    return true;
}
#endif

PVOID WINAPI DetourAllocateRegionWithinJumpBounds(_In_ LPCVOID pbTarget,
                                                  _Out_ PDWORD pcbAllocatedSize)
{
    if (pcbAllocatedSize) *pcbAllocatedSize = 0;
    if (!pbTarget || !pcbAllocatedSize) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    pbTarget = detour_code_pointer(const_cast<PVOID>(pbTarget));
#if defined(DETOURS_X64) || defined(DETOURS_X86)
    if (!detour_x86_entry_readable(static_cast<PBYTE>(const_cast<PVOID>(pbTarget)), ERROR_INVALID_PARAMETER)) {
        return nullptr;
    }
#endif
    PDETOUR_TRAMPOLINE pLo;
    PDETOUR_TRAMPOLINE pHi;
    detour_find_jmp_bounds((PBYTE)pbTarget, &pLo, &pHi);

    PVOID pbNewlyAllocated =
        detour_alloc_trampoline_allocate_new((PBYTE)pbTarget, pLo, pHi);
    if (pbNewlyAllocated == NULL) {
        DETOUR_TRACE(("Couldn't find available memory region!\n"));
        return NULL;
    }

    *pcbAllocatedSize = detour_region_size();
    return pbNewlyAllocated;
}

enum class LoongTrapMode { Disabled, Regular, AltStack, Lbt, Tp };

#ifdef DETOURS_LOONGARCH_OLDWORLD_TRAP
static std::atomic<uintptr_t> loongTrapSites[64]{}, loongCopySites[64]{}, loongCopyEpoch[64]{};
constexpr uintptr_t loongLbtTag = 1;
constexpr uintptr_t loongTpTag = 2;
constexpr uintptr_t loongTagMask = loongLbtTag | loongTpTag;
constexpr size_t loongLbtPrefix = 8 * sizeof(ULONG);
constexpr size_t loongTpPrefix = 11 * sizeof(ULONG);
extern "C" void detourLoongTpLookup();
static_assert(alignof(_DETOUR_TRAMPOLINE) > loongTagMask, "trampoline address must leave tag bits free");
static_assert(loongTpPrefix + 2 * sizeof(ULONG) <= sizeof(_DETOUR_TRAMPOLINE::rbCode), "TP trampoline too small");
static_assert(loongLbtPrefix + 2 * sizeof(ULONG) <= sizeof(_DETOUR_TRAMPOLINE::rbCode), "LBT trampoline too small");
static_assert(__atomic_always_lock_free(sizeof(uintptr_t), nullptr), "signal dispatch needs lock-free addresses");

static bool loongTrapInstruction(ULONG instruction, LoongTrapMode mode)
{
    if (mode == LoongTrapMode::Lbt) return (instruction & 0xfc0003e0u) == 0x48000300u;
    if (mode == LoongTrapMode::Tp) return (instruction & 0xfc0003ffu) == 0x4c000042u;
    const auto link = instruction & 31;
    return mode != LoongTrapMode::Disabled && instruction >> 26 == 0x13 && link && link != 2 &&
        (link != 3 || mode == LoongTrapMode::AltStack) && ((instruction >> 5) & 31) == link;
}

static size_t loongEmitTrap(PBYTE destination, PBYTE source, LoongTrapMode trapMode, PBYTE unregistered)
{
    auto output = destination;
    if (trapMode == LoongTrapMode::Tp) {
        detour_loongarch_emit(output, 0x02ff4063);
        detour_loongarch_emit(output, 0x29c08061);
        detour_loongarch_emit(output, 0x29c0a06c);
        detour_loongarch_load(output, 12, reinterpret_cast<uintptr_t>(detourLoongTpLookup));
        detour_loongarch_emit(output, 0x4c000181);
        detour_loongarch_emit(output, 0x28c08061);
        detour_loongarch_emit(output, 0x02c0c063);
        detour_loongarch_emit(output, detour_loongarch_branch(0x50000000, detour_loongarch_delta(output, unregistered), 26));
    } else if (trapMode == LoongTrapMode::Lbt) {
        detour_loongarch_emit(output, 0x02ffc063);
        detour_loongarch_emit(output, 0x29c0006c);
        detour_loongarch_load(output, 12, reinterpret_cast<ULONG_PTR>(source));
        detour_loongarch_emit(output, 0x00000980);
        detour_loongarch_emit(output, 0x00000c2c);
    }
    detour_loongarch_emit(output, 0x002a0000);
    return output - destination;
}

BOOL WINAPI DetourDispatchLoongTrap(int number, const siginfo_t *info, void *context)
{
    if (number != SIGTRAP || !info || !context || info->si_code != TRAP_BRKPT || !info->si_addr) return FALSE;
    auto &frame = static_cast<ucontext_t *>(context)->uc_mcontext;
    if (frame.__pc != reinterpret_cast<uintptr_t>(info->si_addr)) return FALSE;
    for (size_t index = 0; index < ARRAYSIZE(loongTrapSites) + ARRAYSIZE(loongCopySites); ++index) {
        const auto &record = index < ARRAYSIZE(loongTrapSites) ? loongTrapSites[index] : loongCopySites[index - ARRAYSIZE(loongTrapSites)];
        const auto tagged = record.load(std::memory_order_acquire);
        const auto address = tagged & ~loongTagMask;
        const bool lbt = (tagged & loongLbtTag) != 0;
        const bool tp = (tagged & loongTpTag) != 0;
        if (!address || address + (lbt ? loongLbtPrefix : tp ? loongTpPrefix : 0) != frame.__pc) continue;
        const auto site = reinterpret_cast<PDETOUR_TRAMPOLINE>(address);
        const auto instruction = detour_loongarch_read(site->rbRestore);
        if (lbt) {
            const ULONG words = ((instruction & 31) << 16) | ((instruction >> 10) & 0xffff);
            const auto displacement = (static_cast<int>(words ^ 0x100000) - 0x100000) * 4;
            const auto target = frame.__gregs[12] + displacement;
            if ((target & 3) || (frame.__gregs[3] & 15)) return FALSE;
            frame.__gregs[12] = *reinterpret_cast<const uintptr_t *>(frame.__gregs[3]);
            frame.__gregs[3] += 16;
            frame.__pc = target;
            return TRUE;
        }
        const auto displacement = static_cast<int16_t>(instruction >> 10) * 4;
        const auto link = instruction & 31;
        if (tp && (frame.__gregs[3] & 15)) return FALSE;
        const auto spill = reinterpret_cast<const uintptr_t *>(frame.__gregs[3]);
        const auto target = (tp ? spill[0] : frame.__gregs[link]) + displacement;
        if (target & 3) return FALSE;
        if (tp) {
            frame.__gregs[1] = spill[4];
            frame.__gregs[3] += 48;
        }
        frame.__gregs[link] = reinterpret_cast<uintptr_t>(site->pbRemain);
        frame.__pc = target;
        return TRUE;
    }
    return FALSE;
}
#endif

static PDETOUR_TRAMPOLINE detour_alloc_trampoline(PBYTE pbTarget, [[maybe_unused]] PBYTE pbDetour,
                                                  unsigned compressedJumpOffset = 0, [[maybe_unused]] bool nearCompressed = false,
                                                  [[maybe_unused]] LoongTrapMode trapMode = LoongTrapMode::Disabled,
                                                  [[maybe_unused]] PBYTE unregistered = nullptr)
{
    [[maybe_unused]] const bool compressed = compressedJumpOffset != 0;
    // We have to place trampolines within +/- 2GB of target.

    PDETOUR_TRAMPOLINE pLo;
    PDETOUR_TRAMPOLINE pHi;

    detour_find_jmp_bounds(pbTarget + compressedJumpOffset, &pLo, &pHi);
#ifdef DETOURS_ARM64
    constexpr bool nearTarget = true;
    const auto target = reinterpret_cast<ULONG_PTR>(pbTarget);
    constexpr ULONG_PTR reach = 0x07ff0000;
    pLo = reinterpret_cast<PDETOUR_TRAMPOLINE>(target > reach ? target - reach : 0);
    pHi = reinterpret_cast<PDETOUR_TRAMPOLINE>(target + reach);
#elif defined(DETOURS_LOONGARCH64)
    constexpr bool nearTarget = true;
    const auto entry = reinterpret_cast<ULONG_PTR>(pbTarget);
    if (entry & 3) {
        SetLastError(ERROR_INVALID_BLOCK);
        return nullptr;
    }
    if (!detour_readable_range(pbTarget, sizeof(ULONG), ERROR_INVALID_BLOCK)) return nullptr;
    constexpr ULONG_PTR reach = ULONG_PTR{1} << 27;
    constexpr ULONG_PTR word = sizeof(ULONG);
    const auto subtract = [](ULONG_PTR address, ULONG_PTR distance) {
        return address >= distance ? address - distance : ULONG_PTR{0};
    };
    const auto add = [](ULONG_PTR address, ULONG_PTR distance) {
        return address <= UINTPTR_MAX - distance ? address + distance : ULONG_PTR{UINTPTR_MAX};
    };
    PVOID branchTarget = nullptr;
    const ULONG instruction = detour_loongarch_read(pbTarget);
#ifdef DETOURS_LOONGARCH_OLDWORLD_TRAP
    const bool trap = loongTrapInstruction(instruction, trapMode);
    if (trapMode == LoongTrapMode::Tp && (!trap || unregistered == pbTarget || unregistered == pbDetour)) {
        SetLastError(ERROR_INVALID_BLOCK);
        return nullptr;
    }
    if (trap) branchTarget = DETOUR_INSTRUCTION_TARGET_DYNAMIC;
    else
#endif
    if (!DetourCopyInstruction(nullptr, nullptr, pbTarget, &branchTarget, nullptr)) return nullptr;
    const ULONG major = instruction >> 26;
    const ULONG opcode = instruction >> 25;
    const bool conditional = major == 0x10 || major == 0x11 || (major == 0x12 && !(instruction & 0x200)) ||
        (major >= 0x16 && major <= 0x1b);
    const bool computesAddress = opcode >= 0x0c && opcode <= 0x0f && (instruction & 31);
    const bool links = (major == 0x13 && (instruction & 31)) || major == 0x15;
    const auto maxExtraWords = computesAddress ? 3 : links ? 2 : conditional ? 1 : 0;
    const bool direct = detour_loongarch_fits(detour_loongarch_delta(pbTarget, pbDetour), 26);
    auto slotLower = subtract(entry, reach + maxExtraWords * word - word);
    const auto forwardReach = direct
        ? reach - (links ? word : 0)
        : reach - sizeof(_DETOUR_TRAMPOLINE::rbCode) - word;
    auto slotUpper = add(entry, forwardReach);
#ifdef DETOURS_LOONGARCH_OLDWORLD_TRAP
    if (trapMode == LoongTrapMode::Tp) {
        const auto fallback = reinterpret_cast<uintptr_t>(unregistered);
        constexpr auto branchOffset = loongTpPrefix - word;
        const auto fallbackLo = subtract(fallback, reach - word + branchOffset);
        const auto fallbackHi = add(fallback, reach - branchOffset);
        if (slotLower < fallbackLo) slotLower = fallbackLo;
        if (slotUpper > fallbackHi) slotUpper = fallbackHi;
        if (slotLower > slotUpper) { SetLastError(ERROR_INVALID_BLOCK); return nullptr; }
    }
#endif
    if (branchTarget != DETOUR_INSTRUCTION_TARGET_NONE && branchTarget != DETOUR_INSTRUCTION_TARGET_DYNAMIC &&
        branchTarget != pbTarget && !(major == 0x15 &&
            detour_loongarch_fits(detour_loongarch_delta(pbTarget + word, static_cast<PBYTE>(branchTarget)), 16))) {
        const auto target = reinterpret_cast<ULONG_PTR>(branchTarget);
        const auto branchLo = subtract(target, major == 0x14 ? reach - word : major == 0x15 ? reach + word : reach);
        const auto branchHi = add(target, major == 0x14 ? reach : reach - word);
        if (slotLower < branchLo) slotLower = branchLo;
        if (slotUpper > branchHi) slotUpper = branchHi;
    }
    pLo = reinterpret_cast<PDETOUR_TRAMPOLINE>(slotLower);
    pHi = reinterpret_cast<PDETOUR_TRAMPOLINE>(slotUpper);
#elif defined(DETOURS_MIPS64)
    constexpr bool nearTarget = true;
    const auto entry = reinterpret_cast<ULONG_PTR>(pbTarget);
    if ((entry & (compressed ? 1 : 3)) != 0) {
        SetLastError(ERROR_INVALID_BLOCK);
        return nullptr;
    }
#ifdef DETOURS_MIPS_COMPRESSED_ENTRY
    if (nearCompressed) {
        constexpr auto relayOffset = offsetof(_DETOUR_TRAMPOLINE, rbCompressedRelay);
        const ULONG_PTR below = 65536 - 4 + relayOffset;
        const ULONG_PTR above = 65534 + 4 - relayOffset;
        pLo = reinterpret_cast<PDETOUR_TRAMPOLINE>(entry > below ? entry - below : 0);
        pHi = reinterpret_cast<PDETOUR_TRAMPOLINE>(entry <= UINTPTR_MAX - above ? entry + above : UINTPTR_MAX);
    }
#endif
    if (!detour_readable_range(pbTarget, nearCompressed ? 4 : SIZE_OF_JMP, ERROR_INVALID_BLOCK)) return nullptr;
#ifdef DETOURS_MIPS64_R6
    const ULONG instruction = detour_mips64_read(pbTarget);
    const auto sourceBytes = detour_mips64r6_source_words(instruction) * sizeof(ULONG);
    if (!detour_readable_range(pbTarget, sourceBytes, ERROR_INVALID_BLOCK)) return nullptr;
    const ULONG delay = sourceBytes > sizeof(ULONG) ? detour_mips64_read(pbTarget + sizeof(ULONG)) : 0;
    const auto remain = entry + sourceBytes;
    DetourMips64r6Words validation;
    ULONG linkCode[6];
    const auto linkBytes = (instruction >> 26) == 0x3a ?
        detour_mips64r6_materialize(entry + sizeof(ULONG), 31, linkCode) * sizeof(ULONG) : 0;
    DetourMips64r6PcRelative slotRelative;
    const bool relativeSlot = detour_mips64r6_decode_pcrel(delay, entry + sizeof(ULONG), slotRelative);
    if (detour_mips64r6_load_overlaps(instruction, entry, entry, sourceBytes) ||
        detour_mips64r6_load_overlaps(delay, entry + sizeof(ULONG), entry, sourceBytes) ||
        !detour_mips64r6_relocate(instruction, relativeSlot ? 0 : delay, entry, entry - linkBytes, validation)) {
        SetLastError(ERROR_INVALID_BLOCK);
        return nullptr;
    }
#else
    auto branch = pbTarget;
    if (!compressed && detour_mips64_can_copy(detour_mips64_read(branch))) branch += sizeof(ULONG);
    const ULONG instruction = compressed ? 0 : detour_mips64_read(branch);
    const bool syscallEntry = !compressed && detour_mips64_syscall_entry(pbTarget);
    const bool needsSlot = !syscallEntry && !detour_mips64_can_copy(instruction);
    const bool extended = branch != pbTarget && needsSlot;
    const auto remain = entry + SIZE_OF_JMP + (extended ? sizeof(ULONG) : 0);
    constexpr ULONG_PTR maxForwardFromSlot = 0x1fffc + sizeof(_DETOUR_TRAMPOLINE::rbCode);
    {
        if (needsSlot && !detour_mips64_can_relocate_branch(instruction)) {
            SetLastError(ERROR_INVALID_BLOCK);
            return nullptr;
        }
        auto slot = branch + sizeof(ULONG);
        if (extended &&
            !detour_readable_range(slot, sizeof(ULONG), ERROR_INVALID_BLOCK)) return nullptr;
        if (needsSlot && !detour_mips64_can_copy(detour_mips64_read(slot))) {
            SetLastError(ERROR_INVALID_BLOCK);
            return nullptr;
        }
        const auto entryPC = entry + sizeof(ULONG);
        if (!compressed && ((entryPC ^ remain) >> 28)) {
            pLo = reinterpret_cast<PDETOUR_TRAMPOLINE>(remain - maxForwardFromSlot);
        }
        const ULONG opcode = instruction >> 26;
        if (opcode == 29 && !detour_mips64_jalx_pair_valid(branch, instruction, detour_mips64_read(slot), extended)) {
            SetLastError(ERROR_INVALID_BLOCK);
            return nullptr;
        }
        if (opcode == 2 || opcode == 3 || detour_mips64_relative_branch(instruction)) {
            const auto target = detour_mips64_static_target(branch, instruction);
            const bool relocatedTarget = target == entry || target == reinterpret_cast<ULONG_PTR>(branch) ||
                target == reinterpret_cast<ULONG_PTR>(slot);
            if (!relocatedTarget && ((entryPC ^ target) >> 28)) {
                constexpr ULONG_PTR backward = 0x20000;
                const auto lower = target > maxForwardFromSlot ? target - maxForwardFromSlot : 0;
                const auto upper = target > UINTPTR_MAX - backward ? UINTPTR_MAX : target + backward;
                if (reinterpret_cast<ULONG_PTR>(pLo) < lower) pLo = reinterpret_cast<PDETOUR_TRAMPOLINE>(lower);
                if (reinterpret_cast<ULONG_PTR>(pHi) > upper) pHi = reinterpret_cast<PDETOUR_TRAMPOLINE>(upper);
            }
        }
    }
#endif
    ULONG t9Code[DETOUR_MIPS64_LOAD_MAX_BYTES / sizeof(ULONG)];
    const auto t9Start = reinterpret_cast<PBYTE>(t9Code);
    auto t9End = t9Start;
    detour_mips64_load_t9(t9End, pbTarget);
    const auto t9Bytes = t9End - t9Start;
#ifdef DETOURS_MIPS64_R6
    const auto limitPcRelativeWindow = [&](const DetourMips64r6PcRelative &relative, ULONG_PTR maxOffset) {
        const ULONG_PTR reach = (static_cast<ULONG_PTR>(relative.mask) + 1) << (relative.shift - 1);
        const ULONG_PTR unit = ULONG_PTR{1} << relative.shift;
        const ULONG_PTR below = reach - unit + maxOffset;
        const ULONG_PTR above = reach + unit - sizeof(ULONG) - t9Bytes;
        const ULONG_PTR lower = relative.target > below ? relative.target - below : 0;
        const ULONG_PTR upper = relative.target <= UINTPTR_MAX - above ? relative.target + above : UINTPTR_MAX;
        if (reinterpret_cast<ULONG_PTR>(pLo) < lower) pLo = reinterpret_cast<PDETOUR_TRAMPOLINE>(lower);
        if (reinterpret_cast<ULONG_PTR>(pHi) > upper) pHi = reinterpret_cast<PDETOUR_TRAMPOLINE>(upper);
    };
    const auto jumpBase = (instruction >> 21) & 31;
    const bool slotWritesJumpBase = detour_mips64r6_jalr(instruction) && jumpBase && jumpBase == ((delay >> 21) & 31);
    uint32_t entryLoadWord;
    if (relativeSlot && slotRelative.shift < 16 &&
        (slotRelative.load ? !detour_mips64r6_absolute_load_address(slotRelative.target) &&
                                 !detour_mips64r6_entry_slot_load(instruction, delay, entry, entryLoadWord)
                           : slotWritesJumpBase && (slotRelative.target & 0xffff) &&
                                 !detour_mips64r6_jalr_entry_address(instruction, delay, entry, entryLoadWord))) {
        limitPcRelativeWindow(slotRelative, t9Bytes + 7 * sizeof(ULONG));
    }
    DetourMips64r6PcRelative entryRelative;
    if (!jumpBase && detour_mips64r6_decode_pcrel(instruction, entry, entryRelative) && entryRelative.load &&
        !detour_mips64r6_absolute_load_address(entryRelative.target) &&
        !detour_mips64r6_encode_base_load(entryRelative, 0, 25, entry, entryLoadWord)) {
        limitPcRelativeWindow(entryRelative, t9Bytes);
    }
    uint64_t compactTarget;
    if ((instruction >> 26) == 0x32 && detour_mips64r6_compact26_target(instruction, entry, compactTarget) && compactTarget != entry) {
        const ULONG_PTR overhead = t9Bytes + sizeof(ULONG);
        constexpr ULONG_PTR backward = 0x08000000;
        constexpr ULONG_PTR forward = backward - sizeof(ULONG);
        auto lower = compactTarget > forward + overhead ? compactTarget - forward - overhead : 0;
        auto upper = compactTarget <= UINTPTR_MAX - (backward - overhead) ?
            compactTarget + (backward - overhead) : UINTPTR_MAX;
        constexpr ULONG_PTR jumpMask = 0x0fffffff;
        const auto jumpBase = compactTarget & ~jumpMask;
        const auto jumpLower = jumpBase > overhead ? jumpBase - overhead : 0;
        const auto jumpUpper = (jumpBase | jumpMask) - overhead;
        if (jumpLower < lower) lower = jumpLower;
        if (jumpUpper > upper) upper = jumpUpper;
        if (reinterpret_cast<ULONG_PTR>(pLo) < lower) pLo = reinterpret_cast<PDETOUR_TRAMPOLINE>(lower);
        if (reinterpret_cast<ULONG_PTR>(pHi) > upper) pHi = reinterpret_cast<PDETOUR_TRAMPOLINE>(upper);
    }
#endif
#else
    constexpr bool nearTarget = false;
#endif

    PDETOUR_TRAMPOLINE pTrampoline = NULL;

    const auto systemLow = reinterpret_cast<ULONG_PTR>(s_pSystemRegionLowerBound.load());
    const auto systemHigh = reinterpret_cast<ULONG_PTR>(s_pSystemRegionUpperBound.load());
    const auto slotReachable = [=](PDETOUR_TRAMPOLINE slot) {
        if (slot < pLo || slot > pHi) return false;
#ifdef DETOURS_LOONGARCH64
        auto code = reinterpret_cast<PBYTE>(slot);
#ifdef DETOURS_LOONGARCH_OLDWORLD_TRAP
        if (trapMode == LoongTrapMode::Tp &&
            !detour_loongarch_fits(detour_loongarch_delta(code + loongTpPrefix - word, unregistered), 26)) return false;
#endif
        const auto copied =
#ifdef DETOURS_LOONGARCH_OLDWORLD_TRAP
            trap ? word + (trapMode == LoongTrapMode::Lbt ? loongLbtPrefix : trapMode == LoongTrapMode::Tp ? loongTpPrefix : 0) :
#endif
            detour_loongarch_copy_size(code, pbTarget);
        return copied && detour_loongarch_fits(detour_loongarch_delta(code + copied, pbTarget + word), 26);
#elif defined(DETOURS_MIPS64)
        auto relocatedEntry = reinterpret_cast<PBYTE>(slot) + t9Bytes;
#ifdef DETOURS_MIPS64_R6
        const auto destination = reinterpret_cast<ULONG_PTR>(relocatedEntry);
        DetourMips64r6Words words;
        const auto count = detour_mips64r6_relocate_entry(instruction, delay, entry, destination, words);
        ULONG transfer[7];
        return count && detour_mips64r6_copy_compact26(0xc8000000, entry, entry,
                    reinterpret_cast<ULONG_PTR>(slot->rbCodeIn), transfer) &&
            detour_mips64r6_copy_compact26(0xc8000000, entry, destination + count * sizeof(ULONG), remain, transfer);
#else
#ifdef DETOURS_MIPS_COMPRESSED_ENTRY
        if (nearCompressed) {
            const auto relay = reinterpret_cast<ULONG_PTR>(slot->rbCompressedRelay);
            return detour_compressed_near_reachable(entry, relay) && !((reinterpret_cast<ULONG_PTR>(slot->rbCodeIn) ^ (relay + 8)) >> 28);
        }
#endif
        if (compressed) return !((reinterpret_cast<ULONG_PTR>(slot->rbCodeIn) ^ (entry + compressedJumpOffset + 4)) >> 28);
        auto output = relocatedEntry;
        if (needsSlot) {
            if (extended) output += sizeof(ULONG);
            if (!detour_mips64_copy_branch_pair(output, branch, instruction,
                                               extended ? relocatedEntry : nullptr, false)) return false;
        } else {
            output += SIZE_OF_JMP;
        }
        ULONG transfer;
        return detour_mips64_encode_transfer(reinterpret_cast<ULONG_PTR>(output) + sizeof(ULONG), remain, transfer);
#endif
#else
        return true;
#endif
    };
    const auto takeSlot = [=](PDETOUR_REGION region) -> PDETOUR_TRAMPOLINE {
        if (!region) return nullptr;
        const auto start = reinterpret_cast<ULONG_PTR>(region);
        if (!(systemLow > systemHigh || start > systemHigh ||
              (systemLow > start && systemLow - start >= detour_region_size()))) return nullptr;
        PDETOUR_TRAMPOLINE previous = nullptr;
        for (auto slot = region->pFree; slot; slot = reinterpret_cast<PDETOUR_TRAMPOLINE>(slot->pbRemain)) {
            if (slotReachable(slot)) {
                if (previous) previous->pbRemain = slot->pbRemain;
                else region->pFree = reinterpret_cast<PDETOUR_TRAMPOLINE>(slot->pbRemain);
                --region->freeCount;
                memset(slot, 0xcc, sizeof(*slot));
                return slot;
            }
#if defined(DETOURS_MIPS64) || defined(DETOURS_LOONGARCH64)
            previous = slot;
#else
            break;
#endif
        }
        return nullptr;
    };

    // Insure that there is a default region.
    if (s_pRegion == NULL && s_pRegions != NULL) {
        s_pRegion = s_pRegions;
    }

    // First check the default region for an valid free block.
    if (auto slot = takeSlot(s_pRegion)) return slot;

    // Then check the existing regions for a valid free block.
    for (s_pRegion = s_pRegions; s_pRegion != NULL; s_pRegion = s_pRegion->pNext) {
        if (auto slot = takeSlot(s_pRegion)) return slot;
    }

    // We need to allocate a new region.

    // Round pbTarget down to 64KB block.
    // /RTCc RuntimeChecks breaks PtrToUlong.
    pbTarget = pbTarget - (ULONG)((ULONG_PTR)pbTarget & 0xffff);

    auto allocationLo = pLo;
    auto allocationHi = pHi;
#if defined(DETOURS_MIPS64) || defined(DETOURS_LOONGARCH64)
    const auto lower = reinterpret_cast<ULONG_PTR>(pLo);
    const auto upper = reinterpret_cast<ULONG_PTR>(pHi);
    if (lower > upper) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    const auto regionSize = detour_region_size();
    const auto regionMask = regionSize - ULONG_PTR{1};
    const auto lowerRegion = lower & ~regionMask;
    const auto upperRegion = upper & ~regionMask;
    if (lower - lowerRegion <= detour_trampolines_per_region() * sizeof(DETOUR_TRAMPOLINE)) {
        allocationLo = reinterpret_cast<PDETOUR_TRAMPOLINE>(lowerRegion);
    }
    if (upper - upperRegion >= sizeof(DETOUR_TRAMPOLINE) && upperRegion <= UINTPTR_MAX - regionSize) {
        allocationHi = reinterpret_cast<PDETOUR_TRAMPOLINE>(upperRegion + regionSize);
    }
    const auto regionReachable = [&](ULONG_PTR base) {
        for (ULONG index = 1; index <= detour_trampolines_per_region(); ++index) {
            if (slotReachable(reinterpret_cast<PDETOUR_TRAMPOLINE>(base + index * sizeof(DETOUR_TRAMPOLINE)))) {
                return true;
            }
        }
        return false;
    };
    if (reinterpret_cast<ULONG_PTR>(allocationLo) == lowerRegion && !regionReachable(lowerRegion)) {
        allocationLo = reinterpret_cast<PDETOUR_TRAMPOLINE>(lowerRegion + regionSize);
    }
    if (upperRegion <= UINTPTR_MAX - regionSize &&
        reinterpret_cast<ULONG_PTR>(allocationHi) == upperRegion + regionSize && !regionReachable(upperRegion)) {
        allocationHi = reinterpret_cast<PDETOUR_TRAMPOLINE>(upperRegion);
    }
    PVOID pbNewlyAllocated =
        detour_alloc_trampoline_allocate_new(pbTarget, allocationLo, allocationHi, nearTarget, regionReachable);
#else
    PVOID pbNewlyAllocated =
        detour_alloc_trampoline_allocate_new(pbTarget, allocationLo, allocationHi, nearTarget);
#endif
#if defined(_DARWIN) && defined(DETOURS_ARM64)
    bool restoreReservation = false;
    if (!pbNewlyAllocated) {
        pbNewlyAllocated = detour_alloc_shared_cache_region(pbTarget, allocationLo, allocationHi);
        restoreReservation = pbNewlyAllocated != nullptr;
    }
#endif
    if (pbNewlyAllocated != NULL) {
        s_pRegion = (DETOUR_REGION*)pbNewlyAllocated;
#if defined(_DARWIN) && defined(DETOURS_ARM64)
        s_pRegion->restoreReservation = restoreReservation;
#endif
        s_pRegion->dwSignature = DETOUR_REGION_SIGNATURE;
        s_pRegion->freeCount = detour_trampolines_per_region();
        s_pRegion->pFree = NULL;
        s_pRegion->pNext = s_pRegions;
        s_pRegions = s_pRegion;
        DETOUR_TRACE(("  Allocated region %p..%p\n\n",
                      s_pRegion, ((PBYTE)s_pRegion) + detour_region_size() - 1));

        PBYTE pFree = NULL;
        pTrampoline = ((PDETOUR_TRAMPOLINE)s_pRegion) + 1;
        for (ULONG remaining = detour_trampolines_per_region(); remaining > 0; --remaining) {
            auto slot = &pTrampoline[remaining - 1];
            slot->pbRemain = pFree;
            pFree = reinterpret_cast<PBYTE>(slot);
        }
        s_pRegion->pFree = (PDETOUR_TRAMPOLINE)pFree;
        if (auto slot = takeSlot(s_pRegion)) return slot;
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
    }

    DETOUR_TRACE(("Couldn't find available memory region!\n"));
    return NULL;
}

static void detour_free_trampoline(PDETOUR_TRAMPOLINE pTrampoline)
{
#ifdef DETOURS_LOONGARCH_OLDWORLD_TRAP
    for (auto &record : loongTrapSites) {
        if ((record.load(std::memory_order_relaxed) & ~loongTagMask) == reinterpret_cast<uintptr_t>(pTrampoline))
            record.store(0, std::memory_order_release);
    }
#endif
    const auto address = reinterpret_cast<ULONG_PTR>(pTrampoline);
    auto pRegion = reinterpret_cast<PDETOUR_REGION>(address & ~(detour_region_size() - ULONG_PTR{1}));

    memset(pTrampoline, 0, sizeof(*pTrampoline));
    pTrampoline->pbRemain = (PBYTE)pRegion->pFree;
    pRegion->pFree = pTrampoline;
    ++pRegion->freeCount;
}

static BOOL detour_is_region_empty(PDETOUR_REGION pRegion)
{
    return pRegion->dwSignature == DETOUR_REGION_SIGNATURE &&
        pRegion->freeCount == detour_trampolines_per_region();
}

static BOOL detour_release_trampoline_region(PDETOUR_REGION region)
{
#if defined(_DARWIN) && defined(DETOURS_ARM64)
    if (region->restoreReservation) {
        const auto result = mach_vm_protect(mach_task_self(), reinterpret_cast<mach_vm_address_t>(region),
                                             detour_region_size(), TRUE, VM_PROT_NONE);
        if (result != KERN_SUCCESS) SetLastError(ERROR_MACH_FAIL_BASE + result);
        return result == KERN_SUCCESS;
    }
#endif
    return VirtualFree(region, detour_region_size(), MEM_RELEASE);
}

static void detour_free_unused_trampoline_regions()
{
    PDETOUR_REGION *ppRegionBase = &s_pRegions;
    PDETOUR_REGION pRegion = s_pRegions;

    while (pRegion != NULL) {
        auto next = pRegion->pNext;
        if (detour_is_region_empty(pRegion) && detour_release_trampoline_region(pRegion)) {
            *ppRegionBase = next;
            if (s_pRegion == pRegion) s_pRegion = NULL;
        }
        else {
            ppRegionBase = &pRegion->pNext;
        }
        pRegion = *ppRegionBase;
    }
}

///////////////////////////////////////////////////////// Transaction Structs.
//
struct DetourThread
{
    DetourThread *      pNext;
    HANDLE              hThread;
};

struct DetourOperation
{
    DetourOperation *   pNext;
    BOOL                fIsRemove;
    PBYTE *             ppbPointer;
    PBYTE               pbTarget;
    PDETOUR_TRAMPOLINE  pTrampoline;
    ULONG               dwPerm;
    PBYTE               publishedPointer;
#ifdef DETOURS_ARM64_PTRAUTH
    PBYTE               originalPointer;
#endif
    void (*completion)(void *, BOOL) = nullptr;
    void *completionContext = nullptr;
#ifdef DETOURS_ARM64
    bool arm64Notify = false;
#endif
};

static std::atomic<BOOL>    s_fIgnoreTooSmall{FALSE};
static std::atomic<BOOL>    s_fRetainRegions{FALSE};

static std::atomic<LONG>    s_nPendingThreadId{0};
static LONG                 s_nPendingError         = NO_ERROR;
static PVOID *              s_ppPendingError        = NULL;
static DetourThread *       s_pPendingThreads       = NULL;
static DetourOperation *    s_pPendingOperations    = NULL;
static DetourOperation *    s_pActiveAttachments    = NULL;

static DetourOperation **detour_find_attachment(PVOID *pointer)
{
    auto entry = &s_pActiveAttachments;
    while (*entry && (*entry)->ppbPointer != reinterpret_cast<PBYTE *>(pointer)) {
        entry = &(*entry)->pNext;
    }
    return entry;
}

static bool detour_ranges_overlap(ULONG_PTR start, ULONG length, ULONG_PTR other, ULONG otherLength)
{
    return start <= other ? other - start < length : start - other < otherLength;
}

static bool detour_conflicts_with_live_code(PBYTE target, ULONG length)
{
#ifdef DETOURS_ARM
    target = DETOURS_PFUNC_TO_PBYTE(target);
#endif
    const auto address = reinterpret_cast<ULONG_PTR>(target);
    for (auto active = s_pActiveAttachments; active; active = active->pNext) {
        if (detour_ranges_overlap(address, length, reinterpret_cast<ULONG_PTR>(active->pbTarget),
                                  active->pTrampoline->cbRestore)) return true;
    }
    for (auto region = s_pRegions; region; region = region->pNext) {
        if (detour_ranges_overlap(address, length, reinterpret_cast<ULONG_PTR>(region),
                                  detour_region_size())) return true;
    }
    return false;
}

static bool detour_conflicts_with_pending(PVOID *pointer, PBYTE target, ULONG length)
{
    const auto address = reinterpret_cast<ULONG_PTR>(target);
    for (auto pending = s_pPendingOperations; pending; pending = pending->pNext) {
        if (pending->ppbPointer == reinterpret_cast<PBYTE *>(pointer)) return true;
        if (detour_ranges_overlap(address, length, reinterpret_cast<ULONG_PTR>(pending->pbTarget),
                                  pending->pTrampoline->cbRestore)) return true;
    }
    return false;
}

bool DetourOwnsTransaction()
{
    const LONG owner = s_nPendingThreadId;
    return owner != 0 && owner == GetCurrentThreadId();
}

LONG DetourSetOperationCompletion(PVOID *pointer, BOOL removing,
                                  void (*completion)(void *, BOOL),
                                  void *context, LONG error)
{
    if (!DetourOwnsTransaction() || !s_pPendingOperations ||
        s_pPendingOperations->ppbPointer != reinterpret_cast<PBYTE *>(pointer) ||
        s_pPendingOperations->fIsRemove != removing || s_pPendingOperations->completion) {
        return ERROR_INVALID_OPERATION;
    }
    s_pPendingOperations->completion = reinterpret_cast<decltype(completion)>(detour_callable_pointer(
        detour_code_pointer(reinterpret_cast<PVOID>(completion))));
    s_pPendingOperations->completionContext = context;
    if (error != NO_ERROR) {
        s_nPendingError = error;
        s_ppPendingError = reinterpret_cast<PVOID *>(s_pPendingOperations->ppbPointer);
    }
    return error;
}

//////////////////////////////////////////////////////////////////////////////
//
PVOID WINAPI DetourCodeFromPointer(_In_ PVOID pPointer,
                                   _Out_opt_ PVOID *ppGlobals)
{
    if (!pPointer) {
        if (ppGlobals) *ppGlobals = nullptr;
        return nullptr;
    }
    return detour_skip_jmp(static_cast<PBYTE>(detour_code_pointer(pPointer)), ppGlobals);
}

//////////////////////////////////////////////////////////// Transaction APIs.
//
BOOL WINAPI DetourSetIgnoreTooSmall(_In_ BOOL fIgnore)
{
    return s_fIgnoreTooSmall.exchange(fIgnore);
}

BOOL WINAPI DetourSetRetainRegions(_In_ BOOL fRetain)
{
    return s_fRetainRegions.exchange(fRetain);
}

PVOID WINAPI DetourSetSystemRegionLowerBound(_In_ PVOID pSystemRegionLowerBound)
{
    return s_pSystemRegionLowerBound.exchange(pSystemRegionLowerBound);
}

PVOID WINAPI DetourSetSystemRegionUpperBound(_In_ PVOID pSystemRegionUpperBound)
{
    return s_pSystemRegionUpperBound.exchange(pSystemRegionUpperBound);
}

LONG WINAPI DetourTransactionBegin()
{
    const LONG threadId = GetCurrentThreadId();
    if (!threadId) return GetLastError();
    LONG idle = 0;
    if (!s_nPendingThreadId.compare_exchange_strong(idle, threadId)) {
        return ERROR_INVALID_OPERATION;
    }

    s_pPendingOperations = NULL;
    s_pPendingThreads = NULL;
    s_ppPendingError = NULL;

    // Make sure the trampoline pages are writable.
    s_nPendingError = detour_writable_trampoline_regions();

    const LONG error = s_nPendingError;
    if (error != NO_ERROR && DetourTransactionAbort() != NO_ERROR) {
        return ERROR_DETOUR_ABORT_PROTECTION_RESTORE;
    }
    return error;
}

static LONG detour_transaction_abort(bool retainTrampolines)
{
    if (!DetourOwnsTransaction()) {
        return ERROR_INVALID_OPERATION;
    }

    BOOL restored = TRUE;
    // Restore all of the page permissions.
    for (DetourOperation *o = s_pPendingOperations; o != NULL;) {
#ifndef _DARWIN
        DWORD dwOld;
        if (!VirtualProtect(o->pbTarget, o->pTrampoline->cbRestore, o->dwPerm, &dwOld)) {
            restored = FALSE;
        }
#endif

        if (!o->fIsRemove && !retainTrampolines) {
            if (o->pTrampoline) {
                detour_free_trampoline(o->pTrampoline);
                o->pTrampoline = NULL;
            }
        }

        if (o->completion && !retainTrampolines) {
            o->completion(o->completionContext, FALSE);
        }
        DetourOperation *n = o->pNext;
        delete o;
        o = n;
    }
    s_pPendingOperations = NULL;

    if (!retainTrampolines && !s_fRetainRegions) {
        detour_free_unused_trampoline_regions();
    }

    // Make sure the trampoline pages are no longer writable.
    if (!detour_runnable_trampoline_regions()) restored = FALSE;

    // Resume any suspended threads.
    for (DetourThread *t = s_pPendingThreads; t != NULL;) {
        // There is nothing we can do if this fails.
        ResumeThread(t->hThread);

        DetourThread *n = t->pNext;
        delete t;
        t = n;
    }
    s_pPendingThreads = NULL;
    s_nPendingThreadId = 0;

    return restored ? NO_ERROR : ERROR_DETOUR_PROTECTION_RESTORE;
}

LONG WINAPI DetourTransactionAbort()
{
    return detour_transaction_abort(false);
}

LONG WINAPI DetourTransactionCommit()
{
    return DetourTransactionCommitEx(NULL);
}

static BYTE detour_align_from_trampoline(PDETOUR_TRAMPOLINE pTrampoline, BYTE obTrampoline)
{
    for (LONG n = 0; n < ARRAYSIZE(pTrampoline->rAlign); n++) {
        if (pTrampoline->rAlign[n].obTrampoline == obTrampoline) {
            return pTrampoline->rAlign[n].obTarget;
        }
    }
    return 0;
}

static LONG detour_align_from_target(PDETOUR_TRAMPOLINE pTrampoline, LONG obTarget)
{
    for (LONG n = 0; n < ARRAYSIZE(pTrampoline->rAlign); n++) {
        if (pTrampoline->rAlign[n].obTarget == obTarget) {
            return pTrampoline->rAlign[n].obTrampoline;
        }
    }
    return 0;
}

LONG WINAPI DetourTransactionCommitEx(_Out_opt_ PVOID **pppFailedPointer)
{
    if (!DetourOwnsTransaction()) {
        if (pppFailedPointer) {
            *pppFailedPointer = NULL;
        }
        return ERROR_INVALID_OPERATION;
    }
    if (pppFailedPointer != NULL) {
        // Used to get the last error.
        *pppFailedPointer = s_ppPendingError;
    }
    // If any of the pending operations failed, then we abort the whole transaction.
    if (s_nPendingError != NO_ERROR) {
        DETOUR_BREAK();
        const LONG error = s_nPendingError;
        return DetourTransactionAbort() == NO_ERROR ? error : ERROR_DETOUR_ABORT_PROTECTION_RESTORE;
    }

    // Common variables.
    DetourOperation *o;
    DetourThread *t;

#ifdef _DARWIN
    try {
#endif
    // Insert or remove each of the detours.
    for (o = s_pPendingOperations; o != NULL; o = o->pNext) {
#ifdef _DARWIN
        auto previousPatch = s_detoursMemoryOp;
        PBYTE &updatedPointer = o->publishedPointer;
#else
        PBYTE &updatedPointer = *o->ppbPointer;
#endif
        if (o->fIsRemove) {
#ifndef _DARWIN
            CopyMemory(o->pbTarget,
                       o->pTrampoline->rbRestore,
                       o->pTrampoline->cbRestore);
#else
            DetourMemoryOpWrapper* tmp = new DetourMemoryOpWrapper;
            tmp->pbCode = o->pbTarget;
            tmp->iCodeSize = o->pTrampoline->cbRestore;
            memcpy(tmp->rbCode, o->pTrampoline->rbRestore, o->pTrampoline->cbRestore);
            push_op(tmp);
#endif
#ifdef DETOURS_IA64
            updatedPointer = (PBYTE)o->pTrampoline->ppldTarget;
#endif // DETOURS_IA64

#ifdef DETOURS_X86
            updatedPointer = o->pbTarget;
#endif // DETOURS_X86

#ifdef DETOURS_X64
            updatedPointer = o->pbTarget;
#endif // DETOURS_X64

#ifdef DETOURS_ARM
            updatedPointer = DETOURS_PBYTE_TO_PFUNC(o->pbTarget);
#endif // DETOURS_ARM

#ifdef DETOURS_ARM64
#ifdef DETOURS_ARM64_PTRAUTH
            updatedPointer = o->originalPointer;
#else
            updatedPointer = o->pbTarget;
#endif
#endif // DETOURS_ARM
#if defined(DETOURS_MIPS64) || defined(DETOURS_LOONGARCH64)
            updatedPointer = o->pbTarget;
#ifdef DETOURS_MIPS_COMPRESSED_ENTRY
            if (o->pTrampoline->compressedEntryMode) ++updatedPointer;
#endif
#endif
        }
        else {
            DETOUR_TRACE(("detours: pbTramp =%p, pbRemain=%p, pbDetour=%p, cbRestore=%u\n",
                          o->pTrampoline,
                          o->pTrampoline->pbRemain,
                          o->pTrampoline->pbDetour,
                          o->pTrampoline->cbRestore));

            DETOUR_TRACE(("detours: patching target=%p bytes=%u\n", o->pbTarget, o->pTrampoline->cbRestore));

#ifdef DETOURS_IA64
            ((DETOUR_IA64_BUNDLE*)o->pbTarget)
                ->SetBrl((UINT64)&o->pTrampoline->bAllocFrame);
            updatedPointer = (PBYTE)&o->pTrampoline->pldTrampoline;
#endif // DETOURS_IA64

#ifdef DETOURS_X64
            detour_gen_jmp_indirect_(o->pTrampoline->rbCodeIn, &o->pTrampoline->pbDetour);
            PBYTE pbCode = detour_gen_jmp_immediate_(o->pbTarget, o->pTrampoline->rbCodeIn);
            pbCode = detour_gen_brk_(pbCode, o->pTrampoline->pbRemain);
            updatedPointer = o->pTrampoline->rbCode;
            UNREFERENCED_PARAMETER(pbCode);
#endif // DETOURS_X64

#ifdef DETOURS_X86
            PBYTE pbCode = detour_gen_jmp_immediate_(o->pbTarget, o->pTrampoline->pbDetour);
            pbCode = detour_gen_brk_(pbCode, o->pTrampoline->pbRemain);
            updatedPointer = o->pTrampoline->rbCode;
            UNREFERENCED_PARAMETER(pbCode);
#endif // DETOURS_X86

#ifdef DETOURS_ARM
            PBYTE pbCode = detour_gen_jmp_immediate_(o->pbTarget, (PBYTE*)NULL, o->pTrampoline->pbDetour);
            pbCode = detour_gen_brk_(pbCode, o->pTrampoline->pbRemain);
            updatedPointer = DETOURS_PBYTE_TO_PFUNC(o->pTrampoline->rbCode);
            UNREFERENCED_PARAMETER(pbCode);
#endif // DETOURS_ARM

#ifdef DETOURS_ARM64
            PBYTE pbCode;
            if (o->arm64Notify) {
                pbCode = detour_arm64_patch_entry(o->pbTarget, o->pTrampoline->rbNotifyIn);
            }
#ifdef _DARWIN
            else if (o->pTrampoline->cbRestore < SIZE_OF_JMP) {
                pbCode = detour_arm64_patch_entry(o->pbTarget, o->pTrampoline->rbNotifyIn);
            }
#endif
            else
            {
                pbCode = detour_gen_jmp_indirect_(o->pbTarget, (ULONG64*)&(o->pTrampoline->pbDetour));
            }
            pbCode = detour_gen_brk_(pbCode, o->pTrampoline->pbRemain);
#ifdef DETOURS_ARM64_PTRAUTH
            updatedPointer = static_cast<PBYTE>(detour_pointer_like(o->pTrampoline->rbCode, o->originalPointer));
#else
            updatedPointer = o->pTrampoline->rbCode;
#endif
            UNREFERENCED_PARAMETER(pbCode);
#endif // DETOURS_ARM64

#ifdef DETOURS_MIPS64
#ifdef DETOURS_MIPS64_R6
            auto patch = o->pbTarget;
            const auto entry = reinterpret_cast<ULONG_PTR>(patch);
            ULONG transfer[7];
            detour_mips64r6_copy_compact26(0xc8000000, entry, entry,
                reinterpret_cast<ULONG_PTR>(o->pTrampoline->rbCodeIn), transfer);
            detour_mips64_emit(patch, transfer[0]);
            if (o->pTrampoline->cbRestore > SIZE_OF_JMP) detour_mips64_emit(patch, 0);
#else
#ifdef DETOURS_MIPS_COMPRESSED_ENTRY
            if (o->pTrampoline->compressedEntryMode && o->pTrampoline->cbRestore == DETOUR_COMPRESSED_NEAR_PATCH_BYTES) {
                memcpy(o->pbTarget, o->pTrampoline->compressedNearPatch, sizeof(o->pTrampoline->compressedNearPatch));
            } else if (o->pTrampoline->compressedEntryMode) {
                detour_compressed_patch_entry(o->pbTarget, o->pTrampoline->rbCodeIn, o->pTrampoline->cbRestore, o->pTrampoline->microEntryMode);
            } else
#endif
            {
                detour_mips64_jump(o->pbTarget, o->pTrampoline->rbCodeIn);
                if (o->pTrampoline->cbRestore > SIZE_OF_JMP) {
                    auto slot = o->pbTarget + SIZE_OF_JMP;
                    detour_mips64_emit(slot, 0);
                }
            }
#endif
            updatedPointer = o->pTrampoline->rbCode;
#elif defined(DETOURS_LOONGARCH64)
            auto destination = o->pTrampoline->pbDetour;
            if (!detour_loongarch_fits(detour_loongarch_delta(o->pbTarget, destination), 26)) {
                destination = o->pTrampoline->rbCodeIn;
            }
            detour_loongarch_jump(o->pbTarget, destination);
            updatedPointer = o->pTrampoline->rbCode;
#endif

            DETOUR_TRACE(("detours: pbTramp =%p: "
                          "%02x %02x %02x %02x "
                          "%02x %02x %02x %02x "
                          "%02x %02x %02x %02x\n",
                          o->pTrampoline,
                          o->pTrampoline->rbCode[0], o->pTrampoline->rbCode[1],
                          o->pTrampoline->rbCode[2], o->pTrampoline->rbCode[3],
                          o->pTrampoline->rbCode[4], o->pTrampoline->rbCode[5],
                          o->pTrampoline->rbCode[6], o->pTrampoline->rbCode[7],
                          o->pTrampoline->rbCode[8], o->pTrampoline->rbCode[9],
                          o->pTrampoline->rbCode[10], o->pTrampoline->rbCode[11]));

#ifdef DETOURS_IA64
            DETOUR_TRACE(("\n"));
            DETOUR_TRACE(("detours:  &pldTrampoline  =%p\n",
                          &o->pTrampoline->pldTrampoline));
            DETOUR_TRACE(("detours:  &bMovlTargetGp  =%p [%p]\n",
                          &o->pTrampoline->bMovlTargetGp,
                          o->pTrampoline->bMovlTargetGp.GetMovlGp()));
            DETOUR_TRACE(("detours:  &rbCode         =%p [%p]\n",
                          &o->pTrampoline->rbCode,
                          ((DETOUR_IA64_BUNDLE&)o->pTrampoline->rbCode).GetBrlTarget()));
            DETOUR_TRACE(("detours:  &bBrlRemainEip  =%p [%p]\n",
                          &o->pTrampoline->bBrlRemainEip,
                          o->pTrampoline->bBrlRemainEip.GetBrlTarget()));
            DETOUR_TRACE(("detours:  &bMovlDetourGp  =%p [%p]\n",
                          &o->pTrampoline->bMovlDetourGp,
                          o->pTrampoline->bMovlDetourGp.GetMovlGp()));
            DETOUR_TRACE(("detours:  &bBrlDetourEip  =%p [%p]\n",
                          &o->pTrampoline->bCallDetour,
                          o->pTrampoline->bCallDetour.GetBrlTarget()));
            DETOUR_TRACE(("detours:  pldDetour       =%p [%p]\n",
                          o->pTrampoline->ppldDetour->EntryPoint,
                          o->pTrampoline->ppldDetour->GlobalPointer));
            DETOUR_TRACE(("detours:  pldTarget       =%p [%p]\n",
                          o->pTrampoline->ppldTarget->EntryPoint,
                          o->pTrampoline->ppldTarget->GlobalPointer));
            DETOUR_TRACE(("detours:  pbRemain        =%p\n",
                          o->pTrampoline->pbRemain));
            DETOUR_TRACE(("detours:  pbDetour        =%p\n",
                          o->pTrampoline->pbDetour));
            DETOUR_TRACE(("\n"));
#endif // DETOURS_IA64
        }
#ifdef _DARWIN
        for (auto patch = s_detoursMemoryOp; patch != previousPatch; patch = patch->pPrev) {
            patch->targetPointer = reinterpret_cast<PVOID *>(o->ppbPointer);
        }
#endif
    }

#ifdef _DARWIN
    } catch (const std::bad_alloc &) {
        if (pppFailedPointer) *pppFailedPointer = reinterpret_cast<PVOID *>(o->ppbPointer);
        DiscardDarwinPatches();
        return DetourTransactionAbort() == NO_ERROR ? ERROR_NOT_ENOUGH_MEMORY :
            ERROR_DETOUR_ABORT_PROTECTION_RESTORE;
    }
    bool rollbackFailed = false;
    const LONG patchError = ApplyDarwinPatches(rollbackFailed, pppFailedPointer);
    if (patchError != NO_ERROR) {
        const LONG abortError = detour_transaction_abort(rollbackFailed);
        if (rollbackFailed) return ERROR_DETOUR_ROLLBACK_FAILED;
        return abortError == NO_ERROR ? patchError : ERROR_DETOUR_ABORT_PROTECTION_RESTORE;
    }
    for (o = s_pPendingOperations; o != NULL; o = o->pNext) {
        *o->ppbPointer = o->publishedPointer;
    }
#endif

#ifdef _WIN32 // on other arch, that would always be current thread.
    // Update any suspended threads.
    for (t = s_pPendingThreads; t != NULL; t = t->pNext) {
        CONTEXT cxt;
        cxt.ContextFlags = CONTEXT_CONTROL;

#undef DETOURS_EIP

#ifdef DETOURS_X86
#define DETOURS_EIP         Eip
#endif // DETOURS_X86

#ifdef DETOURS_X64
#define DETOURS_EIP         Rip
#endif // DETOURS_X64

#ifdef DETOURS_IA64
#define DETOURS_EIP         StIIP
#endif // DETOURS_IA64

#ifdef DETOURS_ARM
#define DETOURS_EIP         Pc
#endif // DETOURS_ARM

#ifdef DETOURS_ARM64
#define DETOURS_EIP         Pc
#endif // DETOURS_ARM64

typedef ULONG_PTR DETOURS_EIP_TYPE;

        if (GetThreadContext(t->hThread, &cxt)) {
            for (o = s_pPendingOperations; o != NULL; o = o->pNext) {
                if (o->fIsRemove) {
                    if (cxt.DETOURS_EIP >= (DETOURS_EIP_TYPE)(ULONG_PTR)o->pTrampoline &&
                        cxt.DETOURS_EIP < (DETOURS_EIP_TYPE)((ULONG_PTR)o->pTrampoline
                                                             + sizeof(o->pTrampoline))
                       ) {

                        cxt.DETOURS_EIP = (DETOURS_EIP_TYPE)
                            ((ULONG_PTR)o->pbTarget
                             + detour_align_from_trampoline(o->pTrampoline,
                                                            (BYTE)(cxt.DETOURS_EIP
                                                                   - (DETOURS_EIP_TYPE)(ULONG_PTR)
                                                                   o->pTrampoline)));

                        SetThreadContext(t->hThread, &cxt);
                    }
                }
                else {
                    if (cxt.DETOURS_EIP >= (DETOURS_EIP_TYPE)(ULONG_PTR)o->pbTarget &&
                        cxt.DETOURS_EIP < (DETOURS_EIP_TYPE)((ULONG_PTR)o->pbTarget
                                                             + o->pTrampoline->cbRestore)
                       ) {

                        cxt.DETOURS_EIP = (DETOURS_EIP_TYPE)
                            ((ULONG_PTR)o->pTrampoline
                             + detour_align_from_target(o->pTrampoline,
                                                        (BYTE)(cxt.DETOURS_EIP
                                                               - (DETOURS_EIP_TYPE)(ULONG_PTR)
                                                               o->pbTarget)));

                        SetThreadContext(t->hThread, &cxt);
                    }
                }
            }
        }
#undef DETOURS_EIP
    }
#endif // _WIN32

    // Restore all of the page permissions and flush the icache.
    HANDLE hProcess = GetCurrentProcess();
    for (o = s_pPendingOperations; o != NULL;) {
#ifndef _DARWIN
        DWORD dwOld;
        if (!VirtualProtect(o->pbTarget, o->pTrampoline->cbRestore, o->dwPerm, &dwOld) &&
            s_nPendingError == NO_ERROR) {
            s_nPendingError = ERROR_DETOUR_PROTECTION_RESTORE;
            s_ppPendingError = reinterpret_cast<PVOID *>(o->ppbPointer);
        }
#endif
        FlushInstructionCache(hProcess, o->pbTarget, o->pTrampoline->cbRestore);

        if (o->fIsRemove) {
            auto entry = detour_find_attachment(reinterpret_cast<PVOID *>(o->ppbPointer));
            auto installed = *entry;
            *entry = installed->pNext;
            delete installed;
            detour_free_trampoline(o->pTrampoline);
        }

        if (o->completion) {
            o->completion(o->completionContext, TRUE);
        }
        DetourOperation *n = o->pNext;
        if (o->fIsRemove) {
            delete o;
        } else {
            o->publishedPointer = *o->ppbPointer;
            o->completion = nullptr;
            o->completionContext = nullptr;
            o->pNext = s_pActiveAttachments;
            s_pActiveAttachments = o;
        }
        o = n;
    }
    s_pPendingOperations = NULL;

    // Free any trampoline regions that are now unused.
    if (!s_fRetainRegions) {
        detour_free_unused_trampoline_regions();
    }

    // Make sure the trampoline pages are no longer writable.
    if (!detour_runnable_trampoline_regions() && s_nPendingError == NO_ERROR) {
        s_nPendingError = ERROR_DETOUR_PROTECTION_RESTORE;
        s_ppPendingError = NULL;
    }

    // Resume any suspended threads.
    for (t = s_pPendingThreads; t != NULL;) {
        // There is nothing we can do if this fails.
        ResumeThread(t->hThread);

        DetourThread *n = t->pNext;
        delete t;
        t = n;
    }
    s_pPendingThreads = NULL;
    const LONG error = s_nPendingError;

    if (pppFailedPointer != NULL) {
        *pppFailedPointer = s_ppPendingError;
    }

    s_nPendingThreadId = 0;
    return error;
}

LONG WINAPI DetourUpdateThread(_In_ HANDLE hThread)
{
    if (!DetourOwnsTransaction()) {
        return ERROR_INVALID_OPERATION;
    }
    LONG error;

    // If any of the pending operations failed, then we don't need to do this.
    if (s_nPendingError != NO_ERROR) {
        return s_nPendingError;
    }

    // Silently (and safely) drop any attempt to suspend our own thread.
    if (hThread == GetCurrentThread()) {
        return NO_ERROR;
    }

#ifdef _WIN32
    DetourThread *t = new (std::nothrow) DetourThread;
    if (t == NULL) {
        error = ERROR_NOT_ENOUGH_MEMORY;
      fail:
        if (t != NULL) {
            delete t;
            t = NULL;
        }
        s_nPendingError = error;
        s_ppPendingError = NULL;
        DETOUR_BREAK();
        return error;
    }

    if (SuspendThread(hThread) == (DWORD)-1) {
        error = GetLastError();
        DETOUR_BREAK();
        goto fail;
    }

    t->hThread = hThread;
    t->pNext = s_pPendingThreads;
    s_pPendingThreads = t;
#else // _WIN32
    s_nPendingError = ERROR_NOT_SAME_THREAD;
    s_ppPendingError = NULL;
    return s_nPendingError;
#endif // _WIN32

    return NO_ERROR;
}

///////////////////////////////////////////////////////////// Transacted APIs.
//
LONG WINAPI DetourAttach(_Inout_ PVOID *ppPointer,
                         _In_ PVOID pDetour)
{
    return DetourAttachEx(ppPointer, pDetour, NULL, NULL, NULL);
}

static LONG detour_attach_ex(_Inout_ PVOID *ppPointer,
                           _In_ PVOID pDetour,
                           _Out_opt_ PDETOUR_TRAMPOLINE *ppRealTrampoline,
                           _Out_opt_ PVOID *ppRealTarget,
                           _Out_opt_ PVOID *ppRealDetour,
                           bool arm64Notify, [[maybe_unused]] LoongTrapMode trapMode = LoongTrapMode::Disabled,
                           [[maybe_unused]] PBYTE unregistered = nullptr)
{
    LONG error = NO_ERROR;
    const PVOID detourRepresentation = pDetour;

    if (ppRealTrampoline != NULL) {
        *ppRealTrampoline = NULL;
    }
    if (ppRealTarget != NULL) {
        *ppRealTarget = NULL;
    }
    if (ppRealDetour != NULL) {
        *ppRealDetour = NULL;
    }
    if (pDetour == NULL) {
        DETOUR_TRACE(("empty detour\n"));
        return ERROR_INVALID_PARAMETER;
    }

    if (!DetourOwnsTransaction()) {
        DETOUR_TRACE(("transaction conflict with thread id=%d\n", s_nPendingThreadId.load()));
        return ERROR_INVALID_OPERATION;
    }

    // If any of the pending operations failed, then we don't need to do this.
    if (s_nPendingError != NO_ERROR) {
        DETOUR_TRACE(("pending transaction error=%ld\n", s_nPendingError));
        return s_nPendingError;
    }

    if (ppPointer == NULL) {
        DETOUR_TRACE(("ppPointer is null\n"));
        return ERROR_INVALID_HANDLE;
    }
    if (*ppPointer == NULL) {
        error = ERROR_INVALID_HANDLE;
        s_nPendingError = error;
        s_ppPendingError = ppPointer;
        DETOUR_TRACE(("*ppPointer is null (ppPointer=%p)\n", ppPointer));
        DETOUR_BREAK();
        return error;
    }

    PBYTE pbTarget = (PBYTE)*ppPointer;
#ifdef DETOURS_ARM64_PTRAUTH
    if (detour_arm64_instruction_aligned(pbTarget)) {
        pbTarget = static_cast<PBYTE>(detour_code_pointer(pbTarget));
    }
#endif
#ifdef DETOURS_MIPS_COMPRESSED_ENTRY
    const bool compressed = reinterpret_cast<ULONG_PTR>(pbTarget) & 1;
    DetourCompressedEntry compressedEntry{};
    if (compressed) --pbTarget;
#else
    constexpr bool compressed = false;
#endif
#ifdef DETOURS_ARM64
    if (!detour_arm64_instruction_aligned(pbTarget) || !detour_arm64_instruction_aligned(pDetour)) {
#elif defined(DETOURS_MIPS_COMPRESSED_ENTRY)
    if ((!compressed && (reinterpret_cast<ULONG_PTR>(pbTarget) & 3)) || (reinterpret_cast<ULONG_PTR>(pDetour) & 3)) {
#elif defined(DETOURS_MIPS64) || defined(DETOURS_LOONGARCH64)
    if ((reinterpret_cast<ULONG_PTR>(pbTarget) | reinterpret_cast<ULONG_PTR>(pDetour)) & (sizeof(ULONG) - 1)) {
#endif
#if defined(DETOURS_ARM64) || defined(DETOURS_MIPS64) || defined(DETOURS_LOONGARCH64)
        s_nPendingError = ERROR_INVALID_BLOCK;
        s_ppPendingError = ppPointer;
        return s_nPendingError;
    }
#endif
    if (*detour_find_attachment(ppPointer) || detour_conflicts_with_live_code(pbTarget, 1)) {
        s_nPendingError = ERROR_INVALID_OPERATION;
        s_ppPendingError = ppPointer;
        return s_nPendingError;
    }
#ifdef DETOURS_MIPS_COMPRESSED_ENTRY
    if (compressed && !detour_compressed_decode_entry(pbTarget, compressedEntry)) {
        s_ppPendingError = ppPointer;
        s_nPendingError = ERROR_INVALID_BLOCK;
        return s_nPendingError;
    }
#endif

    PDETOUR_TRAMPOLINE pTrampoline = NULL;
    DetourOperation *o = NULL;

#ifdef DETOURS_IA64
    PPLABEL_DESCRIPTOR ppldDetour = (PPLABEL_DESCRIPTOR)pDetour;
    PPLABEL_DESCRIPTOR ppldTarget = (PPLABEL_DESCRIPTOR)pbTarget;
    PVOID pDetourGlobals = NULL;
    PVOID pTargetGlobals = NULL;

    pDetour = (PBYTE)DetourCodeFromPointer(ppldDetour, &pDetourGlobals);
    pbTarget = (PBYTE)DetourCodeFromPointer(ppldTarget, &pTargetGlobals);
    DETOUR_TRACE(("  ppldDetour=%p, code=%p [gp=%p]\n",
                  ppldDetour, pDetour, pDetourGlobals));
    DETOUR_TRACE(("  ppldTarget=%p, code=%p [gp=%p]\n",
                  ppldTarget, pbTarget, pTargetGlobals));
#else // DETOURS_IA64
#ifdef DETOURS_ARM
    const auto resolvedTarget = detour_arm_code_pointer(pbTarget, nullptr, true);
    if (!(reinterpret_cast<ULONG_PTR>(resolvedTarget) & 1)) {
        error = resolvedTarget ? ERROR_INVALID_BLOCK : GetLastError();
        goto fail;
    }
    pbTarget = DETOURS_PFUNC_TO_PBYTE(resolvedTarget);
    if (!detour_readable_range(pbTarget, SIZE_OF_JMP + (reinterpret_cast<ULONG_PTR>(pbTarget) & 2), ERROR_INVALID_BLOCK)) {
        error = GetLastError();
        goto fail;
    }
    pDetour = detour_arm_code_pointer(static_cast<PBYTE>(pDetour), nullptr, true);
    if (!pDetour) {
        error = GetLastError();
        goto fail;
    }
#else
    pbTarget = (PBYTE)DetourCodeFromPointer(pbTarget, NULL);
#if defined(DETOURS_ARM64) || defined(DETOURS_X86) || defined(DETOURS_X64)
    if (!pbTarget) {
        error = GetLastError();
        goto fail;
    }
#if defined(_LINUX) && defined(DETOURS_ARM64)
    if (!detour_readable_range(pbTarget, arm64Notify ? sizeof(ULONG) : SIZE_OF_JMP, ERROR_INVALID_BLOCK)) {
        error = GetLastError();
        goto fail;
    }
#endif
#endif
    pDetour = DetourCodeFromPointer(pDetour, NULL);
#if defined(DETOURS_X86) || defined(DETOURS_X64)
    if (!pDetour) {
        error = GetLastError();
        goto fail;
    }
#endif
#ifdef DETOURS_ARM64
    if (!pDetour) {
        error = GetLastError();
        goto fail;
    }
    if (!detour_arm64_instruction_aligned(pbTarget) || !detour_arm64_instruction_aligned(pDetour)) {
        error = ERROR_INVALID_BLOCK;
        goto fail;
    }
#endif
#endif
#endif // !DETOURS_IA64

    if (detour_conflicts_with_live_code(pbTarget, 1)) {
        error = ERROR_INVALID_OPERATION;
        goto fail;
    }

    // Don't follow a jump if its destination is the target function.
    // This happens when the detour does nothing other than call the target.
#ifdef DETOURS_ARM
    if (DETOURS_PFUNC_TO_PBYTE(pDetour) == pbTarget) {
#else
    if (pDetour == (PVOID)pbTarget) {
#endif
        if (s_fIgnoreTooSmall) {
            goto stop;
        }
        else {
            error = ERROR_INVALID_BLOCK;
            DETOUR_BREAK();
            goto fail;
        }
    }

    if (ppRealTarget != NULL) {
        *ppRealTarget = detour_pointer_like(compressed ? pbTarget + 1 : pbTarget, *ppPointer);
    }
    if (ppRealDetour != NULL) {
        *ppRealDetour = detour_pointer_like(pDetour, detourRepresentation);
    }

    o = new (std::nothrow) DetourOperation;
    if (o == NULL) {
        error = ERROR_NOT_ENOUGH_MEMORY;
      fail:
        s_nPendingError = error;
        DETOUR_BREAK();
      stop:
        if (pTrampoline != NULL) {
            detour_free_trampoline(pTrampoline);
            pTrampoline = NULL;
            if (ppRealTrampoline != NULL) {
                *ppRealTrampoline = NULL;
            }
        }
        if (o != NULL) {
            delete o;
            o = NULL;
        }
        if (ppRealDetour != NULL) {
            *ppRealDetour = NULL;
        }
        if (ppRealTarget != NULL) {
            *ppRealTarget = NULL;
        }
        s_ppPendingError = ppPointer;
        return error;
    }

    pTrampoline = detour_alloc_trampoline(pbTarget, static_cast<PBYTE>(pDetour),
#ifdef DETOURS_MIPS_COMPRESSED_ENTRY
                                          compressed ? (compressedEntry.micro && compressedEntry.bytes >= DETOUR_MICROMIPS_PATCH_BYTES ? 8 : 4) : 0,
                                          compressed && compressedEntry.bytes == DETOUR_COMPRESSED_NEAR_PATCH_BYTES);
#else
                                          0, false, trapMode, unregistered);
#endif
    if (pTrampoline == NULL) {
        error = GetLastError();
        DETOUR_BREAK();
        goto fail;
    }

    if (ppRealTrampoline != NULL) {
        *ppRealTrampoline = pTrampoline;
    }

    DETOUR_TRACE(("detours: pbTramp=%p, pDetour=%p\n", pTrampoline, pDetour));

    memset(pTrampoline->rAlign, 0, sizeof(pTrampoline->rAlign));

    // Determine the number of movable target instructions.
    PBYTE pbSrc = pbTarget;
    PBYTE pbTrampoline = pTrampoline->rbCode;
#ifdef DETOURS_IA64
    PBYTE pbPool = (PBYTE)(&pTrampoline->bBranchIslands + 1);
#else
    PBYTE pbPool = pbTrampoline + sizeof(pTrampoline->rbCode);
#endif
    ULONG cbTarget = 0;
    ULONG cbJump = SIZE_OF_JMP;
#if defined(DETOURS_X64)
    const auto x86CodeLimit = pbPool - 6;
#elif defined(DETOURS_X86)
    const auto x86CodeLimit = pbPool - 5;
#endif
#ifdef DETOURS_ARM64
    if (arm64Notify) cbJump = sizeof(ULONG);
#endif
    ULONG nAlign = 0;
#if defined(DETOURS_ARM64) || defined(DETOURS_ARM) || defined(DETOURS_X86) || defined(DETOURS_X64)
    PBYTE relocated[ARRAYSIZE(pTrampoline->rAlign)] = {};
    PVOID branchTargets[ARRAYSIZE(pTrampoline->rAlign)] = {};
#endif
#if defined(DETOURS_ARM) || defined(DETOURS_X86) || defined(DETOURS_X64)
    PBYTE originalStarts[ARRAYSIZE(pTrampoline->rAlign)] = {};
#endif
#ifdef DETOURS_ARM
    ULONG thumbItMask = 0;
    bool thumbItSlots[ARRAYSIZE(pTrampoline->rAlign)] = {};
#endif

#ifdef DETOURS_MIPS64
#ifdef DETOURS_MIPS_COMPRESSED_ENTRY
    pTrampoline->compressedEntryMode = compressed;
    pTrampoline->microEntryMode = compressed && compressedEntry.micro;
    if (compressed) {
        if (compressedEntry.nativeBytes) {
            auto body = pbTrampoline + DETOUR_COMPRESSED_NATIVE_BODY_OFFSET;
            detour_mips64_load_t9(pbTrampoline, body + 1);
            detour_mips64_emit(pbTrampoline, 0x03200008);
            detour_mips64_emit(pbTrampoline, 0);
            memcpy(body, pbTarget, compressedEntry.nativeBytes);
            pbTrampoline = body + compressedEntry.nativeBytes;
        } else {
            detour_mips64_load_t9(pbTrampoline, pbTarget + 1);
            for (unsigned index = 0; index < compressedEntry.count; ++index) detour_mips64_emit(pbTrampoline, compressedEntry.words[index]);
        }
        cbTarget = cbJump = compressedEntry.bytes;
        pbSrc += cbTarget;
    } else
#endif
    detour_mips64_load_t9(pbTrampoline, pbTarget);
#ifndef DETOURS_MIPS64_R6
    const auto mipsRelocatedEntry = pbTrampoline;
#endif
#endif

#ifdef DETOURS_ARM
    // On ARM, we need an extra instruction when the function isn't 32-bit aligned.
    // Check if the existing code is another detour (or at least a similar
    // "ldr pc, [PC+0]" jump.
    if ((ULONG)pbTarget & 2) {
        cbJump += 2;

        ULONG op = fetch_thumb_opcode(pbSrc);
        if (op == 0xbf00) {
            op = fetch_thumb_opcode(pbSrc + 2);
            if (op == 0xf8dff000) { // LDR PC,[PC]
                *((PUSHORT&)pbTrampoline)++ = *((PUSHORT&)pbSrc)++;
                *((PULONG&)pbTrampoline)++ = *((PULONG&)pbSrc)++;
                *((PULONG&)pbTrampoline)++ = *((PULONG&)pbSrc)++;
                cbTarget = (LONG)(pbSrc - pbTarget);
                // We will fall through the "while" because cbTarget is now >= cbJump.
            }
        }
    }
    else {
        ULONG op = fetch_thumb_opcode(pbSrc);
        if (op == 0xf8dff000) { // LDR PC,[PC]
            *((PULONG&)pbTrampoline)++ = *((PULONG&)pbSrc)++;
            *((PULONG&)pbTrampoline)++ = *((PULONG&)pbSrc)++;
            cbTarget = (LONG)(pbSrc - pbTarget);
            // We will fall through the "while" because cbTarget is now >= cbJump.
        }
    }
#endif

    while (cbTarget < cbJump
#ifdef DETOURS_ARM
           || thumbItMask
#endif
    ) {
        PBYTE pbOp = pbSrc;
        LONG lExtra = 0;
#if defined(_DARWIN) && defined(DETOURS_ARM64)
        if (!detour_readable_range(pbOp, sizeof(ULONG), ERROR_INVALID_BLOCK)) {
            error = GetLastError();
            goto fail;
        }
#endif
#ifdef DETOURS_ARM
        const bool inThumbIt = thumbItMask != 0;
        if (!detour_thumb_instruction_readable(pbOp)) {
            error = GetLastError();
            goto fail;
        }
        const ULONG thumbOpcode = fetch_thumb_opcode(pbOp);
        const bool startsThumbIt = (thumbOpcode & 0xffffff00) == 0xbf00 && (thumbOpcode & 15);
        if (inThumbIt && (startsThumbIt || pbPool - pbTrampoline < 20)) {
            error = ERROR_INVALID_BLOCK;
            goto fail;
        }
#endif

        DETOUR_TRACE((" DetourCopyInstruction(%p,%p)\n",
                      pbTrampoline, pbSrc));
#ifdef DETOURS_MIPS64
        const ULONG instruction = detour_mips64_read(pbOp);
#ifdef DETOURS_MIPS64_R6
        {
            const auto sourceBytes = detour_mips64r6_source_words(instruction) * sizeof(ULONG);
            const ULONG delay = sourceBytes > sizeof(ULONG) ? detour_mips64_read(pbOp + sizeof(ULONG)) : 0;
            DetourMips64r6Words words;
            const auto count = detour_mips64r6_relocate_entry(instruction, delay, reinterpret_cast<ULONG_PTR>(pbOp),
                                                       reinterpret_cast<ULONG_PTR>(pbTrampoline), words);
            if (!count) {
                error = ERROR_INVALID_BLOCK;
                goto fail;
            }
            memcpy(pbTrampoline, words, count * sizeof(ULONG));
            pbSrc += sourceBytes;
            lExtra = static_cast<LONG>(count * sizeof(ULONG)) - static_cast<LONG>(sourceBytes);
        }
#else
        if (pbOp == pbTarget && detour_mips64_syscall_entry(pbOp)) {
            memcpy(pbTrampoline, pbOp, SIZE_OF_JMP);
            pbSrc += SIZE_OF_JMP;
        }
        else if (!detour_mips64_can_copy(instruction)) {
            auto output = pbTrampoline;
            const auto previousRelocated = pbOp == pbTarget ? nullptr : mipsRelocatedEntry;
            if (!detour_mips64_copy_branch_pair(output, pbOp, instruction, previousRelocated)) {
                error = ERROR_INVALID_BLOCK;
                goto fail;
            }
            pbSrc += SIZE_OF_JMP;
            lExtra = static_cast<LONG>(output - pbTrampoline) - SIZE_OF_JMP;
        }
        else
#endif
#endif
#ifndef DETOURS_MIPS64_R6
#ifdef DETOURS_LOONGARCH_OLDWORLD_TRAP
        if (pbSrc == pbTarget && loongTrapInstruction(detour_loongarch_read(pbSrc), trapMode)) {
            lExtra = static_cast<LONG>(loongEmitTrap(pbTrampoline, pbSrc, trapMode, unregistered) - sizeof(ULONG));
            pbSrc += sizeof(ULONG);
        }
        else
#endif
#ifdef DETOURS_ARM
        if (startsThumbIt) {
            auto output = pbTrampoline;
            write_thumb_opcode(output, thumbOpcode);
            pbSrc += sizeof(UINT16);
        }
        else
#endif
#if defined(_LINUX) && defined(DETOURS_X86)
        if (x86CodeLimit - pbTrampoline >= 5 && detour_copy_x86_pc_thunk(pbTrampoline, pbSrc)) {
            pbSrc += 5;
        }
        else
#endif
        pbSrc = (PBYTE)
#if defined(DETOURS_X86) || defined(DETOURS_X64)
            detour_copy_x86_bounded(pbTrampoline, x86CodeLimit, pbSrc, pbTarget, &branchTargets[nAlign], &lExtra);
#elif defined(DETOURS_ARM64) || defined(DETOURS_ARM)
            DetourCopyInstruction(pbTrampoline, (PVOID*)&pbPool, pbSrc, &branchTargets[nAlign], &lExtra);
#else
            DetourCopyInstruction(pbTrampoline, (PVOID*)&pbPool, pbSrc, NULL, &lExtra);
#endif
#endif
        if (!pbSrc
#if defined(DETOURS_X86) || defined(DETOURS_X64)
            || lExtra < 0
#endif
        ) {
            error = ERROR_INVALID_BLOCK;
            goto fail;
        }
        DETOUR_TRACE((" DetourCopyInstruction() = %p (%d bytes)\n",
                      pbSrc, (int)(pbSrc - pbOp)));
#if defined(DETOURS_ARM64) || defined(DETOURS_ARM) || defined(DETOURS_X86) || defined(DETOURS_X64)
        relocated[nAlign] = pbTrampoline;
#endif
#if defined(DETOURS_ARM) || defined(DETOURS_X86) || defined(DETOURS_X64)
        originalStarts[nAlign] = pbOp;
#endif
#ifdef DETOURS_ARM
        if (inThumbIt && lExtra != 0) {
            error = ERROR_INVALID_BLOCK;
            goto fail;
        }
        thumbItSlots[nAlign] = inThumbIt;
        if (inThumbIt) thumbItMask = (thumbItMask << 1) & 15;
        else if (startsThumbIt) thumbItMask = thumbOpcode & 15;
#endif
        pbTrampoline += (pbSrc - pbOp) + lExtra;
        cbTarget = (LONG)(pbSrc - pbTarget);
        pTrampoline->rAlign[nAlign].obTarget = cbTarget;
        pTrampoline->rAlign[nAlign].obTrampoline = pbTrampoline - pTrampoline->rbCode;
        nAlign++;

        if (nAlign >= ARRAYSIZE(pTrampoline->rAlign)) {
            break;
        }

#ifdef DETOURS_ARM
        if (inThumbIt || startsThumbIt) continue;
#endif
        if (detour_does_code_end_function(pbOp)) {
            break;
        }
    }

#ifdef DETOURS_ARM
    if (thumbItMask || cbTarget > sizeof(pTrampoline->rbRestore) ||
        align4(pbPool) - pbTrampoline < 8) {
        error = ERROR_INVALID_BLOCK;
        goto fail;
    }
#endif

    // Consume, but don't duplicate padding if it is needed and available.
    while (cbTarget < cbJump) {
#if defined(_DARWIN) && defined(DETOURS_ARM64)
        if (!detour_readable_range(pbSrc, sizeof(ULONG), ERROR_INVALID_BLOCK)) break;
#endif
        LONG cFiller = detour_is_code_filler(pbSrc);
        if (cFiller == 0) {
            break;
        }

        pbSrc += cFiller;
        cbTarget = (LONG)(pbSrc - pbTarget);
    }

#if DETOUR_DEBUG
    {
        DETOUR_TRACE((" detours: rAlign ["));
        LONG n = 0;
        for (n = 0; n < ARRAYSIZE(pTrampoline->rAlign); n++) {
            if (pTrampoline->rAlign[n].obTarget == 0 &&
                pTrampoline->rAlign[n].obTrampoline == 0) {
                break;
            }
            DETOUR_TRACE((" %u/%u",
                          pTrampoline->rAlign[n].obTarget,
                          pTrampoline->rAlign[n].obTrampoline
                          ));

        }
        DETOUR_TRACE((" ]\n"));
    }
#endif

#if defined(_DARWIN) && defined(DETOURS_ARM64)
    if (cbTarget >= sizeof(ULONG) && cbTarget < cbJump) cbJump = cbTarget;
#endif
    if (cbTarget < cbJump || nAlign > ARRAYSIZE(pTrampoline->rAlign)) {
        // Too few instructions.

        error = ERROR_INVALID_BLOCK;
        if (s_fIgnoreTooSmall) {
            goto stop;
        }
        else {
            DETOUR_BREAK();
            goto fail;
        }
    }

#if defined(DETOURS_X86) || defined(DETOURS_X64)
    if (cbTarget > sizeof(pTrampoline->rbRestore)) {
        error = ERROR_INVALID_BLOCK;
        goto fail;
    }
#else
    if (pbTrampoline > pbPool) {
        __debugbreak();
    }
#endif

#ifdef DETOURS_ARM64
    for (ULONG index = 0; index < nAlign; ++index) {
        ULONG opcode = fetch_opcode(pbTarget + index * sizeof(ULONG));
        if ((opcode & 0x3b000000) == 0x18000000) {
            const bool vector = (opcode & 0x04000000) != 0;
            const ULONG operation = opcode >> 30;
            if (vector || operation != 3) {
                const LONG bytes = vector ? (4 << operation) : (operation == 1 ? 8 : 4);
                const ULONG immediate = (opcode >> 5) & 0x7ffff;
                const LONG offset = (static_cast<LONG>(immediate ^ 0x40000) - 0x40000 +
                                     static_cast<LONG>(index)) * static_cast<LONG>(sizeof(ULONG));
                if (offset < static_cast<LONG>(cbTarget) && offset + bytes > 0) {
                    error = ERROR_INVALID_BLOCK;
                    goto fail;
                }
            }
        }
        if (branchTargets[index] == DETOUR_INSTRUCTION_TARGET_NONE ||
            branchTargets[index] == DETOUR_INSTRUCTION_TARGET_DYNAMIC) continue;
        const auto offset = reinterpret_cast<ULONG_PTR>(branchTargets[index]) -
                            reinterpret_cast<ULONG_PTR>(pbTarget);
        if (offset >= cbTarget) continue;
        const auto targetIndex = offset / sizeof(ULONG);
        if (offset % sizeof(ULONG) != 0 || targetIndex >= nAlign) {
            error = ERROR_INVALID_BLOCK;
            goto fail;
        }

        const bool direct = (opcode & 0x7c000000) == 0x14000000;
        const bool bitTest = (opcode & 0x7e000000) == 0x36000000;
        const ULONG shift = direct ? 0 : 5;
        const ULONG mask = direct ? 0x03ffffff : bitTest ? 0x3fff : 0x7ffff;
        auto output = relocated[index];
        const auto end = index + 1 < nAlign ? relocated[index + 1] : pbTrampoline;
        const auto delta = (relocated[targetIndex] - output) / static_cast<LONG>(sizeof(ULONG));
        opcode = (opcode & ~(mask << shift)) | ((static_cast<ULONG>(delta) & mask) << shift);
        write_opcode(output, opcode);
        while (output < end) write_opcode(output, 0xd503201f);
    }
#elif defined(DETOURS_ARM) || defined(DETOURS_X86) || defined(DETOURS_X64)
    for (ULONG index = 0; index < nAlign; ++index) {
#ifdef DETOURS_ARM
        const auto opcode = fetch_thumb_opcode(originalStarts[index]);
        const bool literal16 = (opcode & 0xfffff800) == 0x4800;
        const ULONG literalKind = opcode & 0xff7f0000;
        ULONG literalSize = literal16 || literalKind == 0xf85f0000 ? sizeof(ULONG) : 0;
        const bool literalPair = literalKind == 0xe95f0000;
        if (literalPair) literalSize = 2 * sizeof(ULONG);
        if ((opcode & 0xf000) != 0xf000) {
            if (literalKind == 0xf81f0000 || literalKind == 0xf91f0000) literalSize = 1;
            if (literalKind == 0xf83f0000 || literalKind == 0xf93f0000) literalSize = 2;
        }
        if (literalSize) {
            const auto pc = reinterpret_cast<ULONG_PTR>(align4(originalStarts[index] + 4));
            const auto immediate = literal16 || literalPair ? (opcode & 0xff) * 4 : opcode & 0xfff;
            const auto literal = literal16 || (opcode & 0x00800000) ? pc + immediate : pc - immediate;
            if (detour_ranges_overlap(literal, literalSize, reinterpret_cast<ULONG_PTR>(pbTarget), cbTarget)) {
                error = ERROR_INVALID_BLOCK;
                goto fail;
            }
        }
#endif
        if (branchTargets[index] == DETOUR_INSTRUCTION_TARGET_NONE ||
            branchTargets[index] == DETOUR_INSTRUCTION_TARGET_DYNAMIC) continue;
        const auto offset = reinterpret_cast<ULONG_PTR>(branchTargets[index]) -
                            reinterpret_cast<ULONG_PTR>(pbTarget);
        if (offset >= cbTarget) continue;
        ULONG targetIndex = 0;
        while (targetIndex < nAlign && originalStarts[targetIndex] != branchTargets[index]) {
            ++targetIndex;
        }
        if (targetIndex == nAlign) {
            error = ERROR_INVALID_BLOCK;
            goto fail;
        }
        auto start = relocated[index];
        const auto end = index + 1 < nAlign ? relocated[index + 1] : pbTrampoline;
#ifdef DETOURS_ARM
        const auto delta = relocated[targetIndex] - (start + 4);
        const auto words = static_cast<ULONG>(delta / 2);
        ULONG branch = 0;
        if ((opcode & 0xf500) == 0xb100 && opcode <= 0xffff && delta >= 0 && delta < 128) {
            branch = (opcode & ~0x02f8u) | ((words & 0x20) << 4) | ((words & 0x1f) << 3);
        } else if ((opcode & 0xffffff00) >= 0xd000 && (opcode & 0xffffff00) < 0xde00) {
            branch = (opcode & 0xff00) | (words & 0xff);
        } else if ((opcode & 0xf800d000) == 0xf0008000 && ((opcode >> 22) & 15) < 14) {
            branch = 0xd000 | (((opcode >> 22) & 15) << 8) | (words & 0xff);
        } else if ((opcode & 0xfffff800) == 0xe000 || (opcode & 0xf800d000) == 0xf0009000) {
            branch = 0xe000 | (words & 0x7ff);
        }
        if (!branch || (thumbItSlots[index] && end - start != sizeof(UINT16))) {
            error = ERROR_INVALID_BLOCK;
            goto fail;
        }
        write_thumb_opcode(start, branch);
        while (start < end) write_thumb_opcode(start, 0xbf00);
#else
        const auto length = end - start;
        const bool expandedLoop = length >= 9 && end[-9] >= 0xe0 && end[-9] <= 0xe3 &&
            end[-8] == 2 && end[-7] == 0xeb && end[-6] == 5 && end[-5] == 0xe9;
        const bool relative32 = (length == 5 && (start[0] == 0xe8 || start[0] == 0xe9)) ||
            (length == 6 && start[0] == 0x0f && (start[1] & 0xf0) == 0x80) || expandedLoop;
        if (!relative32) {
            error = ERROR_INVALID_BLOCK;
            goto fail;
        }
        detour_write_imm32(end - sizeof(UINT32), reinterpret_cast<ULONG_PTR>(relocated[targetIndex]) -
                            reinterpret_cast<ULONG_PTR>(end));
#endif
    }
#endif

    pTrampoline->cbCode = (BYTE)(pbTrampoline - pTrampoline->rbCode);
    pTrampoline->cbRestore = (BYTE)cbTarget;
    CopyMemory(pTrampoline->rbRestore, pbTarget, cbTarget);

#if !defined(DETOURS_IA64) && !defined(DETOURS_X86) && !defined(DETOURS_X64)
    if (cbTarget > sizeof(pTrampoline->rbCode) - cbJump) {
        // Too many instructions.
        error = ERROR_INVALID_HANDLE;
        DETOUR_BREAK();
        goto fail;
    }
#endif // !DETOURS_IA64

    pTrampoline->pbRemain = pbTarget + cbTarget;
    pTrampoline->pbDetour = static_cast<PBYTE>(detour_branch_pointer(pDetour));
#ifdef DETOURS_LOONGARCH_OLDWORLD_TRAP
    if (loongTrapInstruction(detour_loongarch_read(pTrampoline->rbRestore), trapMode)) {
        bool recorded = false;
        for (auto &record : loongTrapSites) {
            if (!record.load(std::memory_order_relaxed)) {
                const auto tag = trapMode == LoongTrapMode::Lbt ? loongLbtTag : trapMode == LoongTrapMode::Tp ? loongTpTag : 0;
                record.store(reinterpret_cast<uintptr_t>(pTrampoline) | tag, std::memory_order_release);
                recorded = true;
                break;
            }
        }
        if (!recorded) { error = ERROR_NOT_ENOUGH_MEMORY; goto fail; }
    }
#endif

#ifdef DETOURS_IA64
    pTrampoline->ppldDetour = ppldDetour;
    pTrampoline->ppldTarget = ppldTarget;
    pTrampoline->pldTrampoline.EntryPoint = (UINT64)&pTrampoline->bMovlTargetGp;
    pTrampoline->pldTrampoline.GlobalPointer = (UINT64)pDetourGlobals;

    ((DETOUR_IA64_BUNDLE *)pTrampoline->rbCode)->SetStop();

    pTrampoline->bMovlTargetGp.SetMovlGp((UINT64)pTargetGlobals);
    pTrampoline->bBrlRemainEip.SetBrl((UINT64)pTrampoline->pbRemain);

    // Alloc frame:      alloc r41=ar.pfs,11,0,8,0; mov r40=rp
    pTrampoline->bAllocFrame.wide[0] = 0x00000580164d480c;
    pTrampoline->bAllocFrame.wide[1] = 0x00c4000500000200;
    // save r36, r37, r38.
    pTrampoline->bSave37to39.wide[0] = 0x031021004e019001;
    pTrampoline->bSave37to39.wide[1] = 0x8401280600420098;
    // save r34,r35,r36: adds r47=0,r36; adds r46=0,r35; adds r45=0,r34
    pTrampoline->bSave34to36.wide[0] = 0x02e0210048017800;
    pTrampoline->bSave34to36.wide[1] = 0x84011005a042008c;
    // save gp,r32,r33"  adds r44=0,r33; adds r43=0,r32; adds r42=0,gp ;;
    pTrampoline->bSaveGPto33.wide[0] = 0x02b0210042016001;
    pTrampoline->bSaveGPto33.wide[1] = 0x8400080540420080;
    // set detour GP.
    pTrampoline->bMovlDetourGp.SetMovlGp((UINT64)pDetourGlobals);
    // call detour:      brl.call.sptk.few rp=detour ;;
    pTrampoline->bCallDetour.wide[0] = 0x0000000100000005;
    pTrampoline->bCallDetour.wide[1] = 0xd000001000000000;
    pTrampoline->bCallDetour.SetBrlTarget((UINT64)pDetour);
    // pop frame & gp:   adds gp=0,r42; mov rp=r40,+0;; mov.i ar.pfs=r41
    pTrampoline->bPopFrameGp.wide[0] = 0x4000210054000802;
    pTrampoline->bPopFrameGp.wide[1] = 0x00aa029000038005;
    // return to caller: br.ret.sptk.many rp ;;
    pTrampoline->bReturn.wide[0] = 0x0000000100000019;
    pTrampoline->bReturn.wide[1] = 0x0084000880000200;

    DETOUR_TRACE(("detours: &bMovlTargetGp=%p\n", &pTrampoline->bMovlTargetGp));
    DETOUR_TRACE(("detours: &bMovlDetourGp=%p\n", &pTrampoline->bMovlDetourGp));
#endif // DETOURS_IA64

    pbTrampoline = pTrampoline->rbCode + pTrampoline->cbCode;
#ifdef DETOURS_X64
    pbTrampoline = detour_gen_jmp_indirect_(pbTrampoline, &pTrampoline->pbRemain);
    pbTrampoline = detour_gen_brk_(pbTrampoline, pbPool);
#endif // DETOURS_X64

#ifdef DETOURS_X86
    pbTrampoline = detour_gen_jmp_immediate_(pbTrampoline, pTrampoline->pbRemain);
    pbTrampoline = detour_gen_brk_(pbTrampoline, pbPool);
#endif // DETOURS_X86

#ifdef DETOURS_ARM
    pbTrampoline = detour_gen_jmp_immediate_(pbTrampoline, &pbPool,
                                           DETOURS_PBYTE_TO_PFUNC(pTrampoline->pbRemain));
    pbTrampoline = detour_gen_brk_(pbTrampoline, pbPool);
#endif // DETOURS_ARM

#ifdef DETOURS_ARM64
    if (arm64Notify) {
        auto entry = pTrampoline->rbNotifyIn;
        constexpr ULONG frameBytes = 16 + DETOURS_NOTIFY_ARM64_RED_ZONE;
        write_opcode(entry, 0xf8000ff1 | (((0u - frameBytes) & 0x1ff) << 12));
        detour_gen_jmp_indirect_(entry, reinterpret_cast<ULONG64*>(&pTrampoline->pbDetour));
        auto resume = pTrampoline->rbNotifyResume;
        write_opcode(resume, 0xf84007f0 | ((frameBytes + 16) << 12));
        detour_arm64_branch(resume, pTrampoline->rbCode);
    }
#ifdef _DARWIN
    else if (pTrampoline->cbRestore < SIZE_OF_JMP) {
        detour_gen_jmp_indirect_(pTrampoline->rbNotifyIn, reinterpret_cast<ULONG64*>(&pTrampoline->pbDetour));
    }
#endif
    pbTrampoline = detour_arm64_branch(pbTrampoline, pTrampoline->pbRemain);
    pbTrampoline = detour_gen_brk_(pbTrampoline, pbPool);
#endif // DETOURS_ARM64

#ifdef DETOURS_MIPS64
    {
#ifdef DETOURS_MIPS64_R6
        ULONG transfer[7];
        const auto destination = reinterpret_cast<ULONG_PTR>(pbTrampoline);
        if (!detour_mips64r6_copy_compact26(0xc8000000, destination, destination,
                                            reinterpret_cast<ULONG_PTR>(pTrampoline->pbRemain), transfer)) {
            error = ERROR_INVALID_BLOCK;
            goto fail;
        }
        detour_mips64_emit(pbTrampoline, transfer[0]);
#else
#ifdef DETOURS_MIPS_COMPRESSED_ENTRY
        if (compressed) {
            if (!compressedEntry.nativeBytes) {
                detour_mips64_load_t9(pbTrampoline, pbTarget + compressedEntry.resumeOffset + 1);
                detour_mips64_emit(pbTrampoline, 0x03200009);
                detour_mips64_emit(pbTrampoline, 0x67390000 | static_cast<uint16_t>(-compressedEntry.resumeOffset));
            }
        } else
#endif
        {
            ULONG transfer;
            if (!detour_mips64_encode_transfer(reinterpret_cast<ULONG_PTR>(pbTrampoline) + sizeof(ULONG),
                                               reinterpret_cast<ULONG_PTR>(pTrampoline->pbRemain), transfer)) {
                error = ERROR_INVALID_BLOCK;
                goto fail;
            }
            detour_mips64_emit(pbTrampoline, transfer);
            detour_mips64_emit(pbTrampoline, 0);
        }
#endif
    }
    pbTrampoline = pTrampoline->rbCodeIn;
#ifdef DETOURS_MIPS_COMPRESSED_ENTRY
    if (compressed && compressedEntry.bytes == DETOUR_COMPRESSED_NEAR_PATCH_BYTES) {
        if (!detour_compressed_near_patch(reinterpret_cast<ULONG_PTR>(pbTarget), reinterpret_cast<ULONG_PTR>(pTrampoline->rbCompressedRelay),
                                          compressedEntry.micro, pTrampoline->compressedNearPatch)) {
            error = ERROR_INVALID_BLOCK;
            goto fail;
        }
        detour_compressed_patch_entry(pTrampoline->rbCompressedRelay, pbTrampoline,
                                      compressedEntry.micro ? DETOUR_MICROMIPS_SHORT_PATCH_BYTES : DETOUR_MIPS16_PATCH_BYTES, compressedEntry.micro);
    }
    if (compressed) detour_mips64_emit(pbTrampoline, 0x03201025);
#endif
    detour_mips64_load_t9(pbTrampoline, pTrampoline->pbDetour);
    detour_mips64_emit(pbTrampoline, 0x03200009);
    detour_mips64_emit(pbTrampoline, 0);
#elif defined(DETOURS_LOONGARCH64)
    if ((!detour_loongarch_fits(detour_loongarch_delta(pbTarget, pTrampoline->pbDetour), 26) &&
         !detour_loongarch_fits(detour_loongarch_delta(pbTarget, pTrampoline->rbCodeIn), 26)) ||
        !detour_loongarch_fits(detour_loongarch_delta(pbTrampoline, pTrampoline->pbRemain), 26)) {
        error = ERROR_INVALID_BLOCK;
        goto fail;
    }
    detour_loongarch_jump(pbTrampoline, pTrampoline->pbRemain);
    if (!detour_loongarch_fits(detour_loongarch_delta(pbTarget, pTrampoline->pbDetour), 26)) {
        pbTrampoline = pTrampoline->rbCodeIn;
        if (detour_loongarch_fits(detour_loongarch_delta(pbTrampoline, pTrampoline->pbDetour), 26)) {
            detour_loongarch_jump(pbTrampoline, pTrampoline->pbDetour);
        } else if (!detour_loongarch_pc_jump(pbTrampoline, pTrampoline->pbDetour, 12)) {
            detour_loongarch_load(pbTrampoline, 12, reinterpret_cast<ULONG_PTR>(pTrampoline->pbDetour));
            detour_loongarch_emit(pbTrampoline, 0x4c000180);
        }
    }
#endif

    (void)pbTrampoline;

    if (detour_conflicts_with_live_code(pbTarget, cbTarget) ||
        detour_conflicts_with_pending(ppPointer, pbTarget, cbTarget)) {
        error = ERROR_INVALID_OPERATION;
        goto fail;
    }

    DWORD dwOld = 0;
#ifndef _DARWIN
    if (!VirtualProtect(pbTarget, cbTarget, PAGE_EXECUTE_READWRITE, &dwOld)) {
        error = GetLastError();
        DETOUR_BREAK();
        goto fail;
    }
#endif

    DETOUR_TRACE(("detours: prepared target=%p bytes=%lu\n", pbTarget, (unsigned long)cbTarget));
    DETOUR_TRACE(("detours: pbTramp =%p: "
                  "%02x %02x %02x %02x "
                  "%02x %02x %02x %02x "
                  "%02x %02x %02x %02x\n",
                  pTrampoline,
                  pTrampoline->rbCode[0], pTrampoline->rbCode[1],
                  pTrampoline->rbCode[2], pTrampoline->rbCode[3],
                  pTrampoline->rbCode[4], pTrampoline->rbCode[5],
                  pTrampoline->rbCode[6], pTrampoline->rbCode[7],
                  pTrampoline->rbCode[8], pTrampoline->rbCode[9],
                  pTrampoline->rbCode[10], pTrampoline->rbCode[11]));

    o->fIsRemove = FALSE;
#ifdef DETOURS_ARM64_PTRAUTH
    o->originalPointer = static_cast<PBYTE>(*ppPointer);
#endif
#ifdef DETOURS_ARM64
    o->arm64Notify = arm64Notify;
#endif
    o->ppbPointer = (PBYTE*)ppPointer;
    o->pTrampoline = pTrampoline;
    o->pbTarget = pbTarget;
    o->dwPerm = dwOld;
    o->pNext = s_pPendingOperations;
    s_pPendingOperations = o;

    return NO_ERROR;
}

LONG WINAPI DetourAttachEx(PVOID *ppPointer, PVOID pDetour,
                           PDETOUR_TRAMPOLINE *ppRealTrampoline,
                           PVOID *ppRealTarget, PVOID *ppRealDetour)
{
    return detour_attach_ex(ppPointer, pDetour, ppRealTrampoline, ppRealTarget, ppRealDetour, false);
}

#ifdef DETOURS_LOONGARCH_OLDWORLD_TRAP
static LONG loongCheckDispatcher(void (*dispatcher)(int, siginfo_t *, void *), bool lbt, PBYTE unregistered, LoongTrapMode &mode)
{
#ifdef HWCAP_LOONGARCH_LBT_X86
    const bool missingLbt = lbt && !(getauxval(AT_HWCAP) & HWCAP_LOONGARCH_LBT_X86);
#else
    const bool missingLbt = lbt;
#endif
    if (missingLbt) return ERROR_INVALID_BLOCK;
    struct sigaction action{};
    sigset_t mask;
    if (!dispatcher || sigaction(SIGTRAP, nullptr, &action) || !(action.sa_flags & SA_SIGINFO) ||
        (action.sa_flags & SA_RESETHAND) || action.sa_sigaction != dispatcher ||
        pthread_sigmask(SIG_SETMASK, nullptr, &mask) || sigismember(&mask, SIGTRAP) != 0) {
        return ERROR_INVALID_OPERATION;
    }
    stack_t stack{};
    const bool altStack = (action.sa_flags & SA_ONSTACK) && !sigaltstack(nullptr, &stack) &&
        stack.ss_flags == 0 && stack.ss_sp && stack.ss_size >= static_cast<size_t>(MINSIGSTKSZ);
    mode = unregistered ? LoongTrapMode::Tp : lbt ? LoongTrapMode::Lbt :
        altStack ? LoongTrapMode::AltStack : LoongTrapMode::Regular;
    return NO_ERROR;
}

LONG WINAPI DetourCreateLoongTrapCopy(DETOUR_LOONG_COPY *copy, PVOID source, DETOUR_LOONG_COPY_KIND kind,
                                      void (*dispatcher)(int, siginfo_t *, void *), PVOID unregistered)
{
    if (!copy || copy->entry || copy->token || !source || (reinterpret_cast<uintptr_t>(source) & 3) ||
        (kind != DETOUR_LOONG_COPY_JIRL && kind != DETOUR_LOONG_COPY_TP && kind != DETOUR_LOONG_COPY_LBT) ||
        ((kind == DETOUR_LOONG_COPY_TP) != (unregistered != nullptr)) || unregistered == source ||
        (reinterpret_cast<uintptr_t>(unregistered) & 3)) return ERROR_INVALID_PARAMETER;
    LoongTrapMode mode;
    auto fallback = static_cast<PBYTE>(unregistered);
    if (const LONG error = loongCheckDispatcher(dispatcher, kind == DETOUR_LOONG_COPY_LBT, fallback, mode)) return error;
    if (!detour_readable_range(source, sizeof(ULONG))) return ERROR_INVALID_BLOCK;
    const auto src = static_cast<PBYTE>(source);
    const auto instruction = detour_loongarch_read(src);
    if (!loongTrapInstruction(instruction, mode)) return ERROR_INVALID_BLOCK;

    constexpr size_t count = ARRAYSIZE(loongCopySites);
    for (size_t index = 0; index < count; ++index) {
        auto &sequence = loongCopyEpoch[index];
        auto epoch = sequence.load(std::memory_order_acquire);
        if ((epoch & 3) || epoch > UINTPTR_MAX / count || !sequence.compare_exchange_strong(epoch, epoch + 1)) continue;
        const size_t bytes = detour_region_size();
        PVOID mapping;
        if (fallback) {
            PDETOUR_TRAMPOLINE lower, upper;
            detour_find_jmp_bounds(fallback, &lower, &upper);
            mapping = detour_alloc_trampoline_allocate_new(fallback, lower, upper, true, [fallback](uintptr_t base) {
                return detour_loongarch_fits(detour_loongarch_delta(reinterpret_cast<PBYTE>(base + loongTpPrefix - sizeof(ULONG)), fallback), 26);
            }, PAGE_READWRITE);
        } else mapping = VirtualAlloc(nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!mapping) { sequence.store(epoch); return GetLastError(); }
        const auto site = static_cast<PDETOUR_TRAMPOLINE>(mapping);
        const auto size = loongEmitTrap(site->rbCode, src, mode, fallback);
        memcpy(site->rbRestore, &instruction, sizeof(instruction));
        site->pbRemain = src + sizeof(ULONG);
        DWORD previous;
        if (!VirtualProtect(mapping, bytes, PAGE_EXECUTE_READ, &previous) || !FlushInstructionCache(GetCurrentProcess(), mapping, size)) {
            const LONG error = GetLastError();
            VirtualFree(mapping, bytes, MEM_RELEASE);
            sequence.store(epoch);
            return error;
        }
        const auto tag = mode == LoongTrapMode::Lbt ? loongLbtTag : mode == LoongTrapMode::Tp ? loongTpTag : 0;
        loongCopySites[index].store(reinterpret_cast<uintptr_t>(mapping) | tag, std::memory_order_release);
        sequence.store(epoch + 2, std::memory_order_release);
        copy->entry = mapping;
        copy->token = epoch / 4 * count + index + 1;
        return NO_ERROR;
    }
    return ERROR_NOT_ENOUGH_MEMORY;
}

LONG WINAPI DetourReleaseLoongTrapCopy(DETOUR_LOONG_COPY *copy)
{
    if (!copy || !copy->entry || !copy->token) return ERROR_INVALID_HANDLE;
    constexpr size_t count = ARRAYSIZE(loongCopySites);
    const auto generation = (copy->token - 1) / count;
    if (generation > UINTPTR_MAX / count / 4) return ERROR_INVALID_HANDLE;
    const auto index = (copy->token - 1) % count;
    const auto live = generation * 4 + 2;
    auto expected = live;
    if (!loongCopyEpoch[index].compare_exchange_strong(expected, live + 1)) return ERROR_INVALID_HANDLE;
    const auto tagged = loongCopySites[index].load(std::memory_order_acquire);
    if ((tagged & ~loongTagMask) != reinterpret_cast<uintptr_t>(copy->entry)) {
        loongCopyEpoch[index].store(live);
        return ERROR_INVALID_HANDLE;
    }
    loongCopySites[index].store(0, std::memory_order_release);
    if (!VirtualFree(copy->entry, detour_region_size(), MEM_RELEASE)) {
        const LONG error = GetLastError();
        loongCopySites[index].store(tagged, std::memory_order_release);
        loongCopyEpoch[index].store(live);
        return error;
    }
    *copy = {};
    loongCopyEpoch[index].store(live + 2, std::memory_order_release);
    return NO_ERROR;
}

static LONG loongAttachWithDispatcher(PVOID *pointer, PVOID detour, void (*dispatcher)(int, siginfo_t *, void *), bool lbt,
                                      PBYTE unregistered = nullptr)
{
    if (!DetourOwnsTransaction()) return ERROR_INVALID_OPERATION;
    if (s_nPendingError != NO_ERROR) return s_nPendingError;
    LoongTrapMode mode;
    const LONG error = loongCheckDispatcher(dispatcher, lbt, unregistered, mode);
    if (error) {
        s_ppPendingError = pointer;
        return s_nPendingError = error;
    }
    return detour_attach_ex(pointer, detour, nullptr, nullptr, nullptr, false, mode, unregistered);
}

LONG WINAPI DetourAttachLoongTpTrap(PVOID *pointer, PVOID detour, void (*dispatcher)(int, siginfo_t *, void *), PVOID unregistered)
{
    if (!DetourOwnsTransaction()) return ERROR_INVALID_OPERATION;
    if (s_nPendingError) return s_nPendingError;
    if (!unregistered || (reinterpret_cast<uintptr_t>(unregistered) & 3)) {
        s_ppPendingError = pointer;
        return s_nPendingError = ERROR_INVALID_PARAMETER;
    }
    return loongAttachWithDispatcher(pointer, detour, dispatcher, false, static_cast<PBYTE>(unregistered));
}

LONG WINAPI DetourAttachLoongTrap(PVOID *pointer, PVOID detour, void (*dispatcher)(int, siginfo_t *, void *))
{
    return loongAttachWithDispatcher(pointer, detour, dispatcher, false);
}

LONG WINAPI DetourAttachLoongLbtTrap(PVOID *pointer, PVOID detour, void (*dispatcher)(int, siginfo_t *, void *))
{
    return loongAttachWithDispatcher(pointer, detour, dispatcher, true);
}
#endif
#ifdef DETOURS_ARM64
LONG DetourAttachArm64Notify(PVOID *pointer, PVOID detour, PDETOUR_TRAMPOLINE *trampoline, PVOID *resume)
{
    const LONG error = detour_attach_ex(pointer, detour, trampoline, nullptr, nullptr, true);
    *resume = error == NO_ERROR && *trampoline ? detour_branch_pointer((*trampoline)->rbNotifyResume) : nullptr;
    return error;
}
#endif

LONG WINAPI DetourDetach(_Inout_ PVOID *ppPointer,
                         _In_ PVOID pDetour)
{
    LONG error = NO_ERROR;

    if (!DetourOwnsTransaction()) {
        return ERROR_INVALID_OPERATION;
    }

    // If any of the pending operations failed, then we don't need to do this.
    if (s_nPendingError != NO_ERROR) {
        return s_nPendingError;
    }

    if (pDetour == NULL) {
        return ERROR_INVALID_PARAMETER;
    }
    if (ppPointer == NULL) {
        return ERROR_INVALID_HANDLE;
    }
    if (*ppPointer == NULL) {
        error = ERROR_INVALID_HANDLE;
        s_nPendingError = error;
        s_ppPendingError = ppPointer;
        DETOUR_BREAK();
        return error;
    }

    DetourOperation *o = new (std::nothrow) DetourOperation;
    if (o == NULL) {
        error = ERROR_NOT_ENOUGH_MEMORY;
      fail:
        s_nPendingError = error;
        DETOUR_BREAK();
      stop:
        if (o != NULL) {
            delete o;
            o = NULL;
        }
        s_ppPendingError = ppPointer;
        return error;
    }


    const auto installed = *detour_find_attachment(ppPointer);
    if (!installed || installed->publishedPointer != *ppPointer) {
        error = ERROR_INVALID_BLOCK;
        if (s_fIgnoreTooSmall) goto stop;
        goto fail;
    }
    auto pTrampoline = installed->pTrampoline;
#ifdef DETOURS_ARM64
    if (!detour_arm64_instruction_aligned(pDetour)) {
        error = ERROR_INVALID_BLOCK;
        goto fail;
    }
#endif
#ifdef DETOURS_ARM
    pDetour = detour_arm_code_pointer(static_cast<PBYTE>(pDetour), nullptr, true);
#else
    pDetour = DetourCodeFromPointer(pDetour, NULL);
#endif

    const ULONG cbTarget = pTrampoline->cbRestore;
    PBYTE pbTarget = installed->pbTarget;
    if (cbTarget == 0 || cbTarget > sizeof(pTrampoline->rbCode)) {
        error = ERROR_INVALID_BLOCK;
        if (s_fIgnoreTooSmall) {
            goto stop;
        }
        else {
            DETOUR_BREAK();
            goto fail;
        }
    }

    if (pTrampoline->pbDetour != detour_branch_pointer(pDetour)) {
        error = ERROR_INVALID_BLOCK;
        if (s_fIgnoreTooSmall) {
            goto stop;
        }
        else {
            DETOUR_BREAK();
            goto fail;
        }
    }
    if (detour_conflicts_with_pending(ppPointer, pbTarget, cbTarget)) {
        error = ERROR_INVALID_OPERATION;
        goto fail;
    }
    DWORD dwOld = 0;
#ifndef _DARWIN
    if (!VirtualProtect(pbTarget, cbTarget,
                        PAGE_EXECUTE_READWRITE, &dwOld)) {
        error = GetLastError();
        DETOUR_BREAK();
        goto fail;
    }
#endif

    o->fIsRemove = TRUE;
#ifdef DETOURS_ARM64_PTRAUTH
    o->originalPointer = installed->originalPointer;
#endif
    o->ppbPointer = (PBYTE*)ppPointer;
    o->pTrampoline = pTrampoline;
    o->pbTarget = pbTarget;
    o->dwPerm = dwOld;
    o->pNext = s_pPendingOperations;
    s_pPendingOperations = o;

    return NO_ERROR;
}

//////////////////////////////////////////////////////////////////////////////
//
// Helpers for manipulating page protection.
//

// For reference:
//   PAGE_NOACCESS          0x01
//   PAGE_READONLY          0x02
//   PAGE_READWRITE         0x04
//   PAGE_WRITECOPY         0x08
//   PAGE_EXECUTE           0x10
//   PAGE_EXECUTE_READ      0x20
//   PAGE_EXECUTE_READWRITE 0x40
//   PAGE_EXECUTE_WRITECOPY 0x80
//   PAGE_GUARD             ...
//   PAGE_NOCACHE           ...
//   PAGE_WRITECOMBINE      ...

#define DETOUR_PAGE_EXECUTE_ALL    (PAGE_EXECUTE |              \
                                    PAGE_EXECUTE_READ |         \
                                    PAGE_EXECUTE_READWRITE |    \
                                    PAGE_EXECUTE_WRITECOPY)

#define DETOUR_PAGE_NO_EXECUTE_ALL (PAGE_NOACCESS |             \
                                    PAGE_READONLY |             \
                                    PAGE_READWRITE |            \
                                    PAGE_WRITECOPY)

#define DETOUR_PAGE_ATTRIBUTES     (~(DETOUR_PAGE_EXECUTE_ALL | DETOUR_PAGE_NO_EXECUTE_ALL))

C_ASSERT((DETOUR_PAGE_NO_EXECUTE_ALL << 4) == DETOUR_PAGE_EXECUTE_ALL);

static DWORD DetourPageProtectAdjustExecute(_In_  DWORD dwOldProtect,
                                            _In_  DWORD dwNewProtect)
//  Copy EXECUTE from dwOldProtect to dwNewProtect.
{
    bool const fOldExecute = ((dwOldProtect & DETOUR_PAGE_EXECUTE_ALL) != 0);
    bool const fNewExecute = ((dwNewProtect & DETOUR_PAGE_EXECUTE_ALL) != 0);

    if (fOldExecute && !fNewExecute) {
        dwNewProtect = ((dwNewProtect & DETOUR_PAGE_NO_EXECUTE_ALL) << 4)
            | (dwNewProtect & DETOUR_PAGE_ATTRIBUTES);
    }
    else if (!fOldExecute && fNewExecute) {
        dwNewProtect = ((dwNewProtect & DETOUR_PAGE_EXECUTE_ALL) >> 4)
            | (dwNewProtect & DETOUR_PAGE_ATTRIBUTES);
    }
    return dwNewProtect;
}

_Success_(return != FALSE)
BOOL WINAPI DetourVirtualProtectSameExecuteEx(_In_  HANDLE hProcess,
                                              _In_  PVOID pAddress,
                                              _In_  SIZE_T nSize,
                                              _In_  DWORD dwNewProtect,
                                              _Out_ PDWORD pdwOldProtect)
// Some systems do not allow executability of a page to change. This function applies
// dwNewProtect to [pAddress, nSize), but preserving the previous executability.
// This function is meant to be a drop-in replacement for some uses of VirtualProtectEx.
// When "restoring" page protection, there is no need to use this function.
{
    MEMORY_BASIC_INFORMATION mbi;

    // Query to get existing execute access.

    ZeroMemory(&mbi, sizeof(mbi));

    pAddress = detour_code_pointer(pAddress);
    if (VirtualQueryEx(hProcess, pAddress, &mbi, sizeof(mbi)) == 0) {
        return FALSE;
    }
    return VirtualProtectEx(hProcess, pAddress, nSize,
                            DetourPageProtectAdjustExecute(mbi.Protect, dwNewProtect),
                            pdwOldProtect);
}

_Success_(return != FALSE)
BOOL WINAPI DetourVirtualProtectSameExecute(_In_  PVOID pAddress,
                                            _In_  SIZE_T nSize,
                                            _In_  DWORD dwNewProtect,
                                            _Out_ PDWORD pdwOldProtect)
{
    return DetourVirtualProtectSameExecuteEx(GetCurrentProcess(),
                                             pAddress, nSize, dwNewProtect, pdwOldProtect);
}

BOOL WINAPI DetourAreSameGuid(_In_ REFGUID left, _In_ REFGUID right)
{
    return
        left.Data1 == right.Data1 &&
        left.Data2 == right.Data2 &&
        left.Data3 == right.Data3 &&
        left.Data4[0] == right.Data4[0] &&
        left.Data4[1] == right.Data4[1] &&
        left.Data4[2] == right.Data4[2] &&
        left.Data4[3] == right.Data4[3] &&
        left.Data4[4] == right.Data4[4] &&
        left.Data4[5] == right.Data4[5] &&
        left.Data4[6] == right.Data4[6] &&
        left.Data4[7] == right.Data4[7];
}

//  End of File
