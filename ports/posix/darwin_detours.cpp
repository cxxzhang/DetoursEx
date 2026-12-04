#define DETOURS_INTERNAL
#include "detours.h"
#undef DETOURS_INTERNAL

#include <stdlib.h>
#include <stdint.h>
#include <memory.h>

typedef unsigned char BYTE_,*PBYTE_;
typedef PBYTE_ ULONG_PTR_;
typedef uint64_t ULONG64_;
PBYTE_ detour_gen_jmp_immediate(PBYTE_ pbCode, PBYTE_ pbJmpVal);
PBYTE_ detour_gen_jmp_indirect(PBYTE_ pbCode, PBYTE_ *ppbJmpVal);
PBYTE_ detour_gen_brk(PBYTE_ pbCode, PBYTE_ pbLimit);
PBYTE_ detour_gen_jmp_immediate(PBYTE_ pbCode, PBYTE_ *ppPool, PBYTE_ pbJmpVal);
PBYTE_ detour_gen_jmp_indirect(BYTE_ *pbCode, ULONG64_ *pbJmpVal);

struct DetourMemoryOpWrapper {
    DetourMemoryOpWrapper *pNext;
    DetourMemoryOpWrapper *pPrev;
    void *pbCode;
    PVOID *targetPointer;
    char rbCode[0x100];
    char rbOriginal[0x100];
    int iCodeSize;
    struct Page {
        void *address;
        size_t offset;
        size_t size;
        DWORD protection;
        vm_prot_t maxProtection;
    } pages[2];
    size_t pageCount;
};

static DetourMemoryOpWrapper *s_detoursMemoryOp = nullptr;


static BOOL is_trampoline(ULONG_PTR_ addr);

inline static void push_op(DetourMemoryOpWrapper *o) {
    o->pPrev = s_detoursMemoryOp;
    if (s_detoursMemoryOp) {
        s_detoursMemoryOp->pNext = o;
    }
    o->pNext = nullptr;
    s_detoursMemoryOp = o;
}

#define MAX_PAGE_SIZE 0x1000
#define MAX_PATCH_SIZE 0x100

template<typename Pointer>
static Pointer DarwinTranslateAddress(Pointer address, const void *origin, const void *destination)
{
    return reinterpret_cast<Pointer>(reinterpret_cast<uintptr_t>(destination) +
        (reinterpret_cast<uintptr_t>(address) - reinterpret_cast<uintptr_t>(origin)));
}

// do 's|detour_gen_(.*?)\((.*?)\);|detour_gen_$1_($2);|' on detours.cpp
template<typename T1, typename T2>
PBYTE_ detour_gen_jmp_indirect_(T1 pbCode, T2 value) {
    DETOUR_TRACE(("detour_gen_jmp_indirect_(%p, %p)\n", pbCode, value));
#if !defined(_DARWIN)
	return detour_gen_jmp_indirect((T1)pbCode, (T2)value);
#endif
    if (is_trampoline((ULONG_PTR_)(pbCode))) return detour_gen_jmp_indirect((T1)pbCode, (T2)value);

    char _pbCodeBuf[2 * MAX_PAGE_SIZE + 0x100] = { 0 };
    char *pbCodeBuf = _pbCodeBuf + MAX_PAGE_SIZE - ((ULONG64_)(ULONG_PTR_)_pbCodeBuf & 0xfff) + ((ULONG64_)(ULONG_PTR_)pbCode & 0xfff);
    auto newvalue = value ? DarwinTranslateAddress(value, pbCode, pbCodeBuf) : nullptr;
    PBYTE_ ret = detour_gen_jmp_indirect((T1)pbCodeBuf, newvalue);
    
    DetourMemoryOpWrapper *o = new DetourMemoryOpWrapper;
    o->pbCode = pbCode;
    o->iCodeSize = (int)(ret - (PBYTE_)pbCodeBuf);
    memcpy(o->rbCode, pbCodeBuf, sizeof(o->rbCode));
    push_op(o);

    return DarwinTranslateAddress(ret, pbCodeBuf, pbCode);
}

template<typename T1, typename T2>
PBYTE_ detour_gen_jmp_immediate_(T1 pbCode, T2 value) {
    DETOUR_TRACE(("detour_gen_jmp_immediate_(%p, %p)\n", pbCode, value));
#if !defined(_DARWIN)
	return  detour_gen_jmp_immediate((T1)pbCode, (T2)value);
#endif
    if (is_trampoline((ULONG_PTR_)(pbCode))) return detour_gen_jmp_immediate((T1)pbCode, (T2)value);

    
    char _pbCodeBuf[2 * MAX_PAGE_SIZE + 0x100] = { 0 };
    char *pbCodeBuf = _pbCodeBuf + MAX_PAGE_SIZE - ((ULONG64_)(ULONG_PTR_)_pbCodeBuf & 0xfff) + ((ULONG64_)(ULONG_PTR_)pbCode & 0xfff);
    auto newvalue = value ? DarwinTranslateAddress(value, pbCode, pbCodeBuf) : nullptr;
    PBYTE_ ret = detour_gen_jmp_immediate((T1)pbCodeBuf, newvalue);
    
    DetourMemoryOpWrapper *o = new DetourMemoryOpWrapper;
    o->pbCode = pbCode;
    o->iCodeSize = (int)(ret - (PBYTE_)pbCodeBuf);
    memcpy(o->rbCode, pbCodeBuf, sizeof(o->rbCode));
    push_op(o);

    return DarwinTranslateAddress(ret, pbCodeBuf, pbCode);
}

template<typename T1, typename T2, typename T3>
PBYTE_ detour_gen_jmp_immediate_(T1 pbCode, T2 ppPool, T3 pbJmpVal) {
    DETOUR_TRACE(("detour_gen_jmp_immediate_(%p, %p, %p)\n", pbCode, ppPool, pbJmpVal));
#if !defined(_DARWIN)
	return  detour_gen_jmp_immediate((T1)pbCode, (T2)ppPool, (T3)pbJmpVal);
#endif
    if (is_trampoline((ULONG_PTR_)(pbCode))) return detour_gen_jmp_immediate((T1)pbCode, (T2)ppPool, (T3)pbJmpVal);

    
    if (ppPool) {
        DETOUR_TRACE(("detour_gen_jmp_immediate_: Warning, cannot handle ppPool cases!\n"));
        return detour_gen_jmp_immediate(pbCode, ppPool, pbJmpVal);
    }

    char _pbCodeBuf[2 * MAX_PAGE_SIZE + 0x100] = { 0 };
    char *pbCodeBuf = _pbCodeBuf + MAX_PAGE_SIZE - ((ULONG64_)(ULONG_PTR_)_pbCodeBuf & 0xfff) + ((ULONG64_)(ULONG_PTR_)pbCode & 0xfff);
    PBYTE_ ret = detour_gen_jmp_immediate((T1)pbCodeBuf, nullptr, pbJmpVal);
    
    DetourMemoryOpWrapper *o = new DetourMemoryOpWrapper;
    o->pbCode = pbCode;
    o->iCodeSize = (int)(ret - (PBYTE_)pbCodeBuf);
    memcpy(o->rbCode, pbCodeBuf, sizeof(o->rbCode));
    push_op(o);

    return DarwinTranslateAddress(ret, pbCodeBuf, pbCode);
}

template<typename T1, typename T2>
PBYTE_ detour_gen_brk_(T1 pbCode, T2 value) {
    DETOUR_TRACE(("detour_gen_brk_(%p, %p)\n", pbCode, value));
#if !defined(_DARWIN)
	return  detour_gen_brk((T1)pbCode, (T2)value);
#endif
    if (is_trampoline((ULONG_PTR_)(pbCode))) return detour_gen_brk((T1)pbCode, (T2)value);

    char _pbCodeBuf[2 * MAX_PAGE_SIZE + 0x100] = { 0 };
    char *pbCodeBuf = _pbCodeBuf + MAX_PAGE_SIZE - ((ULONG64_)(ULONG_PTR_)_pbCodeBuf & 0xfff) + ((ULONG64_)(ULONG_PTR_)pbCode & 0xfff);
    auto newvalue = value ? DarwinTranslateAddress(value, pbCode, pbCodeBuf) : nullptr;
    PBYTE_ ret = detour_gen_brk((T1)pbCodeBuf, newvalue);
    
    DetourMemoryOpWrapper *o = new DetourMemoryOpWrapper;
    o->pbCode = pbCode;
    o->iCodeSize = (int)(ret - (PBYTE_)pbCodeBuf);
    memcpy(o->rbCode, pbCodeBuf, sizeof(o->rbCode));
    push_op(o);
    return DarwinTranslateAddress(ret, pbCodeBuf, pbCode);
}


static void DiscardDarwinPatches()
{
    while (s_detoursMemoryOp) {
        auto previous = s_detoursMemoryOp->pPrev;
        delete s_detoursMemoryOp;
        s_detoursMemoryOp = previous;
    }
}

static bool SnapshotDarwinPatch(DetourMemoryOpWrapper &op, size_t pageSize)
{
    op.pageCount = 0;
    const auto start = reinterpret_cast<uintptr_t>(op.pbCode);
    if (op.iCodeSize < 0 || static_cast<size_t>(op.iCodeSize) > sizeof(op.rbOriginal) ||
        static_cast<size_t>(op.iCodeSize) > UINTPTR_MAX - start) return false;

    const auto size = static_cast<size_t>(op.iCodeSize);
    for (size_t offset = 0; offset < size;) {
        if (op.pageCount == ARRAYSIZE(op.pages)) return false;
        const auto current = start + offset;
        const auto pageRemaining = pageSize - current % pageSize;
        void *address = reinterpret_cast<void *>(current);
        MEMORY_BASIC_INFORMATION region{};
        vm_prot_t maxProtection = 0;
        if (!VirtualQuery(address, &region, sizeof(region), &maxProtection) || region.State != MEM_COMMIT) return false;

        int readable = 0, writable = 0, executable = 0;
        if (!WinProtToRWX(region.Protect, &readable, &writable, &executable) || !readable) return false;
        const auto regionOffset = current - reinterpret_cast<uintptr_t>(region.BaseAddress);
        const auto remaining = size - offset;
        const auto chunk = pageRemaining < remaining ? pageRemaining : remaining;
        if (regionOffset >= region.RegionSize || chunk > region.RegionSize - regionOffset) return false;
        op.pages[op.pageCount++] = {address, offset, chunk, region.Protect, maxProtection};
        memcpy(op.rbOriginal + offset, address, chunk);
        offset += chunk;
    }
    return true;
}

static bool RestoreDarwinPatch(DetourMemoryOpWrapper &op, size_t pageSize)
{
    bool restored = true;
    for (size_t index = op.pageCount; index > 0; --index) {
        const auto &page = op.pages[index - 1];
        MEMORY_BASIC_INFORMATION region{};
        if (!VirtualQuery(page.address, &region, sizeof(region)) || region.State != MEM_COMMIT) {
            restored = false;
            continue;
        }
        int readable = 0, writable = 0, executable = 0;
        if (!WinProtToRWX(region.Protect, &readable, &writable, &executable) || !readable) {
            restored = false;
        } else if (memcmp(page.address, op.rbOriginal + page.offset, page.size) != 0 &&
                   !CodePatch(page.address, op.rbOriginal + page.offset, page.size)) {
            restored = false;
        }

        vm_prot_t maxProtection = 0;
        if (!VirtualQuery(page.address, &region, sizeof(region), &maxProtection) || region.State != MEM_COMMIT) {
            restored = false;
            continue;
        }
        const auto current = reinterpret_cast<uintptr_t>(page.address);
        const auto base = current - current % pageSize;
        if (region.Protect != page.protection) {
            readable = writable = executable = 0;
            if (!WinProtToRWX(page.protection, &readable, &writable, &executable)) {
                restored = false;
                continue;
            }
            const auto protection = (readable ? VM_PROT_READ : 0) | (writable ? VM_PROT_WRITE : 0) |
                                    (executable ? VM_PROT_EXECUTE : 0);
            if (mach_vm_protect(mach_task_self(), base, pageSize, FALSE, protection) != KERN_SUCCESS) {
                restored = false;
            }
        }
        if (maxProtection != page.maxProtection &&
            mach_vm_protect(mach_task_self(), base, pageSize, TRUE, page.maxProtection) != KERN_SUCCESS) {
            restored = false;
        }
        if (!VirtualQuery(page.address, &region, sizeof(region), &maxProtection) ||
            region.State != MEM_COMMIT || region.Protect != page.protection ||
            maxProtection != page.maxProtection) {
            restored = false;
            continue;
        }
        const auto offset = current - reinterpret_cast<uintptr_t>(region.BaseAddress);
        if (offset >= region.RegionSize || page.size > region.RegionSize - offset ||
            memcmp(page.address, op.rbOriginal + page.offset, page.size) != 0) {
            restored = false;
        }
    }
    return restored;
}

static LONG ApplyDarwinPatches(bool &rollbackFailed, PVOID **failedPointer)
{
    auto first = s_detoursMemoryOp;
    while (first && first->pPrev) first = first->pPrev;
    const auto pageSize = static_cast<size_t>(getpagesize());

    for (auto op = first; op; op = op->pNext) {
        if (!SnapshotDarwinPatch(*op, pageSize)) {
            if (failedPointer) *failedPointer = op->targetPointer;
            DiscardDarwinPatches();
            return ERROR_INVALID_BLOCK;
        }
    }

    LONG result = NO_ERROR;
    for (auto op = first; op; op = op->pNext) {
        size_t written;
        if (op->iCodeSize == 0 || CodePatchEx(op->pbCode, op->rbCode, op->iCodeSize, &written)) continue;
        result = GetLastError();
        if (failedPointer) *failedPointer = op->targetPointer;
        for (auto undo = op; undo; undo = undo->pPrev) {
            if (!RestoreDarwinPatch(*undo, pageSize)) {
                rollbackFailed = true;
            }
        }
        break;
    }

    DiscardDarwinPatches();
    return result;
}

#include "detours.cpp"

static BOOL is_trampoline(ULONG_PTR_ addr) {
    for (PDETOUR_REGION pRegion = s_pRegions; pRegion != NULL; pRegion = pRegion->pNext) {
        ULONG_PTR_ addrRegion = (ULONG_PTR_)pRegion;
        if ( addrRegion <= addr  && addr < addrRegion + detour_region_size() ) {
            return TRUE;
        }
    }
    return FALSE;
}
