#include <stdlib.h>
#include <memory.h>
#define DETOURS_INTERNAL
#include "detours.h"
#include "pointer_auth.h"


#if defined(_DARWIN)
#include <mach/vm_statistics.h>
#if defined(DETOURS_X64) || defined(DETOURS_ARM64)
#include <dlfcn.h>
#endif

static BOOL PatchMachError(kern_return_t error)
{
    SetLastError(ERROR_MACH_FAIL_BASE + error);
    return FALSE;
}

static BOOL _CodePatchPage(void *address, const void *buffer, size_t count, size_t &written)
{
    const auto task = mach_task_self();
    const auto pageSize = static_cast<size_t>(getpagesize());
    const auto target = reinterpret_cast<uintptr_t>(address);
    const auto page = target & ~(pageSize - 1);
    mach_vm_address_t region = page;
    mach_vm_size_t regionSize = 0;
    vm_region_submap_info_data_64_t info{};
    natural_t depth = 0;
    kern_return_t result;
    do {
        mach_msg_type_number_t infoCount = VM_REGION_SUBMAP_INFO_COUNT_64;
        result = mach_vm_region_recurse(task, &region, &regionSize, &depth,
                                      reinterpret_cast<vm_region_recurse_info_t>(&info), &infoCount);
        if (result != KERN_SUCCESS) return PatchMachError(result);
        if (region > page || page - region >= regionSize) {
            return PatchMachError(KERN_INVALID_ADDRESS);
        }
        if (info.is_submap) {
            region = page;
            ++depth;
        }
    } while (info.is_submap);

    if (regionSize - (page - region) < pageSize || !(info.protection & VM_PROT_READ)) {
        return PatchMachError(KERN_PROTECTION_FAILURE);
    }

    if (info.max_protection != (VM_PROT_READ | VM_PROT_EXECUTE) &&
        info.share_mode != SM_PRIVATE && info.share_mode != SM_PRIVATE_ALIASED) {
        mach_vm_address_t scratch = 0;
        result = mach_vm_allocate(task, &scratch, pageSize, VM_FLAGS_ANYWHERE);
        if (result != KERN_SUCCESS) return PatchMachError(result);

        memcpy(reinterpret_cast<void *>(scratch), reinterpret_cast<const void *>(page), pageSize);
        memcpy(reinterpret_cast<void *>(scratch + target - page), buffer, count);
        result = mach_vm_protect(task, scratch, pageSize, FALSE, info.protection);
        if (result == KERN_SUCCESS) {
            result = mach_vm_protect(task, scratch, pageSize, TRUE, info.max_protection);
        }
        if (result == KERN_SUCCESS) {
            mach_vm_address_t destination = page;
            vm_prot_t currentProtection = 0;
            vm_prot_t maxProtection = 0;
            result = mach_vm_remap(task, &destination, pageSize, 0,
                                   VM_FLAGS_OVERWRITE | VM_FLAGS_FIXED, task, scratch, TRUE,
                                   &currentProtection, &maxProtection, VM_INHERIT_COPY);
            if (result == KERN_SUCCESS) {
                written += count;
                FlushInstructionCache(GetCurrentProcess(), address, count);
                if (currentProtection != info.protection || maxProtection != info.max_protection) {
                    result = KERN_PROTECTION_FAILURE;
                }
            }
        }
        const auto cleanup = mach_vm_deallocate(task, scratch, pageSize);
        if (result != KERN_SUCCESS) return PatchMachError(result);
        if (cleanup != KERN_SUCCESS) return PatchMachError(cleanup);
    } else {
        auto protect = &mach_vm_protect;
#if defined(DETOURS_X64) || defined(DETOURS_ARM64)
        const auto publicEntry = reinterpret_cast<uintptr_t>(detour_code_pointer(dlsym(RTLD_DEFAULT, "mach_vm_protect")));
        if (publicEntry / pageSize == page / pageSize) {
            protect = reinterpret_cast<decltype(protect)>(detour_callable_pointer(
                detour_code_pointer(dlsym(RTLD_DEFAULT, "_kernelrpc_mach_vm_protect"))));
            if (!protect || reinterpret_cast<uintptr_t>(detour_code_pointer(reinterpret_cast<void *>(protect))) / pageSize == page / pageSize) {
                SetLastError(ERROR_DYNAMIC_CODE_BLOCKED);
                return FALSE;
            }
        }
#endif
        result = protect(task, page, pageSize, FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
        if (result != KERN_SUCCESS) return PatchMachError(result);
        auto destination = static_cast<volatile unsigned char *>(address);
        auto source = static_cast<const unsigned char *>(buffer);
        for (size_t offset = 0; offset < count; ++offset) destination[offset] = source[offset];
        written += count;
        result = protect(task, page, pageSize, FALSE, info.protection);
        if (result == KERN_SUCCESS && !(info.max_protection & VM_PROT_WRITE)) {
            result = protect(task, page, pageSize, TRUE, info.max_protection);
        }
        FlushInstructionCache(GetCurrentProcess(), address, count);
        if (result != KERN_SUCCESS) return PatchMachError(result);
    }
    return TRUE;
}

#elif defined(_LINUX)

static BOOL _CodePatchPage(void *target, const void *buffer, size_t count, size_t &written) {
    DWORD flOld = 0;
    if (!DetourVirtualProtectSameExecute(target, count, PAGE_READWRITE, &flOld)) {
        return FALSE;
    }
    memcpy(target, buffer, count);
    written += count;
    FlushInstructionCache(GetCurrentProcess(), target, count);
    if (!VirtualProtect(target, count, flOld, &flOld)) {
        return FALSE;
    }
    return TRUE;
}

#elif defined(_WIN32)

#include <windows.h>

static BOOL _CodePatchPage(void *target, const void *buffer, size_t count, size_t &written) {
    DWORD flOld = 0;
    if (!VirtualProtect(target, count, PAGE_EXECUTE_READWRITE, &flOld)) {
        return FALSE;
    }
    memcpy(target, buffer, count);
    written += count;
    if (!VirtualProtect(target, count, flOld, &flOld)) {
        return FALSE;
    }
    return TRUE;
}

#endif


#if !defined(_WIN32)
extern "C" {

    static thread_local int g_lastError = 0;

    void SetLastError(int err) {
        g_lastError = err;
    }

    int GetLastError() {
        return g_lastError;
    }

}
#endif


extern "C" {

BOOL CodePatchEx(void *address, const void *buffer, size_t buffer_size, size_t *bytesWritten) {
    if (!bytesWritten) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *bytesWritten = 0;
    const auto start = reinterpret_cast<uintptr_t>(address);
    const auto sourceStart = reinterpret_cast<uintptr_t>(buffer);
    if (!address || !buffer || !buffer_size ||
        buffer_size > UINTPTR_MAX - start || buffer_size > UINTPTR_MAX - sourceStart ||
        (start < sourceStart + buffer_size && sourceStart < start + buffer_size)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    const auto pageSize = static_cast<size_t>(getpagesize());
    if (buffer_size > pageSize - start % pageSize) {
        for (size_t offset = 0; offset < buffer_size;) {
            const auto current = start + offset;
            MEMORY_BASIC_INFORMATION region{};
            if (!VirtualQuery(reinterpret_cast<void *>(current), &region, sizeof(region))) return FALSE;
            const auto regionOffset = current - reinterpret_cast<uintptr_t>(region.BaseAddress);
            if (region.State != MEM_COMMIT || regionOffset >= region.RegionSize) {
                SetLastError(ERROR_INVALID_PARAMETER);
                return FALSE;
            }
            const auto available = region.RegionSize - regionOffset;
            const auto remaining = buffer_size - offset;
            offset += available < remaining ? available : remaining;
        }
    }
    auto source = static_cast<const char *>(buffer);
    for (size_t offset = 0; offset < buffer_size;) {
        const auto current = start + offset;
        const auto pageRemaining = pageSize - current % pageSize;
        const auto remaining = buffer_size - offset;
        const auto chunk = pageRemaining < remaining ? pageRemaining : remaining;
        if (!_CodePatchPage(reinterpret_cast<void *>(current), source + offset, chunk, *bytesWritten)) {
            return FALSE;
        }
        offset += chunk;
    }
    return TRUE;
}

BOOL CodePatch(void *address, const void *buffer, size_t buffer_size) {
    size_t written;
    if (CodePatchEx(address, buffer, buffer_size, &written)) return TRUE;
    if (written) SetLastError(ERROR_DETOUR_PATCH_MODIFIED);
    return FALSE;
}

}
