#include "detours.h"
#include <atomic>
#include <cstddef>
#include <pthread.h>

struct LoongThreadRecord {
    std::atomic<uintptr_t> tid;
    uintptr_t tp;
};
static_assert(sizeof(LoongThreadRecord) == 16 && offsetof(LoongThreadRecord, tp) == 8, "TP lookup layout");
extern "C" {
__attribute__((used, visibility("hidden"))) LoongThreadRecord detourLoongThreads[64]{};
}
static pthread_mutex_t recordLock = PTHREAD_MUTEX_INITIALIZER;
static pthread_key_t recordKey;
static pthread_once_t initOnce = PTHREAD_ONCE_INIT;
static int initError;

static void releaseThread(void *value)
{
    auto record = static_cast<LoongThreadRecord *>(value);
    pthread_mutex_lock(&recordLock);
    if (record->tp == reinterpret_cast<uintptr_t>(__builtin_thread_pointer())) {
        record->tid.store(0, std::memory_order_release);
        record->tp = 0;
    }
    pthread_mutex_unlock(&recordLock);
}

static void lockFork() { pthread_mutex_lock(&recordLock); }
static void unlockFork() { pthread_mutex_unlock(&recordLock); }
static void clearFork()
{
    for (auto &record : detourLoongThreads) {
        record.tid.store(0, std::memory_order_relaxed);
        record.tp = 0;
    }
    unlockFork();
}

static void initializeRecords()
{
    initError = pthread_key_create(&recordKey, releaseThread);
    if (!initError) {
        initError = pthread_atfork(lockFork, unlockFork, clearFork);
        if (initError) pthread_key_delete(recordKey);
    }
}

LONG WINAPI DetourSetLoongTpThread(BOOL enabled)
{
    if (pthread_once(&initOnce, initializeRecords) || initError) return ERROR_INVALID_OPERATION;
    auto current = static_cast<LoongThreadRecord *>(pthread_getspecific(recordKey));
    if (!enabled) {
        if (!current) return NO_ERROR;
        if (pthread_setspecific(recordKey, nullptr)) return ERROR_INVALID_OPERATION;
        releaseThread(current);
        return NO_ERROR;
    }
    const long tid = syscall(SYS_gettid);
    if (tid <= 0) return ERROR_INVALID_OPERATION;
    const auto tp = reinterpret_cast<uintptr_t>(__builtin_thread_pointer());
    pthread_mutex_lock(&recordLock);
    LONG result = ERROR_NOT_ENOUGH_MEMORY;
    if (current && current->tid.load(std::memory_order_relaxed) == static_cast<uintptr_t>(tid)) {
        result = current->tp == tp ? NO_ERROR : ERROR_INVALID_OPERATION;
    } else {
        for (auto &record : detourLoongThreads) {
            if (record.tid.load(std::memory_order_relaxed)) continue;
            if (pthread_setspecific(recordKey, &record)) { result = ERROR_INVALID_OPERATION; break; }
            record.tp = tp;
            record.tid.store(tid, std::memory_order_release);
            result = NO_ERROR;
            break;
        }
    }
    pthread_mutex_unlock(&recordLock);
    return result;
}

#define DETOUR_TP_STRING_INNER(value) #value
#define DETOUR_TP_STRING(value) DETOUR_TP_STRING_INNER(value)
asm(".pushsection .text\n.p2align 2\n.hidden detourLoongTpLookup\n.globl detourLoongTpLookup\n"
    "detourLoongTpLookup: st.d $tp,$sp,0\nst.d $a0,$sp,8\nst.d $a7,$sp,16\nst.d $t1,$sp,24\n"
    "addi.d $a7,$zero," DETOUR_TP_STRING(SYS_gettid) "\nsyscall 0\n"
    "bge $zero,$a0,3f\nla.local $t0,detourLoongThreads\naddi.d $t1,$zero,64\n"
    "1: ld.d $a7,$t0,0\nbeq $a7,$a0,2f\naddi.d $t0,$t0,16\naddi.d $t1,$t1,-1\nbnez $t1,1b\nb 3f\n"
    "2: dbar 0\nld.d $tp,$t0,8\naddi.d $ra,$ra,12\n"
    "3: ld.d $a0,$sp,8\nld.d $a7,$sp,16\nld.d $t1,$sp,24\nld.d $t0,$sp,40\njirl $zero,$ra,0\n.popsection\n");
