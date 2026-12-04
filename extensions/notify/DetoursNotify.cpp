#define DETOURS_INTERNAL
#include "detours.h"
#include "detours_notify.h"
#if defined(_LINUX) || defined(_DARWIN)
#include "pointer_auth.h"
#endif
#if defined(_LINUX) && defined(DETOURS_ARM)
#include <asm/hwcap.h>
#include <sys/auxv.h>
#endif
#if defined(DETOURS_LOONGARCH64) && __has_include(<asm/hwcap.h>)
#include <asm/hwcap.h>
#include <sys/auxv.h>
#endif
#if defined(DETOURS_MIPS64) && defined(__mips_hard_float)
#include <sys/auxv.h>
static constexpr unsigned long mipsHwcapMsa = 1UL << 1;
#endif
#ifdef DETOURS_ARM64
#include "asm/notify_arm64_layout.h"
#endif
#ifndef DETOURS_NOTIFY_USE_ASM
#ifdef DETOURS_MIPS64
#include "asm/notify_fun_mips64_bytes.h"
#elif defined(DETOURS_LOONGARCH64)
#include "asm/notify_fun_loongarch64_bytes.h"
#elif !defined(_WIN32) && defined(DETOURS_X64)
#include "asm/notify_fun_x64_bytes.h"
#elif !defined(_WIN32) && defined(DETOURS_ARM64)
#include "asm/notify_fun_arm64_bytes.h"
#else
#include "DetoursNotify.h"
#endif
#endif
#include <vector>
#include <mutex>
#include <algorithm>
#include <new>
#if defined(_LINUX) && (defined(DETOURS_X64) || defined(DETOURS_X86))
#include <asm/prctl.h>
#include <atomic>
#include <cerrno>
#endif
#if (defined(DETOURS_X64) || defined(DETOURS_X86)) && defined(_MSC_VER)
#include <immintrin.h>
#include <intrin.h>
#elif defined(DETOURS_X64) || defined(DETOURS_X86)
#include <cpuid.h>
#endif
#if defined(_LINUX) || defined(_DARWIN)
#include "transaction_internal.h"
#endif

class AutoMutexLock
{
public:
	AutoMutexLock(std::mutex& mutex) : m_mutex(mutex)
	{
		m_mutex.lock();
	}

	~AutoMutexLock()
	{
		m_mutex.unlock();
	}

private:
	std::mutex& m_mutex;
};

#define DETOURS_PFUNC_TO_PBYTE(p)  ((PBYTE)(((ULONG_PTR)(p)) & ~(ULONG_PTR)1))
#define DETOURS_PBYTE_TO_PFUNC(p)  ((PBYTE)(((ULONG_PTR)(p)) | (ULONG_PTR)1))

typedef struct _DETROUS_NOFITY_FUN_INFO
{
	BYTE pHookFun[2048];//代码里面asm部分生成的代码，因为要直接操作寄存器，所以用asm编写
	ULONG ulHookFunSize; //pHookFun里面的内容大小
	PVOID pPointer;//需要hook的内存位置
	PVOID *ppOwner;
#ifdef _WIN32
	PVOID resolvedTarget;
#endif
	PVOID pPointerHookRet;//detours生成的Trampoline的内存位置
	PVOID pNotifyFn;//注册的回调函数，当pPointer运行时，调用这个函数执行通知
	PVOID pPointerJmpNeedUpdate;//x86和x64的asm代码里面，内部使用的一个临时变量。用来将0xFF25跳转的绝对地址填充成上面的Trampoline。
	PVOID pContext;//注册回调时填入的pContext参数
#if !defined(_WIN32) && defined(DETOURS_ARM64)
	PVOID pNotifyResume;
#endif
}DETROUS_NOFITY_FUN_INFO, *PDETROUS_NOFITY_FUN_INFO;

static std::vector<PDETROUS_NOFITY_FUN_INFO>  g_notify_fun_list;
static  std::mutex g_mutex;

static constexpr SIZE_T kNotifyAllocationSize = 4096;

PDETROUS_NOFITY_FUN_INFO AllocNotifyInfo()
{
	//内存属性先申请成可读写，待函数地址填充完以后，修改成可执行只读
	PDETROUS_NOFITY_FUN_INFO pInfo = (PDETROUS_NOFITY_FUN_INFO)VirtualAlloc(nullptr, kNotifyAllocationSize,
		MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);

	return pInfo;
}


VOID DestoryNotifyInfo(_In_ PDETROUS_NOFITY_FUN_INFO pDetour)
{
	if(pDetour)
#if defined(_LINUX) || defined(_DARWIN)
		VirtualFree(pDetour, kNotifyAllocationSize, MEM_RELEASE);
#else
		VirtualFree(pDetour, 0, MEM_RELEASE);
#endif

}


static inline ULONG fetch_thumb_opcode(PBYTE pbCode)
{
	UINT16 first;
	memcpy(&first, pbCode, sizeof(first));
	ULONG Opcode = first;
	if (Opcode >= 0xe800) {
		UINT16 second;
		memcpy(&second, pbCode + sizeof(first), sizeof(second));
		Opcode = (Opcode << 16) | second;
	}
	return Opcode;
}



UCHAR* WINAPI SkipJump(UCHAR* Ptr)
{
	if (!Ptr) return nullptr;
#ifdef DETOURS_ARM64_PTRAUTH
	Ptr = static_cast<UCHAR *>(detour_code_pointer(Ptr));
#endif
#if defined(DETOURS_X86) || defined(DETOURS_X64)
	if (*Ptr == 0xE9) {
		INT32 displacement;
		memcpy(&displacement, Ptr + 1, sizeof(displacement));
		Ptr = reinterpret_cast<UCHAR *>(reinterpret_cast<ULONG_PTR>(Ptr) + 5 + displacement);
	}

#elif defined(DETOURS_ARM)
	if (!(reinterpret_cast<ULONG_PTR>(Ptr) & 1)) return Ptr;
	PBYTE pbCode = DETOURS_PFUNC_TO_PBYTE(Ptr);
	if (!pbCode) return nullptr;
	ULONG Opcode = fetch_thumb_opcode(pbCode);

	if ((Opcode & 0xfbf08f00) == 0xf2400c00) {          // movw r12,#xxxx
		ULONG Opcode2 = fetch_thumb_opcode(pbCode + 4);

		if ((Opcode2 & 0xfbf08f00) == 0xf2c00c00) {      // movt r12,#xxxx
			ULONG Opcode3 = fetch_thumb_opcode(pbCode + 8);
			if (Opcode3 == 0x00004760) {
				const ULONG target = ((Opcode2 << 12) & 0xf7000000) |
					((Opcode2 << 1) & 0x08000000) |
					((Opcode2 << 16) & 0x00ff0000) |
					((Opcode >> 4) & 0x0000f700) |
					((Opcode >> 15) & 0x00000800) |
					(Opcode & 0x000000ff);

				Ptr = reinterpret_cast<UCHAR*>(static_cast<ULONG_PTR>(target));
			}
		}
	}
#endif
	return Ptr;
}




static LONG MakeNotifyInfoFun(_Inout_ PDETROUS_NOFITY_FUN_INFO pInfo);

static LONG MakeHookFunForNotify(PVOID *ppPointer, PF_DETOUR_HOOK_NOTIFY pNotify,
	PDETROUS_NOFITY_FUN_INFO &info)
{
	PVOID pPointer = *ppPointer;
#ifdef _WIN32
	const auto resolvedTarget = DetourCodeFromPointer(pPointer, nullptr);
#endif
	{
		AutoMutexLock lock(g_mutex);
		for (size_t i = 0; i < g_notify_fun_list.size(); i++)
		{
			if (g_notify_fun_list[i]->ppOwner == ppPointer || g_notify_fun_list[i]->pPointer == pPointer
#ifdef _WIN32
				|| g_notify_fun_list[i]->resolvedTarget == resolvedTarget
#endif
			)
			{
				return ERROR_INVALID_OPERATION;
			}
		}
	}
	

	PDETROUS_NOFITY_FUN_INFO pInfo = AllocNotifyInfo();
	if (!pInfo) return GetLastError();
	pInfo->pPointer = pPointer;
	pInfo->ppOwner = ppPointer;
#ifdef _WIN32
	pInfo->resolvedTarget = resolvedTarget;
#endif
	pInfo->pNotifyFn = (PVOID)pNotify;

	const LONG built = MakeNotifyInfoFun(pInfo);
	if (built != NO_ERROR)
	{
		DestoryNotifyInfo(pInfo);
		return built;
	}
	{
		AutoMutexLock lock(g_mutex);
		try {
			g_notify_fun_list.push_back(pInfo);
		} catch (const std::bad_alloc &) {
			DestoryNotifyInfo(pInfo);
			return ERROR_NOT_ENOUGH_MEMORY;
		}
	}

	info = pInfo;
	return NO_ERROR;
}

static PDETROUS_NOFITY_FUN_INFO GetHookFunInfoForHookedNotify(_In_ PVOID *ppPointer, _In_ PF_DETOUR_HOOK_NOTIFY pNotify)
{
	AutoMutexLock lock(g_mutex);
	PVOID pPointer = *ppPointer;
	for (auto iter = g_notify_fun_list.begin();
		iter != g_notify_fun_list.end(); iter ++)
	{
		if ((*iter)->ppOwner == ppPointer
			&& (*iter)->pPointerHookRet == pPointer
			&& (*iter)->pNotifyFn == (PVOID)pNotify
		)
		{
			return *iter;
		}
	}

	return nullptr;
}
static void ReleaseNotifyInfo(void *context)
{
	auto info = static_cast<PDETROUS_NOFITY_FUN_INFO>(context);
	AutoMutexLock lock(g_mutex);
	auto entry = std::find(g_notify_fun_list.begin(), g_notify_fun_list.end(), info);
	if (entry != g_notify_fun_list.end()) {
		g_notify_fun_list.erase(entry);
	}
	DestoryNotifyInfo(info);
}

static void CompleteNotifyInstall(void *context, BOOL committed)
{
	if (!committed) ReleaseNotifyInfo(context);
}

static void CompleteNotifyUninstall(void *context, BOOL committed)
{
	if (committed) ReleaseNotifyInfo(context);
}

#ifdef _WIN32
struct PendingNotifyOperation {
	PDETROUS_NOFITY_FUN_INFO info;
	BOOL removing;
};

static thread_local bool g_notifyTransactionActive = false;
static thread_local LONG g_notifyTransactionError = NO_ERROR;
static thread_local std::vector<PendingNotifyOperation> g_pendingNotifyOperations;
static std::mutex g_notifyTransactionMutex;

static LONG ReserveNotifyOperation()
{
	if (g_notifyTransactionError != NO_ERROR) return g_notifyTransactionError;
	try {
		const auto capacity = g_pendingNotifyOperations.capacity();
		if (g_pendingNotifyOperations.size() == capacity) {
			const auto limit = g_pendingNotifyOperations.max_size();
			if (capacity == limit) {
				g_notifyTransactionError = ERROR_NOT_ENOUGH_MEMORY;
			} else {
				const auto next = capacity == 0 ? 1 : capacity > limit / 2 ? limit : capacity * 2;
				g_pendingNotifyOperations.reserve(next);
			}
		}
	} catch (const std::bad_alloc &) {
		g_notifyTransactionError = ERROR_NOT_ENOUGH_MEMORY;
	}
	return g_notifyTransactionError;
}

static void FinishNotifyTransaction(BOOL committed)
{
	for (const auto &op : g_pendingNotifyOperations) {
		if (op.removing) CompleteNotifyUninstall(op.info, committed);
		else CompleteNotifyInstall(op.info, committed);
	}
	g_pendingNotifyOperations.clear();
	g_notifyTransactionActive = false;
	g_notifyTransactionError = NO_ERROR;
	g_notifyTransactionMutex.unlock();
}
#endif

LONG WINAPI DetourNotifyTransactionBegin()
{
#ifdef _WIN32
	if (g_notifyTransactionActive || !g_notifyTransactionMutex.try_lock()) {
		return ERROR_INVALID_OPERATION;
	}
	const LONG result = DetourTransactionBegin();
	if (result == NO_ERROR) {
		g_notifyTransactionActive = true;
	} else {
		if (result != ERROR_INVALID_OPERATION) DetourTransactionAbort();
		g_notifyTransactionMutex.unlock();
	}
	return result;
#else
	return DetourTransactionBegin();
#endif
}

LONG WINAPI DetourNotifyTransactionAbort()
{
#ifdef _WIN32
	if (!g_notifyTransactionActive) return ERROR_INVALID_OPERATION;
	const LONG result = DetourTransactionAbort();
	if (result == NO_ERROR) FinishNotifyTransaction(FALSE);
	return result;
#else
	return DetourTransactionAbort();
#endif
}

LONG WINAPI DetourNotifyTransactionCommit()
{
#ifdef _WIN32
	if (!g_notifyTransactionActive) return ERROR_INVALID_OPERATION;
	if (g_notifyTransactionError != NO_ERROR) {
		const LONG error = g_notifyTransactionError;
		const LONG result = DetourNotifyTransactionAbort();
		return result == NO_ERROR ? error : result;
	}
	const LONG result = DetourTransactionCommit();
	FinishNotifyTransaction(result == NO_ERROR);
	return result;
#else
	return DetourTransactionCommit();
#endif
}

LONG WINAPI DetourInstallNotify(_Inout_ PVOID *ppPointer, _In_ PF_DETOUR_HOOK_NOTIFY pNotify, PVOID pContext )
{
	return DetourInstallNotifyEx(ppPointer, pNotify, pContext,0);
}



template<typename Instruction>
static LONG PatchNotifyStackInstruction(PDETROUS_NOFITY_FUN_INFO info, size_t fromEnd,
	Instruction expected, Instruction replacement)
{
	if (fromEnd < sizeof(Instruction) || fromEnd > info->ulHookFunSize) return ERROR_INVALID_BLOCK;
	auto site = info->pHookFun + info->ulHookFunSize - fromEnd;
	Instruction current;
	memcpy(&current, site, sizeof(current));
	if (current != expected) return ERROR_INVALID_BLOCK;
	memcpy(site, &replacement, sizeof(replacement));
	return NO_ERROR;
}

static LONG AdjustNotifyStackOnBlock(PDETROUS_NOFITY_FUN_INFO info, USHORT stackBytes)
{
	if (!stackBytes) return NO_ERROR;
#if defined(DETOURS_MIPS64)
	if (stackBytes > 0x7fff) return ERROR_INVALID_PARAMETER;
	const ULONG opcode = 0x67bd0000;
	return PatchNotifyStackInstruction(info, 3 * sizeof(ULONG), opcode, opcode | stackBytes);
#elif defined(DETOURS_LOONGARCH64)
	if (stackBytes > 0x7ff) return ERROR_INVALID_PARAMETER;
	const ULONG opcode = 0x02c00063;
	return PatchNotifyStackInstruction(info, 3 * sizeof(ULONG), opcode, opcode | (ULONG{stackBytes} << 10));
#elif defined(DETOURS_X86) || defined(DETOURS_X64)
	if (info->ulHookFunSize < 3 || info->pHookFun[info->ulHookFunSize - 3] != 0xc2) {
		return ERROR_INVALID_BLOCK;
	}
	return PatchNotifyStackInstruction(info, sizeof(USHORT), USHORT{0}, stackBytes);
#elif defined(DETOURS_ARM)
	if (stackBytes % 4 || stackBytes > 0x1fc - 4) return ERROR_INVALID_PARAMETER;
	const auto replacement = static_cast<USHORT>(0xb000 | ((4 + stackBytes) / 4));
	return PatchNotifyStackInstruction(info, 16, USHORT{0xb001}, replacement);
#elif defined(DETOURS_ARM64)
	constexpr ULONG frameBytes = 16 + DETOURS_NOTIFY_ARM64_RED_ZONE;
	if (stackBytes % 16 || stackBytes > 0xfff - frameBytes) return ERROR_INVALID_PARAMETER;
	const ULONG opcode = 0x910003ff | (frameBytes << 10);
	return PatchNotifyStackInstruction(info, 24, opcode, opcode + (ULONG{stackBytes} << 10));
#else
	return ERROR_INVALID_PARAMETER;
#endif
}

static PVOID NotifyEntryPoint(PDETROUS_NOFITY_FUN_INFO info)
{
#if defined(_LINUX) && defined(DETOURS_ARM)
	return DETOURS_PBYTE_TO_PFUNC(info->pHookFun);
#else
	return info->pHookFun;
#endif
}

LONG WINAPI DetourInstallNotifyEx(_Inout_ PVOID *ppPointer, _In_ PF_DETOUR_HOOK_NOTIFY pNotify, PVOID pContext,USHORT ulEspAddWhenBlock)
{
#if defined(_LINUX) || defined(_DARWIN)
	if (!DetourOwnsTransaction()) return ERROR_INVALID_OPERATION;
#else
	if (!g_notifyTransactionActive) return ERROR_INVALID_OPERATION;
#endif
	if (!ppPointer || !*ppPointer || !pNotify) return ERROR_INVALID_PARAMETER;
#ifdef _WIN32
	const LONG reserved = ReserveNotifyOperation();
	if (reserved != NO_ERROR) return reserved;
#endif
	PDETROUS_NOFITY_FUN_INFO pDetour = nullptr;
	const LONG prepared = MakeHookFunForNotify(ppPointer, pNotify, pDetour);
	if (prepared != NO_ERROR) return prepared;
	const LONG adjustment = AdjustNotifyStackOnBlock(pDetour, ulEspAddWhenBlock);
	if (adjustment != NO_ERROR) {
		ReleaseNotifyInfo(pDetour);
		return adjustment;
	}

	PDETOUR_TRAMPOLINE pRealTrampoline = nullptr;
#if !defined(_WIN32) && defined(DETOURS_ARM64)
	LONG l_ret = DetourAttachArm64Notify(ppPointer, pDetour->pHookFun, &pRealTrampoline, &pDetour->pNotifyResume);
#else
	LONG l_ret = DetourAttachEx(ppPointer, NotifyEntryPoint(pDetour), &pRealTrampoline, nullptr, nullptr);
#endif
	if (l_ret != NO_ERROR || !pRealTrampoline)
	{		
		ReleaseNotifyInfo(pDetour);
		return l_ret != NO_ERROR ? l_ret : ERROR_INVALID_BLOCK;
	}

	pDetour->pContext = pContext;	
	pDetour->pPointerHookRet = pRealTrampoline;
#ifdef DETOURS_ARM64_PTRAUTH
	pDetour->pPointerHookRet = detour_pointer_like(pRealTrampoline, pDetour->pPointer);
#endif
#ifdef DETOURS_ARM
	pDetour->pPointerHookRet = DETOURS_PBYTE_TO_PFUNC(pDetour->pPointerHookRet);
#endif

	if (pDetour->pPointerJmpNeedUpdate)
	{
		size_t size = sizeof(char*);
		VOID* pTmp= &pDetour->pPointerHookRet;
		VOID* pTmp2 = &pTmp;
#if defined(DETOURS_X86)//x86是FF 25到绝对地址
		memcpy(pDetour->pPointerJmpNeedUpdate, pTmp2, size);
#elif defined(DETOURS_X64)//x64是FF 25 00 00 00 00后填地址
		memcpy(pDetour->pPointerJmpNeedUpdate, pTmp, size);
#endif
	}

	DWORD dwOldProtect = 0;
	//修改内存属性为可执行只读
	if (!VirtualProtect(pDetour, sizeof(*pDetour), PAGE_EXECUTE_READ, &dwOldProtect) ||
		!FlushInstructionCache(GetCurrentProcess(), pDetour->pHookFun, pDetour->ulHookFunSize)) {
		l_ret = GetLastError();
	}
#if defined(_LINUX) || defined(_DARWIN)
	return DetourSetOperationCompletion(ppPointer, FALSE, CompleteNotifyInstall, pDetour, l_ret);
#else
	g_pendingNotifyOperations.push_back({pDetour, FALSE});
	g_notifyTransactionError = l_ret;
	return l_ret;
#endif
}

LONG WINAPI DetourUnInstallNotify(_Inout_ PVOID *ppPointer, _In_ PF_DETOUR_HOOK_NOTIFY pNotify)
{
#if defined(_LINUX) || defined(_DARWIN)
	if (!DetourOwnsTransaction()) return ERROR_INVALID_OPERATION;
#else
	if (!g_notifyTransactionActive) return ERROR_INVALID_OPERATION;
#endif
	if (!ppPointer || !*ppPointer || !pNotify) return ERROR_INVALID_PARAMETER;
	auto pDetour = GetHookFunInfoForHookedNotify(ppPointer, pNotify);
	if (!pDetour) return ERROR_INVALID_HANDLE;
#ifdef _WIN32
	const LONG reserved = ReserveNotifyOperation();
	if (reserved != NO_ERROR) return reserved;
	for (const auto &op : g_pendingNotifyOperations) {
		if (op.info == pDetour) {
			g_notifyTransactionError = ERROR_INVALID_OPERATION;
			return g_notifyTransactionError;
		}
	}
#endif
	LONG result = DetourDetach(ppPointer, NotifyEntryPoint(pDetour));
	if (result != NO_ERROR) return result;
#if defined(_LINUX) || defined(_DARWIN)
	return DetourSetOperationCompletion(ppPointer, TRUE, CompleteNotifyUninstall, pDetour, NO_ERROR);
#else
	g_pendingNotifyOperations.push_back({pDetour, TRUE});
	return NO_ERROR;
#endif
}

#ifndef DETOURS_NOTIFY_USE_ASM

UCHAR* DetourGetTrampolinePtr()
{
#if defined(DETOURS_X86)
	return hookFunX86;
#elif defined(DETOURS_X64)
	return hookFunX64;
#elif defined(DETOURS_ARM)
	return hookFunARM;
#elif defined(DETOURS_ARM64)
	return hookFunARM64;
#elif defined(DETOURS_MIPS64)
	return hookFunMips64;
#elif defined(DETOURS_LOONGARCH64)
	return hookFunLoongarch64;
#endif

	return nullptr;
}

ULONG GetTrampolineSize()
{
#ifdef DETOURS_X86
	return sizeof(hookFunX86);
#elif defined(DETOURS_X64)
	return sizeof(hookFunX64);
#elif defined(DETOURS_ARM)
	return sizeof(hookFunARM);
#elif defined(DETOURS_ARM64)
	return sizeof(hookFunARM64);
#elif defined(DETOURS_MIPS64)
	return sizeof(hookFunMips64);
#elif defined(DETOURS_LOONGARCH64)
	return sizeof(hookFunLoongarch64);
#endif

	return 0;
}

#else

extern "C" {
	extern UCHAR detour_notify_asm_begin[];
	extern UCHAR detour_notify_asm_end[];
}

UCHAR* DetourGetTrampolinePtr()
{
	return detour_notify_asm_begin;
}

ULONG GetTrampolineSize()
{
	return static_cast<ULONG>(reinterpret_cast<ULONG_PTR>(detour_notify_asm_end) -
		reinterpret_cast<ULONG_PTR>(detour_notify_asm_begin));
}

#endif

#if defined(DETOURS_X86)
extern "C" VOID* notify_caller_ms_x86(VOID* _esp, PDETROUS_NOFITY_FUN_INFO pInfo)
{
	if (pInfo && pInfo->pNotifyFn)
	{
		PF_DETOUR_HOOK_NOTIFY pNotify = (PF_DETOUR_HOOK_NOTIFY)pInfo->pNotifyFn;
		DETROUS_HOOK_NOTIFY_INFO_STRCUT info;
		info.ESP = _esp;
		info.pContext = pInfo->pContext;
		info.pFunInfo = pInfo;

		ULONG32* pTmp = (ULONG32*)_esp;
		info.pEBP = --pTmp;

		info.pEAX = --pTmp;
		info.pECX = --pTmp;
		info.pEDX = --pTmp;
		info.pEBX = --pTmp;
		pTmp -= 2;
		info.pESI = --pTmp;
		info.pEDI = --pTmp;
		ULONG_PTR entryStackPointer = reinterpret_cast<ULONG_PTR>(_esp);
		info.pESP = &entryStackPointer;

		pTmp = (ULONG32*)_esp;
		info.pParam1 = ++pTmp;//thiscall,fastcall这种用ecx传参先不考虑了
		info.pParam2 = ++pTmp;
		info.pParam3 = ++pTmp;
		info.pParam4 = ++pTmp;
		info.pParam5 = ++pTmp;
		info.pParam6 = ++pTmp;
		info.pParam7 = ++pTmp;
		info.pParam8 = ++pTmp;
		info.pParam9 = ++pTmp;
		info.pParam10 = ++pTmp;
		info.pParam11 = ++pTmp;
		info.pParam12 = ++pTmp;
		info.pParam13 = ++pTmp;
		info.pParam14 = ++pTmp;
		info.pParam15 = ++pTmp;
		info.pParam16 = ++pTmp;


		if (pNotify(&info))
		{
			return pInfo->pPointerHookRet;
		}
	}

	return nullptr;
}

#elif defined(DETOURS_X64)
#ifdef _WIN32
extern "C" VOID* notify_caller_ms_x64(VOID* rcx, VOID* rdx,VOID* r8, VOID* r9, VOID* rsp, PDETROUS_NOFITY_FUN_INFO pInfo)
#else
extern "C" VOID* notify_caller_ms_x64(VOID* rdi, VOID* rsi, VOID* rdx, VOID* rcx, VOID* r8, VOID* r9, VOID* rsp, PDETROUS_NOFITY_FUN_INFO pInfo)
#endif
{
	if (pInfo && pInfo->pNotifyFn)
	{
		PF_DETOUR_HOOK_NOTIFY pNotify = (PF_DETOUR_HOOK_NOTIFY)pInfo->pNotifyFn;
		DETROUS_HOOK_NOTIFY_INFO_STRCUT info;
		ULONG64* pTmp = (ULONG64*)rsp;
#ifndef _WIN32
		pTmp -= 16;
#endif

		info.pRBP = --pTmp;

		info.RSP = rsp;
		info.pContext = pInfo->pContext;
		info.pFunInfo = pInfo;
		--pTmp;
        info.pRAX = --pTmp;
        info.pRCX = --pTmp;
        info.pRDX = --pTmp;
        info.pRBX = --pTmp;
		--pTmp;
        info.pRSI = --pTmp;
        info.pRDI = --pTmp;
        info.pR8  = --pTmp;
        info.pR9  = --pTmp;
        info.pR10 = --pTmp;
        info.pR11 = --pTmp;
        info.pR12 = --pTmp;
        info.pR13 = --pTmp;
        info.pR14 = --pTmp;
        info.pR15 = --pTmp;
		ULONG_PTR entryStackPointer = reinterpret_cast<ULONG_PTR>(rsp);
		info.pRSP = &entryStackPointer;

		//x64下，windows和linux的传参有点差异
#ifdef _WIN32
		info.pParam1 = info.pRCX;
		info.pParam2 = info.pRDX;
		info.pParam3 = info.pR8;
		info.pParam4 = info.pR9;
		pTmp = (ULONG64*)((UCHAR*)rsp + 0x20);//第5个参数应该是RSP + 0x20	
		info.pParam5 = ++pTmp;
		info.pParam6 = ++pTmp;
#else
		info.pParam1 = info.pRDI;
		info.pParam2 = info.pRSI;
		info.pParam3 = info.pRDX;
		info.pParam4 = info.pRCX;
		info.pParam5 = info.pR8;
		info.pParam6 = info.pR9;
		pTmp = (ULONG64*)((UCHAR*)rsp);	
#endif
		info.pParam7 = ++pTmp;
		info.pParam8 = ++pTmp;
		info.pParam9 = ++pTmp;
		info.pParam10 = ++pTmp;
		info.pParam11 = ++pTmp;
		info.pParam12 = ++pTmp;
		info.pParam13 = ++pTmp;
		info.pParam14 = ++pTmp;
		info.pParam15 = ++pTmp;
		info.pParam16 = ++pTmp;

		if (pNotify(&info))
		{
			return pInfo->pPointerHookRet;
		}
	}
	
	return nullptr;
}

#elif  defined(DETOURS_ARM64)
extern "C" VOID* notify_caller_ms_arm64(VOID* r0, VOID* r1, VOID* r2, VOID* r3, 
	VOID* r4, VOID* r5, VOID* r6, VOID* r7, 
	VOID* sp, PDETROUS_NOFITY_FUN_INFO pInfo)
{
	if (pInfo && pInfo->pNotifyFn)
	{
#ifdef DETOURS_ARM64_PTRAUTH
		PF_DETOUR_HOOK_NOTIFY pNotify = (PF_DETOUR_HOOK_NOTIFY)
			detour_callable_pointer(detour_code_pointer(pInfo->pNotifyFn));
#else
		PF_DETOUR_HOOK_NOTIFY pNotify = (PF_DETOUR_HOOK_NOTIFY)pInfo->pNotifyFn;
#endif
		DETROUS_HOOK_NOTIFY_INFO_STRCUT info;
		info.SP = sp;		
		info.pContext = pInfo->pContext;
		info.pFunInfo = pInfo;

		auto frameTop = static_cast<UCHAR*>(sp) - DETOURS_NOTIFY_ARM64_RED_ZONE;
		ULONG64* pTmp = reinterpret_cast<ULONG64*>(frameTop - 0x10);
		info.pX0 = pTmp;

		pTmp = reinterpret_cast<ULONG64*>(frameTop - 0x10 - DETOURS_NOTIFY_ARM64_SAVE_BYTES);
		pTmp++;//X0

		info.pX1 = ++pTmp;
		info.pX2 = ++pTmp;
		info.pX3 = ++pTmp;
		info.pX4 = ++pTmp;
		info.pX5 = ++pTmp;
		info.pX6 = ++pTmp;
		info.pX7 = ++pTmp;
		info.pX8 = ++pTmp;
		info.pX9 = ++pTmp;
		info.pX10 = ++pTmp;
		info.pX11 = ++pTmp;
		info.pX12 = ++pTmp;
		info.pX13 = ++pTmp;
		info.pX14 = ++pTmp;
		info.pX15 = ++pTmp;
		info.pX16 = ++pTmp;
		info.pX17 = ++pTmp;
		info.pX18 = ++pTmp;
		info.pX19 = ++pTmp;
		info.pX20 = ++pTmp;
		info.pX21 = ++pTmp;
		info.pX22 = ++pTmp;
		info.pX23 = ++pTmp;
		info.pX24 = ++pTmp;
		info.pX25 = ++pTmp;
		info.pX26 = ++pTmp;
		info.pX27 = ++pTmp;
		info.pX28 = ++pTmp;
		info.pX29 = ++pTmp;
		info.pX30 = ++pTmp;


		info.pParam1 = info.pX0;
		info.pParam2 = info.pX1;
		info.pParam3 = info.pX2;
		info.pParam4 = info.pX3;
		info.pParam5 = info.pX4;
		info.pParam6 = info.pX5;
		info.pParam7 = info.pX6;
		info.pParam8 = info.pX7;

#ifdef _DARWIN
		info.pParam9 = info.pParam10 = info.pParam11 = info.pParam12 = nullptr;
		info.pParam13 = info.pParam14 = info.pParam15 = info.pParam16 = nullptr;
#else
		pTmp = (ULONG64*)((UCHAR*)sp);
		info.pParam9 = pTmp++;
		info.pParam10 = pTmp++;
		info.pParam11 = pTmp++;
		info.pParam12 = pTmp++;
		info.pParam13 = pTmp++;
		info.pParam14 = pTmp++;
		info.pParam15 = pTmp++;
		info.pParam16 = pTmp++;
#endif
		
		if (pNotify(&info))
		{
#ifndef _WIN32
			return pInfo->pNotifyResume;
#else
			return pInfo->pPointerHookRet;
#endif
		}
	}

	return nullptr;
}

#elif defined(DETOURS_MIPS64) || defined(DETOURS_LOONGARCH64)
extern "C" PVOID notify_caller_register_args(PDETROUS_NOFITY_FUN_INFO info,
                                     ULONG_PTR *registers, ULONG_PTR *stackArgs)
{
	auto registerArgs = registers + 4;
	DETROUS_HOOK_NOTIFY_INFO_STRCUT params = {
		info->pContext, info,
		registerArgs, registerArgs + 1, registerArgs + 2, registerArgs + 3,
		registerArgs + 4, registerArgs + 5, registerArgs + 6, registerArgs + 7,
		stackArgs, stackArgs + 1, stackArgs + 2, stackArgs + 3,
		stackArgs + 4, stackArgs + 5, stackArgs + 6, stackArgs + 7,
		stackArgs, {}
	};
	for (unsigned reg = 1; reg < 32; ++reg) {
#ifdef DETOURS_MIPS64
		if (reg == 25 || reg == 26 || reg == 27 || reg == 29) continue;
#else
		if (reg == 3 || reg == 12 || reg == 21) continue;
#endif
		params.pGpr[reg] = registers + reg;
	}
	return reinterpret_cast<PF_DETOUR_HOOK_NOTIFY>(info->pNotifyFn)(&params)
		? info->pPointerHookRet : nullptr;
}
#if defined(DETOURS_LOONGARCH64) && defined(HWCAP_LOONGARCH_LBT_X86)
extern "C" PVOID notify_caller_loongarch_lbt(PDETROUS_NOFITY_FUN_INFO, ULONG_PTR *, ULONG_PTR *);
asm(".pushsection .text\n.p2align 2\n.hidden notify_caller_loongarch_lbt\n"
    ".type notify_caller_loongarch_lbt,@function\nnotify_caller_loongarch_lbt:\n"
    "addi.d $sp,$sp,-48\nst.d $ra,$sp,32\n"
    ".irp scratch,0,1,2,3\n.word 0xc0c | (\\scratch << 5)\nst.d $t0,$sp,(8*\\scratch)\n.endr\n"
    "bl notify_caller_register_args\n"
    ".irp scratch,0,1,2,3\nld.d $t0,$sp,(8*\\scratch)\n.word 0x980 | \\scratch\n.endr\n"
    "ld.d $ra,$sp,32\naddi.d $sp,$sp,48\njirl $zero,$ra,0\n"
    ".size notify_caller_loongarch_lbt,.-notify_caller_loongarch_lbt\n.popsection\n");
#endif
#elif  defined(DETOURS_ARM)
extern "C" VOID* notify_caller_ms_arm(VOID* r0, VOID* r1, VOID* r2, VOID* r3,
		VOID* sp, PDETROUS_NOFITY_FUN_INFO pInfo)
{
	if (pInfo && pInfo->pNotifyFn)
	{
		PF_DETOUR_HOOK_NOTIFY pNotify = (PF_DETOUR_HOOK_NOTIFY)pInfo->pNotifyFn;
		DETROUS_HOOK_NOTIFY_INFO_STRCUT info;	
		info.SP = sp;
		info.pContext = pInfo->pContext;
		info.pFunInfo = pInfo;

		ULONG32* pTmp = (ULONG32*)((UCHAR*)sp - 0x40); //

		pTmp++;//R0

		info.pR0 = pTmp++;
		info.pR1 = pTmp++;
		info.pR2 = pTmp++;
		info.pR3 = pTmp++;
		info.pR4 = pTmp++;
		info.pR5 = pTmp++;
		info.pR6 = pTmp++;
		info.pR7 = pTmp++;
		info.pR8 = pTmp++;
		info.pR9 = pTmp++;
		info.pR10 = pTmp++;
		info.pR11 = pTmp++;
		info.pR12 = pTmp++;


		pTmp = (ULONG32*)sp;
		info.pParam1 = info.pR0;
		info.pParam2 = info.pR1;
		info.pParam3 = info.pR2;
		info.pParam4 = info.pR3;
		
		info.pParam5 = pTmp++;
		info.pParam6 = pTmp++;
		info.pParam7 = pTmp++;
		info.pParam8 = pTmp++;
		info.pParam9 = pTmp++;
		info.pParam10 = pTmp++;
		info.pParam11 = pTmp++;
		info.pParam12 = pTmp++;
		info.pParam13 = pTmp++;
		info.pParam14 = pTmp++;
		info.pParam15 = pTmp++;
		info.pParam16 = pTmp++;

		if (pNotify(&info))
		{
			return pInfo->pPointerHookRet;
		}
	}

	return nullptr;
}
#endif





#if defined(DETOURS_X64) || defined(DETOURS_X86)
static void ReadNotifyCpuid(unsigned int leaf, unsigned int subleaf, unsigned int (&values)[4])
{
#ifdef _MSC_VER
	int registers[4];
	__cpuidex(registers, static_cast<int>(leaf), static_cast<int>(subleaf));
	for (unsigned int index = 0; index < 4; ++index) values[index] = registers[index];
#else
	__cpuid_count(leaf, subleaf, values[0], values[1], values[2], values[3]);
#endif
}

static ULONG_PTR GetNotifyExtendedStateFormat()
{
	unsigned int values[4];
	ReadNotifyCpuid(1, 0, values);
	constexpr unsigned int osXsave = 1u << 27;
	if (!(values[2] & osXsave)) return 0;
#ifdef _MSC_VER
	const auto enabled = static_cast<unsigned int>(_xgetbv(0));
#else
	unsigned int enabled, high;
	asm volatile("xgetbv" : "=a"(enabled), "=d"(high) : "c"(0));
#endif
	constexpr unsigned int vectorState = 0xe7;
	const auto mask = enabled & vectorState;
	if (!(mask & (1u << 2))) return 0;
	unsigned int size = 576;
	for (unsigned int subleaf = 2; subleaf <= 7; ++subleaf) {
		if (!(mask & (1u << subleaf))) continue;
		ReadNotifyCpuid(0xd, subleaf, values);
		const auto end = values[0] + values[1];
		if (end > size) size = end;
	}
#ifdef DETOURS_X64
	return (static_cast<ULONG_PTR>(size) << 32) | mask;
#else
	return (static_cast<ULONG_PTR>(size) << 8) | mask;
#endif
}

static ULONG_PTR DetectNotifyStateFormat()
{
#ifdef DETOURS_X86
#ifdef _WIN32
	const bool hasSse = IsProcessorFeaturePresent(PF_XMMI_INSTRUCTIONS_AVAILABLE) != FALSE;
#else
	unsigned int eax, ebx, ecx, edx;
	constexpr unsigned int features = bit_FXSAVE | bit_SSE;
	const bool hasSse = __get_cpuid(1, &eax, &ebx, &ecx, &edx) && (edx & features) == features;
#endif
	if (!hasSse) return 0;
	const ULONG_PTR extendedFormat = GetNotifyExtendedStateFormat();
	return extendedFormat ? extendedFormat : 1;
#else
	return GetNotifyExtendedStateFormat();
#endif
}

static LONG GetNotifyStateFormat(ULONG_PTR& stateFormat)
{
#if defined(_LINUX) && defined(ARCH_GET_CPUID) && defined(SYS_arch_prctl)
	constexpr ULONG_PTR unknownStateFormat = ~ULONG_PTR{0};
	static std::atomic<ULONG_PTR> cachedStateFormat{unknownStateFormat};
	stateFormat = cachedStateFormat.load(std::memory_order_relaxed);
	if (stateFormat == unknownStateFormat) {
		const long cpuid = syscall(SYS_arch_prctl, ARCH_GET_CPUID, 0UL);
		if (cpuid != 1 && !(cpuid == -1 && (errno == ENOSYS || errno == EINVAL))) {
			return ERROR_INVALID_OPERATION;
		}
		stateFormat = DetectNotifyStateFormat();
		cachedStateFormat.store(stateFormat, std::memory_order_relaxed);
	}
#else
	static const ULONG_PTR detected = DetectNotifyStateFormat();
	stateFormat = detected;
#endif
	return NO_ERROR;
}
#endif

struct NotifyTemplateLayout {
	const UCHAR* code = nullptr;
	ULONG size = 0;
	size_t callback = 0;
	size_t jump = 0;
	size_t stateFormat = 0;
};

static NotifyTemplateLayout GetNotifyTemplateLayout()
{
	const auto code = DetourGetTrampolinePtr();
	const auto size = GetTrampolineSize();
	if (!code || size < sizeof(ULONG_PTR) || size > sizeof(DETROUS_NOFITY_FUN_INFO::pHookFun)) return {};

	constexpr size_t missing = static_cast<size_t>(-1);
	NotifyTemplateLayout layout{code, size, missing, missing, missing};
#if defined(DETOURS_X86)
	constexpr ULONG_PTR callbackMarker = 0xaaaaaaaa;
	constexpr ULONG_PTR jumpMarker = 0xdddddddd;
	constexpr ULONG_PTR stateFormatMarker = 0x5efe5efe;
#elif defined(DETOURS_X64)
	constexpr ULONG_PTR callbackMarker = 0xaaaaaaaaaaaaaaaaULL;
	constexpr ULONG_PTR jumpMarker = 0xddddddddddddddddULL;
	constexpr ULONG_PTR stateFormatMarker = 0x5efe5efea1c31742ULL;
#elif defined(DETOURS_ARM)
	constexpr ULONG_PTR callbackMarker = 0xaabbccdd;
#else
	constexpr ULONG_PTR callbackMarker = 0xbbbbbbbbaaaaaaaaULL;
#endif
	for (size_t offset = 0; offset <= size - sizeof(ULONG_PTR); ++offset) {
		ULONG_PTR marker;
		memcpy(&marker, code + offset, sizeof(marker));
		if (marker == callbackMarker) {
			if (layout.callback != missing) return {};
			layout.callback = offset;
		}
#if defined(DETOURS_X86) || defined(DETOURS_X64)
		if (marker == jumpMarker) {
			if (layout.jump != missing) return {};
			layout.jump = offset;
		}
		if (marker == stateFormatMarker) {
			if (layout.stateFormat != missing) return {};
			layout.stateFormat = offset;
		}
#endif
	}
	if (layout.callback == missing) return {};
#if defined(DETOURS_X86) || defined(DETOURS_X64)
	if (layout.jump == missing || layout.stateFormat == missing) return {};
#endif
	return layout;
}

#if defined(DETOURS_MIPS64) && defined(__mips_hard_float)
static bool BuildMipsMsaNotifyTemplate(const NotifyTemplateLayout &layout, PDETROUS_NOFITY_FUN_INFO info)
{
	unsigned vectorStores = 0, vectorLoads = 0, frameWords = 0, csrWords = 0, stateOffsets = 0;
	size_t size = 0;
	const auto emit = [&](ULONG word) {
		memcpy(info->pHookFun + size, &word, sizeof(word));
		size += sizeof(word);
	};
	if (layout.callback != 2 * sizeof(ULONG) || layout.size % sizeof(ULONG) ||
	    layout.size > sizeof(info->pHookFun) - 4 * sizeof(ULONG)) return false;
	for (size_t offset = 0; offset < layout.size; offset += sizeof(ULONG)) {
		ULONG word;
		memcpy(&word, layout.code + offset, sizeof(word));
		const auto reg = (word >> 16) & 31;
		const auto scalarSlot = 256 + reg * 8;
		if (word == (0xf7a00000 | (reg << 16) | scalarSlot) ||
		    word == (0xd7a00000 | (reg << 16) | scalarSlot)) {
			const bool store = (word >> 26) == 0x3d;
			if (store) ++vectorStores;
			else ++vectorLoads;
			word = 0x7800e823 | ((32 + reg * 2) << 16) | (reg << 6) | (store ? 4 : 0);
		} else if (word == 0x67bdfde0) {
			word = 0x67bdfce0;
			++frameWords;
		} else if (word == 0x67a60220 || word == 0x67bd0220) {
			word += 256;
			++frameWords;
		} else if (word == 0xafa20200 || word == 0x8fa20200 || word == 0xffa20208 ||
		           word == 0xffa20210 || word == 0xdfa20208 || word == 0xdfa20210) {
			word += 256;
			++stateOffsets;
		}
		emit(word);
		if (word == 0xafa20300) {
			emit(0x787e0899);
			emit(0xafa20304);
			++csrWords;
		} else if (word == 0x44c2f800) {
			emit(0x8fa20304);
			emit(0x783e1059);
			++csrWords;
		}
	}
	if (vectorStores != 32 || vectorLoads != 32 || frameWords != 3 || csrWords != 2 ||
	    stateOffsets != (__mips_isa_rev >= 6 ? 2u : 6u)) return false;
	info->ulHookFunSize = size;
	return true;
}
#endif

#if defined(DETOURS_LOONGARCH64) && defined(HWCAP_LOONGARCH_LSX) && defined(HWCAP_LOONGARCH_LASX)
static bool BuildLoongVectorNotifyTemplate(const NotifyTemplateLayout &layout, PDETROUS_NOFITY_FUN_INFO info,
	unsigned width)
{
	if (layout.callback != 8 || layout.size % sizeof(ULONG) ||
	    layout.size > sizeof(info->pHookFun) - 4 * sizeof(ULONG)) return false;
	const unsigned growth = (width - 8) * 32 + 32;
	constexpr ULONG vectorAreaEndOfAlignmentPadding = 0x02c47c6d;
	constexpr ULONG alignVectorBaseDownTo32 = 0x0084000d;
	unsigned stores = 0, loads = 0, frameWords = 0, stateWords = 0;
	ULONG size = 0;
	const auto emit = [&](ULONG word) {
		memcpy(info->pHookFun + size, &word, sizeof(word));
		size += sizeof(word);
	};
	for (ULONG offset = 0; offset < layout.size; offset += sizeof(ULONG)) {
		ULONG word;
		memcpy(&word, layout.code + offset, sizeof(word));
		const auto reg = word & 31;
		const auto slot = ((256 + 8 * reg) << 10) | (3 << 5) | reg;
		if (word == (0x2bc00000 | slot) || word == (0x2b800000 | slot)) {
			const bool store = word == (0x2bc00000 | slot);
			auto &count = store ? stores : loads;
			if (count++ != reg) return false;
			if (reg == 0) {
				emit(vectorAreaEndOfAlignmentPadding);
				emit(alignVectorBaseDownTo32);
			}
			word = (width == 32 ? 0x2c800000u : 0x2c000000u) | (store ? 0x00400000 : 0) |
				((reg * width) << 10) | (13 << 5) | reg;
		} else if (word == 0x02f6c063) {
			word -= growth << 10;
			++frameWords;
		} else if (word == 0x02c94063 || word == 0x02c94066) {
			word += growth << 10;
			++frameWords;
		} else if ((word & 0xffc003ff) == 0x29c0006d || (word & 0xffc003ff) == 0x28c0006d) {
			const auto displacement = (word >> 10) & 0xfff;
			if (displacement >= 512 && displacement <= 576 && !(displacement & 7)) {
				word += growth << 10;
				++stateWords;
			}
		}
		emit(word);
	}
	if (stores != 32 || loads != 32 || frameWords != 3 || stateWords != 18) return false;
	info->ulHookFunSize = size;
	return true;
}
#endif

#if defined(_LINUX) && defined(DETOURS_ARM)
static bool AdaptArmNotifyToD16(UCHAR *code, size_t size)
{
	constexpr UCHAR pushHigh[] = {0x6d, 0xed, 0x20, 0x0b};
	constexpr UCHAR popHigh[] = {0xfd, 0xec, 0x20, 0x0b};
	constexpr UCHAR reserve128[] = {0xa0, 0xb0, 0x00, 0xbf};
	constexpr UCHAR release128[] = {0x20, 0xb0, 0x00, 0xbf};
	unsigned pushes = 0, pops = 0;
	for (size_t offset = 0; offset + sizeof(pushHigh) <= size; offset += 2) {
		if (!memcmp(code + offset, pushHigh, sizeof(pushHigh))) {
			memcpy(code + offset, reserve128, sizeof(reserve128));
			++pushes;
		} else if (!memcmp(code + offset, popHigh, sizeof(popHigh))) {
			memcpy(code + offset, release128, sizeof(release128));
			++pops;
		}
	}
	return pushes == 1 && pops == 2;
}
#endif

static LONG MakeNotifyInfoFun(_Inout_ PDETROUS_NOFITY_FUN_INFO pInfo)
{
	static const auto layout = GetNotifyTemplateLayout();
	if (!layout.code) return ERROR_INVALID_BLOCK;
	UCHAR* Ptr = nullptr;

#if defined(DETOURS_X86)
	Ptr = (UCHAR*)(&notify_caller_ms_x86);
#elif defined(DETOURS_X64)
	Ptr =(UCHAR*)(&notify_caller_ms_x64);
#elif defined(DETOURS_ARM64)
	Ptr = (UCHAR*)(&notify_caller_ms_arm64);
#elif defined(DETOURS_ARM)
	Ptr = (UCHAR*)(&notify_caller_ms_arm);
#elif defined(DETOURS_MIPS64) || defined(DETOURS_LOONGARCH64)
	Ptr = reinterpret_cast<UCHAR *>(&notify_caller_register_args);
#if defined(DETOURS_LOONGARCH64) && defined(HWCAP_LOONGARCH_LBT_X86)
	if (getauxval(AT_HWCAP) & HWCAP_LOONGARCH_LBT_X86)
		Ptr = reinterpret_cast<UCHAR *>(&notify_caller_loongarch_lbt);
#endif
#endif

	if (Ptr == nullptr)
		return ERROR_INVALID_BLOCK;

#ifdef DETOURS_ARM64_PTRAUTH
	const auto callbackAddress = reinterpret_cast<ULONG_PTR>(detour_branch_pointer(detour_code_pointer(Ptr)));
#else
	const auto callbackAddress = reinterpret_cast<ULONG_PTR>(Ptr);
#endif
#if defined(DETOURS_X86) || defined(DETOURS_X64)
	ULONG_PTR stateFormat;
	const LONG stateResult = GetNotifyStateFormat(stateFormat);
	if (stateResult != NO_ERROR) return stateResult;
#endif
	pInfo->ulHookFunSize = layout.size;
	auto code = pInfo->pHookFun;
	memcpy(code, layout.code, layout.size);
#if defined(_LINUX) && defined(DETOURS_ARM)
	const auto hwcap = getauxval(AT_HWCAP);
	if (!(hwcap & HWCAP_VFP) || (!(hwcap & (HWCAP_VFPD32 | HWCAP_NEON)) &&
	    !AdaptArmNotifyToD16(code, layout.callback))) return ERROR_INVALID_BLOCK;
#elif defined(DETOURS_MIPS64) && defined(__mips_hard_float)
	if ((getauxval(AT_HWCAP) & mipsHwcapMsa) && !BuildMipsMsaNotifyTemplate(layout, pInfo)) return ERROR_INVALID_BLOCK;
#elif defined(DETOURS_LOONGARCH64) && defined(HWCAP_LOONGARCH_LSX) && defined(HWCAP_LOONGARCH_LASX)
	const auto hwcap = getauxval(AT_HWCAP);
	const auto width = hwcap & HWCAP_LOONGARCH_LASX ? 32u : hwcap & HWCAP_LOONGARCH_LSX ? 16u : 0u;
	if (width && !BuildLoongVectorNotifyTemplate(layout, pInfo, width)) return ERROR_INVALID_BLOCK;
#endif
	memcpy(code + layout.callback, &callbackAddress, sizeof(callbackAddress));
#if defined(DETOURS_X86) || defined(DETOURS_X64)
	memcpy(code + layout.stateFormat, &stateFormat, sizeof(stateFormat));
	pInfo->pPointerJmpNeedUpdate = code + layout.jump;
#else
	pInfo->pPointerJmpNeedUpdate = nullptr;
#endif
	return NO_ERROR;
}
