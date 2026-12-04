#pragma once

#ifdef _WIN32
#include <windows.h>
#endif
#include <detours.h>

typedef struct _DETROUS_HOOK_NOTIFY_INFO_STRCUT
{
    PVOID pContext;
	PVOID pFunInfo;//PF_DETOUR_HOOK_NOTIFY

	PVOID pParam1;//address saved params. most support 16 pararms, if not enough? you can count offset by yourself.
	PVOID pParam2;
	PVOID pParam3;
	PVOID pParam4;
	PVOID pParam5;
	PVOID pParam6;
	PVOID pParam7;
	PVOID pParam8;
	PVOID pParam9;
	PVOID pParam10;
	PVOID pParam11;
	PVOID pParam12;
	PVOID pParam13;
	PVOID pParam14;
	PVOID pParam15;
	PVOID pParam16;

#if defined(_X86_)
    PVOID ESP;
	PVOID pEAX;//address saved eax value
	PVOID pECX;
	PVOID pEDX;
	PVOID pEBX;
	PVOID pESP;
	PVOID pEBP;
	PVOID pESI;
	PVOID pEDI;
#elif defined(_AMD64_)
    PVOID RSP;
	PVOID pRSP;
	PVOID pRAX;
    PVOID pRCX;
    PVOID pRDX;
	PVOID pRBX;
	PVOID pRBP;
	PVOID pRSI;
	PVOID pRDI;
    PVOID pR8;
    PVOID pR9;
	PVOID pR10;
	PVOID pR11;
	PVOID pR12;
	PVOID pR13;
	PVOID pR14;
	PVOID pR15;
#elif defined(_ARM64_)
	PVOID SP;
	PVOID pX0;
	PVOID pX1;
	PVOID pX2;
	PVOID pX3;
	PVOID pX4;
	PVOID pX5;
	PVOID pX6;
	PVOID pX7;
	PVOID pX8;
	PVOID pX9;
	PVOID pX10;
	PVOID pX11;
	PVOID pX12;
	PVOID pX13;
	PVOID pX14;
	PVOID pX15;
	PVOID pX16;
	PVOID pX17;
	PVOID pX18;
	PVOID pX19;
	PVOID pX20;
	PVOID pX21;
	PVOID pX22;
	PVOID pX23;
	PVOID pX24;
	PVOID pX25;
	PVOID pX26;
	PVOID pX27;
	PVOID pX28;
	PVOID pX29;
	PVOID pX30;
#elif defined(_ARM_)
	PVOID SP;
	PVOID pR0;
	PVOID pR1;
	PVOID pR2;
	PVOID pR3;
	PVOID pR4;
	PVOID pR5;
	PVOID pR6;
	PVOID pR7;
	PVOID pR8;
	PVOID pR9;
	PVOID pR10;
	PVOID pR11;
	PVOID pR12;
#elif defined(_MIPS64_) || defined(_LOONGARCH64_)
	PVOID SP;
	PVOID pGpr[32];
#endif
}DETROUS_HOOK_NOTIFY_INFO_STRCUT, *PDETROUS_HOOK_NOTIFY_INFO_STRCUT;

typedef BOOL (CALLBACK* PF_DETOUR_HOOK_NOTIFY)(_In_ PDETROUS_HOOK_NOTIFY_INFO_STRCUT  pInfo);

extern "C" {
LONG WINAPI DetourNotifyTransactionBegin();
LONG WINAPI DetourNotifyTransactionAbort();
LONG WINAPI DetourNotifyTransactionCommit();
LONG WINAPI DetourInstallNotify(_Inout_ PVOID *ppPointer, _In_ PF_DETOUR_HOOK_NOTIFY pNotify,PVOID pContext = NULL );
LONG WINAPI DetourInstallNotifyEx(_Inout_ PVOID *ppPointer, _In_ PF_DETOUR_HOOK_NOTIFY pNotify, PVOID pContext, USHORT ulEspAddWhenBlock);
LONG WINAPI DetourUnInstallNotify(_Inout_ PVOID *ppPointer, _In_ PF_DETOUR_HOOK_NOTIFY pNotify);
UCHAR* WINAPI SkipJump(UCHAR* Ptr);
}
