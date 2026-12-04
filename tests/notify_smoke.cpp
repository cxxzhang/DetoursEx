// DetoursTest.cpp : 此文件包含 "main" 函数。程序执行将在此处开始并结束。
//

#include <iostream>
#include <string>

#ifdef _WIN32
#include <Windows.h>
#define TEST_CALL_TYPE __stdcall
#else
#define TEST_CALL_TYPE
#endif

#include <detours_notify.h>
#if defined(__APPLE__) && defined(__arm64e__)
#include <ptrauth.h>
#endif
#if defined(DETOURS_LOONGARCH64) && __has_include(<asm/hwcap.h>)
#include <asm/hwcap.h>
#include <sys/auxv.h>
#include <cstring>
#endif
#ifdef DETOURS_TEST_NOTIFY_ASM_PARITY
#include <cstring>
#if defined(DETOURS_X64)
#include "asm/notify_fun_x64_bytes.h"
#elif defined(DETOURS_ARM64)
#include "asm/notify_fun_arm64_bytes.h"
#elif defined(DETOURS_MIPS64)
#include "asm/notify_fun_mips64_bytes.h"
#elif defined(DETOURS_LOONGARCH64)
#include "asm/notify_fun_loongarch64_bytes.h"
#else
#include "DetoursNotify.h"
#endif

UCHAR* DetourGetTrampolinePtr();
ULONG GetTrampolineSize();

static bool checkNotifyTrampolineParity()
{
#if defined(DETOURS_X64)
	const auto &expected = hookFunX64;
#elif defined(DETOURS_ARM64)
	const auto &expected = hookFunARM64;
#elif defined(DETOURS_MIPS64)
	const auto &expected = hookFunMips64;
#elif defined(DETOURS_LOONGARCH64)
	const auto &expected = hookFunLoongarch64;
#elif defined(DETOURS_ARM)
	const auto &expected = hookFunARM;
#else
	const auto &expected = hookFunX86;
#endif
	return GetTrampolineSize() == sizeof(expected) &&
		std::memcmp(DetourGetTrampolinePtr(), expected, sizeof(expected)) == 0;
}
#endif
#ifdef _LINUX
#include <cerrno>
#include <sys/mman.h>

static bool rejectNextReadExecute = false;
extern "C" int __real_mprotect(void *address, size_t length, int protection);
extern "C" int __wrap_mprotect(void *address, size_t length, int protection)
{
	if (rejectNextReadExecute && protection == (PROT_READ | PROT_EXEC)) {
		rejectNextReadExecute = false;
		errno = EACCES;
		return -1;
	}
	return __real_mprotect(address, length, protection);
}
#endif
#if defined(_LINUX) && (defined(DETOURS_X64) || defined(DETOURS_X86))
#include <asm/prctl.h>
#if defined(SYS_arch_prctl) && defined(ARCH_GET_CPUID) && defined(ARCH_SET_CPUID)
#define NOTIFY_TEST_CPUID_FAULTING
#endif
#endif
#if defined(DETOURS_ARM64) && (defined(_LINUX) || defined(_DARWIN))
#include "asm/notify_arm64_layout.h"
#endif


#ifdef _WIN32
__declspec(noinline) 
#endif
int TEST_CALL_TYPE  test2(int i)
{
	std::cout << "test2 start,i=" << i << std::endl;

	std::cout << "test2 end\n";
	return 0;
}

typedef int (TEST_CALL_TYPE*  Api_test2)(int i);
Api_test2 true_test2 = NULL;

int TEST_CALL_TYPE hook_test2(int i)
{
	std::cout << "hook_test2 start\n";

	int i_ret = true_test2(i+100);

	std::cout << "hook_test2 end\n";
	return i_ret;
}



#ifdef _WIN32
__declspec(noinline)
#endif
int TEST_CALL_TYPE test1(int i1, int i2, int i3, int i4, int i5, int i6, int i7, int i8, int i9, int i10, int i11, int i12, int i13, int i14, int i15, int i16)
{
	std::cout << "test1 start\n";

	int i_ret = i1 + i2 + i3 + i4 + i5 + i6 + i7 + i8 + i9 + i10 + i11 + i12 + i13 + i14 + i15 + i16;

	test2(i_ret);

	std::cout << "test1 end\n";
	return  i_ret;
}


class TestClass {
public:
	TestClass() {};
	long TEST_CALL_TYPE call(long a, long b)
	{
		std::cout << "TestClass::call start\n";
		long l_ret =  m_i + a + b;

		std::cout << "TestClass::call end ,ret "<< l_ret <<"\n";

		return  l_ret;
	}

private:
	long m_i = 100;
};





class HookTestClass {
public:
	long TEST_CALL_TYPE call(long a, long b)
	{
		std::cout << "HookTestClass::call start\n";
		long l_ret = (this->*m_true_call)(a+10,b+10);

		std::cout << "HookTestClass::call end\n";

		return  l_ret;
	}
public:
	typedef long (TEST_CALL_TYPE  HookTestClass::*Api_hook_testclass_call)(long, long);
	static Api_hook_testclass_call m_true_call;
};

typedef long (TEST_CALL_TYPE  HookTestClass::*Api_hook_testclass_call)(long, long);
typedef long (TEST_CALL_TYPE  TestClass::*Api_true_testclass_call)(long, long);

Api_hook_testclass_call HookTestClass::m_true_call = NULL;

#if defined(_LINUX) || (defined(_DARWIN) && (defined(DETOURS_X64) || defined(DETOURS_ARM64))) || \
    (defined(_WIN32) && (defined(DETOURS_X86) || defined(DETOURS_X64)))
#define NOTIFY_TEST_ENTRY_PARAMS
static unsigned int test1NotifyCalls = 0;
static bool test1ParamsValid = false;
#endif

#if defined(_LINUX) || (defined(_DARWIN) && (defined(DETOURS_X64) || defined(DETOURS_ARM64)))
extern "C" int notifyInteriorTarget(int);
extern "C" int notifyInteriorSite(int);

#ifdef _DARWIN
asm(".text\n"
#else
asm(".pushsection .text\n"
#endif
#if defined(DETOURS_ARM)
    ".thumb\n"
#elif defined(DETOURS_MIPS64)
    ".set push\n.set noreorder\n"
#endif
    ".p2align 2\n"
#ifdef _DARWIN
    ".globl _notifyInteriorTarget\n_notifyInteriorTarget:\n"
#else
    ".globl notifyInteriorTarget\n.type notifyInteriorTarget,%function\n"
#if defined(DETOURS_ARM)
    ".thumb_func\n"
#endif
    "notifyInteriorTarget:\n"
#endif
#if defined(DETOURS_X86)
    "push %ebp\nmov $1234, %ebp\nmov 8(%esp), %eax\nadd $1, %eax\nsub $40, %esp\nmov %esp, %edx\n"
    "fld1\n"
#ifdef __SSE__
    "movl $0x3f800000, 32(%esp)\nmovss 32(%esp), %xmm7\nstmxcsr 32(%esp)\n"
#endif
#ifdef __AVX__
    "vinsertf128 $1, %xmm7, %ymm7, %ymm7\n"
#endif
    ".set regOffset, 0\n.irp reg,eax,ecx,edx,ebx,esp,ebp,esi,edi\n"
    "mov %\\reg, regOffset(%esp)\n.set regOffset, regOffset+4\n.endr\n"
#elif defined(DETOURS_X64)
    "push %rbp\nmov $1234, %ebp\nsub $128, %rsp\nmov %rsp, %rdx\nmovl $12345, -8(%rsp)\nlea 1(%rdi), %eax\n"
#ifdef __AVX__
    "pcmpeqd %xmm7, %xmm7\nvinsertf128 $1, %xmm7, %ymm7, %ymm7\n"
#endif
    ".rept 8\nfld1\n.endr\n"
    ".set regOffset, 0\n.irp reg,rax,rcx,rdx,rbx,rsp,rbp,rsi,rdi,r8,r9,r10,r11,r12,r13,r14,r15\n"
    "mov %\\reg, regOffset(%rsp)\n.set regOffset, regOffset+8\n.endr\n"
#elif defined(DETOURS_ARM)
    "push {r4, r11, r12, lr}\nsub sp, #64\nmov r2, sp\nadds r0, #1\nmov.w r11, #123\nmov.w r12, #124\n"
    "mov.w r1, #0x000a0000\nmsr APSR_g, r1\n"
    "vmrs r3, fpscr\n"
    ".irp reg,0,1,2,3,4,5,6,7,8,9,10,11,12\nstr r\\reg, [sp, #(4*\\reg)]\n.endr\n"
#elif defined(DETOURS_ARM64)
    "stp x29, x30, [sp, #-16]!\nsub sp, sp, #256\nmov x2, sp\nadd w0, w0, #1\nmov x16, #116\nmov x17, #117\n"
    "movi v31.16b, #42\nmrs x4, fpsr\nmrs x5, fpcr\n"
#if DETOURS_NOTIFY_ARM64_RED_ZONE
    "mov w3, #1234\nstur w3, [sp, #-8]\n"
#endif
    ".irp reg,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30\n"
    "str x\\reg, [sp, #(8*\\reg)]\n.endr\n"
    "cmp x16, #116\n"
#elif defined(DETOURS_MIPS64)
    "daddiu $sp, $sp, -272\nsd $ra, 264($sp)\nmove $6, $sp\naddiu $4, $4, 1\n.set noat\n"
    "addiu $8, $zero, 42\ndmtc1 $8, $f0\ncfc1 $9, $31\n"
    "addiu $11, $zero, 43\nmthi $8\nmtlo $11\n"
    ".irp reg,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,28,30,31\n"
    "sd $\\reg, (8*\\reg)($sp)\n.endr\n"
#elif defined(DETOURS_LOONGARCH64)
    "addi.d $sp, $sp, -272\nst.d $ra, $sp, 264\nmove $a2, $sp\naddi.w $a0, $a0, 1\n"
    "addi.d $a3, $zero, 42\nmovgr2fr.d $f8, $a3\nmovfcsr2gr $a4, $fcsr0\n"
    "addi.d $a5, $zero, 1\nmovgr2cf $fcc0, $a5\n"
    ".irp reg,1,2,4,5,6,7,8,9,10,11,13,14,15,16,17,18,19,20,22,23,24,25,26,27,28,29,30,31\n"
    "st.d $r\\reg, $sp, (8*\\reg)\n.endr\n"
#endif
#if defined(DETOURS_X86) || defined(DETOURS_X64)
    "std\n"
#endif
#ifdef _DARWIN
    ".globl _notifyInteriorSite\n_notifyInteriorSite:\n"
#else
    ".globl notifyInteriorSite\n.type notifyInteriorSite,%function\n"
#if defined(DETOURS_ARM)
    ".thumb_func\n"
#endif
    "notifyInteriorSite:\n"
#endif
#if defined(DETOURS_X86) || defined(DETOURS_X64)
    "add $2, %eax\n.rept 12\nnop\n.endr\nadd $3, %eax\n"
#if defined(DETOURS_X86)
    "pushf\npop %ecx\n"
    "cld\ntest $0x400, %ecx\njnz 1f\nmov $-1, %eax\n1:\n"
    "sub $4, %esp\nfistpl (%esp)\npop %ecx\ncmp $1, %ecx\nje 2f\nfnclex\nmov $-1, %eax\n2:\n"
#ifdef __SSE__
    "movss %xmm7, 36(%esp)\ncmpl $0x3f800000, 36(%esp)\njne 3f\n"
    "stmxcsr 36(%esp)\nmov 36(%esp), %ecx\ncmp 32(%esp), %ecx\nje 4f\n"
    "3:\nldmxcsr 32(%esp)\nmov $-1, %eax\n4:\n"
#endif
#ifdef __AVX__
    "vextractf128 $1, %ymm7, %xmm7\nmovss %xmm7, 36(%esp)\n"
    "cmpl $0x3f800000, 36(%esp)\nje 5f\nmov $-1, %eax\n5:\nvzeroupper\n"
#endif
    "add $40, %esp\npop %ebp\nret\n"
#else
    "lea -128(%rsp), %rsp\npushfq\npop %rcx\nlea 128(%rsp), %rsp\n"
    "cld\ntest $0x400, %ecx\njz .LnotifyInteriorBadState\n"
    "cmpl $12345, -8(%rsp)\njne .LnotifyInteriorBadState\n"
#ifdef __AVX__
    "vextractf128 $1, %ymm7, -32(%rsp)\ncmpl $-1, -32(%rsp)\njne .LnotifyInteriorBadState\n"
#endif
    ".rept 8\nfistpl -16(%rsp)\n"
#ifdef __APPLE__
    "cmpl $$1, -16(%rsp)\n"
#else
    "cmpl $1, -16(%rsp)\n"
#endif
    "jne .LnotifyInteriorBadState\n.endr\n"
    "jmp .LnotifyInteriorReturn\n.LnotifyInteriorBadState:\nfninit\nmov $-1, %eax\n"
    ".LnotifyInteriorReturn:\nadd $128, %rsp\npop %rbp\nret\n"
#endif
#elif defined(DETOURS_ARM)
    "adds r0, #2\n.rept 6\nnop\n.endr\nadds r0, #3\n"
    "vmrs r1, fpscr\ncmp r1, r3\nbeq 1f\nvmsr fpscr, r3\nb 2f\n"
    "1:\nmrs r1, APSR\nand r1, r1, #0x000f0000\ncmp r1, #0x000a0000\nbeq 3f\n"
    "2:\nmov.w r0, #-1\n3:\nadd sp, #64\npop {r4, r11, r12, pc}\n"
#elif defined(DETOURS_ARM64)
    "add w0, w0, #2\n.rept 3\nnop\n.endr\nb.ne 1f\n"
    "umov w3, v31.b[15]\ncmp w3, #42\nb.ne 1f\nmrs x3, fpsr\ncmp x3, x4\nb.ne 1f\n"
    "mrs x3, fpcr\ncmp x3, x5\nb.ne 1f\n"
    "cmp x16, #116\nb.ne 1f\ncmp x17, #117\nb.ne 1f\n"
#if DETOURS_NOTIFY_ARM64_RED_ZONE
    "ldur w3, [sp, #-8]\ncmp w3, #1234\nb.ne 1f\n"
#endif
    "add w0, w0, #3\nb 2f\n1:\nmov w0, #-1\n"
    "2:\nadd sp, sp, #256\nldp x29, x30, [sp], #16\nret\n"
#elif defined(DETOURS_MIPS64)
    "addiu $4, $4, 2\nnop\naddiu $2, $4, 3\n"
    "dmfc1 $10, $f0\nbne $10, $8, 1f\nnop\ncfc1 $10, $31\nbne $10, $9, 1f\nnop\n"
    "mfhi $10\nbne $10, $8, 1f\nnop\nmflo $10\nbeq $10, $11, 2f\nnop\n"
    "1:\nctc1 $9, $31\naddiu $2, $zero, -1\n"
    "2:\nld $ra, 264($sp)\ndaddiu $sp, $sp, 272\njr $ra\nnop\n.set pop\n"
#elif defined(DETOURS_LOONGARCH64)
    "addi.w $a0, $a0, 2\naddi.w $a0, $a0, 3\n"
    "movfr2gr.d $t1, $f8\nbne $t1, $a3, 1f\nmovcf2gr $t1, $fcc0\nbne $t1, $a5, 1f\n"
    "movfcsr2gr $t1, $fcsr0\nbeq $t1, $a4, 2f\n"
    "1:\nmovgr2fcsr $fcsr0, $a4\naddi.d $a0, $zero, -1\n"
    "2:\nld.d $ra, $sp, 264\naddi.d $sp, $sp, 272\njr $ra\n"
#endif
#ifndef _DARWIN
    ".size notifyInteriorTarget, .-notifyInteriorTarget\n.popsection\n"
#endif
);

struct InteriorContext {
	unsigned calls;
	ULONG_PTR observed;
	bool registersValid;
};

static BOOL WINAPI notifyInterior(PDETROUS_HOOK_NOTIFY_INFO_STRCUT info)
{
#if defined(DETOURS_X86) || defined(DETOURS_X64)
	ULONG_PTR flags;
	asm volatile("pushf; pop %0; cld" : "=r"(flags) : : "cc", "memory");
#endif
	auto context = static_cast<InteriorContext*>(info->pContext);
#if defined(DETOURS_X86)
	auto value = static_cast<ULONG_PTR*>(info->pEAX);
	const PVOID registers[] = {info->pEAX, info->pECX, info->pEDX, info->pEBX, info->pESP,
		info->pEBP, info->pESI, info->pEDI};
	auto expected = static_cast<const ULONG_PTR*>(info->ESP);
	const unsigned stackAlias = 2;
#elif defined(DETOURS_X64)
	auto value = static_cast<ULONG_PTR*>(info->pRAX);
	const PVOID registers[] = {info->pRAX, info->pRCX, info->pRDX, info->pRBX, info->pRSP, info->pRBP,
		info->pRSI, info->pRDI, info->pR8, info->pR9, info->pR10, info->pR11, info->pR12, info->pR13,
		info->pR14, info->pR15};
	auto expected = static_cast<const ULONG_PTR*>(info->RSP);
	const unsigned stackAlias = 2;
#elif defined(DETOURS_ARM)
	auto value = static_cast<ULONG_PTR*>(info->pR0);
	const PVOID registers[] = {info->pR0, info->pR1, info->pR2, info->pR3, info->pR4, info->pR5,
		info->pR6, info->pR7, info->pR8, info->pR9, info->pR10, info->pR11, info->pR12};
	auto expected = static_cast<const ULONG_PTR*>(info->SP);
	const unsigned stackAlias = 2;
#elif defined(DETOURS_ARM64)
	auto value = static_cast<ULONG_PTR*>(info->pX0);
	const PVOID registers[] = {info->pX0, info->pX1, info->pX2, info->pX3, info->pX4, info->pX5,
		info->pX6, info->pX7, info->pX8, info->pX9, info->pX10, info->pX11, info->pX12, info->pX13,
		info->pX14, info->pX15, info->pX16, info->pX17, info->pX18, info->pX19, info->pX20, info->pX21,
		info->pX22, info->pX23, info->pX24, info->pX25, info->pX26, info->pX27, info->pX28, info->pX29,
		info->pX30};
	auto expected = static_cast<const ULONG_PTR*>(info->SP);
	const unsigned stackAlias = 2;
#else
	auto value = static_cast<ULONG_PTR*>(info->pGpr[4]);
	auto &registers = info->pGpr;
	auto expected = static_cast<const ULONG_PTR*>(info->SP);
	const unsigned stackAlias = 6;
#endif
	context->registersValid = registers[stackAlias] &&
		*static_cast<const ULONG_PTR*>(registers[stackAlias]) == reinterpret_cast<ULONG_PTR>(expected);
	for (unsigned reg = 0; context->registersValid && reg < sizeof(registers) / sizeof(registers[0]); ++reg) {
#if defined(DETOURS_MIPS64) || defined(DETOURS_LOONGARCH64)
#if defined(DETOURS_MIPS64)
		const bool unavailable = reg == 0 || reg == 25 || reg == 26 || reg == 27 || reg == 29;
#else
		const bool unavailable = reg == 0 || reg == 3 || reg == 12 || reg == 21;
#endif
		if (unavailable) {
			context->registersValid = registers[reg] == nullptr;
			continue;
		}
#endif
		if (!registers[reg] || *static_cast<const ULONG_PTR*>(registers[reg]) != expected[reg]) {
			std::cerr << "Interior notify register slot " << reg << " mismatch\n";
			context->registersValid = false;
		}
	}
	++context->calls;
#if defined(DETOURS_X86) || defined(DETOURS_X64)
	context->registersValid &= (flags & 0x400) == 0;
#endif
#if defined(DETOURS_X86)
	auto frame = reinterpret_cast<ULONG_PTR>(__builtin_frame_address(0));
	asm volatile("" : "+r"(frame));
	context->registersValid &= (frame + 2 * sizeof(ULONG_PTR)) % 16 == 0;
#endif
	context->observed = *value;
	*value = 20;
#ifdef DETOURS_ARM64
	asm volatile("movi v31.16b, #7\nmrs x9, fpsr\neor x9, x9, #0x8000000\nmsr fpsr, x9\n"
		"mrs x9, fpcr\neor x9, x9, #0x400000\nmsr fpcr, x9" ::: "v31", "x9");
#elif defined(DETOURS_X86)
	asm volatile("fninit" ::: "st", "st(1)", "st(2)", "st(3)", "st(4)", "st(5)", "st(6)", "st(7)");
#ifdef __SSE__
	asm volatile("xorps %%xmm7, %%xmm7" ::: "xmm7");
	unsigned int mxcsr;
	asm volatile("stmxcsr %0" : "=m"(mxcsr));
	mxcsr ^= 0x20;
	asm volatile("ldmxcsr %0" : : "m"(mxcsr));
#endif
#ifdef __AVX__
	asm volatile("vzeroupper" ::: "xmm7");
#endif
#elif defined(DETOURS_X64)
	int callbackValue;
	asm volatile("fld1; fistpl %0" : "=m"(callbackValue) : : "st");
	context->registersValid &= callbackValue == 1;
#ifdef __AVX__
	asm volatile("vzeroupper" ::: "xmm7");
#endif
#elif defined(DETOURS_ARM)
	unsigned int status;
	asm volatile("vmrs %0, fpscr\neor %0, %0, #0x8000000\nvmsr fpscr, %0" : "=&r"(status));
	asm volatile("msr APSR_g, %0" : : "r"(0) : "cc");
#elif defined(DETOURS_MIPS64)
	unsigned int status;
	asm volatile("dmtc1 $zero, $f0\ncfc1 %0, $31\nxori %0, %0, 4\nctc1 %0, $31\n"
		"mthi $zero\nmtlo $zero" : "=&r"(status) : : "$f0", "hi", "lo");
#elif defined(DETOURS_LOONGARCH64)
	unsigned int status, mask;
	asm volatile("movgr2fr.d $f8, $zero\nmovgr2cf $fcc0, $zero\nmovfcsr2gr %0, $fcsr0\n"
		"lu12i.w %1, 16\nxor %0, %0, %1\nmovgr2fcsr $fcsr0, %0"
		: "=&r"(status), "=&r"(mask) : : "$f8", "$fcc0");
#endif
	return TRUE;
}

static bool checkInteriorNotify()
{
	InteriorContext context = {};
	PVOID site = reinterpret_cast<PVOID>(notifyInteriorSite);
	const auto originalSite = site;
	if (site == reinterpret_cast<PVOID>(notifyInteriorTarget) || notifyInteriorTarget(7) != 13 ||
		DetourTransactionBegin() != NO_ERROR) return false;
	const LONG install = DetourInstallNotify(&site, notifyInterior, &context);
	if (install != NO_ERROR) {
		std::cerr << "Interior notify install failed: " << install << '\n';
		DetourTransactionAbort();
		return false;
	}
	if (DetourTransactionCommit() != NO_ERROR) return false;
#ifdef NOTIFY_TEST_CPUID_FAULTING
	const bool cpuidDisabled = syscall(SYS_arch_prctl, ARCH_SET_CPUID, 0UL) == 0;
#endif
	const int hookedResult = notifyInteriorTarget(7);
#ifdef NOTIFY_TEST_CPUID_FAULTING
	if (cpuidDisabled && syscall(SYS_arch_prctl, ARCH_SET_CPUID, 1UL) != 0) return false;
#endif
	const bool intercepted = hookedResult == 25 && context.calls == 1 &&
		context.observed == 8 && context.registersValid;
	if (!intercepted) {
		std::cerr << "Interior notify returned " << hookedResult << " with " << context.calls
			<< " callbacks and observed value " << context.observed << '\n';
	}
	if (DetourTransactionBegin() != NO_ERROR) return false;
	if (DetourUnInstallNotify(&site, notifyInterior) != NO_ERROR) {
		DetourTransactionAbort();
		return false;
	}
	return DetourTransactionCommit() == NO_ERROR && intercepted && site == originalSite &&
		notifyInteriorTarget(7) == 13 && context.calls == 1;
}
#if defined(_LINUX) && defined(DETOURS_ARM)
extern "C" int invokeNotifyFromArm(int (*target)(int), unsigned reserveBytes, unsigned expectedCleanup);

asm(".pushsection .text\n.arm\n.p2align 2\n"
    ".globl invokeNotifyFromArm\n.type invokeNotifyFromArm,%function\ninvokeNotifyFromArm:\n"
    "push {r4-r6, lr}\nmov r4, sp\nsub sp, sp, r1\nadd r5, sp, r2\nmov r6, r0\n"
    "mov r0, #7\nmov r1, #0x000a0000\nmsr APSR_g, r1\nblx r6\n"
    "cmp sp, r5\nmov sp, r4\naddne r0, r0, #200\n"
    "mrs r1, APSR\nand r1, r1, #0x000f0000\ncmp r1, #0x000a0000\n"
    "addne r0, r0, #100\npop {r4-r6, pc}\n"
    ".size invokeNotifyFromArm, .-invokeNotifyFromArm\n.thumb\n.popsection\n");

static BOOL CALLBACK blockNotifyFromArm(PDETROUS_HOOK_NOTIFY_INFO_STRCUT)
{
	asm volatile("msr APSR_g, %0" : : "r"(0) : "cc");
	return FALSE;
}

static bool checkNotifyArmInterworking()
{
	const auto original = reinterpret_cast<PVOID>(notifyInteriorTarget);
	PVOID site = original;
	for (const USHORT stackBytes : {0, 16, 504}) {
		if (invokeNotifyFromArm(notifyInteriorTarget, stackBytes, 0) != 13 ||
			DetourNotifyTransactionBegin() != NO_ERROR) return false;
		if (DetourInstallNotifyEx(&site, blockNotifyFromArm, nullptr, stackBytes) != NO_ERROR) {
			DetourNotifyTransactionAbort();
			return false;
		}
		if (DetourNotifyTransactionCommit() != NO_ERROR) return false;
		const int blocked = invokeNotifyFromArm(notifyInteriorTarget, stackBytes, stackBytes);
		if (DetourNotifyTransactionBegin() != NO_ERROR) return false;
		if (DetourUnInstallNotify(&site, blockNotifyFromArm) != NO_ERROR) {
			DetourNotifyTransactionAbort();
			return false;
		}
		if (DetourNotifyTransactionCommit() != NO_ERROR || site != original || blocked != 7 ||
			invokeNotifyFromArm(notifyInteriorTarget, stackBytes, 0) != 13) return false;
	}
	return true;
}
#endif
#if defined(_LINUX) && defined(DETOURS_ARM64)
extern "C" int invokeNotifyFromArm64(int (*target)(int), unsigned reserveBytes, unsigned expectedCleanup);

asm(".pushsection .text\n.p2align 2\n"
    ".globl invokeNotifyFromArm64\n.type invokeNotifyFromArm64,%function\ninvokeNotifyFromArm64:\n"
    "stp x19, x20, [sp, #-32]!\nstr x30, [sp, #16]\nmov x19, sp\n"
    "sub sp, sp, x1\nadd x20, sp, x2\nmov x9, x0\nmov w0, #7\nblr x9\n"
    "cmp sp, x20\nmov sp, x19\nb.eq 1f\nmov w0, #-1\n"
    "1:\nldr x30, [sp, #16]\nldp x19, x20, [sp], #32\nret\n"
    ".size invokeNotifyFromArm64, .-invokeNotifyFromArm64\n.popsection\n");

static BOOL CALLBACK blockNotifyFromArm64(PDETROUS_HOOK_NOTIFY_INFO_STRCUT)
{
	return FALSE;
}

static BOOL CALLBACK incrementNotifyFromArm64(PDETROUS_HOOK_NOTIFY_INFO_STRCUT info)
{
	++*static_cast<ULONG_PTR *>(info->pParam1);
	return TRUE;
}

static bool checkNotifyArm64PageEnd()
{
	const auto pageSize = static_cast<size_t>(getpagesize());
	auto mapping = static_cast<PBYTE>(mmap(nullptr, 2 * pageSize, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
	if (mapping == MAP_FAILED) return false;
	auto instruction = reinterpret_cast<ULONG *>(mapping + pageSize - sizeof(ULONG));
	constexpr ULONG returnInstruction = 0xd65f03c0;
	bool valid = mprotect(mapping, pageSize, PROT_READ | PROT_WRITE) == 0;
	if (valid) {
		*instruction = returnInstruction;
		valid = mprotect(mapping, pageSize, PROT_READ | PROT_EXEC) == 0;
		if (valid) __builtin___clear_cache(reinterpret_cast<char *>(instruction), reinterpret_cast<char *>(instruction + 1));
	}
	using Entry = int (*)(int);
	Entry volatile invoke = reinterpret_cast<Entry>(instruction);
	PVOID site = instruction;
	if (valid && invoke(7) == 7 && DetourNotifyTransactionBegin() == NO_ERROR) {
		const auto install = DetourInstallNotify(&site, incrementNotifyFromArm64);
		valid = DetourNotifyTransactionCommit() == NO_ERROR && install == NO_ERROR;
		if (valid) {
			const bool redirected = site != instruction && *instruction != returnInstruction && invoke(7) == 8;
			if (DetourNotifyTransactionBegin() != NO_ERROR) return false;
			const auto uninstall = DetourUnInstallNotify(&site, incrementNotifyFromArm64);
			if (DetourNotifyTransactionCommit() != NO_ERROR || uninstall != NO_ERROR) return false;
			valid = redirected && site == instruction && *instruction == returnInstruction && invoke(7) == 7;
		}
	} else {
		valid = false;
	}
	return munmap(mapping, 2 * pageSize) == 0 && valid;
}

static bool checkNotifyArm64StackCleanup()
{
	const auto original = reinterpret_cast<PVOID>(notifyInteriorTarget);
	PVOID site = original;
	constexpr int maxCleanup = (0xfff - 16 - DETOURS_NOTIFY_ARM64_RED_ZONE) & ~15;
	for (const USHORT stackBytes : {0, 16, maxCleanup}) {
		if (invokeNotifyFromArm64(notifyInteriorTarget, stackBytes, 0) != 13 ||
			DetourNotifyTransactionBegin() != NO_ERROR) return false;
		if (DetourInstallNotifyEx(&site, blockNotifyFromArm64, nullptr, stackBytes) != NO_ERROR) {
			DetourNotifyTransactionAbort();
			return false;
		}
		if (DetourNotifyTransactionCommit() != NO_ERROR) return false;
		const int blocked = invokeNotifyFromArm64(notifyInteriorTarget, stackBytes, stackBytes);
		if (DetourNotifyTransactionBegin() != NO_ERROR) return false;
		if (DetourUnInstallNotify(&site, blockNotifyFromArm64) != NO_ERROR) {
			DetourNotifyTransactionAbort();
			return false;
		}
		if (DetourNotifyTransactionCommit() != NO_ERROR || site != original || blocked != 7 ||
			invokeNotifyFromArm64(notifyInteriorTarget, stackBytes, 0) != 13) return false;
	}
	return true;
}
#endif
#ifdef NOTIFY_TEST_CPUID_FAULTING
static bool checkFirstNotifyInstallWithCpuidDisabled()
{
	if (DetourTransactionBegin() != NO_ERROR) return false;
	if (syscall(SYS_arch_prctl, ARCH_SET_CPUID, 0UL) != 0) {
		std::cout << "Skipping first-install CPUID faulting check: kernel did not disable CPUID\n";
		return DetourTransactionAbort() == NO_ERROR;
	}
	InteriorContext context = {};
	const auto originalSite = reinterpret_cast<PVOID>(notifyInteriorSite);
	PVOID site = originalSite;
	const LONG result = DetourInstallNotify(&site, notifyInterior, &context);
	const long cpuidState = syscall(SYS_arch_prctl, ARCH_GET_CPUID, 0UL);
	const long restored = syscall(SYS_arch_prctl, ARCH_SET_CPUID, 1UL);
	const LONG aborted = DetourTransactionAbort();
	return result == ERROR_INVALID_OPERATION && cpuidState == 0 && restored == 0 &&
		aborted == NO_ERROR && site == originalSite && notifyInteriorTarget(7) == 13 && context.calls == 0;
}
#endif
#endif
#if defined(DETOURS_MIPS64) || defined(DETOURS_LOONGARCH64)
static bool notifyRegistersValid = false;
#endif

BOOL WINAPI DetoursHookNoitfy(_In_ PDETROUS_HOOK_NOTIFY_INFO_STRCUT  pInfo)
{
	std::string str_context = (char*)(ULONG_PTR)pInfo->pContext;

	if (str_context.find("test1_notify") != -1)
	{
#ifdef NOTIFY_TEST_ENTRY_PARAMS
		++test1NotifyCalls;
		const PVOID params[] = {
			pInfo->pParam1, pInfo->pParam2, pInfo->pParam3, pInfo->pParam4,
			pInfo->pParam5, pInfo->pParam6, pInfo->pParam7, pInfo->pParam8,
			pInfo->pParam9, pInfo->pParam10, pInfo->pParam11, pInfo->pParam12,
			pInfo->pParam13, pInfo->pParam14, pInfo->pParam15, pInfo->pParam16
		};
		test1ParamsValid = true;
#if defined(DETOURS_X86)
		test1ParamsValid = pInfo->pESP && *static_cast<const ULONG_PTR*>(pInfo->pESP) ==
			reinterpret_cast<ULONG_PTR>(pInfo->ESP) && pInfo->pEBP == static_cast<ULONG_PTR*>(pInfo->ESP) - 1;
#elif defined(DETOURS_X64)
		const auto* savedFramePointer = static_cast<ULONG_PTR*>(pInfo->RSP) - 1;
#ifndef _WIN32
		savedFramePointer -= 16;
#endif
		test1ParamsValid = pInfo->pRSP && *static_cast<const ULONG_PTR*>(pInfo->pRSP) ==
			reinterpret_cast<ULONG_PTR>(pInfo->RSP) && pInfo->pRBP == savedFramePointer;
#endif
		for (int index = 0; index < 16; ++index) {
#if defined(_DARWIN) && defined(DETOURS_ARM64)
			if (index >= 8) {
				if (params[index] || !pInfo->SP || static_cast<const int*>(pInfo->SP)[index - 8] != index + 1) {
					test1ParamsValid = false;
					break;
				}
				continue;
			}
#endif
			if (!params[index] || *static_cast<const int*>(params[index]) != index + 1) {
				test1ParamsValid = false;
				break;
			}
		}
#endif
		std::cout << "DetoursHookNoitfy called,context=" << str_context
			<< ",i1=" << *(int*)pInfo->pParam1
#if !defined(_DARWIN) || !defined(DETOURS_ARM64)
			<< ",i16=" << *(int*)pInfo->pParam16
#endif
			<< std::endl;

#if defined(DETOURS_MIPS64) || defined(DETOURS_LOONGARCH64)
#if defined(DETOURS_MIPS64)
		const unsigned returnRegister = 31;
		const unsigned scratchRegister = 25;
#else
		const unsigned returnRegister = 1;
		const unsigned scratchRegister = 12;
#endif
		notifyRegistersValid = pInfo->SP && pInfo->pGpr[returnRegister] &&
			*static_cast<ULONG_PTR*>(pInfo->pGpr[returnRegister]) &&
			!pInfo->pGpr[0] && !pInfo->pGpr[scratchRegister] &&
			pInfo->pGpr[4] == pInfo->pParam1 && pInfo->pGpr[11] == pInfo->pParam8 &&
			pInfo->SP == pInfo->pParam9;
		if (notifyRegistersValid) *static_cast<ULONG_PTR*>(pInfo->pGpr[4]) = 10086;
#else
		*(int*)pInfo->pParam1 = 10086;//如果不在函数的起始位置hook的话，一般不能返回阻止(平衡栈，一些析构函数的执行等)，但是修改参数的方式让它失败。
#endif
		
	}
	else if (str_context.find("test2_notify") != -1)
	{
		std::cout << "DetoursHookNoitfy called,context=" << str_context
			<< ",i1=" << *(int*)pInfo->pParam1			
			<< std::endl;
	}
	else if (str_context.find("test3_notify") != -1)
	{

		std::cout << "DetoursHookNoitfy called,context=" << str_context
			<< ",i1=" << *(int*)pInfo->pParam2
			<< std::endl;
	}


	return TRUE;
}


#if defined(DETOURS_MIPS64) || defined(DETOURS_LOONGARCH64)
static BOOL WINAPI blockNotify(PDETROUS_HOOK_NOTIFY_INFO_STRCUT)
{
	return FALSE;
}
#endif

#if defined(DETOURS_X64) && (defined(_LINUX) || defined(_DARWIN))
static __attribute__((noinline)) int notifyFloatingPointTarget(int value)
{
	asm volatile(".rept 16\n nop\n .endr" ::: "memory");
	return value + 1;
}

struct NotifyFloatingPointContext {
	BOOL resume;
	unsigned int calls;
};

static BOOL WINAPI changeNotifyFloatingPointState(PDETROUS_HOOK_NOTIFY_INFO_STRCUT info)
{
	auto* context = static_cast<NotifyFloatingPointContext*>(info->pContext);
	alignas(16) unsigned char state[512];
	asm volatile("fxsave64 %0" : "=m"(state));
	state[2] ^= 0x20;
	state[24] ^= 0x20;
	asm volatile("fxrstor64 %0" : : "m"(state) : "memory");
	++context->calls;
	return context->resume;
}

static bool checkNotifyFloatingPointState()
{
	NotifyFloatingPointContext context = {};
	PVOID target = reinterpret_cast<PVOID>(notifyFloatingPointTarget);
	if (DetourTransactionBegin() != NO_ERROR) return false;
	if (DetourInstallNotify(&target, changeNotifyFloatingPointState, &context) != NO_ERROR) {
		DetourTransactionAbort();
		return false;
	}
	if (DetourTransactionCommit() != NO_ERROR) return false;

	decltype(&notifyFloatingPointTarget) volatile invoke = notifyFloatingPointTarget;
	bool preserved = true;
	for (BOOL resume : {TRUE, FALSE}) {
		context.resume = resume;
		unsigned short x87Before, x87After;
		unsigned int mxcsrBefore, mxcsrAfter;
		asm volatile("fnstsw %0; stmxcsr %1" : "=m"(x87Before), "=m"(mxcsrBefore) : : "memory");
		const int result = invoke(7);
		asm volatile("fnstsw %0; stmxcsr %1" : "=m"(x87After), "=m"(mxcsrAfter) : : "memory");
		preserved &= x87Before == x87After && mxcsrBefore == mxcsrAfter && (!resume || result == 8);
	}
	if (DetourTransactionBegin() != NO_ERROR) return false;
	if (DetourUnInstallNotify(&target, changeNotifyFloatingPointState) != NO_ERROR) {
		DetourTransactionAbort();
		return false;
	}
	return DetourTransactionCommit() == NO_ERROR && preserved && context.calls == 2;
}
#endif

#if defined(HWCAP_LOONGARCH_LSX) && defined(HWCAP_LOONGARCH_LASX)
extern "C" int notifyLoongVectorTarget();
extern "C" int invokeLoongLsx(const void *, void *), invokeLoongLasx(const void *, void *);
extern "C" void clearLoongLsx(const void *), clearLoongLasx(const void *);
asm(".pushsection .text\n.p2align 2\n.globl notifyLoongVectorTarget\n"
    "notifyLoongVectorTarget: addi.d $a0,$zero,7\njirl $zero,$ra,0\n"
    ".macro notify_vector name,load,store\n.globl invokeLoong\\name, clearLoong\\name\n"
    "invokeLoong\\name: addi.d $sp,$sp,-16\nst.d $ra,$sp,0\nst.d $a1,$sp,8\n"
    "bl clearLoong\\name\nbl notifyLoongVectorTarget\nld.d $a1,$sp,8\n"
    ".irp reg,0,7,23\n.word \\store | (\\reg << 15) | (5 << 5) | \\reg\n.endr\n"
    "ld.d $ra,$sp,0\naddi.d $sp,$sp,16\njirl $zero,$ra,0\n"
    "clearLoong\\name:\n.irp reg,0,7,23\n.word \\load | (\\reg << 15) | (4 << 5) | \\reg\n.endr\n"
    "jirl $zero,$ra,0\n.endm\nnotify_vector Lsx,0x2c000000,0x2c400000\n"
    "notify_vector Lasx,0x2c800000,0x2cc00000\n.popsection\n");

struct LoongVectorContext {
	BOOL resume;
	unsigned calls;
	void (*clear)(const void *);
};

static BOOL CALLBACK clearNotifyVectors(PDETROUS_HOOK_NOTIFY_INFO_STRCUT info)
{
	auto context = static_cast<LoongVectorContext *>(info->pContext);
	alignas(32) static const unsigned char zero[24][32] = {};
	++context->calls;
	context->clear(zero);
	return context->resume;
}

static bool checkLoongNotifyVectors(bool wide)
{
	alignas(32) unsigned char input[24][32], output[24][32] = {};
	for (unsigned reg = 0; reg < 24; ++reg)
		for (unsigned byte = 0; byte < 32; ++byte) input[reg][byte] = 1 + byte + reg;
	const auto invoke = wide ? invokeLoongLasx : invokeLoongLsx;
	const auto check = [&](int expected) {
		std::memset(output, 0, sizeof(output));
		if (invoke(input, output) != expected) return false;
		for (unsigned reg : {0u, 7u, 23u}) {
			if (std::memcmp(input[reg], output[reg], wide ? 32 : 16)) return false;
		}
		return true;
	};
	LoongVectorContext context{TRUE, 0, wide ? clearLoongLasx : clearLoongLsx};
	PVOID site = reinterpret_cast<PVOID>(notifyLoongVectorTarget);
	if (!check(7) || DetourTransactionBegin() || DetourInstallNotify(&site, clearNotifyVectors, &context) ||
	    DetourTransactionCommit()) return false;
	const bool resumed = check(7);
	context.resume = FALSE;
	const bool blocked = check(0);
	if (DetourTransactionBegin() || DetourUnInstallNotify(&site, clearNotifyVectors) ||
	    DetourTransactionCommit()) return false;
	return check(7) && context.calls == 2 && resumed && blocked;
}
#endif

//s_rceCopyTable
int main()
{
#if defined(HWCAP_LOONGARCH_LSX) && defined(HWCAP_LOONGARCH_LASX)
	const auto hwcap = getauxval(AT_HWCAP);
	for (bool wide : {false, true}) {
		if (!(hwcap & (wide ? HWCAP_LOONGARCH_LASX : HWCAP_LOONGARCH_LSX))) continue;
		if (!checkLoongNotifyVectors(wide)) {
			std::cerr << "Notify changed " << (wide ? "LASX" : "LSX") << " register state\n";
			return 1;
		}
		std::cout << "PASS: Notify " << (wide ? "LASX" : "LSX") << " register state\n";
	}
#endif
#ifdef DETOURS_TEST_NOTIFY_ASM_PARITY
	if (!checkNotifyTrampolineParity()) {
		std::cerr << "Notify assembly differs from the embedded trampoline bytes\n";
		return 1;
	}
#endif
#ifdef NOTIFY_TEST_CPUID_FAULTING
	if (!checkFirstNotifyInstallWithCpuidDisabled()) {
		std::cerr << "First Notify install did not reject disabled CPUID\n";
		return 1;
	}
#endif
	if (SkipJump(nullptr) != nullptr) {
		std::cerr << "SkipJump did not preserve a null pointer\n";
		return 1;
	}
#if defined(DETOURS_ARM)
	if (SkipJump(reinterpret_cast<UCHAR*>(ULONG_PTR{1})) != nullptr) {
		std::cerr << "SkipJump did not reject an empty Thumb address\n";
		return 1;
	}
	alignas(4) UINT16 thumbVeneer[] = {0xf241, 0x2c35, 0xf6ca, 0x3ccd, 0x4760};
	const auto thumbEntry = reinterpret_cast<UCHAR*>(reinterpret_cast<ULONG_PTR>(thumbVeneer) | 1);
	if (SkipJump(thumbEntry) != reinterpret_cast<UCHAR*>(ULONG_PTR{0xabcd1235})) {
		std::cerr << "SkipJump lost the Thumb veneer destination state\n";
		return 1;
	}
	thumbVeneer[1] = 0x2c34;
	if (SkipJump(thumbEntry) != reinterpret_cast<UCHAR*>(ULONG_PTR{0xabcd1234})) {
		std::cerr << "SkipJump changed the ARM veneer destination state\n";
		return 1;
	}
	const auto armEntry = reinterpret_cast<UCHAR*>(thumbVeneer);
	if (SkipJump(armEntry) != armEntry) {
		std::cerr << "SkipJump decoded an ARM-state address as Thumb\n";
		return 1;
	}
#endif
#if defined(DETOURS_X64) && (defined(_LINUX) || defined(_DARWIN))
	if (!checkNotifyFloatingPointState()) {
		std::cerr << "Notify changed the saved x64 floating-point state\n";
		return 1;
	}
#endif
#if defined(_LINUX) || (defined(_DARWIN) && (defined(DETOURS_X64) || defined(DETOURS_ARM64)))
	if (!checkInteriorNotify()) {
		std::cerr << "Interior notify hook check failed\n";
		return 1;
	}
#endif
#if defined(_LINUX) && defined(DETOURS_ARM)
	if (!checkNotifyArmInterworking()) {
		std::cerr << "Notify did not return to its ARM-state caller\n";
		return 1;
	}
#endif
#if defined(_LINUX) && defined(DETOURS_ARM64)
	if (!checkNotifyArm64StackCleanup()) {
		std::cerr << "ARM64 Notify did not restore the expected stack pointer\n";
		return 1;
	}
	if (!checkNotifyArm64PageEnd()) {
		std::cerr << "ARM64 Notify did not support a single instruction at a page boundary\n";
		return 1;
	}
#endif

#if defined(DETOURS_X86)
	std::cout << "x86 start!\n\n";
#elif defined(DETOURS_X64)
	std::cout << "x64 start!\n\n";
#elif defined(DETOURS_ARM)
	std::cout << "arm start!\n\n";
#elif defined(DETOURS_ARM64)
	std::cout << "arm64 start!\n\n";
#endif	

	true_test2 = test2;

	auto true_tmp = &TestClass::call;
	HookTestClass::m_true_call = (Api_hook_testclass_call)true_tmp;

	auto hook_tmp = &HookTestClass::call;	
	UCHAR *hook_call = (UCHAR *)*(&(PVOID&)hook_tmp);

	UCHAR *true_test1_notify = (UCHAR *)test1;
	UCHAR *true_test2_notify = (UCHAR *)true_test2;
	UCHAR *true_test3_notify = (UCHAR *)*(&(PVOID&)true_tmp);
#if defined(__APPLE__) && defined(__arm64e__)
	true_test3_notify = ptrauth_auth_and_resign(true_test3_notify, ptrauth_key_function_pointer,
		ptrauth_type_discriminator(Api_true_testclass_call), ptrauth_key_function_pointer, 0);
	hook_call = ptrauth_auth_and_resign(hook_call, ptrauth_key_function_pointer,
		ptrauth_type_discriminator(Api_hook_testclass_call), ptrauth_key_function_pointer, 0);
#endif

	

	TestClass test_class;

	PVOID rollbackTarget = reinterpret_cast<PVOID>(test1);
	PVOID originalTarget = rollbackTarget;
	PVOID context = const_cast<char *>("test1_notify");
#if defined(_WIN32) && (defined(DETOURS_X86) || defined(DETOURS_X64))
	const BYTE aliasFixture[] = {0xeb, 0, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3};
	auto fixture = static_cast<BYTE *>(VirtualAlloc(nullptr, sizeof(aliasFixture), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
	if (!fixture) return 1;
	memcpy(fixture, aliasFixture, sizeof(aliasFixture));
	DWORD previous = 0;
	PVOID alias = fixture;
	PVOID direct = fixture + 2;
	if (!VirtualProtect(fixture, sizeof(aliasFixture), PAGE_EXECUTE_READ, &previous) ||
		DetourNotifyTransactionBegin() != NO_ERROR) return 1;
	const LONG first = DetourInstallNotify(&alias, DetoursHookNoitfy, context);
	const LONG duplicate = DetourInstallNotify(&direct, DetoursHookNoitfy, context);
	const LONG aborted = DetourNotifyTransactionAbort();
	if (first != NO_ERROR || duplicate != ERROR_INVALID_OPERATION || aborted != NO_ERROR ||
		alias != fixture || direct != fixture + 2 || !VirtualFree(fixture, 0, MEM_RELEASE)) {
		std::cerr << "Notify did not reject two slots resolving to the same entry\n";
		return 1;
	}
#endif
	if (DetourInstallNotify(&rollbackTarget, DetoursHookNoitfy, context) != ERROR_INVALID_OPERATION) {
		std::cerr << "Notify install outside a transaction was not rejected\n";
		return 1;
	}
#if defined(DETOURS_ARM) || defined(DETOURS_ARM64) || defined(DETOURS_MIPS64) || defined(DETOURS_LOONGARCH64)
	if (DetourNotifyTransactionBegin() != NO_ERROR ||
		DetourInstallNotifyEx(&rollbackTarget, DetoursHookNoitfy, context, 0xffff) != ERROR_INVALID_PARAMETER ||
		DetourNotifyTransactionCommit() != NO_ERROR || rollbackTarget != originalTarget) {
		std::cerr << "Invalid Notify stack adjustment changed the target\n";
		return 1;
	}
#endif
	PVOID missingTarget = nullptr;
	const auto ordinaryDetour = reinterpret_cast<PVOID>(test2);
#ifdef _LINUX
	if (DetourNotifyTransactionBegin() != NO_ERROR) return 1;
	rejectNextReadExecute = true;
	const LONG protectionInstall = DetourInstallNotify(&rollbackTarget, DetoursHookNoitfy, context);
	const bool protectionInjected = !rejectNextReadExecute;
	rejectNextReadExecute = false;
	PVOID *protectionFailure = nullptr;
	const LONG protectionCommit = DetourTransactionCommitEx(&protectionFailure);
	if (!protectionInjected || protectionInstall != ERROR_ERRNO_FAIL_BASE + EACCES ||
		protectionCommit != protectionInstall || protectionFailure != &rollbackTarget ||
		rollbackTarget != originalTarget) {
		std::cerr << "Notify executable protection failure did not roll back installation\n";
		return 1;
	}
#endif
	if (DetourNotifyTransactionBegin() != NO_ERROR ||
		DetourInstallNotify(&rollbackTarget, DetoursHookNoitfy, context) != NO_ERROR ||
		DetourAttach(&missingTarget, ordinaryDetour) != ERROR_INVALID_HANDLE ||
		DetourNotifyTransactionCommit() != ERROR_INVALID_HANDLE ||
		rollbackTarget != originalTarget || missingTarget != nullptr) {
		std::cerr << "Ordinary attach failure did not roll back Notify installation\n";
		return 1;
	}
	if (DetourNotifyTransactionBegin() != NO_ERROR ||
		DetourInstallNotifyEx(&rollbackTarget, DetoursHookNoitfy, context, 16) != NO_ERROR ||
		DetourNotifyTransactionAbort() != NO_ERROR || rollbackTarget != originalTarget ||
		DetourNotifyTransactionBegin() != NO_ERROR ||
		DetourInstallNotify(&rollbackTarget, DetoursHookNoitfy, context) != NO_ERROR ||
		DetourNotifyTransactionCommit() != NO_ERROR || rollbackTarget == originalTarget ||
		DetourNotifyTransactionBegin() != NO_ERROR ||
		DetourUnInstallNotify(&rollbackTarget, DetoursHookNoitfy) != NO_ERROR ||
		DetourNotifyTransactionAbort() != NO_ERROR || rollbackTarget == originalTarget) {
		std::cerr << "Notify transaction rollback check failed\n";
		return 1;
	}
	PVOID aliasTarget = rollbackTarget;
	if (DetourNotifyTransactionBegin() != NO_ERROR ||
		DetourUnInstallNotify(&rollbackTarget, DetoursHookNoitfy) != NO_ERROR ||
		DetourAttach(&missingTarget, ordinaryDetour) != ERROR_INVALID_HANDLE ||
		DetourNotifyTransactionCommit() != ERROR_INVALID_HANDLE ||
		rollbackTarget != aliasTarget || missingTarget != nullptr) {
		std::cerr << "Ordinary attach failure did not roll back Notify removal\n";
		return 1;
	}
	if (DetourNotifyTransactionBegin() != NO_ERROR ||
		DetourInstallNotify(&rollbackTarget, DetoursHookNoitfy, context) != ERROR_INVALID_OPERATION ||
		DetourUnInstallNotify(&aliasTarget, DetoursHookNoitfy) != ERROR_INVALID_HANDLE ||
		DetourNotifyTransactionCommit() != NO_ERROR || rollbackTarget != aliasTarget) {
		std::cerr << "Notify accepted a duplicate install or removal through a copied target pointer\n";
		return 1;
	}
	if (DetourNotifyTransactionBegin() != NO_ERROR ||
		DetourUnInstallNotify(&rollbackTarget, DetoursHookNoitfy) != NO_ERROR ||
		DetourUnInstallNotify(&rollbackTarget, DetoursHookNoitfy) != ERROR_INVALID_OPERATION ||
		DetourNotifyTransactionCommit() != ERROR_INVALID_OPERATION || rollbackTarget == originalTarget) {
		std::cerr << "Duplicate Notify removal did not roll back\n";
		return 1;
	}
#ifndef NOTIFY_TEST_ENTRY_PARAMS
	if (DetourNotifyTransactionBegin() != NO_ERROR ||
		DetourUnInstallNotify(&rollbackTarget, DetoursHookNoitfy) != NO_ERROR ||
		DetourNotifyTransactionCommit() != NO_ERROR || rollbackTarget != originalTarget) {
		std::cerr << "Notify removal after rollback failed\n";
		return 1;
	}
#endif
#ifdef NOTIFY_TEST_ENTRY_PARAMS
	decltype(&test1) volatile invokeTest1 = test1;
	if (invokeTest1(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16) != 10221 ||
		!test1ParamsValid ||
#if defined(DETOURS_MIPS64) || defined(DETOURS_LOONGARCH64)
		!notifyRegistersValid ||
#endif
		test1NotifyCalls != 1 || DetourNotifyTransactionBegin() != NO_ERROR ||
		DetourUnInstallNotify(&rollbackTarget, DetoursHookNoitfy) != NO_ERROR ||
#ifdef _WIN32
		DetourNotifyTransactionCommit() != NO_ERROR || rollbackTarget != originalTarget ||
#else
		DetourTransactionCommitEx(nullptr) != NO_ERROR || rollbackTarget != originalTarget ||
#endif
		invokeTest1(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16) != 136 ||
		test1NotifyCalls != 1) {
		std::cerr << "Notify callback check failed\n";
		return 1;
	}
#if defined(DETOURS_MIPS64) || defined(DETOURS_LOONGARCH64)
	if (DetourNotifyTransactionBegin() != NO_ERROR ||
		DetourInstallNotify(&rollbackTarget, blockNotify) != NO_ERROR ||
		DetourNotifyTransactionCommit() != NO_ERROR ||
		invokeTest1(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16) != 0 ||
		DetourNotifyTransactionBegin() != NO_ERROR ||
		DetourUnInstallNotify(&rollbackTarget, blockNotify) != NO_ERROR ||
		DetourNotifyTransactionCommit() != NO_ERROR ||
		invokeTest1(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16) != 136) {
		std::cerr << "Notify blocking check failed\n";
		return 1;
	}
#endif
#endif

//#define TEST_ORG_HOOK

	const auto runBatch = [](const auto& stage, bool commit) {
		if (DetourNotifyTransactionBegin() != NO_ERROR) return false;
		if (DetourUpdateThread(GetCurrentThread()) == NO_ERROR && stage()) {
			return (commit ? DetourNotifyTransactionCommit() : DetourNotifyTransactionAbort()) == NO_ERROR;
		}
		DetourNotifyTransactionAbort();
		return false;
	};
	const auto installBatch = [&] {
#ifdef TEST_ORG_HOOK
		return DetourAttach(&(PVOID&)true_test2, (PVOID)hook_test2) == NO_ERROR &&
			DetourAttach(&(PVOID&)HookTestClass::m_true_call, (PVOID)hook_call) == NO_ERROR;
#else
		return DetourInstallNotify(&(PVOID&)true_test1_notify, DetoursHookNoitfy, (PVOID)"test1_notify") == NO_ERROR &&
			DetourInstallNotify(&(PVOID&)true_test2_notify, DetoursHookNoitfy, (PVOID)"test2_notify") == NO_ERROR &&
			DetourInstallNotify(&(PVOID&)true_test3_notify, DetoursHookNoitfy, (PVOID)"test3_notify") == NO_ERROR;
#endif
	};
#ifndef TEST_ORG_HOOK
	const auto initialFirst = true_test1_notify;
	const auto initialSecond = true_test2_notify;
	const auto initialThird = true_test3_notify;
	if (!runBatch(installBatch, false) || true_test1_notify != initialFirst ||
		true_test2_notify != initialSecond || true_test3_notify != initialThird) {
		std::cerr << "Batch hook install abort changed a target pointer\n";
		return 1;
	}
#endif
	if (!runBatch(installBatch, true)) {
		std::cerr << "Batch hook install failed\n";
		return 1;
	}

	test1(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16);
	test_class.call(10, 20);

	std::cout << "\nunhook\n\n";
	const auto removeBatch = [&] {
#ifdef TEST_ORG_HOOK
		return DetourDetach(&(PVOID&)true_test2, (PVOID)hook_test2) == NO_ERROR &&
			DetourDetach(&(PVOID&)HookTestClass::m_true_call, (PVOID)hook_call) == NO_ERROR;
#else
		return DetourUnInstallNotify(&(PVOID&)true_test1_notify, DetoursHookNoitfy) == NO_ERROR &&
			DetourUnInstallNotify(&(PVOID&)true_test2_notify, DetoursHookNoitfy) == NO_ERROR &&
			DetourUnInstallNotify(&(PVOID&)true_test3_notify, DetoursHookNoitfy) == NO_ERROR;
#endif
	};
#ifndef TEST_ORG_HOOK
	const auto installedFirst = true_test1_notify;
	const auto installedSecond = true_test2_notify;
	const auto installedThird = true_test3_notify;
	if (!runBatch(removeBatch, false) || true_test1_notify != installedFirst ||
		true_test2_notify != installedSecond || true_test3_notify != installedThird) {
		std::cerr << "Batch hook removal abort changed an installed trampoline pointer\n";
		return 1;
	}
#endif
	if (!runBatch(removeBatch, true)) {
		std::cerr << "Batch hook removal failed\n";
		return 1;
	}

	test1(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16);
	test_class.call(10, 20);

	

	std::cout << "\nend!\n";
	return 0;
}
