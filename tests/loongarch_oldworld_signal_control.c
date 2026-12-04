#define _GNU_SOURCE
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

extern long signal_control_send(long pid, long tid, long signal_number, long number, uint64_t fp_marker);
extern char signal_control_resume[];
extern char signal_control_redirect[];
asm(".pushsection .text\n.p2align 2\n.globl signal_control_send,signal_control_resume\n"
    "signal_control_send: or $a7,$a3,$zero\naddi.d $t1,$zero,291\nmovgr2fr.d $f0,$a4\nsyscall 0\n"
    "signal_control_resume: jirl $zero,$ra,0\n"
    ".globl signal_control_redirect\nsignal_control_redirect: bnez $a0,1f\n"
    "movfr2gr.d $t0,$f0\nbne $t0,$a4,1f\nor $a0,$t1,$zero\njirl $zero,$ra,0\n"
    "1: addi.d $a0,$zero,-1\njirl $zero,$ra,0\n.popsection\n");

static const uint64_t markers[] = {UINT64_C(0x123456789abcdef0), UINT64_C(0x76543210fedcba98)};
static volatile sig_atomic_t delivered, pc_matches, register_matches, fp_matches, offset_matches;

_Static_assert(offsetof(struct sigcontext, sc_scr) + sizeof(uint64_t) <= sizeof(mcontext_t),
               "kernel scratch offset outside libc machine context");

static void observe(int number, siginfo_t *info, void *context)
{
    if (number != SIGUSR1 || !info || info->si_pid != getpid() || !context) return;
    ucontext_t *frame = context;
    const sig_atomic_t index = delivered;
    ++delivered;
    if (index < 0 || index >= 2) return;
    uint64_t at_kernel_offset;
    memcpy(&at_kernel_offset, (const char *)&frame->uc_mcontext + offsetof(struct sigcontext, sc_scr),
           sizeof(at_kernel_offset));
    pc_matches += frame->uc_mcontext.__pc == (uintptr_t)signal_control_resume;
    register_matches += frame->uc_mcontext.__gregs[13] == 291;
    fp_matches += frame->uc_mcontext.__fpregs[0].__val64[0] == markers[index];
    offset_matches += at_kernel_offset == markers[index];
    if (frame->uc_mcontext.__pc == (uintptr_t)signal_control_resume) {
        frame->uc_mcontext.__gregs[13] = 292 + index;
        frame->uc_mcontext.__pc = (uintptr_t)signal_control_redirect;
    }
}

int main(void)
{
    struct sigaction action = {0}, previous;
    action.sa_sigaction = observe;
    action.sa_flags = SA_SIGINFO;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGUSR1, &action, &previous)) {
        perror("sigaction");
        return 1;
    }
    long result = 0;
    unsigned writebacks = 0;
    for (size_t index = 0; index < sizeof(markers) / sizeof(markers[0]); ++index) {
        result = signal_control_send(getpid(), syscall(SYS_gettid), SIGUSR1, SYS_tgkill, markers[index]);
        writebacks += result == (long)(292 + index);
    }
    if (sigaction(SIGUSR1, &previous, 0)) return 1;
    printf("writebacks=%u delivered=%d pc=%d t1=%d f0=%d f0_at_kernel_scr_offset=%d\n", writebacks,
           (int)delivered, (int)pc_matches, (int)register_matches, (int)fp_matches, (int)offset_matches);
    return writebacks != 2 || delivered != 2 || pc_matches != 2 || register_matches != 2 || fp_matches != 2;
}
