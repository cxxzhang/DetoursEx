#define _GNU_SOURCE
#include <asm/hwcap.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/auxv.h>
#include <sys/syscall.h>
#include <unistd.h>

void independent_lbt_step(uint64_t *regs, uint64_t pc, uint64_t *next);

unsigned long __real_getauxval(unsigned long type);

unsigned long __wrap_getauxval(unsigned long type)
{
    unsigned long value = __real_getauxval(type);
    if (type != AT_HWCAP) return value;
    if (getenv("DETOURS_TEST_HIDE_LBT")) return value & ~(unsigned long)HWCAP_LOONGARCH_LBT_X86;
    return value | HWCAP_LOONGARCH_LBT_X86;
}

void latx_bare_uart_puts(const char *message) { (void)message; _exit(1); }
void latx_bare_uart_putc(int character) { (void)character; _exit(1); }

static void emulate(int number, siginfo_t *info, void *context)
{
    uint64_t *pc = (uint64_t *)((char *)context + 0xb0);
    if (number != SIGILL || *pc != (uintptr_t)info->si_addr) _exit(1);
    independent_lbt_step(pc + 1, *pc, pc);
}

__attribute__((constructor)) static void setup(void)
{
    struct {
        void (*handler)(int, siginfo_t *, void *);
        unsigned long flags;
        uint64_t mask;
    } action = {emulate, SA_SIGINFO, 0};
    if (syscall(SYS_rt_sigaction, SIGILL, &action, 0, sizeof(action.mask))) _exit(1);
}
