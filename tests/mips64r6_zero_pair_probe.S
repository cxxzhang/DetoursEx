    .text
    .set noreorder
    .globl _start
_start:
    dla $8,fallthrough
    ori $31,$zero,0x1234
#if DETOURS_ZERO_PAIR == 1
    .word 0x20000003
#elif DETOURS_ZERO_PAIR == 2
    .word 0x60000003
#else
#error Select one of the two zero-register compact encodings
#endif
fallthrough:
    ori $4,$zero,0
    bc check_link
    nop
taken:
    ori $4,$zero,1
check_link:
    beqc $31,$8,wrote_link
    ori $9,$zero,0x1234
    beqc $31,$9,exit_probe
    nop
    ori $4,$4,4
    bc exit_probe
    nop
wrote_link:
    ori $4,$4,2
exit_probe:
    ori $2,$zero,5058
    syscall
