    .text
    .set noreorder
    .globl _start
_start:
#ifdef DETOURS_COP1X_CONTROL
    dla $8, load_data
    .word 0x4d000000
    mfc1 $8, $f0
    ori $9, $0, 42
    bne $8, $9, failed
    nop
#else
    .word DETOURS_COP_BRANCH
    nop
    b passed
    nop
#endif
passed:
    b exit
    move $4, $0
failed:
    ori $4, $0, 1
exit:
    ori $2, $0, 5058
    syscall
    .balign 4
load_data:
    .word 42
