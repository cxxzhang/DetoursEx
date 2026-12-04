    .text
    .set noreorder
#ifdef DETOURS_ENTRY_MICROMIPS
    .set micromips
#else
    .set mips16
#endif
    .globl _start
    .ent _start
_start:
    li $2, 1
    bnez $2, taken
    nop
    break 7
taken:
    break 8
    .end _start
