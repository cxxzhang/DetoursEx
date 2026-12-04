    .text
    .set noreorder
    .globl _start
_start:
    dla $25,probe
    ori $25,$25,1
    jalr $25
    daddiu $2,$0,-1
    .if DETOURS_LOAD_BYTES == 0
    dla $8,literal
    .elseif DETOURS_LOAD_BYTES == 4
    dli $8,-2147483611
    .else
    dli $8,0x1020304080000025
    .endif
    xor $4,$2,$8
    sltu $4,$0,$4
    .ifdef DETOURS_GNU_SIM_N64
    break 0x3ff
    .else
    li $2,5058
    syscall
    .endif

    .set mips16
    .balign 32
    .ent probe
probe:
    .if DETOURS_IN_SLOT
    jr $31
    .endif
    .insn
    .hword 0xf020,DETOURS_PC_SUFFIX
    .if !DETOURS_IN_SLOT
    jr $31
    nop
    .endif
    .end probe
    .balign 32
literal:
    .word 0x80000025,0x10203040
