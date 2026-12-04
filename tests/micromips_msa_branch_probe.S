    .text
    .set noreorder
    .option pic0
    .globl _start
_start:
    jalx probe_branch
    li $4,0
    .ifdef DETOURS_GNU_SIM_N64
    break 0x3ff
    .else
    li $2,5058
    syscall
    .endif

    .balign 4
    .set micromips
    .ent probe_branch
probe_branch:
#ifdef DETOURS_MSA_BRANCH
    .set msa
    DETOURS_MSA_BRANCH $w0,taken
#else
    beq32 $0,$0,taken
#endif
    addiu32 $4,$4,1
    jr16 $31
    addiu32 $4,$4,39
taken:
    jr16 $31
    addiu32 $4,$4,41
    .end probe_branch
