    .text
    .set noreorder
    .set nomips16
    .macro load_address reg, symbol
#ifdef DETOURS_COMPRESSED_O32
    la \reg, \symbol
#else
    dla \reg, \symbol
#endif
    .endm
    .globl _start
_start:
#ifdef DETOURS_RELOCATED_JALX
    .option pic0
    dla $sp, probe_stack_top
    dla $4, original_jalx
#ifdef DETOURS_JALX_FAR
    dli $5,0xffffffffa0010000 + DETOURS_JALX_OFFSET
#else
    dla $5, relocated_jalx + DETOURS_JALX_OFFSET
#endif
#ifdef DETOURS_JALX_REJECT
    jal reject_jalx
    nop
    b exit
    move $4,$2
#endif
    jal prepare_jalx
    nop
    beqz $2, failed
    nop
#if defined(DETOURS_JALX_ACCUM)
    li $4,-1
    li $5,3
    li $6,1
    mthi $6
    mtlo $0
#elif defined(DETOURS_JALX_ALU)
    li $4,0x1234
    li $5,0x7ffffffe
    li $6,3
#elif defined(DETOURS_JALX_WRITE_RA)
    dla $4, return_address
    dla $5, alternate_return - 4
#ifdef DETOURS_JALX_HI_RA
    daddiu $5,$5,4
    mthi $5
#endif
#elif defined(DETOURS_JALX_STORE)
    dla $5, stored_link
#elif defined(DETOURS_JALX_NOP)
    dla $4, return_address
#else
    move $4, $0
#endif
    jr $2
    nop
#ifdef DETOURS_JALX_LOAD
    .balign 8
#endif
original_jalx:
#endif
#ifdef DETOURS_COMPRESSED_INDIRECT
    load_address $25, compressed_target
    ori $25, $25, 1
    jalr $25
#else
    jalx compressed_target
#endif
#ifdef DETOURS_JALX_ACCUM
    DETOURS_JALX_ACCUM $4,$5
#elif defined(DETOURS_JALX_ALU)
    DETOURS_JALX_ALU
#elif defined(DETOURS_JALX_NOP)
    nop
#elif defined(DETOURS_JALX_DADDU)
    daddu $4, $31, $0
#elif defined(DETOURS_JALX_ADJUST)
    daddiu $4,$31,-9
#elif defined(DETOURS_JALX_HI_RA)
    mfhi $31
#elif defined(DETOURS_JALX_LINK_LO)
    mtlo $31
#elif defined(DETOURS_JALX_WRITE_RA)
    daddiu $31,$5,4
#elif defined(DETOURS_JALX_LOAD)
    ld $4,8($31)
#elif defined(DETOURS_JALX_STORE)
    sd $31,0($5)
#else
    move $4, $31
#endif
return_address:
#ifdef DETOURS_JALX_LOAD
    b 1f
    nop
    .dword 0x123456789abcdef0
1:
#elif defined(DETOURS_JALX_STORE)
    ld $4,0($5)
#elif defined(DETOURS_JALX_LINK_LO)
    mflo $4
#endif
#ifdef DETOURS_JALX_WRITE_RA
    b failed
    nop
alternate_return:
#endif
#ifdef DETOURS_JALX_ACCUM
    mfhi $4
    li $8,DETOURS_JALX_HIGH
    bne $4,$8,failed
    mflo $4
    li $8,DETOURS_JALX_LOW
#elif defined(DETOURS_JALX_ALU)
    dli $8,DETOURS_JALX_RESULT
#elif defined(DETOURS_JALX_LOAD)
    dli $8,0x123456789abcdef0
#else
    load_address $8, return_address
#endif
#ifdef DETOURS_JALX_ADJUST
    daddiu $8,$8,-9
#endif
    bne $4, $8, failed
    nop
    addiu $8, $0, 42
    bne $2, $8, failed
    nop
    b exit
    move $4, $0
failed:
    addiu $4, $0, 1
exit:
    .ifdef DETOURS_GNU_SIM_N64
    break 0x3ff
    .else
#ifdef DETOURS_COMPRESSED_O32
    addiu $2, $0, 4001
#else
    addiu $2, $0, 5058
#endif
    syscall
    .endif

#ifdef DETOURS_RELOCATED_JALX
    .balign 8
relocated_jalx:
    .space 128
    .pushsection .bss
    .balign 16
    .space 8192
probe_stack_top:
stored_link:
    .space 8
    .popsection
#endif

#ifdef DETOURS_JALX_REJECT
    .space 0x18000
#elif defined(DETOURS_JALX_DISTANT_CALLEE)
    .space 0x8800
#endif
    .align 2
#ifdef DETOURS_JALX_MICROMIPS
    .set micromips
#else
    .set mips16
#endif
    .ent compressed_target
compressed_target:
    .ifndef DETOURS_PROBE_RETURN_VALUE
    .equ DETOURS_PROBE_RETURN_VALUE, 42
    .endif
    li $2, DETOURS_PROBE_RETURN_VALUE
    jr $31
    nop
    .end compressed_target
