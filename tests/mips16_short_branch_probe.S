    .text
    .set noreorder
    .option pic0
    .globl _start
_start:
    .ifdef DETOURS_GNU_SIM_N64
    dla $sp,probe_stack_top
    .endif
    jal verify_mips16
    nop
    move $4,$2
    .ifdef DETOURS_GNU_SIM_N64
    break 0x3ff
    .pushsection .bss
    .balign 16
    .space 8192
probe_stack_top:
    .popsection
    .else
    li $2,4001
    syscall
    .endif

    .set mips16
    .set noautoextend
    .macro fixture name, form, opcode, reg:vararg
    .balign 4
    .globl original_\name
    .ent original_\name
original_\name:
    cmpi $4,0
    .if \form == 2
    \opcode\().e \reg 1f
    .else
    \opcode \reg 1f
    .endif
    li $2,1
    jr $31
    nop
    .if \form == 2
    .space 9234
    .endif
1:  li $2,2
    jr $31
    nop
    .end original_\name
    .if \form
    .space 11234
    .endif
    .globl copy_\name
    .ent copy_\name
copy_\name:
    cmpi $4,0
    .if \form
    \opcode\().e \reg 1b
    .else
    \opcode \reg 1b
    .endif
    li $2,1
    jr $31
    nop
    .end copy_\name
    .endm
    .macro group suffix, form
    fixture always\suffix, \form, b
    fixture eqz\suffix, \form, beqz, $4,
    fixture nez\suffix, \form, bnez, $4,
    fixture teqz\suffix, \form, bteqz
    fixture tnez\suffix, \form, btnez
    .endm
    group , 0
    group _widen, 1
    group _extended, 2
    .ifdef DETOURS_GNU_SIM_N64
    .balign 8
    .rept 3
    nop
    .endr
    .globl original_ldpc
    .ent original_ldpc
original_ldpc:
    ld $2,16($pc)
    jr $31
    nop
    .end original_ldpc
    .balign 8
    .dword 0x1234567887654321
    .globl copy_ldpc
    .ent copy_ldpc
copy_ldpc:
    ld.e $2,-8($pc)
    jr $31
    nop
    .end copy_ldpc
    .endif
