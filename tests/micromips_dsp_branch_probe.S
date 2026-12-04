    .text
    .set noreorder
    .option pic0
    .globl _start
_start:
    .ifdef DETOURS_RELOCATE_DSP
    dla $sp,probe_stack_top
    jal prepare_dsp_copy
    nop
    beqz $2,failed
    nop
    .endif
    li $8,0
loop_pos:
    jalx test_pos
    li $2,0
    sltiu $9,$8,32
    li $10,3
    subu $10,$10,$9
    bne $2,$10,failed
    nop
    .ifdef DETOURS_RELOCATE_DSP
    jalx copy_pos
    li $2,0
    bne $2,$10,failed
    nop
    .endif
    addiu $8,$8,1
    sltiu $9,$8,64
    bnez $9,loop_pos
    nop
    b exit_probe
    li $4,0
failed:
    li $4,1
exit_probe:
    .ifdef DETOURS_GNU_SIM_N64
    break 0x3ff
    .else
    li $2,5058
    syscall
    .endif

    .balign 4
    .set micromips
    .set dsp
    .ent test_pos
test_pos:
    .ifndef DETOURS_SKIP_WRDSP
    wrdsp $8,1
    .endif
    .globl original_dsp_branch
original_dsp_branch:
    bposge32 taken
    addiu32 $2,$2,1
    jr16 $31
    addiu32 $2,$2,1
taken:
    jr16 $31
    addiu32 $2,$2,2
    .end test_pos
    .ifdef DETOURS_RELOCATE_DSP
    .balign 4
    .ent copy_pos
copy_pos:
    wrdsp $8,1
    .globl copied_dsp_branch
copied_dsp_branch:
    nop32
    addiu32 $2,$2,1
    jr16 $31
    addiu32 $2,$2,1
    .end copy_pos
    .pushsection .bss
    .balign 16
    .space 4096
probe_stack_top:
    .popsection
    .endif
