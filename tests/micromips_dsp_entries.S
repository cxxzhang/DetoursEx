    .text
    .set noreorder
    .option pic0
    .set dsp
    .globl invoke_micro_dsp
    .ent invoke_micro_dsp
invoke_micro_dsp:
    move $25,$4
    move $4,$6
    wrdsp $5,1
    jr $25
    move $5,$0
    .end invoke_micro_dsp

    .ifdef DETOURS_GNU_SIM_N64
    .globl _start
_start:
    li $16,0
loop_pos:
    li $17,0
loop_bypass:
    .macro check name, low, high, bypass
    dla $4,\name
    move $5,$16
    jal invoke_micro_dsp
    move $6,$17
    sltiu $8,$16,32
    bnez $8,1f
    li $9,\low
    li $9,\high
    .if \bypass
    beqz $17,1f
    nop
    li $9,\low
    .endif
1:  bne $2,$9,failed
    nop
    .endm
    check compressed_dsp_pos,13,11,0
    check compressed_dsp_own_slot,4,5,0
    check compressed_dsp_outside,6,4,1
    xori $17,$17,1
    bnez $17,loop_bypass
    nop
    addiu $16,$16,1
    sltiu $8,$16,64
    bnez $8,loop_pos
    nop
    li $4,0
    break 0x3ff
failed:
    li $4,1
    break 0x3ff
    .endif

    .balign 4
    .set micromips
    .globl compressed_dsp_pos
    .ent compressed_dsp_pos
compressed_dsp_pos:
    bposge32 1f
    addiu32 $5,$5,9
    addius5 $5,2
1:  jr16 $31
    addiu32 $2,$5,2
    .end compressed_dsp_pos
    .globl compressed_dsp_own_slot
    .ent compressed_dsp_own_slot
compressed_dsp_own_slot:
    bposge32 1f
1:  addius5 $5,1
    jr16 $31
    addiu32 $2,$5,3
    nop16
    nop16
    .end compressed_dsp_own_slot
    .globl compressed_dsp_outside
    .ent compressed_dsp_outside
compressed_dsp_outside:
    bnez16 $4,1f
    nop16
    bposge32 2f
1:  addiu32 $5,$5,1
    addius5 $5,2
    nop16
    jr16 $31
    addiu32 $2,$5,3
2:  jr16 $31
    addiu32 $2,$5,3
    .end compressed_dsp_outside
