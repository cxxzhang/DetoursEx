    .text
    .set noreorder
    .set nomips16
    .globl _start
_start:
    .macro expected reg, result, address
    .if \address
    dla \reg,\result
    .else
    dli \reg,\result
    .endif
    .endm
    .macro check_slot function, input, result, address=0
    dla $25,\function
    ori $25,$25,1
    jalr $25
    li $4,\input
    expected $8,\result,\address
    bne $2,$8,failed
    nop
    .endm
    check_slot word_slot,0,37
    check_slot word_slot,1,81
    check_slot double_slot,0,0x0000002511223344
    check_slot double_slot,1,0x1020304000000051
    check_slot word_address,0,word_address_data+4,1
    check_slot word_address,1,word_address_data+8,1
    check_slot double_address,0,double_address_data+4,1
    check_slot double_address,1,double_address_data+8,1
    dla $sp,stack_top
    .macro check_generated function, first, second, address=0
    dla $4,\function
    dla $5,generated_delay
    dla $6,generated_standalone
    jal prepare_dual_slot
    nop
    beqz $2,failed
    nop
    dla $25,\function
    ori $25,$25,1
    jal generated_branch
    nop
    expected $8,\first,\address
    bne $6,$8,failed
    nop
    jal generated_standalone
    nop
    expected $8,\second,\address
    bne $6,$8,failed
    nop
    .endm
    check_generated word_slot,37,81
    check_generated double_slot,0x0000002511223344,0x1020304000000051
    check_generated word_address,word_address_data+4,word_address_data+8,1
    check_generated double_address,double_address_data+4,double_address_data+8,1
    move $4,$0
    break 0x3ff
failed:
    li $4,1
    break 0x3ff
generated_branch:
    jr $31
generated_delay:
    nop
generated_standalone:
    nop
    jr $31
    nop
    .pushsection .bss
    .balign 16
    .space 4096
stack_top:
    .popsection

    .set mips16
    .macro dual_slot name, opcode, address=0
    .balign 32
    nop
    .ent \name
\name:
    move $7,$31
    bnez $4,1f
    jal return_only
1:  .if \address
    \opcode $6,$pc,32
    .else
    \opcode $6,32($pc)
    .endif
    jr $7
    move $2,$6
    .end \name
    .balign 32
\name\()_data:
    .word 0x11223344,37,81,0x10203040
    .endm
    dual_slot word_slot,lw
    dual_slot double_slot,ld
    dual_slot word_address,addiu,1
    dual_slot double_address,daddiu,1
    .balign 4
    .ent return_only
return_only:
    jr $31
    nop
    .end return_only
