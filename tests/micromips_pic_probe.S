    .text
    .set noreorder
    .globl _start
_start:
    dla $sp,stack_top
    dli $gp,0x1234567887654321
    .macro check_call input, expected, copied=0
    dla $25,caller
    ori $25,$25,1
    dli $4,\input
    .if \copied
    jal generated_prefix
    .else
    jalr $25
    .endif
    nop
    dli $8,\expected
    bne $2,$8,failed
    nop
    dla $8,stack_top
    bne $sp,$8,failed
    nop
    dli $8,0x1234567887654321
    bne $gp,$8,failed
    nop
    .endm
    check_call 34,42
    check_call 0x100000002,0x10000000a
    dla $4,caller
    dla $5,generated_prefix
    jal prepare_pic_prefix
    li $6,4
    beqz $2,failed
    nop
    check_call 34,42,1
    check_call 0x100000002,0x10000000a,1
    .macro check_callback function, target, expected, copied
    dla $25,\function
    ori $25,$25,1
    dla $4,\target
    dli $5,0x100000002
    .if \copied
    jal callback_prefix
    .else
    jalr $25
    .endif
    nop
    dli $8,\expected
    bne $2,$8,failed
    nop
    dla $8,stack_top
    bne $sp,$8,failed
    nop
    dli $8,0x1234567887654321
    bne $gp,$8,failed
    nop
    .endm
    .macro check_callback_pair function, first, second
    dla $4,\function
    dla $5,callback_prefix
    jal prepare_pic_prefix
    li $6,1
    beqz $2,failed
    nop
    .irp copied,0,1
    check_callback \function,standard_callback,\first,\copied
    check_callback \function,micro_callback,\second,\copied
    .endr
    .endm
    check_callback_pair callback_once,0x100000010,0x100000006
    check_callback_pair callback_twice,0x200000012,0x1fffffffe
    move $4,$0
    break 0x3ff
failed:
    li $4,1
    break 0x3ff
    .globl sink
    .ent sink
sink:
    jr $31
    daddiu $2,$4,7
    .end sink
generated_prefix:
    .space 16
    daddiu $25,$25,16
    jr $25
    daddiu $25,$25,-16
callback_prefix:
    .space 4
    daddiu $25,$25,4
    jr $25
    daddiu $25,$25,-4
standard_callback:
    dla $8,standard_callback
    bne $25,$8,failed
    nop
    jr $31
    daddiu $2,$4,7
    .set micromips
    .ent micro_callback
micro_callback:
    dla $8,micro_callback
    bne $25,$8,1f
    nop
    jr $31
    daddiu $2,$4,-3
1:  break
    .end micro_callback
    .bss
    .balign 16
    .space 4096
stack_top:
