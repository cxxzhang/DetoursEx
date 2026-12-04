    .text
    .set noreorder
    .globl _start
_start:
    dla $sp,stack_top
    dla $4,words
    li $5,-17
    dla $25,compressed_fill_words
    ori $25,$25,1
    jalr $25
    nop
    li $8,-37
    bne $2,$8,failed
    nop
    dla $4,words
    li $8,-17
    .irp offset,0,4,8,12
    lw $9,\offset($4)
    bne $9,$8,failed
    nop
    .endr
    lw $9,-4($4)
    li $8,55
    bne $9,$8,failed
    nop
    lw $9,16($4)
    li $8,88
    bne $9,$8,failed
    nop
    .macro check_word offset, expected
    li $8,\expected
    lw $9,\offset($4)
    bne $9,$8,failed
    nop
    .endm
    .macro check_update function, previous, first, second, third
    dla $4,words
    li $8,\previous
    sw $8,0($4)
    li $8,44
    sw $8,4($4)
    li $8,66
    sw $8,8($4)
    li $8,77
    sw $8,12($4)
    dla $25,\function
    ori $25,$25,1
    jalr $25
    li $5,5
    li $8,\previous
    bne $2,$8,failed
    nop
    dla $4,words
    check_word 0,\previous
    check_word 4,\first
    check_word 8,\second
    check_word 12,\third
    .endm
    check_update compressed_order_words,-7,-2,-12,77
    check_update compressed_order_words,5,0,10,77
    check_update compressed_order_words,9,4,14,77
    check_update compressed_adjust_words,-7,-2,-12,-2
    check_update compressed_adjust_words,5,10,66,77
    check_update compressed_adjust_words,9,14,4,14
    .macro check_frame function, expected, input=0x100000002
    dli $16,0x1234567887654321
    dla $25,\function
    ori $25,$25,1
    dli $4,\input
    jalr $25
    nop
    dli $8,\expected
    bne $2,$8,failed
    nop
    dli $8,0x1234567887654321
    bne $16,$8,failed
    nop
    dla $8,stack_top
    bne $sp,$8,failed
    nop
    .endm
    check_frame caller,0x10000000a
    check_frame caller_twice,0x200000012
    .macro check_callback function, target, expected
    dla $4,\target
    dli $5,0x100000002
    dli $17,0x1234567887654320
    dla $25,\function
    jalr $25
    nop
    dli $8,\expected
    bne $2,$8,failed
    nop
    dli $8,0x1234567887654320
    bne $17,$8,failed
    nop
    daddiu $8,$8,1
    bne $16,$8,failed
    nop
    dla $8,stack_top
    bne $sp,$8,failed
    nop
    .endm
    check_callback callback_once,sink,0x100000010
    check_callback callback_twice,sink,0x200000012
    check_callback callback_once,standard_sink,0x100000006
    check_callback callback_twice,standard_sink,0x1fffffffe
    .macro check_long function, source, near_value, far_value
    dla $4,long_words+24
    dli $8,0x200000003
    sd $8,\source($4)
    dli $5,-0x100000002
    dla $25,\function
    jalr $25
    nop
    dli $8,0x200000003
    bne $2,$8,failed
    nop
    dla $4,long_words+24
    ld $9,8($4)
    dli $8,\near_value
    bne $9,$8,failed
    nop
    ld $9,1024($4)
    dli $8,\far_value
    bne $9,$8,failed
    nop
    .endm
    check_long update_longs,0,0x100000001,-0x100000002
    ld $9,16($4)
    dli $8,0x300000005
    bne $9,$8,failed
    nop
    check_long update_longs_extended,-24,0x300000005,0x100000001
    .macro check_tiny function, result, stored
    dla $4,long_words
    dli $8,0x200000003
    sd $8,0($4)
    dla $25,\function
    dli $5,-0x100000002
    jalr $25
    nop
    dli $8,\result
    bne $2,$8,failed
    nop
    dla $4,long_words
    ld $9,0($4)
    dli $8,\stored
    bne $9,$8,failed
    nop
    .endm
    check_tiny read_long,0x200000003,0x200000003
    check_tiny exchange_long,0x200000003,-0x100000002
    check_tiny accumulate_long,0x100000001,0x100000001
    check_frame literal_long,0x1234567887654321
    check_frame add_literal_long,0x1234567987654323
    check_frame scale_literal_long,0x2468acf30eca8646
    check_frame scale_by_131072,0x2000000040000
    check_frame shift_left_40,0x20000000000
    check_frame complement_long,0xfffffffefffffffd
    check_frame fold_bits,0x0912048912240912
    dli $5,0xface0000beef
    check_frame mix_bits,0xfff8d340fffab66c
    dli $5,0xface0000beef
    check_frame conditional_bits,0xffff05b1ffff4010
    dli $5,0xface0000beef
    check_frame loop_bits,0xffff05310000beee
    dli $5,0xface0000beef
    check_frame select_shift,0xf59c00017dde0000
    dli $5,0xface0000beef
    check_frame select_shift,0xffff0531ffff4110,0
    dli $5,0xface0000beef
    check_frame select_bits,0xfacf0000beed
    move $5,$0
    check_frame select_bits,0x1000000020
    dli $5,0xface0000beef
    check_frame select_bits,0xffff0531ffff4110,0
    dli $5,-1
    check_frame min_unsigned,0x100000002
    check_frame below_byte_limit,1,254
    check_frame below_byte_limit,0,255
    check_frame below_unsigned_limit,1,-32
    check_frame below_unsigned_limit,0,-31
    check_frame below_signed_limit,1,-32
    check_frame below_signed_limit,0,0x100000002
    check_tiny store_literal_long,0x123456778765431f,0x1234567887654321
    check_tiny store_then_literal,0x1234567887654321,-0x100000002
    check_tiny load_plus_literal,0x1234567a87654324,0x200000003
    .macro check_narrow function, store, load, source, dest, previous, value, high=0
    dla $4,long_words+16
    li $8,-2
    \store $8,\source($4)
    \store $0,\dest($4)
    dla $25,\function
    dli $5,((\high << 32) | \value)
    jalr $25
    nop
    li $8,\previous
    bne $2,$8,failed
    nop
    dla $4,long_words+16
    \load $9,\dest($4)
    li $8,\value
    bne $9,$8,failed
    nop
    .endm
    check_narrow exchange_signed_byte,sb,lbu,1,2,-2,0x53
    check_narrow exchange_unsigned_half,sh,lhu,6,8,65534,0x3456
    check_narrow exchange_signed_half,sh,lhu,-6,138,-2,0x3456
    check_narrow exchange_unsigned_byte,sb,lbu,75,-3,254,0x53
    check_narrow write_signed_byte,sb,lbu,1,2,-2,0xa5,0x12345678
    check_narrow write_unsigned_byte,sb,lbu,1,2,254,0xa5,0x12345678
    check_narrow write_signed_half,sh,lhu,6,8,-2,0xc3a5,0x12345678
    check_narrow write_unsigned_half,sh,lhu,6,8,65534,0xc3a5,0x12345678
    check_frame truncate_word,0xffffffff80000000,0x1234567880000000
    check_frame truncate_word,0x7fffffff,0x123456787fffffff
    move $4,$0
    break 0x3ff
failed:
    li $4,1
    break 0x3ff
standard_sink:
    jr $31
    daddiu $2,$4,-3
    .set mips16
    .balign 4
    .globl sink
    .ent sink
sink:
    move $2,$4
    jr $31
    daddiu $2,7
    .end sink
    .data
    .balign 4
    .word 55
words:
    .word -37,1,2,3,88
    .bss
    .balign 8
long_words:
    .space 1056
    .balign 16
    .space 4096
stack_top:
