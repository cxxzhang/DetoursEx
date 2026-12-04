    .text
    .abicalls
    .option pic0
    .set noreorder
    .balign 4
    .globl jalx_linux_entry
    .ent jalx_linux_entry
jalx_linux_entry:
    move $8,$31
    jalx compressed_add
    or $4,$31,$0
    .globl jalx_linux_resume
jalx_linux_resume:
    beq $4,$6,1f
    nop
    li $2,-1
1:  jr $8
    nop
    .end jalx_linux_entry

    .macro jalx_alu name, form, callee=compressed_add
    .globl \name
    .ent \name
\name:
    move $8,$31
    jalx \callee
    .if \form == 1
    daddiu $4,$31,-9
    .elseif \form == 2
    xor $4,$31,$6
    .else
    daddiu $31,$6,4
    .endif
    .globl \name\()_resume
\name\()_resume:
    .if \form == 1
    beq $4,$6,1f
    nop
    .elseif \form == 2
    beqz $4,1f
    nop
    .endif
    li $2,-1
1:  jr $8
    nop
    .end \name
    .endm
    jalx_alu jalx_adjust,1
    jalx_alu jalx_xor,2
    jalx_alu jalx_write_ra,3
    .macro jalx_hilo opcode, read, division
    .balign 8
    .globl jalx_\opcode\()_\read
    .ent jalx_\opcode\()_\read
jalx_\opcode\()_\read:
    move $8,$31
    jalx memory_return
    .if \division
    \opcode $0,$4,$5
    .else
    \opcode $4,$5
    .endif
    jr $8
    \read $2
    .end jalx_\opcode\()_\read
    .endm
    .irp read,mflo,mfhi
    .irp op,mult,multu,dmult,dmultu,madd,maddu,msub,msubu
    jalx_hilo \op,\read,0
    .endr
    .irp op,div,divu,ddiv,ddivu
    jalx_hilo \op,\read,1
    .endr
    .endr
    .pushsection .data.rel.ro,"aw",@progbits
    .balign 8
    .globl jalx_hilo_calls
jalx_hilo_calls:
    .irp op,mult,multu,div,divu,dmult,dmultu,ddiv,ddivu
    .dword jalx_\op\()_mflo,jalx_\op\()_mfhi
    .endr
    .globl jalx_accumulator_calls
jalx_accumulator_calls:
    .irp op,madd,maddu,msub,msubu
    .dword jalx_\op\()_mflo,jalx_\op\()_mfhi
    .endr
    .popsection
    .globl invoke_accumulator
    .ent invoke_accumulator
invoke_accumulator:
    move $25,$4
    move $4,$5
    move $5,$6
    dsra32 $6,$7,0
    sll $7,$7,0
    mthi $6
    jr $25
    mtlo $7
    .end invoke_accumulator
    .globl invoke_hilo_move
    .ent invoke_hilo_move
invoke_hilo_move:
    move $25,$4
    ld $4,0($5)
    ld $6,8($5)
    ld $7,16($5)
    mthi $6
    jr $25
    mtlo $7
    .end invoke_hilo_move
    .macro hilo_move op, reg
    .balign 8
    .globl jalx_\op
    .ent jalx_\op
jalx_\op:
    move $8,$31
    jalx memory_return
    \op \reg
    mfhi $6
    mflo $7
    sd $6,8($5)
    sd $7,16($5)
    jr $8
    move $2,$4
    .end jalx_\op
    .endm
    hilo_move mfhi,$4
    hilo_move mflo,$4
    hilo_move mthi,$4
    hilo_move mtlo,$31
    .macro jalx_compare opcode, right, dest=$3, suffix, left=$4
    .balign 8
    .globl jalx_\opcode\()\suffix
    .ent jalx_\opcode\()\suffix
jalx_\opcode\()\suffix:
    move $8,$31
    jalx memory_return
    .ifb \right
    \opcode \dest,\left
    .else
    \opcode \dest,\left,\right
    .endif
    jr $8
    move $2,\dest
    .end jalx_\opcode\()\suffix
    .endm
    jalx_compare slt,$5
    .irp op,seb,seh,wsbh,dsbh,dshd,clz,clo,dclz,dclo
    jalx_compare \op,,$3
    jalx_compare \op,,$4,_self
    .endr
    jalx_compare lui,,$3,_positive,0x7fff
    jalx_compare lui,,$4,_negative,0x8001
    .macro jalx_bits op, position, width, suffix
    .balign 8
    .globl jalx_\op\()\suffix
    .ent jalx_\op\()\suffix
jalx_\op\()\suffix:
    move $8,$31
    jalx memory_return
    \op $5,$4,\position,\width
    jr $8
    move $2,$5
    .end jalx_\op\()\suffix
    .endm
    jalx_bits ext,27,5
    jalx_bits ext,0,32,_full
    jalx_bits dext,30,4
    jalx_bits dextm,1,63
    jalx_bits dextu,63,1
    jalx_bits ins,27,5
    jalx_bits dins,4,9
    jalx_bits dinsm,31,33
    jalx_bits dinsu,58,6
    jalx_compare sltu,$5
    jalx_compare slti,-2
    jalx_compare sltiu,-2
    jalx_compare slt,$5,$4,_left
    jalx_compare sltu,$5,$5,_right
    jalx_compare sltiu,-2,$4,_self
    .irp op,sll,srl,sra,rotr,dsll,dsrl,dsra,drotr,dsll32,dsrl32,dsra32,drotr32
    jalx_compare \op,31
    .endr
    .irp op,sllv,srlv,srav,rotrv,dsllv,dsrlv,dsrav,drotrv
    jalx_compare \op,$5,$5
    .endr
    .pushsection .data.rel.ro,"aw",@progbits
    .balign 8
    .globl jalx_shift_calls
jalx_shift_calls:
    .irp op,sll,srl,sra,rotr,dsll,dsrl,dsra,drotr,dsll32,dsrl32,dsra32,drotr32,sllv,srlv,srav,rotrv,dsllv,dsrlv,dsrav,drotrv
    .dword jalx_\op
    .endr
    .popsection
    jalx_compare add,$5,$6
    jalx_compare sub,$5,$6
    jalx_compare dadd,$5,$6
    jalx_compare dsub,$5,$6
    jalx_compare addi,1,$6
    jalx_compare daddi,1,$6
    jalx_compare movz,$5,$6
    jalx_compare movn,$5,$6
    jalx_compare movz,$5,$5,_condition,$31
    jalx_compare movn,$5,$5,_condition,$31
    .irp cc,0,1,2,3,4,5,6,7
    jalx_compare movf,$fcc\cc,$6,_\cc
    jalx_compare movt,$fcc\cc,$6,_\cc,$31
    .endr
    .pushsection .data.rel.ro,"aw",@progbits
    .balign 8
    .globl jalx_fcc_moves
jalx_fcc_moves:
    .irp cc,0,1,2,3,4,5,6,7
    .dword jalx_movf_\cc,jalx_movt_\cc
    .endr
    .popsection
    .globl invoke_fp_move
    .ent invoke_fp_move
invoke_fp_move:
    move $25,$4
    dmtc1 $5,$f2
    move $5,$6
    jr $25
    dmtc1 $7,$f4
    .end invoke_fp_move
    .macro fp_transfer op, write, reg=$5, suffix
    .balign 16
    .globl jalx_\op\()\suffix
    .ent jalx_\op\()\suffix
jalx_\op\()\suffix:
    move $8,$31
    jalx memory_return
    \op \reg,$f4
    jr $8
    .if \write
    dmfc1 $2,$f4
    .else
    move $2,\reg
    .endif
    .end jalx_\op\()\suffix
    .endm
    .irp op,mfc1,mfhc1,dmfc1
    fp_transfer \op,0
    .endr
    .irp op,mtc1,mthc1,dmtc1
    fp_transfer \op,1
    .endr
    fp_transfer dmtc1,1,$31,_link
    .macro fp_control op, selector
    .balign 16
    .globl jalx_\op\()_\selector
    .ent jalx_\op\()_\selector
jalx_\op\()_\selector:
    move $8,$31
    jalx memory_return
    \op $4,$\selector
    jr $8
    move $2,$4
    .end jalx_\op\()_\selector
    .endm
    .irp selector,0,25,26,28,31
    fp_control cfc1,\selector
    .endr
    .irp selector,25,26,28,31
    fp_control ctc1,\selector
    .endr
    .macro fp_move opcode, fmt, condition, suffix, alignreg
    .balign 16
    .globl jalx_\opcode\()_\fmt\()\suffix
    .ent jalx_\opcode\()_\fmt\()\suffix
jalx_\opcode\()_\fmt\()\suffix:
    move $8,$31
    jalx memory_return
    .ifnb \alignreg
    \opcode\().\fmt $f4,$f2,\condition,\alignreg
    .else
    .ifb \condition
    \opcode\().\fmt $f4,$f2
    .else
    \opcode\().\fmt $f4,$f2,\condition
    .endif
    .endif
    jr $8
    dmfc1 $2,$f4
    .end jalx_\opcode\()_\fmt\()\suffix
    .endm
    .irp fmt,s,d
    .irp op,add,sub,mul,div
    fp_move \op,\fmt,$f4
    .endr
    fp_move mov,\fmt
    fp_move sqrt,\fmt
    fp_move movz,\fmt,$5
    fp_move movn,\fmt,$5
    fp_move movf,\fmt,$fcc3
    fp_move movt,\fmt,$fcc7
    .endr
    fp_move mov,ps
    .pushsection .data.rel.ro,"aw",@progbits
    .balign 8
    .globl jalx_fp_comparisons
jalx_fp_comparisons:
    .popsection
    .macro fp_comparison op,fmt,pred,cc
    .balign 16
    .ent jalx_\op\()_\fmt\()_\pred
jalx_\op\()_\fmt\()_\pred:
    move $8,$31
    jalx memory_return
    \op\().\pred\().\fmt $fcc\cc,$f2,$f4
    jr $8
    cfc1 $2,$31
    .end jalx_\op\()_\fmt\()_\pred
    .pushsection .data.rel.ro,"aw",@progbits
    .dword jalx_\op\()_\fmt\()_\pred
    .popsection
    .endm
    .set push
    .set mips3d
    .irp op,c,cabs
    .irp fmt,s,d,ps
    .irp pred,f,un,eq,ueq,olt,ult,ole,ule,sf,ngle,seq,ngl,lt,nge,le,ngt
    .ifc \fmt,s
    fp_comparison \op,\fmt,\pred,0
    .else
    .ifc \fmt,d
    fp_comparison \op,\fmt,\pred,7
    .else
    fp_comparison \op,\fmt,\pred,6
    .endif
    .endif
    .endr
    .endr
    .endr
    .set pop
    .irp fmt,s,d,ps
    fp_move abs,\fmt
    fp_move neg,\fmt
    .endr
    fp_move alnv,ps,$f4,,$5
    fp_move alnv,ps,$f4,_link,$31
    .irp op,add,sub,mul,pll,plu,pul,puu
    fp_move \op,ps,$f4
    .endr
    .set push
    .set mips3d
    fp_move addr,ps,$f4
    fp_move mulr,ps,$f4
    .set pop
    fp_move movz,ps,$5
    fp_move movn,ps,$5
    .irp cc,0,2,4,6
    fp_move movf,ps,$fcc\cc,_\cc
    fp_move movt,ps,$fcc\cc,_\cc
    .endr
    .macro jalx_memory opcode, reg, suffix, callee=memory_return
    .balign 8
    .globl jalx_\opcode\()\suffix
    .ent jalx_\opcode\()\suffix
jalx_\opcode\()\suffix:
    move $8,$31
    jalx \callee
    \opcode $\reg,0($5)
    jr $8
    nop
    .end jalx_\opcode\()\suffix
    .endm
    jalx_memory lb,4
    jalx_memory lbu,4
    jalx_memory lh,4
    jalx_memory lhu,4
    jalx_memory lw,4
    jalx_memory lwu,4
    jalx_memory ld,4
    jalx_memory sb,31
    jalx_memory sh,31
    jalx_memory sw,31
    jalx_memory sd,31
    jalx_memory lwl,4
    jalx_memory lwr,4
    jalx_memory ldl,4
    jalx_memory ldr,4
    jalx_memory swl,31
    jalx_memory swr,31
    jalx_memory sdl,31
    jalx_memory sdr,31
    .globl invoke_fp_memory
    .ent invoke_fp_memory
invoke_fp_memory:
    move $25,$4
    move $4,$5
    move $5,$6
    jr $25
    dmtc1 $4,$f2
    .end invoke_fp_memory
    .macro fp_memory opcode, result
    .balign 16
    .globl jalx_\opcode
    .ent jalx_\opcode
jalx_\opcode:
    move $8,$31
    jalx memory_return
    \opcode $f2,0($5)
    jr $8
    \result $2,$f2
    .end jalx_\opcode
    .endm
    fp_memory lwc1,mfc1
    fp_memory ldc1,dmfc1
    fp_memory swc1,dmfc1
    fp_memory sdc1,dmfc1
    .globl invoke_merge_pair
    .ent invoke_merge_pair
invoke_merge_pair:
    move $25,$4
    move $4,$5
    move $5,$6
    jr $25
    move $7,$31
    .end invoke_merge_pair

    .macro atomic_pair name, load, store
    .balign 8
    .globl \name
    .ent \name
\name:
    \load $6,0($5)
    jalx memory_return
    \store $4,0($5)
    jr $7
    sd $6,8($5)
    .end \name
    .endm
    atomic_pair jalx_atomic_word,ll,sc
    atomic_pair jalx_atomic_double,lld,scd

    .macro merge_pair name, first, firstoff, last, lastoff
    .balign 8
    .globl \name
    .ent \name
\name:
    \first $4,\firstoff($5)
    jalx memory_return
    \last $4,\lastoff($5)
    jr $7
    nop
    .end \name
    .endm
    merge_pair jalx_pair_lw,lwr,0,lwl,3
    merge_pair jalx_pair_lw_rev,lwl,3,lwr,0
    merge_pair jalx_pair_ld,ldr,0,ldl,7
    merge_pair jalx_pair_ld_rev,ldl,7,ldr,0
    merge_pair jalx_pair_sw,swr,0,swl,3
    merge_pair jalx_pair_sw_rev,swl,3,swr,0
    merge_pair jalx_pair_sd,sdr,0,sdl,7
    merge_pair jalx_pair_sd_rev,sdl,7,sdr,0

    .macro merge_neighbor name, opcode, displacement, prefix
    .balign 8
    .if \prefix
    .word 0xa1b2c3d4
    .endif
    .globl \name
    .ent \name
\name:
    move $8,$31
    jalx memory_return
    \opcode $4,\displacement($31)
    jr $8
    nop
    .end \name
    .endm
    merge_neighbor jalx_left_before,ldl,-13,1
    merge_neighbor jalx_right_after,ldr,1,0
    .pushsection .jalx_mem_edge,"ax",@progbits
    jalx_memory sd,31,_edge,edge_memory_return
    .set push
#ifdef DETOURS_TEST_MICROMIPS
    .set micromips
#else
    .set mips16
#endif
    .balign 4
    .ent edge_memory_return
edge_memory_return:
    jr $31
    move $2,$4
    .end edge_memory_return
    .set pop
    .popsection
    .pushsection .jalx_mem_room,"aw",@nobits
    .globl jalx_mem_room
jalx_mem_room:
    .space 65536
    .popsection
    .pushsection .jalx_edge,"ax",@progbits
    jalx_alu jalx_edge,1,edge_add
    .popsection
    .pushsection .jalx_edge_room,"aw",@nobits
    .globl jalx_edge_room
jalx_edge_room:
    .space 65536
    .popsection

    .globl invoke_with_v0
    .ent invoke_with_v0
invoke_with_v0:
    move $25,$4
    dli $2,0x1234567887654321
    jr $25
    nop
    .end invoke_with_v0
    .globl return_v0
    .ent return_v0
return_v0:
    jr $31
    nop
    .end return_v0
    .globl invoke_linked_register
    .ent invoke_linked_register
invoke_linked_register:
    move $7,$31
    move $25,$4
    move $9,$6
    jalr $25
    move $3,$0
    bne $31,$5,1f
    nop
    bne $3,$9,1f
    nop
    jr $31
    nop
1:  jr $7
    move $2,$0
    .end invoke_linked_register
    .globl replace_linked_register
    .ent replace_linked_register
replace_linked_register:
    jr $7
    li $2,42
    .end replace_linked_register
    .globl compressed_standard_callee
    .ent compressed_standard_callee
compressed_standard_callee:
    jr $31
    addiu $2,$4,2
    .end compressed_standard_callee

    .balign 4
#ifdef DETOURS_TEST_MICROMIPS
    .globl invert_v0
    .ent invert_v0
invert_v0:
    jr $31
    nor $2,$2,$0
    .end invert_v0
    .globl finish_micro_pic_frame
    .ent finish_micro_pic_frame
finish_micro_pic_frame:
    move $2,$28
    ld $28,0($29)
    jr $31
    daddiu $29,$29,16
    .end finish_micro_pic_frame
    .globl invoke_micro_stack_return
    .ent invoke_micro_stack_return
invoke_micro_stack_return:
    move $8,$29
    move $9,$31
    jalr $4
    move $29,$5
    move $2,$29
    jr $9
    move $29,$8
    .end invoke_micro_stack_return
    .globl invoke_micro_fcc
    .ent invoke_micro_fcc
invoke_micro_fcc:
    move $25,$4
    mtc1 $0,$f0
    mtc1 $5,$f2
    cvt.s.w $f2,$f2
    c.eq.s $fcc0,$f0,$f2
    c.olt.s $fcc7,$f0,$f2
    jr $25
    li $5,3
    .end invoke_micro_fcc
    .globl invoke_micro_msa
    .ent invoke_micro_msa
invoke_micro_msa:
    .set push
    .set msa
    ld.b $w5,0($5)
    .set pop
    move $25,$4
    jr $25
    move $4,$0
    .end invoke_micro_msa
    .set micromips
    .globl compressed_pic_frame
    .ent compressed_pic_frame
compressed_pic_frame:
    daddiu $29,$29,-16
    sd $28,0($29)
    lui $28,0x8001
    daddu $28,$28,$25
    jr16 $4
    nop32
    .end compressed_pic_frame
    .balign 4
    .macro tiny_micro name, padding
    .globl \name
    .ent \name
\name:
    move16 $3,$2
    .rept \padding
    nop16
    .endr
    jr16 $31
    move16 $2,$3
    .end \name
    .endm
    .pushsection .micro_tiny_near,"ax",@progbits
    tiny_micro compressed_tiny10,2
    .org 0xff8
    .macro split_fill name
    .globl \name
    .ent \name
\name:
    lw16 $2,0($4)
    sw16 $5,0($4)
    sw16 $5,4($4)
    sw16 $5,8($4)
    sw16 $5,12($4)
    jrc $31
    .end \name
    .endm
    split_fill compressed_split_leaf
    .org 0x2ffe
    split_fill compressed_split_patch
    .space 4096
    .popsection
    .globl compressed_tiny2
    .ent compressed_tiny2
compressed_tiny2:
    jrc $31
    .end compressed_tiny2
    .pushsection .text.callback_negative,"ax",@progbits
    .macro bad_pic_callback name, target, shortslot
    .globl \name
    .ent \name
\name:
    daddiu $sp,$sp,-16
    move16 $25,$4
    sd $31,8($sp)
    jalr16 \target
    .if \shortslot
    .hword 0x0c00
    .else
    nop32
    .endif
    ld $31,8($sp)
    jraddiusp 16
    .end \name
    .endm
    bad_pic_callback compressed_callback_bad_target,$4,0
    bad_pic_callback compressed_callback_bad_slot,$25,1
    .macro bad_bare_tail name, source, slot
    .globl \name
    .ent \name
\name:
    move16 $25,\source
    jr16 $25
    .hword \slot,0
    .end \name
    .endm
    bad_bare_tail compressed_tail_pcrel,$4,0x7800
    bad_bare_tail compressed_tail_self,$25,0x5c85
    .globl compressed_tail_entry_load
    .ent compressed_tail_entry_load
compressed_tail_entry_load:
    ld $25,16($25)
    jr16 $25
    daddiu $4,$5,7
    .end compressed_tail_entry_load
    .globl compressed_tail_no_slot
    .ent compressed_tail_no_slot
compressed_tail_no_slot:
    move16 $25,$4
    jr16 $25
    .end compressed_tail_no_slot
    .globl compressed_tail_compact_extra
    .ent compressed_tail_compact_extra
compressed_tail_compact_extra:
    move16 $25,$4
    jrc $25
    move16 $4,$5
    .end compressed_tail_compact_extra
    .macro cop2_branch name, branch, operands:vararg
    .globl \name
    .ent \name
\name:
    \branch \operands
    addiu $2,$0,17
    addiu $2,$0,23
1:  jr16 $31
    nop32
    .end \name
    .endm
    cop2_branch compressed_cop2_false,bc2f,1f
    cop2_branch compressed_cop2_true,bc2t,1f
    cop2_branch compressed_cop2_control,beq,$4,$0,1f
    .macro cop2_outside name,branch,cc
    .globl \name
    .ent \name
\name:
    \branch \cc,1f
    addiu32 $2,$0,17
    addiu32 $2,$0,23
    nop32
    nop32
1:  beq $25,$4,2f
    nop32
    addiu32 $2,$0,-1
2:  jr16 $31
    nop32
    .end \name
    .endm
    cop2_outside compressed_cop2_false_outside,bc2f,$cc7
    cop2_outside compressed_cop2_true_outside,bc2t,$cc3
    cop2_outside compressed_cop2_false_cc3,bc2f,$cc3
    cop2_outside compressed_cop2_true_cc7,bc2t,$cc7
    .popsection
    tiny_micro compressed_tiny12,3
    tiny_micro compressed_tiny14,4
    .pushsection .micro_tiny_below,"ax",@progbits
    .space 6
    tiny_micro compressed_tiny_below,3
    .popsection
    .pushsection .micro_tiny_above,"ax",@progbits
    .space 8
    tiny_micro compressed_tiny_above,4
    .popsection
    .pushsection .micro_lower_room,"aw",@nobits
    .globl micro_lower_room
micro_lower_room:
    .space 65536
    .popsection
    .pushsection .micro_upper_room,"aw",@nobits
    .globl micro_upper_room
micro_upper_room:
    .space 65536
    .popsection
#else
    .set mips16
#endif
    .macro compact_add name
    .ent \name
\name:
    move $2,$5
    addiu $2,7
    jr $31
    nop
    .end \name
    .endm
    compact_add compressed_add
    .balign 4
    .ent memory_return
memory_return:
    jr $31
    move $2,$4
    .end memory_return
    .pushsection .jalx_edge_target,"ax",@progbits
    compact_add edge_add
    .popsection

#ifndef DETOURS_TEST_MICROMIPS
    .balign 4096
    nop
    .set noautoextend
    .pushsection .text.mips16_words,"ax",@progbits
    .globl compressed_16_fill_words
    .ent compressed_16_fill_words
compressed_16_fill_words:
    lw $2,0($4)
    sw $5,0($4)
    sw $5,4($4)
    sw $5,8($4)
    jr $31
    sw $5,12($4)
    .end compressed_16_fill_words
    .globl compressed_16_update_longs
    .ent compressed_16_update_longs
compressed_16_update_longs:
    ld $2,0($4)
    daddu $3,$2,$5
    sd $3,8($4)
    dsubu $3,$2,$5
    sd $3,16($4)
    sd.e $5,1024($4)
    jrc $31
    .end compressed_16_update_longs
    .globl compressed_16_update_longs_extended
    .ent compressed_16_update_longs_extended
compressed_16_update_longs_extended:
    ld.e $2,-24($4)
    daddu $3,$2,$5
    dsubu $5,$2,$5
    sd.e $3,1024($4)
    jr $31
    sd $5,8($4)
    .end compressed_16_update_longs_extended
    .globl compressed_16_offset_words
    .ent compressed_16_offset_words
compressed_16_offset_words:
    lw.e $2,-4($4)
    sw.e $5,128($4)
    jrc $31
    .end compressed_16_offset_words
    .globl compressed_16_order_words
    .ent compressed_16_order_words
compressed_16_order_words:
    lw $2,0($4)
    slt $2,$5
    btnez 1f
    subu $3,$2,$5
    addu $5,$2,$5
    sw $3,4($4)
    jr $31
    sw $5,8($4)
1:  addu $3,$2,$5
    subu $5,$2,$5
    sw $3,4($4)
    jr $31
    sw $5,8($4)
    .end compressed_16_order_words
    .globl compressed_16_adjust_words
    .ent compressed_16_adjust_words
compressed_16_adjust_words:
    lw $2,0($4)
    addu $3,$2,$5
    cmp $2,$5
    sw $3,4($4)
    bteqz 1f
    subu $5,$2,$5
    sw $5,8($4)
    sw $3,12($4)
1:  jrc $31
    .end compressed_16_adjust_words
    .balign 4
    .globl compressed_16_frame_sink
    .ent compressed_16_frame_sink
compressed_16_frame_sink:
    move $2,$4
    jr $31
    daddiu $2,7
    .end compressed_16_frame_sink
    .globl compressed_16_caller
    .ent compressed_16_caller
compressed_16_caller:
    daddiu $sp,-16
    sd $31,8($sp)
    jal compressed_16_frame_sink
    nop
    ld $7,8($sp)
    daddiu $2,1
    jr $7
    daddiu $sp,16
    .end compressed_16_caller
    .globl compressed_16_caller_twice
    .ent compressed_16_caller_twice
compressed_16_caller_twice:
    daddiu $sp,-16
    sd $31,8($sp)
    sd $16,0($sp)
    jal compressed_16_frame_sink
    move $16,$4
    jal compressed_16_frame_sink
    move $4,$2
    ld $7,8($sp)
    daddu $2,$2,$16
    ld $16,0($sp)
    jr $7
    daddiu $sp,16
    .end compressed_16_caller_twice
    .pushsection .mips16_callback,"ax",@progbits
    .globl compressed_16_callback_once
    .ent compressed_16_callback_once
compressed_16_callback_once:
    daddiu $sp,-16
    move $2,$4
    sd $31,8($sp)
    jalr $2
    move $4,$5
    ld $7,8($sp)
    daddiu $2,7
    jr $7
    daddiu $sp,16
    .end compressed_16_callback_once
    .globl compressed_16_read_long
    .ent compressed_16_read_long
compressed_16_read_long:
    jr $31
    ld $2,0($4)
    .end compressed_16_read_long
    .globl compressed_16_exchange_long
    .ent compressed_16_exchange_long
compressed_16_exchange_long:
    ld $2,0($4)
    jr $31
    sd $5,0($4)
    .end compressed_16_exchange_long
    .globl compressed_16_accumulate_long
    .ent compressed_16_accumulate_long
compressed_16_accumulate_long:
    ld $2,0($4)
    daddu $2,$2,$5
    jr $31
    sd $2,0($4)
    .end compressed_16_accumulate_long
    .macro narrow_link name, access
    .globl \name
    .ent \name
\name:
    move $3,$31
    \access $3,0($4)
    jr $3
    move $2,$3
    .end \name
    .endm
    narrow_link compressed_16_link_sb,sb
    narrow_link compressed_16_link_sh,sh
    narrow_link compressed_16_link_lbu,lbu
    .globl compressed_16_missing_return_slot
    .ent compressed_16_missing_return_slot
compressed_16_missing_return_slot:
    ld $2,0($4)
    jr $31
    .end compressed_16_missing_return_slot
    .globl compressed_16_too_short
    .ent compressed_16_too_short
compressed_16_too_short:
    jrc $31
    .end compressed_16_too_short
    .globl compressed_16_tiny_falloff
    .ent compressed_16_tiny_falloff
compressed_16_tiny_falloff:
    ld $2,0($4)
    sd $5,0($4)
    .end compressed_16_tiny_falloff
    .macro literal_leaf name, add, target=31, load=ld
    .balign 8
    .globl \name
    .ent \name
\name:
    \load $2,8($pc)
    .if \add
    jr $\target
    daddu $2,$4,$2
    .else
    jrc $\target
    nop
    .endif
    nop
    .dword 0x1234567887654321
    .end \name
    .endm
    literal_leaf compressed_16_literal,0
    literal_leaf compressed_16_add_literal,1
    literal_leaf compressed_16_bad_literal,0,4
    literal_leaf compressed_16_word_literal,0,31,lw
    .macro scaled_literal name, source, amount
    .balign 8
    .globl \name
    .ent \name
\name:
    ld $2,8($pc)
    daddu $\source,$4,$2
    jr $31
    dsll $2,$\source,\amount
    .dword 0x1234567887654321
    .end \name
    .endm
    scaled_literal compressed_16_scale_literal,2,1
    scaled_literal compressed_16_shift8_literal,4,8
    .macro wide_shift name, amount
    .globl \name
    .ent \name
\name:
    dsll.e $2,$4,\amount
    jrc $31
    .end \name
    .endm
    wide_shift compressed_16_shift17,17
    wide_shift compressed_16_shift40,40
    .globl compressed_16_complement
    .ent compressed_16_complement
compressed_16_complement:
    jr $31
    not $2,$4
    .end compressed_16_complement
    .globl compressed_16_shift_bad_target
    .ent compressed_16_shift_bad_target
compressed_16_shift_bad_target:
    dsll.e $2,$4,40
    jrc $4
    .end compressed_16_shift_bad_target
    .macro native_not_leaf name, repeats
    .globl \name
    .ent \name
\name:
    not $2,$4
    .rept \repeats
    not $2,$2
    .endr
    jr $31
    not $2,$2
    .end \name
    .endm
    native_not_leaf compressed_16_native_ten,2
    native_not_leaf compressed_16_native_full,69
    native_not_leaf compressed_16_native_overflow,70
    .globl compressed_16_native_reads_entry
    .ent compressed_16_native_reads_entry
compressed_16_native_reads_entry:
    not $2,$4
    xor $2,$5
    move $3,$25
    jr $31
    xor $2,$3
    .end compressed_16_native_reads_entry
    .globl compressed_16_native_extended_branch
    .ent compressed_16_native_extended_branch
compressed_16_native_extended_branch:
    not $2,$4
    beqz.e $4,1f
    dsll.e $2,$4,17
1:  jr $31
    not $2,$2
    .end compressed_16_native_extended_branch
    .macro native_bad_branch name, instruction
    .globl \name
    .ent \name
\name:
    not $2,$4
    .hword \instruction
    dsll.e $2,$4,17
    jr $31
    not $2,$2
    .end \name
    .endm
    native_bad_branch compressed_16_native_branch_midword,0x2401
    native_bad_branch compressed_16_native_branch_slot,0x2403
    native_bad_branch compressed_16_native_branch_end,0x2404
    .macro bad_return_tail name, target, tail
    .globl \name
    .ent \name
\name:
    not $2,$4
    beqz $4,\target
1:  jr $31
    not $2,$2
2:  \tail
    .end \name
    .endm
    bad_return_tail compressed_16_native_dead_return,1f,"jrc $31"
    bad_return_tail compressed_16_native_falloff,2f,"xor $2,$5"
    bad_return_tail compressed_16_native_missing_slot,2f,"jr $31"
    .globl compressed_16_shift_reserved
    .ent compressed_16_shift_reserved
compressed_16_shift_reserved:
    .insn
    .hword 0xf221,0x3281,0xf220,0x3285,0xf020,0x3280,0xf000,0x3284
    .end compressed_16_shift_reserved
    .macro bad_compare name, instruction
    .globl \name
    .ent \name
\name:
    .insn
    .hword 0xf7ff,\instruction
    jr $31
    move $2,$24
    .end \name
    .endm
    bad_compare compressed_16_slti_bad,0x5421
    bad_compare compressed_16_sltiu_bad,0x5c81
    .balign 8
    .globl compressed_16_store_literal
    .ent compressed_16_store_literal
compressed_16_store_literal:
    ld $2,8($pc)
    sd $2,0($4)
    jr $31
    daddu $2,$5,$2
    .dword 0x1234567887654321
    .end compressed_16_store_literal
    .balign 8
    .globl compressed_16_literal_missing_slot
    .ent compressed_16_literal_missing_slot
compressed_16_literal_missing_slot:
    ld $2,8($pc)
    nop
    nop
    jr $31
    .dword 0x6500
    .end compressed_16_literal_missing_slot
    .balign 8
    .globl compressed_16_late_literal_missing_slot
    .ent compressed_16_late_literal_missing_slot
compressed_16_late_literal_missing_slot:
    sd $5,0($4)
    ld $2,8($pc)
    nop
    jr $31
    .dword 0x6500
    .end compressed_16_late_literal_missing_slot
    .balign 8
    .globl compressed_16_late_literal_branch
    .ent compressed_16_late_literal_branch
compressed_16_late_literal_branch:
    beqz $4,1f
    ld $2,8($pc)
1:  jrc $31
    nop
    .dword 0x1234567887654321
    .end compressed_16_late_literal_branch
    .popsection
    .pushsection .mips16_callback_room,"aw",@nobits
    .globl mips16_callback_room
mips16_callback_room:
    .space 65536
    .popsection
    .globl compressed_16_callback_twice
    .ent compressed_16_callback_twice
compressed_16_callback_twice:
    daddiu $sp,-32
    sd $17,16($sp)
    move $17,$4
    move $4,$5
    sd $31,24($sp)
    sd $16,8($sp)
    jalr $17
    move $16,$5
    jalr $17
    move $4,$2
    ld $7,24($sp)
    daddu $2,$2,$16
    ld $17,16($sp)
    ld $16,8($sp)
    jr $7
    daddiu $sp,32
    .end compressed_16_callback_twice
    .globl compressed_16_large_frame
    .ent compressed_16_large_frame
compressed_16_large_frame:
    daddiu.e $sp,-2064
    sd.e $31,2056($sp)
    jal compressed_16_frame_sink
    nop
    ld.e $7,2056($sp)
    daddiu $2,1
    daddiu.e $sp,2064
    jrc $7
    .end compressed_16_large_frame
    .macro frame_roundtrip name, frame, offset
    .globl \name
    .ent \name
\name:
    .if \frame == 16
    daddiu $sp,-\frame
    sd $4,\offset($sp)
    ld $2,\offset($sp)
    daddiu $sp,\frame
    .else
    daddiu.e $sp,-\frame
    sd.e $4,\offset($sp)
    ld.e $2,\offset($sp)
    daddiu.e $sp,\frame
    .endif
    jrc $31
    .end \name
    .endm
    frame_roundtrip compressed_16_stack_short,16,8
    frame_roundtrip compressed_16_stack_extended,2064,2048
    .popsection
    .globl compressed_direct
    .ent compressed_direct
compressed_direct:
    move $2,$4
    addiu $2,-3
    li $3,7
    addiu $2,10
    nop
    move $3,$25
    cmp $3,$5
    btnez 1f
    jr $31
    nop
1:  li $2,0
    jr $31
    nop
    .end compressed_direct

    .macro extended_entry name, crossing
    .globl \name
    .ent \name
\name:
    .if \crossing
    move $2,$4
    addiu.e $2,0x6bcd
    nop
    addiu.e $2,-0x7edc
    .else
    li.e $2,0xfedc
    addiu.e $2,-0x1234
    nop
    addu $2,$2,$4
    .endif
    move $3,$25
    cmp $3,$5
    btnez 1f
    jr $31
    nop
1:  li $2,0
    jr $31
    nop
    .end \name
    .endm
    extended_entry compressed_extended, 0
    extended_entry compressed_crossing, 1

    .balign 4
    .globl compressed_16_callee
    .ent compressed_16_callee
compressed_16_callee:
    move $2,$4
    jr $31
    addiu $2,2
    .end compressed_16_callee
    .macro call16 name, pad, opcode, callee
    .globl \name
    .ent \name
\name:
    move $7,$31
    move $6,$25
    .rept \pad
    nop
    .endr
    \opcode \callee
    move $3,$31
    cmp $3,$5
    btnez 2f
    move $3,$25
    cmp $3,$6
    btnez 2f
    jr $7
    addiu $2,7
2:  jr $7
    li $2,0
    .balign 4
1:  move $2,$4
    jr $31
    addiu $2,2
    .end \name
    .endm
    call16 compressed_16_jal,0,jal,compressed_16_callee
    .pushsection .mips16_call,"ax",@progbits
    call16 compressed_16_jal_local,1,jal,1f
    .popsection
    .pushsection .mips16_call_edge,"ax",@progbits
    nop
    call16 compressed_16_jal_edge,1,jal,1f
    .popsection
    call16 compressed_16_jalx,2,jalx,compressed_standard_callee
    call16 compressed_far_forward,0,jal,compressed_far_callee
    .space 0x9000
    .balign 4
    .globl compressed_far_callee
    .ent compressed_far_callee
compressed_far_callee:
    jr $31
    addiu $2,$4,2
    .end compressed_far_callee
    call16 compressed_far_backward,0,jal,compressed_16_callee
    call16 compressed_far_exchange,0,jalx,compressed_standard_callee
    .pushsection .compressed_window,"ax",@progbits
    .balign 65536
    .globl compressed_far_lost_link
    .ent compressed_far_lost_link
compressed_far_lost_link:
    nop
    nop
    jal compressed_16_callee
    move $31,$4
    jr $7
    nop
    .end compressed_far_lost_link
    .popsection
    .macro call16_load name, call, callee, load
    .balign 8
    nop
    nop
    .globl \name
    .ent \name
\name:
    move $7,$31
    nop
    \call \callee
    \load $6,16($pc)
    jr $7
    move $2,$6
    .end \name
    .balign 8
    .globl \name\()_data
\name\()_data:
    .dword 0x1234567887654321
    .endm
    call16_load compressed_call_lw,jal,compressed_16_callee,lw
    call16_load compressed_call_ld,jalx,compressed_standard_callee,ld
    .macro dual_load name, call, target
    .balign 8
    .globl \name
    .ent \name
\name:
    move $7,$31
    bnez $4,1f
    \call \target
1:  lw $6,20($pc)
2:  jr $7
    move $2,$6
    .end \name
    .balign 8
    .word 0,0
    .word 37,81
    .endm
    dual_load compressed_dual_jal,jal,compressed_16_callee
    dual_load compressed_dual_own_slot,jal,1f
    dual_load compressed_dual_jalx,jalx,compressed_standard_callee
    .macro dual_address name, opcode
    .balign 8
    .globl \name
    .ent \name
\name:
    move $7,$31
    bnez $4,1f
    jal 2f
1:  \opcode $6,$pc,20
    move $3,$5
    daddiu.e $3,23
    cmp $3,$6
    bteqz 3f
    daddiu $3,4
    cmp $3,$6
    btnez 4f
    jr $7
    li $2,27
3:  jr $7
    li $2,23
4:  jr $7
    li $2,0
    .balign 4
2:  jr $31
    nop
    .end \name
    .endm
    dual_address compressed_dual_daddiu,daddiu
    .globl compressed_call_enter_slot
    .ent compressed_call_enter_slot
compressed_call_enter_slot:
    b 1f
    nop
    jal compressed_16_callee
1:  lw $2,0($pc)
    jr $31
    nop
    .end compressed_call_enter_slot
    .macro indirect_pair name, opcode, reg
    .globl \name
    .ent \name
\name:
    li $2,5
    \opcode \reg
    addiu $2,3
    .end \name
    .endm
    indirect_pair compressed_16_jr,jr,$4
    indirect_pair compressed_16_jrc,jrc,$4
    indirect_pair compressed_16_return,jr,$31
    indirect_pair compressed_16_returnc,jrc,$31
    .globl compressed_16_tail
    .ent compressed_16_tail
compressed_16_tail:
    jr $31
    addiu $2,7
    .end compressed_16_tail
    .globl compressed_16_indirect_copy
    .ent compressed_16_indirect_copy
compressed_16_indirect_copy:
    li $2,5
    nop
    addiu $2,3
    .end compressed_16_indirect_copy
    .globl compressed_16_early
    .ent compressed_16_early
compressed_16_early:
    jal compressed_16_callee
    nop
    .rept 4
    nop
    .endr
    .end compressed_16_early
    .globl compressed_16_longslot
    .ent compressed_16_longslot
compressed_16_longslot:
    nop
    nop
    jal compressed_16_callee
    .hword 0xf000,0x6a01
    nop
    .end compressed_16_longslot

    .macro extended_return name,suffix
    .globl \name
    .ent \name
\name:
    jr $31
    .hword 0xf020,\suffix
    .end \name
    .endm
    extended_return compressed_return_ext_addiu,0x0a00
    extended_return compressed_return_ext_daddiu,0xfe40
    extended_return compressed_return_ext_lw,0xb200
    extended_return compressed_return_ext_ld,0xfc40

    .macro local_branch name, opcode, args:vararg
    .globl \name
    .ent \name
\name:
    li $2,7
    cmpi $4,0
    \opcode \args 1f
    addiu $2,5
1:  addiu $2,2
    jr $31
    nop
    .end \name
    .endm
    local_branch compressed_always,b
    local_branch compressed_eq,beqz,$4,
    local_branch compressed_ne,bnez,$4,
    local_branch compressed_teq,bteqz
    local_branch compressed_tne,btnez

    .globl compressed_loop
    .ent compressed_loop
compressed_loop:
    li $2,7
    beqz $4,2f
1:  addiu $2,1
    addiu $4,-1
    bnez $4,1b
2:  jr $31
    nop
    .end compressed_loop

    .macro tail_loop16 name, extended
    .globl \name
    .ent \name
\name:
    li $2,7
    addiu $4,1
1:  addiu $2,2
    addiu $4,-1
    nop
    .if \extended
    cmpi $4,0
    btnez.e 1b
    .else
    bnez $4,1b
    .endif
    addiu $2,5
    move $3,$25
    cmp $3,$5
    btnez 2f
    jr $31
    nop
2:  jr $31
    li $2,0
    .end \name
    .endm
    tail_loop16 compressed_tail_loop16,0
    tail_loop16 compressed_tail_loop16_ext,1

    .globl compressed_tail_loop16_mid
    .ent compressed_tail_loop16_mid
compressed_tail_loop16_mid:
    .insn
    .hword 0xf222
1:  .insn
    .hword 0x6a14
    nop
    nop
    nop
    bnez $4,1b
    jr $31
    nop
    .end compressed_tail_loop16_mid

    .globl compressed_far
    .ent compressed_far
compressed_far:
    li $2,7
    beqz.e $4,1f
    addiu $2,3
    nop
    jr $31
    nop
    .space 2048
1:  move $3,$25
    cmp $3,$5
    btnez 2f
    jr $31
    nop
2:  li $2,0
    jr $31
    nop
    .end compressed_far

    .globl compressed_mid
    .ent compressed_mid
compressed_mid:
    .insn
    .hword 0x1001
    li.e $2,0x1234
    nop
    nop
    jr $31
    nop
    .end compressed_mid
    .globl compressed_outside
    .ent compressed_outside
compressed_outside:
    b 1f
    nop
    nop
    nop
    nop
    nop
    .end compressed_outside
1:  nop

    .globl compressed_bad_extended
    .ent compressed_bad_extended
compressed_bad_extended:
    nop
    nop
    nop
    nop
    .hword 0xf000, 0x6a20
    jr $31
    nop
    .end compressed_bad_extended
    .globl compressed_cut_extended
    .ent compressed_cut_extended
compressed_cut_extended:
    nop
    nop
    nop
    nop
    .hword 0xf000
    .end compressed_cut_extended
#else
    .balign 4096
    nop
    .macro micro_entry name, crossing
    .globl \name
    .ent \name
\name:
    li16 $3,-1
    or32 $6,$4,$0
    nop
    nop
    nop
    .if \crossing
    nop
    .endif
    or32 $2,$6,$0
    bne $25,$5,1f
    nop
    jr $31
    subu $2,$2,$3
1:  jr $31
    li $2,0
    .end \name
    .endm
    micro_entry compressed_direct, 0
    micro_entry compressed_crossing, 1
    .globl compressed_jump_callee
    .ent compressed_jump_callee
compressed_jump_callee:
    jr $31
    addiu32 $2,$4,2
    .end compressed_jump_callee
    .macro link_entry name, shortslot, opcode, args:vararg
    .globl \name
    .ent \name
\name:
    or32 $8,$31,$0
    or32 $6,$25,$0
    li16 $2,4
    .if \shortslot
    \opcode \args compressed_jump_callee
    li16 $3,7
    .else
    .ifc \opcode,jalx
    jalx compressed_standard_callee
    .else
    \opcode \args 1f
    .endif
    or32 $3,$31,$0
    .endif
    .if \shortslot
    bne $5,$31,3f
    nop
    .else
    bne $5,$3,3f
    nop
    .endif
    bne $6,$25,3f
    nop
    jr $8
    .if \shortslot
    addu32 $2,$2,$3
    .else
    addiu32 $2,$2,7
    .endif
3:  jr $8
    li $2,-1
1:  jr $31
    addiu32 $2,$4,2
    .end \name
    .endm
    link_entry compressed_jal,0,jal
    link_entry compressed_jalx,0,jalx
    link_entry compressed_jals,1,jals
    link_entry compressed_bal,0,bal
    link_entry compressed_bals,1,bals
    link_entry compressed_bltzal,0,bltzal,$4,
    link_entry compressed_bltzals,1,bltzals,$4,
    link_entry compressed_bgezal,0,bgezal,$4,
    link_entry compressed_bgezals,1,bgezals,$4,
    .globl compressed_far_tail_callee
    .ent compressed_far_tail_callee
compressed_far_tail_callee:
    bne $31,$5,1f
    nop
    bne $25,$5,1f
    nop
    jr $8
    li $2,42
1:  jr $8
    li $2,0
    .end compressed_far_tail_callee
    .space 0x9000
    link_entry compressed_far_backward,1,jals
    link_entry compressed_far_exchange,0,jalx
    link_entry compressed_far_conditional,1,bltzals,$4,
    .globl compressed_far_ra_from_t9
    .ent compressed_far_ra_from_t9
compressed_far_ra_from_t9:
    or32 $8,$31,$0
    nop32
    jal compressed_far_tail_callee
    or32 $31,$25,$0
    jr $8
    li $2,0
    .end compressed_far_ra_from_t9
    .macro rejected_link name, opcode, pad, second
    .globl \name
    .ent \name
\name:
    .insn
    .rept \pad
    nop
    .endr
    \opcode 1f
    .if \second
    .hword 0x0004,0x1290
    .else
    .hword 0x0c00
    .endif
    .rept 9
    nop
    .endr
1:  jr $31
    nop
    .end \name
    .endm
    rejected_link compressed_jal_early,jal,0,1
    rejected_link compressed_jal_badslot,jal,6,0
    rejected_link compressed_jals_badslot,jals,6,1
    .globl compressed_jal_end
    .ent compressed_jal_end
compressed_jal_end:
    nop32
    nop32
    jal compressed_jump_callee
    nop32
    .end compressed_jal_end
    .globl compressed_tail_midword
    .ent compressed_tail_midword
compressed_tail_midword:
    .rept 4
    nop32
    .endr
    b16 compressed_tail_midword+2
    nop16
    .end compressed_tail_midword
    .macro invalid_link_entry name, first, last
    .globl \name
    .ent \name
\name:
    .rept 5
    nop
    .endr
    .hword \first,\last
    or32 $3,$31,$0
    nop
    jr $31
    nop
    .end \name
    .endm
    invalid_link_entry compressed_link_ra,0x407f,3
    invalid_link_entry compressed_fcc_any2,0x4381,3
    invalid_link_entry compressed_fcc_reserved,0x43a2,3
    .macro micro_branch_entry name, pad, shortslot, opcode, args:vararg
    .globl \name
    .ent \name
\name:
    li16 $6,3
    li16 $2,7
    .rept \pad
    nop
    .endr
    \opcode \args 1f
    .if \shortslot
    li16 $4,-1
    .else
    addiu32 $4,$4,-3
    .endif
    li16 $2,12
1:  nop
    nop
    nop
    nop
    jr $31
    addu32 $2,$2,$4
    .end \name
    .endm
    micro_branch_entry compressed_always,0,0,b16
    micro_branch_entry compressed_jump,5,0,j
    micro_branch_entry compressed_eq,0,0,beqz16,$4,
    micro_branch_entry compressed_ne,5,0,bnez16,$4,
    micro_branch_entry compressed_eq32,5,0,beq32,$4,$6,
    micro_branch_entry compressed_ne32,0,1,bne32,$4,$6,
    micro_branch_entry compressed_bc,0,0,bc
    micro_branch_entry compressed_eqzc,0,0,beqzc,$4,
    micro_branch_entry compressed_nezc,5,0,bnezc,$4,
    micro_branch_entry compressed_ltz,5,0,bltz,$4,
    micro_branch_entry compressed_gez,5,0,bgez,$4,
    micro_branch_entry compressed_lez,5,0,blez,$4,
    micro_branch_entry compressed_gtz,5,0,bgtz,$4,
    .globl compressed_compact_loop
    .ent compressed_compact_loop
compressed_compact_loop:
    li16 $2,7
    beqzc $4,2f
1:  addiu32 $4,$4,-1
    addiu32 $2,$2,1
    bnezc $4,1b
2:  jr $31
    nop
    .end compressed_compact_loop
    .globl compressed_enter_slot
    .ent compressed_enter_slot
compressed_enter_slot:
    li16 $2,7
    beqz16 $4,1f
    nop
    b16 2f
1:  addiu32 $2,$2,5
    addiu32 $2,$2,3
    jr $31
    nop
2:  jr $31
    nop
    .end compressed_enter_slot
    .globl compressed_bad_slot
    .ent compressed_bad_slot
compressed_bad_slot:
    .insn
    .hword 0xcc04,0xcc03
    .rept 8
    nop
    .endr
    .end compressed_bad_slot
    .globl compressed_slot_target
    .ent compressed_slot_target
compressed_slot_target:
    .insn
    .hword 0xcc01
    addiu32 $2,$2,3
    .rept 9
    nop
    .endr
    .end compressed_slot_target
    .globl compressed_cut_slot
    .ent compressed_cut_slot
compressed_cut_slot:
    .rept 7
    nop
    .endr
    .hword 0xcff8,0x3000
    .end compressed_cut_slot
    .globl compressed_cut_extended
    .ent compressed_cut_extended
compressed_cut_extended:
    .rept 7
    nop
    .endr
    .hword 0x0004
    .end compressed_cut_extended
#endif

    .pushsection .compressed_window,"ax",@progbits
    .macro window_branch name, alignment, save=0, upper=0
    .balign 65536
    .if \upper
    .space 32768
    .endif
    .globl \name
    .ent \name
\name:
#ifdef DETOURS_TEST_MICROMIPS
    .if \save == 1
    li16 $2,7
    beq32 $4,$0,1f
    move16 $6,$25
    nop
    .else
    .if \save == 2
    move16 $6,$25
    li16 $6,1
    .elseif \save == 3
    bc 3f
    move16 $6,$25
3:
    .elseif \save == 4
    move16 $6,$25
    beqzc $4,3f
    nop
3:
    .endif
    li16 $2,3
    beq32 $4,$0,1f
    addiu32 $2,$2,4
    .endif
    .rept 3
    nop
    .endr
    jr $31
    addiu32 $2,$2,3
#else
    .if \save == 3
    b 3f
    .endif
    .if \save
    move $6,$25
    .endif
    .if \save == 4
    beqz $4,3f
    nop
    .endif
3:  .if \save == 2
    li $6,1
    .endif
    li $2,7
    beqz.e $4,1f
    addiu $2,3
    nop
    jr $31
    nop
#endif
    .balign \alignment
    .if \alignment == 32768
    .space 4096
    .endif
1:  move $3,$25
#ifdef DETOURS_TEST_MICROMIPS
    bne $3,$5,2f
    nop
#else
    cmp $3,$5
    btnez 2f
#endif
    jr $31
    nop
2:  jr $31
    li $2,0
    .end \name
    .endm
    window_branch compressed_window_branch,32768
    window_branch compressed_window_edge,65536,0,1
    window_branch compressed_window_cross,65536
    window_branch compressed_window_saved,65536,1
    window_branch compressed_window_join,65536,4
    window_branch compressed_window_clobber,65536,2
    window_branch compressed_window_skip,65536,3
    .popsection

    .globl compressed_branch
    .ent compressed_branch
compressed_branch:
#ifdef DETOURS_TEST_MICROMIPS
    .insn
    .hword 0x1003
#else
    .set noautoextend
    b 1f
#endif
    nop
    li $2,0
    jr $31
    nop
1:  li $2,42
    jr $31
    nop
    .end compressed_branch
    .globl compressed_truncated
    .ent compressed_truncated
compressed_truncated:
    .insn
    .hword 0xf000
    .end compressed_truncated
#ifndef DETOURS_TEST_MICROMIPS
    .globl compressed_16_truncated_call
    .ent compressed_16_truncated_call
compressed_16_truncated_call:
    .insn
    .hword 0x1800
    .end compressed_16_truncated_call
#endif
    .globl compressed_invoke_leaf
    .ent compressed_invoke_leaf
compressed_invoke_leaf:
    move $7,$31
    jalr $4
#ifdef DETOURS_TEST_MICROMIPS
    nop32
#else
    nop
#endif
    jr $7
    nop
    .end compressed_invoke_leaf
    .globl compressed_leaf_saved
    .ent compressed_leaf_saved
compressed_leaf_saved:
#ifdef DETOURS_TEST_MICROMIPS
    move16 $3,$31
    or32 $6,$0,$3
    move16 $31,$4
    jrs.hb $6
    li16 $2,9
    nop
#else
    move $3,$31
    move $6,$3
    move $31,$4
    jr $6
    li $2,9
#endif
    .end compressed_leaf_saved
    .globl compressed_leaf_saved_wide_reg
    .ent compressed_leaf_saved_wide_reg
compressed_leaf_saved_wide_reg:
    move $3,$31
    move $10,$3
    move $6,$10
#ifdef DETOURS_TEST_MICROMIPS
    jr32 $6
    addiu32 $2,$0,9
    nop
#else
    jr $6
    li $2,9
#endif
    .end compressed_leaf_saved_wide_reg

    .globl compressed_leaf_skipped_copy
    .ent compressed_leaf_skipped_copy
compressed_leaf_skipped_copy:
    move $3,$31
#ifdef DETOURS_TEST_MICROMIPS
    bc 1f
#else
    b 1f
#endif
    move $6,$3
1:  jrc $6
    .rept 6
    nop
    .endr
    .end compressed_leaf_skipped_copy

    .globl compressed_leaf_join
    .ent compressed_leaf_join
compressed_leaf_join:
    move $6,$31
#ifdef DETOURS_TEST_MICROMIPS
    beqz16 $4,1f
    nop
#else
    beqz $4,1f
#endif
    move $31,$4
1:  jr $6
    li $2,9
    .rept 3
    nop
    .endr
    .end compressed_leaf_join

    .globl compressed_leaf_join_lost
    .ent compressed_leaf_join_lost
compressed_leaf_join_lost:
    move $6,$31
#ifdef DETOURS_TEST_MICROMIPS
    beqz16 $4,1f
    nop
#else
    beqz $4,1f
#endif
    move $6,$4
1:  jr $6
    li $2,9
    .rept 3
    nop
    .endr
    .end compressed_leaf_join_lost

    .macro linked_register name, shortform, target=6, early=0, tail=1
    .globl \name
    .ent \name
\name:
    move $6,$31
#ifdef DETOURS_TEST_MICROMIPS
    .rept 4 + \shortform - \early
    nop
    .endr
    .if \shortform
    jalrs16 $\target
    move16 $3,$31
    .else
    jalr16 $\target
    or32 $3,$31,$0
    .endif
#else
    .rept 2 + \shortform - \early
    nop
    .endr
    .if \shortform
    jalrc $\target
    .else
    jalr $\target
    move $3,$31
    .endif
#endif
    .if \tail
    jr $7
    li $2,17
    .endif
    .end \name
    .endm
    linked_register compressed_linked_reg,0
    linked_register compressed_linked_reg_short,1
    linked_register compressed_linked_reg_unknown,0,4
    linked_register compressed_linked_reg_early,1,6,1
    linked_register compressed_linked_reg_end,0,6,0,0

    .globl compressed_linked_reenter16
    .ent compressed_linked_reenter16
compressed_linked_reenter16:
#ifdef DETOURS_TEST_MICROMIPS
    bnez16 $3,1f
    nop16
    move16 $6,$25
    .rept 3
    nop16
    .endr
    jalrs16 $6
    move16 $3,$31
1:  bne $31,$5,2f
    nop16
    bne $3,$5,2f
    nop16
#else
    bnez $3,1f
    move $6,$25
    nop
    jalr $6
    move $3,$31
1:  move $6,$31
    cmp $6,$5
    btnez 2f
    cmp $3,$5
    btnez 2f
#endif
    jr $7
    li $2,17
2:  jr $7
    li $2,0
    .end compressed_linked_reenter16

#ifdef DETOURS_TEST_MICROMIPS
    .macro linked_wide name, opcode, link, target, shortslot
    .globl \name
    .ent \name
\name:
    move16 $6,$31
    .rept 3 + \shortslot
    nop
    .endr
    \opcode $\link,$\target
    .if \shortslot
    move16 $31,$\link
    .elseif \link == 31
    or32 $3,$31,$0
    .else
    or32 $31,$\link,$0
    .endif
    jr $7
    li $2,17
    .end \name
    .endm
    linked_wide compressed_linked_wide,jalr32,31,6,0
    linked_wide compressed_linked_wide_hb,jalr.hb,3,6,0
    linked_wide compressed_linked_short,jalrs,10,6,1
    linked_wide compressed_linked_short_hb,jalrs.hb,25,31,1

    .macro invalid_linked_wide name, first, second, shortslot
    .globl \name
    .ent \name
\name:
    move16 $6,$31
    .rept 3 + \shortslot
    nop
    .endr
    .hword \first,\second
    .if \shortslot
    nop16
    .else
    nop32
    .endif
    jr $7
    li $2,17
    .end \name
    .endm
    invalid_linked_wide compressed_linked_same,0x00c6,0x0f3c,0
    invalid_linked_wide compressed_linked_unknown32,0x0064,0x1f3c,0
    invalid_linked_wide compressed_linked_bad_short,0x0066,0x4f3c,0
    invalid_linked_wide compressed_linked_bad_wide,0x0066,0x0f3c,1
#endif

    .globl compressed_invoke_linked_register
    .ent compressed_invoke_linked_register
compressed_invoke_linked_register:
    move $7,$31
    move $25,$4
    move $2,$6
    li $3,0
    jalr $4
#ifdef DETOURS_TEST_MICROMIPS
    nop32
    bne $31,$5,1f
    nop
    bne $3,$2,1f
    nop
#else
    nop
    move $6,$31
    cmp $6,$5
    btnez 1f
    cmp $3,$2
    btnez 1f
#endif
    jr $31
    nop
1:  jr $7
    li $2,0
    .end compressed_invoke_linked_register

    .macro split_return name, lastreg, resume
    .globl \name
    .ent \name
\name:
#ifdef DETOURS_TEST_MICROMIPS
    beqzc $4,1f
    jr16 $31
    addiu32 $2,$0,7
1:  li16 $2,11
    .if \resume
    nop32
    addiu32 $2,$2,2
    .endif
    jr16 \lastreg
    nop
#else
    beqz $4,1f
    jr $31
    li $2,7
1:  li $2,11
    .if \resume
    nop
    addiu $2,2
    .endif
    jrc \lastreg
#endif
    .end \name
    .endm
    split_return compressed_leaf_two_returns,$31,0
    split_return compressed_leaf_resume,$31,1
    split_return compressed_leaf_bad_second,$4,0

    .macro reenter name, compact
    .globl \name
    .ent \name
\name:
    move $6,$25
#ifdef DETOURS_TEST_MICROMIPS
    beqzc $4,1f
#else
    beqz $4,1f
#endif
    .if \compact
    addiu $4,-1
    jrc $6
    .else
    jr $6
    addiu $4,-1
    .endif
1:  li $2,9
    jr $31
    nop
    .end \name
    .endm
    reenter compressed_reenter,0
    reenter compressed_reenter_compact,1

    .globl compressed_reenter_lost_ra
    .ent compressed_reenter_lost_ra
compressed_reenter_lost_ra:
#ifdef DETOURS_TEST_MICROMIPS
    beqzc $4,1f
    move16 $6,$25
    jr16 $6
    move16 $31,$4
#else
    beqz $4,1f
    move $6,$25
    jr $6
    move $31,$4
#endif
1:  jrc $31
    .rept 3
    nop
    .endr
    .end compressed_reenter_lost_ra
#ifdef DETOURS_TEST_MICROMIPS
    .globl compressed_reenter_hb
    .ent compressed_reenter_hb
compressed_reenter_hb:
    jr.hb $25
    nop32
    .rept 4
    nop
    .endr
    .end compressed_reenter_hb

    .macro linked_reenter name, opcode, link
    .globl \name
    .ent \name
\name:
    bltz $4,1f
    nop16
    move16 $6,$25
    nop16
    \opcode $\link,$6
    li16 $4,-1
    li16 $2,0
1:  bne $\link,$5,2f
    li16 $2,0
    li16 $2,9
2:  jr16 $31
    nop16
    .end \name
    .endm
    linked_reenter compressed_linked_reenter,jalrs,3
    linked_reenter compressed_linked_reenter_hb,jalrs.hb,3
    linked_reenter compressed_linked_reenter_t9,jalrs,25

    .globl compressed_linked_reenter_lost_ra
    .ent compressed_linked_reenter_lost_ra
compressed_linked_reenter_lost_ra:
    beqzc $4,1f
    jr16 $31
    nop16
1:  nop16
    jalrs32 $31,$25
    li16 $4,1
    jr16 $7
    nop16
    .end compressed_linked_reenter_lost_ra

    .macro addiur2_return name, imm
    .globl \name
    .ent \name
\name:
    jr16 $31
    addiur2 $2,$4,\imm
    .rept 6
    nop
    .endr
    .end \name
    .endm
    addiur2_return compressed_addiur2_one,1
    addiur2_return compressed_addiur2_scaled,24
#endif

    .balign 8
    .globl compressed_leaf_enter_slot
    .ent compressed_leaf_enter_slot
compressed_leaf_enter_slot:
#ifdef DETOURS_TEST_MICROMIPS
    bnezc $4,1f
    jr16 $31
1:  addiu32 $2,$0,7
    .rept 3
    nop
    .endr
    jr $31
    addiu32 $2,$2,3
#else
    bnez $4,1f
    jr $31
1:  lw $2,24($pc)
    nop
    nop
    jr $31
    nop
    .balign 8
    .word 0,0,37,81
#endif
    .end compressed_leaf_enter_slot

    .globl compressed_leaf_falloff
    .ent compressed_leaf_falloff
compressed_leaf_falloff:
#ifdef DETOURS_TEST_MICROMIPS
    bnezc $4,1f
    jr16 $31
    nop
    nop
#else
    bnez $4,1f
    jr $31
#endif
    nop
    nop
1:  nop
    .end compressed_leaf_falloff

#ifdef DETOURS_TEST_MICROMIPS
    .globl compressed_leaf_loop
    .ent compressed_leaf_loop
compressed_leaf_loop:
    move16 $6,$31
1:  bnez16 $4,1b
    addiu32 $4,$4,-1
    jr16 $6
    li16 $2,9
    nop
    nop
    .end compressed_leaf_loop
    .globl compressed_leaf_loop_lost
    .ent compressed_leaf_loop_lost
compressed_leaf_loop_lost:
    move16 $6,$31
1:  beqz16 $4,2f
    addiu32 $4,$4,-1
    move16 $6,$4
    bc 1b
2:  jrc $6
    .end compressed_leaf_loop_lost
#endif

    .macro saved_pc name, dest
    .globl \name
    .ent \name
\name:
#ifdef DETOURS_TEST_MICROMIPS
    move16 $3,$31
    addiupc \dest,0
    li16 $2,5
    jrc $3
    .rept 3
    nop
    .endr
#else
    move $3,$31
    daddiu \dest,$pc,0
    li $2,5
    jrc $3
    nop
#endif
    .end \name
    .endm
#ifndef DETOURS_TEST_MICROMIPS
    saved_pc compressed_leaf_saved_pc,$2
    saved_pc compressed_leaf_lost_pc,$3
#endif
    .globl compressed_leaf_lost
    .ent compressed_leaf_lost
compressed_leaf_lost:
    move $3,$31
#ifdef DETOURS_TEST_MICROMIPS
    or32 $3,$3,$4
#else
    addiu $3,1
#endif
    jrc $3
    .rept 6
    nop
    .endr
    .end compressed_leaf_lost
    .macro leaf_fixture name, opcode, slot, padding
    .globl \name
    .ent \name
\name:
#ifdef DETOURS_TEST_MICROMIPS
    li16 $2,6
#else
    li $2,6
#endif
    \opcode $31
    .if \slot == 2
    addiu32 $2,$2,3
    .elseif \slot == 1
    li $2,9
    .endif
    .rept \padding
    nop
    .endr
    .end \name
    .endm
#ifdef DETOURS_TEST_MICROMIPS
    leaf_fixture compressed_leaf,jr16,1,5
    leaf_fixture compressed_leaf_c,jrc,0,6
    leaf_fixture compressed_leaf_long,jr32,2,3
    leaf_fixture compressed_leaf_hb,jr.hb,2,3
    leaf_fixture compressed_leaf_short,jrs,1,4
    leaf_fixture compressed_leaf_short_hb,jrs.hb,1,4
    .globl compressed_leaf_bad_width
    .ent compressed_leaf_bad_width
compressed_leaf_bad_width:
    .insn
    .hword 31,0x4f3c,0x3042,1
    .rept 6
    nop
    .endr
    .end compressed_leaf_bad_width
    .globl compressed_leaf_changed_ra
    .ent compressed_leaf_changed_ra
compressed_leaf_changed_ra:
    or32 $31,$4,$0
    jrc $31
    .rept 6
    nop
    .endr
    .end compressed_leaf_changed_ra
    .macro stack_return name, adjust, cleanup, smallreg=-1
    .globl \name
    .ent \name
\name:
    .if \smallreg >= 0
    addius5 $\smallreg,\adjust
    .elseif \adjust
    addiusp \adjust
    .endif
    jraddiusp \cleanup
    .rept 3
    nop32
    .endr
    .if !\adjust && \smallreg < 0
    nop
    .endif
    .end \name
    .endm
    stack_return compressed_leaf_stack,0,12
    stack_return compressed_stack_max,1028,124
    stack_return compressed_stack_min,-1032,0
    stack_return compressed_stack_positive,1024,0
    stack_return compressed_stack_negative,-1028,0
    stack_return compressed_stack_small,8,0
    stack_return compressed_stack_release,-12,12
    stack_return compressed_stack_word_min,-1024,0
    stack_return compressed_stack_word_max,1020,0
    stack_return compressed_stack_byte_min,-8,0,29
    stack_return compressed_stack_byte_max,7,0,29
    stack_return compressed_stack_bad_t9,1,0,25
#else
    leaf_fixture compressed_leaf,jr,1,2
    leaf_fixture compressed_leaf_c,jrc,0,3
#endif
    .globl compressed_leaf_missing_slot
    .ent compressed_leaf_missing_slot
compressed_leaf_missing_slot:
#ifdef DETOURS_TEST_MICROMIPS
    .rept 7
    nop
    .endr
    jr16 $31
#else
    .rept 4
    nop
    .endr
    jr $31
#endif
    .end compressed_leaf_missing_slot
    .globl compressed_leaf_live_tail
    .ent compressed_leaf_live_tail
compressed_leaf_live_tail:
    jrc $31
    li $2,8
    .rept 8
    nop
    .endr
    .end compressed_leaf_live_tail
#ifdef DETOURS_TEST_MICROMIPS
    .globl compressed_indirect_encodings
    .ent compressed_indirect_encodings
compressed_indirect_encodings:
    .insn
    .hword 0x4584,0x45bf,0x4703
    .hword 4,0x0f3c,31,0x1f3c,4,0x4f3c,31,0x5f3c
    .hword 0x45c4,0x45e4,0x03e4,0x0f3c,0x03e4,0x5f3c
    .hword 0x45df,0x00c6,0x0f3c
    nop
    .end compressed_indirect_encodings

    .globl compressed_jr_source
    .ent compressed_jr_source
compressed_jr_source:
    jr32 $4
    addiu32 $4,$0,40
    .end compressed_jr_source
    .globl compressed_jr_copy
    .ent compressed_jr_copy
compressed_jr_copy:
    nop32
    addiu32 $4,$0,40
    .end compressed_jr_copy
    .macro indirect_entry name, opcode, wide
    .globl \name
    .ent \name
\name:
    \opcode $5
    .if \wide
    addiu32 $4,$0,7
    .else
    li16 $4,7
    .endif
    .end \name
    .endm
    indirect_entry compressed_jr16,jr16,0
    indirect_entry compressed_jrc,jrc,0
    indirect_entry compressed_jrhb,jr.hb,1
    indirect_entry compressed_jrs,jrs,0
    indirect_entry compressed_jrshb,jrs.hb,0
    .globl compressed_jrstack
    .ent compressed_jrstack
compressed_jrstack:
    jraddiusp 12
    break
    .end compressed_jrstack
    .macro branch_fixture name, opcode, args:vararg
    .globl \name
    .ent \name
\name:
    \opcode \args 1f
    addiu32 $5,$5,9
    jr $31
    addiu32 $2,$5,1
1:  jr $31
    addiu32 $2,$5,2
    .end \name
    .endm
    branch_fixture compressed_micro_b,b16
    branch_fixture compressed_micro_j,j
    branch_fixture compressed_micro_eq,beqz16,$4,
    branch_fixture compressed_micro_ne,bnez16,$4,
    branch_fixture compressed_micro_eq32,beq32,$4,$5,
    branch_fixture compressed_micro_ne32,bne32,$4,$5,
    branch_fixture compressed_micro_bc,bc
    branch_fixture compressed_micro_eqzc,beqzc,$4,
    branch_fixture compressed_micro_nezc,bnezc,$4,
    branch_fixture compressed_micro_ltz,bltz,$4,
    branch_fixture compressed_micro_gez,bgez,$4,
    branch_fixture compressed_micro_lez,blez,$4,
    branch_fixture compressed_micro_gtz,bgtz,$4,
    .macro fcc_entry name, opcode, cc
    .globl \name
    .ent \name
\name:
    \opcode \cc,1f
    addiu32 $5,$5,9
    .rept 4
    nop
    .endr
    jr16 $31
    addiu32 $2,$5,1
1:  jr16 $31
    addiu32 $2,$5,2
    .end \name
    .endm
    fcc_entry compressed_fcc_f,bc1f,$fcc0
    fcc_entry compressed_fcc_t,bc1t,$fcc7
    fcc_entry compressed_fcc_f7,bc1f,$fcc7
    fcc_entry compressed_fcc_t0,bc1t,$fcc0
    .globl compressed_cop2_branches
    .ent compressed_cop2_branches
compressed_cop2_branches:
1:  .irp cc,0,1,2,3,4,5,6,7
    bc2f $cc\cc,2f
    nop32
    bc2t $cc\cc,1b
    nop32
    .endr
2:  jr16 $31
    nop32
    .end compressed_cop2_branches
    .globl compressed_msa_branches
    .ent compressed_msa_branches
compressed_msa_branches:
    .set push
    .set msa
    .macro msa_branch opcode, reg, target
    \opcode \reg,\target
    nop32
    .endm
1:  msa_branch bz.v,$w0,2f
    msa_branch bnz.v,$w31,1b
    msa_branch bz.b,$w5,2f
    msa_branch bnz.b,$w7,1b
    msa_branch bz.h,$w11,2f
    msa_branch bnz.h,$w13,1b
    msa_branch bz.w,$w17,2f
    msa_branch bnz.w,$w19,1b
    msa_branch bz.d,$w23,2f
    msa_branch bnz.d,$w29,1b
2:  jr16 $31
    nop32
    .set pop
    .end compressed_msa_branches
    .macro msa_entry name, opcode, outside
    .globl \name
    .ent \name
\name:
    .set push
    .set msa
    \opcode $w5,1f
    .set pop
    addiu32 $4,$4,1
    addius5 $4,2
    .if \outside
    jr16 $31
    addiu32 $2,$4,3
    nop16
    .endif
1:  jr16 $31
    addiu32 $2,$4,3
    .end \name
    .endm
    .macro msa_pair name, opcode
    msa_entry compressed_msa_\name,\opcode,0
    msa_entry compressed_msa_far_\name,\opcode,1
    .endm
    msa_pair bzv,bz.v
    msa_pair bnzv,bnz.v
    msa_pair bzb,bz.b
    msa_pair bnzb,bnz.b
    msa_pair bzh,bz.h
    msa_pair bnzh,bnz.h
    msa_pair bzw,bz.w
    msa_pair bnzw,bnz.w
    msa_pair bzd,bz.d
    msa_pair bnzd,bnz.d
    .globl compressed_msa_short_slot
    .ent compressed_msa_short_slot
compressed_msa_short_slot:
    .insn
    .hword 0x8165,2
    nop16
    nop16
    .rept 3
    nop16
    .endr
    jr16 $31
    nop32
    .end compressed_msa_short_slot
    .globl compressed_non_msa_branches
    .ent compressed_non_msa_branches
compressed_non_msa_branches:
    .insn
    .hword 0x815f,0,0x8180,0,0x81df,0,0x8200,0,0x82ff,0
    .hword 0x4281,0,0x42be,0
    nop
    .end compressed_non_msa_branches
    .macro pc_entry name, displacement
    .balign 4
    nop
    .globl \name
    .ent \name
\name:
    addiupc $2,\displacement
    .rept 6
    nop
    .endr
    jr $31
    nop
    .end \name
    .endm
    pc_entry compressed_pc_high_source,0
    .pushsection .micro_pc,"ax",@progbits
    pc_entry compressed_pc_zero,0
    pc_entry compressed_pc_positive,16777212
    pc_entry compressed_pc_negative,-16777216
    .globl compressed_pc_copy
    .ent compressed_pc_copy
compressed_pc_copy:
    .rept 4
    nop
    .endr
    jr $31
    nop
    .end compressed_pc_copy
    saved_pc compressed_leaf_saved_pc,$2
    saved_pc compressed_leaf_lost_pc,$3
    .popsection
    .pushsection .micro_jump,"ax",@progbits
    .macro jump_buffer name
    .globl \name
    .ent \name
\name:
    nop
    nop
    addiu32 $2,$4,7
    jr $31
    nop
    .end \name
    .endm
    jump_buffer compressed_jump_lower
    .org 0xffc
    .globl compressed_jump_edge
    .ent compressed_jump_edge
compressed_jump_edge:
    j 1f
    addiu32 $2,$4,7
    li16 $2,0
1:  jr $31
    addiu32 $2,$2,5
    .end compressed_jump_edge
    .globl compressed_short_edge
    .ent compressed_short_edge
compressed_short_edge:
    b16 1b
    addiu32 $2,$4,7
    .end compressed_short_edge
    .org 0x12000
    jump_buffer compressed_jump_upper
    branch_fixture compressed_far_bc,bc
    branch_fixture compressed_far_eqzc,beqzc,$4,
    branch_fixture compressed_far_nezc,bnezc,$4,
    invalid_link_entry compressed_exchange_wrong_mode,0xf000,0x4400
    .org 0x24000
    .globl compressed_compact_destination
    .ent compressed_compact_destination
compressed_compact_destination:
    .rept 4
    nop32
    .endr
    addiu32 $5,$5,9
    jr $31
    addiu32 $2,$5,1
    .end compressed_compact_destination
    .popsection
#else
    .macro pc16_entry name, opcode, displacement
    .balign 4
    nop
    .globl \name
    .ent \name
\name:
    \opcode $2,$pc,\displacement
    .rept 4
    nop
    .endr
    jr $31
    nop
    .end \name
    .endm
    .macro pc16_buffer name
    .globl \name
    .ent \name
\name:
    .rept 14
    nop
    .endr
    jr $31
    nop
    .end \name
    .endm
    pc16_entry compressed_pc_dshort,daddiu,124
    pc16_entry compressed_pc_dext,daddiu.e,-32768
    .macro load_entry name, opcode, forward
    .balign 8
    .if !\forward
    .globl \name\()_data
\name\()_data:
    .dword 0x1234567887654321
    .endif
    nop
    .globl \name
    .ent \name
\name:
    .if \forward
    \opcode $2,16($pc)
    .else
    \opcode $2,-8($pc)
    .endif
    .rept 4
    nop
    .endr
    jr $31
    nop
    .end \name
    .if \forward
    .balign 8
    .globl \name\()_data
\name\()_data:
    .dword 0x1234567887654321
    .endif
    .endm
    load_entry compressed_lw,lw,1
    load_entry compressed_ld,ld,1
    load_entry compressed_lw_ext,lw.e,0
    load_entry compressed_ld_ext,ld.e,0
    .macro return_pc name, opcode, load, displacement=16
    .balign 8
    nop
    .globl \name
    .ent \name
\name:
    jr $31
    .if \load
    \opcode $2,\displacement($pc)
    .else
    \opcode $2,$pc,16
    .endif
    .rept 3
    nop
    .endr
    .end \name
    .balign 8
    .dword 0x1234567887654321
    .endm
    return_pc compressed_return_lw,lw,1
    return_pc compressed_return_ld,ld,1
    return_pc compressed_return_dpc,daddiu,0
    return_pc compressed_return_overlap,ld,1,0
    .balign 8
    nop
    .globl compressed_load_overlap
    .ent compressed_load_overlap
compressed_load_overlap:
    ld $2,0($pc)
    .rept 5
    nop
    .endr
    jr $31
    nop
    .end compressed_load_overlap
    .balign 8
    pc16_buffer compressed_pc_high_copy
    .pushsection .mips16_pc,"ax",@progbits
    pc16_entry compressed_pc_short_zero,addiu,0
    pc16_entry compressed_pc_short,addiu,1020
    pc16_entry compressed_pc_extended,addiu.e,32767
    pc16_entry compressed_pc_minus,addiu.e,-32768
    pc16_buffer compressed_pc_low_copy
    return_pc compressed_return_pc,addiu,0
    dual_address compressed_dual_addiu,addiu
    .popsection
#endif
    .space 4096
    .globl compressed_copy
    .ent compressed_copy
compressed_copy:
    nop
    nop
#ifdef DETOURS_TEST_MICROMIPS
    addiu32 $5,$5,9
    jr $31
    addiu32 $2,$5,1
#else
    jr $31
    nop
#endif
    .end compressed_copy
    .section .note.GNU-stack,"",@progbits
