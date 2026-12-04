.text
.equ notify_frame_size, 592
.balign 8
.globl detour_notify_asm_begin
.hidden detour_notify_asm_begin
.globl detour_notify_asm_end
.hidden detour_notify_asm_end
detour_notify_asm_begin:
    pcaddi $t0, 0
    b .Lentry
    .dword 0xbbbbbbbbaaaaaaaa
.Lentry:
    addi.d $sp, $sp, -notify_frame_size
    .irp reg,1,2,4,5,6,7,8,9,10,11,13,14,15,16,17,18,19,20,22,23,24,25,26,27,28,29,30,31
    st.d $r\reg, $sp, (8*\reg)
    .endr
    .irp reg,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    fst.d $f\reg, $sp, (256+8*\reg)
    .endr
    movfcsr2gr $t1, $fcsr0
    st.d $t1, $sp, 512
    .irp reg,0,1,2,3,4,5,6,7
    movcf2gr $t1, $fcc\reg
    st.d $t1, $sp, (520+8*\reg)
    .endr
    move $a0, $t0
    move $a1, $sp
    addi.d $a2, $sp, notify_frame_size
    ld.d $t1, $t0, 8
    jirl $ra, $t1, 0
    move $t0, $a0
    ld.d $t1, $sp, 512
    movgr2fcsr $fcsr0, $t1
    .irp reg,0,1,2,3,4,5,6,7
    ld.d $t1, $sp, (520+8*\reg)
    movgr2cf $fcc\reg, $t1
    .endr
    .irp reg,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    fld.d $f\reg, $sp, (256+8*\reg)
    .endr
    .irp reg,1,2,4,5,6,7,8,9,10,11,13,14,15,16,17,18,19,20,22,23,24,25,26,27,28,29,30,31
    ld.d $r\reg, $sp, (8*\reg)
    .endr
    addi.d $sp, $sp, notify_frame_size
    beqz $t0, .Lblocked
    jirl $zero, $t0, 0
.Lblocked:
    addi.d $sp, $sp, 0
    move $a0, $zero
    jirl $zero, $ra, 0
detour_notify_asm_end:
.section .note.GNU-stack,"",@progbits
