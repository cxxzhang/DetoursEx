    .text
    .set noreorder
    .globl _start
_start:
    .macro check_site site, displacement, failure
    dla $25,\site
    ori $25,$25,1
    jalr $25
    nop
    dla $8,\site
    li $9,-4
    and $8,$8,$9
    daddiu $8,$8,\displacement
    bne $2,$8,finished
    li $4,\failure
    .endm
    check_site same_word,DETOURS_SAME_WORD_DELTA,1
    check_site next_word,DETOURS_NEXT_WORD_DELTA,2
    move $4,$0
finished:
    .ifdef DETOURS_GNU_SIM_N64
    break 0x3ff
    .else
    li $2,5058
    syscall
    .endif
    .set micromips
    .balign 4
    .ent same_word
same_word:
    jr16 $31
    addiupc $2,0
    .end same_word
    .balign 4
    nop16
    .ent next_word
next_word:
    jr16 $31
    addiupc $2,0
    .end next_word
