    .text
    .set noreorder

    .macro slot_begin
#ifdef DETOURS_PCREL_DELAY_SLOT
    beq $0, $0, 991f
#endif
    .endm

    .macro slot_end
#ifdef DETOURS_PCREL_DELAY_SLOT
    break
991:
#endif
    .endm
    .balign 8
load_data:
    .dword 0x1234567880000001

    .globl _start
_start:
    daddiu $4, $0, 1
    slot_begin
addiupc_site:
    addiupc $2, -4
    slot_end
    dla $8, addiupc_site - 4
    bnec $2, $8, exit

    daddiu $4, $0, 2
    slot_begin
auipc_site:
    auipc $2, 0xffff
    slot_end
    dla $8, auipc_site - 0x10000
    bnec $2, $8, exit

    daddiu $4, $0, 3
    slot_begin
aluipc_site:
    aluipc $2, 0xffff
    slot_end
    dla $8, aluipc_site - 0x10000
    dsrl $8, $8, 16
    dsll $8, $8, 16
    bnec $2, $8, exit

    daddiu $4, $0, 4
    slot_begin
    lwpc $2, load_data
    slot_end
    dli $8, 0xffffffff80000001
    bnec $2, $8, exit

    daddiu $4, $0, 5
    slot_begin
    lwupc $2, load_data
    slot_end
    dli $8, 0x80000001
    bnec $2, $8, exit

    daddiu $4, $0, 6
    .balign 8
#ifndef DETOURS_PCREL_DELAY_SLOT
    nop
#endif
    slot_begin
    ldpc $2, load_data
    slot_end
    dli $8, 0x1234567880000001
    bnec $2, $8, exit

#ifdef DETOURS_PCREL_DELAY_SLOT
    daddiu $4, $0, 7
    bc cross_boundary_branch
    nop
    .balign 65536
    .space 65532
cross_boundary_branch:
    beq $0, $0, cross_boundary_target
cross_boundary_slot:
    aluipc $2, 0
    break
cross_boundary_target:
    dla $8, cross_boundary_slot
    bnec $2, $8, exit
#endif

    move $4, $0
exit:
    daddiu $2, $0, 5058
    syscall
