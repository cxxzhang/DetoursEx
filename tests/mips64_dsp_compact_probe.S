    .text
    .set noreorder
    .globl _start
_start:
#ifdef DETOURS_DSP_R6_PROBE
#if DETOURS_DSP_R6_PROBE == 0
    nop
#elif DETOURS_DSP_R6_PROBE == 1
    wrdsp $0, 1
#elif DETOURS_DSP_R6_PROBE == 2
    bposge32c taken
#else
#error Unknown R6 DSP probe
#endif
    ori $4, $0, 5
    ori $2, $0, 5058
    syscall
taken:
    ori $4, $0, 6
#else
    ori $8, $0, 32
    wrdsp $8, 1
    bposge32 control_passed
    nop
    ori $4, $0, 1
    b exit
    nop
control_passed:
#ifdef DETOURS_DSP_COMPACT_PROBE
    .word 0x04180003
    ori $4, $0, 2
    b exit
    nop
#endif
    move $4, $0
exit:
#endif
    ori $2, $0, 5058
    syscall
