.text
.intel_syntax noprefix
.balign 4
#ifndef _WIN32
.globl detour_notify_asm_begin
.hidden detour_notify_asm_begin
.hidden detour_notify_asm_end
#endif
detour_notify_asm_begin:
.Lstart:
#ifndef _WIN32
    lea         rsp,[rsp-0x80]
#endif
    push        rbp
    mov         rbp,rsp
    push        rsp
    push        rax
    push        rcx
    push        rdx
    push        rbx
    push        rbp
    push        rsi
    push        rdi
    push        r8
    push        r9
    push        r10
    push        r11
    push        r12
    push        r13
    push        r14
    push        r15
    pushfq
    cld
    mov         r13d,dword ptr [rip+.Lstate_format]
    test        r13d,r13d
    jz          .Lsave_legacy
    mov         r11d,dword ptr [rip+.Lstate_format+4]
    mov         r12,rsp
    sub         r12,r11
    and         r12,-64
    lea         r14,[r12-0x30]
    mov         r11,rsp
.Lprobe_stack:
    sub         r11,0x1000
    cmp         r11,r14
    jbe         .Lstack_probed
    test        byte ptr [r11],0
    jmp         .Lprobe_stack
.Lstack_probed:
    test        byte ptr [r14],0
    mov         rsp,r14
    xor         eax,eax
    .irp offset,512,520,528,536,544,552,560,568
    mov         [r12+\offset],rax
    .endr
    mov         eax,r13d
    xor         edx,edx
    xsave64     [r12]
    jmp         .Lstate_saved
.Lsave_legacy:
    xor         r13d,r13d
    and         rsp,-16
    sub         rsp,0x230
    lea         r12,[rsp+0x30]
    fxsave64    [r12]
.Lstate_saved:
    fninit
    fldcw       word ptr [r12]
#ifdef _WIN32
    lea         rax,[rbp+0x08]
    mov         [rsp+0x20],rax
    lea         rax,[rip+.Lstart]
    mov         [rsp+0x28],rax
#else
    lea         rax,[rbp+0x88]
    mov         [rsp],rax
    lea         rax,[rip+.Lstart]
    mov         [rsp+0x08],rax
#endif
    mov         rcx,[rbp-0x18]
    mov         rdx,[rbp-0x20]
    movabs      rax,0xaaaaaaaaaaaaaaaa
    call        rax
    test        r13d,r13d
    jz          .Lrestore_legacy
    mov         r11,rax
    mov         eax,r13d
    xor         edx,edx
    xrstor64    [r12]
    mov         rax,r11
    jmp         .Lstate_restored
.Lrestore_legacy:
    fxrstor64   [r12]
.Lstate_restored:
    lea         rsp,[rbp-0x88]
    test        rax,rax
    je          .Lexit

.macro RESTORE_REGISTERS
    popfq
    pop         r15
    pop         r14
    pop         r13
    pop         r12
    pop         r11
    pop         r10
    pop         r9
    pop         r8
    pop         rdi
    pop         rsi
    pop         rbp
    pop         rbx
    pop         rdx
    pop         rcx
    pop         rax
    pop         rsp
    leave
#ifndef _WIN32
    lea         rsp,[rsp+0x80]
#endif
.endm

    RESTORE_REGISTERS
    jmp         QWORD PTR [rip+.Ltarget]
.Ltarget:
    .quad       0xdddddddddddddddd
.Lstate_format:
    .quad       0x5efe5efea1c31742
.Lexit:
    RESTORE_REGISTERS
    cld
    ret         0
#ifndef _WIN32
.globl detour_notify_asm_end
detour_notify_asm_end:
.section .note.GNU-stack,"",@progbits
#endif
