.text
.intel_syntax noprefix
.balign 4
.globl detour_notify_asm_begin
.hidden detour_notify_asm_begin
.globl detour_notify_asm_end
.hidden detour_notify_asm_end
detour_notify_asm_begin:
.Lstart:
	push        ebp
	mov         ebp,esp
	pushad
	pushfd
	cld
	call .Lnotify_caller_get_eip
.Lreturn_pc:
	mov         esi,eax
	mov         ebx,dword ptr [eax+.Lstate_format-.Lstart]
	cmp         ebx,1
	ja          .Lsave_extended
	sub         esp,512
	and         esp,-16
	mov         edi,esp
	test        ebx,ebx
	jnz         .Lsave_sse
	fnsave      [edi]
	jmp         .Lset_x87_control
.Lsave_sse:
	fxsave      [edi]
	fninit
	jmp         .Lset_x87_control
.Lsave_extended:
	mov         ecx,ebx
	shr         ecx,8
	mov         edi,esp
	sub         edi,ecx
	and         edi,-64
	mov         ecx,esp
.Lprobe_stack:
	sub         ecx,0x1000
	cmp         ecx,edi
	jbe         .Lstack_probed
	test        byte ptr [ecx],0
	jmp         .Lprobe_stack
.Lstack_probed:
	test        byte ptr [edi],0
	mov         esp,edi
	lea         edi,[esp+512]
	xor         eax,eax
	mov         ecx,16
	rep stosd
	mov         edi,esp
	movzx       eax,bl
	xor         edx,edx
	xsave       [edi]
	fninit
.Lset_x87_control:
	fldcw       word ptr [edi]
	sub         esp,8
	push        esi
	mov         eax,ebp
	add         eax,4
	push        eax
	mov eax, 0xaaaaaaaa
	call        eax
	cmp         ebx,1
	ja          .Lrestore_extended
	test        ebx,ebx
	jnz         .Lrestore_sse
	fnclex
	frstor      [edi]
	jmp         .Lstate_restored
.Lrestore_sse:
	fxrstor     [edi]
	jmp         .Lstate_restored
.Lrestore_extended:
	mov         esi,eax
	movzx       eax,bl
	xor         edx,edx
	xrstor      [edi]
	mov         eax,esi
.Lstate_restored:
	lea         esp,[ebp-0x24]
	test        eax,eax
	je          .Lnotify_caller_ms_asm_exit
	popfd
	popad
	leave
	jmp         .Lnotify_caller_jmp_target
.Lnotify_caller_get_eip:
	pop         eax
	push        eax
	sub eax, .Lreturn_pc - .Lstart
	ret
.Lnotify_caller_jmp_target:
	jmp DWORD PTR [0xdddddddd]
.Lstate_format:
	.long       0x5efe5efe
.Lnotify_caller_ms_asm_exit:
	popfd
	popad
	leave
	cld
	ret 0
detour_notify_asm_end:
.section .note.GNU-stack,"",@progbits
