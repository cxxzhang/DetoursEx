.code

; 实现64位汇编的pushad和popad。更完整的实现可以参考setjmp/longjmp和GetThreadContext/SetThreadContext
pushad MACRO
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

sub rsp, 16 * 16 ; space for SSEx registers
movdqu [rsp + 15 * 16], xmm0
movdqu [rsp + 14 * 16], xmm1
movdqu [rsp + 13 * 16], xmm2
movdqu [rsp + 12 * 16], xmm3
movdqu [rsp + 11 * 16], xmm4
movdqu [rsp + 10 * 16], xmm5
movdqu [rsp + 9 * 16], xmm6
movdqu [rsp + 8 * 16], xmm7
movdqu [rsp + 7 * 16], xmm8
movdqu [rsp + 6 * 16], xmm9
movdqu [rsp + 5 * 16], xmm10
movdqu [rsp + 4 * 16], xmm11
movdqu [rsp + 3 * 16], xmm12
movdqu [rsp + 2 * 16], xmm13
movdqu [rsp + 1 * 16], xmm14
movdqu [rsp + 0 * 16], xmm15

ENDM


; popad
popad MACRO

add rsp, 16 * 16 ; restore for SSEx registers
movdqu xmm15, [rsp - 16 * 16]
movdqu xmm14, [rsp - 15 * 16]
movdqu xmm13, [rsp - 14 * 16]
movdqu xmm12, [rsp - 13 * 16]
movdqu xmm11, [rsp - 12 * 16]
movdqu xmm10, [rsp - 11 * 16]
movdqu xmm9, [rsp - 10 * 16]
movdqu xmm8, [rsp - 9 * 16]
movdqu xmm7, [rsp - 8 * 16]
movdqu xmm6, [rsp - 7 * 16]
movdqu xmm5, [rsp - 6 * 16]
movdqu xmm4, [rsp - 5 * 16]
movdqu xmm3, [rsp - 4 * 16]
movdqu xmm2, [rsp - 3 * 16]
movdqu xmm1, [rsp - 2 * 16]
movdqu xmm0, [rsp - 1 * 16]

popfq

pop        r15
pop        r14
pop        r13
pop        r12
pop        r11
pop        r10
pop        r9
pop        r8
pop        rdi
pop        rsi
pop        rbp
pop        rbx
pop        rdx
pop        rcx
pop        rax
pop        rsp
ENDM

notify_caller_ms_asm PROC FRAME
.endprolog
	push rbp
	mov  rbp, rsp

	;; 保存寄存器信息,这两个指令会把栈往上抬0x24个字节
	pushad

	; ; 抬栈，64位系统需要保证rsp按照16字节对齐。此时的rsp的位置 = rbp - 190h
	push rsp
	and  rsp, 0fffffffffffffff0h
	sub  rsp, 050h

	;; 保存 rip 信息
	call notify_caller_get_rip
	mov  [rsp + 040h], rax

	;; 构造第五个参数:原rsp的值。rcx,rdx,r8,r9都没变，不需要动
	mov  rax, rbp
	add  rax, 08h
	mov  [rsp + 20h], rax

	;; 构造第六个参数:函数的入口地址
	mov  rax, [rsp + 040h]
	mov  [rsp + 28h], rax

	;; 0xaaaaaaaaaaaaaaaa作为标记，生成代理函数时，会被填充成notify_caller_ms_x64函数地址
	mov rax, 0aaaaaaaaaaaaaaaah
	call rax


	;; 判断是否阻断，阻断时则不会返回执行函数的地址
	test rax, rax
	je notify_caller_ms_asm_exit

	;; 还原寄存器信息和栈信息
	add  rsp, 050h
	mov  rsp, [rbp - 190h]
	popad
	leave
	jmp  notify_caller_jmp_target

notify_caller_get_rip:
	pop rax
	push rax
	;; -0b1h是为了得到notify_caller_ms_asm的起始地址
	sub rax, 0b1h
	ret

notify_caller_jmp_target:
	db 0FFh,025h,00h,00h,00h,00h
	db 0ddh,0ddh,0ddh,0ddh,0ddh,0ddh,0ddh,0ddh

notify_caller_ms_asm_exit:
	add  rsp, 050h
	mov  rsp, [rbp - 190h]
	popad
	leave
    ret 04h

notify_caller_ms_asm ENDP

get_notify_caller_ms_asm_size PROC FRAME
.endprolog
mov rax, 0
ret
get_notify_caller_ms_asm_size ENDP

END
