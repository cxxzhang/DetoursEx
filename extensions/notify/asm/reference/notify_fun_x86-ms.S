.386
.model flat, c
.code
notify_caller_ms_asm PROC FRAME
	;; 保存寄存器信息,这两个指令会把栈往上抬0x24个字节
	pushad
	pushfd

	//抬栈，放到pushfd后面是因为这个操作会改变EFL寄存器的值
	sub esp, 010h

	;; 获取函数入口地址信息
	call notify_caller_get_eip

	;; 构造第二个参数:函数的入口地址
	push eax

	;; 构造第一个参数:原esp的值
	mov eax,ebp
	add  eax, 04h
	push eax

	;; 0xaaaaaaaa作为标记，生成代理函数时，会被填充成notify_caller_ms_x86函数地址
	mov eax, 0aaaaaaaah
	;; 调用notify_caller_ms_x86
	call eax

	;;上面两个参数的push和sub，这里平衡一下栈
	pop [esp+08h]
	pop [esp+04h]

	;; 判断是否阻断，阻断时则不会返回执行函数的地址
	test eax, eax
	je notify_caller_ms_asm_exit
	;; 还原寄存器信息和栈信息
	add esp, 010h

	popfd
	popad

	;; leave指令会自动还原栈
	leave
	jmp  notify_caller_jmp_target

notify_caller_get_eip:
;; 这里直接用字节码了，ret指令时，汇编生成的代码自动加了leave指令
db 058h                   ; pop         eax
db 050h                   ; push        eax
db 083h, 0E8h, 0dh        ; sub         eax,0dh
db 0C3h                   ; ret

;; 0xdddddddd 会被填充成Trampoline的地址
notify_caller_jmp_target:
db 0FFh,025h,0ddh,0ddh,0ddh,0ddh

notify_caller_ms_asm_exit:
	add esp, 010h
	popfd
	popad
    ret 04h

notify_caller_ms_asm ENDP

get_notify_caller_ms_asm_size PROC FRAME
mov eax, 0
ret
get_notify_caller_ms_asm_size ENDP

END
