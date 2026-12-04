;*******************************************************
 AREA |.text|, CODE, ALIGN=4, CODEALIGN
 EXPORT notify_caller_ms_asm
 EXPORT get_notify_caller_ms_asm_size


notify_caller_ms_asm proc

    //抬栈,保存x0和sp
	sub  sp, sp, #0x10
	str  x0, [sp]
	mov  x0, sp
	add  x0, x0, #0x10
	str  x0, [sp, #0x8]

	 //抬栈,保存其他寄存器
    sub  sp, sp, #0x200
	 //保存x1-x30
    stp  x1,  x2,  [sp, #0x10]
    stp  x3,  x4,  [sp, #0x20]
    stp  x5,  x6,  [sp, #0x30]
    stp  x7,  x8,  [sp, #0x40]
    stp  x9,  x10, [sp, #0x50]
    stp  x11, x12, [sp, #0x60]
    stp  x13, x14, [sp, #0x70]
    stp  x15, x16, [sp, #0x80]
    stp  x17, x18, [sp, #0x90]
    stp  x19, x20, [sp, #0xa0]
    stp  x21, x22, [sp, #0xb0]
    stp  x23, x24, [sp, #0xc0]
    stp  x25, x26, [sp, #0xd0]
    stp  x27, x28, [sp, #0xe0]
    stp  x29, x30, [sp, #0xf0]

    //保存q0-q7
    stp  q0,  q1,  [sp, #0x100]
    stp  q2,  q3,  [sp, #0x120]
    stp  q4,  q5,  [sp, #0x140]
    stp  q6,  q7,  [sp, #0x160]

    //保存原SP
    str  x0, [sp, #0x00]
	bl  get_notify_caller_ms_asm_pc
	 //保存函数入口地址
	str  x0, [sp, #0x08]

    //----抬栈，准备调用notify_caller_ms_arm64
    sub  sp, sp, #0x20
    //构造第九个参数，原sp
    ldr x0, [SP,#0x20]
    str x0,[SP]
     //构造第九10个参数，本函数地址
    ldr x0,[SP,#0x28]
    str x0,[SP,#0x08]

    ldr x8, =0xbbbbbbbbaaaaaaaa
	blr x8

    //----还原sp
    add sp, sp, #0x20

   //还原q0-q7
    ldp  q0,  q1,  [sp, #0x100]
    ldp  q2,  q3,  [sp, #0x120]
    ldp  q4,  q5,  [sp, #0x140]
    ldp  q6,  q7,  [sp, #0x160]

    //还原x1-x30
    ldp  x1,  x2,  [sp, #0x10]
    ldp  x3,  x4,  [sp, #0x20]
    ldp  x5,  x6,  [sp, #0x30]
    ldp  x7,  x8,  [sp, #0x40]
    ldp  x9,  x10, [sp, #0x50]
    ldp  x11, x12, [sp, #0x60]
    ldp  x13, x14, [sp, #0x70]
    ldp  x15, x16, [sp, #0x80]
    ldp  x17, x18, [sp, #0x90]
    ldp  x19, x20, [sp, #0xa0]
    ldp  x21, x22, [sp, #0xb0]
    ldp  x23, x24, [sp, #0xc0]
    ldp  x25, x26, [sp, #0xd0]
    ldp  x27, x28, [sp, #0xe0]
    ldp  x29, x30, [sp, #0xf0]
    //还原sp
    add sp, sp, #0x200

    //判断返回值
    cmp x0, #0
    beq get_notify_caller_ms_asm_exit
	mov x16, x0
	ldr x0, [sp]
	add sp, sp, #0x10
    br x16


get_notify_caller_ms_asm_pc
	mov x0,x30
	sub x0, x0, #0x6c
    ret

get_notify_caller_ms_asm_exit
	ldr  x0, [sp]
	add sp, sp, #0x10
    ret
	ENDP

get_notify_caller_ms_asm_size proc
    ret
    ENDP

    END
