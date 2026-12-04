; *******************************************************
; *                                                     *
; *  -------------------------------------------------  *
; *  |  0  |  1  |  2  |  3  |  4  |  5  |  6  |  7  |  *
; *  -------------------------------------------------  *
; *  | 0x0 | 0x4 | 0x8 | 0xc | 0x10| 0x14| 0x18| 0x1c|  *
; *  -------------------------------------------------  *
; *  |deall|limit| base|hiddn|  v1 |  v2 |  v3 |  v4 |  *
; *  -------------------------------------------------  *
; *  -------------------------------------------------  *
; *  |  8  |  9  |  10 |  11 |  12 |  13 |  14 |  15 |  *
; *  -------------------------------------------------  *
; *  | 0x20| 0x24| 0x28| 0x2c| 0x30| 0x34| 0x38| 0x3c|  *
; *  -------------------------------------------------  *
; *  |  v5 |  v6 |  v7 |  v8 |  lr |  pc | FCTX| DATA|  *
; *  -------------------------------------------------  *
; *                                                     *
; *******************************************************

	AREA |.text|, CODE
    ALIGN 4

	EXPORT notify_caller_ms_asm
	EXPORT get_notify_caller_ms_asm_size


notify_caller_ms_asm proc
	;; 保存寄存器
	;; PUSH到栈上，用来保存返回地址
	PUSH			{R0}
	PUSH			{R0-R12,LR}
	VPUSH           {D0-D15}
	VPUSH           {D16-D31}
	SUB             SP, SP, #0x10
	PUSH			{R0}
	MRS				R0, CPSR
	PUSH			{R0}
	SUB             SP, SP, #0x10

	;;构造第5个参数,原SP
	ADD  R0, SP, #0x164
	STR  R0, [SP, #0x0]

	;;构造第6个参数,本函数地址
	BL get_notify_caller_ms_asm_pc
	STR R0, [SP, #4]

	;;调用notify_caller_ms_arm
	LDR R0, =0xAABBCCDD
	BLX R0

	cmp R0, #0
    beq get_notify_caller_ms_asm_exit
	;; 存储返回地址，对应第一行的POP R0
    STR  R0, [SP, #0x160]
	;; 还原寄存器
	ADD             SP, SP, #0x10
	POP 			{R0}
	MSR				CPSR, R0
	POP 			{R0}
	ADD             SP, SP, #0x10
	VPOP           	{D16-D31}
	VPOP           	{D0-D15}
	POP 			{R0-R12,LR}

	;; 从栈上弹出返回地址
	POP				PC

get_notify_caller_ms_asm_pc
	;; 还原函数入口地址
	MOV R0, LR
	SUB R0, R0, #0x23
    MOV PC, LR

get_notify_caller_ms_asm_exit
	;; 还原寄存器
	ADD             SP, SP, #0x10
	POP 			{R0}
	MSR				CPSR, R0
	POP 			{R0}
	ADD             SP, SP, #0x10
	VPOP           	{D16-D31}
	VPOP           	{D0-D15}
	POP 			{R0-R12,LR}
	;; 对应第一行的POP R0
	ADD              SP, SP, #0x4
	MOV				 PC,LR
	NOP
	NOP
	NOP
	NOP


	ENDP

get_notify_caller_ms_asm_size proc

	ENDP

	END
