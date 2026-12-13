EXTERN StackSentryIcDispatch:PROC
PUBLIC StackSentryIcStub

.code

StackSentryIcStub PROC
    ; Save volatile general-purpose registers + RFLAGS on entry from syscall return.
    ; On entry: R10 = user return RIP, RAX = syscall NTSTATUS, RSP = user RSP.
    push rax
    push rcx
    push rdx
    push r8
    push r9
    push r10
    push r11
    pushfq

    ; Original user RSP is now [rsp + 64]
    lea rax, [rsp + 64]
    mov rdx, rsp

    ; Align stack to 16 bytes for Win64 ABI and allocate:
    ;   [rsp + 0x00 .. 0x1F] = 32-byte shadow space
    ;   [rsp + 0x20 .. 0x7F] = IcRegisterFrame (96 bytes)
    ;   [rsp + 0x80 .. 0xDF] = XMM0..XMM5 (96 bytes)
    and rsp, -16
    sub rsp, 224

    movaps xmmword ptr [rsp + 080h], xmm0
    movaps xmmword ptr [rsp + 090h], xmm1
    movaps xmmword ptr [rsp + 0A0h], xmm2
    movaps xmmword ptr [rsp + 0B0h], xmm3
    movaps xmmword ptr [rsp + 0C0h], xmm4
    movaps xmmword ptr [rsp + 0D0h], xmm5

    mov [rsp + 020h], r10
    mov [rsp + 028h], rax
    mov r8, [rdx + 56]
    mov [rsp + 030h], r8
    mov [rsp + 038h], rbx
    mov [rsp + 040h], rbp
    mov [rsp + 048h], rsi
    mov [rsp + 050h], rdi
    mov [rsp + 058h], r12
    mov [rsp + 060h], r13
    mov [rsp + 068h], r14
    mov [rsp + 070h], r15
    mov r8, [rdx]
    mov [rsp + 078h], r8

    ; RBX is callee-saved under Win64 ABI; hold saved-volatile pointer across call.
    mov rbx, rdx

    lea rcx, [rsp + 020h]
    call StackSentryIcDispatch

    movaps xmm0, xmmword ptr [rsp + 080h]
    movaps xmm1, xmmword ptr [rsp + 090h]
    movaps xmm2, xmmword ptr [rsp + 0A0h]
    movaps xmm3, xmmword ptr [rsp + 0B0h]
    movaps xmm4, xmmword ptr [rsp + 0C0h]
    movaps xmm5, xmmword ptr [rsp + 0D0h]

    mov rcx, rbx
    mov rbx, [rsp + 038h]
    mov rsp, rcx

    popfq
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdx
    pop rcx
    pop rax

    jmp r10
StackSentryIcStub ENDP

END
