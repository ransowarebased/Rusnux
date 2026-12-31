// Freestanding Linux x86-64 ABI checks. Exit status identifies the failed step.
.intel_syntax noprefix
.text
.globl _start
_start:
    sub rsp, 1024
    and rsp, -32
    mov r12d, 1
    // Query SIGUSR1 and round-trip the mask.
    mov eax, 13
    mov edi, 10
    xor esi, esi
    mov rdx, rsp
    mov r10d, 8
    syscall
    test rax, rax
    jne fail
    cmp qword ptr [rsp], 0
    jne fail
    inc r12d
    mov qword ptr [rsp], 512
    mov eax, 14
    xor edi, edi
    mov rsi, rsp
    lea rdx, [rsp+8]
    syscall
    test rax, rax
    jne fail
    mov eax, 14
    mov edi, 2
    mov rsi, rdx
    lea rdx, [rsp+16]
    syscall
    cmp qword ptr [rsp+16], 512
    jne fail
    inc r12d
    mov eax, 228
    mov edi, 1
    mov rsi, rsp
    syscall
    test rax, rax
    jne fail
    cmp qword ptr [rsp+8], 1000000000
    jae fail
    inc r12d
    mov eax, 318
    mov rdi, rsp
    mov esi, 32
    xor edx, edx
    syscall
    cmp rax, 32
    jne fail
    mov rax, [rsp]
    cmp rax, [rsp+8]
    je fail
    inc r12d
    mov eax, 273
    mov [rsp], rsp
    mov rdi, rsp
    mov esi, 24
    syscall
    test rax, rax
    jne fail
    mov eax, 274
    xor edi, edi
    lea rsi, [rsp+24]
    lea rdx, [rsp+32]
    syscall
    cmp [rsp+24], rsp
    jne fail
    cmp qword ptr [rsp+32], 24
    jne fail
    inc r12d
    mov eax, 334
    lea rdi, [rsp+64]
    mov esi, 32
    xor edx, edx
    mov r10d, 0x53053053
    syscall
    test rax, rax
    jne fail
    cmp qword ptr [rsp+64], 0
    jne fail
    // Force preemption in an active restartable sequence. Execution must
    // reach the registered abort address, with the descriptor cleared.
    lea rax, [rip+critical]
    mov [rsp+136], rax
    mov qword ptr [rsp+128], 0
    mov qword ptr [rsp+144], 4
    lea rax, [rip+abort]
    mov [rsp+152], rax
    lea rax, [rsp+128]
    mov [rsp+72], rax
critical:
    pause
    jmp short critical
    .long 0x53053053
abort:
    cmp qword ptr [rsp+72], 0
    jne fail
    mov eax, 334
    mov edx, 1
    syscall
    test rax, rax
    jne fail
    cmp dword ptr [rsp+68], -1
    jne fail
    // An uncooperative child must be preempted before its parent can kill it.
    inc r12d
    mov eax, 57
    syscall
    test rax, rax
    js fail
    jz spin
    mov rdi, rax
    mov eax, 62
    mov esi, 9
    syscall
    test rax, rax
    jne fail
    mov eax, 61
    lea rsi, [rsp+80]
    xor edx, edx
    xor r10d, r10d
    syscall
    cmp rax, rdi
    jne fail
    cmp dword ptr [rsp+80], 9
    jne fail
    // Verify sigaltstack(2) (syscall 131): install, query old_ss, disable.
    inc r12d
    sub rsp, 64
    lea rax, [rsp+512]
    mov [rsp+0], rax
    mov dword ptr [rsp+8], 0
    mov dword ptr [rsp+12], 0
    mov qword ptr [rsp+16], 4096
    mov eax, 131
    mov rdi, rsp
    xor esi, esi
    syscall
    test rax, rax
    jne fail
    mov eax, 131
    xor edi, edi
    lea rsi, [rsp+24]
    syscall
    test rax, rax
    jne fail
    lea rax, [rsp+512]
    cmp [rsp+24], rax
    jne fail
    cmp qword ptr [rsp+40], 4096
    jne fail
    mov dword ptr [rsp+8], 2
    mov qword ptr [rsp+16], 0
    mov qword ptr [rsp+0], 0
    mov eax, 131
    mov rdi, rsp
    xor esi, esi
    syscall
    test rax, rax
    jne fail
    add rsp, 64
    xor r12d, r12d
fail:
    mov rdi, r12
    mov eax, 60
    syscall
    ud2
spin:
    pause
    jmp spin
