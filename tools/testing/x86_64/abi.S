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
    mov eax, dword ptr [rsp+64]
    cmp eax, dword ptr [rsp+68]
    jne fail
    cmp eax, 8
    jae fail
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
    // Install an alternate signal stack in .bss with sigaltstack(2) and
    // query it back.
    inc r12d
    lea rax, [rip+altstack]
    mov [rip+ss_new], rax
    mov qword ptr [rip+ss_new+8], 0
    mov qword ptr [rip+ss_new+16], 8192
    mov eax, 131
    lea rdi, [rip+ss_new]
    xor esi, esi
    syscall
    test rax, rax
    jne fail
    mov eax, 131
    xor edi, edi
    lea rsi, [rip+ss_old]
    syscall
    test rax, rax
    jne fail
    lea rax, [rip+altstack]
    cmp [rip+ss_old], rax
    jne fail
    cmp dword ptr [rip+ss_old+8], 0
    jne fail
    cmp qword ptr [rip+ss_old+16], 8192
    jne fail
    // Catch SIGUSR1 on it (SA_ONSTACK | SA_RESTORER).
    inc r12d
    lea rax, [rip+usr1_handler]
    mov [rip+sa_new], rax
    mov qword ptr [rip+sa_new+8], 0x0c000000
    lea rax, [rip+usr1_restorer]
    mov [rip+sa_new+16], rax
    mov eax, 13
    mov edi, 10
    lea rsi, [rip+sa_new]
    xor edx, edx
    mov r10d, 8
    syscall
    test rax, rax
    jne fail
    // Signal ourselves with known values in callee-saved and caller-saved
    // registers. The handler overwrites them all.
    inc r12d
    mov eax, 39
    syscall
    mov [rip+self_pid], rax
    mov rbx, 0x1111111111111111
    mov rbp, 0x2222222222222222
    mov r13, 0x3333333333333333
    mov r14, 0x4444444444444444
    mov r15, 0x5555555555555555
    mov rdx, 0x6666666666666666
    mov r8, 0x7777777777777777
    mov r9, 0x0888888888888888
    mov r10, 0x0999999999999999
    mov [rip+saved_rsp], rsp
    mov rdi, rax
    mov esi, 10
    mov eax, 62
    syscall
    test rax, rax
    jne fail
    cmp qword ptr [rip+usr1_count], 1
    jne fail
    // What the handler saw: SIGUSR1, a stack pointer inside the alternate
    // stack and SS_ONSTACK.
    inc r12d
    cmp qword ptr [rip+usr1_signo], 10
    jne fail
    lea rax, [rip+altstack]
    cmp [rip+usr1_rsp], rax
    jbe fail
    lea rax, [rip+altstack+8192]
    cmp [rip+usr1_rsp], rax
    ja fail
    cmp qword ptr [rip+usr1_query], 0
    jne fail
    cmp dword ptr [rip+usr1_ss+8], 1
    jne fail
    // rt_sigreturn restored the interrupted registers. rax holds the result of
    // kill, checked above; syscall itself clobbers rcx and r11.
    inc r12d
    cmp rsp, [rip+saved_rsp]
    jne fail
    cmp rdi, [rip+self_pid]
    jne fail
    cmp rsi, 10
    jne fail
    mov rax, 0x1111111111111111
    cmp rbx, rax
    jne fail
    mov rax, 0x2222222222222222
    cmp rbp, rax
    jne fail
    mov rax, 0x3333333333333333
    cmp r13, rax
    jne fail
    mov rax, 0x4444444444444444
    cmp r14, rax
    jne fail
    mov rax, 0x5555555555555555
    cmp r15, rax
    jne fail
    mov rax, 0x6666666666666666
    cmp rdx, rax
    jne fail
    mov rax, 0x7777777777777777
    cmp r8, rax
    jne fail
    mov rax, 0x0888888888888888
    cmp r9, rax
    jne fail
    mov rax, 0x0999999999999999
    cmp r10, rax
    jne fail
    // Off the alternate stack again, which stays installed.
    inc r12d
    mov eax, 131
    xor edi, edi
    lea rsi, [rip+ss_old]
    syscall
    test rax, rax
    jne fail
    lea rax, [rip+altstack]
    cmp [rip+ss_old], rax
    jne fail
    cmp dword ptr [rip+ss_old+8], 0
    jne fail
    cmp qword ptr [rip+ss_old+16], 8192
    jne fail
    // Disable it (SS_DISABLE) and restore the default SIGUSR1 action.
    inc r12d
    mov qword ptr [rip+ss_new], 0
    mov qword ptr [rip+ss_new+8], 2
    mov qword ptr [rip+ss_new+16], 0
    mov eax, 131
    lea rdi, [rip+ss_new]
    xor esi, esi
    syscall
    test rax, rax
    jne fail
    mov eax, 131
    xor edi, edi
    lea rsi, [rip+ss_old]
    syscall
    test rax, rax
    jne fail
    cmp dword ptr [rip+ss_old+8], 2
    jne fail
    cmp qword ptr [rip+ss_old+16], 0
    jne fail
    mov qword ptr [rip+sa_new], 0
    mov qword ptr [rip+sa_new+8], 0
    mov qword ptr [rip+sa_new+16], 0
    mov eax, 13
    mov edi, 10
    lea rsi, [rip+sa_new]
    xor edx, edx
    mov r10d, 8
    syscall
    test rax, rax
    jne fail
    mov eax, 13
    mov edi, 10
    xor esi, esi
    lea rdx, [rip+sa_old]
    mov r10d, 8
    syscall
    test rax, rax
    jne fail
    cmp qword ptr [rip+sa_old], 0
    jne fail
    // nanosleep(2) lasts at least 30 ms while nothing else is runnable, so the
    // kernel has to wake up from its idle wait.
    inc r12d
    call timed_sleep
    cmp rax, 30000000
    jl fail
    // The same next to a spinning child, so only preemption brings us back.
    inc r12d
    mov eax, 57
    syscall
    test rax, rax
    js fail
    jz spin
    mov rbx, rax
    call timed_sleep
    cmp rax, 30000000
    jl fail
    mov eax, 62
    mov rdi, rbx
    mov esi, 9
    syscall
    test rax, rax
    jne fail
    mov eax, 61
    mov rdi, rbx
    lea rsi, [rip+child_status]
    xor edx, edx
    xor r10d, r10d
    syscall
    cmp rax, rbx
    jne fail
    cmp dword ptr [rip+child_status], 9
    jne fail
    // SMP userspace check: query affinity mask and current CPU; when CPU 1 is
    // online, fork a child, pin it exclusively to CPU 1 via sched_setaffinity,
    // and verify getcpu() inside Ring 3 reports cpu == 1.
    inc r12d
    mov qword ptr [rip+cpu_mask], 0
    mov eax, 204
    xor edi, edi
    mov esi, 8
    lea rdx, [rip+cpu_mask]
    syscall
    test rax, rax
    jle fail
    test qword ptr [rip+cpu_mask], 1
    jz fail
    mov dword ptr [rip+cur_cpu], 0xffffffff
    mov dword ptr [rip+cur_node], 0xffffffff
    mov eax, 309
    lea rdi, [rip+cur_cpu]
    lea rsi, [rip+cur_node]
    xor edx, edx
    syscall
    test rax, rax
    jne fail
    cmp dword ptr [rip+cur_node], 0
    jne fail
    test qword ptr [rip+cpu_mask], 2
    jz smp_done
    mov eax, 57
    syscall
    test rax, rax
    js fail
    jz smp_child
    mov rbx, rax
    mov eax, 61
    mov rdi, rbx
    lea rsi, [rip+child_status]
    xor edx, edx
    xor r10d, r10d
    syscall
    cmp rax, rbx
    jne fail
    cmp dword ptr [rip+child_status], 0
    jne fail
smp_done:
    xor r12d, r12d
fail:
    mov rdi, r12
    mov eax, 60
    syscall
    ud2
smp_child:
    mov qword ptr [rip+cpu_mask], 2
    mov eax, 203
    xor edi, edi
    mov esi, 8
    lea rdx, [rip+cpu_mask]
    syscall
    test rax, rax
    jne smp_child_fail_set
    mov qword ptr [rip+cpu_mask], 0
    mov eax, 204
    xor edi, edi
    mov esi, 8
    lea rdx, [rip+cpu_mask]
    syscall
    test rax, rax
    jle smp_child_fail_get
    cmp qword ptr [rip+cpu_mask], 2
    jne smp_child_fail_get
    mov r13d, 200
smp_child_poll:
    mov dword ptr [rip+cur_cpu], 0xffffffff
    mov dword ptr [rip+cur_node], 0xffffffff
    mov eax, 309
    lea rdi, [rip+cur_cpu]
    lea rsi, [rip+cur_node]
    xor edx, edx
    syscall
    test rax, rax
    jne smp_child_fail_cpu
    cmp dword ptr [rip+cur_node], 0
    jne smp_child_fail_cpu
    cmp dword ptr [rip+cur_cpu], 1
    je smp_child_ok
    mov eax, 24
    syscall
    dec r13d
    jnz smp_child_poll
smp_child_fail_cpu:
    mov edi, 3
    mov eax, 60
    syscall
    ud2
smp_child_fail_get:
    mov edi, 2
    mov eax, 60
    syscall
    ud2
smp_child_fail_set:
    mov edi, 1
    mov eax, 60
    syscall
    ud2
smp_child_ok:
    xor edi, edi
    mov eax, 60
    syscall
    ud2
spin:
    pause
    jmp spin
// Sleeps 30 ms. Returns the elapsed CLOCK_MONOTONIC nanoseconds, or -1 if a
// system call failed.
timed_sleep:
    mov eax, 228
    mov edi, 1
    lea rsi, [rip+time_before]
    syscall
    test rax, rax
    jne sleep_failed
    mov eax, 35
    lea rdi, [rip+sleep_time]
    xor esi, esi
    syscall
    test rax, rax
    jne sleep_failed
    mov eax, 228
    mov edi, 1
    lea rsi, [rip+time_after]
    syscall
    test rax, rax
    jne sleep_failed
    mov rax, [rip+time_after]
    sub rax, [rip+time_before]
    imul rax, rax, 1000000000
    add rax, [rip+time_after+8]
    sub rax, [rip+time_before+8]
    ret
sleep_failed:
    mov rax, -1
    ret
// Records what it sees for the main code, then overwrites the registers that
// only rt_sigreturn can bring back.
usr1_handler:
    inc qword ptr [rip+usr1_count]
    mov [rip+usr1_signo], rdi
    mov [rip+usr1_rsp], rsp
    mov eax, 131
    xor edi, edi
    lea rsi, [rip+usr1_ss]
    syscall
    mov [rip+usr1_query], rax
    mov rbx, -1
    mov rbp, -1
    mov r13, -1
    mov r14, -1
    mov r15, -1
    mov rdx, -1
    mov rsi, -1
    mov rdi, -1
    mov r8, -1
    mov r9, -1
    mov r10, -1
    ret
usr1_restorer:
    mov eax, 15
    syscall
    ud2

.section .rodata
.balign 8
sleep_time: .quad 0, 30000000   // timespec {sec, nsec}

.bss
.balign 16
altstack:   .zero 8192
ss_new:     .zero 24    // stack_t {sp, flags, size}
ss_old:     .zero 24
usr1_ss:    .zero 24
sa_new:     .zero 32    // kernel sigaction {handler, flags, restorer, mask}
sa_old:     .zero 32
self_pid:   .zero 8
saved_rsp:  .zero 8
usr1_count: .zero 8
usr1_signo: .zero 8
usr1_rsp:   .zero 8
usr1_query: .zero 8
time_before: .zero 16
time_after:  .zero 16
child_status: .zero 8
cpu_mask:    .zero 8
cur_cpu:     .zero 4
cur_node:    .zero 4
