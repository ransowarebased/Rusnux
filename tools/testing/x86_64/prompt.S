// Freestanding Linux x86-64 program of the ISO-free suite. With an argv[1] that
// does not start with '-', writes it with a newline and exits with status 7.
// Otherwise it stands in for the shell: prints the prompt, then drains stdin.
.intel_syntax noprefix
.text
.globl _start
_start:
    cmp qword ptr [rsp], 2
    jb shell
    mov rsi, [rsp+16]
    cmp byte ptr [rsi], '-'
    je shell
    xor edx, edx
length:
    cmp byte ptr [rsi+rdx], 0
    je print
    inc edx
    jmp length
print:
    mov eax, 1
    mov edi, 1
    syscall
    cmp rax, rdx
    jne fail
    mov eax, 1
    mov edi, 1
    lea rsi, [rip+newline]
    mov edx, 1
    syscall
    cmp rax, 1
    jne fail
    mov edi, 7
    jmp exit
shell:
    mov eax, 1
    mov edi, 1
    lea rsi, [rip+prompt]
    mov edx, 8
    syscall
    cmp rax, 8
    jne fail
    sub rsp, 64
drain:
    xor eax, eax
    xor edi, edi
    mov rsi, rsp
    mov edx, 64
    syscall
    test rax, rax
    jg drain
    // EOF or error.
    xor edi, edi
    jz exit
fail:
    mov edi, 1
exit:
    mov eax, 60
    syscall
    ud2

.section .rodata
prompt:  .ascii "rusnux# "
newline: .ascii "\n"
