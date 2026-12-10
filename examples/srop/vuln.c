// Minimal SROP target for proving Talon's sigreturn strategy on a real kernel.
//
// Provides two gadgets as naked functions plus a "/bin/sh" string, leaks all
// three addresses, then reads up to 512 bytes into a 64-byte buffer. ASLR off
// and non-PIE keeps the leaked addresses stable:
//
//   gcc -no-pie -fno-stack-protector -o vuln vuln.c
//   setarch $(uname -m) -R ./vuln
//
// Stack: [padding][pop rax; ret][15][syscall; ret][sigreturn frame].
#include <stdio.h>
#include <unistd.h>

static const char binsh[] = "/bin/sh";

__attribute__((naked)) long pop_rax_ret(void) {
    __asm__("pop %rax; ret");
}

__attribute__((naked)) long syscall_ret(void) {
    __asm__("syscall; ret");
}

void vuln(void) {
    char buf[64];
    printf("pop_rax_ret @ %p\n", pop_rax_ret);
    printf("syscall_ret @ %p\n", syscall_ret);
    printf("binsh @ %p\n", binsh);
    fflush(stdout);
    read(0, buf, 512);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    vuln();
    return 0;
}
