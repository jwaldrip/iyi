// Probe: the Mandelbrot inner loop as the two compilers emit it, alone.
#include <stdio.h>
#include <string.h>
#include <time.h>

// llvm: as 0.22.0 emits it.
__attribute__((noinline)) int llvm(double cr, double ci) {
  int n;
  __asm__ volatile("movapd %[cr], %%xmm0\n"
                   "movapd %[ci], %%xmm7\n"
                   "movsd %[four], %%xmm6\n"
                   "xorpd %%xmm3,%%xmm3\n"
                   "xor %%edx,%%edx\n"
                   "xorpd %%xmm2,%%xmm2\n"
                   "xorpd %%xmm1,%%xmm1\n"
                   "xorpd %%xmm4,%%xmm4\n"
                   ".p2align 5\n"
                   "1:\n"
                   "subsd %%xmm3,%%xmm2\n"
                   "addsd %%xmm4,%%xmm4\n"
                   "mulsd %%xmm4,%%xmm1\n"
                   "movapd %%xmm2,%%xmm4\n"
                   "addsd %%xmm0,%%xmm4\n"
                   "addsd %%xmm7,%%xmm1\n"
                   "movapd %%xmm1,%%xmm3\n"
                   "mulsd %%xmm1,%%xmm3\n"
                   "movapd %%xmm4,%%xmm2\n"
                   "mulsd %%xmm4,%%xmm2\n"
                   "cmp $0x30,%%edx\n"
                   "movapd %%xmm2,%%xmm5\n"
                   "addsd %%xmm3,%%xmm5\n"
                   "ja 2f\n"
                   "inc %%edx\n"
                   "ucomisd %%xmm5,%%xmm6\n"
                   "jae 1b\n"
                   "2:\n"
                   "mov %%edx,%0\n"
                   : "=r"(n)
                   : [cr] "x"(cr), [ci] "x"(ci), [four] "m"((double){4.0})
                   : "rdx", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
                     "xmm6", "xmm7", "cc");
  return n;
}

__attribute__((noinline)) int s0(double cr, double ci) {
  int n;
  __asm__ volatile(
    "movapd %[cr], %%xmm5\n"
    "movapd %[ci], %%xmm6\n"
    "movsd %[four], %%xmm7\n"
    "xorps %%xmm1,%%xmm1\n"
    "xorps %%xmm4,%%xmm4\n"
    "xorps %%xmm2,%%xmm2\n"
    "xorps %%xmm3,%%xmm3\n"
    "xor %%eax,%%eax\n"
    ".p2align 5\n"
    "1:\n"
    "movapd %%xmm2,%%xmm0\n"
    "addsd %%xmm3,%%xmm0\n"
    "ucomisd %%xmm0,%%xmm7\n"
    "jb 2f\n"
    "addsd %%xmm1,%%xmm1\n"
    "mulsd %%xmm4,%%xmm1\n"
    "addsd %%xmm6,%%xmm1\n"
    "subsd %%xmm3,%%xmm2\n"
    "addsd %%xmm5,%%xmm2\n"
    "movaps %%xmm2,%%xmm0\n"
    "mulsd %%xmm2,%%xmm0\n"
    "movaps %%xmm1,%%xmm3\n"
    "mulsd %%xmm1,%%xmm3\n"
    "add $1,%%rax\n"
    "movaps %%xmm1,%%xmm4\n"
    "movaps %%xmm2,%%xmm1\n"
    "movaps %%xmm0,%%xmm2\n"
    "cmp $50,%%eax\n"
    "jl 1b\n"
    "2:\n"
    "mov %%eax,%0\n"
    : "=r"(n) : [cr] "x"(cr), [ci] "x"(ci), [four] "m"((double){4.0}) : "rax","xmm0","xmm1","xmm2","xmm3","xmm4","xmm5","xmm6","xmm7","cc");
  return n;
}

__attribute__((noinline)) int s1(double cr, double ci) {
  int n;
  __asm__ volatile(
    "movapd %[cr], %%xmm5\n"
    "movapd %[ci], %%xmm6\n"
    "movsd %[four], %%xmm7\n"
    "xorps %%xmm1,%%xmm1\n"
    "xorps %%xmm4,%%xmm4\n"
    "xorps %%xmm2,%%xmm2\n"
    "xorps %%xmm3,%%xmm3\n"
    "xor %%eax,%%eax\n"
    ".p2align 5\n"
    "1:\n"
    "movapd %%xmm2,%%xmm0\n"
    "addsd %%xmm3,%%xmm0\n"
    "ucomisd %%xmm0,%%xmm7\n"
    "jb 2f\n"
    "addsd %%xmm1,%%xmm1\n"
    "subsd %%xmm3,%%xmm2\n"
    "add $1,%%rax\n"
    "mulsd %%xmm4,%%xmm1\n"
    "addsd %%xmm5,%%xmm2\n"
    "addsd %%xmm6,%%xmm1\n"
    "movaps %%xmm2,%%xmm0\n"
    "mulsd %%xmm2,%%xmm0\n"
    "movaps %%xmm1,%%xmm3\n"
    "mulsd %%xmm1,%%xmm3\n"
    "movaps %%xmm1,%%xmm4\n"
    "movaps %%xmm2,%%xmm1\n"
    "movaps %%xmm0,%%xmm2\n"
    "cmp $50,%%eax\n"
    "jl 1b\n"
    "2:\n"
    "mov %%eax,%0\n"
    : "=r"(n) : [cr] "x"(cr), [ci] "x"(ci), [four] "m"((double){4.0}) : "rax","xmm0","xmm1","xmm2","xmm3","xmm4","xmm5","xmm6","xmm7","cc");
  return n;
}

__attribute__((noinline)) int s2(double cr, double ci) {
  int n;
  __asm__ volatile(
    "movapd %[cr], %%xmm5\n"
    "movapd %[ci], %%xmm6\n"
    "movsd %[four], %%xmm7\n"
    "xorps %%xmm1,%%xmm1\n"
    "xorps %%xmm4,%%xmm4\n"
    "xorps %%xmm2,%%xmm2\n"
    "xorps %%xmm3,%%xmm3\n"
    "xor %%eax,%%eax\n"
    ".p2align 5\n"
    "1:\n"
    "movapd %%xmm2,%%xmm0\n"
    "addsd %%xmm3,%%xmm0\n"
    "ucomisd %%xmm0,%%xmm7\n"
    "jb 2f\n"
    "add $1,%%rax\n"
    "subsd %%xmm3,%%xmm2\n"
    "addsd %%xmm5,%%xmm2\n"
    "movaps %%xmm2,%%xmm0\n"
    "mulsd %%xmm2,%%xmm0\n"
    "addsd %%xmm1,%%xmm1\n"
    "mulsd %%xmm4,%%xmm1\n"
    "addsd %%xmm6,%%xmm1\n"
    "movaps %%xmm1,%%xmm4\n"
    "movaps %%xmm1,%%xmm3\n"
    "mulsd %%xmm1,%%xmm3\n"
    "movaps %%xmm2,%%xmm1\n"
    "movaps %%xmm0,%%xmm2\n"
    "cmp $50,%%eax\n"
    "jl 1b\n"
    "2:\n"
    "mov %%eax,%0\n"
    : "=r"(n) : [cr] "x"(cr), [ci] "x"(ci), [four] "m"((double){4.0}) : "rax","xmm0","xmm1","xmm2","xmm3","xmm4","xmm5","xmm6","xmm7","cc");
  return n;
}

__attribute__((noinline)) int deabc(double cr, double ci) {
  int n;
  __asm__ volatile(
    "movapd %[cr], %%xmm5\n"
    "movapd %[ci], %%xmm6\n"
    "movsd %[four], %%xmm7\n"
    "xorps %%xmm1,%%xmm1\n"
    "xorps %%xmm4,%%xmm4\n"
    "xorps %%xmm2,%%xmm2\n"
    "xorps %%xmm3,%%xmm3\n"
    "xor %%eax,%%eax\n"
    ".p2align 5\n"
    "1:\n"
    "movapd %%xmm2,%%xmm0\n"
    "addsd %%xmm3,%%xmm0\n"
    "ucomisd %%xmm0,%%xmm7\n"
    "jb 2f\n"
    "subsd %%xmm3,%%xmm2\n"
    "addsd %%xmm5,%%xmm2\n"
    "addsd %%xmm1,%%xmm1\n"
    "mulsd %%xmm4,%%xmm1\n"
    "addsd %%xmm6,%%xmm1\n"
    "movaps %%xmm2,%%xmm0\n"
    "mulsd %%xmm2,%%xmm0\n"
    "movaps %%xmm1,%%xmm3\n"
    "mulsd %%xmm1,%%xmm3\n"
    "add $1,%%rax\n"
    "movaps %%xmm1,%%xmm4\n"
    "movaps %%xmm2,%%xmm1\n"
    "movaps %%xmm0,%%xmm2\n"
    "cmp $50,%%eax\n"
    "jl 1b\n"
    "2:\n"
    "mov %%eax,%0\n"
    : "=r"(n) : [cr] "x"(cr), [ci] "x"(ci), [four] "m"((double){4.0}) : "rax","xmm0","xmm1","xmm2","xmm3","xmm4","xmm5","xmm6","xmm7","cc");
  return n;
}

__attribute__((noinline)) int dabec(double cr, double ci) {
  int n;
  __asm__ volatile(
    "movapd %[cr], %%xmm5\n"
    "movapd %[ci], %%xmm6\n"
    "movsd %[four], %%xmm7\n"
    "xorps %%xmm1,%%xmm1\n"
    "xorps %%xmm4,%%xmm4\n"
    "xorps %%xmm2,%%xmm2\n"
    "xorps %%xmm3,%%xmm3\n"
    "xor %%eax,%%eax\n"
    ".p2align 5\n"
    "1:\n"
    "movapd %%xmm2,%%xmm0\n"
    "addsd %%xmm3,%%xmm0\n"
    "ucomisd %%xmm0,%%xmm7\n"
    "jb 2f\n"
    "subsd %%xmm3,%%xmm2\n"
    "addsd %%xmm1,%%xmm1\n"
    "mulsd %%xmm4,%%xmm1\n"
    "addsd %%xmm5,%%xmm2\n"
    "addsd %%xmm6,%%xmm1\n"
    "movaps %%xmm2,%%xmm0\n"
    "mulsd %%xmm2,%%xmm0\n"
    "movaps %%xmm1,%%xmm3\n"
    "mulsd %%xmm1,%%xmm3\n"
    "add $1,%%rax\n"
    "movaps %%xmm1,%%xmm4\n"
    "movaps %%xmm2,%%xmm1\n"
    "movaps %%xmm0,%%xmm2\n"
    "cmp $50,%%eax\n"
    "jl 1b\n"
    "2:\n"
    "mov %%eax,%0\n"
    : "=r"(n) : [cr] "x"(cr), [ci] "x"(ci), [four] "m"((double){4.0}) : "rax","xmm0","xmm1","xmm2","xmm3","xmm4","xmm5","xmm6","xmm7","cc");
  return n;
}

__attribute__((noinline)) int dejab(double cr, double ci) {
  int n;
  __asm__ volatile(
    "movapd %[cr], %%xmm5\n"
    "movapd %[ci], %%xmm6\n"
    "movsd %[four], %%xmm7\n"
    "xorps %%xmm1,%%xmm1\n"
    "xorps %%xmm4,%%xmm4\n"
    "xorps %%xmm2,%%xmm2\n"
    "xorps %%xmm3,%%xmm3\n"
    "xor %%eax,%%eax\n"
    ".p2align 5\n"
    "1:\n"
    "movapd %%xmm2,%%xmm0\n"
    "addsd %%xmm3,%%xmm0\n"
    "ucomisd %%xmm0,%%xmm7\n"
    "jb 2f\n"
    "add $1,%%rax\n"
    "subsd %%xmm3,%%xmm2\n"
    "addsd %%xmm5,%%xmm2\n"
    "addsd %%xmm1,%%xmm1\n"
    "mulsd %%xmm4,%%xmm1\n"
    "addsd %%xmm6,%%xmm1\n"
    "movaps %%xmm2,%%xmm0\n"
    "mulsd %%xmm2,%%xmm0\n"
    "movaps %%xmm1,%%xmm3\n"
    "mulsd %%xmm1,%%xmm3\n"
    "movaps %%xmm1,%%xmm4\n"
    "movaps %%xmm2,%%xmm1\n"
    "movaps %%xmm0,%%xmm2\n"
    "cmp $50,%%eax\n"
    "jl 1b\n"
    "2:\n"
    "mov %%eax,%0\n"
    : "=r"(n) : [cr] "x"(cr), [ci] "x"(ci), [four] "m"((double){4.0}) : "rax","xmm0","xmm1","xmm2","xmm3","xmm4","xmm5","xmm6","xmm7","cc");
  return n;
}

__attribute__((noinline)) int deabcg(double cr, double ci) {
  int n;
  __asm__ volatile(
    "movapd %[cr], %%xmm5\n"
    "movapd %[ci], %%xmm6\n"
    "movsd %[four], %%xmm7\n"
    "xorps %%xmm1,%%xmm1\n"
    "xorps %%xmm4,%%xmm4\n"
    "xorps %%xmm2,%%xmm2\n"
    "xorps %%xmm3,%%xmm3\n"
    "xor %%eax,%%eax\n"
    ".p2align 5\n"
    "1:\n"
    "movapd %%xmm2,%%xmm0\n"
    "addsd %%xmm3,%%xmm0\n"
    "ucomisd %%xmm0,%%xmm7\n"
    "jb 2f\n"
    "add $1,%%rax\n"
    "subsd %%xmm3,%%xmm2\n"
    "addsd %%xmm5,%%xmm2\n"
    "addsd %%xmm1,%%xmm1\n"
    "mulsd %%xmm4,%%xmm1\n"
    "addsd %%xmm6,%%xmm1\n"
    "movaps %%xmm2,%%xmm0\n"
    "movaps %%xmm1,%%xmm4\n"
    "mulsd %%xmm2,%%xmm0\n"
    "movaps %%xmm1,%%xmm3\n"
    "mulsd %%xmm1,%%xmm3\n"
    "movaps %%xmm2,%%xmm1\n"
    "movaps %%xmm0,%%xmm2\n"
    "cmp $50,%%eax\n"
    "jl 1b\n"
    "2:\n"
    "mov %%eax,%0\n"
    : "=r"(n) : [cr] "x"(cr), [ci] "x"(ci), [four] "m"((double){4.0}) : "rax","xmm0","xmm1","xmm2","xmm3","xmm4","xmm5","xmm6","xmm7","cc");
  return n;
}

__attribute__((noinline)) int dejabec(double cr, double ci) {
  int n;
  __asm__ volatile(
    "movapd %[cr], %%xmm5\n"
    "movapd %[ci], %%xmm6\n"
    "movsd %[four], %%xmm7\n"
    "xorps %%xmm1,%%xmm1\n"
    "xorps %%xmm4,%%xmm4\n"
    "xorps %%xmm2,%%xmm2\n"
    "xorps %%xmm3,%%xmm3\n"
    "xor %%eax,%%eax\n"
    ".p2align 5\n"
    "1:\n"
    "movapd %%xmm2,%%xmm0\n"
    "addsd %%xmm3,%%xmm0\n"
    "ucomisd %%xmm0,%%xmm7\n"
    "jb 2f\n"
    "add $1,%%rax\n"
    "subsd %%xmm3,%%xmm2\n"
    "addsd %%xmm1,%%xmm1\n"
    "mulsd %%xmm4,%%xmm1\n"
    "addsd %%xmm5,%%xmm2\n"
    "addsd %%xmm6,%%xmm1\n"
    "movaps %%xmm2,%%xmm0\n"
    "mulsd %%xmm2,%%xmm0\n"
    "movaps %%xmm1,%%xmm3\n"
    "mulsd %%xmm1,%%xmm3\n"
    "movaps %%xmm1,%%xmm4\n"
    "movaps %%xmm2,%%xmm1\n"
    "movaps %%xmm0,%%xmm2\n"
    "cmp $50,%%eax\n"
    "jl 1b\n"
    "2:\n"
    "mov %%eax,%0\n"
    : "=r"(n) : [cr] "x"(cr), [ci] "x"(ci), [four] "m"((double){4.0}) : "rax","xmm0","xmm1","xmm2","xmm3","xmm4","xmm5","xmm6","xmm7","cc");
  return n;
}

__attribute__((noinline)) int abdec(double cr, double ci) {
  int n;
  __asm__ volatile(
    "movapd %[cr], %%xmm5\n"
    "movapd %[ci], %%xmm6\n"
    "movsd %[four], %%xmm7\n"
    "xorps %%xmm1,%%xmm1\n"
    "xorps %%xmm4,%%xmm4\n"
    "xorps %%xmm2,%%xmm2\n"
    "xorps %%xmm3,%%xmm3\n"
    "xor %%eax,%%eax\n"
    ".p2align 5\n"
    "1:\n"
    "movapd %%xmm2,%%xmm0\n"
    "addsd %%xmm3,%%xmm0\n"
    "ucomisd %%xmm0,%%xmm7\n"
    "jb 2f\n"
    "addsd %%xmm1,%%xmm1\n"
    "mulsd %%xmm4,%%xmm1\n"
    "subsd %%xmm3,%%xmm2\n"
    "addsd %%xmm5,%%xmm2\n"
    "addsd %%xmm6,%%xmm1\n"
    "movaps %%xmm2,%%xmm0\n"
    "mulsd %%xmm2,%%xmm0\n"
    "movaps %%xmm1,%%xmm3\n"
    "mulsd %%xmm1,%%xmm3\n"
    "add $1,%%rax\n"
    "movaps %%xmm1,%%xmm4\n"
    "movaps %%xmm2,%%xmm1\n"
    "movaps %%xmm0,%%xmm2\n"
    "cmp $50,%%eax\n"
    "jl 1b\n"
    "2:\n"
    "mov %%eax,%0\n"
    : "=r"(n) : [cr] "x"(cr), [ci] "x"(ci), [four] "m"((double){4.0}) : "rax","xmm0","xmm1","xmm2","xmm3","xmm4","xmm5","xmm6","xmm7","cc");
  return n;
}

__attribute__((noinline)) int adbec(double cr, double ci) {
  int n;
  __asm__ volatile(
    "movapd %[cr], %%xmm5\n"
    "movapd %[ci], %%xmm6\n"
    "movsd %[four], %%xmm7\n"
    "xorps %%xmm1,%%xmm1\n"
    "xorps %%xmm4,%%xmm4\n"
    "xorps %%xmm2,%%xmm2\n"
    "xorps %%xmm3,%%xmm3\n"
    "xor %%eax,%%eax\n"
    ".p2align 5\n"
    "1:\n"
    "movapd %%xmm2,%%xmm0\n"
    "addsd %%xmm3,%%xmm0\n"
    "ucomisd %%xmm0,%%xmm7\n"
    "jb 2f\n"
    "addsd %%xmm1,%%xmm1\n"
    "subsd %%xmm3,%%xmm2\n"
    "mulsd %%xmm4,%%xmm1\n"
    "addsd %%xmm5,%%xmm2\n"
    "addsd %%xmm6,%%xmm1\n"
    "movaps %%xmm2,%%xmm0\n"
    "mulsd %%xmm2,%%xmm0\n"
    "movaps %%xmm1,%%xmm3\n"
    "mulsd %%xmm1,%%xmm3\n"
    "add $1,%%rax\n"
    "movaps %%xmm1,%%xmm4\n"
    "movaps %%xmm2,%%xmm1\n"
    "movaps %%xmm0,%%xmm2\n"
    "cmp $50,%%eax\n"
    "jl 1b\n"
    "2:\n"
    "mov %%eax,%0\n"
    : "=r"(n) : [cr] "x"(cr), [ci] "x"(ci), [four] "m"((double){4.0}) : "rax","xmm0","xmm1","xmm2","xmm3","xmm4","xmm5","xmm6","xmm7","cc");
  return n;
}

__attribute__((noinline)) int sjde(double cr, double ci) {
  int n;
  __asm__ volatile(
    "movapd %[cr], %%xmm5\n"
    "movapd %[ci], %%xmm6\n"
    "movsd %[four], %%xmm7\n"
    "xorps %%xmm1,%%xmm1\n"
    "xorps %%xmm4,%%xmm4\n"
    "xorps %%xmm2,%%xmm2\n"
    "xorps %%xmm3,%%xmm3\n"
    "xor %%eax,%%eax\n"
    ".p2align 5\n"
    "1:\n"
    "movapd %%xmm2,%%xmm0\n"
    "addsd %%xmm3,%%xmm0\n"
    "ucomisd %%xmm0,%%xmm7\n"
    "jb 2f\n"
    "add $1,%%rax\n"
    "subsd %%xmm3,%%xmm2\n"
    "addsd %%xmm5,%%xmm2\n"
    "addsd %%xmm1,%%xmm1\n"
    "mulsd %%xmm4,%%xmm1\n"
    "addsd %%xmm6,%%xmm1\n"
    "movaps %%xmm2,%%xmm0\n"
    "mulsd %%xmm2,%%xmm0\n"
    "movaps %%xmm1,%%xmm4\n"
    "movaps %%xmm1,%%xmm3\n"
    "mulsd %%xmm1,%%xmm3\n"
    "movaps %%xmm2,%%xmm1\n"
    "movaps %%xmm0,%%xmm2\n"
    "cmp $50,%%eax\n"
    "jl 1b\n"
    "2:\n"
    "mov %%eax,%0\n"
    : "=r"(n) : [cr] "x"(cr), [ci] "x"(ci), [four] "m"((double){4.0}) : "rax","xmm0","xmm1","xmm2","xmm3","xmm4","xmm5","xmm6","xmm7","cc");
  return n;
}

static double now(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec + t.tv_nsec * 1e-9;
}

int main(void) {
  int (*f[])(double, double) = {llvm, s0, s1, s2, deabc, dabec, dejab, deabcg, dejabec, abdec, adbec, sjde};
  const char *name[] = {"llvm", "s0", "s1", "s2", "deabc", "dabec", "dejab", "deabcg", "dejabec", "abdec", "adbec", "sjde"};
  for (int round = 0; round < 7; round++)
    for (int k = 0; k < 12; k++) {
      double t = now();
      long sum = 0;
      for (int y = 0; y < 1000; y++)
        for (int x = 0; x < 1000; x++)
          sum += f[k](2.0 * x / 1000 - 1.5, 2.0 * y / 1000 - 1.0);
      printf("%s %.4f %ld\n", name[k], now() - t, sum);
    }
  return 0;
}
