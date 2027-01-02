
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
typedef struct { long chk, max; } R;
#define K(n) R n(int *, int *, int *);

K(kllvm) K(klflip) K(knflip) K(knat) K(fnonop) K(fnotail) K(fnomin) K(fguard) K(ftune)
static struct { const char *n; R (*f)(int *, int *, int *); } t[] = {
#define E(n) {#n, n},
  E(kllvm) E(klflip) E(knflip) E(knat) E(fnonop) E(fnotail) E(fnomin) E(fguard) E(ftune)
};
static double now(void) { struct timespec s; clock_gettime(CLOCK_MONOTONIC, &s); return s.tv_sec + s.tv_nsec * 1e-9; }
int main(int argc, char **argv) {
  int reps = argc > 2 ? atoi(argv[2]) : 1;
  for (int v = 0; v < 9; v++) {
    if (argc > 1 && strcmp(argv[1], "all") && strcmp(argv[1], t[v].n)) continue;
    double best = 1e9; R r = {0, 0};
    for (int i = 0; i < reps; i++) {
      int *a = calloc(32, 4), *b = calloc(32, 4), *c = calloc(32, 4);
      for (int j = 0; j < 32; j++) a[j] = j;
      double s = now(); r = t[v].f(a, b, c); double e = now() - s;
      if (e < best) best = e;
      free(a); free(b); free(c);
    }
    printf("%s %.4f %d %d\n", t[v].n, best, (int)r.chk, (int)r.max);
  }
}
