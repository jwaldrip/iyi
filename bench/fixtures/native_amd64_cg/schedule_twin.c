/* The C reference of schedule.ir: the same operations on the same operands,
 * printed the same way. Built with -ffp-contract=off, so no multiply and add
 * are fused. */
#include <stdio.h>
#include <string.h>

static double cells[4];

static long bits_of(double d) {
  long b;
  memcpy(&b, &d, sizeof b);
  return b;
}

static long orbit(double cr, double ci) {
  long i = 0;
  double zr = 0.0, zi = 0.0, tr = 0.0, ti = 0.0;
  while (i < 50 && tr + ti <= 4.0) {
    zi = 2.0 * zr * zi + ci;
    zr = tr - ti + cr;
    tr = zr * zr;
    ti = zi * zi;
    i = i + 1;
  }
  return (long)((unsigned long)bits_of(zr + zi) + (unsigned long)i);
}

static long crowd(double x, double y) {
  double a0 = x + y, a1 = x - y, a2 = x * y, a3 = x / y, a4 = a0 + a1,
         a5 = a2 * a3, a6 = a4 - a5, a7 = a0 + a2;
  double a8 = a1 * a3, a9 = a7 + a8, a10 = a9 - a6, a11 = a4 * a7,
         a12 = a5 + a8, a13 = a11 - a12, a14 = a10 * a13;
  double a15 = a6 + a9, a16 = a15 * a0, a17 = a16 + a1, a18 = a17 - a2,
         a19 = a18 * a3, a20 = a19 + a4, a21 = a20 - a5;
  double b = a21 + a6;
  b = b + a7;
  b = b - a8;
  b = b + a9;
  b = b - a10;
  b = b + a11;
  b = b - a12;
  b = b + a13;
  b = b - a14;
  b = b + a15;
  b = b - a16;
  b = b + a17;
  b = b - a18;
  b = b + a19;
  b = b - a20;
  b = b + a21;
  return bits_of(b);
}

static long choose(double x, double y, long a, long b) {
  int lt = a < b;
  double p = x * y, q = p + x, r = q * q, s = r - y, u = x + y, v = u * x;
  long i = lt ? a : b;
  int gt = s > v;
  long c = i + a;
  double w = s * v, z = w + u;
  long j = gt ? c : b;
  return (long)((unsigned long)bits_of(z) + (unsigned long)j +
                (unsigned long)(j == c));
}

static long places(double x, double y) {
  cells[0] = x;
  cells[1] = y;
  double a = cells[0], b = cells[1], c = a * b, d = c + a;
  cells[0] = d;
  double e = cells[0], f = e * b, g = f - c;
  cells[1] = g;
  double h = cells[1], k = h + d;
  cells[2] = k;
  double l = cells[2], m = cells[0], n = l / m, o = x * y;
  return bits_of(n + o);
}

static long bound(double x, long a, long b) {
  long s = a - b;
  double t = x * x, u = t + x;
  return u > -1.0 && u < 10.0 ? s + 100000 : s;
}

int main(void) {
  for (long k = 0; k < 40; k++) {
    double kf = (double)k, s = kf * 0.05, cr = s - 1.5, t = kf * 0.025,
           ci = t - 0.3, y = s + 1.25;
    printf("%ld\n", orbit(cr, ci));
    printf("%ld\n", crowd(y, cr));
    printf("%ld\n", choose(cr, y, k, 20 - k));
    printf("%ld\n", places(y, ci));
    printf("%ld\n", bound(s, k, 7));
  }
  return 0;
}
