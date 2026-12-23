// C signed overflow and indexing are unchecked; unsigned generator arithmetic
// wraps.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
int value0(void) { return 0; }
int value1(void) { return 1; }
int value2(void) { return 2; }
int value3(void) { return 3; }
int value4(void) { return 4; }
int value5(void) { return 5; }
int value6(void) { return 6; }
int value7(void) { return 7; }
int value8(void) { return 8; }
int value9(void) { return 9; }
int value10(void) { return 10; }
int value11(void) { return 11; }
int value12(void) { return 12; }
int value13(void) { return 13; }
int value14(void) { return 14; }
int value15(void) { return 15; }
int value16(void) { return 16; }
int value17(void) { return 17; }
int value18(void) { return 18; }
int value19(void) { return 19; }
int value20(void) { return 20; }
int value21(void) { return 21; }
int value22(void) { return 22; }
int value23(void) { return 23; }
typedef int (*Fn)(void);
typedef struct {
  Fn value;
} Entry;
int main(int argc, char **argv) {
  (void)argv;
  Fn funcs[24] = {value0,  value1,  value2,  value3,  value4,  value5,
                  value6,  value7,  value8,  value9,  value10, value11,
                  value12, value13, value14, value15, value16, value17,
                  value18, value19, value20, value21, value22, value23};
  Entry **entries = malloc(4096 * sizeof(*entries));
  if (!entries)
    abort();
  uint64_t state = argc;
  for (int i = 0; i < 4096; i++) {
    state = (state * 1664525 + 1013904223) & 0xffffffffu;
    entries[i] = malloc(sizeof(*entries[i]));
    if (!entries[i])
      abort();
    entries[i]->value = funcs[(state >> 16) % 24];
  }
  int64_t sum = 0;
  for (int p = 0; p < 90000; p++)
    for (int i = 0; i < 4096; i++)
      sum += entries[i]->value();
  for (int i = 0; i < 4096; i++)
    free(entries[i]);
  free(entries);
  printf("result=%lld\n", (long long)sum);
}
