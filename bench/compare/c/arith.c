// C signed overflow and indexing are unchecked; unsigned PRNG arithmetic wraps.
#include <stdint.h>
#include <stdio.h>
int main(void) { int64_t sum=0; for(int32_t i=0;i<300000000;i++) sum+=i%7; printf("result=%lld\n",(long long)sum); }
