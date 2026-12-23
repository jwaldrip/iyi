// C signed overflow and indexing are unchecked; unsigned PRNG arithmetic wraps.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) { (void)argv; uint8_t source[256], target[256]; for(int i=0;i<256;i++){source[i]=i;target[i]=0;} int64_t sum=0; for(int i=0;i<6000000;i++){int idx=(i+argc)&255;source[idx]=i&255;memcpy(target,source,256);sum+=target[idx];} printf("result=%lld\n",(long long)sum); }
