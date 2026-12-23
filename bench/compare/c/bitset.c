// C signed overflow and indexing are unchecked; unsigned PRNG arithmetic wraps.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc,char **argv){(void)argv;uint64_t **rows=malloc(512*sizeof(*rows));if(!rows)abort();uint64_t state=argc;for(int r=0;r<512;r++){rows[r]=malloc(64*sizeof(uint64_t));if(!rows[r])abort();for(int w=0;w<64;w++){state=state*UINT64_C(6364136223846793005)+UINT64_C(1442695040888963407);rows[r][w]=state;}} int64_t sum=0;for(int p=0;p<20;p++)for(int r=0;r<512;r++)for(int v=0;v<4096;v++){int a=v,b=(v+17)&4095,c=(v+257)&4095;sum+=(rows[r][a/64]>>(a&63))&1;sum+=(rows[r][b/64]>>(b&63))&1;sum+=(rows[r][c/64]>>(c&63))&1;}printf("result=%lld\n",(long long)sum);for(int r=0;r<512;r++)free(rows[r]);free(rows);}
