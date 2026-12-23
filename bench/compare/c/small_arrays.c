// C signed overflow and indexing are unchecked; unsigned PRNG arithmetic wraps.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc,char **argv){(void)argv; int64_t sum=0; for(int i=0;i<10000000;i++){int *a=malloc(8*sizeof(*a));if(!a)abort();int n=0;for(int j=0;j<6;j++)a[n++]=(i+j+argc)&255;for(int j=0;j<n;j++)sum+=a[j];free(a);} printf("result=%lld\n",(long long)sum);}
