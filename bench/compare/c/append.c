// C signed overflow and indexing are unchecked; unsigned PRNG arithmetic wraps.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
int main(void) { int32_t *a=NULL; size_t n=0,cap=0; for(int32_t i=0;i<64000000;i++){ if(n==cap){cap=cap?cap*2:8; int32_t *next=realloc(a,cap*sizeof(*a)); if(!next) abort(); a=next;} a[n++]=i;} int64_t sum=0; for(size_t i=0;i<n;i++) sum+=a[i]; printf("result=%lld\n",(long long)sum); free(a); }
