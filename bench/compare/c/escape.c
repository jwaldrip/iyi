// C signed overflow and indexing are unchecked; unsigned PRNG arithmetic wraps.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
typedef struct {uint64_t x,y;} Point;
int main(void){uint64_t total=0;for(uint64_t i=0;i<40000000;i++){Point *p=malloc(sizeof(*p));if(!p)abort();p->x=i;p->y=i+1;total^=(p->x+p->y)*UINT64_C(0x9E3779B97F4A7C15);free(p);}printf("result=%llu\n",(unsigned long long)total);}
