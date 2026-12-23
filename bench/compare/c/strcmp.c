// C signed overflow and indexing are unchecked; unsigned PRNG arithmetic wraps.
#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
int main(int argc,char **argv){(void)argv;char **strings=malloc(4096*sizeof(*strings));if(!strings)abort();for(int i=0;i<4096;i++){int g=i/4,v=i%4,len=g%48+1,changed=(g+argc)%len;char *s=malloc(len+1);if(!s)abort();for(int j=0;j<len;j++){s[j]=(g+j+argc)%26+65;if(v>=2&&j==changed)s[j]=90;}s[len]=0;strings[i]=s;}int64_t sum=0;for(int p=0;p<10000;p++)for(int i=0;i<4096;i++)for(int offset=1;offset<=8;offset++)if(strcmp(strings[i],strings[(i+offset)&4095])==0)sum++;printf("result=%lld\n",(long long)sum);for(int i=0;i<4096;i++)free(strings[i]);free(strings);}
