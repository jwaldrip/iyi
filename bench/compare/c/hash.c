// C signed overflow and array bounds are unchecked; keys are Int32 values.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
typedef struct Entry {int32_t key,value;struct Entry *next;} Entry;
int main(void){const size_t capacity=4194304;Entry **buckets=calloc(capacity,sizeof(*buckets));if(!buckets)abort();for(int32_t i=0;i<3000000;i++){size_t h=(uint32_t)i%capacity;Entry *e=malloc(sizeof(*e));if(!e)abort();*e=(Entry){i,i,buckets[h]};buckets[h]=e;}int64_t sum=0;for(int32_t i=0;i<3000000;i++){Entry *e=buckets[(uint32_t)i%capacity];while(e && e->key!=i)e=e->next;if(!e)abort();sum+=e->value;}printf("result=%lld\n",(long long)sum);for(size_t i=0;i<capacity;i++){Entry *e=buckets[i];while(e){Entry *next=e->next;free(e);e=next;}}free(buckets);}
