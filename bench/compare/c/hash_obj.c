// C signed overflow and array bounds are unchecked; object keys use pointer identity.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
typedef struct Node{int32_t value;}Node;
typedef struct Entry{Node *key;int32_t value;struct Entry *next;}Entry;
int main(int argc,char **argv){(void)argv;const size_t capacity=524288;Node **keys=malloc(200000*sizeof(*keys)),**missing=malloc(50000*sizeof(*missing));Entry **table=calloc(capacity,sizeof(*table));if(!keys||!missing||!table)abort();for(int i=0;i<200000;i++){Node *n=malloc(sizeof(*n));Entry *e=malloc(sizeof(*e));if(!n||!e)abort();n->value=i+argc;keys[i]=n;size_t h=((uintptr_t)n>>3)%capacity;*e=(Entry){n,i,table[h]};table[h]=e;}for(int i=0;i<50000;i++){missing[i]=malloc(sizeof(Node));if(!missing[i])abort();missing[i]->value=i+argc;}int64_t sum=0;for(int pass=0;pass<240;pass++){for(int i=0;i<200000;i++){Node *n=keys[i];Entry *e=table[((uintptr_t)n>>3)%capacity];while(e&&e->key!=n)e=e->next;if(!e)abort();sum+=e->value;}for(int i=0;i<50000;i++){Node *n=missing[i];Entry *e=table[((uintptr_t)n>>3)%capacity];while(e&&e->key!=n)e=e->next;if(e)sum++;}}printf("result=%lld\n",(long long)sum);for(size_t i=0;i<capacity;i++){Entry *e=table[i];while(e){Entry *next=e->next;free(e);e=next;}}for(int i=0;i<200000;i++)free(keys[i]);for(int i=0;i<50000;i++)free(missing[i]);free(table);free(keys);free(missing);}
