// C signed overflow and array bounds are unchecked; hash arithmetic wraps.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
typedef struct Entry { uintptr_t key; int32_t value; struct Entry *next; } Entry;
typedef struct { Entry **buckets; size_t capacity, size; } Map;
static size_t hash(uintptr_t k) { k ^= k >> 16; k *= (uintptr_t)0x7feb352dU; k ^= k >> 15; return (size_t)k; }
static void grow(Map *m) { size_t n=m->capacity?m->capacity*2:16; Entry **b=calloc(n,sizeof(*b)); if(!b)abort(); for(size_t i=0;i<m->capacity;i++){Entry *e=m->buckets[i];while(e){Entry *next=e->next;size_t h=hash(e->key)%n;e->next=b[h];b[h]=e;e=next;}}free(m->buckets);m->buckets=b;m->capacity=n; }
static void put(Map *m,uintptr_t key,int32_t value) { if(!m->capacity || (m->size+1)*4>m->capacity*3)grow(m);size_t h=hash(key)%m->capacity;for(Entry *e=m->buckets[h];e;e=e->next)if(e->key==key){e->value=value;return;}Entry *e=malloc(sizeof(*e));if(!e)abort();*e=(Entry){key,value,m->buckets[h]};m->buckets[h]=e;m->size++;}
static Entry *find(Map *m,uintptr_t key) {for(Entry *e=m->buckets[hash(key)%m->capacity];e;e=e->next)if(e->key==key)return e;return NULL;}
static void clear(Map *m) {for(size_t i=0;i<m->capacity;i++){Entry *e=m->buckets[i];while(e){Entry *next=e->next;free(e);e=next;}}free(m->buckets);}
typedef struct Node {int32_t value;} Node;
int main(int argc,char **argv){(void)argv;Node **keys=malloc(200000*sizeof(*keys)),**missing=malloc(50000*sizeof(*missing));if(!keys||!missing)abort();Map table={0};for(int i=0;i<200000;i++){Node *n=malloc(sizeof(*n));if(!n)abort();n->value=i+argc;keys[i]=n;put(&table,(uintptr_t)n,i);}for(int i=0;i<50000;i++){missing[i]=malloc(sizeof(Node));if(!missing[i])abort();missing[i]->value=i+argc;}int64_t sum=0;for(int pass=0;pass<240;pass++){for(int i=0;i<200000;i++){Entry *e=find(&table,(uintptr_t)keys[i]);if(!e)abort();sum+=e->value;}for(int i=0;i<50000;i++)if(find(&table,(uintptr_t)missing[i]))sum++;}printf("result=%lld\n",(long long)sum);clear(&table);for(int i=0;i<200000;i++)free(keys[i]);for(int i=0;i<50000;i++)free(missing[i]);free(keys);free(missing);}
