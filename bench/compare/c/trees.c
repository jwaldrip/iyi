// C signed overflow and indexing are unchecked; unsigned PRNG arithmetic wraps.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
typedef struct Node {struct Node *left,*right;} Node;
Node *make(int d){Node *n=malloc(sizeof(*n));if(!n)abort();n->left=d?make(d-1):NULL;n->right=d?make(d-1):NULL;return n;}
int check(Node *n){return n->left&&n->right?1+check(n->left)+check(n->right):1;}
void release(Node *n){if(n->left)release(n->left);if(n->right)release(n->right);free(n);}
int64_t checked(int d){Node *n=make(d);int64_t s=check(n);release(n);return s;}
int main(void){int64_t total=checked(17);Node *longlived=make(16);for(int d=4;d<=16;d+=2)for(int i=0;i<(1<<(16-d+4));i++)total+=checked(d);total+=check(longlived);release(longlived);printf("result=%lld\n",(long long)total);}
