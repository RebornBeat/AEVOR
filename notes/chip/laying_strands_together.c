// Not AEVOR code: how long the pure "laying together" of a checkpoint takes on one ordinary core.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
static double now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1e6+t.tv_nsec/1e3;}
static int cmp(const void*a,const void*b){double x=*(double*)a-*(double*)b;return x<0?-1:x>0;}
int main(void){
  int V[]={100,1000,10000},S[]={400,4000,40000};
  for(int a=0;a<3;a++)for(int b=0;b<3;b++){
    int v=V[a],s=S[b],w=(s+63)/64; uint64_t*rows=malloc(8L*w*v),*all=malloc(8L*w); uint64_t x=88172645463325252ULL;
    for(long i=0;i<(long)w*v;i++){x^=x<<13;x^=x>>7;x^=x<<17;rows[i]=x;}
    double t[21]; volatile uint64_t sink=0;
    for(int r=0;r<21;r++){double t0=now();memset(all,0,8L*w);
      for(int i=0;i<v;i++)for(int j=0;j<w;j++)all[j]|=rows[(long)i*w+j];
      long miss=0;for(int j=0;j<w;j++)miss+=__builtin_popcountll(~all[j]);sink+=miss;t[r]=now()-t0;}
    qsort(t,21,sizeof(double),cmp);
    printf("%6d validators x %6d strands = %8.1f KB of bits: lay together and find what is missing: median %9.1f us\n",v,s,8.0*w*v/1000,t[10]);
    free(rows);free(all);}
  // and if everybody sends the 32-byte fingerprints instead of bits
  int v=1000,s=400; unsigned char*rail=malloc(32L*s),*f=malloc(32L*s*v);for(int i=0;i<32*s;i++)rail[i]=i*7;for(int i=0;i<v;i++)memcpy(f+32L*s*i,rail,32L*s);
  double t[21];volatile long bad=0;for(int r=0;r<21;r++){double t0=now();long d=0;for(int i=0;i<v;i++)for(int j=0;j<s;j++)d+=memcmp(f+32L*(s*(long)i+j),rail+32L*j,32)!=0;bad+=d;t[r]=now()-t0;}
  qsort(t,21,sizeof(double),cmp);printf("1000 validators x 400 fingerprints of 32 bytes compared one by one: median %.0f us\n",t[10]);
}
