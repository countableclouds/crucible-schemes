/* Crucible-owned timing/length/RSS/stack runner. The scheme supplies ce_kem.h.
 * Fresh keys/coins/secrets never enter the JSON channel. Fixture mode is binary
 * only and is consumed in memory by a fresh worker. No filesystem fixture files.
 */
#define _POSIX_C_SOURCE 200809L
#define _DARWIN_C_SOURCE
#define _DEFAULT_SOURCE
#include "ce_kem.h"
#include "config_table.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <unistd.h>

static void die(void) { exit(70); }
static void wipe(void *p,size_t n) { volatile unsigned char *b=p; while(n--) *b++=0; }
static uint64_t now(void) { struct timespec t; if(clock_gettime(CLOCK_MONOTONIC_RAW,&t)) die(); return (uint64_t)t.tv_sec*1000000000ULL+t.tv_nsec; }
static int number(const char *s,int lo,int hi) { char *e; long n=strtol(s,&e,10); if(!*s||*e||n<lo||n>hi) die(); return (int)n; }
static const char *names[]={"keygen","encapsulate","decapsulate"};
static int op_from(const char *s) { for(int i=0;i<3;i++) if(!strcmp(s,names[i])) return i; die(); return 0; }
static size_t rss(void) {
    struct rusage r; if(getrusage(RUSAGE_SELF,&r)) die();
#ifdef __APPLE__
    return (size_t)r.ru_maxrss;
#else
    return (size_t)r.ru_maxrss*1024;
#endif
}
typedef struct {
    void *state; ce_buffer pk,sk,ct,ss,expected;
    size_t io_bytes,guard_bytes; int operation,status;
    unsigned char *stack; size_t stack_capacity,stack_bytes;
} Context;
static ce_buffer buffer(size_t capacity) {
    unsigned char *p=calloc(capacity+32,1); if(!p) die(); memset(p,0x96,16); memset(p+capacity+16,0x96,16);
    ce_buffer b={p+16,capacity,0}; return b;
}
static void free_buffer(ce_buffer *b) { if(b->data) { wipe(b->data,b->capacity); free(b->data-16); } }
static int guarded(ce_buffer b) {
    if(!b.data) return b.length==0;
    if(b.length>b.capacity) return 0;
    for(int i=0;i<16;i++) if(b.data[i-16]!=0x96||b.data[b.capacity+i]!=0x96) return 0;
    return 1;
}
static int valid(Context *c) { return guarded(c->pk)&&guarded(c->sk)&&guarded(c->ct)&&guarded(c->ss)&&guarded(c->expected); }
static ce_input input(ce_buffer b) { ce_input i={b.data,b.length}; return i; }
static Context context(const ce_config *config,int op,int all) {
    Context c={0}; c.operation=op;
    if(ce_open(config,&c.state)!=CE_OK) die();
    if(all||op==0||op==1) { c.pk=buffer(config->capacities[0]); c.io_bytes+=c.pk.capacity; c.guard_bytes+=32; }
    if(all||op==0||op==2) { c.sk=buffer(config->capacities[1]); c.io_bytes+=c.sk.capacity; c.guard_bytes+=32; }
    if(all||op==1||op==2) {
        c.ct=buffer(config->capacities[2]); c.ss=buffer(config->capacities[3]);
        c.io_bytes+=c.ct.capacity+c.ss.capacity; c.guard_bytes+=64;
    }
    if(all||op==2) { c.expected=buffer(config->capacities[3]); c.guard_bytes+=32; }
    return c;
}
static void cleanup(Context *c) { ce_close(c->state); free_buffer(&c->pk); free_buffer(&c->sk); free_buffer(&c->ct); free_buffer(&c->ss); free_buffer(&c->expected); }
__attribute__((noinline)) static int probe(void) { volatile unsigned char a[16384]; for(size_t i=0;i<sizeof(a);i++) a[i]=(unsigned char)i; return a[42]==42?0:1; }
__attribute__((noinline)) static int operation(Context *c) {
    switch(c->operation) {
        case 0:return ce_keygen(c->state,&c->pk,&c->sk);
        case 1:return ce_encapsulate(c->state,input(c->pk),&c->ct,&c->ss);
        case 2:return ce_decapsulate(c->state,input(c->sk),input(c->ct),&c->ss);
        case 4:return probe(); default:return 0;
    }
}
static int agrees(Context *c) { return c->ss.length==c->expected.length&&!memcmp(c->ss.data,c->expected.data,c->ss.length); }
static void save_expected(Context *c) { c->expected.length=c->ss.length; memcpy(c->expected.data,c->ss.data,c->ss.length); }
static void reset(Context *c) { c->pk.length=c->sk.length=c->ct.length=c->ss.length=c->expected.length=0; }
static void *stack_entry(void *arg) {
    Context *c=arg; c->status=operation(c); size_t untouched=0;
    while(untouched<c->stack_capacity&&c->stack[untouched]==0xa5) untouched++;
    c->stack_bytes=c->stack_capacity-untouched; return NULL;
}
static void stack_measure(Context *c) {
    size_t page=(size_t)sysconf(_SC_PAGESIZE),capacity=8*1024*1024;
    unsigned char *m=mmap(NULL,capacity+page*2,PROT_NONE,MAP_PRIVATE|MAP_ANON,-1,0);
    if(m==MAP_FAILED||mprotect(m+page,capacity,PROT_READ|PROT_WRITE)) die();
    c->stack=m+page;c->stack_capacity=capacity;memset(c->stack,0xa5,capacity);
    pthread_attr_t attr;pthread_t thread;
    if(pthread_attr_init(&attr)||pthread_attr_setstack(&attr,c->stack,capacity)||pthread_create(&thread,&attr,stack_entry,c)||pthread_join(thread,NULL)) die();
    pthread_attr_destroy(&attr);if(c->stack_bytes>=capacity-page) die();munmap(m,capacity+page*2);
}
static void lengths(Context *c) {
    printf("\"lengths\":{\"public_key\":%zu,\"private_key\":%zu,\"ciphertext\":%zu,\"shared_secret\":%zu}",c->pk.length,c->sk.length,c->ct.length,c->ss.length);
}
static void timing(Context *c,int warmups,int trials) {
    struct timespec res; if(clock_getres(CLOCK_MONOTONIC_RAW,&res)) die(); uint64_t minimum=UINT64_MAX;
    for(int i=0;i<1000;i++) { uint64_t a=now(),b=now(); if(b>a&&b-a<minimum) minimum=b-a; }
    printf("{\"event\":\"clock\",\"resolution_ns\":%llu,\"minimum_positive_pair_ns\":%llu}\n",(unsigned long long)res.tv_sec*1000000000ULL+res.tv_nsec,(unsigned long long)minimum);
    for(int phase=0;phase<3;phase++) {
        const char *label=phase==0?"first-call":phase==1?"warmup":"measured"; int count=phase==0?1:phase==1?warmups:trials;
        for(int i=0;i<count;i++) {
            reset(c);int previous_ok=1;
            for(int op=0;op<3;op++) {
                c->operation=op;int checked=0,agreement=0;uint64_t elapsed=0;
                if(previous_ok) {
                    uint64_t start=now();c->status=operation(c);elapsed=now()-start;
                    if(c->status<CE_OK||c->status>CE_ERROR) c->status=CE_ERROR;
                    if(!valid(c)) { c->status=CE_ERROR; }
                    else if(c->status==CE_OK&&op==1) save_expected(c);
                    else if(c->status==CE_OK&&op==2) { checked=1;agreement=agrees(c); }
                } else c->status=5;
                printf("{\"event\":\"sample\",\"phase\":\"%s\",\"trial\":%d,\"operation\":\"%s\",\"status\":%d,\"duration_ns\":",label,i,names[op],c->status);
                if(previous_ok) printf("%llu",(unsigned long long)elapsed);else printf("null");
                printf(",\"lengths_valid\":%s,\"agreement_checked\":%s,\"agreement\":%s,",valid(c)?"true":"false",checked?"true":"false",checked?(agreement?"true":"false"):"null");
                lengths(c);printf("}\n");fflush(stdout);
                if(!valid(c)) die();
                previous_ok=c->status==CE_OK&&(!checked||agreement);
            }
        }
    }
}
/* Private IPC format: each required object has a big-endian 64-bit length
 * immediately followed by that object's bytes (no objects for key generation).
 * The parent does not decode or persist this payload. Each receiving worker
 * checks its capacities before reading any data into operation buffers. */
static void put(ce_buffer b) {
    unsigned char size[8];uint64_t n=b.length;for(int i=7;i>=0;i--) { size[i]=(unsigned char)n;n>>=8; }
    if(fwrite(size,1,8,stdout)!=8||fwrite(b.data,1,b.length,stdout)!=b.length) die();
}
static void get(ce_buffer *b) {
    unsigned char size[8];if(fread(size,1,8,stdin)!=8) die();uint64_t n=0;
    for(int i=0;i<8;i++) n=(n<<8)|size[i];if(n>b->capacity) die();b->length=(size_t)n;
    if(fread(b->data,1,b->length,stdin)!=b->length) die();
}
static void fixture(Context *c,int target) {
    for(int op=0;op<3;op++) { c->operation=op;if(operation(c)!=CE_OK||!valid(c)) die();if(op==1) save_expected(c); }
    if(!agrees(c)) die();
    if(target==1) put(c->pk);
    if(target==2) { put(c->sk);put(c->ct);put(c->expected); }
}
static void read_fixture(Context *c) {
    if(c->operation==1) get(&c->pk);
    if(c->operation==2) { get(&c->sk);get(&c->ct);get(&c->expected); }
    if(getchar()!=EOF) die();
}
int main(int argc,char **argv) {
    struct rlimit limit={0,0};if(setrlimit(RLIMIT_CORE,&limit)) die();
    if(argc==2&&!strcmp(argv[1],"probe-check")) {
        Context c={0};c.operation=3;stack_measure(&c);size_t control=c.stack_bytes;c.operation=4;stack_measure(&c);
        if(c.stack_bytes<control+12000) die();
        printf("{\"event\":\"probe-check\",\"stack_control_bytes\":%zu,\"stack_probe_bytes\":%zu}\n",control,c.stack_bytes);return 0;
    }
    if(argc<3) return 64;
    const ce_config *config=NULL;for(size_t i=0;i<ce_config_count;i++) if(!strcmp(argv[2],ce_configs[i].id)) config=&ce_configs[i];if(!config) return 64;
    if(!strcmp(argv[1],"adapter-check")) { int s=ce_self_test(config);printf("{\"event\":\"adapter-check\",\"status\":%d}\n",s);return 0; }
    int timed=!strcmp(argv[1],"timing"),fixtures=!strcmp(argv[1],"fixture");if(argc<4) return 64;
    int op=timed?0:op_from(argv[3]);uint64_t start=now();Context c=context(config,op,timed||fixtures);
    if(timed) {
        if(argc!=5) return 64;
        printf("{\"event\":\"setup\",\"duration_ns\":%llu,\"driver_io_capacity_bytes\":%zu,\"verification_capacity_bytes\":%zu,\"guard_bytes\":%zu}\n",(unsigned long long)(now()-start),c.io_bytes,c.expected.capacity,c.guard_bytes);
        timing(&c,number(argv[3],0,1000),number(argv[4],2,1000));
    } else if(fixtures) fixture(&c,op);
    else {
        read_fixture(&c);int checked=0,agreement=0;
        if(!strcmp(argv[1],"stack")) stack_measure(&c);
        else if(!strcmp(argv[1],"rss")) c.status=operation(&c);
        else if(strcmp(argv[1],"rss-baseline")) return 64;
        size_t peak=rss();if(c.status<CE_OK||c.status>CE_ERROR) c.status=CE_ERROR;
        if(c.status==CE_OK&&valid(&c)&&strcmp(argv[1],"rss-baseline")&&op==2) { checked=1;agreement=agrees(&c); }
        printf("{\"event\":\"memory\",\"status\":%d,\"lengths_valid\":%s,\"agreement_checked\":%s,\"agreement\":%s,\"process_peak_rss_bytes\":%zu,\"stack_watermark_bytes\":%zu,\"driver_io_capacity_bytes\":%zu,\"verification_capacity_bytes\":%zu,\"guard_bytes\":%zu,",c.status,valid(&c)?"true":"false",checked?"true":"false",checked?(agreement?"true":"false"):"null",peak,c.stack_bytes,c.io_bytes,c.expected.capacity,c.guard_bytes);
        lengths(&c);printf("}\n");if(!valid(&c)) die();
    }
    cleanup(&c);return 0;
}
