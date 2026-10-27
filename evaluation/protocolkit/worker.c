#define _POSIX_C_SOURCE 200809L
#define _DARWIN_C_SOURCE
#define _DEFAULT_SOURCE
#include "protocol.h"
#include "protocol_table.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <sys/resource.h>
static void die(void) { exit(70); }
static void wipe(void *p,size_t n) { volatile unsigned char *b=p;while(n--) *b++=0; }
static uint64_t now(void) { struct timespec t;if(clock_gettime(CLOCK_MONOTONIC_RAW,&t)) die();return (uint64_t)t.tv_sec*1000000000ULL+t.tv_nsec; }
static size_t rss(void) { struct rusage r;if(getrusage(RUSAGE_SELF,&r)) die();
#ifdef __APPLE__
return (size_t)r.ru_maxrss;
#else
return (size_t)r.ru_maxrss*1024;
#endif
}
static uint64_t get_size(void) { unsigned char a[8];uint64_t n=0;if(fread(a,1,8,stdin)!=8) die();for(int i=0;i<8;i++) n=(n<<8)|a[i];return n; }
static void put_size(uint64_t n) { unsigned char a[8];for(int i=7;i>=0;i--) { a[i]=(unsigned char)n;n>>=8; }if(fwrite(a,1,8,stdout)!=8) die(); }
static size_t capacity(const pk_config *c,const char *type) { for(size_t i=0;i<c->type_count;i++) if(!strcmp(c->types[i].name,type)) return c->types[i].capacity;die();return 0; }
static unsigned char *allocate(size_t n) { unsigned char *p=calloc(n+32,1);if(!p) die();memset(p,0x96,16);memset(p+16+n,0x96,16);return p+16; }
static int guarded(unsigned char *p,size_t n) { for(int i=0;i<16;i++) if(p[i-16]!=0x96||p[n+i]!=0x96) return 0;return 1; }
int main(int argc,char **argv) {
    struct rlimit limit={0,0};if(setrlimit(RLIMIT_CORE,&limit)) die();
    if(argc!=3) return 64;
    const pk_config *config=NULL;const pk_operation *op=NULL;
    for(size_t i=0;i<pk_config_count;i++) if(!strcmp(argv[1],pk_configs[i].id)) config=&pk_configs[i];
    for(size_t i=0;i<pk_operation_count;i++) if(!strcmp(argv[2],pk_operations[i].name)) op=&pk_operations[i];
    if(!config||!op) return 64;
    struct timespec res;if(clock_getres(CLOCK_MONOTONIC_RAW,&res)) die();uint64_t tick=UINT64_MAX;
    for(int i=0;i<1000;i++) { uint64_t a=now(),b=now();if(b>a&&b-a<tick) tick=b-a; }
    void *state=NULL;uint64_t start=now();int opened=pk_open(config,&state);uint64_t init=now()-start;
    pk_input in[16]={0};pk_output out[16]={0};size_t input_caps[16]={0},io=0;
    for(size_t i=0;i<op->input_count;i++) {
        size_t cap=capacity(config,op->inputs[i].type);uint64_t size=get_size();if(size>cap) die();
        unsigned char *p=allocate(cap);if(fread(p,1,(size_t)size,stdin)!=(size_t)size) die();
        in[i]=(pk_input){op->inputs[i].name,p,(size_t)size};input_caps[i]=cap;io+=cap;
    }
    if(getchar()!=EOF) die();
    for(size_t i=0;i<op->output_count;i++) { size_t cap=capacity(config,op->outputs[i].type);out[i]=(pk_output){op->outputs[i].name,allocate(cap),cap,0};io+=cap; }
    size_t before=rss();uint64_t elapsed=0;int status=opened;
    if(opened==PK_OK) { start=now();status=pk_call(state,op->name,in,op->input_count,out,op->output_count);elapsed=now()-start; }
    size_t peak=rss();int valid=1;
    for(size_t i=0;i<op->input_count;i++) if(!guarded((unsigned char *)in[i].data,input_caps[i])) valid=0;
    for(size_t i=0;i<op->output_count;i++) if(out[i].length>out[i].capacity||!guarded(out[i].data,out[i].capacity)) valid=0;
    if(status<PK_OK||status>PK_ERROR||!valid) status=PK_ERROR;
    start=now();if(opened==PK_OK) pk_close(state);uint64_t close=now()-start;
    /* Numeric metadata only. Actual outputs follow privately; the orchestrator
     * strips bytes before writing any trace or receipt. Guards are diagnostics,
     * not memory safety proofs or isolation from a malicious native adapter. */
    char h[4096];int written=snprintf(h,sizeof(h),"{\"status\":%d,\"opened\":%d,\"guards_valid\":%s,\"duration_ns\":%llu,\"init_ns\":%llu,\"close_ns\":%llu,\"clock_resolution_ns\":%llu,\"clock_pair_ns\":%llu,\"rss_before_bytes\":%zu,\"rss_peak_bytes\":%zu,\"io_capacity_bytes\":%zu,\"guard_bytes\":%zu,\"lengths\":[",status,opened,valid?"true":"false",(unsigned long long)elapsed,(unsigned long long)init,(unsigned long long)close,(unsigned long long)res.tv_sec*1000000000ULL+res.tv_nsec,(unsigned long long)tick,before,peak,io,32*(op->input_count+op->output_count));
    if(written<0||(size_t)written>=sizeof(h)) die();size_t pos=(size_t)written;
    for(size_t i=0;i<op->output_count;i++) { written=snprintf(h+pos,sizeof(h)-pos,"%s%zu",i?",":"",out[i].length);if(written<0||(size_t)written>=sizeof(h)-pos) die();pos+=(size_t)written; }
    if(pos+2>=sizeof(h)) die();h[pos++]=']';h[pos++]='}';
    if(fwrite("CPKIPC01",1,8,stdout)!=8) die();put_size(pos);if(fwrite(h,1,pos,stdout)!=pos) die();
    if(status==PK_OK) for(size_t i=0;i<op->output_count;i++) if(fwrite(out[i].data,1,out[i].length,stdout)!=out[i].length) die();
    for(size_t i=0;i<op->input_count;i++) { wipe((void *)in[i].data,input_caps[i]);free((void *)(in[i].data-16)); }
    for(size_t i=0;i<op->output_count;i++) { wipe(out[i].data,out[i].capacity);free(out[i].data-16); }
    return 0;
}
