/* Deliberately insecure plumbing fixture. It copies a secret byte into public
 * data. Never a cryptographic proposal, benchmark reference or security test. */
#include "protocol.h"
#include <stdlib.h>
#include <stdio.h>
int pk_open(const pk_config *c,void **s) { *s=(void *)pk_param(c,"mode");return PK_OK; }
void pk_close(void *s) { (void)s; }
static const pk_input *input(const pk_input *a,size_t n,const char *name) { for(size_t i=0;i<n;i++) if(!strcmp(a[i].name,name)) return &a[i];return NULL; }
int pk_call(void *state,const char *op,const pk_input *in,size_t ni,pk_output *out,size_t no) {
    const char *mode=state;
    if(!strcmp(op,"setup")) { if(no!=1) return PK_ERROR;memset(out[0].data,7,7);out[0].length=7;return PK_OK; }
    const pk_input *pp=input(in,ni,"pp");if(!pp||pp->length!=7||pp->data[0]!=7) return PK_REJECT;
    if(!strcmp(op,"keygen")) {
        if(!strcmp(mode,"failure")) return PK_REJECT;
        if(!strcmp(mode,"noisy")) puts("PRIVATE-TEST-BYTES-MUST-NOT-ENTER-RECEIPT");
        FILE *f=fopen("/dev/urandom","rb");unsigned char coin=0;if(!f||fread(&coin,1,1,f)!=1) return PK_ERROR;fclose(f);
        size_t length=(coin%3==0)?2:9;
        memset(out[0].data,coin,length);out[0].length=length;out[1].data[0]=coin;out[1].length=1;
        if(!strcmp(mode,"guard")) out[0].data[out[0].capacity]=0;
        if(!strcmp(mode,"wrong-length")) out[0].length=1;
        return PK_OK;
    }
    if(!strcmp(op,"encapsulate")) {
        const pk_input *pk=input(in,ni,"pk");if(!pk||pk->length<2) return PK_REJECT;
        unsigned char coin=pk->data[0];size_t length=(coin%3==2)?2:9;
        memset(out[0].data,coin,length);out[0].length=length;out[1].data[0]=coin;out[1].length=1;return PK_OK;
    }
    if(!strcmp(op,"decapsulate")) {
        const pk_input *ct=input(in,ni,"ct");if(!ct||ct->length<2) return PK_REJECT;
        out[0].data[0]=(unsigned char)(ct->data[0]+(!strcmp(mode,"disagree")));out[0].length=1;return PK_OK;
    }
    return PK_UNSUPPORTED;
}
