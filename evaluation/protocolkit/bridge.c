/* Adapter for already published ce-kem-v1 packages; their source is unchanged. */
#include "protocol.h"
#include "ce_kem.h"
#include "config_table.h"
int pk_open(const pk_config *config,void **state) {
    for(size_t i=0;i<ce_config_count;i++) if(!strcmp(config->id,ce_configs[i].id)) return ce_open(&ce_configs[i],state);
    return PK_UNSUPPORTED;
}
void pk_close(void *s) { ce_close(s); }
int pk_call(void *s,const char *op,const pk_input *in,size_t ni,pk_output *out,size_t no) {
    ce_input a[16];ce_buffer b[16];
    for(size_t i=0;i<ni;i++) a[i]=(ce_input){in[i].data,in[i].length};
    for(size_t i=0;i<no;i++) b[i]=(ce_buffer){out[i].data,out[i].capacity,0};
    int status=PK_UNSUPPORTED;
    /* Generated tables sort argument names: keygen pk,sk; encapsulate ct,ss;
     * decapsulate ct,sk. Bind by the declared names, not JSON insertion order. */
    if(!strcmp(op,"keygen")&&ni==0&&no==2) status=ce_keygen(s,&b[0],&b[1]);
    if(!strcmp(op,"encapsulate")&&ni==1&&no==2) status=ce_encapsulate(s,a[0],&b[0],&b[1]);
    if(!strcmp(op,"decapsulate")&&ni==2&&no==1) status=ce_decapsulate(s,a[1],a[0],&b[0]);
    for(size_t i=0;i<no;i++) out[i].length=b[i].length;
    return status;
}
