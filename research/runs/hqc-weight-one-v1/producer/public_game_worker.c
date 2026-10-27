/* Trusted local generator. Target bytes go only to the private verifier pipe;
 * the verifier supplies the solver with public key/ciphertext/parameters only. */
#include "ce_kem.h"
#include "config_table.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
static void wipe(unsigned char *p,size_t n){while(n--)*(volatile unsigned char *)p++=0;}
static int put64(size_t n){unsigned char x[8];for(int i=7;i>=0;i--){x[i]=(unsigned char)n;n>>=8;}return fwrite(x,1,8,stdout)==8;}
int main(void){
    if(ce_config_count!=1)return 2;
    const ce_config *config=&ce_configs[0];void *state=NULL;
    if(ce_open(config,&state)!=CE_OK)return 3;
    ce_buffer b[5];for(int i=0;i<5;i++){size_t cap=config->capacities[i<4?i:3];b[i]=(ce_buffer){calloc(cap,1),cap,0};if(!b[i].data)return 4;}
    int ok=ce_keygen(state,&b[0],&b[1])==CE_OK;
    if(ok)ok=ce_encapsulate(state,(ce_input){b[0].data,b[0].length},&b[2],&b[3])==CE_OK;
    if(!ok)return 5;
    int dec=ce_decapsulate(state,(ce_input){b[1].data,b[1].length},(ce_input){b[2].data,b[2].length},&b[4]);
    unsigned char agreed=dec==CE_OK&&b[3].length==b[4].length&&!memcmp(b[3].data,b[4].data,b[3].length);
    ok=fwrite("CKGAME01",1,8,stdout)==8&&put64(b[0].length)&&put64(b[2].length)&&put64(b[3].length)&&fwrite(&agreed,1,1,stdout)==1;
    for(int i=0;i<4;i++)if(i!=1)ok=ok&&fwrite(b[i].data,1,b[i].length,stdout)==b[i].length;
    for(int i=0;i<5;i++){wipe(b[i].data,b[i].capacity);free(b[i].data);}
    ce_close(state);return ok&&fflush(stdout)==0?0:6;
}
