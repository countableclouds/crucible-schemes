#ifndef CRUCIBLE_PROTOCOL_NATIVE_V1_H
#define CRUCIBLE_PROTOCOL_NATIVE_V1_H
#include <stddef.h>
#include <string.h>
/* Serialized boundary. Each call receives ALL variable public/private inputs.
 * Open may initialize a library and fixed public constants; it receives no key,
 * ciphertext or generated setup. Persistent state must be an explicit output.
 * Input import, validation, randomness, encoding, temporary allocation/cleanup
 * belong inside pk_call. Output buffers belong to the runner. No stdout logs.
 * This API and process separation are measurement rules, not a code sandbox.
 */
typedef struct { const char *name,*type,*value; } pk_parameter;
typedef struct { const char *name; size_t capacity; } pk_type;
typedef struct { const char *name; const unsigned char *data; size_t length; } pk_input;
typedef struct { const char *name; unsigned char *data; size_t capacity,length; } pk_output;
typedef struct { const char *id; const pk_parameter *parameters; size_t parameter_count; const pk_type *types; size_t type_count; } pk_config;
typedef struct { const char *name,*type; } pk_argument;
typedef struct { const char *name; const pk_argument *inputs,*outputs; size_t input_count,output_count; } pk_operation;
enum { PK_OK=0,PK_REJECT=1,PK_CAPACITY=2,PK_UNSUPPORTED=3,PK_ERROR=4 };
static inline const char *pk_param(const pk_config *c,const char *name) {
    for(size_t i=0;i<c->parameter_count;i++) if(!strcmp(name,c->parameters[i].name)) return c->parameters[i].value;
    return NULL;
}
int pk_open(const pk_config *,void **);
void pk_close(void *);
int pk_call(void *,const char *,const pk_input *,size_t,pk_output *,size_t);
#endif
