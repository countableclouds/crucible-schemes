#ifndef CRUCIBLE_SNTRUP_RESEARCH_CORE_H
#define CRUCIBLE_SNTRUP_RESEARCH_CORE_H
#include <stddef.h>
int ntru_configure(const char *id, const size_t sizes[4]);
void ntru_keygen(unsigned char *pk, unsigned char *sk);
void ntru_encapsulate(unsigned char *ct, unsigned char *ss, const unsigned char *pk);
void ntru_decapsulate(unsigned char *ss, const unsigned char *ct, const unsigned char *sk);
int ntru_hide_fixed(unsigned char *ct, unsigned char *ss, const unsigned char *pk, const unsigned char *input, size_t size);
void ntru_sample_short(unsigned char *out);
#endif
