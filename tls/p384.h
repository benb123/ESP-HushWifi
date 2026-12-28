// A fast check of ECDSA signatures on the curve P-384, for processors without a wide multiply.
// Its time depends on its input. That is fine for signatures and certificates, which are public.
// Never use this code with a secret.
#pragma once
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C"
#endif
// point: 0x04, x, y (97 bytes). sig: r and s, 48 bytes each, high byte first. 1: the signature is right
int p384_verify(const uint8_t* hash, size_t hashLen, const uint8_t point[97], const uint8_t sig[96]);
