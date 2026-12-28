// BearSSL's ECDSA with its buffers cut down from 521 bit curves to P-256, which saves a third
// of a kilobyte of stack at the deepest point. Only P-256 may be used with these two functions.
#include "inner.h"
#undef BR_MAX_EC_SIZE
#define BR_MAX_EC_SIZE 256
#define br_ecdsa_i15_vrfy_raw ssh_p256_verify
#define br_ecdsa_i15_sign_raw ssh_p256_sign
#include "ec/ecdsa_i15_vrfy_raw.c"
#undef I15_LEN
#undef POINT_LEN
#undef ORDER_LEN
#include "ec/ecdsa_i15_sign_raw.c"
