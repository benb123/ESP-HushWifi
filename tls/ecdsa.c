#include "bearssl.h"
#include "p384.h"
#include <string.h>

// Takes the place of BearSSL's function of this name, for certificates and for the server's own
// key. Most certificates today are signed on the curve P-384: BearSSL takes 1.7 seconds for each,
// and some servers do not wait for three of them. This also needs less stack.
uint32_t br_ecdsa_i15_vrfy_asn1(const br_ec_impl* ec, const void* hash, size_t n, const br_ec_public_key* pk,
                                           const void* sig, size_t len) {
    uint8_t raw[112];
    if (len > sizeof raw) return 0;
    memcpy(raw, sig, len);
    len = br_ecdsa_asn1_to_raw(raw, len);
    if (!len) return 0;
    if (pk->curve != BR_EC_secp384r1) return br_ecdsa_i15_vrfy_raw(ec, hash, n, pk, raw, len);
    size_t k = len / 2;
    if (!k || k > 48 || pk->qlen != 97) return 0;
    uint8_t both[96];
    memset(both, 0, sizeof both);
    memcpy(both + 48 - k, raw, k);
    memcpy(both + 96 - k, raw + k, k);
    return p384_verify((const uint8_t*)hash, n, pk->q, both);
}
