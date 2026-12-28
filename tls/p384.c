#include "p384.h"
#include <stdlib.h>
#include <string.h>

#ifdef ESP8266
#include <pgmspace.h>
#define FLASH PROGMEM
#pragma GCC optimize("O2")
#else
#define FLASH
#define memcpy_P memcpy
#endif
#include "p384_table.h"

typedef uint32_t num[12];                       // 384 bits, low word first
typedef struct { num x, y, z; } point;          // Jacobian: x/z^2, y/z^3; z = 0: infinity

static const num P = { 0xffffffff, 0, 0, 0xffffffff, 0xfffffffe, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u };
static const num N = { 0xccc52973, 0xecec196a, 0x48b0a77a, 0x581a0db2, 0xf4372ddf, 0xc7634d81, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u };
static const num B = { 0xd3ec2aef, 0x2a85c8ed, 0x8a2ed19d, 0xc656398d, 0x5013875a, 0x0314088f,
                       0xfe814112, 0x181d9c6e, 0xe3f82d19, 0x988e056b, 0xe23ee7e4, 0xb3312fa7 };

static int isZero(const num a) { uint32_t v = 0; for (int i = 0; i < 12; i++) v |= a[i]; return !v; }
static int cmp(const num a, const num b) {
    for (int i = 11; i >= 0; i--) if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    return 0;
}
static uint32_t addTo(num r, const num a, const num b) {
    uint32_t c = 0;
    for (int i = 0; i < 12; i++) {
        uint32_t s = a[i] + c, t;
        c = s < c;
        t = s + b[i];
        c += t < s;
        r[i] = t;
    }
    return c;
}
static uint32_t subFrom(num r, const num a, const num b) {
    uint32_t c = 0;
    for (int i = 0; i < 12; i++) {
        uint32_t x = a[i], s = x - c;
        c = x < c;
        x = s - b[i];
        c += x > s;
        r[i] = x;
    }
    return c;
}

// ---------------------------------------------------------------- numbers modulo P, always below P

static void add(num r, const num a, const num b) { if (addTo(r, a, b) || cmp(r, P) >= 0) subFrom(r, r, P); }
static void sub(num r, const num a, const num b) { if (subFrom(r, a, b)) addTo(r, r, P); }

// P = 2^384 - 2^128 - 2^96 + 2^32 - 1, so the high half can be folded onto the low half with
// additions only (FIPS 186, D.2.4)
static void reduce(num r, const uint32_t a[24]) {
    const uint32_t *h = a + 12;
    int64_t c = 0;
#define PUT(i, sum) c += sum; r[i] = (uint32_t)c; c >>= 32;
#define A(i) (int64_t)a[i]
#define H(i) (int64_t)h[i - 12]
    PUT(0, A(0) + H(12) + H(21) + H(20) - H(23))
    PUT(1, A(1) + H(13) + H(22) + H(23) - H(12) - H(20))
    PUT(2, A(2) + H(14) + H(23) - H(13) - H(21))
    PUT(3, A(3) + H(15) + H(12) + H(20) + H(21) - H(14) - H(22) - H(23))
    PUT(4, A(4) + 2 * H(21) + H(16) + H(13) + H(12) + H(20) + H(22) - H(15) - 2 * H(23))
    PUT(5, A(5) + 2 * H(22) + H(17) + H(14) + H(13) + H(21) + H(23) - H(16))
    PUT(6, A(6) + 2 * H(23) + H(18) + H(15) + H(14) + H(22) - H(17))
    PUT(7, A(7) + H(19) + H(16) + H(15) + H(23) - H(18))
    PUT(8, A(8) + H(20) + H(17) + H(16) - H(19))
    PUT(9, A(9) + H(21) + H(18) + H(17) - H(20))
    PUT(10, A(10) + H(22) + H(19) + H(18) - H(21))
    PUT(11, A(11) + H(23) + H(20) + H(19) - H(22))
    while (c) {                                 // what is left above 2^384, a few units either way
        int64_t k = c;
        c = 0;
        PUT(0, (int64_t)r[0] + k)
        PUT(1, (int64_t)r[1] - k)
        PUT(2, (int64_t)r[2])
        PUT(3, (int64_t)r[3] + k)
        PUT(4, (int64_t)r[4] + k)
        for (int i = 5; i < 12; i++) { PUT(i, (int64_t)r[i]) }
    }
    if (cmp(r, P) >= 0) subFrom(r, r, P);
#undef PUT
#undef A
#undef H
}

// 16 by 16 bit products, summed by columns: the ESP8266 has no more than that in one step.
// sum holds the low 32 bits of a column, high counts its overflows.
typedef uint16_t __attribute__((may_alias)) half;
#define STEP(x, y) { uint32_t one_ = (uint32_t)(x) * (y); sum += one_; high += sum < one_; }
#define COLUMN_END(k) { out[k] = (half)sum; sum = sum >> 16 | high << 16; high >>= 16; }

static void mul(num r, const num a, const num b) {
    uint32_t wide[24], sum = 0, high = 0;
    half* out = (half*)wide;
    const half *x = (const half*)a, *y = (const half*)b;
    for (int k = 0; k < 47; k++) {
        int i = k < 24 ? 0 : k - 23, n = k < 24 ? k + 1 : 47 - k;
        const half *p = x + i, *q = y + (k - i);
        for (; n >= 4; n -= 4, p += 4, q -= 4) { STEP(p[0], q[0]) STEP(p[1], q[-1]) STEP(p[2], q[-2]) STEP(p[3], q[-3]) }
        while (n--) { STEP(*p, *q) p++; q--; }
        COLUMN_END(k)
    }
    out[47] = (half)sum;
    reduce(r, wide);
}

static void sqr(num r, const num a) {
    uint32_t wide[24], sum = 0, high = 0;
    half* out = (half*)wide;
    const half* x = (const half*)a;
    for (int k = 0; k < 47; k++) {
        int i = k < 24 ? 0 : k - 23, n = (k < 24 ? k + 1 : 47 - k) >> 1;
        const half *p = x + i, *q = x + (k - i);
        uint32_t carrySum = sum, carryHigh = high;
        sum = high = 0;
        for (; n >= 4; n -= 4, p += 4, q -= 4) { STEP(p[0], q[0]) STEP(p[1], q[-1]) STEP(p[2], q[-2]) STEP(p[3], q[-3]) }
        while (n--) { STEP(*p, *q) p++; q--; }
        high = high << 1 | sum >> 31;           // each of these products counts twice
        sum <<= 1;
        if (!(k & 1)) STEP(x[k / 2], x[k / 2])
        sum += carrySum;
        high += carryHigh + (sum < carrySum);
        COLUMN_END(k)
    }
    out[47] = (half)sum;
    reduce(r, wide);
}

// ---------------------------------------------------------------- points

static void twice(point* r, const point* a) {
    num delta, gamma, beta, alpha, t;
    if (isZero(a->z)) { *r = *a; return; }
    sqr(delta, a->z);
    sqr(gamma, a->y);
    mul(beta, a->x, gamma);
    sub(t, a->x, delta);
    add(alpha, a->x, delta);
    mul(alpha, alpha, t);
    add(t, alpha, alpha);
    add(alpha, alpha, t);                       // 3 (x - z^2) (x + z^2)
    mul(r->z, a->y, a->z);
    add(r->z, r->z, r->z);
    add(beta, beta, beta); add(beta, beta, beta);       // 4 beta
    sqr(r->x, alpha);
    sub(r->x, r->x, beta); sub(r->x, r->x, beta);
    sub(t, beta, r->x);
    mul(t, alpha, t);
    sqr(gamma, gamma);
    add(gamma, gamma, gamma); add(gamma, gamma, gamma); add(gamma, gamma, gamma);
    sub(r->y, t, gamma);
}

// r += (x, y, z); z = 0: the point's z is 1
static void plus(point* r, const num x, const num y, const uint32_t* z) {
    num z1, u1, u2, s1, s2, h, t;
    if (isZero(r->z)) {
        memcpy(r->x, x, sizeof(num)); memcpy(r->y, y, sizeof(num));
        if (z) memcpy(r->z, z, sizeof(num)); else { memset(r->z, 0, sizeof(num)); r->z[0] = 1; }
        return;
    }
    if (z) {
        num z2;
        sqr(z2, z);
        mul(u1, r->x, z2);
        mul(z2, z2, z);
        mul(s1, r->y, z2);
    } else { memcpy(u1, r->x, sizeof u1); memcpy(s1, r->y, sizeof s1); }
    sqr(z1, r->z);
    mul(u2, x, z1);
    mul(z1, z1, r->z);
    mul(s2, y, z1);
    sub(h, u2, u1);
    sub(s2, s2, s1);
    if (isZero(h)) {
        if (isZero(s2)) twice(r, r); else memset(r, 0, sizeof *r);
        return;
    }
    mul(r->z, r->z, h);
    if (z) mul(r->z, r->z, z);
    sqr(t, h);
    mul(u1, u1, t);
    mul(h, h, t);
    sqr(r->x, s2);
    sub(r->x, r->x, h); sub(r->x, r->x, u1); sub(r->x, r->x, u1);
    sub(t, u1, r->x);
    mul(t, t, s2);
    mul(s1, s1, h);
    sub(r->y, t, s1);
}

// ---------------------------------------------------------------- numbers modulo N, the group's order

static void half1(num a, uint32_t top) {
    for (int i = 0; i < 12; i++) a[i] = a[i] >> 1 | (i < 11 ? a[i + 1] : top) << 31;
}
static void halfMod(num a) { half1(a, a[0] & 1 ? addTo(a, a, N) : 0); }

// r = b / a mod N, by the binary form of Euclid's algorithm; a is not 0
static void divide(num r, const num b, const num a) {
    num u, v, y;
    memcpy(u, a, sizeof u); memcpy(v, N, sizeof v);
    memcpy(r, b, sizeof u); memset(y, 0, sizeof y);
    while (!isZero(u)) {                        // b u = a r and b v = a y (mod N) stay true
        while (!(u[0] & 1)) { half1(u, 0); halfMod(r); }
        while (!(v[0] & 1)) { half1(v, 0); halfMod(y); }
        if (cmp(u, v) >= 0) { subFrom(u, u, v); if (subFrom(r, r, y)) addTo(r, r, N); }
        else { subFrom(v, v, u); if (subFrom(y, y, r)) addTo(y, y, N); }
    }
    memcpy(r, y, sizeof y);
}

static void load(num r, const uint8_t* p) {
    for (int i = 0; i < 12; i++, p += 4) r[11 - i] = (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

// Writes k as digits that are 0 or odd, at most 2^(w-1) in size, with w-1 zeros after each
static int digits(int8_t d[385], const num k, int w) {
    uint32_t t[13];
    int n = 0;
    memcpy(t, k, sizeof(num)); t[12] = 0;
    for (;;) {
        uint32_t any = 0;
        for (int i = 0; i < 13; i++) any |= t[i];
        if (!any) return n;
        int v = 0;
        if (t[0] & 1) {
            v = t[0] & ((1 << w) - 1);
            if (v >> (w - 1)) v -= 1 << w;
            if (v > 0) t[0] -= v;               // no borrow: these are its low bits
            else for (int i = 0, c = 1; c && i < 13; i++) { uint32_t s = t[i] + (i ? 1u : (uint32_t)-v); c = s < t[i]; t[i] = s; }
        }
        d[n++] = v;
        for (int i = 0; i < 13; i++) t[i] = t[i] >> 1 | (i < 12 ? t[i + 1] << 31 : 0);
    }
}

typedef struct { point q[8]; int8_t d1[385], d2[385]; } tables;         // 2KB: too much for a small stack

static int verify(tables* w, const uint8_t* hash, size_t hashLen, const uint8_t key[97], const uint8_t sig[96]) {
    num r, s, e, u1, u2;
    point sum, *q = w->q;
    int8_t *d1 = w->d1, *d2 = w->d2;

    load(r, sig); load(s, sig + 48);
    if (isZero(r) || isZero(s) || cmp(r, N) >= 0 || cmp(s, N) >= 0 || key[0] != 4) return 0;
    memset(&sum, 0, sizeof sum);
    load(q[0].x, key + 1); load(q[0].y, key + 49);
    if (cmp(q[0].x, P) >= 0 || cmp(q[0].y, P) >= 0) return 0;
    sqr(u1, q[0].x);                            // is it on the curve: y^2 = x^3 - 3x + b
    mul(u1, u1, q[0].x);
    for (int i = 0; i < 3; i++) sub(u1, u1, q[0].x);
    add(u1, u1, B);
    sqr(u2, q[0].y);
    if (cmp(u1, u2)) return 0;

    uint8_t h[48];
    if (hashLen > 48) hashLen = 48;
    memset(h, 0, 48);
    memcpy(h + 48 - hashLen, hash, hashLen);
    load(e, h);
    if (cmp(e, N) >= 0) subFrom(e, e, N);
    divide(u1, e, s);
    divide(u2, r, s);

    // Q, 3Q ... 15Q
    memset(q[0].z, 0, sizeof(num)); q[0].z[0] = 1;
    point two;
    twice(&two, &q[0]);
    for (int i = 1; i < 8; i++) { q[i] = q[i - 1]; plus(&q[i], two.x, two.y, two.z); }

    // u1 G + u2 Q, in one run of doublings
    int n1 = digits(d1, u1, 7), n2 = digits(d2, u2, 5);
    for (int i = (n1 > n2 ? n1 : n2) - 1; i >= 0; i--) {
        twice(&sum, &sum);
        int k = i < n1 ? d1[i] : 0;
        if (k) {
            num g[2];
            memcpy_P(g, TABLE[(k < 0 ? -k : k) >> 1], sizeof g);
            if (k < 0) subFrom(g[1], P, g[1]);
            plus(&sum, g[0], g[1], 0);
        }
        k = i < n2 ? d2[i] : 0;
        if (k) {
            const point* a = &q[(k < 0 ? -k : k) >> 1];
            num y;
            memcpy(y, a->y, sizeof y);
            if (k < 0 && !isZero(y)) subFrom(y, P, y);
            plus(&sum, a->x, y, a->z);
        }
    }
    if (isZero(sum.z)) return 0;

    // Is its x, modulo N, equal to r? Compared without a division: x = r z^2
    sqr(u1, sum.z);
    mul(u2, r, u1);
    if (!cmp(u2, sum.x)) return 1;
    if (addTo(e, r, N) || cmp(e, P) >= 0) return 0;
    mul(u2, e, u1);
    return !cmp(u2, sum.x);
}

int p384_verify(const uint8_t* hash, size_t hashLen, const uint8_t key[97], const uint8_t sig[96]) {
    tables* w = (tables*)malloc(sizeof *w);
    int ok = w && verify(w, hash, hashLen, key, sig);
    free(w);
    return ok;
}
