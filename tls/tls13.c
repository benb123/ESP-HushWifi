#include "tls13.h"
#include <string.h>

enum { WAIT_HELLO, WAIT_EXTENSIONS, WAIT_CERT_OR_REQUEST, WAIT_CERT, WAIT_VERIFY, WAIT_FINISHED, READY, ENDED };
enum { CLIENT_HELLO = 1, SERVER_HELLO = 2, NEW_TICKET = 4, EXTENSIONS = 8, CERTIFICATE = 11,
       CERT_REQUEST = 13, CERT_VERIFY = 15, FINISHED = 20, KEY_UPDATE = 24 };
enum { CHANGE_CIPHER = 20, ALERT = 21, HANDSHAKE = 22, DATA = 23 };
enum { CHACHA = 3, AES128 = 1 };                    // the low byte of the cipher's number, 0x13..
enum { SEND_KEY_UPDATE = 1, SEND_CLOSE = 2 };       // flags

#define APART __attribute__((noinline))             // keeps its variables off the callers' stack

static void wipe(void* p, size_t n) { volatile uint8_t* v = (volatile uint8_t*)p; while (n--) *v++ = 0; }
static uint32_t get16(const uint8_t* p) { return p[0] << 8 | p[1]; }
static uint32_t get24(const uint8_t* p) { return (uint32_t)p[0] << 16 | p[1] << 8 | p[2]; }
static void set16(uint8_t* p, uint32_t v) { p[0] = v >> 8; p[1] = v; }

// ---------------------------------------------------------------- key schedule

static APART void hmac(uint8_t out[32], const uint8_t key[32], const void* a, size_t an, const void* b, size_t bn) {
    br_hmac_key_context k;
    br_hmac_context h;
    br_hmac_key_init(&k, &br_sha256_vtable, key, 32);
    br_hmac_init(&h, &k, 32);
    br_hmac_update(&h, a, an);
    br_hmac_update(&h, b, bn);
    br_hmac_out(&h, out);
    wipe(&k, sizeof k); wipe(&h, sizeof h);
}

// HKDF-Expand-Label; no more than 32 bytes are ever needed, so one round does it
static APART void expand(uint8_t* out, size_t n, const uint8_t secret[32], const char* label, const uint8_t* context, size_t cn) {
    uint8_t info[4 + 18 + 32 + 1], t[32];
    size_t ln = strlen(label), at = 0;
    set16(info, n); info[2] = 6 + ln;
    memcpy(info + 3, "tls13 ", 6); memcpy(info + 9, label, ln);
    at = 9 + ln;
    info[at++] = cn;
    if (cn) memcpy(info + at, context, cn);
    info[at + cn] = 1;
    hmac(t, secret, info, at + cn + 1, 0, 0);
    memcpy(out, t, n);
    wipe(t, sizeof t);
}

static void trafficKeys(const uint8_t secret[32], uint8_t suite, uint8_t key[32], uint8_t iv[12]) {
    expand(key, suite == CHACHA ? 32 : 16, secret, "key", 0, 0);
    expand(iv, 12, secret, "iv", 0, 0);
}
static void newRx(tls13_client* c) { trafficKeys(c->rxSecret, c->suite, c->rxKey, c->rxIv); c->rxSeq = 0; c->encRx = 1; }
static void newTx(tls13_client* c) { trafficKeys(c->txSecret, c->suite, c->txKey, c->txIv); c->txSeq = 0; c->encTx = 1; }

static void hashNow(const tls13_client* c, uint8_t out[32]) { br_sha256_out(&c->hash, out); }

static APART void nothingHash(uint8_t out[32]) {
    br_sha256_context h;
    br_sha256_init(&h);
    br_sha256_out(&h, out);
}

static APART void handshakeSecrets(tls13_client* c, const uint8_t shared[32]) {
    uint8_t zero[32], none[32], s[32], h[32];
    memset(zero, 0, 32);
    nothingHash(none);
    hmac(s, zero, zero, 32, 0, 0);                              // early secret
    expand(s, 32, s, "derived", none, 32);
    hmac(s, s, shared, 32, 0, 0);                               // handshake secret
    hashNow(c, h);
    expand(c->txSecret, 32, s, "c hs traffic", h, 32);
    expand(c->rxSecret, 32, s, "s hs traffic", h, 32);
    expand(s, 32, s, "derived", none, 32);
    hmac(c->secret, s, zero, 32, 0, 0);                         // master secret
    wipe(s, 32);
}

// ---------------------------------------------------------------- records

static APART void seal(const uint8_t key[32], uint8_t suite, const uint8_t iv0[12], uint32_t seq, const uint8_t aad[5],
                       uint8_t* p, size_t n, uint8_t tag[16], int encrypt) {
    uint8_t iv[12];
    memcpy(iv, iv0, 12);
    for (int i = 0; i < 4; i++) iv[11 - i] ^= seq >> (8 * i);
    if (suite == CHACHA) br_poly1305_ctmul32_run(key, iv, p, n, aad, 5, tag, br_chacha20_ct_run, encrypt);
    else {
        br_aes_ct_ctr_keys k;
        br_gcm_context g;
        br_aes_ct_ctr_init(&k, key, 16);
        br_gcm_init(&g, &k.vtable, br_ghash_ctmul32);
        br_gcm_reset(&g, iv, 12);
        br_gcm_aad_inject(&g, aad, 5);
        br_gcm_flip(&g);
        br_gcm_run(&g, encrypt, p, n);
        br_gcm_get_tag(&g, tag);
        wipe(&k, sizeof k); wipe(&g, sizeof g);
    }
}

static int same(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t d = 0;
    while (n--) d |= *a++ ^ *b++;
    return !d;
}

// Only call with nothing pending, or for the few short records of the handshake
static int record(tls13_client* c, uint8_t type, const uint8_t* p, size_t n) {
    uint8_t* r = c->tx + c->txLen;
    size_t body = c->encTx ? n + 1 + 16 : n;
    if (c->txLen + 5 + body > TLS13_TX) return 0;
    r[0] = c->encTx ? DATA : type; r[1] = 3; r[2] = 3;
    set16(r + 3, body);
    memcpy(r + 5, p, n);
    if (c->encTx) {
        r[5 + n] = type;
        seal(c->txKey, c->suite, c->txIv, c->txSeq++, r, r + 5, n + 1, r + 5 + n + 1, 1);
    }
    c->txLen += 5 + body;
    return 1;
}

static void end(tls13_client* c, int error, int alert) {        // alert: what to tell the server, 0 for nothing
    if (c->state == ENDED) return;
    if (alert) {
        uint8_t a[2] = { 2, alert };
        record(c, ALERT, a, 2);                                 // without room, just go
    }
    c->state = ENDED;
    c->error = error;
    wipe(c->secret, 32); wipe(c->rxSecret, 32); wipe(c->txSecret, 32);
    wipe(c->rxKey, 32); wipe(c->txKey, 32);
}
#define BAD_MESSAGE 10
#define BAD_RECORD 20
#define TOO_BIG 22
#define BAD_CERTIFICATE 42
#define ILLEGAL 47
#define DECODE 50
#define DECRYPT 51

// ---------------------------------------------------------------- the handshake

static int isAddress(const char* h) {                           // the server name extension is for names only
    if (strchr(h, ':')) return 1;
    for (; *h; h++) if (*h != '.' && (*h < '0' || *h > '9')) return 0;
    return 1;
}

void tls13_init(tls13_client* c, const tls13_config* cfg, const uint8_t seed[96]) {
    static const uint8_t mid[] = {
        0, 4, 0x13, CHACHA, 0x13, AES128, 1, 0,                 // ciphers; no compression
    };
    static const uint8_t ext[] = {
        0, 10, 0, 4, 0, 2, 0, 29,                               // group x25519
        0, 43, 0, 3, 2, 3, 4,                                   // version 1.3 only
        // signatures: ECDSA P-256 and P-384, RSA-PSS; the last three only for certificates
        0, 13, 0, 18, 0, 16, 4, 3, 5, 3, 8, 4, 8, 5, 8, 6, 4, 1, 5, 1, 6, 1,
        0, 51, 0, 38, 0, 36, 0, 29, 0, 32                       // our half of the key exchange follows
    };
    memset(c, 0, sizeof *c);
    c->cfg = *cfg;
    memcpy(c->random, seed, 32); memcpy(c->session, seed + 32, 32); memcpy(c->secret, seed + 64, 32);
    br_sha256_init(&c->hash);
    size_t hn = isAddress(cfg->host) ? 0 : strlen(cfg->host);
    if (hn > 255) { end(c, TLS13_TOO_BIG, 0); return; }
    uint8_t *m = c->tx + 5, *p = m + 4;
    *p++ = 3; *p++ = 3;
    memcpy(p, c->random, 32); p += 32;
    *p++ = 32; memcpy(p, c->session, 32); p += 32;
    memcpy(p, mid, sizeof mid); p += sizeof mid;
    uint8_t* extLen = p; p += 2;
    if (hn) {
        set16(p, 0); set16(p + 2, hn + 5); set16(p + 4, hn + 3); p[6] = 0; set16(p + 7, hn);
        memcpy(p + 9, cfg->host, hn); p += 9 + hn;
    }
    memcpy(p, ext, sizeof ext); p += sizeof ext;
    br_ec_c25519_m15.mulgen(p, c->secret, 32, BR_EC_curve25519);
    p += 32;
    set16(extLen, p - extLen - 2);
    size_t n = p - m;
    m[0] = CLIENT_HELLO; m[1] = 0; set16(m + 2, n - 4);
    c->tx[0] = HANDSHAKE; c->tx[1] = 3; c->tx[2] = 1; set16(c->tx + 3, n);
    c->txLen = 5 + n;
    br_sha256_update(&c->hash, m, n);
}

static APART void gotHello(tls13_client* c, const uint8_t* m, size_t n) {
    // the SHA-256 of "HelloRetryRequest"
    static const uint8_t retry[32] = {
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C };
    uint8_t shared[32], any = 0;
    if (n < 35 || get16(m) != 0x0303 || n < 35u + m[34] + 3) { end(c, TLS13_PROTOCOL, DECODE); return; }
    size_t sn = m[34], at = 35 + sn;
    uint32_t cipher = get16(m + at);
    uint8_t compression = m[at + 2];
    at += 3;
    const uint8_t* share = 0;
    int version = 0;
    if (at < n) {                                               // a 1.2 server may have no extensions at all
        if (n - at < 2 || get16(m + at) != n - at - 2) { end(c, TLS13_PROTOCOL, DECODE); return; }
        at += 2;
        while (at < n) {
            if (n - at < 4 || n - at - 4 < get16(m + at + 2)) { end(c, TLS13_PROTOCOL, DECODE); return; }
            uint32_t kind = get16(m + at), len = get16(m + at + 2);
            const uint8_t* e = m + at + 4;
            if (kind == 43 && len == 2) version = get16(e);
            if (kind == 51 && len == 36 && get16(e) == 29 && get16(e + 2) == 32) share = e + 4;
            at += 4 + len;
        }
    }
    if (version != 0x0304) { end(c, TLS13_OLD, 70); return; }
    if (sn != 32 || memcmp(m + 35, c->session, 32) || compression || (cipher != 0x1300 + CHACHA && cipher != 0x1300 + AES128)) {
        end(c, TLS13_PROTOCOL, ILLEGAL); return;
    }
    if (!memcmp(m + 2, retry, 32)) { end(c, TLS13_OLD, 40); return; }      // it wants another curve
    if (!share) { end(c, TLS13_PROTOCOL, ILLEGAL); return; }
    c->suite = cipher & 0xFF;
    memcpy(shared, share, 32);
    br_ec_c25519_m15.mul(shared, 32, c->secret, 32, BR_EC_curve25519);
    for (int i = 0; i < 32; i++) any |= shared[i];
    if (!any) { end(c, TLS13_PROTOCOL, ILLEGAL); return; }
    handshakeSecrets(c, shared);
    wipe(shared, 32);
    newRx(c);
    c->state = WAIT_EXTENSIONS;
    (*c->cfg.x509)->start_chain(c->cfg.x509, c->cfg.host);
}

// A certificate list is read as it comes, as it can be longer than a record
static APART void gotCertBytes(tls13_client* c, const uint8_t* p, size_t n) {
    enum { CONTEXT, LIST, CERT_LEN, CERT, EXT_LEN, EXT };
    const br_x509_class** x = c->cfg.x509;
    while (n) {
        size_t need = c->certState == CONTEXT ? 1 : c->certState == EXT_LEN ? 2 : 3;
        if (c->certState != CERT && c->certState != EXT) {
            c->count[c->countLen++] = *p++; n--;
            if (c->certState > LIST) {
                if (!c->listLeft--) goto wrong;
            }
            if (c->countLen < need) continue;
            c->countLen = 0;
        }
        switch (c->certState) {
        case CONTEXT: if (c->count[0]) goto wrong; c->certState = LIST; break;
        case LIST: c->listLeft = get24(c->count); c->certState = CERT_LEN; break;
        case CERT_LEN:
            c->certLeft = get24(c->count);
            if (!c->certLeft || c->certLeft > c->listLeft) goto wrong;
            (*x)->start_cert(x, c->certLeft);
            c->certState = CERT;
            break;
        case CERT: {
            size_t k = n < c->certLeft ? n : c->certLeft;
            (*x)->append(x, p, k);
            p += k; n -= k; c->certLeft -= k; c->listLeft -= k;
            if (!c->certLeft) { (*x)->end_cert(x); c->certState = EXT_LEN; }
            break;
        }
        case EXT_LEN:
            c->extLeft = get16(c->count);
            if (c->extLeft > c->listLeft) goto wrong;
            c->certState = c->extLeft ? EXT : CERT_LEN;
            break;
        case EXT: {
            size_t k = n < c->extLeft ? n : c->extLeft;
            p += k; n -= k; c->extLeft -= k; c->listLeft -= k;
            if (!c->extLeft) c->certState = CERT_LEN;
        }
        }
    }
    return;
wrong:
    end(c, TLS13_PROTOCOL, DECODE);
}

static void certsDone(tls13_client* c) {
    if (c->certState != 2 || c->countLen || c->listLeft) { end(c, TLS13_PROTOCOL, DECODE); return; }
    unsigned why = (*c->cfg.x509)->end_chain(c->cfg.x509);
    if (why) { end(c, TLS13_CERTIFICATE, BAD_CERTIFICATE); c->alert = why; return; }
    c->state = WAIT_VERIFY;
}

static APART void gotVerify(tls13_client* c, const uint8_t* m, size_t n) {
    static const char text[] = "TLS 1.3, server CertificateVerify";     // its closing 0 is part of it
    union { br_sha256_context a; br_sha384_context b; br_sha512_context c; } h;
    const br_hash_class** hc = (const br_hash_class**)&h;
    const br_hash_class* kind;
    uint8_t digest[64], pad[64];
    size_t size;
    if (n < 4 || get16(m + 2) != n - 4) { end(c, TLS13_PROTOCOL, DECODE); return; }
    uint32_t alg = get16(m);
    unsigned usages;
    const br_x509_pkey* pk = (*c->cfg.x509)->get_pkey(c->cfg.x509, &usages);
    int ec = alg == 0x0403 || alg == 0x0503;
    if (alg == 0x0403 || alg == 0x0804) { kind = &br_sha256_vtable; size = 32; }
    else if (alg == 0x0503 || alg == 0x0805) { kind = &br_sha384_vtable; size = 48; }
    else if (alg == 0x0806) { kind = &br_sha512_vtable; size = 64; }
    else { end(c, TLS13_PROTOCOL, ILLEGAL); return; }
    if (!pk || !(usages & BR_KEYTYPE_SIGN) || pk->key_type != (ec ? BR_KEYTYPE_EC : BR_KEYTYPE_RSA)
        || (ec && pk->key.ec.curve != (alg == 0x0403 ? BR_EC_secp256r1 : BR_EC_secp384r1))) {
        end(c, TLS13_SIGNATURE, ILLEGAL); return;
    }
    memset(pad, ' ', 64);
    kind->init(hc);
    kind->update(hc, pad, 64);
    kind->update(hc, text, sizeof text);
    kind->update(hc, c->before, 32);
    kind->out(hc, digest);
    // The key checks are the callers' own: their stack need is the highest of all
    uint32_t good = ec ? c->cfg.ecdsa(&br_ec_all_m15, digest, size, &pk->key.ec, m + 4, n - 4)
                       : c->cfg.pss(m + 4, n - 4, kind, kind, digest, size, &pk->key.rsa);
    if (good != 1) { end(c, TLS13_SIGNATURE, DECRYPT); return; }
    c->state = WAIT_FINISHED;
}

static APART void finishedCode(uint8_t out[32], const uint8_t secret[32], const uint8_t hash[32]) {
    uint8_t k[32];
    expand(k, 32, secret, "finished", 0, 0);
    hmac(out, k, hash, 32, 0, 0);
    wipe(k, 32);
}

static APART void gotFinished(tls13_client* c, const uint8_t* m, size_t n) {
    static const uint8_t change[6] = { CHANGE_CIPHER, 3, 3, 0, 1, 1 };
    static const uint8_t noCert[8] = { CERTIFICATE, 0, 0, 4, 0, 0, 0, 0 };
    uint8_t want[32], h[32], out[36];
    finishedCode(want, c->rxSecret, c->before);
    if (n != 32 || !same(want, m, 32)) { end(c, TLS13_DAMAGED, DECRYPT); return; }
    hashNow(c, h);                                              // of all up to here: for the data keys
    memcpy(c->tx + c->txLen, change, 6); c->txLen += 6;         // means nothing, but some firewalls want it
    newTx(c);
    if (c->askedCert) {
        br_sha256_update(&c->hash, noCert, 8);
        record(c, HANDSHAKE, noCert, 8);
    }
    out[0] = FINISHED; out[1] = 0; set16(out + 2, 32);
    hashNow(c, want);
    finishedCode(out + 4, c->txSecret, want);
    record(c, HANDSHAKE, out, 36);
    expand(c->txSecret, 32, c->secret, "c ap traffic", h, 32);
    expand(c->rxSecret, 32, c->secret, "s ap traffic", h, 32);
    wipe(c->secret, 32);
    newTx(c); newRx(c);
    c->state = READY;
}

static void nextSecret(uint8_t s[32]) { expand(s, 32, s, "traffic upd", 0, 0); }

static void sendFlags(tls13_client* c) {                        // what had to wait for room
    if (c->txLen || c->state == ENDED) return;
    if (c->flags & SEND_KEY_UPDATE) {
        static const uint8_t m[5] = { KEY_UPDATE, 0, 0, 1, 0 };
        record(c, HANDSHAKE, m, 5);
        nextSecret(c->txSecret);
        newTx(c);
        c->flags &= ~SEND_KEY_UPDATE;
    }
    if (c->flags & SEND_CLOSE) {
        static const uint8_t a[2] = { 1, 0 };
        record(c, ALERT, a, 2);
        c->flags &= ~SEND_CLOSE;
        end(c, TLS13_CLOSED, 0);
    }
}

static int allowed(const tls13_client* c, uint8_t type) {
    switch (c->state) {
    case WAIT_HELLO: return type == SERVER_HELLO;
    case WAIT_EXTENSIONS: return type == EXTENSIONS;
    case WAIT_CERT_OR_REQUEST: return type == CERTIFICATE || type == CERT_REQUEST;
    case WAIT_CERT: return type == CERTIFICATE;
    case WAIT_VERIFY: return type == CERT_VERIFY;
    case WAIT_FINISHED: return type == FINISHED;
    case READY: return type == NEW_TICKET || type == KEY_UPDATE;
    }
    return 0;
}

static void gotMessage(tls13_client* c, uint8_t type) {
    const uint8_t* m = c->msg;
    size_t n = c->msgLen;
    switch (type) {
    case SERVER_HELLO: gotHello(c, m, n); break;
    case EXTENSIONS: c->state = WAIT_CERT_OR_REQUEST; break;    // none of them matters to us
    case CERT_REQUEST:
        if (!n || m[0]) { end(c, TLS13_PROTOCOL, DECODE); return; }
        c->askedCert = 1; c->state = WAIT_CERT; break;
    case CERTIFICATE: certsDone(c); break;
    case CERT_VERIFY: gotVerify(c, m, n); break;
    case FINISHED: gotFinished(c, m, n); break;
    case KEY_UPDATE:
        if (n != 1 || m[0] > 1) { end(c, TLS13_PROTOCOL, ILLEGAL); return; }
        nextSecret(c->rxSecret);
        newRx(c);
        if (m[0]) c->flags |= SEND_KEY_UPDATE;
    }
}

// Messages may be spread over records, and share them
static void gotHandshake(tls13_client* c, const uint8_t* p, size_t n) {
    while (n && c->state != ENDED) {
        if (c->headLen < 4) {
            if (!c->headLen) hashNow(c, c->before);
            c->head[c->headLen++] = *p++; n--;
            if (c->headLen < 4) continue;
            c->left = get24(c->head + 1);
            c->msgLen = 0; c->certState = 0; c->countLen = 0;
            if (!allowed(c, c->head[0])) { end(c, TLS13_PROTOCOL, BAD_MESSAGE); return; }
            if (c->state != READY) br_sha256_update(&c->hash, c->head, 4);
        }
        uint8_t type = c->head[0];
        size_t k = n < c->left ? n : c->left;
        if (c->state != READY) br_sha256_update(&c->hash, p, k);
        if (type == CERTIFICATE) gotCertBytes(c, p, k);
        else {
            size_t room = sizeof c->msg - c->msgLen;
            if (k > room && type != NEW_TICKET && type != EXTENSIONS && type != CERT_REQUEST) { end(c, TLS13_TOO_BIG, TOO_BIG); return; }
            if (room > k) room = k;
            memcpy(c->msg + c->msgLen, p, room);
            c->msgLen += room;
        }
        p += k; n -= k; c->left -= k;
        if (c->left || c->state == ENDED) continue;
        c->headLen = 0;
        gotMessage(c, type);
        // The keys change here, so nothing more may come under the old ones
        if (n && (type == SERVER_HELLO || type == FINISHED || type == KEY_UPDATE)) { end(c, TLS13_PROTOCOL, BAD_MESSAGE); return; }
    }
}

static void gotAlert(tls13_client* c, const uint8_t* p, size_t n) {
    if (n != 2) { end(c, TLS13_PROTOCOL, DECODE); return; }
    if (!p[1] && c->state == READY) { end(c, TLS13_CLOSED, 0); return; }
    // Before its first word it says so if it knows no 1.3, or shares no cipher or curve with us
    end(c, c->state == WAIT_HELLO ? TLS13_OLD : TLS13_ALERT, 0);
    c->alert = p[1];
}

static void gotRecord(tls13_client* c) {
    uint8_t *r = c->cfg.rx, *p = r + 5, type = r[0];
    size_t n = c->rxLen - 5;
    c->rxLen = 0;
    if (type == CHANGE_CIPHER && c->state != READY && n == 1 && p[0] == 1) return;
    if (c->encRx) {
        uint8_t tag[16];
        if (type != DATA) { end(c, type == ALERT ? TLS13_DAMAGED : TLS13_PROTOCOL, BAD_MESSAGE); return; }
        if (n < 17 || c->rxSeq == 0xFFFFFFFFu) { end(c, TLS13_DAMAGED, BAD_RECORD); return; }
        n -= 16;
        seal(c->rxKey, c->suite, c->rxIv, c->rxSeq++, r, p, n, tag, 0);
        if (!same(tag, p + n, 16)) { end(c, TLS13_DAMAGED, BAD_RECORD); return; }
        while (n && !p[n - 1]) n--;                             // padding
        if (!n) { end(c, TLS13_PROTOCOL, BAD_MESSAGE); return; }
        type = p[--n];
        if (n > 16384) { end(c, TLS13_TOO_BIG, TOO_BIG); return; }
    }
    if (c->headLen && type != HANDSHAKE) { end(c, TLS13_PROTOCOL, BAD_MESSAGE); return; }
    if (type == HANDSHAKE && n) gotHandshake(c, p, n);
    else if (type == ALERT) gotAlert(c, p, n);
    else if (type == DATA && c->state == READY) { c->dataAt = 5; c->dataEnd = 5 + n; }
    else end(c, TLS13_PROTOCOL, BAD_MESSAGE);
}

// ---------------------------------------------------------------- for the caller

size_t tls13_input(tls13_client* c, const uint8_t* p, size_t n) {
    size_t taken = 0;
    while (taken < n && c->state != ENDED && c->dataAt == c->dataEnd && !c->txLen) {
        size_t want = 5;
        if (c->rxLen >= 5) {
            want += get16(c->cfg.rx + 3);
            if (c->cfg.rx[1] != 3 || c->cfg.rx[0] < CHANGE_CIPHER || c->cfg.rx[0] > DATA) { end(c, TLS13_PROTOCOL, BAD_MESSAGE); break; }
            if (want > c->cfg.rxSize || want > TLS13_RECORD) { end(c, TLS13_TOO_BIG, TOO_BIG); break; }
        }
        size_t k = want - c->rxLen;
        if (k > n - taken) k = n - taken;
        memcpy(c->cfg.rx + c->rxLen, p + taken, k);
        c->rxLen += k; taken += k;
        if (c->rxLen == want && (want > 5 || !get16(c->cfg.rx + 3))) { gotRecord(c); sendFlags(c); }
    }
    return taken;
}

size_t tls13_pending(const tls13_client* c, const uint8_t** p) { *p = c->tx; return c->txLen; }
void tls13_sent(tls13_client* c, size_t n) {
    if (n > c->txLen) n = c->txLen;
    c->txLen -= n;
    memmove(c->tx, c->tx + n, c->txLen);
    sendFlags(c);
}
int tls13_ready(const tls13_client* c) { return c->state == READY; }
int tls13_error(const tls13_client* c) { return c->error; }
size_t tls13_data(const tls13_client* c, const uint8_t** p) { *p = c->cfg.rx + c->dataAt; return c->dataEnd - c->dataAt; }
void tls13_consumed(tls13_client* c, size_t n) { if (n > (size_t)(c->dataEnd - c->dataAt)) n = c->dataEnd - c->dataAt; c->dataAt += n; }
size_t tls13_write(tls13_client* c, const uint8_t* p, size_t n) {
    if (c->state != READY || c->txLen || (c->flags & SEND_CLOSE) || !n) return 0;
    if (n > TLS13_WRITE) n = TLS13_WRITE;
    return record(c, DATA, p, n) ? n : 0;
}
void tls13_close(tls13_client* c) {
    if (c->state == READY) { c->flags |= SEND_CLOSE; sendFlags(c); } else end(c, TLS13_CLOSED, 0);
}
void tls13_wipe(tls13_client* c) { wipe(c, sizeof *c); }
