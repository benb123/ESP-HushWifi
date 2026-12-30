#include "ssh.h"
#include <string.h>

enum {
    MSG_DISCONNECT = 1, MSG_IGNORE = 2, MSG_UNIMPLEMENTED = 3, MSG_DEBUG = 4,
    MSG_SERVICE_REQUEST = 5, MSG_SERVICE_ACCEPT = 6, MSG_EXT_INFO = 7,
    MSG_KEXINIT = 20, MSG_NEWKEYS = 21, MSG_KEX_ECDH_INIT = 30, MSG_KEX_ECDH_REPLY = 31,
    MSG_USERAUTH_REQUEST = 50, MSG_USERAUTH_FAILURE = 51, MSG_USERAUTH_SUCCESS = 52,
    MSG_USERAUTH_BANNER = 53, MSG_USERAUTH_60 = 60,
    MSG_GLOBAL_REQUEST = 80, MSG_REQUEST_FAILURE = 82,
    MSG_CHANNEL_OPEN = 90, MSG_CHANNEL_OPEN_CONFIRM = 91, MSG_CHANNEL_OPEN_FAILURE = 92,
    MSG_CHANNEL_WINDOW_ADJUST = 93, MSG_CHANNEL_DATA = 94, MSG_CHANNEL_EXTENDED_DATA = 95,
    MSG_CHANNEL_EOF = 96, MSG_CHANNEL_CLOSE = 97, MSG_CHANNEL_REQUEST = 98,
    MSG_CHANNEL_SUCCESS = 99, MSG_CHANNEL_FAILURE = 100
};

enum { ST_VERSION, ST_KEX, ST_SERVICE, ST_AUTH, ST_ASKED, ST_OPENING, ST_PTY, ST_SHELL, ST_RUN, ST_CLOSED };
enum { RX_IDLE, RX_WAIT_REPLY, RX_WAIT_NEWKEYS };
enum { DO_SERVICE = 1, DO_KEYAUTH = 2, DO_OPEN = 4, DO_PTY = 8, DO_SHELL = 16, DO_CLOSE = 32, DO_RESIZE = 64 };

#define VERSION "SSH-2.0-HushWiFi_1.8"
#define KEX "curve25519-sha256,curve25519-sha256@libssh.org"
#define HOSTALG "ecdsa-sha2-nistp256"
#define CIPHER "chacha20-poly1305@openssh.com"
#define MAX_PACKET 35000u
#define DEFAULT_WINDOW 2048u

#ifdef SSH_SYSTEM_BEARSSL            // the platform's own BearSSL, whose tables may be in flash
#define ssh_p256_verify br_ecdsa_i15_vrfy_raw
#define ssh_p256_sign br_ecdsa_i15_sign_raw
#endif
// ecdsa256.c
uint32_t ssh_p256_verify(const br_ec_impl* impl, const void* hash, size_t hashLen,
                         const br_ec_public_key* pk, const void* sig, size_t sigLen);
size_t ssh_p256_sign(const br_ec_impl* impl, const br_hash_class* hf, const void* hash,
                     const br_ec_private_key* sk, void* sig);

// Kept out of their callers, so that their variables are off the stack during the curve
// calculations, which need the most of it
#define APART __attribute__((noinline))

static void wipe(void* p, size_t n) {
    volatile uint8_t* v = (volatile uint8_t*)p;
    while (n--) *v++ = 0;
}

static uint32_t get32(const uint8_t* p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
static void set32(uint8_t* p, uint32_t v) {
    p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v;
}

static void fail(ssh_client* s, const char* why) {
    if (s->state != ST_CLOSED) { s->state = ST_CLOSED; s->error = why; }
}

// ---------------------------------------------------------------- reading a packet

typedef struct { const uint8_t* p; size_t n; int bad; } reader;

static const uint8_t* rbytes(reader* r, size_t n) {
    if (r->bad || n > r->n) { r->bad = 1; r->n = 0; return r->p; }
    const uint8_t* p = r->p;
    r->p += n; r->n -= n;
    return p;
}
static uint32_t r32(reader* r) { const uint8_t* p = rbytes(r, 4); return r->bad ? 0 : get32(p); }
static uint8_t r8(reader* r) { const uint8_t* p = rbytes(r, 1); return r->bad ? 0 : *p; }
static reader rstr(reader* r) {
    reader out;
    uint32_t n = r32(r);
    out.p = rbytes(r, n);
    out.n = r->bad ? 0 : n;
    out.bad = r->bad;
    return out;
}
static int is(const reader* r, const char* text) {
    return !r->bad && r->n == strlen(text) && !memcmp(r->p, text, r->n);
}
static int listHas(const reader* list, const char* name, size_t len) {
    const uint8_t *p = list->p, *end = p + list->n;
    while (p < end) {
        const uint8_t* c = (const uint8_t*)memchr(p, ',', end - p);
        if (!c) c = end;
        if ((size_t)(c - p) == len && !memcmp(p, name, len)) return 1;
        p = c + 1;
    }
    return 0;
}
static int has(const reader* list, const char* name) { return listHas(list, name, strlen(name)); }

// ---------------------------------------------------------------- writing a packet

static size_t txFree(const ssh_client* s) { return SSH_TX_SIZE - s->txLen; }

typedef struct { ssh_client* s; uint8_t* start; uint8_t* p; int bad; } writer;

static writer begin(ssh_client* s, uint8_t type) {
    writer w = { s, s->txBuf + s->txLen, 0, 0 };
    if (txFree(s) < 64) { w.bad = 1; w.p = w.start; return w; }
    w.p = w.start + 5;
    *w.p++ = type;
    return w;
}
static void wbytes(writer* w, const void* p, size_t n) {
    // 32: the longest ordinary padding and the tag
    size_t left = w->bad ? 0 : (size_t)(w->s->txBuf + SSH_TX_SIZE - w->p);
    if (left < n + 32) { w->bad = 1; return; }
    memcpy(w->p, p, n);
    w->p += n;
}
static void w8(writer* w, uint8_t v) { wbytes(w, &v, 1); }
static void w32(writer* w, uint32_t v) { uint8_t b[4]; set32(b, v); wbytes(w, b, 4); }
static void wstr(writer* w, const void* p, size_t n) { w32(w, n); wbytes(w, p, n); }
static void wtext(writer* w, const char* t) { wstr(w, t, strlen(t)); }

static void nonce(uint8_t iv[12], uint32_t seq) { memset(iv, 0, 12); set32(iv + 8, seq); }

static void polyStart(poly1305_context* poly, const ssh_keys* k, uint32_t seq) {
    uint8_t iv[12], block[32];
    memset(block, 0, sizeof block);
    nonce(iv, seq);
    br_chacha20_ct_run(k->main, iv, 0, block, sizeof block);
    poly1305_init(poly, block);
    wipe(block, sizeof block);
}

// atLeast: pad the packet to this many bytes, to hide a password's length
static int finish(writer* w, size_t atLeast) {
    ssh_client* s = w->s;
    if (w->bad) { fail(s, "send buffer too small"); return 0; }
    size_t body = w->p - (w->start + 4);            // padding length byte and payload
    size_t aligned = body + (s->encTx ? 0 : 4);     // the cipher keeps the length out of the blocks
    size_t pad = 8 - (aligned & 7);
    if (pad < 4) pad += 8;
    while (body + pad < atLeast && pad + 8 <= 255) pad += 8;
    size_t len = body + pad;
    if ((size_t)(w->start - s->txBuf) + 4 + len + 16 > SSH_TX_SIZE) { fail(s, "send buffer too small"); return 0; }
    memset(w->p, 0, pad);
    set32(w->start, len);
    w->start[4] = pad;
    size_t total = 4 + len;
    if (s->encTx) {
        uint8_t iv[12];
        poly1305_context poly;
        nonce(iv, s->txSeq);
        br_chacha20_ct_run(s->tx.length, iv, 0, w->start, 4);
        br_chacha20_ct_run(s->tx.main, iv, 1, w->start + 4, len);
        polyStart(&poly, &s->tx, s->txSeq);
        poly1305_update(&poly, w->start, total);
        poly1305_finish(&poly, w->start + total);
        total += 16;
    }
    s->txSeq++;
    s->packets++;
    s->txLen += total;
    s->bytes += total;
    return 1;
}

static APART void sha256(uint8_t out[32], const void* p, size_t n) {
    br_sha256_context c;
    br_sha256_init(&c);
    br_sha256_update(&c, p, n);
    br_sha256_out(&c, out);
}

static void hashStr(br_sha256_context* h, const void* p, size_t n) {
    uint8_t b[4];
    set32(b, n);
    br_sha256_update(h, b, 4);
    br_sha256_update(h, p, n);
}

static APART void disconnect(ssh_client* s, uint32_t code, const char* why) {
    if (s->state == ST_CLOSED) return;
    if (s->state != ST_VERSION && txFree(s) >= 128) {
        writer w = begin(s, MSG_DISCONNECT);
        w32(&w, code); wtext(&w, why); w32(&w, 0);
        finish(&w, 0);
    }
    fail(s, why);
}
#define PROTOCOL_ERROR 2
#define KEX_FAILED 3
#define MAC_ERROR 5
#define HOST_KEY_BAD 9

// ---------------------------------------------------------------- key exchange

static APART void sendKexInit(ssh_client* s) {
    uint8_t cookie[16];
    writer w = begin(s, MSG_KEXINIT);
    br_hmac_drbg_generate(&s->rng, cookie, sizeof cookie);
    wbytes(&w, cookie, sizeof cookie);
    wtext(&w, s->first ? KEX ",kex-strict-c-v00@openssh.com" : KEX);
    wtext(&w, HOSTALG);
    wtext(&w, CIPHER); wtext(&w, CIPHER);
    wtext(&w, "hmac-sha2-256"); wtext(&w, "hmac-sha2-256");   // never used: the cipher has its own
    wtext(&w, "none"); wtext(&w, "none");
    wtext(&w, ""); wtext(&w, "");
    w8(&w, 0);
    w32(&w, 0);
    s->hash = s->versions;
    if (!w.bad) hashStr(&s->hash, w.start + 5, w.p - (w.start + 5));
    finish(&w, 0);
    s->kexTx = 1;
}

static APART void gotKexInit(ssh_client* s, const uint8_t* p, size_t n) {
    if (s->kexRx != RX_IDLE) { disconnect(s, PROTOCOL_ERROR, "unexpected key exchange"); return; }
    if (!s->kexTx) sendKexInit(s);
    hashStr(&s->hash, p, n);

    reader r = { p + 17, n - 17, n < 17 };
    reader list[10];
    for (int i = 0; i < 10; i++) list[i] = rstr(&r);
    uint8_t follows = r8(&r);
    r32(&r);
    if (r.bad) { disconnect(s, PROTOCOL_ERROR, "bad key exchange packet"); return; }
    const char* none = 0;
    if (!has(&list[0], "curve25519-sha256") && !has(&list[0], "curve25519-sha256@libssh.org"))
        none = "the server has no curve25519 key exchange";
    else if (!has(&list[1], HOSTALG)) none = "the server has no ECDSA P-256 host key";
    else if (!has(&list[2], CIPHER) || !has(&list[3], CIPHER)) none = "the server has no ChaCha20-Poly1305";
    else if (!has(&list[6], "none") || !has(&list[7], "none")) none = "the server insists on compression";
    // A wrong guess would have to be thrown away; no server that matters guesses.
    else if (follows) none = "the server guessed the key exchange";
    if (none) { disconnect(s, KEX_FAILED, none); return; }
    if (s->first) {
        s->strict = has(&list[0], "kex-strict-s-v00@openssh.com");
        if (!s->strict && !s->cfg.allowOldServer) {
            disconnect(s, KEX_FAILED, "the server is too old (no strict key exchange)");
            return;
        }
        if (s->strict && s->rxSeq != 1) { disconnect(s, PROTOCOL_ERROR, "packets before the key exchange"); return; }
    }

    br_hmac_drbg_generate(&s->rng, s->secret, 32);
    br_ec_c25519_m15.mulgen(s->pub, s->secret, 32, BR_EC_curve25519);
    writer w = begin(s, MSG_KEX_ECDH_INIT);
    wstr(&w, s->pub, 32);
    finish(&w, 0);
    s->kexRx = RX_WAIT_REPLY;
}

static void hashMpint(br_sha256_context* h, const uint8_t* p, size_t n) {
    static const uint8_t zero = 0;
    uint8_t b[4];
    while (n && !*p) { p++; n--; }
    int extra = n && (*p & 0x80);
    set32(b, n + extra);
    br_sha256_update(h, b, 4);
    if (extra) br_sha256_update(h, &zero, 1);
    br_sha256_update(h, p, n);
}

static APART void derive(ssh_client* s, ssh_keys* out, char letter, const uint8_t* k, const uint8_t h[32]) {
    br_sha256_context base, c;
    br_sha256_init(&base);
    hashMpint(&base, k, 32);
    br_sha256_update(&base, h, 32);
    c = base;
    br_sha256_update(&c, &letter, 1);
    br_sha256_update(&c, s->sid, 32);
    br_sha256_out(&c, out->main);
    c = base;
    br_sha256_update(&c, out->main, 32);
    br_sha256_out(&c, out->length);
    wipe(&base, sizeof base);
    wipe(&c, sizeof c);
}

// One number of a signature: an mpint into 32 bytes
static APART int sigPart(reader* r, uint8_t out[32]) {
    reader m = rstr(r);
    if (m.bad || !m.n || (m.p[0] & 0x80)) return 0;
    while (m.n && !*m.p) { m.p++; m.n--; }
    if (m.n > 32) return 0;
    memset(out, 0, 32);
    memcpy(out + 32 - m.n, m.p, m.n);
    return 1;
}

static APART void sendNewKeys(ssh_client* s) {
    writer w = begin(s, MSG_NEWKEYS);
    if (!finish(&w, 0)) return;
    s->tx = s->newTx;
    wipe(&s->newTx, sizeof s->newTx);
    s->encTx = 1;
    if (s->strict) s->txSeq = 0;
    s->kexTx = 0;
    s->hostWait = 0;
    if (s->first) { s->first = 0; s->state = ST_SERVICE; s->todo |= DO_SERVICE; }
}

static APART void gotKexReply(ssh_client* s, reader r) {
    uint8_t shared[32], h[32], digest[32], sig[64];
    if (s->kexRx != RX_WAIT_REPLY) { disconnect(s, PROTOCOL_ERROR, "unexpected key exchange reply"); return; }
    reader ks = rstr(&r), qs = rstr(&r), sg = rstr(&r);
    reader k = ks;
    reader alg = rstr(&k), curve = rstr(&k), point = rstr(&k);
    reader salg = rstr(&sg), blob = rstr(&sg);
    if (r.bad || k.bad || k.n || sg.bad || sg.n || qs.n != 32 || !is(&alg, HOSTALG) || !is(&curve, "nistp256")
        || point.n != 65 || point.p[0] != 4 || !is(&salg, HOSTALG)
        || !sigPart(&blob, sig) || !sigPart(&blob, sig + 32) || blob.n) {
        disconnect(s, KEX_FAILED, "bad key exchange reply");
        return;
    }

    memcpy(shared, qs.p, 32);
    br_ec_c25519_m15.mul(shared, 32, s->secret, 32, BR_EC_curve25519);
    wipe(s->secret, 32);
    uint8_t any = 0;
    for (int i = 0; i < 32; i++) any |= shared[i];
    if (!any) { disconnect(s, KEX_FAILED, "bad key exchange value"); return; }

    hashStr(&s->hash, ks.p, ks.n);
    hashStr(&s->hash, s->pub, 32);
    hashStr(&s->hash, qs.p, 32);
    hashMpint(&s->hash, shared, 32);
    br_sha256_out(&s->hash, h);

    sha256(digest, h, 32);
    br_ec_public_key pk = { BR_EC_secp256r1, (unsigned char*)point.p, 65 };
    if (!ssh_p256_verify(&br_ec_p256_m15, digest, 32, &pk, sig, 64)) {
        wipe(shared, 32);
        disconnect(s, KEX_FAILED, "the server's signature is wrong");
        return;
    }

    sha256(digest, ks.p, ks.n);
    if (s->first) {
        memcpy(s->sid, h, 32);
        memcpy(s->hostHash, digest, 32);
    } else if (memcmp(s->hostHash, digest, 32)) {
        wipe(shared, 32);
        disconnect(s, HOST_KEY_BAD, "the server's key changed during the session");
        return;
    }
    derive(s, &s->newTx, 'C', shared, h);
    derive(s, &s->newRx, 'D', shared, h);
    wipe(shared, 32);
    s->kexRx = RX_WAIT_NEWKEYS;

    if (s->first) {
        int answer = s->cfg.hostkey ? s->cfg.hostkey(s->cfg.ctx, point.p, digest) : SSH_HOSTKEY_REFUSE;
        s->hostWait = 1;
        if (answer != SSH_HOSTKEY_WAIT) ssh_hostkey_answer(s, answer == SSH_HOSTKEY_ACCEPT);
    } else {
        sendNewKeys(s);
    }
}

void ssh_hostkey_answer(ssh_client* s, int accept) {
    if (!s->hostWait || s->state == ST_CLOSED) return;
    if (accept) sendNewKeys(s);
    else { s->hostWait = 0; disconnect(s, HOST_KEY_BAD, "host key refused"); }
}

static void gotNewKeys(ssh_client* s) {
    if (s->kexRx != RX_WAIT_NEWKEYS || s->kexTx) { disconnect(s, PROTOCOL_ERROR, "unexpected new keys"); return; }
    s->rx = s->newRx;
    wipe(&s->newRx, sizeof s->newRx);
    s->encRx = 1;
    if (s->strict) s->rxSeq = 0;
    s->kexRx = RX_IDLE;
    s->bytes = s->packets = 0;
}

// ---------------------------------------------------------------- login

static int publicPoint(const uint8_t key[32], uint8_t point[65]) {
    // 0 or a value past the group order is no key
    br_ec_private_key sk = { BR_EC_secp256r1, (unsigned char*)key, 32 };
    return br_ec_compute_pub(&br_ec_p256_m15, 0, point, &sk) == 65;
}

int ssh_public_blob(const uint8_t key[32], uint8_t b[SSH_KEY_BLOB]) {
    set32(b, 19); memcpy(b + 4, HOSTALG, 19);
    set32(b + 23, 8); memcpy(b + 27, "nistp256", 8);
    set32(b + 35, 65);
    return publicPoint(key, b + 39);
}

int ssh_check_signature(const uint8_t point[65], const uint8_t digest[32], const uint8_t sig[64]) {
    br_ec_public_key pk = { BR_EC_secp256r1, (unsigned char*)point, 65 };
    return ssh_p256_verify(&br_ec_p256_m15, digest, 32, &pk, sig, 64) == 1;
}

int ssh_make_key(const void* seed, size_t seedLen, uint8_t key[32]) {
    br_hmac_drbg_context rng;
    if (seedLen < 32) return 0;
    br_hmac_drbg_init(&rng, &br_sha256_vtable, seed, seedLen);
    // Not br_ec_keygen(): in the Arduino core it reads the curve's order from flash by bytes, which the ESP8266 can't
    static const uint8_t order[32] = {
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51 };
    uint8_t any;
    do {                                                    // a number from 1 to order - 1, each as likely
        br_hmac_drbg_generate(&rng, key, 32);
        any = 0;
        for (int i = 0; i < 32; i++) any |= key[i];
    } while (!any || memcmp(key, order, 32) >= 0);
    wipe(&rng, sizeof rng);
    return 1;
}

static void wmpint(writer* w, const uint8_t* p, size_t n) {
    while (n && !*p) { p++; n--; }
    int extra = n && (*p & 0x80);
    w32(w, n + extra);
    if (extra) w8(w, 0);
    wbytes(w, p, n);
}
static size_t mpintLen(const uint8_t* p, size_t n) {
    while (n && !*p) { p++; n--; }
    return 4 + n + (n && (*p & 0x80));
}

static writer beginAuth(ssh_client* s, const char* method) {
    writer w = begin(s, MSG_USERAUTH_REQUEST);
    wtext(&w, s->cfg.user);
    wtext(&w, "ssh-connection");
    wtext(&w, method);
    return w;
}

static APART void sendKeyAuth(ssh_client* s) {
    uint8_t blob[SSH_KEY_BLOB], digest[32], sig[64];
    if (!ssh_public_blob(s->cfg.key, blob)) { disconnect(s, 14, "bad client key"); return; }
    writer w = beginAuth(s, "publickey");
    w8(&w, 1);
    wtext(&w, HOSTALG);
    wstr(&w, blob, sizeof blob);
    if (w.bad) { fail(s, "send buffer too small"); return; }
    br_sha256_context c;
    br_sha256_init(&c);
    hashStr(&c, s->sid, 32);
    br_sha256_update(&c, w.start + 5, w.p - (w.start + 5));
    br_sha256_out(&c, digest);
    br_ec_private_key sk = { BR_EC_secp256r1, (unsigned char*)s->cfg.key, 32 };
    if (ssh_p256_sign(&br_ec_p256_m15, &br_sha256_vtable, digest, &sk, sig) != 64) {
        disconnect(s, 14, "bad client key");
        return;
    }
    size_t inner = mpintLen(sig, 32) + mpintLen(sig + 32, 32);
    w32(&w, 4 + 19 + 4 + inner);
    wtext(&w, HOSTALG);
    w32(&w, inner);
    wmpint(&w, sig, 32);
    wmpint(&w, sig + 32, 32);
    finish(&w, 0);
}

int ssh_password(ssh_client* s, const char* pw) {
    if (s->state != ST_ASKED || s->kexTx || txFree(s) < SSH_TX_RESERVE || strlen(pw) > 128) return 0;
    writer w = beginAuth(s, "password");
    w8(&w, 0);
    wtext(&w, pw);
    s->state = ST_AUTH;
    return finish(&w, 256);
}

static void authFailed(ssh_client* s, reader r) {
    reader methods = rstr(&r);
    if (s->state != ST_AUTH) { disconnect(s, PROTOCOL_ERROR, "unexpected login answer"); return; }
    if (r.bad || !has(&methods, "password") || !s->cfg.password) { disconnect(s, 14, "login refused"); return; }
    if (s->authTries >= 3) { disconnect(s, 14, "wrong password"); return; }
    s->state = ST_ASKED;
    s->cfg.password(s->cfg.ctx, s->authTries++);
}

// ---------------------------------------------------------------- everything after the key exchange

static APART void showText(ssh_client* s, const uint8_t* p, size_t n) {
    char out[64];
    size_t k = 0;
    if (!s->cfg.text) return;
    while (n--) {
        uint8_t c = *p++;
        // A server that has not logged us in yet must not control the terminal
        if (c == '\n' || c == '\t' || (c >= 32 && c < 127) || c >= 0xA0) out[k++] = c;
        if (k == sizeof out || (!n && k)) { s->cfg.text(s->cfg.ctx, out, k); k = 0; }
    }
}

static void gotData(ssh_client* s, reader* r) {
    reader d = rstr(r);
    if (r->bad || d.n > s->localWindow || s->state < ST_PTY) { disconnect(s, PROTOCOL_ERROR, "bad channel data"); return; }
    s->localWindow -= d.n;
    if (d.n) s->cfg.data(s->cfg.ctx, d.p, d.n);
}

static void count(ssh_client* s, uint8_t* n) {
    if (*n == 255) disconnect(s, PROTOCOL_ERROR, "too many requests"); else ++*n;
}

static void gotChannelRequest(ssh_client* s, reader* r) {
    reader name = rstr(r);
    uint8_t reply = r8(r);
    if (r->bad) { disconnect(s, PROTOCOL_ERROR, "bad channel request"); return; }
    if (is(&name, "exit-status")) { uint32_t v = r32(r); if (!r->bad) s->exitStatus = v & 0x7FFFFFFF; }
    if (reply) count(s, &s->channelFails);
}

static APART void gotPacket(ssh_client* s, const uint8_t* p, size_t n, int cut) {
    uint8_t type = p[0];
    reader r = { p + 1, n - 1, 0 };

    // Of a packet too long to keep, only the start is here
    if (cut && type != MSG_IGNORE && type != MSG_DEBUG && type != MSG_GLOBAL_REQUEST && type != MSG_EXT_INFO
        && type != MSG_USERAUTH_BANNER) {
        disconnect(s, PROTOCOL_ERROR, "packet too long");
        return;
    }
    if (type == MSG_DISCONNECT) {
        r32(&r);
        reader why = rstr(&r);
        if (!why.bad && why.n) { showText(s, why.p, why.n); showText(s, (const uint8_t*)"\n", 1); }
        fail(s, "the server hung up");
        return;
    }
    // Before the first keys nothing else may be sent: anything more would be an attacker's
    int kex = type == MSG_KEXINIT || type == MSG_NEWKEYS || type == MSG_KEX_ECDH_REPLY;
    if (!kex && (!s->encRx || s->kexRx != RX_IDLE)
        && !(s->encRx && type >= MSG_IGNORE && type <= MSG_DEBUG)) {
        disconnect(s, PROTOCOL_ERROR, "unexpected packet in the key exchange");
        return;
    }
    // Every channel message starts with our channel number, which is 0
    if (type >= MSG_CHANNEL_OPEN_CONFIRM && type <= MSG_CHANNEL_FAILURE) {
        uint32_t id = r32(&r);
        if (r.bad || id || s->state < ST_OPENING) { disconnect(s, PROTOCOL_ERROR, "unknown channel"); return; }
    }

    switch (type) {
    case MSG_IGNORE: case MSG_DEBUG: case MSG_UNIMPLEMENTED: case MSG_EXT_INFO: break;
    case MSG_KEXINIT: gotKexInit(s, p, n); break;
    case MSG_KEX_ECDH_REPLY: gotKexReply(s, r); break;
    case MSG_NEWKEYS: gotNewKeys(s); break;

    case MSG_SERVICE_ACCEPT:
        if (s->state != ST_SERVICE) { disconnect(s, PROTOCOL_ERROR, "unexpected service"); break; }
        s->state = ST_AUTH;
        if (s->cfg.key) s->todo |= DO_KEYAUTH;
        else if (s->cfg.password) { s->state = ST_ASKED; s->cfg.password(s->cfg.ctx, s->authTries++); }
        else disconnect(s, 14, "no way to log in");
        break;
    case MSG_USERAUTH_BANNER: {
        reader text;
        uint32_t len = r32(&r);
        text.p = r.p; text.n = len < r.n ? len : r.n;
        if (s->state < ST_OPENING) showText(s, text.p, text.n);
        break;
    }
    case MSG_USERAUTH_FAILURE: authFailed(s, r); break;
    case MSG_USERAUTH_60:
        if (s->state != ST_AUTH) disconnect(s, PROTOCOL_ERROR, "unexpected login answer");
        else disconnect(s, 14, "the server wants a new password");
        break;
    case MSG_USERAUTH_SUCCESS:
        if (s->state != ST_AUTH) { disconnect(s, PROTOCOL_ERROR, "unexpected login answer"); break; }
        s->state = ST_OPENING;
        s->todo |= DO_OPEN;
        break;

    case MSG_GLOBAL_REQUEST: {
        rstr(&r);
        uint8_t reply = r8(&r);
        if (r.bad) disconnect(s, PROTOCOL_ERROR, "bad request");
        else if (reply) count(s, &s->globalFails);
        break;
    }
    case MSG_CHANNEL_OPEN: {            // the server opens nothing here: no forwarding was asked for
        rstr(&r);
        uint32_t id = r32(&r);
        if (r.bad || s->kexTx) { disconnect(s, PROTOCOL_ERROR, "unexpected channel"); break; }
        writer w = begin(s, MSG_CHANNEL_OPEN_FAILURE);
        w32(&w, id); w32(&w, 1); wtext(&w, "no"); w32(&w, 0);
        finish(&w, 0);
        break;
    }
    case MSG_CHANNEL_OPEN_CONFIRM:
        s->remoteId = r32(&r); s->remoteWindow = r32(&r); s->remoteMax = r32(&r);
        if (r.bad || s->state != ST_OPENING) { disconnect(s, PROTOCOL_ERROR, "unexpected channel answer"); break; }
        s->state = s->cfg.noPty ? ST_SHELL : ST_PTY;
        s->todo |= s->cfg.noPty ? DO_SHELL : DO_PTY;
        break;
    case MSG_CHANNEL_OPEN_FAILURE: disconnect(s, 11, "the server gives no session"); break;
    case MSG_CHANNEL_WINDOW_ADJUST: {
        uint32_t more = r32(&r);
        if (r.bad || s->remoteWindow + more < more) { disconnect(s, PROTOCOL_ERROR, "bad window"); break; }
        s->remoteWindow += more;
        break;
    }
    case MSG_CHANNEL_DATA: gotData(s, &r); break;
    case MSG_CHANNEL_EXTENDED_DATA: r32(&r); gotData(s, &r); break;
    case MSG_CHANNEL_EOF: break;
    case MSG_CHANNEL_CLOSE: s->todo |= DO_CLOSE; break;
    case MSG_CHANNEL_REQUEST: gotChannelRequest(s, &r); break;
    case MSG_CHANNEL_SUCCESS: case MSG_CHANNEL_FAILURE:
        if (s->state == ST_PTY) {
            if (type == MSG_CHANNEL_FAILURE) showText(s, (const uint8_t*)"The server gave no terminal\n", 28);
            s->state = ST_SHELL;
            s->todo |= DO_SHELL;
        } else if (s->state == ST_SHELL) {
            if (type == MSG_CHANNEL_FAILURE) { disconnect(s, 11, "the server started no shell"); break; }
            s->state = ST_RUN;
            if (s->cfg.open) s->cfg.open(s->cfg.ctx);
        }
        break;
    default: {
        writer w = begin(s, MSG_UNIMPLEMENTED);
        w32(&w, s->rxSeq - 1);
        finish(&w, 0);
    }
    }
}

static writer beginRequest(ssh_client* s, const char* name, int reply) {
    writer w = begin(s, MSG_CHANNEL_REQUEST);
    w32(&w, s->remoteId);
    wtext(&w, name);
    w8(&w, reply);
    return w;
}

static int take(ssh_client* s, uint8_t what) {
    if (!(s->todo & what)) return 0;
    s->todo &= ~what;
    return 1;
}

// Sends whatever is due. Nothing but the key exchange may go out while one is running, so
// answers wait here instead of being sent where they arise.
static void pump(ssh_client* s) {
    while (s->state != ST_CLOSED && s->state > ST_KEX && !s->kexTx && txFree(s) >= SSH_TX_RESERVE) {
        uint32_t window = s->cfg.window;
        if (s->kexRx == RX_IDLE && (s->bytes >= s->cfg.rekeyBytes || s->packets >= 0x40000000u)) {
            sendKexInit(s);
        } else if (s->globalFails) {
            s->globalFails--;
            writer w = begin(s, MSG_REQUEST_FAILURE);
            finish(&w, 0);
        } else if (s->channelFails) {
            s->channelFails--;
            writer w = begin(s, MSG_CHANNEL_FAILURE);
            w32(&w, s->remoteId);
            finish(&w, 0);
        } else if (take(s, DO_SERVICE)) {
            writer w = begin(s, MSG_SERVICE_REQUEST);
            wtext(&w, "ssh-userauth");
            finish(&w, 0);
        } else if (take(s, DO_KEYAUTH)) {
            sendKeyAuth(s);
        } else if (take(s, DO_OPEN)) {
            writer w = begin(s, MSG_CHANNEL_OPEN);
            wtext(&w, "session");
            w32(&w, 0); w32(&w, window); w32(&w, SSH_MAX_DATA);
            s->localWindow = window;
            finish(&w, 0);
        } else if (take(s, DO_PTY)) {
            writer w = beginRequest(s, "pty-req", 1);
            wtext(&w, s->cfg.term ? s->cfg.term : "vt100");
            w32(&w, s->cfg.cols); w32(&w, s->cfg.rows); w32(&w, 0); w32(&w, 0);
            if (s->cfg.baud) {
                w32(&w, 11);
                w8(&w, 128); w32(&w, s->cfg.baud);
                w8(&w, 129); w32(&w, s->cfg.baud);
            } else {
                w32(&w, 1);
            }
            w8(&w, 0);
            finish(&w, 0);
        } else if (take(s, DO_SHELL)) {
            writer w = beginRequest(s, s->cfg.command ? "exec" : "shell", 1);
            if (s->cfg.command) wtext(&w, s->cfg.command);
            finish(&w, 0);
        } else if (take(s, DO_RESIZE)) {
            writer w = beginRequest(s, "window-change", 0);
            w32(&w, s->cfg.cols); w32(&w, s->cfg.rows); w32(&w, 0); w32(&w, 0);
            finish(&w, 0);
        } else if (take(s, DO_CLOSE)) {
            writer w = begin(s, MSG_CHANNEL_CLOSE);
            w32(&w, s->remoteId);
            finish(&w, 0);
            disconnect(s, 11, "done");
            s->error = 0;
        } else if (s->credit >= window / 2 && s->state >= ST_PTY) {
            writer w = begin(s, MSG_CHANNEL_WINDOW_ADJUST);
            w32(&w, s->remoteId); w32(&w, s->credit);
            s->localWindow += s->credit;
            s->credit = 0;
            finish(&w, 0);
        } else {
            break;
        }
    }
}

// ---------------------------------------------------------------- receiving

static void gotVersionLine(ssh_client* s) {
    size_t n = s->have;
    if (n && s->rxBuf[n - 1] == '\r') n--;
    s->have = 0;
    if (n < 4 || memcmp(s->rxBuf, "SSH-", 4)) {       // servers may say something first
        if (++s->lines > 50) fail(s, "this is not an SSH server");
        return;
    }
    if (!(n >= 8 && !memcmp(s->rxBuf, "SSH-2.0-", 8)) && !(n >= 9 && !memcmp(s->rxBuf, "SSH-1.99-", 9))) {
        fail(s, "the server has no SSH version 2");
        return;
    }
    br_sha256_init(&s->versions);
    hashStr(&s->versions, VERSION, strlen(VERSION));
    hashStr(&s->versions, s->rxBuf, n);
    s->state = ST_KEX;
    sendKexInit(s);
}

static APART int startPacket(ssh_client* s) {               // the 4 length bytes are there
    uint8_t b[4], iv[12];
    memcpy(b, s->rxBuf, 4);
    if (s->encRx) {
        nonce(iv, s->rxSeq);
        br_chacha20_ct_run(s->rx.length, iv, 0, b, 4);
    }
    s->plen = get32(b);
    if (s->plen < 8 || s->plen > MAX_PACKET || ((s->plen + (s->encRx ? 0 : 4)) & 7)
        || (!s->encRx && 4 + s->plen > SSH_RX_SIZE)) {
        disconnect(s, PROTOCOL_ERROR, s->encRx ? "bad packet length" : "the server's packet is too long");
        return 0;
    }
    if (s->encRx) {
        polyStart(&s->poly, &s->rx, s->rxSeq);
        poly1305_update(&s->poly, s->rxBuf, 4);
    }
    s->need = 4 + s->plen + (s->encRx ? 16 : 0);
    return 1;
}

static APART void endPacket(ssh_client* s) {
    size_t end = 4 + s->plen, kept = end < SSH_RX_SIZE ? end : SSH_RX_SIZE;
    if (s->encRx) {
        uint8_t tag[16], iv[12];
        poly1305_finish(&s->poly, tag);
        if (!poly1305_verify(tag, s->rxTag)) { disconnect(s, MAC_ERROR, "a packet was damaged or changed"); return; }
        nonce(iv, s->rxSeq);
        br_chacha20_ct_run(s->rx.main, iv, 1, s->rxBuf + 4, kept - 4);
    }
    s->rxSeq++;
    s->packets++;
    s->bytes += s->need;
    size_t pad = s->rxBuf[4];
    if (pad < 4 || pad + 2 > s->plen) { disconnect(s, PROTOCOL_ERROR, "bad packet padding"); return; }
    size_t payload = s->plen - 1 - pad;
    int cut = 5 + payload > kept;
    gotPacket(s, s->rxBuf + 5, cut ? kept - 5 : payload, cut);
}

size_t ssh_input(ssh_client* s, const uint8_t* p, size_t n) {
    size_t used = 0;
    pump(s);
    while (used < n && s->state != ST_CLOSED) {
        if (s->state == ST_VERSION) {
            uint8_t c = p[used++];
            if (c == '\n') gotVersionLine(s);
            else if (s->have >= 255) fail(s, "this is not an SSH server");
            else s->rxBuf[s->have++] = c;
            continue;
        }
        // Start a packet only when there is room for its answer
        if (!s->have && (s->hostWait || txFree(s) < SSH_TX_RESERVE)) break;
        if (s->have < 4) {
            s->rxBuf[s->have++] = p[used++];
            if (s->have == 4 && !startPacket(s)) break;
            continue;
        }
        size_t body = 4 + s->plen;
        size_t k = n - used;
        if (s->have < body) {
            if (k > body - s->have) k = body - s->have;
            if (s->encRx) poly1305_update(&s->poly, p + used, k);
            if (s->have < SSH_RX_SIZE) {
                size_t room = SSH_RX_SIZE - s->have;
                memcpy(s->rxBuf + s->have, p + used, k < room ? k : room);
            }
        } else {
            if (k > s->need - s->have) k = s->need - s->have;
            memcpy(s->rxTag + (s->have - body), p + used, k);
        }
        s->have += k;
        used += k;
        if (s->have == s->need) {
            s->have = 0;
            endPacket(s);
            pump(s);
        }
    }
    return used;
}

// ---------------------------------------------------------------- the caller's side

void ssh_init(ssh_client* s, const ssh_config* cfg, const void* seed, size_t seedLen) {
    memset(s, 0, sizeof *s);
    s->cfg = *cfg;
    if (!s->cfg.window) s->cfg.window = DEFAULT_WINDOW;
    if (!s->cfg.rekeyBytes) s->cfg.rekeyBytes = 0x40000000u;
    if (!s->cfg.cols) s->cfg.cols = 80;
    if (!s->cfg.rows) s->cfg.rows = 24;
    s->first = 1;
    s->exitStatus = -1;
    if (seedLen < 32) { fail(s, "not enough randomness"); return; }
    if (!cfg->user || !*cfg->user || strlen(cfg->user) > SSH_MAX_USER) { fail(s, "bad user name"); return; }
    br_hmac_drbg_init(&s->rng, &br_sha256_vtable, seed, seedLen);
    memcpy(s->txBuf, VERSION "\r\n", strlen(VERSION) + 2);
    s->txLen = strlen(VERSION) + 2;
}

void ssh_wipe(ssh_client* s) { wipe(s, sizeof *s); s->state = ST_CLOSED; }

size_t ssh_pending(ssh_client* s, const uint8_t** p) {
    pump(s);
    *p = s->txBuf;
    return s->txLen;
}

void ssh_sent(ssh_client* s, size_t n) {
    if (n > s->txLen) n = s->txLen;
    s->txLen -= n;
    memmove(s->txBuf, s->txBuf + n, s->txLen);
}

size_t ssh_write(ssh_client* s, const void* p, size_t n) {
    pump(s);
    size_t room = txFree(s);
    if (s->state != ST_RUN || s->kexTx || room < SSH_TX_RESERVE + 64) return 0;
    room -= SSH_TX_RESERVE + 48;
    if (n > room) n = room;
    if (n > SSH_MAX_WRITE) n = SSH_MAX_WRITE;
    if (n > s->remoteWindow) n = s->remoteWindow;
    if (n > s->remoteMax) n = s->remoteMax;
    if (!n) return 0;
    writer w = begin(s, MSG_CHANNEL_DATA);
    w32(&w, s->remoteId);
    wstr(&w, p, n);
    if (!finish(&w, 0)) return 0;
    s->remoteWindow -= n;
    return n;
}

void ssh_consumed(ssh_client* s, size_t n) { s->credit += n; pump(s); }

void ssh_resize(ssh_client* s, uint16_t cols, uint16_t rows) {
    s->cfg.cols = cols; s->cfg.rows = rows;
    if (s->state == ST_RUN && !s->cfg.noPty) { s->todo |= DO_RESIZE; pump(s); }
}

void ssh_close(ssh_client* s) {
    if (s->state == ST_CLOSED) return;
    disconnect(s, 11, "closed");
    s->error = 0;
}

int ssh_closed(const ssh_client* s) { return s->state == ST_CLOSED; }
