// tls13: the small TLS 1.3 client on a computer, to test it. Copies stdin to the server and what
// the server sends to stdout.   tls13 [-name N] -ca authorities.pem [-time T] [-chunk N] [-rx N] host port
// Ends with 0 if the server closed properly, otherwise 10 + the error of tls13.h, or 1.
#include "tls13.h"
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static tls13_client c;
static br_x509_minimal_context x;
static uint8_t rx[TLS13_RECORD];
static br_x509_trust_anchor ta[400];
static size_t tas;
struct name { uint8_t b[1000]; size_t n; };

static void die(const char* w) { fprintf(stderr, "tls13: %s\n", w); exit(1); }

static void addName(void* h, const void* p, size_t n) {
    struct name* m = (struct name*)h;
    if (m->n + n > sizeof m->b) die("name too long");
    memcpy(m->b + m->n, p, n); m->n += n;
}
static void* copy(const void* p, size_t n) { void* q = malloc(n); memcpy(q, p, n); return q; }
static void addCa(const uint8_t* b, size_t n) {
    static br_x509_decoder_context d;
    struct name m = { 0 };
    br_x509_decoder_init(&d, addName, &m);
    br_x509_decoder_push(&d, b, n);
    br_x509_pkey* k = br_x509_decoder_get_pkey(&d);
    if (!k || tas == 400) die("bad certificate");
    br_x509_trust_anchor* t = &ta[tas++];
    t->dn.data = copy(m.b, m.n); t->dn.len = m.n; t->flags = BR_X509_TA_CA; t->pkey = *k;
    if (k->key_type == BR_KEYTYPE_EC) t->pkey.key.ec.q = copy(k->key.ec.q, k->key.ec.qlen);
    else { t->pkey.key.rsa.n = copy(k->key.rsa.n, k->key.rsa.nlen); t->pkey.key.rsa.e = copy(k->key.rsa.e, k->key.rsa.elen); }
}
static void readCa(const char* path) {
    static uint8_t b[5000];
    char line[200];
    size_t n = 0;
    int in = 0, bits = 0;
    uint32_t v = 0;
    FILE* f = fopen(path, "r");
    if (!f) die("cannot read the authorities");
    while (fgets(line, sizeof line, f)) {
        if (!strncmp(line, "-----BEGIN CERT", 15)) { in = 1; n = 0; bits = 0; continue; }
        if (!strncmp(line, "-----END CERT", 13)) { in = 0; addCa(b, n); continue; }
        for (char* q = line; in && *q; q++) {
            static const char* abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            const char* at = strchr(abc, *q);
            if (!at) continue;
            v = v << 6 | (at - abc); bits += 6;
            if (bits >= 8) { bits -= 8; if (n < sizeof b) b[n++] = v >> bits; }
        }
    }
    fclose(f);
}

int main(int argc, char** argv) {
    size_t chunk = 65536, rxSize = sizeof rx;
    const char* name = 0;
    long long now = time(0);
    int i = 1;
    for (; i + 1 < argc && argv[i][0] == '-'; i += 2) {
        if (!strcmp(argv[i], "-name")) name = argv[i + 1];
        else if (!strcmp(argv[i], "-ca")) readCa(argv[i + 1]);
        else if (!strcmp(argv[i], "-chunk")) chunk = atoi(argv[i + 1]);
        else if (!strcmp(argv[i], "-rx")) rxSize = atoi(argv[i + 1]);
        else if (!strcmp(argv[i], "-time")) now = atoll(argv[i + 1]);
        else die("unknown option");
    }
    if (argc - i != 2) die("say tls13 host port");
    struct addrinfo hint = { .ai_socktype = SOCK_STREAM }, *a;
    if (getaddrinfo(argv[i], argv[i + 1], &hint, &a)) die("no such host");
    int s = -1;
    for (; a; a = a->ai_next) {
        s = socket(a->ai_family, a->ai_socktype, 0);
        if (!connect(s, a->ai_addr, a->ai_addrlen)) break;
        close(s); s = -1;
    }
    if (s < 0) die("no answer");

    br_x509_minimal_init(&x, &br_sha256_vtable, ta, tas);
    br_x509_minimal_set_rsa(&x, br_rsa_i15_pkcs1_vrfy);
    br_x509_minimal_set_ecdsa(&x, &br_ec_all_m15, br_ecdsa_i15_vrfy_asn1);
    br_x509_minimal_set_hash(&x, br_sha256_ID, &br_sha256_vtable);
    br_x509_minimal_set_hash(&x, br_sha384_ID, &br_sha384_vtable);
    br_x509_minimal_set_hash(&x, br_sha512_ID, &br_sha512_vtable);
    br_x509_minimal_set_time(&x, 719528 + now / 86400, now % 86400);
    tls13_config cfg = { name ? name : argv[i], &x.vtable, br_ecdsa_i15_vrfy_asn1, br_rsa_i15_pss_vrfy, rx, rxSize };
    uint8_t seed[96];
    FILE* r = fopen("/dev/urandom", "rb");
    if (!r || fread(seed, 1, 96, r) != 96) die("no randomness");
    fclose(r);
    tls13_init(&c, &cfg, seed);

    static uint8_t in[65536], typed[TLS13_WRITE];
    size_t inAt = 0, inLen = 0, tn = 0;
    int open = 1, was = 0, gone = 0;
    for (;;) {
        const uint8_t* p;
        size_t n;
        while ((n = tls13_pending(&c, &p))) {
            ssize_t k = send(s, p, n, 0);
            if (k <= 0) { gone = 1; break; }
            tls13_sent(&c, k);
        }
        if (tls13_ready(&c) && !was) {
            was = 1; fprintf(stderr, "ready %s\n", c.suite == 1 ? "AES" : "ChaCha");
            memset(&x, 0xAA, sizeof x);                         // it must not be needed any more
        }
        while ((n = tls13_data(&c, &p))) { if (write(1, p, n) != (ssize_t)n) return 1; tls13_consumed(&c, n); }
        if (tls13_error(&c) || gone) break;
        if (inAt < inLen) {
            n = inLen - inAt < chunk ? inLen - inAt : chunk;
            inAt += tls13_input(&c, in + inAt, n);
            continue;
        }
        if (tn && tls13_write(&c, typed, tn)) { tn = 0; continue; }
        struct pollfd f[2] = { { s, POLLIN, 0 }, { open && was && !tn ? 0 : -1, POLLIN, 0 } };
        poll(f, 2, -1);
        if (f[1].revents) { ssize_t k = read(0, typed, sizeof typed); if (k <= 0) open = 0; else tn = k; }
        if (f[0].revents) {
            ssize_t k = recv(s, in, sizeof in, 0);
            if (k <= 0) { fprintf(stderr, "cut off\n"); return 1; }
            inAt = 0; inLen = k;
        }
    }
    int e = tls13_error(&c);
    fprintf(stderr, "error %d alert %d\n", e, c.alert);
    return e == TLS13_CLOSED ? 0 : gone && !e ? 1 : 10 + e;
}
