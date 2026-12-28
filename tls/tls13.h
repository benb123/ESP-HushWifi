// A small TLS 1.3 client. No sockets, no heap: the caller moves the bytes, checks nothing itself
// and gives the certificate checker (BearSSL's X.509 engine, set up with its authorities and time).
//
// Key exchange x25519; ciphers ChaCha20-Poly1305 and AES-128-GCM; server signatures ECDSA P-256
// and P-384, and RSA. No session resumption, no early data, no client certificates.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include "bearssl.h"
#ifdef __cplusplus
extern "C" {
#endif

#define TLS13_RECORD (5 + 16384 + 256)      // the longest record that a server may send
#define TLS13_TX 640                        // one record of ours; also the most that ClientHello needs
#define TLS13_WRITE (TLS13_TX - 5 - 1 - 16) // the most that tls13_write takes at once

typedef struct {
    const char* host;                       // the server's name, checked against its certificate; it must stay
    const br_x509_class** x509;             // used until tls13_ready(); its memory can be freed then
    br_ecdsa_vrfy ecdsa;                    // checks an ASN.1 signature
    br_rsa_pss_vrfy pss;
    uint8_t* rx;                            // for one record
    size_t rxSize;                          // TLS13_RECORD, or less if the server is known to send less
} tls13_config;

typedef struct {
    tls13_config cfg;
    uint8_t state, suite, askedCert, flags, alert, error, encRx, encTx;
    uint8_t secret[32];                     // x25519, then the master secret
    uint8_t rxSecret[32], txSecret[32];
    uint8_t rxKey[32], txKey[32], rxIv[12], txIv[12];
    uint32_t rxSeq, txSeq;
    uint8_t random[32], session[32];
    br_sha256_context hash;
    uint8_t before[32];                     // the hash of the handshake before this message
    uint8_t head[4]; uint8_t headLen;       // the handshake message being read
    uint32_t left, listLeft, certLeft, extLeft;
    uint8_t count[3], countLen, certState;
    uint8_t msg[520]; uint16_t msgLen;
    uint16_t rxLen, dataAt, dataEnd;        // of cfg.rx: bytes there; data for the caller
    uint8_t tx[TLS13_TX]; uint16_t txLen;
} tls13_client;

enum {
    TLS13_OK = 0,
    TLS13_OLD,                  // the server has no TLS 1.3 that suits us: try 1.2
    TLS13_CLOSED,               // the server ended the connection properly
    TLS13_CERTIFICATE,          // refused by the X.509 engine: its reason is in `alert`
    TLS13_SIGNATURE,            // the server does not have the certificate's key
    TLS13_DAMAGED,              // a record or the handshake was changed on its way
    TLS13_PROTOCOL,             // the server broke the rules
    TLS13_TOO_BIG,              // a record or message does not fit
    TLS13_ALERT                 // the server gave up: its reason is in `alert`
};

// seed: 96 bytes of true randomness. All the security rests on them.
void tls13_init(tls13_client* c, const tls13_config* cfg, const uint8_t seed[96]);

// Bytes from the server. Returns how many were taken: fewer than offered while there is data
// to read, bytes to send, or after an error.
size_t tls13_input(tls13_client* c, const uint8_t* p, size_t n);

// Bytes for the server
size_t tls13_pending(const tls13_client* c, const uint8_t** p);
void tls13_sent(tls13_client* c, size_t n);

int tls13_ready(const tls13_client* c);                         // the handshake is over and good
int tls13_error(const tls13_client* c);

// Decrypted data. Report it with tls13_consumed().
size_t tls13_data(const tls13_client* c, const uint8_t** p);
void tls13_consumed(tls13_client* c, size_t n);

// Takes all of it, up to TLS13_WRITE bytes, or nothing if something is still to be sent
size_t tls13_write(tls13_client* c, const uint8_t* p, size_t n);
void tls13_close(tls13_client* c);                              // send what is pending afterwards
void tls13_wipe(tls13_client* c);

#ifdef __cplusplus
}
#endif
