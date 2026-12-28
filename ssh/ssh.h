// A small SSH 2 client: one session, one modern set of algorithms, no heap, no sockets.
//
// The caller moves the bytes. ssh_input() takes what the network received, ssh_pending() and
// ssh_sent() give what has to go out, and the callbacks report everything else. So the same
// code runs on a computer, an ESP8266 and an ESP32.
//
//   key exchange   curve25519-sha256, with the strict mode that stops the Terrapin attack
//   host key       ecdsa-sha2-nistp256
//   cipher         chacha20-poly1305@openssh.com
//   login          a P-256 key, then a password
#pragma once
#include <stddef.h>
#include <stdint.h>
#include "bearssl.h"
#include "poly1305-donna.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef SSH_RX_SIZE
#define SSH_RX_SIZE 2048            // the longest packet that is kept whole (the server's KEXINIT)
#endif
#ifndef SSH_TX_SIZE
#define SSH_TX_SIZE 1024
#endif
#define SSH_TX_RESERVE 512          // always kept free for the protocol's own answers
#define SSH_MAX_DATA 1024           // the longest piece of terminal data the server may send
#define SSH_MAX_USER 32
#define SSH_MAX_WRITE 256

enum { SSH_HOSTKEY_REFUSE = 0, SSH_HOSTKEY_ACCEPT = 1, SSH_HOSTKEY_WAIT = 2 };

typedef struct ssh_client ssh_client;

typedef struct {
    void* ctx;
    const char* user;                 // kept by the caller for as long as the connection lasts
    const char* term;                 // "vt100"
    const char* command;              // NULL: a login shell
    const uint8_t* key;               // the client's 32 byte P-256 private key, or NULL
    uint16_t cols, rows;
    uint32_t baud;                    // told to the server's terminal driver, 0: not told
    uint32_t window;                  // terminal bytes the caller can hold (0: 2048)
    uint32_t rekeyBytes;              // new keys after this many bytes (0: 1GB)
    uint8_t allowOldServer;           // 1: accept a server without strict key exchange
    uint8_t noPty;

    // The server proved it holds this key (65 byte P-256 point; the SHA-256 is what
    // ssh-keygen -l shows). Called once per connection. SSH_HOSTKEY_WAIT: the answer comes
    // later through ssh_hostkey_answer().
    int (*hostkey)(void* ctx, const uint8_t point[65], const uint8_t sha256[32]);
    // The server wants a password: call ssh_password(), now or later. tries counts from 0.
    void (*password)(void* ctx, int tries);
    void (*data)(void* ctx, const uint8_t* p, size_t n);  // give the bytes back with ssh_consumed()
    void (*text)(void* ctx, const char* p, size_t n);     // banner and messages, control codes removed
    void (*open)(void* ctx);                              // the shell is running
} ssh_config;

typedef struct { uint8_t main[32], length[32]; } ssh_keys;

struct ssh_client {
    ssh_config cfg;
    const char* error;                // why it closed; NULL: normally
    uint8_t state;
    uint8_t strict;
    uint8_t kexTx, kexRx, first;
    uint8_t todo, globalFails, channelFails;
    uint8_t authTries, hostWait, encTx, encRx;
    int32_t exitStatus;               // -1: the server did not say

    uint32_t txSeq, rxSeq;
    uint32_t bytes, packets;          // since the last key exchange
    ssh_keys tx, rx, newTx, newRx;
    uint8_t sid[32];
    uint8_t hostHash[32];
    uint8_t secret[32], pub[32];
    br_hmac_drbg_context rng;
    br_sha256_context versions, hash;
    poly1305_context poly;

    uint32_t remoteId, remoteWindow, remoteMax;
    uint32_t localWindow, credit;

    uint32_t need, have, plen;        // the packet being received
    uint16_t lines;
    uint16_t txLen;
    uint8_t rxTag[16];
    uint8_t rxBuf[SSH_RX_SIZE];
    uint8_t txBuf[SSH_TX_SIZE];
};

// seed: at least 32 bytes of true randomness. Everything secret depends on it.
void ssh_init(ssh_client* s, const ssh_config* cfg, const void* seed, size_t seedLen);
void ssh_wipe(ssh_client* s);

// Returns how many bytes were taken: fewer than n means "drain ssh_pending() or answer the
// host key question, then offer the rest again".
size_t ssh_input(ssh_client* s, const uint8_t* p, size_t n);
size_t ssh_pending(ssh_client* s, const uint8_t** p);
void ssh_sent(ssh_client* s, size_t n);

size_t ssh_write(ssh_client* s, const void* p, size_t n);  // typed bytes; returns how many were taken
void ssh_consumed(ssh_client* s, size_t n);                // the terminal has taken n bytes of data
int ssh_password(ssh_client* s, const char* pw);           // 0: not possible now, try again
void ssh_hostkey_answer(ssh_client* s, int accept);
void ssh_resize(ssh_client* s, uint16_t cols, uint16_t rows);
void ssh_close(ssh_client* s);
int ssh_closed(const ssh_client* s);                       // send ssh_pending() before hanging up

// Client keys: 32 random bytes in, a private key and its public key out.
int ssh_make_key(const void* seed, size_t seedLen, uint8_t key[32]);
// Is this (r, s: 32 bytes each) the signature of a SHA-256 by the owner of this P-256 point?
int ssh_check_signature(const uint8_t point[65], const uint8_t sha256[32], const uint8_t sig[64]);
#define SSH_KEY_BLOB 104
int ssh_public_blob(const uint8_t key[32], uint8_t blob[SSH_KEY_BLOB]);  // base64 it for authorized_keys

#ifdef __cplusplus
}
#endif
