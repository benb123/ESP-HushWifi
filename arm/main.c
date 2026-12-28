// The SSH client on an emulated 32 bit microcontroller (Cortex-M3, QEMU's mps2-an385), with
// its serial port wired to a real SSH server. It measures what the ESP8266 will need: how much
// stack, and how many instructions the key exchange takes.
//
// Command line: user keyhex seedhex command...
// The remote output goes to standard output, the figures to standard error.
#include "ssh.h"
#include <stdio.h>
#include <string.h>

extern uint32_t _data, _edata, _load, _bss, _ebss, _top;
#define UART ((volatile uint32_t*)0x40004000)       // data, state, control, interrupt, divider
#define SYST ((volatile uint32_t*)0xE000E010)
#define WATER 16384                                 // painted stack

static ssh_client ssh;
static uint32_t ticks;
static uint8_t inBuf[256];
static char line[1200];
static int opened;

static int semi(int op, const void* arg) {
    register int r0 __asm("r0") = op;
    register const void* r1 __asm("r1") = arg;
    __asm volatile("bkpt 0xAB" : "+r"(r0) : "r"(r1) : "memory", "cc");
    return r0;
}
static int files[2];
static void put(int which, const void* p, size_t n) {
    uint32_t a[3] = { files[which], (uint32_t)p, n };
    semi(5, a);
}
static int openTty(int mode) { uint32_t a[3] = { (uint32_t)":tt", mode, 3 }; return semi(1, a); }
static void say(const char* t) { put(1, t, strlen(t)); }
static void number(const char* name, uint32_t v) {
    char b[80];
    snprintf(b, sizeof b, "%s %lu\n", name, (unsigned long)v);
    say(b);
}
static void stop(int code) { uint32_t a[2] = { 0x20026, code }; semi(0x20, a); for (;;) {} }

void tick(void) { ticks++; }
void fault(void) { say("fault\n"); stop(99); }
// 25MHz clock; with -icount shift=0 one instruction is 1ns, so 40 instructions are one count
static uint32_t now(void) {
    uint32_t t, v;
    do { t = ticks; v = SYST[2]; } while (t != ticks);
    t = t * 1000 + (24999 - v) / 25;                // microseconds = 1000 instructions
    static uint32_t last;                           // the clock may have wrapped before its interrupt
    if (t < last) t = last;
    return last = t;
}

static uint32_t kexTime;
static int onHostKey(void* c, const uint8_t point[65], const uint8_t sha[32]) { return SSH_HOSTKEY_ACCEPT; }
static void onData(void* c, const uint8_t* p, size_t n) { put(0, p, n); ssh_consumed(&ssh, n); }
static void onText(void* c, const char* p, size_t n) { put(1, p, n); }
static void onOpen(void* c) { opened = 1; }

static void hex(const char* t, uint8_t* out) {
    for (int i = 0; i < 32; i++) { unsigned v = 0; sscanf(t + 2 * i, "%2x", &v); out[i] = v; }
}

static uint32_t stackUsed(uint32_t* low, uint32_t* here) {
    while (*low == 0x5AA5C33C) low++;
    return (uint8_t*)here - (uint8_t*)low;
}

static __attribute__((noinline)) void step(uint32_t* here) {
    static size_t have, at;
    static uint32_t longest;
    const uint8_t* p;
    size_t n = ssh_pending(&ssh, &p), i = 0;
    while (i < n && !(UART[1] & 1)) UART[0] = p[i++];
    ssh_sent(&ssh, i);
    if (at == have) { at = have = 0; while (have < sizeof inBuf && (UART[1] & 2)) inBuf[have++] = UART[0]; }
    if (at < have) {
        uint32_t t = now();
        at += ssh_input(&ssh, inBuf + at, have - at);
        t = now() - t;
        if (!opened) kexTime += t;
        if (t > longest) longest = t;
    }
    if (ssh_closed(&ssh) && !ssh_pending(&ssh, &p)) {
        number("stack", stackUsed(&_top - WATER / 4, here));
        number("state", sizeof ssh);
        number("login_kinstr", kexTime);
        number("longest_call_kinstr", longest);
        if (ssh.error) { say(ssh.error); say("\n"); }
        stop(ssh.error ? 98 : ssh.exitStatus < 0 ? 0 : ssh.exitStatus);
    }
}

int main(void) {
    static uint8_t key[32], seed[32];
    static ssh_config cfg;
    uint32_t arg[2] = { (uint32_t)line, sizeof line };
    files[0] = openTty(4); files[1] = openTty(8);
    semi(0x15, arg);
    char *user = line, *k = strchr(user, ' '); *k++ = 0;
    char *sd = strchr(k, ' '); *sd++ = 0;
    char *cmd = strchr(sd, ' '); *cmd++ = 0;
    hex(k, key); hex(sd, seed);
    cfg.user = user; cfg.key = key; cfg.command = cmd; cfg.noPty = 1; cfg.rekeyBytes = 60000;
    cfg.hostkey = onHostKey; cfg.data = onData; cfg.text = onText; cfg.open = onOpen;
    UART[4] = 16; UART[2] = 3;
    SYST[1] = 24999; SYST[2] = 0; SYST[0] = 7;
    ssh_init(&ssh, &cfg, seed, 32);
    uint32_t mark;
    uint32_t end = (uint32_t)&mark - 128;
    for (uint32_t* q = &_top - WATER / 4; (uint32_t)q < end; q++) *q = 0x5AA5C33C;
    for (;;) step(&mark);
}

void reset(void) {
    for (uint32_t *d = &_data, *s = &_load; d < &_edata;) *d++ = *s++;
    for (uint32_t* d = &_bss; d < &_ebss;) *d++ = 0;
    main();
}
__attribute__((section(".vectors"), used)) static void* const vectors[16] = {
    &_top, reset, fault, fault, fault, fault, fault, 0, 0, 0, 0, fault, fault, 0, fault, tick };
