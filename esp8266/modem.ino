// ESP-HushWiFi: a WiFi modem on an ESP8266 or ESP32, for anything with a serial port, with SSH and TLS.
//
//   AT$WIFI                    choose a network and type its password
//   ATDT host:port             a plain connection (port 23: telnet)
//   ATDT ssh:user@host[:port]  a login on another computer
//   ATDT tls:host:port         an encrypted connection, as for https
//   AT$GET=https://host/page  fetches a page or a file
//   AT?                        all the commands
//
// The library in ssh/ does the SSH part. Its callbacks run on a separate stack, where nothing
// may wait or yield: they only put things into buffers, and loop() does the rest.
#include "board.h"                  // everything that differs between the ESP8266 and the ESP32
#include "update_key.h"
#include "certs.h"

#define VERSION "1.8"
#define BUILD 9                 // goes up with every release: WiFi updates never go back
#define TEXT2(x) #x
#define TEXT(x) TEXT2(x)
static const char buildMark[] __attribute__((used)) = "HUSHBUILD=" TEXT(BUILD) CHIP_MARK;    // sign.py looks for this

// ---------------------------------------------------------------- settings, in one flash sector

#define MAGIC 0x4D343643u
#define HOSTS 12
#define HOST_NAME 48
struct Settings {
    uint32_t magic, crc, baud;
    uint8_t flags, haveKey;                                 // flags: ECHO, FLOW and BREAK; bits 4-7 are free
    char ssid[33], pass[65];
    uint8_t key[32], seed[32];
    struct { char name[HOST_NAME]; uint8_t sha[32]; } hosts[HOSTS];
};
// What came later is behind them with a check of its own, so that older settings stay valid
struct More { uint8_t gate, check; };                       // gate: the pin of AT$HIGHZGPIO
enum { ECHO_ = 1, FLOW = 2, BREAK = 12 };                   // BREAK: two bits, which of breaks[]
static const uint8_t breaks[4] = { 10, 1, 2, 40 };          // ms, for 1200, 19200, 9600 and 300 baud and faster
static Settings& set() { return *(Settings*)EEPROM.getDataPtr(); }
static int breakMs() { return breaks[(set().flags & BREAK) >> 2]; }

static More& more() { return *(More*)(EEPROM.getDataPtr() + sizeof(Settings)); }

static uint32_t checksum() {
    const uint8_t* p = (const uint8_t*)&set().baud;
    uint32_t c = ~0u;
    for (size_t n = sizeof(Settings) - 8; n--;) {
        c ^= *p++;
        for (int k = 0; k < 8; k++) c = c >> 1 ^ (c & 1 ? 0xEDB88320u : 0);
    }
    return ~c;
}
static bool save() { set().crc = checksum(); return EEPROM.commit(); }
static void loadSettings() {
    EEPROM.begin(sizeof(Settings) + sizeof(More));
    if (set().magic == MAGIC && set().crc == checksum()) return;
    memset(&set(), 0, sizeof(Settings));
    set().magic = MAGIC; set().baud = 19200; set().flags = ECHO_;
}

// ---------------------------------------------------------------- state

enum { NONE, PLAIN, SSH };
enum { COMMAND, HOSTKEY, PASSWORD, NETNAME, NETPASS };      // what a typed line is for
static Net plainNet;
static Net* tls;                                            // only while there is a TLS connection
static Net* net = &plainNet;
// TLS needs this much in one piece. Any small thing in the wrong place would split the free
// memory, so it is taken at the start and kept, except during a TLS 1.2 connection, whose
// library takes its own.
#define BIG 16720
static uint8_t* big;
static bool haveBig() { if (!big) big = (uint8_t*)malloc(BIG); return big; }
static uint8_t kind, asking;
static bool online;                                         // typed bytes go to the connection
static bool telnet;
static ssh_client* ssh;
static String dialed, user, netName;
static uint8_t hostSha[32];
static bool wantHostKey, wantPassword, passwordAgain, shellOpen;
static uint32_t dialedAt;

static uint8_t ring[3072];                                  // on its way to the serial port
static uint16_t ringAt, ringLen, ringText;                  // ringText: of these, not terminal data
static uint8_t in[512];
static uint16_t inAt, inLen;
static char line[250];                                       // lineLen is a byte
static uint8_t lineLen;

static uint8_t held[64], heldLen, heldAt;                   // typed, not sent yet
static uint8_t plus;                                        // the +++ escape
static uint32_t lastTyped;
static uint8_t telnetState, telnetVerb;

static bool ringPut(const uint8_t* p, size_t n) {
    if (n > sizeof ring - ringLen) return false;
    while (n--) ring[(ringAt + ringLen++) % sizeof ring] = *p++;
    return true;
}
// Everything typed comes through here. With AT$FLOW=1 the terminal stops our output with Control-S and
// starts it again with Control-Q; these are taken out here, before anything can wait behind them.
static uint8_t typed[256];
static uint16_t typedAt, typedLen;
static bool paused;

static int gate = -1;                                       // the pin of AT$HIGHZGPIO, or -1

// AT$SELECT: two pins that say which of four other devices is in use. 0, as at the start: both HIGH.
// LOW is driven, HIGH is left to the pull-ups: GPIO0 of an ESP8266 may have a button to GND.
static uint8_t selected;
static void selectDevice(int n) {
    const uint8_t pins[2] = { SELECT_A, SELECT_B };
    for (int i = 0; i < 2; i++) {
        if (pins[i] == gate) continue;
        if (n >> i & 1) { digitalWrite(pins[i], LOW); pinMode(pins[i], OUTPUT); }
        else pinMode(pins[i], INPUT_PULLUP);
    }
}

// AT$HIGHZGPIO: the serial wires are the modem's only while a pin is LOW. The interrupt lets go of TX at
// once, whatever the modem is doing; the rest waits for startSerial(). A connection stays open meanwhile.
static volatile bool gateWent;
static void IRAM_ATTR onGate() { releaseTx(); gateWent = true; }
static void stopSerial() {
    Serial.end();
    pinMode(SERIAL_TX, INPUT);
    pinMode(SERIAL_RX, INPUT_PULLUP);
}
static void startSerial() {                                 // waits for the pin, if there is one
    for (;;) {
        while (gate >= 0 && digitalRead(gate)) delay(1);
        gateWent = false;
        Serial.setRxBufferSize(1024);
        Serial.begin(set().baud);
        if (gate < 0 || (!gateWent && !digitalRead(gate))) break;
        stopSerial();                                       // it went HIGH again meanwhile
    }
    typedLen = 0; paused = false;                           // what came was not for us
    if (asking == COMMAND) lineLen = 0;
}
static void setGate(int n) {
    if (gate >= 0) detachInterrupt(digitalPinToInterrupt(gate));
    gate = n;
    if (n < 0) return;
    pinMode(n, INPUT_PULLUP);
    attachInterrupt(digitalPinToInterrupt(n), onGate, RISING);
    if (digitalRead(n)) { releaseTx(); gateWent = true; }
}

static void takeTyped() {
    if (gateWent) { stopSerial(); startSerial(); }
    while (typedLen < sizeof typed && Serial.available()) {
        uint8_t c = Serial.read();
        if (set().flags & FLOW) {
            if (c == 19) { paused = true; continue; }
            if (c == 17) { paused = false; continue; }
            // A terminal that was reset meanwhile does not know that it has to say Control-Q
            if (!online && (c == '\r' || c == 3)) paused = false;
        }
        typed[(typedAt + typedLen++) % sizeof typed] = c;
    }
}
static int typedPeek() { takeTyped(); return typedLen ? typed[typedAt] : -1; }
static int typedRead() {
    int c = typedPeek();
    if (c >= 0) { typedAt = (typedAt + 1) % sizeof typed; typedLen--; }
    return c;
}
// How many bytes may go into the chip's queue of 128. What is in it cannot be stopped any more, so
// with flow control it is kept short.
static size_t roomForSerial() {
    int n = Serial.availableForWrite() - (set().flags & FLOW ? 112 : 1);
    return n > 0 && !paused ? n : 0;
}

// At a low speed a long text takes seconds. Serial.write() would wait without a break, until the
// chip's watchdog thinks that the program hangs and restarts it; this lets the rest run.
static void put(uint8_t c) {
    if (gateWent) takeTyped();
    while (!roomForSerial()) { takeTyped(); delay(1); }
    Serial.write(c);
}
static void say(const String& t) { for (size_t i = 0; i < t.length(); i++) put(t[i]); }
static void result(const char* t) { say(String("\r\n") + t + "\r\n"); }

// Just switched on, or after a short loss of the signal, the chip joins again by itself
static bool haveWifi() {
    for (int i = 0; i < 100 && set().ssid[0] && WiFi.status() != WL_CONNECTED; i++) {
        if (typedPeek() == 3) { typedRead(); break; }
        delay(100);
    }
    if (WiFi.status() == WL_CONNECTED) return true;
    result("NO DIALTONE");
    return false;
}

// ---------------------------------------------------------------- SSH

static int onHostKey(void*, const uint8_t*, const uint8_t sha[32]) {
    memcpy(hostSha, sha, 32);
    wantHostKey = true;
    return SSH_HOSTKEY_WAIT;
}
static void onPassword(void*, int tries) { wantPassword = true; passwordAgain = tries > 0; }
static void onData(void*, const uint8_t* p, size_t n) { ringPut(p, n); }   // the window keeps it from overflowing
static void onText(void*, const char* p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (ringLen + 2 > sizeof ring - 2048) return;       // a long banner must not take the data's room
        if (p[i] == '\n' && ringPut((const uint8_t*)"\r", 1)) ringText++;
        if (ringPut((const uint8_t*)p + i, 1)) ringText++;
    }
}
static void onOpen(void*) { shellOpen = true; }

// Everything secret rests on this. The chip's generator is good only while the radio is on, so
// it is mixed with a seed that is kept in flash and replaced at every use.
static void randomSeed64(uint8_t out[64]) {
    struct { uint8_t old[32], chip[64]; uint32_t t[4]; } mix;
    memcpy(mix.old, set().seed, 32);
    for (int i = 0; i < 64; i++) { os_get_random(mix.chip + i, 1); delayMicroseconds(50); }
    mix.t[0] = micros(); mix.t[1] = ESP.getCycleCount(); mix.t[2] = boardNumber(); mix.t[3] = WiFi.RSSI();
    br_sha256_context h;
    for (uint8_t i = 0; i < 3; i++) {
        br_sha256_init(&h);
        br_sha256_update(&h, &i, 1);
        br_sha256_update(&h, &mix, sizeof mix);
        br_sha256_out(&h, i < 2 ? out + 32 * i : set().seed);
    }
    memset(&mix, 0, sizeof mix);
    save();
}

static void base64(const uint8_t* p, size_t n, String& o, bool pad) {
    static const char a[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = p[i] << 16 | (i + 1 < n ? p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        o += a[v >> 18]; o += a[v >> 12 & 63];
        if (i + 1 < n) o += a[v >> 6 & 63]; else if (pad) o += '=';
        if (i + 2 < n) o += a[v & 63]; else if (pad) o += '=';
    }
}

static int findHost() {
    for (int i = 0; i < HOSTS; i++) if (dialed == set().hosts[i].name) return i;
    return -1;
}

static void closeNet() {
    net->stop();
    net = &plainNet;
    delete tls;
    tls = 0;
    haveBig();
}

static void hangUp(const char* why) {
    if (kind == SSH) {
        ssh_close(ssh);
        const uint8_t* p;
        size_t n = ssh_pending(ssh, &p);
        if (n && net->connected()) net->write(p, n);
        ssh_wipe(ssh); free(ssh); ssh = 0;
        stack_thunk_del_ref();
    }
    closeNet();
    kind = NONE; online = false; asking = COMMAND; plus = 0;
    ringLen = ringText = inAt = inLen = lineLen = 0;
    wantHostKey = wantPassword = shellOpen = false;
    result(why);
}

static bool startSsh() {
    static ssh_config cfg;
    uint8_t seed[64];
    if (!(ssh = (ssh_client*)malloc(sizeof *ssh))) return false;
    stack_thunk_add_ref();
    memset(&cfg, 0, sizeof cfg);
    cfg.user = user.c_str(); cfg.term = "vt100"; cfg.cols = 80; cfg.rows = 24; cfg.baud = set().baud;
    cfg.window = 2048;
    if (set().haveKey) cfg.key = set().key;
    cfg.hostkey = onHostKey; cfg.password = onPassword; cfg.data = onData; cfg.text = onText; cfg.open = onOpen;
    randomSeed64(seed);
    ssh_init(ssh, &cfg, seed, sizeof seed);
    memset(seed, 0, sizeof seed);
    return true;
}

static void sshAsk() {                                      // questions that came up in the library
    if (wantHostKey) {
        wantHostKey = false;
        int i = findHost();
        if (i >= 0 && !memcmp(set().hosts[i].sha, hostSha, 32)) { ssh_hostkey_answer(ssh, 1); return; }
        if (i >= 0) {
            say("\r\nWARNING: " + dialed + " has a different key than before.\r\n"
                "Someone may be pretending to be it. If you know why it\r\nchanged: AT$FORGET=" + dialed + "\r\n");
            ssh_hostkey_answer(ssh, 0);
            return;
        }
        String t = "\r\nFirst connection to " + dialed + ". Its key is\r\nSHA256:";
        base64(hostSha, 32, t, false);
        say(t + "\r\nIs that right (yes/no)? ");
        asking = HOSTKEY; lineLen = 0;
    } else if (wantPassword) {
        wantPassword = false;
        say(passwordAgain ? "\r\nWrong. Password: " : "\r\nPassword: ");
        asking = PASSWORD; lineLen = 0;
    }
}

static void rememberHost() {
    for (int i = 0; i < HOSTS; i++) if (!set().hosts[i].name[0]) {
        strcpy(set().hosts[i].name, dialed.c_str());
        memcpy(set().hosts[i].sha, hostSha, 32);
        save();
        ssh_hostkey_answer(ssh, 1);
        return;
    }
    say("\r\nThe list of known servers is full: AT$HOSTS, AT$FORGET\r\n");
    ssh_hostkey_answer(ssh, 0);
}

// ---------------------------------------------------------------- telnet: just enough to say no

static size_t telnetIn(uint8_t* p, size_t n) {
    size_t k = 0;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = p[i];
        switch (telnetState) {
        case 0: if (c == 255) telnetState = 1; else p[k++] = c; break;
        case 1:
            if (c == 255) { p[k++] = c; telnetState = 0; }
            else if (c == 250) telnetState = 3;
            else if (c >= 251 && c <= 254) { telnetVerb = c; telnetState = 2; }
            else telnetState = 0;
            break;
        case 2:
            if (telnetVerb == 251 || telnetVerb == 253) {   // WILL, DO: only echo and "suppress go ahead"
                bool ok = c == 3 || (c == 1 && telnetVerb == 251);
                uint8_t r[3] = { 255, (uint8_t)(telnetVerb == 251 ? (ok ? 253 : 254) : (ok ? 251 : 252)), c };
                net->write(r, 3);
            }
            telnetState = 0;
            break;
        case 3: if (c == 255) telnetState = 4; break;
        default: telnetState = c == 240 ? 0 : 3;
        }
    }
    return k;
}

// ---------------------------------------------------------------- TLS

// The authorities are in flash; BearSSL asks for one by the hash of its name
class Authorities : public BearSSL::CertStoreBase {
    br_x509_trust_anchor ta;
    uint8_t name[32], e[3];
    uint8_t* key = 0;
    static const br_x509_trust_anchor* find(void* me, void* hash, size_t n) {
        Authorities& a = *(Authorities*)me;
        for (const Authority& x : AUTHORITIES) {
            if (n != 32 || memcmp_P(hash, x.name, 32)) continue;
            uint16_t kind = pgm_read_word(&x.kind), len = pgm_read_word(&x.len);
            if (!(a.key = (uint8_t*)malloc(len))) return 0;
            memcpy_P(a.key, AUTHORITY_KEYS + pgm_read_word(&x.at), len);
            memcpy(a.name, hash, 32);
            memset(&a.ta, 0, sizeof a.ta);
            a.ta.dn.data = a.name; a.ta.dn.len = 32;
            a.ta.flags = BR_X509_TA_CA;
            uint16_t exponent = pgm_read_word(&x.e);
            a.e[0] = !exponent; a.e[1] = exponent >> 8; a.e[2] = exponent ? exponent : 1;   // 0: 65537
            if (kind) {
                a.ta.pkey.key_type = BR_KEYTYPE_EC;
                a.ta.pkey.key.ec.curve = kind; a.ta.pkey.key.ec.q = a.key; a.ta.pkey.key.ec.qlen = len;
            } else {
                a.ta.pkey.key_type = BR_KEYTYPE_RSA;
                a.ta.pkey.key.rsa.n = a.key; a.ta.pkey.key.rsa.nlen = len; a.ta.pkey.key.rsa.e = a.e; a.ta.pkey.key.rsa.elen = 3;
            }
            return &a.ta;
        }
        return 0;
    }
    static void done(void* me, const br_x509_trust_anchor*) { free(((Authorities*)me)->key); ((Authorities*)me)->key = 0; }
public:
    void installCertStore(br_x509_minimal_context* c) override {
        br_x509_minimal_set_dynamic(c, this, find, done);
    }
};

// Certificates have dates, so the time is needed; it comes from the internet after joining WiFi
static bool haveTime() {
    for (int i = 0; i < 50 && time(0) < CERTS_TIME; i++) delay(100);
    return time(0) >= CERTS_TIME;
}

static Authorities authorities;
static const char* tlsVersion = "";

static const char* certificateError(int why) {
    static char text[60];
    switch (why) {
    case BR_ERR_X509_NOT_TRUSTED: return "the server's certificate is not from a known authority";
    case BR_ERR_X509_EXPIRED: return "the server's certificate has expired";
    case BR_ERR_X509_BAD_SERVER_NAME: return "the server's certificate is for another name";
    }
    snprintf(text, sizeof text, "the server's certificate is not valid (%d)", why);
    return text;
}

// TLS 1.3, with our own code: see tls13.h
class Tls13 : public Net {
    Net raw;
    tls13_client* c = 0;
    br_x509_minimal_context* x = 0;
    bool send() {
        const uint8_t* p;
        while (size_t n = tls13_pending(c, &p)) {
            n = raw.write(p, n);
            if (!n) return false;
            thunk_tls13_sent(c, n);
        }
        return true;
    }
    void pump() {                                           // until there is data, or nothing more came
        const uint8_t* p;
        while (c && !tls13_error(c) && !tls13_data(c, &p) && send() && raw.available())
            raw.peekConsume(thunk_tls13_input(c, (const uint8_t*)raw.peekBuffer(), raw.peekAvailable()));
        if (c) send();
    }
public:
    ~Tls13() override { stop(); }
    // Why not, "" for no answer, 0 for connected. old: try 1.2 instead
    const char* open(const char* host, int port, bool& old) {
        c = (tls13_client*)malloc(sizeof *c); x = (br_x509_minimal_context*)malloc(sizeof *x);
        stack_thunk_add_ref();
        if (!c || !x || !haveBig()) { drop(); return "not enough memory"; }
        raw.setTimeout(8000);
        if (!raw.connect(host, port)) { drop(); return ""; }
        time_t now = time(0);
        br_x509_minimal_init(x, &br_sha256_vtable, 0, 0);
        authorities.installCertStore(x);
        br_x509_minimal_set_rsa(x, br_rsa_i15_pkcs1_vrfy);
        br_x509_minimal_set_ecdsa(x, &br_ec_all_m15, br_ecdsa_i15_vrfy_asn1);
        br_x509_minimal_set_hash(x, br_sha256_ID, &br_sha256_vtable);
        br_x509_minimal_set_hash(x, br_sha384_ID, &br_sha384_vtable);
        br_x509_minimal_set_hash(x, br_sha512_ID, &br_sha512_vtable);
        br_x509_minimal_set_time(x, 719528 + now / 86400, now % 86400);
        tls13_config cfg = { host, &x->vtable, br_ecdsa_i15_vrfy_asn1, br_rsa_i15_pss_vrfy, big, TLS13_RECORD };
        uint8_t seed[128];
        randomSeed64(seed); randomSeed64(seed + 64);
        thunk_tls13_init(c, &cfg, seed);
        memset(seed, 0, sizeof seed);
        const uint8_t* p;
        uint32_t last = millis();
        while (!tls13_ready(c) && !tls13_error(c) && millis() - last < 15000) {
            if (raw.available()) last = millis();
            else if (!raw.connected()) break;
            pump();
            delay(1);
        }
        int error = tls13_error(c), why = c->alert;
        if (tls13_ready(c)) { free(x); x = 0; return 0; }
        drop();
        switch (error) {
        case TLS13_OLD: old = true; return "";
        case TLS13_CERTIFICATE: return certificateError(why);
        case TLS13_SIGNATURE: return "the server does not have the key of its certificate";
        case TLS13_DAMAGED: return "something was changed on its way here";
        case TLS13_ALERT: { static char text[50]; snprintf(text, sizeof text, "the server refused, for reason %d", why); return text; }
        case TLS13_OK: return "";
        }
        return "the server breaks the rules of TLS";
    }
    void drop() {                                           // gives everything back
        if (!c && !x) return;
        raw.stop();
        if (c) tls13_wipe(c);
        free(c); free(x);
        c = 0; x = 0;
        stack_thunk_del_ref();
    }
    void stop() override { if (c && tls13_ready(c)) { thunk_tls13_close(c); send(); } drop(); }
    int available() override { const uint8_t* p; if (!c) return 0; pump(); return tls13_data(c, &p); }
    uint8_t connected() override { return c && (available() || (!tls13_error(c) && raw.connected())); }
    int read(uint8_t* to, size_t n) override {
        const uint8_t* p;
        size_t k = available();
        if (k > n) k = n;
        if (k) { tls13_data(c, &p); memcpy(to, p, k); tls13_consumed(c, k); }
        return k;
    }
    int read() override { uint8_t b; return read(&b, 1) == 1 ? b : -1; }
    size_t write(const uint8_t* p, size_t n) override {
        size_t done = 0;
        while (c && done < n && send()) {
            size_t k = thunk_tls13_write(c, p + done, n - done);
            if (!k) break;
            done += k;
        }
        if (c) send();
        return done;
    }
    size_t write(uint8_t b) override { return write(&b, 1); }
    int availableForWrite() override { const uint8_t* p; return c && tls13_ready(c) && !tls13_pending(c, &p) && raw.availableForWrite() ? TLS13_WRITE : 0; }
};

#include "tls12.h"                  // startTls12(): the chip has its own way

static const char* startTls(const String& host, int port) {  // returns why not, or 0
    if (!haveTime()) return "the modem could not get the time from the internet";
    bool old = false;
    Tls13* t = new Tls13;
    net = tls = t;
    tlsVersion = "TLS 1.3";
    const char* why = t->open(host.c_str(), port, old);
    if (!old) return why;
    closeNet();
    tlsVersion = "TLS 1.2";
    return startTls12(host, port);
}

// ---------------------------------------------------------------- dialling

static bool connectTo(const String& host, int port, bool web) {     // says so if it fails
    const char* why = 0;
    net->setTimeout(8000);
    if (web) why = startTls(host, port);
    else if (!net->connect(host.c_str(), port)) why = "";
    if (why) {
        closeNet();
        if (*why) say(String("\r\nNot connected: ") + why);
        result(*why ? "NO CARRIER" : "NO ANSWER");
        return false;
    }
    if (!web) {                                             // WiFiClientSecure crashes on these
        net->setNoDelay(true);
        net->keepAlive(60, 10, 5);
    }
    return true;
}

static void dial(String to) {
    if (kind != NONE) { result("ERROR"); return; }
    to.trim();
    if (!haveWifi()) return;
    String low = to;
    low.toLowerCase();
    bool secure = low.startsWith("ssh:"), web = low.startsWith("tls:");
    if (web) { to = to.substring(4); while (to.startsWith("/")) to = to.substring(1); }
    if (secure) {
        to = to.substring(4);
        while (to.startsWith("/")) to = to.substring(1);
        int at = to.lastIndexOf('@');
        if (at < 1 || at > SSH_MAX_USER) { say("\r\nSay ATDT ssh:user@host\r\n"); result("ERROR"); return; }
        user = to.substring(0, at);
        to = to.substring(at + 1);
    }
    to.toLowerCase();
    int port = secure ? 22 : web ? 443 : 23, c = to.indexOf(':');
    if (c >= 0) { port = to.substring(c + 1).toInt(); to = to.substring(0, c); }
    dialed = to + ":" + port;
    if (!to.length() || port < 1 || port > 65535 || dialed.length() >= HOST_NAME) { result("ERROR"); return; }
    if (!connectTo(to, port, web)) return;
    ringAt = ringLen = ringText = inAt = inLen = heldAt = heldLen = 0;
    dialedAt = millis();
    telnet = !secure && !web && port == 23;
    telnetState = 0;
    if (secure) {
        kind = SSH;
        if (!startSsh()) { kind = NONE; net->stop(); result("ERROR"); }
    } else {
        kind = PLAIN;
        online = true; plus = 0; lastTyped = millis();
        result(("CONNECT " + String(set().baud)).c_str());
    }
}

// ---------------------------------------------------------------- fetching a page

static bool stopped, late, ended;                           // by Control-C, by 15 seconds of silence, by the server
static bool mayGoOn() {
    while (typedPeek() >= 0) if (typedRead() == 3) stopped = true;
    return !stopped;
}

static int nextByte() {                                     // -1: no more came
    if (inAt < inLen) return in[inAt++];
    for (uint32_t t = millis(); mayGoOn() && millis() - t < 15000; delay(1)) {
        bool open = net->connected();                       // asked first: the last bytes and the end can come together
        int k = net->available();
        if (k > 0) k = net->read(in, min(k, (int)sizeof in));
        if (k > 0) { inAt = 1; inLen = k; return in[0]; }
        if (!open) { ended = true; return -1; }
    }
    late = !stopped;
    return -1;
}

static bool nextLine(char* to, size_t size) {               // what is too long for it is dropped
    size_t n = 0;
    for (int i = 0; i < 20000; i++) {
        int c = nextByte();
        if (c < 0) return false;
        if (c == '\n') { while (n && (to[n - 1] == '\r' || to[n - 1] == ' ')) n--; to[n] = 0; return true; }
        if (n < size - 1) to[n++] = c;
    }
    return false;
}

static bool pass(uint32_t n, bool toTheEnd) {               // from the server to the serial port
    while (toTheEnd || n--) {
        int c = nextByte();
        if (c < 0) return toTheEnd && !stopped && !late;
        while (!roomForSerial()) { if (!mayGoOn()) return false; delay(1); }
        put(c);
    }
    return true;
}

static bool passChunks() {
    char size[20];
    for (;;) {
        if (!nextLine(size, sizeof size) || !isxdigit(size[0])) return false;
        uint32_t n = strtoul(size, 0, 16);
        if (!n) return true;
        if (!pass(n, false) || !nextLine(size, sizeof size) || size[0]) return false;
    }
}

static void get(String url) {
    char text[300];                                         // a header line
    if (kind != NONE) { result("ERROR"); return; }
    if (!haveWifi()) return;
    if (url.indexOf("://") < 0) url = "https://" + url;
    bool wasWeb = false;
    stopped = late = ended = false;
    for (int hops = 0; hops < 6; hops++) {
        url.replace(" ", "%20");
        if (url.indexOf('#') >= 0) url = url.substring(0, url.indexOf('#'));
        int start = url.indexOf("://") + 3, slash = start;
        while (slash < (int)url.length() && url[slash] != '/' && url[slash] != '?') slash++;
        String scheme = url.substring(0, start), host = url.substring(start, slash), path = url.substring(slash);
        scheme.toLowerCase(); host.toLowerCase();
        if (path[0] != '/') path = "/" + path;
        bool web = scheme == "https://", good = web || scheme == "http://";
        String name = host;
        int port = web ? 443 : 80, c = host.indexOf(':');
        if (c >= 0) { port = host.substring(c + 1).toInt(); name = host.substring(0, c); }
        for (size_t i = 0; i < url.length(); i++) if (url[i] < 33 || url[i] > 126) good = false;
        if (!good || !name.length() || host.indexOf('@') >= 0 || port < 1 || port > 65535) {
            say("\r\nSay AT$GET=https://host/page, or http://"); result("ERROR"); return;
        }
        if (wasWeb && !web) { say("\r\nNot fetched: it leads to a page without encryption"); result("ERROR"); return; }
        wasWeb = web;
        inAt = inLen = 0;
        if (!connectTo(name, port, web)) return;
        net->print("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: HushWiFi/" VERSION
                   "\r\nAccept: */*\r\nConnection: close\r\n\r\n");
        int status = 0;
        bool chunked = false, sized = false, ok = false;
        uint32_t size = 0;
        String next;
        do {                                                // 1xx: another answer follows
            if (!nextLine(text, sizeof text) || strncmp(text, "HTTP/1.", 7)) { status = 0; break; }
            status = atoi(text + 8);
            for (int i = 0; i < 200 && (ok = nextLine(text, sizeof text)) && text[0]; i++) {
                char* v = strchr(text, ':');
                if (!v) continue;
                *v++ = 0;
                while (*v == ' ') v++;
                if (!strcasecmp(text, "content-length")) { sized = true; size = strtoul(v, 0, 10); }
                else if (!strcasecmp(text, "transfer-encoding")) chunked = strcasestr(v, "chunked");
                else if (!strcasecmp(text, "location")) next = strlen(v) < 280 ? v : "";
            }
            ok = ok && !text[0];
        } while (ok && status >= 100 && status < 200);
        if (!status || !ok) {
            closeNet(); inAt = inLen = 0;
            say(stopped ? "\r\nStopped" : late ? "\r\nNot fetched: the server does not answer"
                : ended ? "\r\nNot fetched: the server hung up without an answer" : "\r\nNot fetched: the server's answer makes no sense"); result("ERROR"); return;
        }
        if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
            closeNet(); inAt = inLen = 0;
            if (!next.length()) { say("\r\nNot fetched: it moved, with no usable new address"); result("ERROR"); return; }
            int q = path.indexOf('?');
            if (q >= 0) path = path.substring(0, q);
            int colon = next.indexOf("://"), mark = next.indexOf('?');
            if (colon > 0 && (mark < 0 || colon < mark)) url = next;
            else if (next.startsWith("//")) url = scheme.substring(0, scheme.length() - 2) + next;
            else if (next[0] == '/') url = scheme + host + next;
            else if (next[0] == '?') url = scheme + host + path + next;
            else url = scheme + host + path.substring(0, path.lastIndexOf('/') + 1) + next;
            continue;
        }
        say("\r\nHTTP " + String(status));
        if (status < 200 || status > 299) { closeNet(); inAt = inLen = 0; result("ERROR"); return; }
        if (status == 204) { chunked = false; sized = true; size = 0; }
        if (sized && !chunked) say(", " + String(size) + " bytes");
        result(("CONNECT " + String(set().baud)).c_str());
        ok = chunked ? passChunks() : pass(size, !sized);
        closeNet(); inAt = inLen = 0;
        result(ok ? "OK" : "NO CARRIER");                   // OK: all of it came
        return;
    }
    say("\r\nNot fetched: it was sent on too many times");
    result("ERROR");
}

// ---------------------------------------------------------------- commands

// The radio stays off until there is a network to join
static void radioOn() {
    if (WiFi.getMode() == WIFI_STA) return;
    WiFi.persistent(false);                                 // the network is kept in our own settings
    WiFi.mode(WIFI_STA);
    noSleep();
    WiFi.setAutoReconnect(true);
    configTime(0, 0, "pool.ntp.org", "time.cloudflare.com");
}

static void joinWifi() {
    radioOn();
    WiFi.disconnect();
    WiFi.begin(set().ssid, set().pass);
}

static void waitWifi() {
    say("\r\nConnecting");
    for (int i = 0; i < 40 && WiFi.status() != WL_CONNECTED; i++) { delay(500); if (i % 2) say("."); }
    if (WiFi.status() == WL_CONNECTED) { say("\r\n" + WiFi.localIP().toString()); result("OK"); }
    else if (wrongPassword()) { say("\r\nWrong password"); result("ERROR"); }
    else { say("\r\nNo connection"); result("ERROR"); }
}

static void showKey() {
    if (!set().haveKey) {
        uint8_t seed[64];
        if (WiFi.status() != WL_CONNECTED) { say("\r\nJoin a WiFi network first: the key needs its randomness\r\n"); result("ERROR"); return; }
        randomSeed64(seed);
        stack_thunk_add_ref();
        set().haveKey = thunk_ssh_make_key(seed, sizeof seed, set().key);
        stack_thunk_del_ref();
        memset(seed, 0, sizeof seed);
        if (!set().haveKey || !save()) { result("ERROR"); return; }
    }
    uint8_t blob[SSH_KEY_BLOB];
    String t = "\r\necdsa-sha2-nistp256 ";
    stack_thunk_add_ref();                                  // on the ordinary stack an interrupt at its deepest point was too much
    thunk_ssh_public_blob(set().key, blob);
    stack_thunk_del_ref();
    base64(blob, sizeof blob, t, true);
    say(t + " hushwifi\r\n");
    result("OK");
}

// AT$HIGHZ: another device uses the serial wires. The modem lets go of them, and does not listen until a
// break: the line LOW for AT$BRKMS, which has to be longer than any byte the other one is sent. 10ms, as
// at first, is right from 1200 baud (7.5ms). n is the device to select meanwhile.
static volatile uint32_t lastEdge;
static void IRAM_ATTR onEdge() { lastEdge = micros(); }
static void letGo(int n) {
    result("OK");
    Serial.flush(); delay(2);
    stopSerial();                                           // off the wire before anyone else is on it
    selectDevice(n);
    lastEdge = micros();
    attachInterrupt(digitalPinToInterrupt(SERIAL_RX), onEdge, CHANGE);
    // Signed: an edge between the two reads can be the later one
    while (digitalRead(SERIAL_RX) || (int32_t)(micros() - lastEdge) < breakMs() * 1000) delay(1);
    detachInterrupt(digitalPinToInterrupt(SERIAL_RX));
    selectDevice(selected);                                 // the other one off before we are back
    while (!digitalRead(SERIAL_RX)) delay(1);               // the end of the break
    startSerial();
    result("OK");
}

// The 0 to 3 after a command's =, or -1. Also -1 if it needs the pin that AT$HIGHZGPIO has
static int deviceNumber(const String& up, unsigned at) {
    int n = up.length() == at + 1 && up[at] >= '0' && up[at] <= '3' ? up[at] - '0' : -1;
    return n > 0 && ((n & 1 && gate == SELECT_A) || (n & 2 && gate == SELECT_B)) ? -1 : n;
}

// Only a pin that is LOW now, as it has to be while the modem is in use: any other would lock everyone out
static bool chooseGate(const String& arg) {
    int n = -1;
    if (arg != "OFF") {
        n = arg.toInt();
        if (arg != String(n) || n < 0 || n > 63 || !((uint64_t)GATE_PINS >> n & 1)) return false;
        if (n == gate) return true;
        if ((selected & 1 && n == SELECT_A) || (selected & 2 && n == SELECT_B)) return false;
        pinMode(n, INPUT_PULLUP); delay(1);
        if (digitalRead(n)) return false;
    }
    setGate(n);
    more().gate = n; more().check = ~n;
    return save();
}

static const char help[] PROGMEM =
    "\r\nAT$WIFI            choose a network"
    "\r\nATDT host:port     connect"
    "\r\nATDT ssh:user@host log in with SSH"
    "\r\nATDT tls:host:port connect with TLS"
    "\r\nAT$GET=https://host/page"
    "\r\n+++ ATO ATH        pause, go on, hang up"
    "\r\nAT$KEY             this modem's public key,"
    "\r\n                   for authorized_keys"
    "\r\nAT$HOSTS AT$FORGET=host:port"
    "\r\nAT$BAUD=19200      300 to 115200"
    "\r\nAT$FLOW=1          Control-S and Control-Q"
    "\r\n                   pause the modem; 0: off"
    "\r\nAT$SELECT=0        select a device, 0 to 3"
    "\r\nAT$HIGHZ AT$HIGHZ=1"
    "\r\n                   leave the serial port to"
    "\r\n                   a device until a break"
    "\r\nAT$HIGHZGPIO=2     leave it while GPIO2 is HIGH"
    "\r\nAT$BRKMS=10        its ms: 1, 2, 10 or 40"
    "\r\nAT$UPDATE=http://host/hushwifi.bin"
    "\r\nATE0 ATE1 ATI AT$FACTORY\r\n";

// ---------------------------------------------------------------- new firmware over WiFi

// The updater writes the file beside the running firmware, reads it back from flash and asks
// here whether to install it. Only firmware signed with our key gets a yes, so it does not
// matter who else could have changed the file on its way.
class FirmwareHash : public UpdaterHashClass {
    br_sha256_context c;
    uint8_t out[32];
public:
    void begin() override { br_sha256_init(&c); }
    void add(const void* p, uint32_t n) override { br_sha256_update(&c, p, n); yield(); }
    void end() override { br_sha256_out(&c, out); }
    int len() override { return 32; }
    const void* hash() override { return out; }
    const unsigned char* oid() override { return 0; }
};
static const char* refusal;
class FirmwareCheck : public UpdaterVerifyClass {
public:
    uint32_t length() override { return 68; }               // build number and signature
    bool verify(UpdaterHashClass* h, const void* sig, uint32_t n) override {
        const uint8_t* p = (const uint8_t*)sig;
        uint8_t digest[32];
        br_sha256_context c;
        if (n != 68) return false;
        br_sha256_init(&c);
        br_sha256_update(&c, h->hash(), 32);
        br_sha256_update(&c, UPDATE_TEXT, sizeof UPDATE_TEXT - 1);
        br_sha256_update(&c, p, 4);
        br_sha256_out(&c, digest);
        refusal = "it is not signed by the maker of this modem";
        if (!thunk_ssh_check_signature(UPDATE_KEY, digest, p + 4)) return false;
        refusal = "it is older than what is here";
        if (((uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | p[2] << 8 | p[3]) < BUILD) return false;
        refusal = 0;
        return true;
    }
};

static const char* fetchFirmware(String url) {              // returns why not, or 0
    static FirmwareHash hash;
    static FirmwareCheck check;
    if (!url.startsWith("http://")) return "say AT$UPDATE=http://host/file";
    url = url.substring(7);
    int slash = url.indexOf('/');
    if (slash < 1) return "say AT$UPDATE=http://host/file";
    String host = url.substring(0, slash), file = url.substring(slash);
    int port = 80, c = host.indexOf(':');
    if (c >= 0) { port = host.substring(c + 1).toInt(); host = host.substring(0, c); }
    net->setTimeout(8000);
    if (!net->connect(host.c_str(), port)) return "no answer";
    net->print("GET " + file + " HTTP/1.0\r\nHost: " + host + "\r\nConnection: close\r\n\r\n");
    String h = net->readStringUntil('\n');
    if (h.indexOf(" 200") < 0) return "the server does not have that file";
    long size = 0;
    for (int i = 0; i < 40; i++) {
        h = net->readStringUntil('\n');
        h.trim();
        if (!h.length()) break;
        h.toLowerCase();
        if (h.startsWith("content-length:")) size = h.substring(15).toInt();
    }
    if (size < 100000 || size > UPDATE_MAX) return "that is not firmware";
    Update.installSignature(&hash, &check);
    if (!Update.begin(size)) return Update.getError() == UPDATE_ERROR_BOOTSTRAP
        ? "unplug the modem and plug it in again first" : "no room for it";
    long done = 0;
    uint32_t last = millis();
    while (done < size) {
        int k = net->available();
        if (k > 0) {
            k = net->read(in, min(min((long)k, (long)sizeof in), size - done));
            if (k <= 0 || Update.write(in, k) != (size_t)k) break;
            if (done / 20000 != (done + k) / 20000) say(".");
            done += k;
            last = millis();
        } else if (!net->connected() || millis() - last > 10000) break;
        if (typedPeek() == 3) { typedRead(); break; }
        yield();
    }
    refusal = "it is damaged";
    if (done < size) { Update.end(); return "the download was cut off"; }      // gives up what was written
    return Update.end() ? 0 : refusal ? refusal : "it is damaged";
}

static void updateOverWifi(const String& url) {
    if (kind != NONE) { result("ERROR"); return; }
    if (!haveWifi()) return;
    say("\r\nFetching");
    stack_thunk_add_ref();
    const char* why = fetchFirmware(url);
    stack_thunk_del_ref();
    net->stop();
    if (why) { say(String("\r\nNot updated: ") + why); result("ERROR"); return; }
    say(UPDATE_DOES);
    result("OK");
    Serial.flush();
    ESP.restart();
}

static bool copyText(char* to, size_t size, const String& from) {
    if (from.length() >= size) return false;
    memset(to, 0, size);
    strcpy(to, from.c_str());
    return true;
}

static void command(String t) {
    t.trim();
    String up = t;
    up.toUpperCase();
    if (!up.length()) return;
    if (!up.startsWith("AT")) { result("ERROR"); return; }
    up = up.substring(2); t = t.substring(2);
    up.trim(); t.trim();
    String arg = t.substring(t.indexOf('=') + 1);
    bool ok = true;
    if (up == "" || up == "&W") {}
    else if (up == "Z") { if (kind != NONE) { hangUp("OK"); return; } }
    else if (up == "?" || up == "$?") say(FPSTR(help));
    else if (up.startsWith("DT") || up.startsWith("DP")) { dial(t.substring(2)); return; }
    else if (up.startsWith("D")) { dial(t.substring(1)); return; }
    else if (up == "H" || up == "H0") { if (kind != NONE) { hangUp("OK"); return; } }
    else if (up == "O" || up == "O0") {
        if (kind == NONE || !(kind == PLAIN || shellOpen)) { result("NO CARRIER"); return; }
        online = true; plus = 0; lastTyped = millis();
        result(("CONNECT " + String(set().baud)).c_str());
        return;
    }
    else if (up == "E0" || up == "E1") { set().flags = (set().flags & ~ECHO_) | (up == "E1" ? ECHO_ : 0); ok = save(); }
    else if (up == "I" || up == "I0") {
        say("\r\nESP-HushWiFi " VERSION "\r\nWiFi: ");
        (void)*(volatile const char*)buildMark;
        say(WiFi.status() == WL_CONNECTED ? WiFi.SSID() + ", " + WiFi.localIP().toString() + ", " + WiFi.RSSI() + " dBm"
            : String(set().ssid[0] ? "not connected to " : "no network chosen: AT$WIFI") + set().ssid);
        say("\r\nFree memory: " + String(ESP.getFreeHeap()) + ", largest piece: " + String(largestPiece())
            + ", last start: " + resetReason() + "\r\nSpeed: " + set().baud + ", flow control: "
            + (set().flags & FLOW ? "Control-S and Control-Q" : "none")
            + ", break: " + breakMs() + " ms"
            + (gate < 0 ? String() : String(", in use while GPIO") + gate + " is LOW") + "\r\n");
        if (tls) say(String("Connected with ") + tlsVersion + ", most stack used " + stack_thunk_get_max_usage() + "\r\n");
    }
    else if (up == "$WIFI") {
        if (kind != NONE) { result("ERROR"); return; }
        say("\r\nLooking for networks...\r\n");
        Serial.flush();
        radioOn();
        beforeScan();
        int n = WiFi.scanNetworks();
        afterScan();
        if (n > 20) n = 20;
        for (int i = 0; i < n; i++) say(String(i + 1) + "  " + WiFi.SSID(i) + "  " + WiFi.RSSI(i) + "\r\n");
        say("Number or name: ");
        asking = NETNAME; lineLen = 0;
        return;
    }
    else if (up.startsWith("$BAUD=")) {
        long b = arg.toInt();
        if (b < 300 || b > 115200) ok = false;
        else {
            set().baud = b; save();
            result("OK");                                   // still at the old speed
            Serial.flush(); delay(20);
            Serial.updateBaudRate(b);
            return;
        }
    }
    else if (up.startsWith("$GET=")) { get(arg); return; }
    else if (up == "$FLOW=0" || up == "$FLOW=1") {
        set().flags = (set().flags & ~FLOW) | (up == "$FLOW=1" ? FLOW : 0);
        paused = false;
        ok = save();
    }
    else if (up.startsWith("$SELECT=")) {
        int n = deviceNumber(up, 8);
        ok = n >= 0;
        if (ok) selectDevice(selected = n);
    }
    else if (up == "$HIGHZ" || up.startsWith("$HIGHZ=")) {
        int n = up == "$HIGHZ" ? selected : deviceNumber(up, 7);
        if (n >= 0 && kind == NONE) { letGo(n); return; }   // back after a break, and has said OK
        ok = false;
    }
    else if (up.startsWith("$HIGHZGPIO=")) ok = chooseGate(up.substring(11));
    else if (up.startsWith("$BRKMS=")) {
        ok = false;
        for (int i = 0; i < 4; i++) if (arg == String(breaks[i])) { set().flags = (set().flags & ~BREAK) | i << 2; ok = save(); }
    }
    else if (up == "$KEY") { showKey(); return; }
    else if (up == "$HOSTS") {
        for (int i = 0; i < HOSTS; i++) if (set().hosts[i].name[0]) {
            String s = String("\r\n") + set().hosts[i].name + "\r\n  SHA256:";
            base64(set().hosts[i].sha, 32, s, false);
            say(s);
        }
        say("\r\n");
    }
    else if (up.startsWith("$FORGET=")) {
        ok = false;
        arg.trim(); arg.toLowerCase();
        for (int i = 0; i < HOSTS; i++) if (arg.length() && arg == set().hosts[i].name) {
            memset(&set().hosts[i], 0, sizeof set().hosts[i]);
            ok = save();
        }
    }
    else if (up == "$FACTORY") {                            // the key and the WiFi password go too
        if (kind != NONE) { result("ERROR"); return; }
        uint32_t baud = set().baud;
        memset(&set(), 0, sizeof(Settings));
        set().magic = MAGIC; set().baud = baud; set().flags = ECHO_;
        setGate(-1); more().gate = more().check = 0;
        ok = save();
        WiFi.disconnect();
    }
    else if (up.startsWith("$UPDATE=")) { updateOverWifi(arg); return; }
    else if (up == "$UPDATE") {                             // wait for new firmware on the serial port
        ok = canWaitForCable();
        result(ok ? "OK" : "ERROR");
        Serial.flush();
        if (ok) waitForCable();
        return;
    }
    else ok = false;
    result(ok ? "OK" : "ERROR");
}

static void typedLine() {
    line[lineLen] = 0;
    String t = line;
    uint8_t what = asking;
    memset(line, 0, sizeof line);
    lineLen = 0;
    asking = COMMAND;
    switch (what) {
    case HOSTKEY:
        t.trim(); t.toLowerCase();
        if (t == "yes" || t == "y") rememberHost(); else ssh_hostkey_answer(ssh, 0);
        break;
    case PASSWORD:
        if (!ssh_password(ssh, t.c_str())) hangUp("ERROR"); else say("\r\n");
        dialedAt = millis();
        break;
    case NETNAME: {
        int n = t.toInt();
        netName = n >= 1 && n <= WiFi.scanComplete() && String(n) == t ? WiFi.SSID(n - 1) : t;
        WiFi.scanDelete();
        if (!netName.length() || netName.length() > 32) { result("ERROR"); break; }
        say("\r\nPassword: ");
        asking = NETPASS;
        break;
    }
    case NETPASS:
        if (!copyText(set().ssid, sizeof set().ssid, netName) || !copyText(set().pass, sizeof set().pass, t) || !save()) { result("ERROR"); break; }
        joinWifi();
        waitWifi();
        break;
    default: command(t);
    }
}

static void typedInLine(uint8_t c) {
    bool echo = asking == HOSTKEY || asking == NETNAME || (asking == COMMAND && (set().flags & ECHO_));
    if (c == 3 && asking != COMMAND) {                      // Control-C leaves a question
        if (kind != NONE) hangUp("NO CARRIER"); else { asking = COMMAND; lineLen = 0; result("ERROR"); }
    } else if (c == '\r') {
        if (echo) Serial.write(c);
        typedLine();
    } else if (c == 8 || c == 127 || c == 20) {
        if (lineLen) { lineLen--; if (echo) say("\b \b"); }
    } else if (c >= 32 && lineLen < sizeof line - 1) {
        line[lineLen++] = c;
        if (echo) Serial.write(c);
    }
}

// ---------------------------------------------------------------- moving the bytes

static size_t toConnection(const uint8_t* p, size_t n) {
    if (kind == SSH) return ssh_write(ssh, p, n);
    size_t room = net->availableForWrite();
    if (n > room) n = room;
    if (telnet && n) {                                      // 255 is sent twice
        if (room < 2) return 0;
        if (*p == 255) { uint8_t two[2] = { 255, 255 }; net->write(two, 2); return 1; }
        size_t k = 0;
        while (k < n && p[k] != 255) k++;
        n = k;
    }
    return n ? net->write(p, n) : 0;
}

static void typedOnline() {
    if (heldAt == heldLen) {
        heldAt = heldLen = 0;
        while (heldLen < sizeof held && typedPeek() >= 0) held[heldLen++] = typedRead();
        if (heldLen) {
            // +++ with a second of silence on both sides
            uint32_t now = millis();
            bool quiet = now - lastTyped > 1000;
            for (uint8_t i = 0; i < heldLen; i++) {
                if (held[i] != '+') plus = 0;
                else if (plus || (quiet && !i)) { if (++plus > 3) plus = 0; }
            }
            lastTyped = now;
        }
    }
    if (heldAt < heldLen) heldAt += toConnection(held + heldAt, heldLen - heldAt);
    if (plus == 3 && millis() - lastTyped > 1000) { plus = 0; online = paused = false; lineLen = 0; result("OK"); }
}

static void sendPending() {
    const uint8_t* p;
    for (;;) {
        size_t n = thunk_ssh_pending(ssh, &p), room = net->availableForWrite();
        if (n > room) n = room;
        if (!n) return;
        n = net->write(p, n);
        if (!n) return;
        ssh_sent(ssh, n);
    }
}

static void toSerial() {
    // While not online only messages go out; the session's data waits
    size_t n = roomForSerial(), have = online ? ringLen : ringText;
    if (n > have) n = have;
    if (n > sizeof ring - ringAt) n = sizeof ring - ringAt;
    if (!n) return;
    n = Serial.write(ring + ringAt, n);
    ringAt = (ringAt + n) % sizeof ring;
    ringLen -= n;
    size_t text = n < ringText ? n : ringText;
    ringText -= text;
    if (kind == SSH && n > text) ssh_consumed(ssh, n - text);
}

static void serveConnection() {
    if (kind == PLAIN) {
        size_t room = sizeof ring - ringLen;
        int k = net->available();
        if (k > 0 && room) {
            if ((size_t)k > sizeof in) k = sizeof in;
            if ((size_t)k > room) k = room;
            k = net->read(in, k);
            if (k > 0) ringPut(in, telnet ? telnetIn(in, k) : k);
        }
        if (!net->connected() && !net->available() && (!ringLen || !online)) hangUp("NO CARRIER");
        return;
    }
    if (inAt == inLen) {
        int k = net->available();
        inAt = inLen = 0;
        if (k > 0) { k = net->read(in, k > (int)sizeof in ? sizeof in : k); if (k > 0) inLen = k; }
    }
    if (inAt < inLen) inAt += thunk_ssh_input(ssh, in + inAt, inLen - inAt);
    sendPending();
    if (shellOpen && dialedAt && !ringText) {
        dialedAt = 0;
        online = true; plus = 0; lastTyped = millis();
        result(("CONNECT " + String(set().baud)).c_str());
    }
    if ((wantHostKey || wantPassword) && !ringText) { sshAsk(); sendPending(); }
    if (ssh_closed(ssh)) {
        if (online ? ringLen : ringText) return;
        if (ssh->error) say(String("\r\n") + ssh->error);
        hangUp("NO CARRIER");
    } else if (!net->connected() && !net->available() && inAt == inLen && (!ringLen || !online)) {
        hangUp("NO CARRIER");
    } else if (dialedAt && asking == COMMAND && millis() - dialedAt > 60000) {
        say("\r\nThe server does not answer");
        hangUp("NO CARRIER");
    }
}

void setup() {
    loadSettings();                                         // before the first say(), which looks at them
    if (more().gate == (uint8_t)~more().check && more().gate < 64 && (uint64_t)GATE_PINS >> more().gate & 1) setGate(more().gate);
    selectDevice(0);
    boardStart();
    if (gate >= 0) {                                        // the wires may be someone else's: not a word
        haveBig();
        if (set().ssid[0]) joinWifi();
        stopSerial(); startSerial();
        return;
    }
    Serial.setRxBufferSize(1024);
    Serial.begin(19200);
    haveBig();
    say("\r\n\r\nESP-HushWiFi. AT? for help\r\n");
    if (set().baud != 19200) { Serial.flush(); Serial.updateBaudRate(set().baud); }
    result("OK");
    Serial.flush();
    if (set().ssid[0]) joinWifi();
}

void loop() {
    takeTyped();
    if (kind != NONE) serveConnection();
    toSerial();
    if (online) typedOnline();
    // While a login is under way only its questions take typed lines
    else if (typedPeek() >= 0 && (kind == NONE || asking != COMMAND || kind == PLAIN || shellOpen)) typedInLine(typedRead());
    else if (kind == SSH && !online && !shellOpen && typedPeek() == 3) { typedRead(); hangUp("NO CARRIER"); }
}
