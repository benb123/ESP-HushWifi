// What modem.ino needs from the chip, for an ESP32. esp8266/board.h is the same for an ESP8266.
#include <WiFi.h>
#include <EEPROM.h>
#include <Update.h>
#include <esp_log.h>
#include <esp_random.h>
#include <esp_system.h>
#include <esp_rom_gpio.h>
#include <hal/gpio_ll.h>
#include <soc/gpio_sig_map.h>
#include <lwip/sockets.h>
#include <lwip/tcp.h>
#include <time.h>
#include "src/ssh.h"
#include "src/tls13.h"

#if CONFIG_IDF_TARGET_ESP32
#define CHIP "esp32"
#define GATE_PINS 0x30EECE010ull                            // AT$HIGHZGPIO: not those of the flash, the serial port or the start
#define SELECT_A 25                                         // AT$SELECT: two pins that do nothing as the chip starts
#define SELECT_B 26
#elif CONFIG_IDF_TARGET_ESP32S3
#define CHIP "esp32s3"
#define GATE_PINS 0x27FFF6ull
#define SELECT_A 4
#define SELECT_B 5
#elif CONFIG_IDF_TARGET_ESP32C3
#define CHIP "esp32c3"
#define GATE_PINS 0x4FBull
#define SELECT_A 4
#define SELECT_B 5
#else
#error "no ESP-HushWiFi for this chip yet"
#endif
#define SERIAL_TX TX
// For an interrupt: pinMode() may wait
#define releaseTx() do { esp_rom_gpio_connect_out_signal(SERIAL_TX, SIG_GPIO_OUT_IDX, false, false); \
    gpio_ll_output_disable(&GPIO, SERIAL_TX); gpio_ll_func_sel(&GPIO, SERIAL_TX, PIN_FUNC_GPIO); } while (0)
#define SERIAL_RX RX
#define CHIP_MARK " " CHIP                                  // sign.py: firmware for which chip
#define UPDATE_TEXT "HushWiFi update 1 " CHIP               // so that one chip refuses another's firmware
#define UPDATE_MAX 1900000
#define UPDATE_DOES "\r\nInstalled. Starting it"

// One stack does it all here: there is room, and interrupts have their own
#define LOOP_STACK 16384
SET_LOOP_TASK_STACK_SIZE(LOOP_STACK);
#define stack_thunk_add_ref()
#define stack_thunk_del_ref()
#define stack_thunk_get_max_usage() (LOOP_STACK - uxTaskGetStackHighWaterMark(0))
#define thunk_ssh_input ssh_input
#define thunk_ssh_pending ssh_pending
#define thunk_ssh_check_signature ssh_check_signature
#define thunk_ssh_make_key ssh_make_key
#define thunk_ssh_public_blob ssh_public_blob
#define thunk_tls13_init tls13_init
#define thunk_tls13_input tls13_input
#define thunk_tls13_write tls13_write
#define thunk_tls13_sent tls13_sent
#define thunk_tls13_close tls13_close

static inline int os_get_random(unsigned char* p, size_t n) { esp_fill_random(p, n); return 0; }

// ---------------------------------------------------------------- a connection

// The ESP32's client does not say how much it can send without waiting, and does not let its buffer
// be looked at. This adds both, with the names that the ESP8266's client has.
class Net : public NetworkClient {
    uint8_t part[1024];
    size_t at = 0, end = 0;
public:
    virtual ~Net() {}
    void setTimeout(uint32_t ms) { Stream::setTimeout(ms); setConnectionTimeout(ms); }
    int connect(const char* host, uint16_t port) override { at = end = 0; return NetworkClient::connect(host, port); }
    void stop() override { at = end = 0; NetworkClient::stop(); }
    size_t peekAvailable() {
        if (at == end) {
            int k = NetworkClient::available();
            at = end = 0;
            if (k > 0) k = NetworkClient::read(part, k > (int)sizeof part ? sizeof part : k);
            if (k > 0) end = k;
        }
        return end - at;
    }
    const char* peekBuffer() { return (const char*)part + at; }
    void peekConsume(size_t n) { at += n; }
    int available() override { return peekAvailable(); }
    int peek() override { return available() ? part[at] : -1; }
    int read(uint8_t* to, size_t n) override {
        size_t k = available();
        if (k > n) k = n;
        memcpy(to, part + at, k); at += k;
        return k;
    }
    int read() override { uint8_t b; return read(&b, 1) == 1 ? b : -1; }
    uint8_t connected() override { return at < end || NetworkClient::connected(); }
    int availableForWrite() override {
        int s = fd();
        if (s < 0) return 0;
        fd_set set; struct timeval now = { 0, 0 };
        FD_ZERO(&set); FD_SET(s, &set);
        // lwIP says yes only when more than this much is free
        return select(s + 1, 0, &set, 0, &now) > 0 ? 2048 : 0;
    }
    void keepAlive(int idle, int every, int times) {
        int on = 1;
        setSocketOption(SOL_SOCKET, SO_KEEPALIVE, &on, sizeof on);
        setSocketOption(IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof idle);
        setSocketOption(IPPROTO_TCP, TCP_KEEPINTVL, &every, sizeof every);
        setSocketOption(IPPROTO_TCP, TCP_KEEPCNT, &times, sizeof times);
    }
};

// BearSSL asks here for an authority by the hash of its name: see dynamic.py
extern "C" {
extern const br_x509_trust_anchor* (*x509_find)(void*, void*, size_t);
extern void (*x509_done)(void*, const br_x509_trust_anchor*);
extern void* x509_store;
}
static inline void br_x509_minimal_set_dynamic(br_x509_minimal_context*, void* store, const br_x509_trust_anchor* (*find)(void*, void*, size_t),
                                               void (*done)(void*, const br_x509_trust_anchor*)) {
    x509_store = store; x509_find = find; x509_done = done;
}
namespace BearSSL { struct CertStoreBase { virtual void installCertStore(br_x509_minimal_context*) = 0; }; }

// ---------------------------------------------------------------- the chip

static volatile uint8_t whyLeft;                            // the last reason for having no WiFi
static void boardStart() {
    esp_log_level_set("*", ESP_LOG_NONE);                   // the terminal is on the port that these would go to
    WiFi.onEvent([](WiFiEvent_t, WiFiEventInfo_t i) { whyLeft = i.wifi_sta_disconnected.reason; }, ARDUINO_EVENT_WIFI_STA_DISCONNECTED);
}
static uint32_t boardNumber() { uint64_t m = ESP.getEfuseMac(); return m ^ m >> 32; }
#define largestPiece() ESP.getMaxAllocHeap()
static const char* resetReason() {
    switch (esp_reset_reason()) {
    case ESP_RST_POWERON: return "Power On";
    case ESP_RST_EXT: return "External System";
    case ESP_RST_SW: return "Software/System restart";
    case ESP_RST_PANIC: return "Exception";
    case ESP_RST_INT_WDT: case ESP_RST_TASK_WDT: case ESP_RST_WDT: return "Watchdog";
    case ESP_RST_BROWNOUT: return "Too little power";
    default: return "unknown";
    }
}
#define noSleep() WiFi.setSleep(false)
static bool wrongPassword() {
    return whyLeft == WIFI_REASON_4WAY_HANDSHAKE_TIMEOUT || whyLeft == WIFI_REASON_HANDSHAKE_TIMEOUT
        || whyLeft == WIFI_REASON_AUTH_FAIL || whyLeft == WIFI_REASON_MIC_FAILURE;
}
// The radio cannot look around while it is trying to join
#define beforeScan() if (WiFi.status() != WL_CONNECTED) WiFi.disconnect()
#define afterScan() if (WiFi.status() != WL_CONNECTED && set().ssid[0]) WiFi.begin(set().ssid, set().pass)
// A board with a USB socket goes into programming mode by itself, and the first ESP32 cannot be told to
#define canWaitForCable() false
#define waitForCable()

// ---------------------------------------------------------------- signed updates

// As in the ESP8266's updater: the end of the file is the signature and its length, and the file is
// installed only if verify() says yes. Until then it is only in the half of the flash that is not in use.
struct UpdaterHashClass {
    virtual void begin() = 0;
    virtual void add(const void*, uint32_t) = 0;
    virtual void end() = 0;
    virtual int len() = 0;
    virtual const void* hash() = 0;
    virtual const unsigned char* oid() = 0;
};
struct UpdaterVerifyClass {
    virtual uint32_t length() = 0;
    virtual bool verify(UpdaterHashClass*, const void*, uint32_t) = 0;
};
#define UPDATE_ERROR_BOOTSTRAP 255                          // the ESP32 has no such trouble
static class SignedUpdate {
    enum { TAIL = 72 };
    UpdaterHashClass* hash = 0;
    UpdaterVerifyClass* check = 0;
    uint8_t tail[TAIL];
    size_t image = 0, done = 0;
public:
    void installSignature(UpdaterHashClass* h, UpdaterVerifyClass* v) { hash = h; check = v; }
    bool begin(size_t size) {
        done = 0; image = size - TAIL;
        hash->begin();
        return ::Update.begin(image);
    }
    int getError() { return ::Update.getError(); }
    size_t write(uint8_t* p, size_t n) {
        size_t k = done < image ? min(n, image - done) : 0;
        if (k) {
            hash->add(p, k);
            if (::Update.write(p, k) != k) return 0;
        }
        if (done + n > image + TAIL) return 0;
        memcpy(tail + (done + k - image) % TAIL, p + k, n - k);
        done += n;
        return n;
    }
    bool end() {
        hash->end();
        static const uint8_t length[4] = { TAIL - 4, 0, 0, 0 };
        if (done != image + TAIL || memcmp(tail + TAIL - 4, length, 4) || !check->verify(hash, tail, TAIL - 4)) {
            ::Update.abort();
            return false;
        }
        return ::Update.end();                              // reads it back, and checks the image's own hash
    }
} signedUpdate;
#define Update signedUpdate
