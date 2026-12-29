// What modem.ino needs from the chip, for an ESP8266. esp32/board.h is the same for an ESP32.
#include <ESP8266WiFi.h>
#include <EEPROM.h>
#include <StackThunk.h>
#include <Updater.h>
#include <WiFiClientSecure.h>
#include <time.h>
#include "src/ssh.h"
#include "src/tls13.h"

#define CHIP_MARK ""                                        // sign.py: firmware for which chip
#define UPDATE_TEXT "HushWiFi update 1"
#define UPDATE_MAX 1000000
#define UPDATE_DOES "\r\nInstalling, about 10 seconds. Do not switch off!"

extern "C" {
size_t thunk_ssh_input(ssh_client*, const uint8_t*, size_t);
size_t thunk_ssh_pending(ssh_client*, const uint8_t**);
make_stack_thunk(ssh_input);
make_stack_thunk(ssh_pending);
int thunk_ssh_check_signature(const uint8_t*, const uint8_t*, const uint8_t*);
make_stack_thunk(ssh_check_signature);
int thunk_ssh_make_key(const void*, size_t, uint8_t*);
int thunk_ssh_public_blob(const uint8_t*, uint8_t*);
make_stack_thunk(ssh_make_key);
make_stack_thunk(ssh_public_blob);
void thunk_tls13_init(tls13_client*, const tls13_config*, const uint8_t*);
size_t thunk_tls13_input(tls13_client*, const uint8_t*, size_t);
size_t thunk_tls13_write(tls13_client*, const uint8_t*, size_t);
void thunk_tls13_sent(tls13_client*, size_t);
void thunk_tls13_close(tls13_client*);
make_stack_thunk(tls13_init);
make_stack_thunk(tls13_input);
make_stack_thunk(tls13_write);
make_stack_thunk(tls13_sent);
make_stack_thunk(tls13_close);
int os_get_random(unsigned char* buf, size_t len);
}

typedef WiFiClient Net;
#define SELECT_A 0                                          // AT$SELECT: the two free pins of an ESP-01.
#define SELECT_B 2                                          // both must be HIGH as the chip starts
#define GATE_PINS 0x7035                                    // AT$HIGHZGPIO: 0, 2, 4, 5, 12, 13 and 14
#define SERIAL_TX 1
// For an interrupt: pinMode() is not in RAM
#define releaseTx() do { GPF(SERIAL_TX) = GPFFS(GPFFS_GPIO(SERIAL_TX)); GPEC = 1 << SERIAL_TX; } while (0)
#define SERIAL_RX 3
#define boardStart()
#define boardNumber() ESP.getChipId()
#define largestPiece() ESP.getMaxFreeBlockSize()
#define resetReason() ESP.getResetReason()
#define noSleep() WiFi.setSleepMode(WIFI_NONE_SLEEP)
#define wrongPassword() (WiFi.status() == WL_WRONG_PASSWORD)
#define beforeScan()
#define afterScan()
#define canWaitForCable() true
#define waitForCable() ESP.rebootIntoUartDownloadMode()
