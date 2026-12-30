# ESP-HushWiFi on an ESP32

The same modem as on the ESP8266, for a board with an original **ESP32 and 4MB of flash**. The commands
and messages are the ones in [the user guide](../HUSHWIFI.md); this page has only what is different.

It is tested on one board, an ESP32-D0WDQ6 with a CP2102 USB chip, over WiFi with a computer on the
serial port. It is a trial version: [download it](https://github.com/benb123/ESP-HushWifi/releases/tag/1.7-esp32), or build it yourself.

| | ESP-01 | ESP32 |
|---|---|---|
| Free memory during an SSH session | 10KB | 190KB |
| SSH login, from dialling to the shell | 0.8 s | 0.5 s |
| If the power fails during an update | it may need the cable | the old firmware still runs |

## Install

Download `ESP-HushWiFi-esp32-1.7.bin` from [its release](https://github.com/benb123/ESP-HushWifi/releases/tag/1.7-esp32). Then, with your own port name:

    python3 -m pip install esptool
    esptool --port PORT write-flash 0 ESP-HushWiFi-esp32-1.7.bin

This erases what was on the board, settings included. Then go on with
[Join your WiFi](../HUSHWIFI.md#join-your-wifi).

If writing stops with "The chip stopped responding", add `--baud 115200` in front of `write-flash`. If the
computer sees no serial port at all, try another USB cable: many only carry power.

## Build it yourself

You need the Arduino IDE with the `esp32` boards installed (tested with version 3.3.7).

    ./esp32/build.sh

The file to install is then `build/esp32/out/modem.ino.merged.bin`.

`build.sh esp32s3` and `build.sh esp32c3` build for those chips too, but that firmware has never run.

## What is different

- **Opening the serial port restarts most boards.** That is their USB chip's doing. The modem is ready
  again after a second, and back on WiFi after a few.
- **Updates over WiFi** use `hushwifi-esp32.bin`. The modem refuses the ESP8266's file, and the ESP8266
  refuses this one.
- **`AT$UPDATE` without an address answers `ERROR`.** The board does not need it: `esptool` puts it into
  programming mode by itself.
- **The serial port is the one that the USB socket uses**, GPIO 1 (TX) and GPIO 3 (RX). It works
  at 3.3V, like the ESP8266's: see [the wiring](../HUSHWIFI.md#connect-it-to-your-device). Do not have a computer on
  the USB socket at the same time: both would drive the RX pin.

## How it is made

`esp8266/modem.ino` is the program for both chips. What differs is in `board.h` and `tls12.h`, one
pair in `esp8266/` and one here. The ESP32's Arduino core has no BearSSL, so `build.sh` adds the
original, with one small change that `dynamic.py` explains.

## Tests

With the modem on its WiFi:

    CHIP=esp32 ./test.sh PORT
