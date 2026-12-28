# ESP-HushWiFi

**A WiFi modem for the Commodore 64, and other old computers, that speaks SSH and TLS 1.3.** It is
firmware for the ESP8266, a WiFi chip that costs a few dollars. The modem does all the encryption,
so any terminal program that can use a Hayes modem can log in to a Linux computer:

    ATDT ssh:pi@192.168.1.20

    First connection to 192.168.1.20:22. Its key is
    SHA256:RF6S9qwiJ6LxTy//HZBtZ73lc0wqHe1n2lY3a7eB/G4
    Is that right (yes/no)? yes
    Password:
    CONNECT 19200
    pi@raspberrypi:~ $

*Hush* is for SSH.

> **An early version.** The modem works: its serial port is tested at every speed from 300 to 115200
> baud, on an ESP-01 connected to a computer. It has logged in from a real C64 with a computer passing the
> bytes on; wiring it to one directly is not tried yet.
> Nobody outside the project has reviewed its security.

## Features

- **SSH** to ordinary OpenSSH servers, with a password or with the modem's own key. A login takes
  0.8 seconds.
- **TLS 1.3**, and 1.2 for older servers, checked against the 113 authorities that Mozilla trusts.
- **`AT$GET`** fetches a page or file over `https` with one command, following redirects.
- **Plain connections** for BBSes, with telnet negotiation.
- **Full speed at 19200 baud**, with nothing lost in long output. 300 to 115200 baud can be chosen,
  and a slow C64 can pause the modem with Control-S and Control-Q.
- **Signed updates over WiFi**: only firmware from its own maker is installed.
- **It fits the smallest ESP8266 board**, the ESP-01 with 1MB of flash.

## Start here

**[The user guide](HUSHWIFI.md)** has everything: what to buy, how to install, connecting a C64, the
messages, and what to do when something goes wrong. In short:

1. Download the firmware, `ESP-HushWiFi-….bin`, from the [latest release](https://github.com/benb123/ESP-HushWifi/releases/latest)
   (or [build it yourself](HUSHWIFI.md#build-it-yourself)).
2. Write it to the board with `esptool` ([how](HUSHWIFI.md#install-the-firmware)).
3. Open a terminal program at 19200 baud, type `AT$WIFI` and choose your network.
4. `ATDT ssh:you@your-computer`

**The chip works at 3.3V.** Never connect it straight to a C64: see
[the wiring](HUSHWIFI.md#connect-it-to-a-c64).

## Commands

| Command | Does |
|---|---|
| `AT` | Answers `OK` |
| `AT?` | Shows the commands |
| `ATI` | Shows the version, the network, the signal and the free memory |
| `AT$WIFI` | Chooses a network |
| `ATDT ssh:user@host[:port]` | Logs in with SSH |
| `ATDT tls:host[:port]` | Makes a TLS connection |
| `ATDT host[:port]` | Makes a plain connection |
| `AT$GET=https://host/page` | Fetches a page or file, also with `http://` |
| `+++` | Back to commands without hanging up |
| `ATO` | Goes on with the connection |
| `ATH` | Hangs up |
| `AT$KEY` | Shows the modem's public key, for `authorized_keys` |
| `AT$HOSTS` | Lists the servers it knows |
| `AT$FORGET=host:port` | Forgets a server |
| `AT$BAUD=n` | Changes the speed, 300 to 115200 |
| `AT$FLOW=1`, `AT$FLOW=0` | Lets the C64 pause the modem with Control-S and Control-Q, or not |
| `ATE0`, `ATE1` | Does not show, or shows, the commands you type |
| `AT$UPDATE=http://host/hushwifi.bin` | Installs new firmware over WiFi |
| `AT$UPDATE` | Waits for new firmware on the cable |
| `AT$FACTORY` | Erases the settings and keys |

## What it does not do

- No incoming connections, and one connection at a time.
- No file transfer or port forwarding over SSH.
- No hardware flow control (RTS/CTS) yet, only Control-S and Control-Q.
- **No ESP32 version yet.** The SSH and TLS libraries are plain C and should move easily; the modem
  program itself uses the ESP8266's own libraries.

## What is in here

    HUSHWIFI.md   the user guide
    esp8266/      the modem's firmware, its tools and its tests
    ssh/          a small SSH client library: see LIBRARY.md
    tls/          a small TLS 1.3 client library, and a fast check of P-384 signatures
    cli/          both libraries as commands for a Mac or Linux computer
    arm/          the SSH library on an emulated microcontroller, to measure its memory
    test.sh       runs the tests

The libraries have no sockets and no heap, so they can go into other firmware too.
[LIBRARY.md](LIBRARY.md) describes them.

## Tests

    ./test.sh            # everything that needs no modem
    ./test.sh PORT       # a real modem on that serial port

The first one runs the SSH library against OpenSSH and the TLS library against OpenSSL, with the
compiler's memory checks on. Most of it is hostile: bytes changed on the way, lines cut at any
place, servers that skip their certificate or sign with the wrong key, and hundreds of randomly
damaged messages. The second one covers logins, long output, web pages, public servers and
updates that must be refused.

## Thanks

This project stands on other people's work:

- **Thomas Pornin** for [BearSSL](https://www.bearssl.org), whose cryptography and certificate checks
  are inside the modem. Hardly any other library would fit.
- **Andrew Moon** for [poly1305-donna](https://github.com/floodyberry/poly1305-donna).
- **Daniel J. Bernstein** and his colleagues for Curve25519, ChaCha20 and Poly1305, which are fast even on
  a chip like this one.
- **Everyone behind the [Arduino core for the ESP8266](https://github.com/esp8266/Arduino)**, and
  **Earle F. Philhower, III** in particular for bringing BearSSL to it, with the second stack that makes
  this possible in so little memory.
- **Mozilla** for its list of certificate authorities, and **Daniel Stenberg** and the curl project for
  publishing it in a handy form.
- **The OpenSSH and OpenSSL projects**, **Ron Frederick** for
  [AsyncSSH](https://github.com/ronf/asyncssh) and the authors of Python's
  [cryptography](https://cryptography.io), which the tests rely on.
- **[badssl.com](https://badssl.com)** for a set of servers that are wrong in every useful way.
- **The authors of the WiFi modems that came before** for the C64 and other old computers. None of their
  code is used here, but they showed how useful such a modem is.

Written by benb123 with Claude, Anthropic's AI model, as part of the Chimera-64 project.

## Licence

[MIT](LICENSE), except `esp8266/certs.h`, which is made from Mozilla's list and is under the
[Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/). BearSSL (MIT) and poly1305-donna (MIT or
public domain) are fetched when you build.
