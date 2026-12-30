# ESP-HushWiFi

**A WiFi modem that speaks SSH and TLS 1.3, for anything with a serial port:** old computers,
terminals, microcontrollers, laboratory instruments. It is firmware for the **ESP8266** and the
**ESP32**, WiFi chips that cost a few dollars. The modem does all the encryption, so any terminal program
that can use a Hayes modem can log in to a Linux computer:

    ATDT ssh:pi@192.168.1.20

    First connection to 192.168.1.20:22. Its key is
    SHA256:RF6S9qwiJ6LxTy//HZBtZ73lc0wqHe1n2lY3a7eB/G4
    Is that right (yes/no)? yes
    Password:
    CONNECT 19200
    pi@raspberrypi:~ $

*Hush* is for SSH.

> **An early version.** Both are tested with a computer on the serial port, at speeds from 300 to
> 115200 baud: the ESP8266 on an ESP-01, the ESP32 on one development board. Nobody outside the
> project has reviewed the security.

## Features

Both chips run the same program, with the same commands:

- **SSH** to ordinary OpenSSH servers, with a password or with the modem's own key. The modem
  remembers each server's key, and refuses a server whose key has changed.
- **TLS 1.3**, and 1.2 for older servers, checked against the 113 authorities that Mozilla trusts.
- **`AT$GET`** fetches a page or file over `https` with one command, following redirects.
- **Plain connections** for bulletin boards and other services, with telnet negotiation.
- **Any speed from 300 to 115200 baud**, with nothing lost in long output at 19200.
- **Software flow control** (XON/XOFF): a slow device can pause the modem with Control-S and Control-Q.
- **Signed updates over WiFi**: only firmware from its own maker, for its own chip, is installed.

### ESP8266 or ESP32?

| | ESP8266 | ESP32 |
|---|---|---|
| Boards | ESP-01, D1 mini, NodeMCU | Development boards with the original ESP32 |
| Flash memory needed | 1MB | 4MB |
| State | **Released** | **Trial version**: [download](https://github.com/benb123/ESP-HushWifi/releases/latest) |
| SSH, TLS, `AT$GET`, plain connections | Yes | Yes |
| Login with SSH, from dialling to the shell | 0.8 s | 0.5 s |
| Memory left during an SSH session | 10KB | 190KB |
| Updates over WiFi | Yes | Yes |
| If the power fails during an update | It may need the cable | The old firmware still runs |
| `AT$UPDATE` to wait for firmware on the cable | Yes | Not needed: `esptool` does it |
| Hardware flow control (RTS/CTS) | No | Not yet |

**Which one?** Take an ESP8266 for the smallest and cheapest modem, and one that is released: an ESP-01 is
the size of a stamp. Take an ESP32 to try the newer version, or for the room it has for what comes later.
Today both do the same things. Both use 2.4GHz WiFi only.

[esp32/README.md](esp32/README.md) has the details of the ESP32 version.

## Start here

**[The user guide](HUSHWIFI.md)** has everything: what to buy, how to install, the wiring, the
messages, and what to do when something goes wrong. In short, for an ESP8266:

1. Download the firmware, `ESP-HushWiFi-….bin` without `esp32` in its name, from the [latest release](https://github.com/benb123/ESP-HushWifi/releases/latest)
   (or [build it yourself](HUSHWIFI.md#build-it-yourself)).
2. Write it to the board with `esptool` ([how](HUSHWIFI.md#install-the-firmware)).
3. Open a terminal program at 19200 baud, type `AT$WIFI` and choose your network.
4. `ATDT ssh:you@your-computer`

**Both chips work at 3.3V.** Never connect them straight to a 5V or RS-232 port: see
[the wiring](HUSHWIFI.md#connect-it-to-your-device).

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
| `AT$FLOW=1`, `AT$FLOW=0` | Lets the terminal pause the modem with Control-S and Control-Q, or not |
| `AT$SELECT=n` | Selects one of [four other devices](HUSHWIFI.md#share-the-wires), 0 to 3 |
| `AT$HIGHZ`, `AT$HIGHZ=n` | Leaves the serial port to another device, until a break |
| `AT$HIGHZGPIO=n` | Uses the serial port only while GPIO n is LOW. `OFF`: always |
| `AT$BRKMS=n` | How long that break is: 1, 2, 10 or 40 ms |
| `ATE0`, `ATE1` | Does not show, or shows, the commands you type |
| `AT$UPDATE=http://host/hushwifi.bin` | Installs new firmware over WiFi |
| `AT$UPDATE` | Waits for new firmware on the cable |
| `AT$FACTORY` | Erases the settings and keys |

## Sharing a board with other devices

The modem can be the switch for **up to four other devices**, with nothing but two of its pins. They can have
wires of their own, such as SPI, or use the same serial wires as the modem.

    Your computer ──┬── TX, RX ──► ESP-HushWiFi ── Select A, B ──┐
                    │                                            │
                    ├── TX, RX ──► serial device ◄─── enable ────┤
                    │                                            │
                    └── SPI ─────► SPI device ◄────── enable ────┘

| To | Send | The modem |
|---|---|---|
| Use an SPI device | `AT$SELECT=2` | Selects device 2 and stays in use |
| Use a serial device | `AT$HIGHZ=1` | Selects device 1, lets go of the serial wires and stops listening |
| Get the modem back | A **break**: the line LOW for 12ms | Selects what it had before, and says `OK` |

A session with a serial device, for example:

    AT$HIGHZ=1          the modem says OK, and is off the wires
    ...                 talk to the device, at any speed
    <break>             the modem says OK, about 20ms after the break began
    ATDT bbs.example.com

**Why a break?** The modem has to know when it is meant, while the other device is sent anything at any speed.
A break holds the line LOW for longer than any byte can, so ordinary data never looks like one.
`AT$BRKMS` sets how long it has to be: 1 or 2 ms for fast devices, 40 for one at 300 baud.

**Or let a pin decide.** If your board has a wire to spare, it can do the selecting itself. After `AT$HIGHZGPIO=4`
the modem is on the serial wires only while its GPIO4 is LOW, like any chip with an enable input. It needs no
commands and no break, and lets go within 20 microseconds. An open connection waits until the modem is
selected again. This is [remembered](HUSHWIFI.md#let-a-pin-decide).

The modem stays on your WiFi all the time, and after a power failure it is the one in use.

| Device | Select A | Select B |
|---|---|---|
| 0, as at the start | HIGH | HIGH |
| 1 | LOW | HIGH |
| 2 | HIGH | LOW |
| 3 | LOW | LOW |

Select A and B are GPIO0 and GPIO2 on an ESP8266, GPIO25 and GPIO26 on an ESP32. For one or two devices, connect
each to an enable input that works on LOW. Four need a small decoder chip. The parts to add, and the
break for each speed, are in [the user guide](HUSHWIFI.md#share-the-wires).

## What it does not do

- No incoming connections, and one connection at a time.
- No file transfer or port forwarding over SSH.
- No hardware flow control (RTS/CTS) yet, only Control-S and Control-Q.

## What is in here

    HUSHWIFI.md   the user guide
    esp8266/      the modem's firmware, its tools and its tests
    esp32/        what an ESP32 needs differently: see esp32/README.md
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
- **The authors of the WiFi modems that came before** for old computers. None of their
  code is used here, but they showed how useful such a modem is.

Written by benb123 with Claude, Anthropic's AI model.

## Licence

[MIT](LICENSE), except `esp8266/certs.h`, which is made from Mozilla's list and is under the
[Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/). BearSSL (MIT) and poly1305-donna (MIT or
public domain) are fetched when you build.
