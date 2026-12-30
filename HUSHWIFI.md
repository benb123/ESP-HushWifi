# ESP-HushWiFi

**A WiFi modem that speaks SSH, for anything with a serial port.** Put this firmware on an ESP8266, a
WiFi board that costs a few dollars, and an old computer or a terminal can log in to a Linux computer,
a Mac or a Raspberry Pi over an encrypted connection:

    ATDT ssh:pi@192.168.1.20

The modem does all the encryption, so the device needs nothing special: any terminal program that can
use a Hayes modem will do. It makes plain connections too, for bulletin boards, and TLS ones, as for
`https`.

> **This is an early version.** It has been tested on one ESP8266, an ESP-01, with a computer on its
> serial port: over WiFi it logs in to a real OpenSSH server in under a second, and passes long
> output at the full 19200 baud without losing a byte. Its serial port works at every speed from 300 to
> 115200 baud. Nobody outside the project has reviewed the security. Try it at home first.

> **On an ESP32** everything here applies too, except for what [its own page](esp32/README.md) says.
> Installing is different.

**Contents:** [What you need](#what-you-need) · [Install](#install-the-firmware) ·
[Join your WiFi](#join-your-wifi) · [Log in with SSH](#log-in-with-ssh) ·
[Log in without a password](#log-in-without-a-password) · [Wiring](#connect-it-to-your-device) ·
[Plain connections](#plain-connections) · [TLS connections](#tls-connections) ·
[Fetch a page](#fetch-a-page) · [Commands](#commands) · [Messages](#messages) ·
[Updates](#updates) · [Problems](#when-something-goes-wrong) · [Security](#how-safe-is-it) · [Limits](#limits) ·
[Build it yourself](#build-it-yourself)

## What you need

- **An ESP8266 board with 1MB of flash or more.** An ESP-01, a D1 mini or a NodeMCU will do.
  A D1 mini or NodeMCU is easier: it has its own USB port and power supply.
- **For an ESP-01, a USB adapter** made for it, ideally with a programming switch or button.
- **A computer** to install the firmware from. After that the modem works by itself.
- **A 2.4GHz WiFi network.** The ESP8266 cannot see 5GHz networks.
- **A server to log in to**, with OpenSSH 9.6 or newer. Many Linux systems have the needed
  protection in older versions too.

## Install the firmware

You need the firmware, `ESP-HushWiFi-1.8.bin` or newer, from the [latest release](https://github.com/benb123/ESP-HushWifi/releases/latest)
(or [build it](#build-it-yourself): it is then called `modem.ino.bin`), and Espressif's `esptool`, version 4:

    pip install "esptool<5"

**1. Find the port.** Plug the board in and look for a new serial port:

| | Command | Typical name |
|---|---|---|
| Mac | `ls /dev/cu.usb*` | `/dev/cu.usbserial-1130` |
| Linux | `ls /dev/ttyUSB*` | `/dev/ttyUSB0` |
| Windows | Device Manager, under Ports | `COM3` |

**2. Put the board in programming mode.**

- **D1 mini, NodeMCU:** nothing to do.
- **ESP-01:** unplug it. Set the adapter's switch to PROG, or hold its button, or join GPIO0 to GND.
  Then plug it in. The chip only looks at GPIO0 as it starts, so it has to be done in this order.

**3. Write it.** Use your own port name:

    esptool.py --port /dev/cu.usbserial-1130 --baud 115200 write_flash --flash_mode dout --flash_size detect 0 ESP-HushWiFi-1.8.bin

For an ESP-01 on an adapter without automatic reset, add `--before no_reset` in front of
`write_flash`. If `esptool` then fails, plug the chip in again before the next try: such an adapter
allows one conversation each time.

This replaces whatever was on the board.

**4. Start it.** Unplug the board, **set the adapter's switch back to UART** (or remove the jumper) and
plug it in. With the switch still on PROG the modem stays completely silent.

## Join your WiFi

You can do this on your device, or on a computer with any serial terminal at **19200 baud, 8 data
bits, no parity, 1 stop bit**. On a Mac or Linux computer:

    screen /dev/cu.usbserial-1130 19200

(To leave `screen`: Ctrl-A, then K, then Y.)

Press Return, type `AT$WIFI`, and answer with the number or the name of your network. The password
is not shown while you type:

    AT$WIFI
    Looking for networks...
    1  HomeNet  -52
    2  Neighbours  -80
    Number or name: 1
    Password:
    Connecting..
    192.168.1.57
    OK

The number after each name is the signal: -50 is strong, -80 is weak. The modem remembers the
network and joins it by itself each time it starts. For a network without a password, just press
Return.

## Log in with SSH

    ATDT ssh:user@host
    ATDT ssh:user@host:2222

`user` is your name on the server, up to 32 characters. `host` is its address or name.

**The first time, check the server.** The modem shows the server's key and asks:

    First connection to 192.168.1.20:22. Its key is
    SHA256:RF6S9qwiJ6LxTy//HZBtZ73lc0wqHe1n2lY3a7eB/G4
    Is that right (yes/no)?

To see the true one, run this on the server and compare:

    ssh-keygen -lf /etc/ssh/ssh_host_ecdsa_key.pub

After `yes` the modem remembers it. If the key is ever different, it refuses to connect: see
[Problems](#when-something-goes-wrong).

Then type your password, which is not shown. You have three tries. `CONNECT 19200` means that
you are in. To leave, type `exit`.

**Terminal settings.** The modem tells the server that it has a VT100 with 80 columns and 24 lines.
If your terminal program shows 40 columns, type this on the server after logging in:

    stty cols 40 rows 25

Use a terminal program in **ASCII or VT100 mode**, or passwords and names with capital letters may
come out wrong.

## Log in without a password

The modem can have a key of its own, which is safer than a password.

1. Type `AT$KEY`. The first time, the modem makes a key. It then shows one long line that starts
   with `ecdsa-sha2-nistp256`.
2. On the server, add that line to the file `~/.ssh/authorized_keys`. It must stay **one** line. It
   is easiest to copy with the modem connected to a computer.
3. Dial as before. The modem tries its key first, and asks for a password only if the key is
   refused.

Anyone who has the modem can then log in as you. If it is lost, delete that line on the server.

## Connect it to your device

> The ESP8266 works at **3.3V**. Many serial ports use higher voltages, which can destroy it. Find out
> which kind yours is. These connections follow the usual standards, but have not been
> tested with this firmware yet: our tests used a USB adapter.

| Your device's serial port | What goes in between |
|---|---|
| 3.3V logic: most newer microcontrollers, a Raspberry Pi | Nothing: join the pins |
| 5V logic: many older boards and computers | A logic level converter, 3.3V to 5V |
| RS-232: a 9 or 25 pin plug, up to 15V either way | A **MAX3232** module, run at 3.3V |

**What to join.** Each side's output goes to the other's input:

| Device | | ESP8266 |
|---|---|---|
| Sends (TX) | → converter, if any → | RX |
| Receives (RX) | ← converter, if any ← | TX |
| GND | | GND |

**On a 9 pin RS-232 plug** of a computer, pin 3 sends, pin 2 receives and pin 5 is GND. Many terminal
programs also wait for the control signals: on the computer's plug, join 7 to 8, and join 1, 4 and 6
together.

**Speed.** Set the modem to what your device can keep up with, for example `AT$BAUD=1200`.

**Power.** The ESP8266 takes short bursts of more than 300mA. Few serial ports can give
that much, so do not power it from there. Give it its own USB supply, or a 3.3V regulator for 500mA or
more, and join the grounds.

**ESP-01 pins**, seen from the side with the chips, antenna at the top:

            antenna
      GND  GPIO2  GPIO0  RX
      TX   EN     RST    VCC (3.3V only)

EN must be connected to 3.3V. Check the markings on yours, as drawings of this board are often
seen from the other side.

## Plain connections

    ATDT bbs.example.com:6400
    ATDT 192.168.1.30

Without a port number the modem uses 23, and answers the telnet negotiation that servers there
expect. On other ports every byte passes through unchanged. Plain connections are not encrypted.

## TLS connections

TLS is the encryption that web servers use for `https`. The modem uses TLS 1.3, and 1.2 with servers
that do not have it:

    ATDT tls:example.com
    ATDT tls:example.com:8443

Without a port number the modem uses 443. It encrypts, and checks that the server is the one you
named. The program on your device has the simple part: after `CONNECT` it sends and receives plain text.
You can try it by hand. End each line with **Ctrl-J, not Return**, as web servers want a line feed,
and press Ctrl-J once more at the end. You do not see what you type:

    GET / HTTP/1.1
    Host: example.com
    Connection: close

The page comes back as the server sends it, headers and HTML included. To fetch
a web page there is an easier way, [below](#fetch-a-page). It also suits BBSes and other services that offer TLS.

**It needs the internet**, for the time as well as the server: certificates have dates, and the modem
has no clock of its own. It gets the time after joining the WiFi.

**Which servers work.** Those with a certificate from one of the 113 authorities that Mozilla trusts
for web sites, and with TLS 1.3 or 1.2. That is nearly every public server. A server at home with a
certificate that it made itself is refused; use SSH for that one.

**How long it takes.** 1 to 2.5 seconds to connect with TLS 1.3, and up to 4 with 1.2. About 14KB of memory stay
free while connected. `ATI`, after `+++`, tells you which version is in use.

## Fetch a page

    AT$GET=https://example.com/file

fetches one page or file and hangs up. The modem does the web server's side of the talking, so
your device gets only the contents:

    HTTP 200, 1256 bytes
    CONNECT 19200
    ...the contents...
    OK

- Both `https://` and `http://` work. Without either, the modem uses `https`.
- `OK` at the end means that all of it came. `NO CARRIER` means that it was cut off.
- If the page has moved, the modem follows, up to five times, but never from `https` to `http`.
- **Control-C** stops it.
- A web page comes as HTML, codes and all: the modem is not a browser. It suits text files, programs
  and services that answer in plain text.

**For programmers.** The contents start right after the line end of `CONNECT`, unchanged, every byte
value included. Then come CR LF, `OK` and CR LF. Some servers do not tell the size in advance; the
first line is then just `HTTP 200`. Any status outside 200 to 299 gives `HTTP 404`, for example, and
`ERROR`, without contents. Choose a [speed](#commands) that your
program can keep up with, or use [flow control](#flow-control). The whole command can be 249 characters long.

## Commands

Capital letters do not matter in commands. They do in user names and passwords.

| Command | Does |
|---|---|
| `AT` | Answers `OK` |
| `AT?` | Shows the commands |
| `ATI` | Shows the version, the network, the address and the signal |
| `AT$WIFI` | Chooses a network |
| `ATDT ssh:user@host[:port]` | Logs in with SSH (port 22) |
| `ATDT host[:port]` | Makes a plain connection (port 23) |
| `ATDT tls:host[:port]` | Makes a TLS connection (port 443) |
| `+++` | Back to commands without hanging up. Wait a second before and after |
| `ATO` | Goes on with the connection |
| `ATH` | Hangs up |
| `AT$GET=https://host/page` | Fetches a [page or file](#fetch-a-page) |
| `AT$KEY` | Shows the modem's public key, and makes one the first time |
| `AT$HOSTS` | Lists the servers it knows, 12 at most |
| `AT$FORGET=host:port` | Forgets a server |
| `AT$BAUD=n` | Changes the speed, 300 to 115200. `OK` still comes at the old speed. Remembered |
| `AT$FLOW=1`, `AT$FLOW=0` | [Flow control](#flow-control) on or off. Off at first. Remembered |
| `AT$SELECT=n` | Selects one of [four other devices](#share-the-wires), 0 to 3 |
| `AT$HIGHZ`, `AT$HIGHZ=n` | Leaves the serial port to another device, until a break |
| `AT$HIGHZGPIO=n` | Uses the serial port only while [GPIO n is LOW](#let-a-pin-decide). `OFF`: always. Remembered |
| `AT$BRKMS=n` | How long that [break](#share-the-wires) is: 1, 2, 10 or 40 ms. 10 at first. Remembered |
| `ATE0`, `ATE1` | Does not show, or shows, the commands you type |
| `AT$FACTORY` | Erases the network, its password, the key and the known servers |
| `AT$UPDATE=http://...` | Installs new firmware over WiFi: see [Updates](#updates) |
| `AT$UPDATE` | Waits for new firmware on the cable, as in programming mode. Restart the board to cancel |

Control-C cancels a question, a login or `AT$GET`.

### Flow control

A slow computer that saves to disk or scrolls a long text may lose characters. If your terminal program knows
**XON/XOFF** flow control, also called software flow control, type this on the modem and turn it on
in the program too:

    AT$FLOW=1

The program then sends Control-S when it needs a pause and Control-Q to go on. Nothing is lost: the
modem makes the server wait. You can also press the keys yourself, to stop a long text.

- **For programmers:** up to 16 bytes may still come after a Control-S. The modem never sends these two
  codes itself, so what it sends can be anything.
- **Turn it off for uploads of binary files** and for protocols such as XMODEM. The modem takes both
  codes out of what your device sends, so they do not reach the server either. Editors such as `nano`
  use them.
- **If the screen stays silent**, press Control-Q. When no connection is open, Return works too.

### Share the wires

From version 1.8, the modem can switch between up to four other devices on the same board, with two pins:

| | Select A | Select B |
|---|---|---|
| ESP8266 | GPIO0 | GPIO2 |
| ESP32 | GPIO25 | GPIO26 |
| Device 0, also after power-up | HIGH | HIGH |
| Device 1 | LOW | HIGH |
| Device 2 | HIGH | LOW |
| Device 3 | LOW | LOW |

**A device with wires of its own**, such as SPI: `AT$SELECT=1`. The modem stays in use.

**A device on the modem's serial wires:** `AT$HIGHZ=1`. The modem answers `OK`, lets go of its TX pin, ignores
what it hears, and selects the device. `AT$HIGHZ` alone does the same without changing the selection.

**To get the modem back, send a break:** hold the line LOW for 12ms or more. Most serial ports and terminal
programs can do that. The modem goes back to the device that `AT$SELECT` chose, and says `OK` at its own
speed when the break is over. A break is longer than any byte, so ordinary data does not look like one.
The modem stays on your WiFi all the time.

**The length of the break** has to suit the speed of the other device, not the modem's. `AT$BRKMS=n` sets it:

| The other device's speed | n |
|---|---|
| 300 baud and faster | 40 |
| 1200 baud and faster | 10, as it is at first |
| 9600 baud and faster | 2 |
| 19200 baud and faster, and MIDI | 1 |

Send a break at least 2ms longer than `n`.

- **Four devices** need a decoder such as half a 74HC139: Select A to its A input, Select B to its B input. Its
  outputs Y3, Y2, Y1 and Y0 are then for devices 0, 1, 2 and 3, LOW for the one in use.
- **One or two** need no extra parts if each has an enable input that works on LOW: connect it to Select A
  or Select B, and use only `1` and `2`. Then 0 is none.
- **Device 0 must not be on the serial wires**, as it is selected while the modem starts.
- **A device that is not selected must let go of the modem's TX wire**, not just be silent.
- **The selected device hears the break too.** Nearly all ignore it.
- **Fit a 10k resistor to 3.3V on both select pins.** An ESP8266 does not start with GPIO0 or GPIO2 LOW.
- **Fit about 470 ohms between the modem's TX pin and the shared wire.** The select pins may flicker while
  the chip starts, and a device could answer for a moment.
- Hang up before `AT$HIGHZ`: during a connection the answer is `ERROR`.
- **The selection is not remembered.** After a power failure the modem and device 0 are in use.

### Let a pin decide

With a wire from your board to one of the modem's free pins, the modem works like a chip with an enable input:

    AT$HIGHZGPIO=4

| GPIO4 | The modem |
|---|---|
| LOW | In use |
| HIGH, or not connected | Has let go of TX, and ignores what it hears |

**The pin has to be LOW when you type the command**, or the answer is `ERROR`. Otherwise a wrong number would
lock you out. `ATI` shows the pin, and `AT$HIGHZGPIO=OFF` goes back to using the port always.

| | Pins you can use |
|---|---|
| ESP-01 | 0 and 2 |
| Other ESP8266 boards | 0, 2, 4, 5, 12, 13 and 14 |
| ESP32 | 4, 13, 14, 15, 18, 19, 21, 22, 23, 25, 26, 27, 32 and 33 |

- **On an ESP8266, keep GPIO0 and GPIO2 HIGH while the modem starts**, or it does not start. On an ESP-01, then,
  your board has to select the modem only after that.
- **The modem says nothing by itself**: no greeting when it starts, and no `OK` when it is selected. Wait 5ms
  after you make the pin LOW, or send `AT` until it answers.
- **An open connection stays open** and goes on when the modem is selected again. Some servers hang up if that
  takes minutes.
- **Deselect it while it is quiet.** In the middle of a text, up to 128 bytes that were on their way are lost.
- **The first moments after power-up** are the exception: the chip itself uses TX before this program
  starts. The 470 ohms [above](#share-the-wires) protect the other devices.
- **A pin cannot do two things.** If it is Select A or Select B, the devices that need that one LOW
  answer `ERROR`.
- **Locked out?** Connect the pin to GND after the modem has started, and type `AT$HIGHZGPIO=OFF`.

## Messages

| Message | Means |
|---|---|
| `OK` | Done |
| `CONNECT n` | Connected; `n` is the speed between your device and the modem |
| `NO CARRIER` | The connection has ended, or was refused for the reason shown above it |
| `NO ANSWER` | No server answers at that address and port |
| `NO DIALTONE` | The modem is not on a WiFi network, also not after waiting 10 seconds |
| `ERROR` | The command is wrong, or it failed |

## Updates

The modem can fetch new firmware over WiFi, so it can stay where it is. Put the
signed file, `hushwifi.bin` from the [latest release](https://github.com/benb123/ESP-HushWifi/releases/latest), on any computer in your network. In its folder, start a small web
server:

    python3 -m http.server 8000

Then type this on the modem, with that computer's address:

    AT$UPDATE=http://192.168.1.20:8000/hushwifi.bin

It takes about 30 seconds in all, and the modem restarts by itself. The network, the key and the
known servers are kept.

**It only installs firmware signed by whoever made the firmware it is running now,** and never an
older version. So it does not matter that the file comes over plain `http`: a changed file is
refused. A download that is cut off changes nothing.

**Do not switch it off while it says `Installing`.** That is the one moment, a few seconds long,
when losing power would leave it without working firmware. The cable can then still repair it.

`Not updated: ...` tells you why it refused. If it says to unplug the modem first, do that and
repeat the command; this can happen after flashing over the cable.

## When something goes wrong

**`AT$KEY` restarts the modem.** Versions up to 1.6 had this fault. Install 1.7 or newer.

**Nothing on the screen.** On an ESP-01 adapter, check that the switch is on UART, not PROG, then
plug it in again. Check the speed: 19200 unless you changed it. Swap RX and TX. A few odd
characters when the board starts are normal: the chip greets at a speed of its own.

**`AT$WIFI` does not list my network.** It is probably 5GHz only. Turn on 2.4GHz in the router.

**`the server has no ECDSA P-256 host key`.** On the server, run `sudo ssh-keygen -A` and restart
its SSH service.

**`the server is too old (no strict key exchange)`.** Update OpenSSH on the server.

**`the server has no ChaCha20-Poly1305`** or **`no curve25519 key exchange`.** Someone removed it in
the server's settings: look at `Ciphers` and `KexAlgorithms` in `/etc/ssh/sshd_config`.

**`WARNING: ... has a different key than before`.** If you have just reinstalled the server, or it
got a new address, that is why: type `AT$FORGET=host:port` and dial again. Otherwise do not
connect: another computer may be posing as yours.

**`login refused` without asking for a password.** The server does not allow passwords
(`PasswordAuthentication no`). Use [a key](#log-in-without-a-password).

**`Not connected: the server's certificate ...`** The modem could not be sure which server this is, so
it hung up. `has expired`: the server's owner has to renew it. `is for another name`: dial the
name that is on the certificate, not the server's number. `is not from a known authority`: the
server made its own, or the modem's [list](#refresh-the-authorities) is too old.

**`Not connected: the modem could not get the time from the internet`.** The WiFi works but the
internet does not, or the router blocks NTP (UDP port 123).

**`Not connected: the server has only outdated encryption`.** The modem refuses versions and ciphers that
are no longer safe.

**`Not connected: something was changed on its way here`**, or **`the server does not have the key of its
certificate`.** Someone may be interfering with the connection. If it happens with every server,
suspect the network you are on.

**`NO ANSWER` from a `tls:` server that is there.** It may just be slow: dial again. If it never works,
there may be no TLS on that port.

**Characters are lost in long output.** The modem sends at full speed and cannot see when your device
is busy. Turn on [flow control](#flow-control) if your terminal program has it, or choose a lower speed
with `AT$BAUD`.

**The screen is full of codes like `[0;32m`.** The terminal program does not understand VT100.
Try a different one, or type `export TERM=dumb` on the server.

**`esptool` says `No serial data received`.** The chip is not in programming mode. Do step 2 of
[Install](#install-the-firmware) again, unplugging it first. If it never answers, try another
adapter: that was the cause with one of ours.

## How safe is it?

**What it protects.** Everything between the modem and the server is encrypted and checked, so
others on the WiFi or the internet can neither read nor change it. It uses the same modern methods
as OpenSSH: Curve25519, ECDSA P-256 and ChaCha20-Poly1305, with strict key exchange. The
cryptography comes from BearSSL and poly1305-donna; the SSH and TLS 1.3 code around it is new.

**What it does not protect:**

- **The cable between your device and the modem.** Your password travels over it unencrypted.
- **The modem itself.** The WiFi password and the modem's key are stored in it without encryption.
  Anyone holding it can read them. Type `AT$FACTORY` before giving it away.
- **You, if you answer `yes` without looking.** Compare the key the first time.
- **What a server learns from `AT$GET`.** Like any web program it sends its name and version, `HushWiFi`.
- **Which version of TLS is used.** Someone on the way can force 1.2 instead of 1.3. The modem's 1.2 is
  still safe, as it leaves out everything outdated.
- **Anything after the server's certificate.** `tls:` proves the server's name, not that its owner is
  honest. The modem does not check whether a certificate was withdrawn before its date.
- **Plain connections.** `ATDT host:port` is as open as it always was.

For a server on the internet, use a key, and an account that can do no harm.

## Limits

- One connection at a time, and none coming in.
- SSH gives a login shell only: no file transfer and no port forwarding.
- One choice of each cryptographic method in SSH, so very old or unusual servers do not work.
- TLS 1.3 and 1.2 only, and of 1.2 only the modern ciphers (forward secrecy, with ChaCha20 or AES-GCM).
- `AT$GET` only fetches: no forms, no log-ins, no cookies.
- No hardware flow control (RTS/CTS) yet, only [Control-S and Control-Q](#flow-control). Without either,
  your device has to keep up with the chosen speed.
- The screen size told to the server is always 80 by 24.

## Build it yourself

You need a Mac or Linux computer, `git`, and the [Arduino IDE](https://www.arduino.cc/en/software) 2
or `arduino-cli`, with the **esp8266** boards 3.1.2 installed
([how](https://arduino-esp8266.readthedocs.io/en/latest/installing.html)). Then, in this folder:

    esp8266/build.sh

On Linux, first say where the tool is: `export ARDUINO_CLI=$(which arduino-cli)`. The first time it
downloads the two cryptography libraries. The firmware is then
`build/esp8266/out/modem.ino.bin`.

**For updates over WiFi,** make your own signing key once, before the first build:

    python3 esp8266/sign.py --keygen

The build then also makes the signed `build/esp8266/out/hushwifi.bin`. Put the first one on over the
cable, as a modem with someone else's firmware, the releases' too, will refuse yours. Keep `~/.hushwifi/signing.pem`
safe and private: anyone who has it can put firmware on your modems, and without it you need the
cable. For each new version, raise `VERSION` and `BUILD` in `modem.ino`.

To update over the cable a modem that already runs this firmware, without touching GPIO0:

    python3 esp8266/flash.py PORT build/esp8266/out/modem.ino.bin

The network, the key and the known servers are kept.

### Refresh the authorities

`esp8266/certs.h` holds the authorities that `tls:` trusts. Mozilla's list changes slowly, so once or
twice a year is enough:

    curl -o cacert.pem https://curl.se/ca/cacert.pem
    python3 esp8266/gencerts.py cacert.pem

Then raise `VERSION` and `BUILD`, build, and [update](#updates) the modem. Nothing stops working on a
fixed day if you forget, but servers with newer authorities will be refused.

[LIBRARY.md](LIBRARY.md) describes the SSH and TLS libraries inside, for use in other projects. To run
the tests: `./test.sh`, and `./test.sh PORT` with a modem.

## Licence

ESP-HushWiFi is under the MIT licence. It contains
[BearSSL](https://www.bearssl.org) by Thomas Pornin (MIT) and
[poly1305-donna](https://github.com/floodyberry/poly1305-donna) by Andrew Moon (MIT or public
domain), and it is built on the Arduino core for the ESP8266, which has its own licences.

The list of authorities in `esp8266/certs.h` comes from Mozilla's CA certificate programme, by way of
[curl](https://curl.se/docs/caextract.html). That one file is under the
[Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/), which allows you to use and share it,
and to change it if you pass your changed file on under the same licence.
