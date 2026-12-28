# A small SSH client library

An SSH 2 client for small processors, meant to be added to a WiFi modem's firmware so that a C64
with any terminal program can log in to a Linux computer. It has no sockets, no heap and no
modem commands: the firmware around it moves the bytes.

    ssh/        the library: ssh.h is the whole interface
    cli/        c64ssh, the same code as a command for a Mac or Linux computer
    esp8266/    Chimera-HushWiFi (c64modem.ino), and a speed test over the serial cable (sshbench.ino)
    tls/        a quick check of P-384 signatures for the modem's TLS, and its test
    arm/        the same code on an emulated 32 bit microcontroller, to measure memory
    test.py     the tests

The finished modem is **Chimera-HushWiFi**: see its [user guide](HUSHWIFI.md). This page is about the
library inside it.

## Try it

    ./build.sh                                  # fetches BearSSL and poly1305-donna the first time
    build/host/c64ssh --keygen                  # prints a line for ~/.ssh/authorized_keys on the server
    build/host/c64ssh user@host

Without a key on the server it asks for the password. `c64ssh` keeps its key and the servers it
knows in `~/.c64ssh`; it does not use `~/.ssh`.

## What it speaks

| | |
|---|---|
| Key exchange | curve25519-sha256, strict (protects against the Terrapin attack) |
| Server key | ecdsa-sha2-nistp256 |
| Cipher | chacha20-poly1305@openssh.com |
| Login | a P-256 key, then a password |
| Session | one shell or command, with a terminal; no forwarding, no file transfer |

There is one choice of each, so a server must offer all of them. OpenSSH does by default from
9.6, and in older versions whose distribution added strict key exchange. The server needs an
ECDSA host key (`ssh-keygen -A` makes any that are missing).

## What it needs

Measured on an ESP8266 (an ESP-01 with 1MB of flash), logging in to a real OpenSSH server with a
key and receiving 19KB. Its serial cable stood in for the network, so WiFi was **not** running:

| | 80MHz | 160MHz |
|---|---|---|
| Login, start to shell | 1.2 s | 0.7 s |
| Longest single call | 0.52 s | 0.26 s |
| Decrypting 19KB of output | 0.53 s | 0.51 s |

| | |
|---|---|
| State (`sizeof(ssh_client)`) | 4104 bytes, with 2KB receive and 1KB send buffers |
| Stack, at the deepest point | 3748 bytes (3788 on an emulated Cortex-M3) |
| Buffer for terminal output | the window: 2KB unless set otherwise |
| Program, crypto and C library included | 38KB (Cortex-M3) |

The ESP8266's ordinary stack is 4KB, too close for comfort: the test gives the client a stack of
its own, the one that the Arduino core has for BearSSL. It has not run on an ESP32.

Over WiFi, in Chimera-HushWiFi, the login takes 0.7 s from dialling to the shell at 160MHz, and
28KB of memory stay free during a session. `esp8266/modemtest.py` tests a running modem over its
serial port, against a temporary server on the computer, `esp8266/updatetest.py` its updates,
`esp8266/tlstest.py` its TLS, against public web servers, and `esp8266/gettest.py` its `AT$GET`.

`esp8266/build.sh sshbench` builds that test with the Arduino tools, and `esp8266/sshbench.py` is the
computer's end of it.

## Using it

1. `ssh_init()` with a user name, callbacks and **at least 32 bytes of true randomness**. All the
   security rests on that seed; the ESP8266's generator is only good with the radio on.
2. Give received bytes to `ssh_input()`. If it takes fewer than offered, send what
   `ssh_pending()` has and offer the rest again.
3. Send what `ssh_pending()` gives, and report it with `ssh_sent()`.
4. Terminal output arrives in the `data` callback. Report it with `ssh_consumed()` only once the
   C64 has taken it: that is what makes a fast server wait for a 19200 baud line.
5. Typed bytes go to `ssh_write()`, which may take only some of them.
6. The `hostkey` callback decides whether to trust the server. Store the 32 byte SHA-256 the first
   time, and refuse if it changes.

The library has no clock: the caller must give up on a server that goes quiet during login.

The line between the C64 and the modem is not encrypted, passwords included.

## Tests

    ./build.sh san && ./build.sh arm
    python3 -m venv venv && venv/bin/pip install asyncssh
    venv/bin/python test.py                 # or some words of test names

They need OpenSSH's `sshd` and `qemu-system-arm`. The server runs as you, on 127.0.0.1 only, with
its own keys. Besides ordinary sessions the tests change bytes in transit, cut the line, forge key
exchanges and send malformed packets, with the compiler's memory checks on. Nobody else has
reviewed the code.

`tls/p384.c` verifies P-384 signatures, which most web servers' certificates now need, in 0.29 s on
the ESP8266 where BearSSL takes 1.7 s. It is fast because it does not hide its timing, so it is **only for
checking public signatures**, never for anything secret. `tls/test384.py` compares it with the
`cryptography` library.
