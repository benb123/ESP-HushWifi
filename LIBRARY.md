# The SSH and TLS libraries

**First the SSH client; the TLS 1.3 client is [below](#the-tls-13-client).**

An SSH 2 client for small processors, meant to be added to a WiFi modem's firmware so that an old computer
with any terminal program can log in to a Linux computer. It has no sockets, no heap and no
modem commands: the firmware around it moves the bytes.

    ssh/        the library: ssh.h is the whole interface
    cli/        hushssh, the same code as a command for a Mac or Linux computer
    esp8266/    ESP-HushWiFi (modem.ino), and a speed test over the serial cable (sshbench.ino)
    tls/        the TLS 1.3 client, a quick check of P-384 signatures, and their tests
    arm/        the same code on an emulated 32 bit microcontroller, to measure memory
    test.py     the SSH tests; ./test.sh runs all of them

The finished modem is **ESP-HushWiFi**: see its [user guide](HUSHWIFI.md). This page is about the
libraries inside it.

## Try it

    ./build.sh                                  # fetches BearSSL and poly1305-donna the first time
    build/host/hushssh --keygen                  # prints a line for ~/.ssh/authorized_keys on the server
    build/host/hushssh user@host

Without a key on the server it asks for the password. `hushssh` keeps its key and the servers it
knows in `~/.hushssh`; it does not use `~/.ssh`.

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
its own, the one that the Arduino core has for BearSSL. On an ESP32
it runs on the program's own stack, of 16KB.

Over WiFi, in ESP-HushWiFi, the login takes 0.7 s from dialling to the shell at 160MHz, and
11KB of memory stay free during a session, while 17KB more are
kept aside for TLS. `esp8266/modemtest.py` tests a running modem over its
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
   terminal has taken it: that is what makes a fast server wait for a 19200 baud line.
5. Typed bytes go to `ssh_write()`, which may take only some of them.
6. The `hostkey` callback decides whether to trust the server. Store the 32 byte SHA-256 the first
   time, and refuse if it changes.

The library has no clock: the caller must give up on a server that goes quiet during login.

The line between the terminal and the modem is not encrypted, passwords included.

## Tests

    ./test.sh

They need OpenSSH's `sshd` and `qemu-system-arm`. The server runs as you, on 127.0.0.1 only, with
its own keys. Besides ordinary sessions the tests change bytes in transit, cut the line, forge key
exchanges and send malformed packets, with the compiler's memory checks on. Nobody else has
reviewed the code.

## The TLS 1.3 client

`tls/tls13.c` is a TLS 1.3 client in the same style: `tls13.h` is the whole interface, and the caller
moves the bytes. BearSSL has no TLS 1.3, but its certificate checker and its cryptography are used.

| | |
|---|---|
| Key exchange | X25519 |
| Ciphers | ChaCha20-Poly1305 and AES-128-GCM, with SHA-256 |
| Server signatures | ECDSA P-256 and P-384, RSA-PSS |
| Also | key updates, and "no" to requests for a client certificate |
| Not | session resumption, early data, client certificates, other curves |

On the ESP8266 it needs a buffer of 16,645 bytes for the longest allowed record, about 2KB of state,
and up to 5.2KB of stack during the handshake. `TLS13_OLD` means that the server has no TLS 1.3 that
suits: then use another library for 1.2, as the modem does.

    build/host/tls13 -ca cacert.pem example.com 443

`tls/test13.py` tests it against OpenSSL, with bytes changed in both directions and lines cut, and
against a server of its own that breaks the rules: no certificate, somebody else's key, a wrong
order, a weak key exchange, repeated records and randomly damaged messages.

## P-384 signatures

`tls/p384.c` verifies P-384 signatures, which most web servers' certificates now need, in 0.29 s on
the ESP8266 where BearSSL takes 1.7 s. It is fast because it does not hide its timing, so it is **only for
checking public signatures**, never for anything secret. `tls/test384.py` compares it with the
`cryptography` library.
