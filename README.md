# A small SSH client library

An SSH 2 client for small processors, meant to be added to a WiFi modem's firmware so that a C64
with any terminal program can log in to a Linux computer. It has no sockets, no heap and no
modem commands: the firmware around it moves the bytes.

    ssh/        the library: ssh.h is the whole interface
    cli/        c64ssh, the same code as a command for a Mac or Linux computer
    arm/        the same code on an emulated 32 bit microcontroller, to measure memory
    test.py     the tests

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

Measured on an emulated Cortex-M3 connected to a real OpenSSH server:

| | |
|---|---|
| State (`sizeof(ssh_client)`) | 4104 bytes, with 2KB receive and 1KB send buffers |
| Stack, at the deepest point | 3788 bytes |
| Buffer for terminal output | the window: 2KB unless set otherwise |
| Program, crypto and C library included | 38KB |
| Login | 51 million instructions, the longest single call 27 million |

It has **not run on an ESP8266 or ESP32 yet**. On the ESP8266:

- The ordinary stack is 4KB, so 3788 bytes fits with little to spare. Give the client a stack of
  its own, as the Arduino core does for BearSSL.
- One call during login may take long enough to upset the watchdog. Measure it first.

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
