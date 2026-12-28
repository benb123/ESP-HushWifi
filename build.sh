#!/bin/sh
# build.sh        hushssh for this computer
# build.sh san    the same with the address and undefined behaviour checks
# build.sh arm    the client on an emulated 32 bit microcontroller, to measure its memory
set -e
cd "$(dirname "$0")"
./getdeps.sh
kind=${1:-host}
out=build/$kind; mkdir -p "$out/lib"
CC=cc; AR=ar
FLAGS="-Os -DPOLY1305_16BIT -Ideps/bearssl/inc -Ideps/bearssl/src -Ideps/donna -Issh"
case $kind in
san) FLAGS="$FLAGS -g -fsanitize=address,undefined -fno-sanitize-recover=undefined";;
arm) T=${ARM_TOOLS:-/Applications/ArmGNUToolchain/13.3.rel1/arm-none-eabi/bin}
     CC=$T/arm-none-eabi-gcc; AR=$T/arm-none-eabi-ar
     FLAGS="$FLAGS -mcpu=cortex-m3 -mthumb -ffunction-sections -fdata-sections -fstack-usage";;
esac
# The libraries never change: build them once
if [ ! -f "$out/libdeps.a" ]; then
    find deps/bearssl/src -name '*.c' | grep -v '/ssl/\|/x509/\|sysrng' > "$out/files"
    echo deps/donna/poly1305-donna.c >> "$out/files"
    export CC FLAGS out
    xargs -P 8 -n 8 sh -c 'for f; do $CC $FLAGS -w -c $f -o $out/lib/$(echo $f | tr / _).o || exit 255; done' - < "$out/files"
    $AR rcs "$out/libdeps.a" "$out"/lib/*.o
fi
WARN="-Wall -Wextra -Wno-unused-parameter -Wno-unknown-pragmas"
if [ "$kind" = arm ]; then
    $CC $FLAGS $WARN -nostartfiles -specs=nano.specs -specs=nosys.specs -Wl,--gc-sections,-Map="$out/hushssh.map" -T arm/mps2.ld \
        ssh/ssh.c ssh/ecdsa256.c arm/main.c "$out/libdeps.a" -o "$out/hushssh.elf" 2>&1 | grep -v 'not implemented and will always fail\|in function\|warning: _' || true
    "$(dirname "$CC")/arm-none-eabi-size" "$out/hushssh.elf"
else
    $CC $FLAGS $WARN ssh/ssh.c ssh/ecdsa256.c cli/main.c "$out/libdeps.a" -o "$out/hushssh" &
    $CC $FLAGS $WARN -Itls tls/tls13.c tls/ecdsa.c tls/p384.c cli/tls13.c deps/bearssl/src/x509/x509_minimal.c \
        deps/bearssl/src/x509/x509_decoder.c "$out/libdeps.a" -o "$out/tls13"
    wait
fi
