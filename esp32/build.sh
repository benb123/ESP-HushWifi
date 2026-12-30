#!/bin/sh
# build.sh [CHIP]      the WiFi modem for an ESP32 with 4MB of flash or more; CHIP: esp32 (as it is
#                      without one), esp32s3 or esp32c3
# It uses the Arduino tools with the esp32 boards installed. The program is esp8266/modem.ino.
set -e
cd "$(dirname "$0")/.."
./getdeps.sh
CLI=${ARDUINO_CLI:-"/Applications/Arduino IDE.app/Contents/Resources/app/lib/backend/resources/arduino-cli"}
chip=${1:-esp32}
dir=build/$chip/modem; out=build/$chip/out; rm -rf "$dir"; mkdir -p "$dir/src/bearssl" "$out"
cp esp8266/modem.ino esp8266/update_key.h esp8266/certs.h esp32/board.h esp32/tls12.h "$dir/"
cp ssh/ssh.h deps/donna/poly1305-donna.h deps/donna/poly1305-donna-16.h tls/p384.c tls/p384.h tls/p384_table.h tls/ecdsa.c tls/tls13.c tls/tls13.h "$dir/src/"
(echo '#define POLY1305_16BIT'; cat deps/donna/poly1305-donna.c) > "$dir/src/poly1305-donna.c"
(echo '#define SSH_SYSTEM_BEARSSL'; cat ssh/ssh.c) > "$dir/src/ssh.c"
# This core has no BearSSL: ours, all in one folder. tls/ecdsa.c takes the place of one of its files
echo '#include "bearssl/bearssl.h"' > "$dir/src/bearssl.h"
cp deps/bearssl/inc/*.h deps/bearssl/src/inner.h deps/bearssl/src/config.h "$dir/src/bearssl/"
(cd deps/bearssl/src; find . -name '*.c' | grep -v 'ssl_server\|/ecdsa_i15_vrfy_asn1') | sed 's#^\./##' | while read -r f; do
    cp "deps/bearssl/src/$f" "$dir/src/bearssl/$(echo "$f" | tr / _)"
done
python3 esp32/dynamic.py "$dir/src/bearssl/x509_x509_minimal.c"
# Without this, the names of folders on this computer end up in the firmware. --clean: they would
# also come from the Arduino library as it was built before
hide="-fmacro-prefix-map=$HOME=."
"$CLI" compile --clean -b "esp32:esp32:$chip:PartitionScheme=min_spiffs" --build-property "compiler.c.extra_flags=$hide" \
    --build-property "compiler.cpp.extra_flags=$hide" --warnings default --output-dir "$out" "$dir"
if [ -f "${HUSHWIFI_KEY:-$HOME/.hushwifi/signing.pem}" ]; then
    python3 esp8266/sign.py "$out/modem.ino.bin" "$out/hushwifi-$chip.bin"
fi
