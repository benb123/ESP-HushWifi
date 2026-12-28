#!/bin/sh
# build.sh             the WiFi modem, for an ESP8266 with 1MB of flash or more
# build.sh sshbench    the speed and memory test without WiFi
# It uses the Arduino tools with the esp8266 boards installed.
# Arduino wants one folder without include paths, so the needed files are gathered in one.
set -e
cd "$(dirname "$0")/.."
./getdeps.sh
CLI=${ARDUINO_CLI:-"/Applications/Arduino IDE.app/Contents/Resources/app/lib/backend/resources/arduino-cli"}
name=${1:-modem}
dir=build/esp8266/$name; rm -rf "$dir"; mkdir -p "$dir/src"
B=deps/bearssl/src
cp esp8266/$name.ino "$dir/"
donna='deps/donna/poly1305-donna.h deps/donna/poly1305-donna-16.h'
(echo '#define POLY1305_16BIT'; cat deps/donna/poly1305-donna.c) > "$dir/src/poly1305-donna.c"
if [ "$name" = modem ]; then
    # TLS uses the BearSSL of the Arduino core, so SSH does too: one copy, its tables in flash
    cp esp8266/update_key.h esp8266/certs.h esp8266/board.h esp8266/tls12.h "$dir/"
    cp ssh/ssh.h $donna tls/p384.c tls/p384.h tls/p384_table.h tls/ecdsa.c tls/tls13.c tls/tls13.h "$dir/src/"
    echo '#include <bearssl/bearssl.h>' > "$dir/src/bearssl.h"
    (echo '#define SSH_SYSTEM_BEARSSL'; cat ssh/ssh.c) > "$dir/src/ssh.c"
else
    cp ssh/ssh.c ssh/ssh.h deps/bearssl/inc/*.h $B/inner.h $B/config.h $donna "$dir/src/"
    for f in codec/ccopy codec/dec32be codec/enc32be ec/ec_c25519_m15 ec/ec_keygen ec/ec_p256_m15 ec/ec_pubkey ec/ec_secp256r1 \
             ec/ec_secp384r1 ec/ec_secp521r1 ec/ecdsa_i15_bits hash/sha2small int/i15_add int/i15_bitlen int/i15_decmod int/i15_decode \
             int/i15_encode int/i15_fmont int/i15_iszero int/i15_modpow int/i15_montmul int/i15_muladd int/i15_ninv15 int/i15_rshift \
             int/i15_sub int/i15_tmont mac/hmac rand/hmac_drbg symcipher/chacha20_ct; do cp "$B/$f.c" "$dir/src/"; done
    cp $B/ec/ecdsa_i15_vrfy_raw.c "$dir/src/vrfy_raw.h"; cp $B/ec/ecdsa_i15_sign_raw.c "$dir/src/sign_raw.h"
    sed 's#ec/ecdsa_i15_vrfy_raw.c#vrfy_raw.h#; s#ec/ecdsa_i15_sign_raw.c#sign_raw.h#' ssh/ecdsa256.c > "$dir/src/ecdsa256.c"
fi
"$CLI" compile -b esp8266:esp8266:generic:eesz=1M,FlashMode=dout,ResetMethod=ck,xtal=160 --output-dir build/esp8266/out "$dir"
if [ "$name" = modem ] && [ -f "${HUSHWIFI_KEY:-$HOME/.hushwifi/signing.pem}" ]; then
    python3 esp8266/sign.py build/esp8266/out/modem.ino.bin build/esp8266/out/hushwifi.bin
fi
