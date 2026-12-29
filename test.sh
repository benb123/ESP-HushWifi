#!/bin/sh
# test.sh              all the tests that need no modem: about a minute
# test.sh PORT         the tests of a real modem on that serial port: about ten minutes. This installs
#                      the current build over WiFi first, so it needs your signing key on the modem.
# CHIP=esp32 test.sh PORT   the same for an ESP32
# Needs python3, OpenSSH's sshd and openssl 3 or newer. The memory test also needs the ARM compiler
# (ARM_TOOLS=its bin folder) and qemu-system-arm; without them it is skipped.
cd "$(dirname "$0")" || exit 1
PY=build/venv/bin/python
if [ ! -x $PY ]; then python3 -m venv build/venv && $PY -m pip install -q -r requirements.txt || exit 1; fi
bad=0
if [ $# -gt 0 ]; then
    mkdir -p build/test/modem
    for t in updatetest speedtest flowtest selecttest gettest tlstest; do echo "--- $t"; $PY esp8266/$t.py "$1" || bad=1; done
    echo "--- modemtest"; $PY esp8266/modemtest.py "$1" build/test/modem || bad=1
else
    ./build.sh san || exit 1
    ./build.sh arm > build/arm.txt 2>&1 || echo "no ARM build: see build/arm.txt"
    out=build/test/results; mkdir -p $out
    run() { n=$1; shift; "$@" > $out/$n.txt 2>&1 || echo "$n" >> $out/failed; }
    rm -f $out/failed
    # Four groups at once; those of test.py each have their own folder
    TESTDIR=testa run ssh1 $PY test.py openssh key_ host_key unknown_host sess micro terrapin &
    TESTDIR=testb run ssh2 $PY test.py middle password hostile bad_login no_common forged not_an keepalive &
    run tls13 $PY -W ignore tls/test13.py &
    run p384 $PY tls/test384.py 15 &
    wait
    for n in ssh1 ssh2 tls13 p384; do echo "--- $n"; cat $out/$n.txt; done
    if [ -f $out/failed ]; then bad=1; echo "FAILED: $(tr '\n' ' ' < $out/failed)"; fi
fi
[ $bad = 0 ] && echo "All tests passed"
exit $bad
