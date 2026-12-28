#!/bin/sh
# Fetches the two crypto libraries at fixed commits into deps/ (not kept in git).
# Both are MIT licensed or public domain.
set -e
cd "$(dirname "$0")"
get() {   # folder, commit, url
    if [ "$(git -C "deps/$1" rev-parse HEAD 2>/dev/null)" != "$2" ]; then
        rm -rf "deps/$1"; mkdir -p deps
        git clone -q "$3" "deps/$1"
        git -C "deps/$1" checkout -q "$2"
    fi
}
get bearssl 7bea48e5e850ab4cafbe68d3765cdaba13a86d6f "${BEARSSL_URL:-https://www.bearssl.org/git/BearSSL}"
get donna e6ad6e091d30d7f4ec2d4f978be1fcfcbce72781 "${DONNA_URL:-https://github.com/floodyberry/poly1305-donna}"
