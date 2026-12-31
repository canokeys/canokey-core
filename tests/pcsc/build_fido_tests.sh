#!/bin/bash
# Build FIDO test tools (only runs on cache miss)
set -e

readonly LIBFIDO2_VERSION=1.17.0
readonly FIDO2_TESTS_REF=f92e8d9a7692b4a540f05f9e63b269661d667876

if [ ! -d fido2-tests ]; then
  git clone https://github.com/canokeys/fido2-tests.git
fi

if [ ! -d fido2-tests/.git ]; then
  echo "fido2-tests exists but is not a Git checkout" >&2
  exit 1
fi

if [ "$(git -C fido2-tests rev-parse HEAD)" != "${FIDO2_TESTS_REF}" ]; then
  git -C fido2-tests fetch --depth 1 origin "${FIDO2_TESTS_REF}"
  git -C fido2-tests checkout --detach FETCH_HEAD
fi

if [ ! -d libfido2 ]; then
  git clone --depth 1 --branch "$LIBFIDO2_VERSION" https://github.com/Yubico/libfido2.git
elif [ "$(git -C libfido2 describe --tags --exact-match HEAD 2>/dev/null)" != "$LIBFIDO2_VERSION" ]; then
  git -C libfido2 fetch --depth 1 origin "refs/tags/$LIBFIDO2_VERSION:refs/tags/$LIBFIDO2_VERSION"
  git -C libfido2 checkout --detach "$LIBFIDO2_VERSION"
fi
cmake -S libfido2 -B libfido2/build -DUSE_PCSC=ON
cmake --build libfido2/build -j2
