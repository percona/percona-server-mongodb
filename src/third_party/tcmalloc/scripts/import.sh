#!/bin/bash
# Downloads and imports tcmalloc

set -euo pipefail
IFS=$'\n\t'

set -vx

VERSION=20230227-snapshot-093ba93c
LIB_GIT_REVISION=mongo-20240522
LIB_GIT_REPO=git@github.com:mongodb-forks/tcmalloc.git

DEST_DIR=$(git rev-parse --show-toplevel)/src/third_party/tcmalloc
PATCH_DIR=$(git rev-parse --show-toplevel)/src/third_party/tcmalloc/patches
if [[ -d $DEST_DIR/dist ]]; then
    echo "You must remove '$DEST_DIR/dist' before running $0" >&2
    exit 1
fi

git clone --branch $LIB_GIT_REVISION --depth 1 $LIB_GIT_REPO $DEST_DIR/dist
pushd $DEST_DIR/dist
git apply $PATCH_DIR/*.patch
find . -mindepth 1 -maxdepth 1 -name ".*" -exec rm -rf {} \;
rm -rf ci
rm -rf docs
find tcmalloc -type d -name "testdata" -prune -exec rm -rf {} \;
popd
