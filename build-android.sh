#!/bin/sh
# Builds the Android library module dist/android/vaultspec-drive-core: the Rust core for arm64-v8a, armeabi-v7a and
# x86_64 with its Kotlin bindings. Apps include it as source and jniLibs, as they do the account library.
set -eu
cd "$(dirname "$0")"
: "${ANDROID_NDK_HOME:=$(ls -d "$HOME"/Library/Android/sdk/ndk/* "$HOME"/Android/Sdk/ndk/* 2>/dev/null | sort -V | tail -1)}"
export ANDROID_NDK_HOME
OUT=dist/android/vaultspec-drive-core

rm -rf "$OUT" && mkdir -p "$OUT/src/main/jniLibs" "$OUT/src/main/kotlin"
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 --platform 26 -o "$OUT/src/main/jniLibs" build --release -p vaultspec-drive-ffi --lib
# Bindings come from the host build's metadata, which stripping would remove
CARGO_PROFILE_RELEASE_STRIP=false cargo build --release -p vaultspec-drive-ffi --lib
HOSTLIB=target/release/libvaultspec_drive_ffi.dylib
[ -f "$HOSTLIB" ] || HOSTLIB=target/release/libvaultspec_drive_ffi.so
cargo run --release -p vaultspec-drive-ffi --features bindgen --bin uniffi-bindgen -- generate --library "$HOSTLIB" \
  --language kotlin --config ffi/uniffi.toml --out-dir "$OUT/src/main/kotlin" >/dev/null
(cd dist/android && rm -f vaultspec-drive-core-android.zip && zip -qr vaultspec-drive-core-android.zip vaultspec-drive-core)
du -sh "$OUT/src/main/jniLibs"/*
