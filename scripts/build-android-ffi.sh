#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NDK_HOME="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-${ANDROID_NDK_LATEST_HOME:-}}}"
if [[ -z "$NDK_HOME" || ! -d "$NDK_HOME" ]]; then
  echo "ANDROID_NDK_HOME / ANDROID_NDK_ROOT / ANDROID_NDK_LATEST_HOME must point to a valid Android NDK." >&2
  exit 1
fi

PROFILE="debug"
CARGO_FLAGS=(--locked -p localpass-core-ffi)
if [[ "${1:-}" == "--release" ]]; then
  PROFILE="release"
  CARGO_FLAGS+=(--release)
fi

PREBUILT_DIR="$(find "$NDK_HOME/toolchains/llvm/prebuilt" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
BIN_DIR="$PREBUILT_DIR/bin"

export RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"

build_target() {
  local rust_target="$1"
  local abi="$2"
  local clang_name="$3"
  local env_var="$4"

  local linker="$BIN_DIR/$clang_name"
  if [[ ! -x "$linker" ]]; then
    echo "Missing NDK linker: $linker" >&2
    exit 1
  fi

  export "$env_var=$linker"
  (cd "$REPO_ROOT" && cargo build "${CARGO_FLAGS[@]}" --target "$rust_target")
  mkdir -p "$REPO_ROOT/android/app/src/main/jniLibs/$abi"
  cp "$REPO_ROOT/target/$rust_target/$PROFILE/liblocalpass_core_ffi.so" \
     "$REPO_ROOT/android/app/src/main/jniLibs/$abi/liblocalpass_core_ffi.so"
  echo "Installed $abi/liblocalpass_core_ffi.so"
}

build_target "aarch64-linux-android" "arm64-v8a" "aarch64-linux-android29-clang" "CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER"
build_target "x86_64-linux-android" "x86_64" "x86_64-linux-android29-clang" "CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER"
