#!/bin/sh
# Gradle wrapper for the APK; the build is configured in build.gradle.kts.
#   ./build.sh                  build/iroh-adb.apk, arm64-v8a and armeabi-v7a
#   ABIS=x86_64 ./build.sh      build/iroh-adb-x86_64.apk, for the emulator
#   ./build.sh install          build for the connected device's ABI, install, open
# The computer's side is a plain cargo build: cargo install --path .
set -eu
cd "$(dirname "$0")"

ANDROID_HOME=${ANDROID_HOME:-$HOME/Android/Sdk}
export ANDROID_HOME
SDK=$ANDROID_HOME
ADB=${ADB:-$SDK/platform-tools/adb}
[ -n "${JAVA_HOME:-}" ] || { [ -d "$HOME/Android/jdk" ] && export JAVA_HOME="$HOME/Android/jdk"; }
[ -n "${JAVA_HOME:-}" ] && export PATH="$JAVA_HOME/bin:$PATH"

if [ "${1:-}" = install ]; then
  if [ -z "${ABIS:-}" ]; then
    # Many TVs run a 32-bit userspace on a 64-bit CPU: this is what they run.
    ABIS=$("$ADB" shell getprop ro.product.cpu.abi | tr -d '\r')
  fi
  exec ./gradlew --console=plain -Pabis="$ABIS" installAndOpen
fi
ABIS=${ABIS:-arm64-v8a armeabi-v7a}
exec ./gradlew --console=plain -Pabis="$ABIS" buildApk
