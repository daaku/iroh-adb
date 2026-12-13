#!/bin/sh
# Builds build/iroh-adb.apk (arm64-v8a and armeabi-v7a) with the bare SDK
# tools: no Gradle, no Android libraries. The tunnel (main.rs) is built per ABI
# with the NDK's clang, as ring has C in it, and packed as lib/<abi>/libiroh_adb.so.
#   ./build.sh                  build for phones and TVs, 64 and 32-bit ARM
#   ABIS=x86_64 ./build.sh      build for other ABIs (build/iroh-adb-<abis>.apk)
#   ./build.sh install          build for the connected device's ABI, adb install -r, and open it
# The computer's side is a plain cargo build: cargo install --path .
# Signs with ~/.android/debug.keystore, unless KEYSTORE names a release keystore,
# with its password in KEYSTORE_PASS and the key's alias in KEY_ALIAS (default iroh-adb).
set -eu
cd "$(dirname "$0")"
[ -n "${ABIS:-}" ] && ABIS_SET=1

PKG=org.daaku.irohadb
SDK=${ANDROID_HOME:-$HOME/Android/Sdk}
ADB=${ADB:-$SDK/platform-tools/adb}

[ -n "${JAVA_HOME:-}" ] || { [ -d "$HOME/Android/jdk" ] && export JAVA_HOME="$HOME/Android/jdk"; }
[ -n "${JAVA_HOME:-}" ] && export PATH="$JAVA_HOME/bin:$PATH"
BT=$SDK/build-tools/$(ls "$SDK/build-tools" | sort -V | tail -1)
JAR=$SDK/platforms/$(ls "$SDK/platforms" | sort -V | tail -1)/android.jar
NDK=${ANDROID_NDK_HOME:-$SDK/ndk/$(ls "$SDK/ndk" | sort -V | tail -1)}
LLVM=$(echo "$NDK"/toolchains/llvm/prebuilt/*/bin)
MIN_SDK=26
TARGET_SDK=36
VERSION_CODE=$(( $(date +%s) / 60 ))
VERSION=$(git describe --tags --always --dirty 2>/dev/null || echo dev)
if [ -n "${KEYSTORE:-}" ]; then
  KS=$KEYSTORE
  : "${KEYSTORE_PASS:?KEYSTORE_PASS is the keystore's password}"
  KEY_ALIAS=${KEY_ALIAS:-iroh-adb}
else
  KS=$HOME/.android/debug.keystore
  export KEYSTORE_PASS=android
  KEY_ALIAS=androiddebugkey
fi

ABIS=${ABIS:-arm64-v8a armeabi-v7a}
if [ "${1:-}" = install ] && [ -z "${ABIS_SET:-}" ]; then
  # Many TVs run a 32-bit userspace on a 64-bit CPU: this is what they run.
  ABIS=$("$ADB" shell getprop ro.product.cpu.abi | tr -d '\r')
fi
if [ "$ABIS" = "arm64-v8a armeabi-v7a" ]; then
  OUT=build/iroh-adb.apk
else
  OUT=build/iroh-adb-$(echo $ABIS | tr ' ' '+').apk
fi

rm -rf build/gen build/classes build/dex build/lib build/*.zip build/unsigned.apk build/aligned.apk
mkdir -p build/gen build/classes build/dex

for abi in $ABIS; do
  case $abi in
    arm64-v8a) target=aarch64-linux-android; cc=aarch64-linux-android$MIN_SDK-clang ;;
    armeabi-v7a) target=armv7-linux-androideabi; cc=armv7a-linux-androideabi$MIN_SDK-clang ;;
    x86_64) target=x86_64-linux-android; cc=x86_64-linux-android$MIN_SDK-clang ;;
    x86) target=i686-linux-android; cc=i686-linux-android$MIN_SDK-clang ;;
    *) echo "unknown ABI $abi" >&2; exit 1 ;;
  esac
  t=$(echo $target | tr a-z- A-Z_)
  env "CC_$target=$LLVM/$cc" "AR_$target=$LLVM/llvm-ar" "CARGO_TARGET_${t}_LINKER=$LLVM/$cc" \
    cargo build --release --quiet --target $target
  mkdir -p build/lib/$abi
  cp target/$target/release/iroh-adb build/lib/$abi/libiroh_adb.so
done

"$BT/aapt2" compile --dir res -o build/res.zip
"$BT/aapt2" link -I "$JAR" --manifest AndroidManifest.xml --java build/gen \
  --min-sdk-version $MIN_SDK --target-sdk-version $TARGET_SDK \
  --version-code "$VERSION_CODE" --version-name "$VERSION" \
  -o build/unsigned.apk build/res.zip

javac -Xlint:all,-options,-serial -Werror --release 17 -classpath "$JAR" -d build/classes $(find src build/gen -name '*.java')
"$BT/d8" --release --min-api $MIN_SDK --lib "$JAR" --output build/dex \
  $(find build/classes -name '*.class')
(cd build/dex && zip -q ../unsigned.apk classes.dex)
(cd build && zip -q -r unsigned.apk lib)

if [ -z "${KEYSTORE:-}" ] && [ ! -f "$KS" ]; then
  mkdir -p "$(dirname "$KS")"
  keytool -genkeypair -keystore "$KS" -storepass android -keypass android \
    -alias androiddebugkey -dname "CN=Android Debug,O=Android,C=US" \
    -keyalg RSA -keysize 2048 -validity 10000 >/dev/null
fi
"$BT/zipalign" -p -f 4 build/unsigned.apk build/aligned.apk
"$BT/apksigner" -J-enable-native-access=ALL-UNNAMED sign --ks "$KS" --ks-key-alias "$KEY_ALIAS" --ks-pass env:KEYSTORE_PASS \
  --out "$OUT" build/aligned.apk
rm -f "$OUT.idsig"
echo "built $OUT ($VERSION, code $VERSION_CODE, $ABIS, $(du -h "$OUT" | cut -f1))"

if [ "${1:-}" = install ]; then
  "$ADB" install -r "$OUT"
  "$ADB" shell am start -n $PKG/.MainActivity >/dev/null
fi
