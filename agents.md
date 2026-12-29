# iroh-adb agent notes

Repo overview for coding agents:

- `main.rs` is the whole Rust binary: Android `device` side (stdio JSON state
  protocol), computer `host` service, pairing (`pair`), remote pairing-code
  generation (`gen-pair`), and `wireless`.
- `adb.rs` implements just enough of adb's protocols: pairing (TLS + SPAKE2),
  adb packets, local acknowledgements (`Proxy`), and enabling `tcpip` via
  Wireless debugging.
- `src/main/kotlin/org/daaku/irohadb/` is the Android app: `TunnelService`
  runs the Rust binary as a child process, `MainActivity` renders its JSON
  state with Compose.
- `src/main/AndroidManifest.xml`, `src/main/res/`, and Gradle build the APK;
  `build.gradle.kts` also runs Cargo for the native library. `arch/PKGBUILD`
  packages the host binary.
- `.github/workflows/build.yml` builds host release binaries for Linux
  musl (x86_64/aarch64), macOS, Windows, and builds/releases the APK on tags.
- `iroh-adb.service` is the user systemd unit; it expects
  `/usr/bin/iroh-adb`.

Useful commands:

    cargo fmt
    cargo test
    cargo test -- --ignored   # needs adb; see Test below
    RUSTUP_TOOLCHAIN=1.100.1 cargo build --release  # host binary on this machine

Keep the dependency footprint small: Rust dependencies are in `Cargo.toml`;
Android uses only AndroidX/Compose packages needed by the single screen. The
app talks to the Rust child over stdin commands and one-line JSON stdout
states; see `device()` in `main.rs`.

## Build

Requirements: Rust with the Android targets (`rustup target add
aarch64-linux-android armv7-linux-androideabi`), a JDK (17+), and an Android
SDK with `build-tools`, a platform, and the NDK version in
`build.gradle.kts`. Point Gradle at the SDK with `ANDROID_HOME` or
`local.properties` (`sdk.dir=...`); AGP downloads missing SDK components when
the SDK licenses are accepted. Run Gradle with a JVM via `JAVA_HOME`/`PATH`
(or `org.gradle.java.home` in `~/.gradle/gradle.properties`).

    ./gradlew assembleRelease             # build/outputs/apk/release/iroh-adb-release.apk
    ./gradlew assembleRelease -Pabis=x86_64
    ./gradlew installRelease              # install on the connected device
    cd arch && makepkg -si                # the computer's side as an Arch package, built here

## How it works

- **Two Rust files, one binary.** `main.rs` is the device side (`iroh-adb
  device`), the computer's service (`host`), pairing (`pair`), and generating
  pairing codes from a connected device (`gen-pair`). `adb.rs`
  speaks just enough of adb's own protocols (pairing, its packets, TLS) to
  pair with Wireless debugging and ask for `tcpip:5555`, and to acknowledge
  adb's writes locally (below). The app
  packs it as `lib/<abi>/libiroh_adb.so` and runs it as a child process: it
  takes commands on stdin and prints its state as a line of JSON on stdout
  each time something changes. It exits when stdin closes, so it can't
  outlive the app. It computes the QR code too, so the app needs no QR
  library.
- **The app** is two Kotlin files: `TunnelService` runs the process and tells
  it when the network changes, and `MainActivity` draws the state with
  Compose, for remotes and touch alike. On a TV or a plugged in device the
  tunnel starts at boot and restarts if Android kills it; on battery it stays
  off until the app is opened. An update restarts it everywhere. A pairing
  code lasts 10 minutes after leaving the app, so its command can be sent to
  the computer from another one; then the tunnel stops if nothing is paired.
- **Trust** is by iroh identity, the computer's public key. A connection
  opens with one byte saying what it's for. Anyone can try to pair with a
  token; only trusted identities get to adbd. Removing a computer closes its
  connections.
- **Versions**: a connection's first stream is a hello, where each side sends
  a welcome header, a 4-byte big-endian length and then that much JSON,
  `{"version":"v0.4.1"}`, the version being Cargo.toml's. The
  host logs each device's (`krikit: connected, app v0.4.1`) and keeps the last
  one in `~/.config/iroh-adb/devices`, a line `ID PORT VERSION NAME` each. The app
  shows its own after its name, and for each computer which versions its
  connections are from: "Connected · 2 from v0.4.1, 1 from v0.4.0 · 3 adb sessions".
- **Config migrations**: `~/.config/iroh-adb/version` says which release's
  format the files there are in; without it, they're v0.3.0's. On start, the
  host, `pair`, `gen-pair` and `wireless` run each migration from a later
  release in turn,
  rewriting the `devices` file, then write the current version. A config from a
  newer iroh-adb than the one running is an error, not a guess.
- **Local acknowledgements**: without the `delayed_ack` feature, which few
  devices have, adb sends a packet and waits for the other end's OKAY before
  the next, so through a relay 400ms away a stream moves 64 KiB-1 MiB per
  400ms whatever the bandwidth. So each end of the tunnel parses adb's
  packets: one OKAYs its adb's writes at once and sends them on, up to 8 MiB
  per stream ahead; the other hands them to its adb one at a time, as adb
  expects, and its adb's OKAYs go back to make room for more. This speeds up
  every stream: installs, push, pull, logcat. Both ends need it, so it needs
  `iroh-adb/3` or newer; `/4` adds the hello. With an older device or computer
  they fall back to `iroh-adb/3`, which is 0.4.0, or `iroh-adb/2`, before it,
  which copies the bytes as they are. Anything that isn't
  plain adb, like TLS after STLS, is passed on as it is.
- **Tunnel tuning**: a 16 MiB stream receive window and 64 MiB send window,
  64 KiB copy buffers, `TCP_NODELAY`, mimalloc, and closing connections only
  after both directions finish. Peers are found through n0's DNS and, on the same network, mDNS.
  The host keeps one QUIC connection per device and opens a stream per adb
  connection. It closes the connection 30 seconds after adb last used it, so an
  unused device isn't kept awake.

## Test

    cargo test

`pair_then_tunnel_then_forget` runs a device and a computer over loopback:
pairing with a bad token, an untrusted computer, single-use tokens, two adb
sessions on one connection, half-close, and removal cutting a live connection.
`proxies_fill_a_slow_tunnel` runs both ends' proxies, between a stand-in adb
server and adbd that are as strict as adb about waiting for OKAYs, over a
tunnel with a 100ms round trip, and checks 16 MiB goes each way in well under
the 6.4s that one packet per round trip would take. The `proxy_*` tests drive
`adb::Proxy` alone, packet by packet.

    cargo test -- --ignored

checks `adb.rs` against the real adb: that its form of a public key is what
`adb pubkey` makes of `~/.android/adbkey`, and that `adb pair` pairs with its
SPAKE2, playing the device's side. adb is `$ADB`, else the SDK's.

## Machine notes (frogstar)

- The user service `iroh-adb` runs this checkout's release build via
  `~/.config/systemd/user/iroh-adb.service.d/20-dev-build.conf`, falling back
  to `/usr/bin/iroh-adb`. `/etc/systemd/user/iroh-adb.service.d/10-relay.conf`
  provides the private relay from `/etc/conf.d/iroh-relay`.
- Host cargo commands use `RUSTUP_TOOLCHAIN=1.100.1`; Gradle/Cargo Android
  builds use the default `stable` toolchain (the one with the Android targets).
- This machine has the SDK in `~/Android/Sdk` (local, gitignored
  `local.properties`) and a JDK in `~/Android/jdk` (set `JAVA_HOME` or
  `org.gradle.java.home` when invoking Gradle).
- Paired devices:
  - `krikit.localhost:5600`
  - `delorean.localhost:5601`
  - `desi.localhost:5602`
  - `emulator-5554` (when running)
- Standalone CLI commands (`pair`, `gen-pair`, `wireless`) do not inherit
  systemd's `EnvironmentFile`. If devices use the private relay, run them with
  `set -a; . /etc/conf.d/iroh-relay; set +a` or create
  `~/.config/iroh-adb/relay.env`. Otherwise they use n0's relays and time out
  reaching devices that only announce on the private relay.

## Deploying the APK

- Build with `./gradlew assembleRelease`; the APK is at
  `build/outputs/apk/release/iroh-adb-release.apk`. Use `-Pabis=x86_64` for
  an emulator build.
- Install to a device with `adb -s <serial> install -r
  build/outputs/apk/release/iroh-adb-release.apk` or `./gradlew installRelease`.
- Installing restarts the app and its tunnel. `adb install` therefore reports
  `failed to install` after ~40s even though the install succeeded. Verify with
  `adb -s <serial> shell dumpsys package org.daaku.irohadb | grep versionName=`
  and check the app process (`pidof org.daaku.irohadb`).
- Devices are not updated automatically; update each one explicitly.

## End of any code change

1. Build the release: `RUSTUP_TOOLCHAIN=1.100.1 cargo build --release`, so the
   service runs the change.
2. Restart the user service and check the log:
   `systemctl --user daemon-reload && systemctl --user restart iroh-adb`, then
   `journalctl --user -u iroh-adb` should show devices connecting.
3. After a version bump, commit, or tag, run `./gradlew assembleRelease` so
   the APK matches the working tree; never claim completion with an APK from
   an older tree.

## Releases

- Bump `version` in both `Cargo.toml` and the `iroh-adb` package entry in
  `Cargo.lock` (current pattern: v0.5.2 -> v0.5.3).
- Commit, then create a lightweight tag like `v0.5.3` (existing tags are
  lightweight).
- Rebuild/restart the host service and run `./gradlew assembleRelease` so the
  APK reports the tag version.
- The packaged `/usr/bin/iroh-adb` comes from `arch/PKGBUILD`
  (`cd arch && makepkg`), not CI; installing it needs sudo.
