# iroh-adb

adb to your Android TVs and phones from anywhere, pair once, connect forever.
Powered by [iroh](https://iroh.computer).

## Setup

You need an existing adb connection to start.

1. Install [the APK](https://github.com/daaku/iroh-adb/releases/latest/download/iroh-adb.apk):
   `adb install iroh-adb.apk`
2. `adb tcpip 5555`
3. On the device, open Iroh ADB. It shows a QR code.
4. On the computer, get `iroh-adb` from the
   [releases](https://github.com/daaku/iroh-adb/releases/latest), or
   `cargo install --path .`, or on Arch, `cd arch && makepkg -si`, which
   packages this checkout's own release build.
5. Scan the QR code and run the `iroh-adb pair ...` command it holds.
6. Run `iroh-adb host`, or the [systemd unit](#systemd-unit) via
   (_only once_)`systemctl --user enable --now iroh-adb`.
   `adb devices` now lists the device.
7. _Only once_, so it survives reboots: on the device, open Wireless debugging,
   "Pair device with pairing code", and run `iroh-adb wireless <device-name>
   <code>`.

After that, it works as long as both ends can reach the internet.

## New Pairing Code from an Old Device

To pair another computer with a device you're already connected to, ask the
device for a fresh code from the old computer:

    iroh-adb gen-pair DEVICE

DEVICE is the device's name, port, or id. The device shows the code too, and
the command prints the `iroh-adb pair ...` command for the new computer to
run. It replaces any unused code.

## Private Relay

If your connection feels slow, check if it's being relayed. If it is, [your
own relay](https://docs.iroh.computer/concepts/relays#deploy-your-own-relay)
can help. Tell both ends about it in a `relay.env` file:

    IROH_RELAY_URL=https://relay.example.com
    IROH_RELAY_ACCESS_TOKEN=secret

`IROH_RELAY_URL` replaces n0's relays, with more than one separated by commas.
`IROH_RELAY_ACCESS_TOKEN` if your relay requires on.

- **The computer** reads `~/.config/iroh-adb/relay.env` (next to its key), or
  the same variables from the environment, which win.
- **The device** reads it from the app's external files dir. Push it, then
  restart the app:

      adb push relay.env /sdcard/Android/data/org.daaku.irohadb/files/
      adb shell am force-stop org.daaku.irohadb
      adb shell am start -n org.daaku.irohadb/.MainActivity

## Build

Requirements: Rust with the Android targets (`rustup target add
aarch64-linux-android armv7-linux-androideabi`), a JDK (17+), and an Android
SDK with `build-tools`, `platform-tools`, a `platforms` jar, and the NDK.
`build.sh` looks in `~/Android/Sdk` and `~/Android/jdk` unless
`ANDROID_HOME` / `JAVA_HOME` say otherwise.

    ./build.sh                  # build/iroh-adb.apk, arm64-v8a and armeabi-v7a
    ABIS=x86_64 ./build.sh      # build/iroh-adb-x86_64.apk, for the emulator
    ./build.sh install          # build for the connected device's ABI, install, open
    cd arch && makepkg -si      # the computer's side as an Arch package, built here

## Remote APK Update

```
adb install -r iroh-adb.apk
```

Installing restarts the app and with it the tunnel you are installing over,
so adb never hears back and reports `failed to install` after about half a
minute. The install has happened: the app starts itself again and the device
reconnects within seconds (`adb devices`, or the host's log shows
`connected, app v…` with the new version).

## How it works

- **Two Rust files, one binary.** `main.rs` is the device side (`iroh-adb
  device`), the computer's service (`host`), and pairing (`pair`). `adb.rs`
  speaks just enough of adb's own protocols (pairing, its packets, TLS) to
  pair with Wireless debugging and ask for `tcpip:5555`, and to acknowledge
  adb's writes locally (below). The app
  packs it as `lib/<abi>/libiroh_adb.so` and runs it as a child process: it
  takes commands on stdin and prints its state as a line of JSON on stdout
  each time something changes. It exits when stdin closes, so it can't
  outlive the app. It computes the QR code too, so the app needs no QR
  library.
- **The app** is two Java files: `TunnelService` runs the process and tells it
  when the network changes, and `MainActivity` draws the state, for remotes
  and touch alike.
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
  host, `pair` and `wireless` run each migration from a later release in turn,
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
