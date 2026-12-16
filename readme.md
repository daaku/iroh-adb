# iroh-adb

adb to your Android TVs and phones from anywhere, pair once, connect forever.
Powered by [iroh](https://iroh.computer).

**IF YOU DO NOT KNOW WHAT ADB IS, LEAVE NOW.**
**These instructions will give full access to your device.**

## Setup

You need an existing adb connection to start.

1. Install [the APK](../../releases/latest/download/iroh-adb.apk):
   `adb install iroh-adb.apk`
2. `adb tcpip 5555`
3. On the device, open Iroh ADB. It shows a QR code.
4. On the computer, download one of the pre-built binaries:
   [linux-x86_64](../../releases/latest/download/iroh-adb-x86_64-unknown-linux-musl),
   [linux-aarch64](../../releases/latest/download/iroh-adb-aarch64-unknown-linux-musl),
   [macOS](../../releases/latest/download/iroh-adb-aarch64-apple-darwin),
   or [windows](../../releases/latest/download/iroh-adb-x86_64-pc-windows-msvc.exe).
5. On the computer, ensure `iroh-adb host` is running as a daemon process.
   [SystemD](iroh-adb.service) or launchd would be recommended.
6. On the computer, scan the QR code and run the `iroh-adb pair ...` command.
7. `adb devices` should now list the device.
8. _Only once_, so it survives reboots: on the device, open Wireless debugging,
   "Pair device with pairing code", and run `iroh-adb wireless <device-name>
   <code>`.

## New Pairing Code from an Old Device

To pair another computer with a device you're already connected to, ask the
device for a fresh code from the old computer:

    iroh-adb gen-pair DEVICE

DEVICE is the device's name, port, or id. The device shows the code too, and
the command prints the `iroh-adb pair ...` command for the new computer to
run.

## Advanced

### Private Relay

If your connection is often relayed (the app shows "Relayed via ...", or the
host logs "still relayed after 7s"), then large transfers (like application
installs) will benefit from a private relay. [Your own
relay](https://docs.iroh.computer/concepts/relays#deploy-your-own-relay) can
help. Tell both ends about it in a `relay.env` file:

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
