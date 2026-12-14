//! Names the build as build.sh names the app: `git describe`, as in v0.4.0, or
//! v0.4.0-2-gabc1234-dirty between releases. Without the tags, as in a shallow
//! clone, it's Cargo.toml's version and the commit; without git, the version.

use std::process::Command;

fn main() {
    let pkg = std::env::var("CARGO_PKG_VERSION").unwrap();
    let described = Command::new("git")
        .args(["describe", "--tags", "--always", "--dirty"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .filter(|d| !d.is_empty());
    let version = match described {
        Some(d) if d.starts_with('v') => d,
        Some(commit) => format!("v{pkg}-g{commit}"),
        None => format!("v{pkg}"),
    };
    println!("cargo:rustc-env=IROH_ADB_VERSION={version}");
    // A commit, a tag, or an edit changes what git describes.
    for path in [".git/HEAD", ".git/index", ".git/refs", ".git/packed-refs"] {
        println!("cargo:rerun-if-changed={path}");
    }
    for path in ["main.rs", "adb.rs", "Cargo.toml"] {
        println!("cargo:rerun-if-changed={path}");
    }
}
