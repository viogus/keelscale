use std::{path::Path, process::Command};

fn is_gnu_ld_gcc_driver(target: &str) -> bool {
    let env_key = format!(
        "CARGO_TARGET_{}_LINKER",
        target.to_ascii_uppercase().replace('-', "_")
    );
    println!("cargo:rerun-if-env-changed={env_key}");
    let linker = std::env::var(&env_key)
        .ok()
        .unwrap_or_else(|| match target {
            "x86_64-unknown-linux-musl" => "x86_64-linux-musl-gcc".to_string(),
            "aarch64-unknown-linux-musl" => "aarch64-linux-musl-gcc".to_string(),
            "armv7-unknown-linux-musleabihf" => "arm-linux-musleabihf-gcc".to_string(),
            "riscv64gc-unknown-linux-musl" => "riscv64-linux-musl-gcc".to_string(),
            "i686-unknown-linux-musl" => "i686-linux-musl-gcc".to_string(),
            "loongarch64-unknown-linux-musl" => "loongarch64-linux-musl-gcc".to_string(),
            _ => String::new(),
        });
    if linker.is_empty() || linker.contains("lld") {
        return false;
    }
    // Probe `<gcc> -Wl,--version` to confirm we are invoking a GCC driver backed by GNU ld
    // (which supports `--no-eh-frame-hdr` and `INSERT AFTER .rodata;`). If the probe fails
    // or reports LLD, skip the linker script gracefully instead of breaking the link.
    Command::new(&linker)
        .arg("-Wl,--version")
        .output()
        .map(|out| {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            (stdout.contains("GNU ld") || stderr.contains("GNU ld"))
                && !stdout.contains("LLD")
                && !stderr.contains("LLD")
        })
        .unwrap_or(false)
}

fn main() {
    println!("cargo:rerun-if-env-changed=KEELSCALE_ALLOW_INSECURE_BUILD");
    if std::env::var_os("CARGO_FEATURE_E2E_INSECURE").is_some()
        && std::env::var("KEELSCALE_ALLOW_INSECURE_BUILD").as_deref() != Ok("1")
    {
        panic!(
            "refusing to build with test-only feature `e2e-insecure` without KEELSCALE_ALLOW_INSECURE_BUILD=1 (never pass --all-features for production builds)"
        );
    }

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=scripts/linker/discard-eh-frame.ld");
    println!("cargo:rerun-if-env-changed=KEELSCALE_KEEP_EH_FRAME");

    if std::env::var("KEELSCALE_KEEP_EH_FRAME").as_deref() == Ok("1") {
        return;
    }

    let profile = std::env::var("PROFILE").unwrap_or_default();
    let opt_level = std::env::var("OPT_LEVEL").unwrap_or_default();
    let target = std::env::var("TARGET").unwrap_or_default();
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let rustflags = std::env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();

    // Gate strictly on `[profile.release]` (`PROFILE=release` + `OPT_LEVEL=z`, excluding
    // `[profile.bench]` / `cargo test --release` which sets `opt-level = 3` and `panic = unwind`),
    // static linux-musl target, no `panic=unwind` / `lld` override, and verified GNU ld driver.
    // Note: Cargo populates `CARGO_CFG_PANIC` from target defaults (`unwind`) without profile
    // overrides, so we gate on `[profile.release]`'s `OPT_LEVEL=z` + `CARGO_ENCODED_RUSTFLAGS`.
    if profile != "release" || opt_level != "z" || target_os != "linux" || target_env != "musl" {
        return;
    }
    if rustflags.split('\x1f').any(|tok| {
        tok.contains("panic=unwind")
            || tok.contains("fuse-ld=lld")
            || tok.contains("linker=lld")
            || tok.contains("linker=rust-lld")
            || tok.contains("linker-flavor=lld")
            || tok.contains("linker-flavor=ld.lld")
    }) {
        return;
    }
    if !is_gnu_ld_gcc_driver(&target) {
        return;
    }

    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR set");
    let ld_path = Path::new(&manifest_dir)
        .join("scripts")
        .join("linker")
        .join("discard-eh-frame.ld");

    // Use `-Xlinker` (rather than `-Wl,`) so checkout paths containing spaces or commas are
    // forwarded verbatim to GNU ld without comma-splitting.
    println!("cargo:rustc-link-arg-bin=keelscaled=-Xlinker");
    println!("cargo:rustc-link-arg-bin=keelscaled=--no-eh-frame-hdr");
    println!("cargo:rustc-link-arg-bin=keelscaled=-Xlinker");
    println!("cargo:rustc-link-arg-bin=keelscaled=-T");
    println!("cargo:rustc-link-arg-bin=keelscaled=-Xlinker");
    println!("cargo:rustc-link-arg-bin=keelscaled={}", ld_path.display());
}
