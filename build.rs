use std::{path::Path, process::Command};

fn resolve_cc_driver(target: &str, target_os: &str) -> String {
    let env_key = format!(
        "CARGO_TARGET_{}_LINKER",
        target.to_ascii_uppercase().replace('-', "_")
    );
    println!("cargo:rerun-if-env-changed={env_key}");
    std::env::var(&env_key)
        .ok()
        .unwrap_or_else(|| match target {
            "x86_64-unknown-linux-musl" => "x86_64-linux-musl-gcc".to_string(),
            "aarch64-unknown-linux-musl" => "aarch64-linux-musl-gcc".to_string(),
            "armv7-unknown-linux-musleabihf" => "arm-linux-musleabihf-gcc".to_string(),
            "riscv64gc-unknown-linux-musl" => "riscv64-linux-musl-gcc".to_string(),
            "i686-unknown-linux-musl" => "i686-linux-musl-gcc".to_string(),
            "loongarch64-unknown-linux-musl" => "loongarch64-linux-musl-gcc".to_string(),
            _ if target_os == "freebsd" => "cc".to_string(),
            _ => String::new(),
        })
}

fn supports_fuse_ld_lld(linker: &str) -> bool {
    if linker.is_empty() {
        return false;
    }
    Command::new(linker)
        .args(["-fuse-ld=lld", "-Wl,--version"])
        .output()
        .map(|out| {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            out.status.success() && (stdout.contains("LLD") || stderr.contains("LLD"))
        })
        .unwrap_or(false)
}

fn is_gnu_or_lld_cc_driver(linker: &str) -> bool {
    if linker.is_empty() {
        return false;
    }
    // Probe `<cc> -Wl,--version` to confirm we are invoking a C driver backed by GNU ld or LLVM
    // LLD (both of which support `--no-eh-frame-hdr` and `INSERT AFTER .rodata;`).
    Command::new(linker)
        .arg("-Wl,--version")
        .output()
        .map(|out| {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            out.status.success()
                && (stdout.contains("GNU ld")
                    || stderr.contains("GNU ld")
                    || stdout.contains("LLD")
                    || stderr.contains("LLD"))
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
    if std::env::var_os("CARGO_FEATURE_DEBUG_LOGS").is_some()
        && std::env::var_os("CARGO_FEATURE_SLIM_LOGS").is_some()
    {
        panic!(
            "feature `debug-logs` (and `e2e-insecure`) cannot raise tracing's release ceiling while default feature `slim-logs` (`tracing/release_max_level_info`) is active; pass `--no-default-features` (e.g. `--no-default-features --features derper,debug-logs`)"
        );
    }

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=scripts/linker/discard-eh-frame.ld");
    println!("cargo:rerun-if-env-changed=KEELSCALE_KEEP_EH_FRAME");
    println!("cargo:rerun-if-env-changed=KEELSCALE_DISABLE_LLD");
    println!("cargo:rerun-if-env-changed=CARGO_PROFILE_RELEASE_PANIC");

    if std::env::var("KEELSCALE_KEEP_EH_FRAME").as_deref() == Ok("1")
        || std::env::var("CARGO_PROFILE_RELEASE_PANIC").as_deref() == Ok("unwind")
    {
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
    // linux-musl or freebsd target, no `panic=unwind` override, and verified GNU ld / LLVM LLD driver.
    // Note: Cargo populates `CARGO_CFG_PANIC` from target defaults (`unwind`) without profile
    // overrides, so we gate on `[profile.release]`'s `OPT_LEVEL=z` + `CARGO_ENCODED_RUSTFLAGS`.
    let eligible_target = (target_os == "linux" && target_env == "musl") || target_os == "freebsd";
    if profile != "release" || opt_level != "z" || !eligible_target {
        return;
    }
    if rustflags
        .split('\x1f')
        .any(|tok| tok.contains("panic=unwind"))
    {
        return;
    }
    let target_features = std::env::var("CARGO_CFG_TARGET_FEATURE").unwrap_or_default();
    let is_crt_static = target_features.split(',').any(|f| f == "crt-static");
    let linker = resolve_cc_driver(&target, &target_os);
    let use_lld_icf = target_os == "linux"
        && target_env == "musl"
        && std::env::var("KEELSCALE_DISABLE_LLD").as_deref() != Ok("1")
        && !rustflags.split('\x1f').any(|tok| tok.contains("fuse-ld="))
        && supports_fuse_ld_lld(&linker);
    if use_lld_icf {
        println!("cargo:rustc-link-arg-bin=keelscaled=-fuse-ld=lld");
        println!("cargo:rustc-link-arg-bin=keelscaled=-Wl,--icf=all");
        if is_crt_static {
            // Debian/Ubuntu `musl-gcc.specs` prepends `-dynamic-linker /lib/ld-musl-*.so.1`
            // without `--no-dynamic-linker` under non-PIE `-static` (e.g. aarch64). GNU ld.bfd
            // ignores `-dynamic-linker` under `-static`, whereas `ld.lld` emits `PT_INTERP`
            // unless `--no-dynamic-linker` clears it.
            println!("cargo:rustc-link-arg-bin=keelscaled=-Wl,--no-dynamic-linker");
        }
    }
    if !use_lld_icf && !is_gnu_or_lld_cc_driver(&linker) {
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
