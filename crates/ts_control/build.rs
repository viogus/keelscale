fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=KEELSCALE_ALLOW_INSECURE_BUILD");
    let has_insecure = std::env::var_os("CARGO_FEATURE_INSECURE_KEYFETCH").is_some()
        || std::env::var_os("CARGO_FEATURE_INSECURE_DERP").is_some();
    if has_insecure && std::env::var("KEELSCALE_ALLOW_INSECURE_BUILD").as_deref() != Ok("1") {
        panic!(
            "refusing to build `keelscale_control` with test-only `insecure-keyfetch` or `insecure-derp` features without KEELSCALE_ALLOW_INSECURE_BUILD=1 (never pass --all-features for production builds)"
        );
    }
}
