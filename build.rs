fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    // Embeds the icon into the exe so Explorer, shortcuts and the installer show it.
    // cfg(windows) matches the build-dependency gate in Cargo.toml, so non-Windows hosts never reference the crate.
    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        winresource::WindowsResource::new()
            .set_icon("assets/icon.ico")
            .compile()
            .expect("embed Windows icon");
    }
}
