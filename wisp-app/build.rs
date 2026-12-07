fn main() {
    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rerun-if-changed=build.rs");
        println!("cargo:rerun-if-changed=../assets/AppIcon.ico");
        let mut res = winresource::WindowsResource::new();
        res.set_icon("../assets/AppIcon.ico");
        res.compile().expect("failed to compile Windows application icon resource");
    }
}
