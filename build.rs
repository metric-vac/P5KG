//! Windows: embeds the app icon and version info in the .exe files, so Explorer shows the P5KG
//! icon for them and for .pkg files they open, and lists "P5KG" under Open with.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=packaging/ps5pkgtool.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    res.set_icon("packaging/ps5pkgtool.ico")
        .set("FileDescription", "P5KG")
        .set("ProductName", "P5KG")
        .set("CompanyName", "metric-vac")
        .set("LegalCopyright", "GPL-3.0-or-later");
    if let Err(e) = res.compile() {
        // A missing resource compiler costs the icon, not the build.
        println!("cargo:warning=could not embed the Windows icon: {e}");
    }
}
