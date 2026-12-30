fn main() {
    // Uninstallers, services and HKLM all need administrator rights, so the
    // shipped build asks once at launch. Debug builds stay unelevated so they
    // can be started from a normal terminal.
    let level = if std::env::var("PROFILE").as_deref() == Ok("release") {
        "requireAdministrator"
    } else {
        "asInvoker"
    };
    let manifest = include_str!("oxide.manifest").replace("{LEVEL}", level);
    let win = tauri_build::WindowsAttributes::new().app_manifest(manifest);
    tauri_build::try_build(tauri_build::Attributes::new().windows_attributes(win)).expect("tauri build");
    println!("cargo:rerun-if-changed=oxide.manifest");
    println!("cargo:rerun-if-changed=../ui");
}
