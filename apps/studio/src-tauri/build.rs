fn main() {
    // Named here, the command is refused to any page whose capability doesn't allow it.
    let manifest = tauri_build::AppManifest::new().commands(&["daemon"]);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest)).expect("tauri build");
}
