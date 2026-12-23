fn main() {
    // Named here, a command is refused to any page whose capability doesn't allow it.
    let manifest = tauri_build::AppManifest::new().commands(&["daemon", "watch", "agents", "armed", "disarm", "held", "check", "arm", "undo", "tidy", "left", "own", "read_host", "ended", "runs", "run", "earlier", "close", "stay", "editing", "answer", "compare", "keep", "change", "about", "start", "use_other"]);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest)).expect("tauri build");
}
