fn main() {
    // Named here, a command is refused to any page whose capability doesn't allow it.
    let manifest = tauri_build::AppManifest::new().commands(&["daemon", "watch", "agents", "armed", "rules", "disarm", "held", "check", "preview", "arm", "undo", "tidy", "left", "own", "read_host", "ended", "cut_now", "runs", "run", "earlier", "close", "go_on", "stay", "editing", "answer", "compare", "keep", "change", "about", "start", "stop", "check_setup", "use_other", "settings", "set", "let_agents", "look", "look_kept", "look_keep", "make_bad", "end_line", "cut_short"]);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest)).expect("tauri build");
}
