//! The real binary's startup checks.

#[test]
fn serve_refuses_a_bad_upstream_proxy_before_listening_and_never_echoes_it() {
    let home = std::env::temp_dir().join(format!("fp-cli-{}", std::process::id()));
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_fault-proxy"))
        .args(["serve", "--port", "0", "--control-port", "0", "--upstream-proxy", "user:secret@proxy.test:9090"])
        .env("FAULT_PROXY_HOME", &home)
        .output()
        .expect("run fault-proxy");
    let _ = std::fs::remove_dir_all(&home);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "refused: {err}");
    assert!(err.contains("expected host:port"), "{err}");
    assert!(!err.contains("secret"), "the value (it may hold credentials) is not printed: {err}");
}
