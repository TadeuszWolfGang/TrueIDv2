//! Exercise the real CLI only where the service backend is a non-mutating stub.
#[cfg(not(windows))]
#[test]
fn unattended_install_warns_before_service_registration() {
    let path = "/synthetic directory/test-agent.toml";
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_net-identity-agent"))
        .args(["--config", path, "install"])
        .env("RUST_LOG", "off")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8(out.stderr).unwrap();
    let (before, _) = stderr
        .split_once("Windows Service installation not available")
        .expect("stub should reject installation");
    for term in [
        "TrueIDAgent",
        "automatic",
        "LocalSystem",
        "administrator",
        "AD/DHCP",
        "mTLS",
        path,
        "/synthetic directory/test-agent.queue.sqlite3",
        "agent.queue_path",
        "uninstall",
    ] {
        assert!(before.contains(term), "missing warning about {term}");
    }
}
