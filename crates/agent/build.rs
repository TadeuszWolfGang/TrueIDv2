#[path = "build/version.rs"]
mod version;

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=build/version.rs");
    println!("cargo:rerun-if-env-changed=TRUEID_RESOURCE_COMPILER");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let target = env::var("TARGET").unwrap();
    let msvc = target.ends_with("-msvc");
    let compiler = env::var_os("TRUEID_RESOURCE_COMPILER").unwrap_or_else(|| {
        if msvc {
            "rc.exe".into()
        } else if cfg!(windows) {
            "windres.exe".into()
        } else {
            let arch = target.split('-').next().unwrap();
            format!("{arch}-w64-mingw32-windres").into()
        }
    });
    let dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let source = dir.join("agent.rc");
    let output = dir.join(if msvc { "agent.res" } else { "agent.o" });
    let fields = version::resource(env!("CARGO_PKG_VERSION")).expect("invalid product version");
    std::fs::write(&source, fields).expect("write agent resource");
    let mut command = Command::new(compiler);
    if msvc {
        command.args(["/nologo", "/fo"]).arg(&output).arg(&source);
    } else {
        command
            .args(["-O", "coff", "-i"])
            .arg(&source)
            .arg("-o")
            .arg(&output);
    }
    let result = command
        .status()
        .expect("Windows resource compiler required (rc.exe or windres)");
    assert!(result.success(), "Windows resource compilation failed");
    println!(
        "cargo:rustc-link-arg-bin=net-identity-agent={}",
        output.display()
    );
}
