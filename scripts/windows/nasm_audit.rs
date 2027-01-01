//! Build-only adapter for aws-lc-sys. Invoke the pinned assembler, then record
//! successful win64 source compilations rather than treating -version as proof.
use std::env;
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::process::Command;

fn inputs(args: &[OsString]) -> Option<(&Path, &Path)> {
    if args == ["-version"] {
        return None;
    }
    assert!(args.len() >= 5 && args[0..3] == ["-f", "win64", "-o"]);
    let object = Path::new(&args[3]);
    let source = Path::new(args.last().unwrap());
    assert_eq!(source.extension().unwrap(), "asm");
    assert_eq!(object.extension().unwrap(), "obj");
    assert_eq!(source.file_stem(), object.file_stem());
    assert!(source.is_file() && !object.exists());
    Some((source, object))
}

// aws-lc-sys can pass 8.3 short paths to NASM. Compare expanded paths
// against the manifest and output directory recorded by Cargo.
fn trace_name(path: &Path) -> String {
    let path = path.canonicalize().expect("resolve assembly path");
    let text = path.to_str().expect("UTF-8 path required");
    assert!(!text.contains(['\t', '\n', '\r']));
    text.strip_prefix(r"\\?\").unwrap_or(text).to_owned()
}

fn main() {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let pair = inputs(&args);
    let status = Command::new(env::var_os("TRUEID_PINNED_NASM").unwrap())
        .args(&args)
        .status()
        .expect("start pinned NASM");
    if !status.success() {
        std::process::exit(status.code().unwrap_or(1));
    }
    if let Some((source, object)) = pair {
        assert!(object.is_file() && object.metadata().unwrap().len() > 0);
        let mut trace = OpenOptions::new()
            .append(true)
            .create(true)
            .open(env::var_os("TRUEID_NASM_TRACE").unwrap())
            .expect("NASM trace required");
        let entry = format!("{}\t{}\n", trace_name(source), trace_name(object));
        trace.write_all(entry.as_bytes()).expect("write NASM trace");
    }
}
