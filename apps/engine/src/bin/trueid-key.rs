//! Offline only. Accept paths, never key material, on the command line.
use std::path::Path;
use trueid_common::db::rotation::{rotate_snapshot, verify_snapshot};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let report = match args.as_slice() {
        [cmd, source, key] if cmd == "verify" => verify_snapshot(Path::new(source),Path::new(key)).await?,
        [cmd, source, target, old, new] if cmd == "rotate" =>
            rotate_snapshot(Path::new(source),Path::new(target),Path::new(old),Path::new(new)).await?,
        _ => anyhow::bail!("Usage: trueid-key verify SNAPSHOT KEY_FILE | trueid-key rotate SOURCE TARGET OLD_KEY_FILE NEW_KEY_FILE"),
    };
    println!("{}", serde_json::to_string(&report)?);
    Ok(())
}
