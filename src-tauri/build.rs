use std::process::Command;

fn git_output(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let val = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if val.is_empty() { None } else { Some(val) }
}

fn main() {
    println!("cargo:rerun-if-changed=../.git/HEAD");
    println!("cargo:rerun-if-changed=../.git/logs/HEAD");

    let build_number =
        git_output(&["rev-list", "--count", "HEAD"]).unwrap_or_else(|| "0".to_string());
    let build_hash =
        git_output(&["rev-parse", "--short", "HEAD"]).unwrap_or_else(|| "dev".to_string());

    println!("cargo:rustc-env=HOMESOC_BUILD_NUMBER={build_number}");
    println!("cargo:rustc-env=HOMESOC_BUILD_HASH={build_hash}");

    tauri_build::build()
}
