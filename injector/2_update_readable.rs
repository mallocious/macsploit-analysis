// MacSploit src/update.rs, annotated
// ==================================
// MacSploit is written in Rust. This is the injection-related part of src/update.rs,
// rewritten from Ghidra's decompilation (main executable, SHA-256
// 3d19fd7253d2e3f49a3c752a4e024a769417f609c41eb09254712d6a3bb1380c) back into the
// Rust it was most likely compiled from. Every string literal below was found in the
// binary. Each function gives its address so you can check it in a disassembler.
//
// Lines marked [inferred] come from the order of strings and calls, not from decompiled
// logic: the function that runs the whole install (macsploit_lib::run::inner::{{closure}},
// 207 KB of generated async code) is too large for Ghidra's decompiler.

use std::{fs, os::unix::fs::PermissionsExt, path::{Path, PathBuf}, process::Command};

const API: &str = "https://api.macsploit.dev";
const ROBLOX_CDN: &str = "http://setup.rbxcdn.com/mac/";   // plain HTTP, no TLS

// ------------------------------------------------------------------------------------
// The install / "update Roblox" sequence  [inferred: from run::inner + update-progress strings]
// ------------------------------------------------------------------------------------
async fn install_roblox_with_macsploit(app: &tauri::AppHandle) -> Result<(), String> {
    // 1. Ask MacSploit's server which Roblox build it supports.
    let info: serde_json::Value = http_get_json(&format!("{API}/ms-version.json")).await?;
    let version = info["clientVersionUpload"].as_str()
        .ok_or("Missing clientVersionUpload in server JSON")?;

    // 2. "Downloading Roblox client..."  - an exact, known build straight from Roblox's CDN.
    //    URL pieces in the binary: "http://setup.rbxcdn.com/mac/" + version + "-RobloxPlayer.zip".
    //    [inferred] "arm64" sits next to these strings and may select an arm64-specific build.
    let zip = temp_download(&format!("{ROBLOX_CDN}{version}-RobloxPlayer.zip")).await?;

    // 3. Replace the installed Roblox: unpack, delete the old app, move the new one in.
    //    [inferred] the unpack folder: "Downloads" and "Could not determine home directory"
    //    sit next to these strings, so it is probably ~/Downloads.
    let apps = get_applications_directory()?;                       // /Applications
    let roblox = apps.join("Roblox.app");
    let work = dirs::home_dir().ok_or("Could not determine home directory")?.join("Downloads");
    run_unzip(&zip, &work)?;
    fs::remove_dir_all(&roblox).map_err(|e| format!("Failed to remove old Roblox.app: {e}"))?;
    fs::rename(work.join("Roblox.app"), &roblox).map_err(|e| format!("Failed to move Roblox.app: {e}"))?;

    //    RobloxPlayerInstaller.app is referenced here too. Removing Roblox's own updater
    //    would stop Roblox from silently restoring an unmodified copy.  [inferred]

    // 4. "Downloading exploit client..."  - THE PAYLOAD. Whatever this URL serves is what
    //    ends up running inside Roblox. It is not on disk until install time.
    let dylib = temp_download(&format!("{API}/.../macsploit.dylib")).await?;   // exact path not recovered
    let player_dir = roblox.join("Contents").join("MacOS");
    fs::rename(&dylib, format!("{}/macsploit.dylib", player_dir.display()))
        .map_err(|e| format!("Failed to move dylib into bundle: {e}"))?;

    // 5. Injection: add LC_LOAD_DYLIB @rpath/macsploit.dylib to RobloxPlayer.
    let player = player_dir.join("RobloxPlayer");                    // "/Contents/MacOS/RobloxPlayer"
    let tool = get_insert_dylib_path(app)?;
    ensure_executable(&tool)?;
    run_insert_dylib(&tool, &player)?;

    // 6. Bypass: throw away what is left of Roblox's signature, sign ad hoc.
    run_codesign(&["--remove-signature", path_str(&roblox)])?;
    run_codesign(&["-s", "-", path_str(&roblox)])?;
    Ok(())
}

// ------------------------------------------------------------------------------------
// run_insert_dylib  @ 0x10043313c
// ------------------------------------------------------------------------------------
fn run_insert_dylib(insert_dylib: &Path, roblox_player: &Path) -> Result<(), String> {
    let player = roblox_player.to_str().unwrap();           // unwrap -> "src/update.rs" panic info
    let status = Command::new(insert_dylib)
        .arg("@rpath/macsploit.dylib")   // 22 bytes @ 0x100930a15
        .arg(player)
        .arg("--strip-codesig")          // 15 bytes @ 0x100930a2b
        .arg("--all-yes")                //  9 bytes @ 0x100930a3a
        .status()
        .map_err(|e| format!("Failed to spawn insert_dylib: {e}"))?;

    if !status.success() {
        return Err(format!("insert_dylib exited with status {}", status.code().unwrap_or(-1)));
    }
    // insert_dylib wrote the result next to the original; swap it in.
    fs::rename(format!("{player}_patched"), player)
        .map_err(|e| format!("Failed to rename patched binary: {e}"))
}
// Why "@rpath/"? dyld replaces it with each LC_RPATH entry of RobloxPlayer in turn.
// A genuine RobloxPlayer has two:  @loader_path/./__RobloxPlayer__shared_libs_symlink_tree
// and @executable_path  (= Roblox.app/Contents/MacOS), which is where step 4 put the dylib.

// ------------------------------------------------------------------------------------
// run_codesign  @ 0x100432df8
// ------------------------------------------------------------------------------------
fn run_codesign(args: &[&str]) -> Result<(), String> {
    Command::new("codesign")             // 8 bytes @ 0x10092e990
        .args(args)
        .status()
        .map_err(|e| format!("Failed to spawn codesign: {e}"))?;
    Ok(())                               // the exit status is ignored
}
// This is the part that defeats Roblox's protection:
//   Genuine Roblox: signed by Roblox Corporation, Team ID 2CFABCH843, hardened runtime ON
//                   (codesign flags 0x10000). The hardened runtime enables "library
//                   validation": dyld refuses any library not signed by Apple or by the
//                   same team. An unsigned macsploit.dylib would be rejected.
//   After "-s -":   ad-hoc signature, no Team ID, and no hardened runtime because
//                   "-o runtime" is not passed. No library validation, so dyld loads
//                   macsploit.dylib.

// ------------------------------------------------------------------------------------
// Small helpers
// ------------------------------------------------------------------------------------

// get_insert_dylib_path  @ 0x100433944
fn get_insert_dylib_path(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    let res = app.path().resource_dir().map_err(|e| e.to_string())?;
    Ok(res.join("update").join("insert_dylib"))   // MacSploit.app/Contents/Resources/update/insert_dylib
}

// ensure_executable  @ 0x1004334d0
fn ensure_executable(path: &Path) -> Result<(), String> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))   // 0x1ed
        .map_err(|e| e.to_string())
}

// run_unzip  @ 0x10043401c
fn run_unzip(zip: &Path, dest: &Path) -> Result<(), String> {
    let status = Command::new("unzip")
        .args(["-o", "-q", "-d"])          // overwrite, quiet, into dest
        .arg(dest).arg(zip)
        .status()
        .map_err(|e| format!("Failed to spawn unzip: {e}"))?;
    if !status.success() {
        return Err(format!("unzip exited with status: {}", status.code().unwrap_or(-1)));
    }
    fs::remove_file(zip).map_err(|e| format!("Failed to remove zip file: {e}"))
}

// get_applications_directory  @ 0x100433af8   -> "/Applications"
// temp_download::{{closure}}  @ 0x1000b2368   -> async HTTP GET into a temp file named
//                                               with random_string() @ 0x100432f8c
// relaunch                    @ 0x100433d68   -> restarts MacSploit after a self-update
