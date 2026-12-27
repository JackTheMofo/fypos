//! Embed `assets/fypos.ico` into `fypos-ui.exe` on Windows (both MSVC and GNU toolchains).
//! Fails the build if the icon file is missing or the resource compiler cannot embed it.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/fypos.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let ico_path = manifest_dir.join("assets").join("fypos.ico");
    if !ico_path.exists() {
        panic!(
            "FYPOS build failed: missing Windows icon at {}",
            ico_path.display()
        );
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let rc_path = out_dir.join("fypos_icon.rc");
    let ico_escaped = ico_path.to_string_lossy().replace('\\', "/");
    let rc_contents = format!("1 ICON \"{ico_escaped}\"\n");
    fs::write(&rc_path, rc_contents).unwrap_or_else(|e| {
        panic!(
            "FYPOS build failed: could not write {}: {e}",
            rc_path.display()
        )
    });

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let artifact = if target_env == "msvc" {
        compile_msvc_rc(&rc_path, &out_dir)
    } else {
        compile_gnu_windres(&rc_path, &out_dir)
    };

    if !artifact.exists() {
        panic!(
            "FYPOS build failed: resource compiler did not produce {}",
            artifact.display()
        );
    }
    println!("cargo:rustc-link-arg={}", artifact.display());
}

fn compile_msvc_rc(rc_path: &Path, out_dir: &Path) -> PathBuf {
    let res_path = out_dir.join("fypos_icon.res");
    let rc_exe = find_msvc_rc_exe().unwrap_or_else(|| {
        panic!(
            "FYPOS build failed: could not locate rc.exe for MSVC icon embedding (install the Windows SDK or add rc.exe to PATH)"
        )
    });

    let status = Command::new(&rc_exe)
        .args([
            "/nologo",
            "/fo",
            res_path.to_string_lossy().as_ref(),
            rc_path.to_string_lossy().as_ref(),
        ])
        .status()
        .unwrap_or_else(|e| {
            panic!(
                "FYPOS build failed: failed to execute {}: {e}",
                rc_exe.display()
            )
        });

    if !status.success() {
        panic!(
            "FYPOS build failed: {} exited with status {status}",
            rc_exe.display()
        );
    }
    res_path
}

fn find_msvc_rc_exe() -> Option<PathBuf> {
    if let Ok(path_var) = env::var("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    let arch_pref = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => ["arm64", "x64", "x86"],
        Ok("x86") => ["x86", "x64", "arm64"],
        _ => ["x64", "x86", "arm64"],
    };

    let mut roots = Vec::new();
    for env_key in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Ok(base) = env::var(env_key) {
            roots.push(
                PathBuf::from(base)
                    .join("Windows Kits")
                    .join("10")
                    .join("bin"),
            );
        }
    }

    for root in roots {
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        let mut versions: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        versions.reverse();
        for ver_dir in versions {
            for arch in arch_pref {
                let candidate = ver_dir.join(arch).join("rc.exe");
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }

    None
}

fn compile_gnu_windres(rc_path: &Path, out_dir: &Path) -> PathBuf {
    let res_obj = out_dir.join("fypos_icon.o");
    let status = Command::new("windres")
        .args([
            rc_path.to_string_lossy().as_ref(),
            "-O",
            "coff",
            "-o",
            res_obj.to_string_lossy().as_ref(),
        ])
        .status()
        .unwrap_or_else(|e| panic!("FYPOS build failed: failed to execute windres: {e}"));

    if !status.success() {
        panic!("FYPOS build failed: windres exited with status {status}");
    }
    res_obj
}
