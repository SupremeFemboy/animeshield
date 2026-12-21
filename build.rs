use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use sha2::Digest;

fn sha256_file(path: &Path) -> ([u8; 32], u64) {
    let mut f = File::open(path).unwrap_or_else(|e| panic!("failed to open {}: {e}", path.display()));
    let mut h = sha2::Sha256::new();
    let mut buf = [0u8; 65536];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf).expect("read failed");
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        total += n as u64;
    }
    (h.finalize().into(), total)
}

fn fmt_hash(name: &str, hash: [u8; 32], len: u64) -> String {
    let bytes = hash
        .iter()
        .map(|b| format!("{b:#04x}"))
        .collect::<Vec<_>>()
        .join(", ");
    format!("const {name}_SHA256: [u8; 32] = [{bytes}];\nconst {name}_LEN: u64 = {len};\n")
}

fn main() {
    println!("cargo:rustc-check-cfg=cfg(has_embedded_xray)");
    println!("cargo:rustc-check-cfg=cfg(has_embedded_wintun)");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let xray_rel = if target_os == "windows" {
        "assets/core/xray.exe"
    } else {
        "assets/core/xray"
    };

    let mut out = String::new();

    // Embed only the matching platform's xray binary (Linux -> xray, Windows -> xray.exe).
    println!("cargo:rerun-if-changed={xray_rel}");
    let xray_path = Path::new(xray_rel);
    if xray_path.exists() {
        println!("cargo:rustc-cfg=has_embedded_xray");
        let (hash, len) = sha256_file(xray_path);
        out.push_str(&fmt_hash("EMBEDDED_XRAY", hash, len));
    } else if target_os == "windows" {
        println!(
            "cargo:warning=assets/core/xray.exe not found; building Windows binary without embedded xray.exe"
        );
        out.push_str(&fmt_hash("EMBEDDED_XRAY", [0u8; 32], 0));
    } else {
        panic!("required embedded core missing: {xray_rel}");
    }

    // Embed wintun.dll only into Windows builds (used for Xray TUN mode on Windows).
    if target_os == "windows" {
        let wintun_rel = "assets/core/wintun.dll";
        println!("cargo:rerun-if-changed={wintun_rel}");
        let wintun_path = Path::new(wintun_rel);
        if wintun_path.exists() {
            println!("cargo:rustc-cfg=has_embedded_wintun");
            let (hash, len) = sha256_file(wintun_path);
            out.push_str(&fmt_hash("EMBEDDED_WINTUN", hash, len));
        } else {
            println!(
                "cargo:warning=assets/core/wintun.dll not found; Windows TUN mode requires wintun.dll next to xray.exe"
            );
            out.push_str(&fmt_hash("EMBEDDED_WINTUN", [0u8; 32], 0));
        }
    } else {
        out.push_str(&fmt_hash("EMBEDDED_WINTUN", [0u8; 32], 0));
    }

    let data_assets = [
        ("EMBEDDED_GEOIP", "assets/core/geoip.dat"),
        ("EMBEDDED_GEOSITE", "assets/core/geosite.dat"),
    ];
    for (name, rel) in data_assets {
        println!("cargo:rerun-if-changed={rel}");
        let (hash, len) = sha256_file(Path::new(rel));
        out.push_str(&fmt_hash(name, hash, len));
    }

    let out_dir = env::var("OUT_DIR").expect("OUT_DIR missing");
    let dest = Path::new(&out_dir).join("embedded_hashes.rs");
    fs::write(dest, out).expect("failed to write embedded_hashes.rs");

    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/animeshield.ico");
        res.set("ProductName", "AnimeShield");
        res.set("FileDescription", "AnimeShield — Tokyo Night Xray Client");
        res.set(
            "LegalCopyright",
            "AnimeShield Contributors",
        );
        if let Err(e) = res.compile() {
            println!("cargo:warning=winresource failed: {e}");
        }
    }
}
