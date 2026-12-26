use std::fs;
use std::path::Path;

fn main() {
    println!("cargo:rustc-check-cfg=cfg(hostlens_embed_web)");

    let dist_dir = Path::new("../../web/dist");
    let index_html = dist_dir.join("index.html");

    println!("cargo:rerun-if-changed=../../web/dist");

    if index_html.is_file() {
        println!("cargo:rustc-cfg=hostlens_embed_web");
        emit_rerun_for_dir(dist_dir);
    }
}

fn emit_rerun_for_dir(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        println!("cargo:rerun-if-changed={}", path.display());
        if path.is_dir() {
            emit_rerun_for_dir(&path);
        }
    }
}
