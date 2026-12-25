//! Measures the program's source for the software TEE, as a chip measures the program.
//!
//! Every file the workspace is built from goes in: all code, manifests and the lock file
//! that fixes the versions of the libraries. Whoever builds the same version gets the same
//! measurement on any machine, and any change gives another. A chip can measure the finished
//! program, because everybody runs the same image; testnet users build their own.

use std::path::{Path, PathBuf};

fn collect(folder: &Path, into: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(folder) else { return };
    for path in entries.flatten().map(|entry| entry.path()) {
        // Left behind by editors.
        if path.file_name().is_some_and(|name| name.to_string_lossy().starts_with('.') || name.to_string_lossy().ends_with('~')) {
            continue;
        }
        if path.is_dir() {
            collect(&path, into);
        } else {
            into.push(path);
        }
    }
}

fn main() {
    let own = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("cargo sets it"));
    let root = own.parent().expect("a crate of the workspace").to_path_buf();
    let mut files = Vec::new();
    for name in ["Cargo.toml", "Cargo.lock"] {
        files.push(root.join(name));
    }
    for entry in std::fs::read_dir(&root).expect("the workspace is readable").flatten() {
        let krate = entry.path();
        if krate.join("Cargo.toml").is_file() {
            files.extend(["Cargo.toml", "build.rs"].map(|name| krate.join(name)));
            for folder in ["src", "proto"].map(|name| krate.join(name)).into_iter().filter(|folder| folder.is_dir()) {
                collect(&folder, &mut files);
                // Notices files that are added or removed.
                println!("cargo:rerun-if-changed={}", folder.display());
            }
        }
    }
    let mut files: Vec<(String, PathBuf)> = files
        .into_iter()
        .filter(|path| path.is_file())
        .map(|path| {
            let name = path.strip_prefix(&root).expect("inside the workspace");
            let name: Vec<_> = name.iter().map(|part| part.to_string_lossy()).collect();
            (name.join("/"), path)
        })
        .collect();
    files.sort();
    let mut h = blake3::Hasher::new();
    h.update(b"aevor-source-v1");
    for (name, path) in files {
        // Git may write line ends differently on another system.
        let bytes: Vec<u8> = std::fs::read(&path).expect("source is readable").into_iter().filter(|b| *b != b'\r').collect();
        for part in [name.as_bytes(), &bytes] {
            h.update(&(part.len() as u64).to_le_bytes());
            h.update(part);
        }
        println!("cargo:rerun-if-changed={}", path.display());
    }
    println!("cargo:rustc-env=AEVOR_SOURCE={}", h.finalize().to_hex());
}
