use std::{env, fs, path::PathBuf};

/// Compile the locked npm distribution into the CLI, alongside the analyzer.
/// Cargo-only checks (including MSRV CI) need neither Node nor an npm install.
fn bundle_typescript() {
    let package = PathBuf::from("typescript/node_modules/typescript");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    println!("cargo::rerun-if-changed=typescript/package-lock.json");
    println!("cargo::rerun-if-changed=typescript/node_modules/typescript/lib");
    let mut entries = String::from("&[");
    if package.join("lib/typescript.js").is_file() {
        let mut files = vec![
            package.join("LICENSE.txt"),
            package.join("ThirdPartyNoticeText.txt"),
            package.join("lib/typescript.js"),
        ];
        for e in fs::read_dir(package.join("lib")).unwrap() {
            let file = e.unwrap().path();
            let name = file.file_name().unwrap().to_str().unwrap();
            if name.starts_with("lib.") && name.ends_with(".d.ts") {
                files.push(file);
            }
        }
        files.sort();
        for file in files {
            let name = file.file_name().unwrap().to_str().unwrap();
            let bytes = fs::read(&file).unwrap();
            println!("cargo::rerun-if-changed={}", file.display());
            fs::write(
                out.join(name),
                lz4_flex::block::compress_prepend_size(&bytes),
            )
            .unwrap();
            entries.push_str(&format!("({name:?},include_bytes!({name:?}) as &[u8]),"));
        }
    }
    entries.push(']');
    fs::write(out.join("ts_bundle.rs"), entries).unwrap();
}

fn main() {
    bundle_typescript();
    println!("cargo::rerun-if-changed=src/embedding.m");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        cc::Build::new()
            .file("src/embedding.m")
            .flag("-fobjc-arc")
            .flag("-fobjc-exceptions")
            .flag("-fobjc-arc-exceptions")
            .compile("grai_embedding");
        println!("cargo::rustc-link-lib=framework=NaturalLanguage");
        println!("cargo::rustc-link-lib=framework=Foundation");
        println!("cargo::rustc-link-lib=objc");
    }
}
