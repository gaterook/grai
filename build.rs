fn main() {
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
