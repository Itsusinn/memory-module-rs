fn main() {
    println!("cargo:rerun-if-env-changed=DOCS_RS");
    println!("cargo:rerun-if-env-changed=CARGO_CFG_MIRI");
    println!("cargo:rerun-if-changed=src/resources.c");
    println!("cargo:rerun-if-changed=src/memorymodule.h");
    if std::env::var_os("DOCS_RS").is_none() && std::env::var_os("CARGO_CFG_MIRI").is_none() {
        cc::Build::new()
            .file("src/resources.c")
            .compile("memorymodule_resources");
    }
}
