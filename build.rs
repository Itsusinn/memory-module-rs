fn main() {
    // Skip C compilation if building on docs.rs.
    println!("cargo:rerun-if-env-changed=DOCS_RS");
    if std::env::var_os("DOCS_RS").is_none() {
        println!("cargo:rerun-if-changed=src/memorymodule.c");
        println!("cargo:rerun-if-changed=src/memorymodule.h");

        let mut build = cc::Build::new();
        if std::env::var_os("CARGO_FEATURE_MODULE_REGISTRATION").is_some() {
            assert_eq!(
                std::env::var("TARGET").as_deref(),
                Ok("x86_64-pc-windows-msvc"),
                "module-registration requires x86_64-pc-windows-msvc"
            );
            build.define("MODULE_REGISTRATION", None);
            println!("cargo:rerun-if-changed=src/module_registration.c");
            println!("cargo:rerun-if-changed=src/module_registration.h");
            build.file("src/module_registration.c");
        }
        build.file("src/memorymodule.c").compile("memorymodule");
    }
}
