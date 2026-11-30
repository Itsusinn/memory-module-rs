#![cfg(all(windows, feature = "module-registration", not(miri)))]

use memory_module::{
    HCUSTOMMODULE, Library, MemoryDefaultAlloc, MemoryDefaultFree, MemoryDefaultFreeLibrary,
    MemoryDefaultGetProcAddress, MemoryDefaultLoadLibrary, MemoryFindResource,
    MemoryFindResourceEx, MemoryFreeLibrary, MemoryGetProcAddress, MemoryLoadLibrary,
    MemoryLoadLibraryEx, MemoryLoadLibraryRegistered, MemoryLoadResource, MemoryLoadString,
    MemoryLoadStringEx, MemorySizeofResource, ResourceKey,
};

#[derive(Default)]
struct CallbackState {
    fail_commit: bool,
    fail_resolve: bool,
    allocations: usize,
    releases: usize,
    loads: usize,
    unloads: usize,
}

unsafe fn custom_alloc(
    address: *mut c_void,
    size: usize,
    kind: u32,
    protection: u32,
    data: *mut c_void,
) -> *mut c_void {
    unsafe {
        let state = &mut *data.cast::<CallbackState>();
        if state.fail_commit && kind == 0x1000 {
            return std::ptr::null_mut();
        }
        let pointer = MemoryDefaultAlloc(address, size, kind, protection, data);
        if !pointer.is_null() && kind & 0x2000 != 0 {
            state.allocations += 1;
        }
        pointer
    }
}

unsafe fn custom_free(address: *mut c_void, size: usize, kind: u32, data: *mut c_void) -> i32 {
    unsafe {
        let state = &mut *data.cast::<CallbackState>();
        if kind == 0x8000 {
            state.releases += 1;
        }
        MemoryDefaultFree(address, size, kind, data)
    }
}

unsafe fn custom_load(name: *const c_char, data: *mut c_void) -> HCUSTOMMODULE {
    unsafe {
        let handle = MemoryDefaultLoadLibrary(name, data);
        if !handle.is_null() {
            (*data.cast::<CallbackState>()).loads += 1;
        }
        handle
    }
}

unsafe fn custom_resolve(
    module: HCUSTOMMODULE,
    name: *const c_char,
    data: *mut c_void,
) -> *mut c_void {
    unsafe {
        if (*data.cast::<CallbackState>()).fail_resolve {
            return std::ptr::null_mut();
        }
        MemoryDefaultGetProcAddress(module, name, data)
    }
}

unsafe fn custom_unload(module: HCUSTOMMODULE, data: *mut c_void) {
    unsafe {
        (*data.cast::<CallbackState>()).unloads += 1;
        MemoryDefaultFreeLibrary(module, data);
    }
}
use std::{
    ffi::{c_char, c_void},
    fs,
    os::windows::ffi::OsStrExt,
    path::Path,
};
use windows_sys::Win32::System::LibraryLoader::{
    BeginUpdateResourceW, EndUpdateResourceW, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
    GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, GetModuleFileNameW, GetModuleHandleExW,
    GetModuleHandleW, GetProcAddress, UpdateResourceW,
};

fn add_resources(fixture: &Path) {
    let filename: Vec<u16> = fixture.as_os_str().encode_wide().chain([0]).collect();
    let string_table: Vec<u16> = [0, 3]
        .iter()
        .copied()
        .chain("abc".encode_utf16())
        .chain([2])
        .chain("你好".encode_utf16())
        .chain([1, 0xd800])
        .chain([0; 12])
        .collect();
    unsafe {
        let update = BeginUpdateResourceW(filename.as_ptr(), 0);
        assert!(!update.is_null(), "{}", std::io::Error::last_os_error());
        let added = UpdateResourceW(
            update,
            std::ptr::without_provenance(6),
            std::ptr::without_provenance(1),
            0x0409,
            string_table.as_ptr().cast(),
            (string_table.len() * 2) as u32,
        );
        assert_ne!(added, 0, "{}", std::io::Error::last_os_error());
        for (lang, data) in [(0x0409, b"hello"), (0x040c, b"salut")] {
            assert_ne!(
                UpdateResourceW(
                    update,
                    windows_sys::w!("Payload"),
                    windows_sys::w!("Greeting"),
                    lang,
                    data.as_ptr().cast(),
                    data.len() as u32
                ),
                0,
                "{}",
                std::io::Error::last_os_error()
            );
        }
        assert_ne!(
            UpdateResourceW(
                update,
                windows_sys::w!("Payload"),
                windows_sys::w!("问候"),
                0x0409,
                b"unicode".as_ptr().cast(),
                7,
            ),
            0,
            "{}",
            std::io::Error::last_os_error()
        );
        assert_ne!(
            EndUpdateResourceW(update, 0),
            0,
            "{}",
            std::io::Error::last_os_error()
        );
    }
}

unsafe fn owner(address: *const c_void) -> *mut c_void {
    let mut module = std::ptr::null_mut();
    unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            address.cast(),
            &mut module,
        );
    }
    module
}

fn build_fixture(path: &Path, variant: Option<&str>) {
    if let Some(directory) = std::env::var_os("MEMORY_MODULE_FIXTURE_DIR") {
        let name = format!("{}.dll", variant.unwrap_or("fixture"));
        fs::copy(Path::new(&directory).join(name), path).unwrap();
        return;
    }
    let mut rustc =
        std::process::Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()));
    rustc.args([
        "--edition=2024",
        "--crate-type=cdylib",
        "-Cpanic=abort",
        "-Copt-level=2",
    ]);
    let target = match std::env::consts::ARCH {
        "x86" => "i686-pc-windows-msvc",
        "aarch64" => "aarch64-pc-windows-msvc",
        _ => "x86_64-pc-windows-msvc",
    };
    rustc.arg(format!("--target={target}"));
    if variant != Some("static_tls") {
        rustc.arg("-Clink-arg=/ENTRY:DllMain");
    }
    if let Some(flag) = variant {
        rustc.args(["--cfg", flag]);
    }
    let result = rustc
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/dll.rs"))
        .arg("-o")
        .arg(path)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn rust_api_owns_modules_and_copies_resources(bytes: &[u8]) {
    for name in [
        "",
        "invalid.dll",
        "name\0suffix",
        "非ascii",
        &"a".repeat(201),
    ] {
        let error = unsafe { Library::load_registered(bytes, name) }.unwrap_err();
        assert_eq!(error.raw_os_error(), Some(123));
    }
    let library = unsafe { Library::load_registered(bytes, "rust_api") }.unwrap();
    let add =
        unsafe { library.get::<unsafe extern "C" fn(i32, i32) -> i32>(c"FixtureAdd") }.unwrap();
    assert_eq!(unsafe { add(17, 25) }, 42);
    let address = *add as *const () as *const c_void;
    let base = unsafe { owner(address) };
    assert!(!base.is_null());
    let ordinal = unsafe { library.get_ordinal::<*mut c_void>(1) }.unwrap();
    assert_eq!(
        *ordinal as *const (),
        unsafe { GetProcAddress(base, std::ptr::without_provenance(1)) }.unwrap() as *const (),
    );
    let missing = unsafe { library.get::<*mut c_void>(c"MissingExport") }.unwrap_err();
    assert_eq!(missing.raw_os_error(), Some(127));
    let resource = library
        .resource(
            ResourceKey::Name("gReEtInG"),
            ResourceKey::Name("payload"),
            0x040c,
        )
        .unwrap();
    assert_eq!(resource, b"salut");
    assert_eq!(
        library
            .resource(ResourceKey::Name("问候"), ResourceKey::Name("Payload"), 0)
            .unwrap(),
        b"unicode"
    );
    assert_eq!(library.string(1, 0x0409).unwrap(), "abc");
    let text = library.string(2, 0x0409).unwrap();
    assert_eq!(text, "你好");
    assert_eq!(
        library.string(3, 0x0409).unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
    assert_eq!(
        library.string(u32::MAX, 0).unwrap_err().raw_os_error(),
        Some(1814)
    );
    assert!(
        library
            .resource(ResourceKey::Name("Missing"), ResourceKey::Id(6), 0)
            .is_err()
    );
    drop(library);
    assert!(unsafe { owner(address) }.is_null());
    assert_eq!(resource, b"salut");
    assert_eq!(text, "你好");
    let legacy = unsafe { Library::load(bytes) }.unwrap();
    assert_eq!(legacy.string(1, 0x0409).unwrap(), "abc");
}

#[test]
fn ordinary_dll_registration_and_legacy_loading() {
    let directory = std::env::temp_dir().join(format!("memory-module-test-{}", std::process::id()));
    fs::create_dir_all(&directory).unwrap();
    let fixture = directory.join("fixture.dll");
    build_fixture(&fixture, None);
    add_resources(&fixture);
    let bytes = fs::read(&fixture).unwrap();
    rust_api_owns_modules_and_copies_resources(&bytes);
    for mut state in [
        CallbackState {
            fail_commit: true,
            ..Default::default()
        },
        CallbackState {
            fail_resolve: true,
            ..Default::default()
        },
    ] {
        let handle = unsafe {
            MemoryLoadLibraryEx(
                bytes.as_ptr().cast(),
                bytes.len(),
                custom_alloc,
                custom_free,
                custom_load,
                custom_resolve,
                custom_unload,
                std::ptr::from_mut(&mut state).cast(),
            )
        };
        assert!(handle.is_null());
        assert_eq!(state.allocations, 1);
        assert_eq!(state.releases, 1);
        assert_eq!(state.loads, state.unloads);
        if state.fail_resolve {
            assert_eq!(state.loads, 1);
        }
    }
    unsafe {
        let first = MemoryLoadLibraryRegistered(
            bytes.as_ptr().cast(),
            bytes.len(),
            windows_sys::w!("fixture"),
        );
        assert!(!first.is_null(), "{}", std::io::Error::last_os_error());
        let second = MemoryLoadLibraryRegistered(
            bytes.as_ptr().cast(),
            bytes.len(),
            windows_sys::w!("another"),
        );
        assert!(!second.is_null(), "{}", std::io::Error::last_os_error());
        let add = MemoryGetProcAddress(first, c"FixtureAdd".as_ptr().cast());
        let base = owner(add.cast());
        assert!(!base.is_null());
        assert_eq!(
            GetProcAddress(base, c"FixtureAdd".as_ptr().cast()).unwrap() as *const (),
            add as *const ()
        );
        let ordinal = std::ptr::without_provenance(1);
        assert_eq!(
            MemoryGetProcAddress(first, ordinal) as *const (),
            GetProcAddress(base, ordinal.cast()).unwrap() as *const (),
        );
        assert!(MemoryGetProcAddress(first, c"MissingExport".as_ptr().cast()).is_null());
        assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(127));
        let call: unsafe extern "C" fn(i32, i32) -> i32 = std::mem::transmute(add);
        assert_eq!(call(17, 25), 42);
        let query: unsafe extern "C" fn() -> *mut c_void =
            std::mem::transmute(MemoryGetProcAddress(first, c"FixtureOwner".as_ptr().cast()));
        assert_eq!(query(), base);
        #[cfg(not(target_arch = "x86"))]
        {
            let entry = MemoryGetProcAddress(first, c"DllMain".as_ptr());
            assert!(!entry.is_null());
            let mut unwind_base = 0;
            assert!(
                !windows_sys::Win32::System::Diagnostics::Debug::RtlLookupFunctionEntry(
                    entry as _,
                    &mut unwind_base,
                    std::ptr::null_mut()
                )
                .is_null()
            );
            assert_eq!(unwind_base as *mut c_void, base);
        }
        let ntdll = GetModuleHandleW(windows_sys::w!("ntdll.dll"));
        let lookup: unsafe extern "system" fn(*const c_void, *mut *mut c_void) -> *mut c_void =
            std::mem::transmute(
                GetProcAddress(ntdll, c"RtlPcToFileHeader".as_ptr().cast()).unwrap(),
            );
        let mut native_base = std::ptr::null_mut();
        assert_eq!(lookup(add.cast(), &mut native_base), base);
        assert_eq!(native_base, base);
        let other = MemoryGetProcAddress(second, c"FixtureAdd".as_ptr().cast());
        assert_ne!(owner(other.cast()), base);
        let mut name = [0u16; 512];
        assert!(GetModuleFileNameW(base, name.as_mut_ptr(), name.len() as u32) > 0);
        assert_eq!(GetModuleHandleW(name.as_ptr()), base);
        MemoryFreeLibrary(first);
        assert!(owner(add.cast()).is_null());
        assert!(lookup(add.cast(), &mut native_base).is_null());
        assert!(GetModuleHandleW(name.as_ptr()).is_null());
        assert!(!owner(other.cast()).is_null());
        MemoryFreeLibrary(second);
        let legacy = MemoryLoadLibrary(bytes.as_ptr().cast(), bytes.len());
        assert!(!legacy.is_null());
        let id = MemoryFindResource(
            legacy,
            std::ptr::without_provenance(1),
            std::ptr::without_provenance(6),
        );
        assert!(!id.is_null());
        assert_eq!(
            MemoryFindResource(legacy, c"#1".as_ptr(), c"#6".as_ptr()),
            id
        );
        for (language, expected) in [(0x0409, b"hello"), (0x040c, b"salut"), (0xffff, b"hello")] {
            let found =
                MemoryFindResourceEx(legacy, c"gReEtInG".as_ptr(), c"payload".as_ptr(), language);
            assert!(!found.is_null());
            assert_eq!(MemorySizeofResource(legacy, found), 5);
            assert_eq!(
                std::slice::from_raw_parts(MemoryLoadResource(legacy, found).cast::<u8>(), 5),
                expected
            );
        }
        for (name, typ, error) in [(c"Greet", c"Payload", 1814), (c"Greeting", c"Pay", 1813)] {
            assert!(MemoryFindResource(legacy, name.as_ptr(), typ.as_ptr()).is_null());
            assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(error));
        }
        assert_eq!(MemorySizeofResource(legacy, std::ptr::null()), 0);
        assert!(MemoryLoadResource(legacy, std::ptr::null()).is_null());
        let mut buffer = [b'!' as i8; 4];
        assert_eq!(
            MemoryLoadStringEx(legacy, 1, buffer.as_mut_ptr(), 4, 0x0409),
            3
        );
        assert_eq!(buffer.map(|byte| byte as u8), *b"abc\0");
        assert_eq!(MemoryLoadString(legacy, 1, buffer.as_mut_ptr(), 2), 2);
        assert_eq!(MemoryLoadString(legacy, 0, buffer.as_mut_ptr(), 4), 0);
        assert_eq!(buffer[0], 0);
        let add = MemoryGetProcAddress(legacy, c"FixtureAdd".as_ptr().cast());
        assert!(owner(add.cast()).is_null());
        MemoryFreeLibrary(legacy);
        for name in [
            windows_sys::w!(""),
            windows_sys::w!("../bad"),
            windows_sys::w!("bad.dll"),
        ] {
            assert!(
                MemoryLoadLibraryRegistered(bytes.as_ptr().cast(), bytes.len(), name).is_null()
            );
            assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(123));
        }
        assert!(
            MemoryLoadLibraryRegistered(bytes.as_ptr().cast(), 4, windows_sys::w!("broken"))
                .is_null()
        );
    }
    for (define, expected_error) in [("fail_attach", 1114), ("static_tls", 50)] {
        build_fixture(&fixture, Some(define));
        let bytes = fs::read(&fixture).unwrap();
        // Repeated failures exercise removal of any partial registration.
        for _ in 0..3 {
            unsafe {
                let module = MemoryLoadLibraryRegistered(
                    bytes.as_ptr().cast(),
                    bytes.len(),
                    windows_sys::w!("failing"),
                );
                assert!(module.is_null());
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(expected_error)
                );
            }
        }
    }
    fs::remove_dir_all(directory).unwrap();
}
