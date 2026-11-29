#![cfg(all(windows, feature = "module-registration"))]

use memory_module_sys::{
    MemoryFreeLibrary, MemoryGetProcAddress, MemoryLoadLibrary, MemoryLoadLibraryRegistered,
};
use std::{ffi::c_void, fs};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleFileNameW, GetModuleHandleExW, GetModuleHandleW, GetProcAddress,
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
};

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

#[test]
fn ordinary_dll_registration_and_legacy_loading() {
    let directory = std::env::temp_dir().join(format!("memory-module-test-{}", std::process::id()));
    fs::create_dir_all(&directory).unwrap();
    let fixture = directory.join("fixture.dll");
    let compiler = cc::Build::new()
        .target("x86_64-pc-windows-msvc")
        .host("x86_64-pc-windows-msvc")
        .opt_level(0)
        .cargo_metadata(false)
        .get_compiler();
    let result = compiler
        .to_command()
        .current_dir(&directory)
        .arg("/LD")
        .arg("/GS-")
        .arg(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixture.c"))
        .arg("/link")
        .arg("/NODEFAULTLIB")
        .arg("/ENTRY:DllMain")
        .arg("kernel32.lib")
        .arg(format!("/OUT:{}", fixture.display()))
        .output()
        .unwrap();
    assert!(result.status.success(), "{:?}", result);
    let bytes = fs::read(&fixture).unwrap();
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
        let add = MemoryGetProcAddress(first, b"FixtureAdd\0".as_ptr().cast());
        let base = owner(add.cast());
        assert!(!base.is_null());
        assert_eq!(
            GetProcAddress(base, b"FixtureAdd\0".as_ptr().cast()).unwrap() as *const (),
            add as *const ()
        );
        let call: unsafe extern "C" fn(i32, i32) -> i32 = std::mem::transmute(add);
        assert_eq!(call(17, 25), 42);
        let query: unsafe extern "C" fn() -> *mut c_void = std::mem::transmute(
            MemoryGetProcAddress(first, b"FixtureOwner\0".as_ptr().cast()),
        );
        assert_eq!(query(), base);
        let ntdll = GetModuleHandleW(windows_sys::w!("ntdll.dll"));
        let lookup: unsafe extern "system" fn(*const c_void, *mut *mut c_void) -> *mut c_void =
            std::mem::transmute(GetProcAddress(ntdll, b"RtlPcToFileHeader\0".as_ptr()).unwrap());
        let mut native_base = std::ptr::null_mut();
        assert_eq!(lookup(add.cast(), &mut native_base), base);
        assert_eq!(native_base, base);
        let other = MemoryGetProcAddress(second, b"FixtureAdd\0".as_ptr().cast());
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
        let add = MemoryGetProcAddress(legacy, b"FixtureAdd\0".as_ptr().cast());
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
    for (define, expected_error) in [("FAIL_ATTACH", 1114), ("STATIC_TLS", 50)] {
        let mut command = compiler.to_command();
        command
            .current_dir(&directory)
            .arg("/LD")
            .arg("/GS-")
            .arg(format!("/D{define}"))
            .arg(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixture.c"))
            .arg("/link")
            .arg("kernel32.lib")
            .arg(format!("/OUT:{}", fixture.display()));
        let result = command.output().unwrap();
        assert!(result.status.success(), "{:?}", result);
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
