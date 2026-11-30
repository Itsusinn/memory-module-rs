# memory-module-rs

The `memory-module` crate provides low-level APIs for loading Windows
DLLs/EXEs from memory.

The crate implements PE loading, resource lookup and native module registration
through a Rust API. Custom callbacks use the Rust calling convention.
Windows bindings use `windows-sys`. Allocation and symbol pointers use
`std::ffi::c_void`, and ANSI string pointers use `std::ffi::c_char`.
Custom callbacks using `winapi`'s opaque pointer types must adopt these types.
PE file headers and sections use `object`; registration uses `iced-x86` on
x86/x64 and `yaxpeax-arm` on ARM64 to decode native loader instructions.

## Validation

The crate uses Rust edition 2024. CI runs native Windows DLL tests and Miri
with `-Zmiri-strict-provenance` for x64, ARM64 and 32-bit targets. Miri checks
PE reads, image bounds, relocations, resource parsing and intrusive lists.
Windows DLL execution, private loader APIs and CRT conversion use native tests.
The x86 decoder runs separately with permissive provenance and Tree Borrows
because `iced-x86` stores input pointers as integers and uses enclosing handler
structures through pointers to their first fields.

## Fork status

This fork extends indygreg's Rust bindings with optional native module
registration and a generic fix that preserves PE section sizes. Callers
supply their own DLL bytes and names. The previous Wintun-specific feature
has been replaced by `module-registration`.

Registration is tested with a small Rust DLL and Wintun on Windows x86/x64
and Windows 11 ARM64 (build 26300.9457).
This is a downstream extension
and is maintained separately from the upstream bindings.

## Optional module registration

On Windows x86/x64/ARM64 MSVC, enable `module-registration` and call
`MemoryLoadLibraryRegistered(data, size, name)`. The caller supplies DLL bytes
and a UTF-16 basename containing 1..=200 ASCII letters, digits, underscores or
hyphens. A unique address suffix and `.dll` are appended.

The loader registers the image before TLS callbacks and process attach, so
Windows module queries resolve addresses to this DLL. It unregisters after
process detach. Release the handle with `MemoryFreeLibrary` after all calls,
callbacks and native references have ended. Native handles obtained through
module queries must not be used to unload the image's owning reference.

The existing `MemoryLoadLibrary` and `MemoryLoadLibraryEx` retain their
unregistered behavior. All paths preserve the input PE section sizes.
Registration uses private Windows layouts and returns `ERROR_NOT_SUPPORTED`
for unrecognized layouts or static TLS. Thread attach/detach notifications
and static TLS allocation are unsupported. Other MemoryModule limitations,
including dependency loading through the system loader, still apply.
ARM32 is not supported.

## Credits

- Joachim Bauch's original PE memory loader. [MemoryModule](https://github.com/fancycode/MemoryModule)
- Gregory Szorc's original Rust bindings. [rs-memory-module-sys](https://github.com/indygreg/rs-memory-module-sys)
- bb107's module registration approach, used as the basis for
  `src/registration.rs` at commit `588b48ebc728bb24438d2db71cf2747454593bdb`.
  [MemoryModulePP](https://github.com/bb107/MemoryModulePP)

## License

The project uses MPL-2.0. [License](LICENSE)

The module registration code includes MIT-licensed adaptations from
MemoryModulePP. [Third-party MIT license](LICENSE-MIT)
