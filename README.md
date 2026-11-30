# memory-module-rs

The `memory-module` crate loads Windows DLLs/EXEs from memory through an owned
`Library`, typed `Symbol` borrows and `Result` errors.

The crate implements PE loading, resource lookup and native module registration
through a Rust API. Custom callbacks use the Rust calling convention.
Windows bindings use `windows-sys`. Allocation and symbol pointers use
`std::ffi::c_void`, and ANSI string pointers use `std::ffi::c_char`.
Custom callbacks using `winapi`'s opaque pointer types must adopt these types.
PE file headers and sections use `object`; registration uses `iced-x86` on
x86/x64 and `yaxpeax-arm` on ARM64 to decode native loader instructions.

## Rust API

```rust,no_run
use memory_module::Library;

# unsafe fn example(bytes: &[u8]) -> std::io::Result<()> {
// SAFETY: the caller has verified the DLL and its initialization/teardown contracts.
let library = unsafe { Library::load(bytes)? };
let add = unsafe {
    library.get::<unsafe extern "C" fn(i32, i32) -> i32>(c"FixtureAdd")?
};
assert_eq!(unsafe { add(17, 25) }, 42);
let text = library.string(1, 0x0409)?;
# Ok(())
# }
```

Loading native code and selecting an export's type remain `unsafe`.
`Library` unloads automatically; `Symbol` borrows cannot outlive it. Copied
function pointers and native references still require the caller to keep it
alive. Resource reads return owned `Vec<u8>` and UTF-16 strings return `String`.
Modules are not `Send`/`Sync`; callers must audit DLL-specific threading before
sharing them. The previous functions remain available at the root and under
`raw` for compatibility and custom allocation/dependency callbacks.

## Internal structure

| Area | Responsibility |
| --- | --- |
| `library.rs` | Owned public API and lifetime-bound symbols. |
| `loader/api.rs`, `loader/callbacks.rs` | Raw compatibility handles and custom/system callbacks. |
| `loader/pe.rs` | Borrowed PE headers and sections parsed with `object`, without unsafe code. |
| `loader/image.rs`, `mapping.rs`, `sections.rs` | Image bounds, allocation, copying and page permissions. |
| `loader/imports.rs`, `exports.rs`, `relocations.rs`, `lifecycle.rs` | Separate loading phases, symbol lookup and native initialization/teardown. |
| `registration/` | Private layouts, read-only discovery, instruction decoding, locks and native table transactions. |
| `resources/tree.rs`, `resources/string_table.rs` | Bounded resource and UTF-16 parsing, without unsafe code. |

The loading pipeline borrows input bytes, validates the PE layout, allocates
an owned `Box<Module>`, copies sections, relocates, resolves imports, sets page
permissions, then registers and initializes native code. Only a successful load
transfers the box into a raw handle. Failures use the same teardown path as
normal unloading: detach, unregister, unload dependencies, then free the image.
If native unregistration fails, all owners are retained because Windows still
references them; raw handles can retry teardown.

Image views and resource metadata borrow their owner. Section headers are
borrowed directly from `object` instead of copied into a second representation.
Export strings are read only through their NUL terminator, without creating a
slice over unrelated image pages. Process-memory reads accept only audited
native value types; a `Copy` bound alone does not establish byte validity.
These layouts can contain padding, so they do not satisfy `object::pod::Pod`.
Loader and image-table locks use RAII guards. The crate denies implicit unsafe
operations inside unsafe functions; loading and calling native code still
require the public safety contracts.

Custom callbacks remain function pointers to preserve the compatibility API.
Resource-name case folding is passed to the pure parser as a statically
dispatched function, retaining the CRT locale behavior at the native boundary.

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
`unsafe { Library::load_registered(bytes, name) }`. The caller supplies DLL bytes
and a Rust string containing 1..=200 ASCII letters, digits, underscores or
hyphens. A unique address suffix and `.dll` are appended.

The loader registers the image before TLS callbacks and process attach, so
Windows module queries resolve addresses to this DLL. It unregisters after
process detach. Drop the library after all calls,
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
