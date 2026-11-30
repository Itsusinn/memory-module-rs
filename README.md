# memory-module-rs

Load Windows DLLs and EXEs from memory with an owned `Library`, lifetime-bound
`Symbol` exports, resource lookup and optional native module registration.

## Usage

```rust,no_run
use memory_module::Library;

unsafe fn example(bytes: &[u8]) -> std::io::Result<()> {
    // SAFETY: the caller has verified the DLL and its lifecycle requirements.
    let library = unsafe { Library::load(bytes)? };
    let add = unsafe {
        library.get::<unsafe extern "C" fn(i32, i32) -> i32>(c"FixtureAdd")?
    };
    assert_eq!(unsafe { add(17, 25) }, 42);
    let text = library.string(1, 0x0409)?;
    Ok(())
}
```

`Library` unloads on drop. Loading code and choosing an export's exact pointer
type are `unsafe`; use trusted binaries and follow the API safety contracts.
Finish all native calls, threads, callbacks and references before dropping the
library. Libraries are not `Send` or `Sync`.

Resource reads return owned `Vec<u8>` or `String` values. The `Memory*` functions
remain available at the crate root and under `raw` for compatibility and custom
allocation/dependency callbacks.

## Native module registration

Module registration makes an in-memory DLL visible to Windows module queries
such as `GetModuleHandleExW` and `GetModuleFileNameW`, supporting DLLs that need
to identify their own module.

Enable `module-registration` on Windows x86/x64/ARM64 MSVC:

```rust,ignore
let library = unsafe { Library::load_registered(bytes, "my_module")? };
```

Names accept 1..=200 ASCII letters, digits, underscores or hyphens; a unique
suffix and `.dll` are appended. Do not unload it through native module handles.

Registration uses private Windows layouts and returns `ERROR_NOT_SUPPORTED` for
unrecognized layouts or static TLS. Static TLS allocation, thread attach/detach
notifications and ARM32 are unsupported. Dependencies use the system loader.
`MemoryLoadLibrary` and `MemoryLoadLibraryEx` remain unregistered.

## Validation

CI covers native Windows DLL loading and Miri on x86, x64 and ARM64.

## Credits

- [MemoryModule](https://github.com/fancycode/MemoryModule) by Joachim Bauch.
- [rs-memory-module-sys](https://github.com/indygreg/rs-memory-module-sys) by Gregory Szorc.
- [MemoryModulePP](https://github.com/bb107/MemoryModulePP) by bb107.

## License

[MPL-2.0](LICENSE), with [MIT-licensed adaptations](LICENSE-MIT) from MemoryModulePP.
