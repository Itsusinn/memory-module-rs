# memory-module-rs

The `memory-module-sys` crate provides low-level APIs for loading Windows
DLLs/EXEs from memory.

PE mapping, imports, relocations, initialization, unloading and native module
registration are implemented in Rust with the existing C ABI. Private-layout
discovery uses checked process-memory reads. The resource directory reader
remains in C.

The string resource APIs, `MemoryLoadString` and `MemoryLoadStringEx`, use
Rust to decode length-prefixed entries within the resource block.

## Validation

The crate uses Rust edition 2024. CI runs native Windows DLL tests and Miri
with `-Zmiri-strict-provenance` for 64-bit and 32-bit targets. Miri checks
PE reads, image bounds, relocations, resource parsing and intrusive lists.
Windows DLL execution, private loader APIs and CRT conversion use native tests.

## Fork status

This fork extends indygreg's Rust bindings with optional native module
registration and a generic fix that preserves PE section sizes. Callers
supply their own DLL bytes and names. The previous Wintun-specific feature
has been replaced by `module-registration`.

The original loading APIs remain available. Registration is tested with a
small C DLL and Wintun on Windows 10/11 x64. This is a downstream extension
and is maintained separately from the upstream bindings.

## Optional module registration

On Windows 10/11 x64 MSVC, enable `module-registration` and call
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

## Credits

- Joachim Bauch's original PE memory loader. [MemoryModule](https://github.com/fancycode/MemoryModule)
- Gregory Szorc's original Rust bindings. [rs-memory-module-sys](https://github.com/indygreg/rs-memory-module-sys)
- bb107's module registration approach, used as the basis for
  `src/registration.rs` at commit `588b48ebc728bb24438d2db71cf2747454593bdb`.
  [MemoryModulePP](https://github.com/bb107/MemoryModulePP)

## License

The bindings and MemoryModule loader use MPL-2.0. The module registration
code includes MIT-licensed adaptations from MemoryModulePP.
[MemoryModulePP license](vendor/LICENSE-MMPP)
