// Adapted from MemoryModulePP, commit 588b48ebc728bb24438d2db71cf2747454593bdb.
// See LICENSE-MIT for the original MIT license.
//! Audited private Windows layouts and their ABI assertions.
use std::mem::{offset_of, size_of};
use windows_sys::Win32::{
    Foundation::UNICODE_STRING as Unicode,
    System::Kernel::{LIST_ENTRY as List, RTL_BALANCED_NODE as Node},
};
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct Tree {
    pub(super) root: *mut Node,
    pub(super) minimum: *mut Node,
}
#[repr(C)]
pub(super) struct Ddag {
    pub(super) modules: List,
    pub(super) tags: usize,
    pub(super) count: u32,
    pub(super) unloading: u32,
    pub(super) lowest: u32,
    pub(super) dependencies: usize,
    pub(super) incoming: usize,
    pub(super) state: i32,
    pub(super) condense: usize,
    pub(super) preorder: u32,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct LdrEntry {
    pub(super) load: List,
    pub(super) memory: List,
    pub(super) init: List,
    pub(super) base: usize,
    pub(super) entry: usize,
    pub(super) image_size: u32,
    pub(super) full_name: Unicode,
    pub(super) name: Unicode,
    pub(super) flags: u32,
    pub(super) load_count: u16,
    pub(super) tls: u16,
    pub(super) hash: List,
    pub(super) timestamp: u32,
    pub(super) activation: usize,
    pub(super) lock: usize,
    pub(super) ddag: *mut Ddag,
    pub(super) node_module: List,
    pub(super) context: usize,
    pub(super) parent_base: usize,
    pub(super) switch_back: usize,
    pub(super) base_node: Node,
    pub(super) mapping_node: Node,
    pub(super) original_base: usize,
    pub(super) load_time: u64,
    pub(super) name_hash: u32,
    pub(super) reason: u32,
    pub(super) path_options: u32,
    pub(super) references: u32,
    pub(super) dependent_flags: u32,
    pub(super) signing: u8,
    pub(super) checksum: u32,
    pub(super) active_patch: usize,
    pub(super) hot_patch: u32,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct ImageEntry {
    pub(super) exceptions: usize,
    pub(super) base: usize,
    pub(super) image_size: u32,
    pub(super) exception_size: u32,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct ImageTable {
    pub(super) count: u32,
    pub(super) capacity: u32,
    pub(super) epoch: u32,
    pub(super) overflow: u32,
    pub(super) entries: [ImageEntry; 512],
}
pub(super) type LockLoader = unsafe extern "system" fn(u32, *mut u32, *mut usize) -> i32;
pub(super) type UnlockLoader = unsafe extern "system" fn(u32, usize) -> i32;
pub(super) type InsertNode = unsafe extern "system" fn(*mut Tree, *mut Node, u8, *mut Node);
pub(super) type RemoveNode = unsafe extern "system" fn(*mut Tree, *mut Node);
pub(super) type HashName = unsafe extern "system" fn(*const Unicode, u8, u32, *mut u32) -> i32;

const _: () = {
    assert!(
        offset_of!(LdrEntry, base)
            == if cfg!(target_pointer_width = "64") {
                0x30
            } else {
                0x18
            }
    );
    assert!(
        offset_of!(LdrEntry, hash)
            == if cfg!(target_pointer_width = "64") {
                0x70
            } else {
                0x3c
            }
    );
    assert!(
        offset_of!(LdrEntry, ddag)
            == if cfg!(target_pointer_width = "64") {
                0x98
            } else {
                0x50
            }
    );
    assert!(
        offset_of!(LdrEntry, base_node)
            == if cfg!(target_pointer_width = "64") {
                0xc8
            } else {
                0x68
            }
    );
    assert!(
        offset_of!(LdrEntry, name_hash)
            == if cfg!(target_pointer_width = "64") {
                0x108
            } else {
                0x90
            }
    );
    assert!(
        offset_of!(LdrEntry, references)
            == if cfg!(target_pointer_width = "64") {
                0x114
            } else {
                0x9c
            }
    );
    assert!(
        offset_of!(LdrEntry, checksum)
            == if cfg!(target_pointer_width = "64") {
                0x120
            } else {
                0xa8
            }
    );
    assert!(
        offset_of!(Ddag, state)
            == if cfg!(target_pointer_width = "64") {
                0x38
            } else {
                0x20
            }
    );
    assert!(
        size_of::<ImageEntry>()
            == if cfg!(target_pointer_width = "64") {
                24
            } else {
                16
            }
    );
};

pub(super) fn load_head(ldr: usize) -> usize {
    ldr + 8 + size_of::<usize>()
}

#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct RuntimeFunction {
    pub(super) begin: u32,
    pub(super) end: u32,
    pub(super) unwind: u32,
}
