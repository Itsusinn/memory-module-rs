// Adapted from MemoryModulePP, commit 588b48ebc728bb24438d2db71cf2747454593bdb.
// See LICENSE-MIT for the original MIT license.
//! Intrusive list mutations; callers hold the Windows loader lock.
#![deny(unsafe_op_in_unsafe_fn)]
use windows_sys::Win32::System::Kernel::LIST_ENTRY as List;
pub(super) unsafe fn append(head: *mut List, entry: *mut List) {
    // SAFETY: the caller holds the loader lock, supplies a well-formed circular
    // list and an unlinked entry whose storage outlives its list membership.
    unsafe {
        (*entry).Blink = (*head).Blink;
        (*entry).Flink = head;
        (*(*head).Blink).Flink = entry;
        (*head).Blink = entry;
    }
}
pub(super) unsafe fn remove(entry: *mut List) {
    // SAFETY: the caller holds the loader lock and entry is linked with valid
    // predecessor/successor pointers. No allocation is released here.
    unsafe {
        (*(*entry).Blink).Flink = (*entry).Flink;
        (*(*entry).Flink).Blink = (*entry).Blink;
    }
}
