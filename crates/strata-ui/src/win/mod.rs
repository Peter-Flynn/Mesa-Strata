// SPDX-License-Identifier: CC0-1.0

pub mod icon;
pub mod tray;

use std::marker::PhantomData;
use std::ptr::null;

use windows_sys::Win32::Foundation::{S_FALSE, S_OK};
use windows_sys::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
};

pub struct ComStaGuard {
    should_uninit: bool,
    // COM STA apartment lifetime is strictly thread-affine.
    _not_send: PhantomData<*mut ()>,
}

impl ComStaGuard {
    pub fn enter() -> Self {
        let flags = (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32;
        // SAFETY: Per-thread STA COM init for Shell APIs; `CoUninitialize` runs on Drop only for `S_OK`/`S_FALSE`.
        let hr = unsafe { CoInitializeEx(null(), flags) };
        Self { should_uninit: hr == S_OK || hr == S_FALSE, _not_send: PhantomData }
    }
}

impl Drop for ComStaGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: Matches a successful `CoInitializeEx` on this thread.
            unsafe {
                CoUninitialize();
            }
        }
    }
}
