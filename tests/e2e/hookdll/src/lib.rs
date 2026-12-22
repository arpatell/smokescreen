//! Test DLL: if it is ever loaded into a process, it writes a marker file
//! named after that process id.
use std::ffi::c_void;

#[link(name = "user32")]
extern "system" {
    fn CallNextHookEx(h: *mut c_void, code: i32, w: usize, l: isize) -> isize;
}

#[no_mangle]
pub extern "system" fn DllMain(_h: *mut c_void, reason: u32, _r: *mut c_void) -> i32 {
    if reason == 1 {
        let pid = std::process::id();
        let _ = std::fs::write(
            std::env::temp_dir().join(format!("smk-hook-{pid}.txt")),
            "loaded",
        );
    }
    1
}

#[no_mangle]
pub extern "system" fn HookProc(code: i32, w: usize, l: isize) -> isize {
    unsafe { CallNextHookEx(std::ptr::null_mut(), code, w, l) }
}
