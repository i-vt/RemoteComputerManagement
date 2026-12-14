// src/agent/input.rs
//
// Remote input injection: mouse (move/button/wheel), keyboard (VK down/up)
// and Unicode text. Events arrive as JSON from the server (operator panel
// or Rhai extensions via internal_send_input) and are applied with
// SendInput on Windows.
//
// Mouse coordinates are normalized floats (0.0..=1.0) over the captured
// desktop and are scaled to the absolute virtual-desktop range
// (0..=65535) that SendInput expects, so multi-monitor targets work.
//
// Non-Windows builds accept and validate events but return a clear error
// when asked to apply them.

use serde::{Deserialize, Serialize};

use crate::strcrypt_rt;
use strcrypt::aes_str;

/// Longest Unicode text a single event may carry.
const MAX_TEXT_LEN: usize = 4096;

// ── Event model ────────────────────────────────────────────────────────

/// One input event. Serde: externally tagged on `t` with short variant
/// names; this shape is the wire contract with the panel and with Rhai.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t")]
pub enum InputEvent {
    /// Normalized pointer position.
    #[serde(rename = "move")]
    MouseMove { x: f64, y: f64 },
    /// Button press/release at a normalized position.
    #[serde(rename = "button")]
    MouseButton { button: MouseButton, down: bool, x: f64, y: f64 },
    /// Wheel scroll at a normalized position. delta: +/- WHEEL_DELTA steps.
    #[serde(rename = "wheel")]
    MouseWheel { delta: i32, x: f64, y: f64 },
    /// Virtual-key press/release.
    #[serde(rename = "key")]
    Key { vk: u16, down: bool },
    /// Unicode text (typed as KEYEVENTF_UNICODE pairs).
    #[serde(rename = "text")]
    Text { text: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MouseButton {
    Left,
    Right,
    Middle,
}

/// Parse and validate an event JSON payload. Platform-independent.
pub fn parse_event(json: &str) -> Result<InputEvent, String> {
    let ev: InputEvent = serde_json::from_str(json.trim())
        .map_err(|e| format!("{}{}", aes_str!("bad input event: "), e))?;
    validate_event(&ev)?;
    Ok(ev)
}

/// Validate field ranges before any platform call.
pub fn validate_event(ev: &InputEvent) -> Result<(), String> {
    match ev {
        InputEvent::MouseMove { x, y }
        | InputEvent::MouseButton { x, y, .. }
        | InputEvent::MouseWheel { x, y, .. } => {
            if !x.is_finite() || !y.is_finite() {
                return Err(aes_str!("coordinates must be finite"));
            }
            Ok(())
        }
        InputEvent::Key { .. } => Ok(()),
        InputEvent::Text { text } => {
            if text.chars().count() > MAX_TEXT_LEN {
                return Err(aes_str!("text event too long"));
            }
            Ok(())
        }
    }
}

/// Apply a JSON-encoded event. Returns Ok(()) once injected.
pub fn apply_json(json: &str) -> Result<(), String> {
    let ev = parse_event(json)?;
    apply(&ev)
}

/// Apply a parsed event. Windows: SendInput. Elsewhere: clear error.
pub fn apply(ev: &InputEvent) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        unsafe { windows::apply(ev) }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = ev;
        Err(aes_str!("input injection requires a Windows agent (SendInput)"))
    }
}

/// Read the operator-session clipboard (CF_UNICODETEXT). Windows only.
pub fn clipboard_get() -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        unsafe { windows::clipboard_get() }
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err(aes_str!("clipboard read requires a Windows agent"))
    }
}

/// Write text into the operator-session clipboard (CF_UNICODETEXT).
pub fn clipboard_set(text: &str) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        unsafe { windows::clipboard_set(text) }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = text;
        Err(aes_str!("clipboard write requires a Windows agent"))
    }
}

/// Normalized [0.0, 1.0] -> absolute virtual-desktop coordinate
/// [0, 65535]. Out-of-range inputs clamp instead of wrapping.
pub fn norm_to_absolute(v: f64) -> i32 {
    (v.clamp(0.0, 1.0) * 65535.0).round() as i32
}

/// VKs that need KEYEVENTF_EXTENDEDKEY for correct delivery.
/// (arrows, nav cluster, right modifiers, numpad divide, etc.)
pub fn is_extended_vk(vk: u16) -> bool {
    matches!(vk,
        0x21..=0x28   // page up/down, end, home, arrows
        | 0x2D | 0x2E // insert, delete
        | 0x5B | 0x5C // left/right Win
        | 0x6F        // numpad /
        | 0xA3 | 0xA5 // right Ctrl, right Alt
    )
}

// ── Windows SendInput backend ──────────────────────────────────────────

#[cfg(target_os = "windows")]
mod windows {
    use std::sync::OnceLock;

    use strcrypt::aes_str;
    use crate::strcrypt_rt;
    use crate::agent::injection::win_resolve::{resolve_ptr, fnv1a_32};

    use super::{is_extended_vk, norm_to_absolute, InputEvent, MouseButton};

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
    const MOUSEEVENTF_VIRTUALDESK: u32 = 0x4000;
    const MOUSEEVENTF_ABSOLUTE: u32 = 0x8000;

    const KEYEVENTF_EXTENDEDKEY: u32 = 0x0001;
    const KEYEVENTF_KEYUP: u32 = 0x0002;
    const KEYEVENTF_UNICODE: u32 = 0x0004;

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct MouseInput {
        dx: i32,
        dy: i32,
        mouse_data: u32,
        dw_flags: u32,
        time: u32,
        dw_extra_info: usize,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct KeybdInput {
        w_vk: u16,
        w_scan: u16,
        dw_flags: u32,
        time: u32,
        dw_extra_info: usize,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    union InputUnion {
        mi: MouseInput,
        ki: KeybdInput,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct Input {
        r#type: u32,
        u: InputUnion,
    }

    type FnSendInput = unsafe extern "system" fn(u32, *mut Input, i32) -> u32;
    type FnGetLastError = unsafe extern "system" fn() -> u32;

    /// Lazily resolved from user32.dll by name hash (import-table hygiene).
    unsafe fn send_input_fn() -> Option<FnSendInput> {
        static P: OnceLock<usize> = OnceLock::new();
        let p = *P.get_or_init(|| resolve_ptr(b"user32.dll\0", fnv1a_32(b"SendInput")));
        if p == 0 { None } else { Some(std::mem::transmute::<usize, FnSendInput>(p)) }
    }
    unsafe fn last_error_fn() -> Option<FnGetLastError> {
        static P: OnceLock<usize> = OnceLock::new();
        let p = *P.get_or_init(|| resolve_ptr(b"kernel32.dll\0", fnv1a_32(b"GetLastError")));
        if p == 0 { None } else { Some(std::mem::transmute::<usize, FnGetLastError>(p)) }
    }

    fn mouse_move_input(x: f64, y: f64) -> Input {
        Input {
            r#type: INPUT_MOUSE,
            u: InputUnion {
                mi: MouseInput {
                    dx: norm_to_absolute(x),
                    dy: norm_to_absolute(y),
                    mouse_data: 0,
                    dw_flags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                    time: 0,
                    dw_extra_info: 0,
                },
            },
        }
    }

    fn mouse_button_input(button: MouseButton, down: bool, x: f64, y: f64) -> Input {
        let flag = match (button, down) {
            (MouseButton::Left, true) => MOUSEEVENTF_LEFTDOWN,
            (MouseButton::Left, false) => MOUSEEVENTF_LEFTUP,
            (MouseButton::Right, true) => MOUSEEVENTF_RIGHTDOWN,
            (MouseButton::Right, false) => MOUSEEVENTF_RIGHTUP,
            (MouseButton::Middle, true) => MOUSEEVENTF_MIDDLEDOWN,
            (MouseButton::Middle, false) => MOUSEEVENTF_MIDDLEUP,
        };
        // Position is carried along so a click without a preceding move
        // still lands at the right spot.
        Input {
            r#type: INPUT_MOUSE,
            u: InputUnion {
                mi: MouseInput {
                    dx: norm_to_absolute(x),
                    dy: norm_to_absolute(y),
                    mouse_data: 0,
                    dw_flags: flag | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                    time: 0,
                    dw_extra_info: 0,
                },
            },
        }
    }

    fn mouse_wheel_input(delta: i32, x: f64, y: f64) -> Input {
        Input {
            r#type: INPUT_MOUSE,
            u: InputUnion {
                mi: MouseInput {
                    dx: norm_to_absolute(x),
                    dy: norm_to_absolute(y),
                    mouse_data: delta as u32,
                    dw_flags: MOUSEEVENTF_WHEEL | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                    time: 0,
                    dw_extra_info: 0,
                },
            },
        }
    }

    fn key_input(vk: u16, down: bool) -> Input {
        let mut flags = 0;
        if !down { flags |= KEYEVENTF_KEYUP; }
        if is_extended_vk(vk) { flags |= KEYEVENTF_EXTENDEDKEY; }
        Input {
            r#type: INPUT_KEYBOARD,
            u: InputUnion {
                ki: KeybdInput {
                    w_vk: vk,
                    w_scan: 0,
                    dw_flags: flags,
                    time: 0,
                    dw_extra_info: 0,
                },
            },
        }
    }

    fn unicode_input(unit: u16, down: bool) -> Input {
        Input {
            r#type: INPUT_KEYBOARD,
            u: InputUnion {
                ki: KeybdInput {
                    w_vk: 0,
                    w_scan: unit,
                    dw_flags: KEYEVENTF_UNICODE | if down { 0 } else { KEYEVENTF_KEYUP },
                    time: 0,
                    dw_extra_info: 0,
                },
            },
        }
    }

    /// Expand an event into the flat INPUT batch SendInput consumes.
    fn build_batch(ev: &InputEvent) -> Vec<Input> {
        match ev {
            InputEvent::MouseMove { x, y } => vec![mouse_move_input(*x, *y)],
            InputEvent::MouseButton { button, down, x, y } => {
                vec![mouse_move_input(*x, *y), mouse_button_input(*button, *down, *x, *y)]
            }
            InputEvent::MouseWheel { delta, x, y } => {
                vec![mouse_move_input(*x, *y), mouse_wheel_input(*delta, *x, *y)]
            }
            InputEvent::Key { vk, down } => vec![key_input(*vk, *down)],
            InputEvent::Text { text } => {
                let mut out = Vec::new();
                for unit in text.encode_utf16() {
                    out.push(unicode_input(unit, true));
                    out.push(unicode_input(unit, false));
                }
                out
            }
        }
    }

    pub unsafe fn apply(ev: &InputEvent) -> Result<(), String> {
        let f = send_input_fn().ok_or_else(|| aes_str!("SendInput unresolved"))?;
        let mut batch = build_batch(ev);
        if batch.is_empty() {
            return Ok(());
        }
        let sent = f(
            batch.len() as u32,
            batch.as_mut_ptr(),
            std::mem::size_of::<Input>() as i32,
        );
        if sent as usize == batch.len() {
            Ok(())
        } else {
            let code = last_error_fn().map(|f| f()).unwrap_or(0);
            Err(format!(
                "{} {}/{} {} {}",
                aes_str!("SendInput delivered"), sent, batch.len(),
                aes_str!("events; win32 error"), code,
            ))
        }
    }

    // ── Session clipboard (CF_UNICODETEXT) ───────────────────────────

    const CF_UNICODETEXT: u32 = 13;
    const GMEM_MOVEABLE: u32 = 0x2000;

    type FnOpenClipboard = unsafe extern "system" fn(*mut std::ffi::c_void) -> i32;
    type FnEmptyClipboard = unsafe extern "system" fn() -> i32;
    type FnCloseClipboard = unsafe extern "system" fn() -> i32;
    type FnGetClipboardData = unsafe extern "system" fn(u32) -> *mut std::ffi::c_void;
    type FnSetClipboardData =
        unsafe extern "system" fn(u32, *mut std::ffi::c_void) -> *mut std::ffi::c_void;
    type FnGlobalLock =
        unsafe extern "system" fn(*mut std::ffi::c_void) -> *mut std::ffi::c_void;
    type FnGlobalUnlock = unsafe extern "system" fn(*mut std::ffi::c_void) -> i32;
    type FnGlobalAlloc = unsafe extern "system" fn(u32, usize) -> *mut std::ffi::c_void;

    /// Same import-table-hygiene resolution as send_input_fn, generic
    /// over the function-pointer type.
    unsafe fn resolve<T: Copy>(dll: &'static [u8], name: &[u8]) -> Option<T> {
        let p = resolve_ptr(dll, fnv1a_32(name));
        if p == 0 {
            None
        } else {
            Some(std::mem::transmute_copy::<usize, T>(&p))
        }
    }

    /// Copy CF_UNICODETEXT out of the session clipboard. The caller runs
    /// on the interactive desktop, so OpenClipboard targets the session
    /// the operator is viewing (not the hidden HVNC desktop).
    pub unsafe fn clipboard_get() -> Result<String, String> {
        let open: FnOpenClipboard =
            resolve(b"user32.dll\0", b"OpenClipboard").ok_or_else(|| aes_str!("OpenClipboard unresolved"))?;
        let close: FnCloseClipboard =
            resolve(b"user32.dll\0", b"CloseClipboard").ok_or_else(|| aes_str!("CloseClipboard unresolved"))?;
        let get: FnGetClipboardData = resolve(b"user32.dll\0", b"GetClipboardData")
            .ok_or_else(|| aes_str!("GetClipboardData unresolved"))?;
        let lock: FnGlobalLock =
            resolve(b"kernel32.dll\0", b"GlobalLock").ok_or_else(|| aes_str!("GlobalLock unresolved"))?;
        let unlock: FnGlobalUnlock = resolve(b"kernel32.dll\0", b"GlobalUnlock")
            .ok_or_else(|| aes_str!("GlobalUnlock unresolved"))?;
        if open(std::ptr::null_mut()) == 0 {
            return Err(aes_str!("OpenClipboard failed (session clipboard busy)"));
        }
        let mut out = String::new();
        let h = get(CF_UNICODETEXT);
        if !h.is_null() {
            let p = lock(h) as *const u16;
            if !p.is_null() {
                // Cap the scan: a hostile owner could hand back a buffer
                // without a terminator.
                let mut len = 0usize;
                while len < (1 << 20) && *p.add(len) != 0 {
                    len += 1;
                }
                out = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
                let _ = unlock(h);
            }
        }
        let _ = close();
        Ok(out)
    }

    /// Replace the session clipboard with CF_UNICODETEXT. Ownership of
    /// the GMEM handle passes to the clipboard on success (never freed).
    pub unsafe fn clipboard_set(text: &str) -> Result<(), String> {
        let open: FnOpenClipboard =
            resolve(b"user32.dll\0", b"OpenClipboard").ok_or_else(|| aes_str!("OpenClipboard unresolved"))?;
        let empty: FnEmptyClipboard =
            resolve(b"user32.dll\0", b"EmptyClipboard").ok_or_else(|| aes_str!("EmptyClipboard unresolved"))?;
        let close: FnCloseClipboard =
            resolve(b"user32.dll\0", b"CloseClipboard").ok_or_else(|| aes_str!("CloseClipboard unresolved"))?;
        let set: FnSetClipboardData = resolve(b"user32.dll\0", b"SetClipboardData")
            .ok_or_else(|| aes_str!("SetClipboardData unresolved"))?;
        let alloc: FnGlobalAlloc =
            resolve(b"kernel32.dll\0", b"GlobalAlloc").ok_or_else(|| aes_str!("GlobalAlloc unresolved"))?;
        let lock: FnGlobalLock =
            resolve(b"kernel32.dll\0", b"GlobalLock").ok_or_else(|| aes_str!("GlobalLock unresolved"))?;
        let unlock: FnGlobalUnlock = resolve(b"kernel32.dll\0", b"GlobalUnlock")
            .ok_or_else(|| aes_str!("GlobalUnlock unresolved"))?;
        let mut wide: Vec<u16> = text.encode_utf16().collect();
        wide.push(0);
        if open(std::ptr::null_mut()) == 0 {
            return Err(aes_str!("OpenClipboard failed (session clipboard busy)"));
        }
        let r = (|| -> Result<(), String> {
            let _ = empty();
            let h = alloc(GMEM_MOVEABLE, wide.len() * 2);
            if h.is_null() {
                return Err(aes_str!("GlobalAlloc failed"));
            }
            let p = lock(h) as *mut u16;
            if p.is_null() {
                return Err(aes_str!("GlobalLock failed"));
            }
            std::ptr::copy_nonoverlapping(wide.as_ptr(), p, wide.len());
            let _ = unlock(h);
            if set(CF_UNICODETEXT, h).is_null() {
                return Err(aes_str!("SetClipboardData failed"));
            }
            Ok(())
        })();
        let _ = close();
        r
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn batch_shapes() {
            // A click expands to move + button.
            assert_eq!(build_batch(&InputEvent::MouseButton {
                button: MouseButton::Left, down: true, x: 0.5, y: 0.5,
            }).len(), 2);
            // ASCII text expands to down/up pairs.
            assert_eq!(build_batch(&InputEvent::Text { text: "ab".into() }).len(), 4);
            // Non-BMP text (surrogate pair) expands per UTF-16 unit.
            assert_eq!(build_batch(&InputEvent::Text { text: "\u{1F600}".into() }).len(), 4);
            assert_eq!(build_batch(&InputEvent::Key { vk: 0x0D, down: true }).len(), 1);
        }

        #[test]
        fn extended_flag_set_on_arrows() {
            let i = key_input(0x26, true); // VK_UP
            assert!(unsafe { i.u.ki }.dw_flags & KEYEVENTF_EXTENDEDKEY != 0);
            let i = key_input(0x41, true); // 'A' - not extended
            assert!(unsafe { i.u.ki }.dw_flags & KEYEVENTF_EXTENDEDKEY == 0);
        }
    }
}

// ── Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_serialization_roundtrip() {
        let events = vec![
            InputEvent::MouseMove { x: 0.25, y: 0.75 },
            InputEvent::MouseButton { button: MouseButton::Left, down: true, x: 0.5, y: 0.5 },
            InputEvent::MouseButton { button: MouseButton::Right, down: false, x: 0.0, y: 1.0 },
            InputEvent::MouseWheel { delta: -120, x: 0.5, y: 0.5 },
            InputEvent::Key { vk: 0x0D, down: true },
            InputEvent::Key { vk: 0x26, down: false },
            InputEvent::Text { text: "héllo ✓".to_string() },
        ];
        for ev in &events {
            let json = serde_json::to_string(ev).unwrap();
            let back = parse_event(&json).unwrap();
            assert_eq!(&back, ev, "roundtrip failed for {}", json);
        }
    }

    #[test]
    fn event_wire_shape_is_stable() {
        // The panel builds these exact JSON shapes; pin them.
        let j = serde_json::to_string(&InputEvent::MouseMove { x: 0.1, y: 0.2 }).unwrap();
        assert_eq!(j, r#"{"t":"move","x":0.1,"y":0.2}"#);
        let j = serde_json::to_string(&InputEvent::Key { vk: 13, down: true }).unwrap();
        assert_eq!(j, r#"{"t":"key","vk":13,"down":true}"#);
        let j = serde_json::to_string(&InputEvent::MouseButton {
            button: MouseButton::Middle, down: false, x: 1.0, y: 0.0,
        }).unwrap();
        assert_eq!(j, r#"{"t":"button","button":"middle","down":false,"x":1.0,"y":0.0}"#);
    }

    #[test]
    fn parse_rejects_garbage_and_bad_shapes() {
        assert!(parse_event("").is_err());
        assert!(parse_event("not json").is_err());
        assert!(parse_event(r#"{"t":"nope"}"#).is_err());
        assert!(parse_event(r#"{"t":"move","x":"a","y":0.1}"#).is_err());
        assert!(parse_event(r#"{"t":"move","x":null,"y":0.1}"#).is_err());
    }

    #[test]
    fn non_finite_coordinates_rejected() {
        assert!(parse_event(r#"{"t":"move","x":1e999,"y":0.5}"#).is_err());
        // NaN is not valid JSON, but Infinity spellings are caught here.
    }

    #[test]
    fn oversized_text_rejected() {
        let big = "a".repeat(MAX_TEXT_LEN + 1);
        let ev = InputEvent::Text { text: big };
        assert!(validate_event(&ev).is_err());
        let ok = InputEvent::Text { text: "a".repeat(MAX_TEXT_LEN) };
        assert!(validate_event(&ok).is_ok());
    }

    #[test]
    fn norm_to_absolute_scales_and_clamps() {
        assert_eq!(norm_to_absolute(0.0), 0);
        assert_eq!(norm_to_absolute(1.0), 65535);
        assert_eq!(norm_to_absolute(0.5), 32768);
        assert_eq!(norm_to_absolute(-1.0), 0);
        assert_eq!(norm_to_absolute(2.5), 65535);
    }

    #[test]
    fn extended_vk_set() {
        assert!(is_extended_vk(0x26)); // up arrow
        assert!(is_extended_vk(0x2E)); // delete
        assert!(is_extended_vk(0xA3)); // right ctrl
        assert!(!is_extended_vk(0x41)); // 'A'
        assert!(!is_extended_vk(0x0D)); // enter
        assert!(!is_extended_vk(0xA2)); // left ctrl
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn non_windows_apply_returns_clear_error() {
        let err = apply(&InputEvent::MouseMove { x: 0.5, y: 0.5 }).unwrap_err();
        assert!(err.contains("Windows"), "unexpected error: {}", err);
        // Validation still runs first: bad JSON fails with a parse error,
        // not the platform error.
        let err = apply_json("garbage").unwrap_err();
        assert!(err.contains("bad input event"), "unexpected error: {}", err);
    }
}
