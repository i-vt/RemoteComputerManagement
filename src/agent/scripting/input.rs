// src/agent/scripting/input.rs
//
// Rhai bindings for remote input injection (agent::input). Extensions use
// these to click, type and press keys on the target desktop - e.g. to
// dismiss dialogs or drive a GUI from a script.
//
// internal_send_input(json) - one full event (see InputEvent)
// internal_type_text(text) - Unicode text via KEYEVENTF_UNICODE
// internal_key_press(vk) - single down+up for a virtual key
// internal_mouse_click(x, y, button) - normalized coords, "left"/"right"/"middle"
//
// All four return "ok" or "error: <reason>". On non-Windows agents they
// return the platform error from agent::input (SendInput is Windows-only).

use rhai::Engine;

use crate::agent::input::{InputEvent, MouseButton};
use crate::strcrypt_rt;
use strcrypt::aes_str;

fn result_string(r: Result<(), String>) -> String {
    match r {
        Ok(()) => aes_str!("ok"),
        Err(e) => format!("{}{}", aes_str!("error: "), e),
    }
}

pub fn register(engine: &mut Engine) {
    engine.register_fn(&aes_str!("internal_send_input"), |json: &str| -> String {
        result_string(crate::agent::input::apply_json(json))
    });

    engine.register_fn(&aes_str!("internal_type_text"), |text: &str| -> String {
        result_string(crate::agent::input::apply(&InputEvent::Text { text: text.to_string() }))
    });

    engine.register_fn(&aes_str!("internal_key_press"), |vk: i64| -> String {
        let vk = vk.clamp(0, u16::MAX as i64) as u16;
        let down = crate::agent::input::apply(&InputEvent::Key { vk, down: true });
        if let Err(e) = down {
            return result_string(Err(e));
        }
        result_string(crate::agent::input::apply(&InputEvent::Key { vk, down: false }))
    });

    engine.register_fn(&aes_str!("internal_mouse_click"),
        |x: f64, y: f64, button: &str| -> String {
            let button = match button {
                "left" => MouseButton::Left,
                "right" => MouseButton::Right,
                "middle" => MouseButton::Middle,
                _ => return format!("{}{}", aes_str!("error: unknown button "), button),
            };
            let down = crate::agent::input::apply(&InputEvent::MouseButton { button, down: true, x, y });
            if let Err(e) = down {
                return result_string(Err(e));
            }
            result_string(crate::agent::input::apply(&InputEvent::MouseButton { button, down: false, x, y }))
        });
}

#[cfg(test)]
mod tests {
    // The registered closures delegate to agent::input, whose validation
    // and error paths are covered there. Here: a script actually resolves
    // the new names through a real engine.
    #[test]
    fn rhai_exposes_input_functions() {
        use rhai::Engine;
        let mut engine = Engine::new();
        super::register(&mut engine);
        // A text event with valid JSON must at least evaluate; on
        // non-Windows the result is the platform error string.
        let r = engine.eval::<String>(
            r#"internal_send_input("{\"t\":\"key\",\"vk\":13,\"down\":true}")"#,
        );
        let s = r.expect("script must evaluate");
        assert!(s == "ok" || s.starts_with("error:"), "unexpected: {}", s);

        let r = engine.eval::<String>(r#"internal_type_text("abc")"#).unwrap();
        assert!(r == "ok" || r.starts_with("error:"));

        let r = engine.eval::<String>(r#"internal_mouse_click(0.5, 0.5, "left")"#).unwrap();
        assert!(r == "ok" || r.starts_with("error:"));

        let r = engine.eval::<String>(r#"internal_mouse_click(0.5, 0.5, "bogus")"#).unwrap();
        assert!(r.starts_with("error: unknown button"));

        let r = engine.eval::<String>("internal_key_press(13)").unwrap();
        assert!(r == "ok" || r.starts_with("error:"));
    }
}
