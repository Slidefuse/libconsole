//! Vendor-neutral input events and HID keyboard state.

use crate::keymap::{self, MOD_NONE};

/// RFB pointer button bits.
pub mod buttons {
    pub const LEFT: u8 = 1 << 0;
    pub const MIDDLE: u8 = 1 << 1;
    pub const RIGHT: u8 = 1 << 2;
    pub const WHEEL_UP: u8 = 1 << 3;
    pub const WHEEL_DOWN: u8 = 1 << 4;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputEvent {
    /// X11 keysym, as used by RFB `KeyEvent`.
    Key { keysym: u32, down: bool },
    /// Absolute framebuffer coordinates plus the RFB button mask.
    Pointer { x: u16, y: u16, buttons: u8 },
    /// Release every pressed key and button (client disconnected, focus lost, ...).
    ReleaseAll,
}

/// Out-of-band requests a viewer can make of the BMC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// Ask the BMC for a full (non-incremental) screen.
    RefreshScreen,
    Power(PowerAction),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerAction {
    On,
    Off,
    Cycle,
    Reset,
    SoftShutdown,
}

/// Tracks a USB boot-protocol keyboard so key events can be turned into
/// full 8-byte HID reports (modifier byte, reserved, six key slots).
#[derive(Debug, Default, Clone)]
pub struct HidKeyboard {
    modifiers: u8,
    keys: Vec<u8>,
}

impl HidKeyboard {
    /// Apply a keysym transition. Returns `true` if the report changed.
    pub fn apply(&mut self, keysym: u32, down: bool) -> bool {
        let Some((usage, modifier)) = keymap::keysym_to_hid(keysym) else {
            tracing::debug!(keysym = format_args!("{keysym:#x}"), "unmapped keysym");
            return false;
        };
        if modifier != MOD_NONE {
            let before = self.modifiers;
            if down {
                self.modifiers |= modifier;
            } else {
                self.modifiers &= !modifier;
            }
            return before != self.modifiers;
        }
        let pos = self.keys.iter().position(|&k| k == usage);
        match (down, pos) {
            (true, None) => {
                if self.keys.len() == 6 {
                    self.keys.remove(0);
                }
                self.keys.push(usage);
                true
            }
            (false, Some(i)) => {
                self.keys.remove(i);
                true
            }
            _ => false,
        }
    }

    pub fn release_all(&mut self) -> bool {
        let changed = self.modifiers != 0 || !self.keys.is_empty();
        self.modifiers = 0;
        self.keys.clear();
        changed
    }

    pub fn report(&self) -> [u8; 8] {
        let mut r = [0u8; 8];
        r[0] = self.modifiers;
        for (i, k) in self.keys.iter().enumerate() {
            r[2 + i] = *k;
        }
        r
    }

    pub fn is_idle(&self) -> bool {
        self.modifiers == 0 && self.keys.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shift_a() {
        let mut kb = HidKeyboard::default();
        assert!(kb.apply(0xffe1, true));
        assert!(kb.apply('A' as u32, true));
        assert_eq!(kb.report(), [0x02, 0, 0x04, 0, 0, 0, 0, 0]);
        assert!(kb.apply('A' as u32, false));
        assert!(kb.apply(0xffe1, false));
        assert!(kb.is_idle());
    }
}
