//! X11 keysym → USB HID usage (keyboard page 0x07).
//!
//! Every BMC we talk to ultimately emulates a USB keyboard, so this one table
//! serves all vendors: ATEN sends the usage directly, AMI wraps it in a HID
//! report.

pub const MOD_NONE: u8 = 0;
pub const MOD_LCTRL: u8 = 0x01;
pub const MOD_LSHIFT: u8 = 0x02;
pub const MOD_LALT: u8 = 0x04;
pub const MOD_LGUI: u8 = 0x08;
pub const MOD_RCTRL: u8 = 0x10;
pub const MOD_RSHIFT: u8 = 0x20;
pub const MOD_RALT: u8 = 0x40;
pub const MOD_RGUI: u8 = 0x80;

/// Returns `(usage, modifier_bit)`. `modifier_bit` is non-zero for the eight
/// modifier keys, whose usage is 0xE0..=0xE7.
pub fn keysym_to_hid(keysym: u32) -> Option<(u8, u8)> {
    let usage = match keysym {
        // Letters (either case).
        0x61..=0x7a => 0x04 + (keysym - 0x61) as u8,
        0x41..=0x5a => 0x04 + (keysym - 0x41) as u8,
        // Digit row.
        0x31..=0x39 => 0x1e + (keysym - 0x31) as u8,
        0x30 => 0x27,
        0x21 => 0x1e,            // !
        0x40 => 0x1f,            // @
        0x23 => 0x20,            // #
        0x24 => 0x21,            // $
        0x25 => 0x22,            // %
        0x5e => 0x23,            // ^
        0x26 => 0x24,            // &
        0x2a => 0x25,            // *
        0x28 => 0x26,            // (
        0x29 => 0x27,            // )
        0xff0d => 0x28,          // Return
        0xff1b => 0x29,          // Escape
        0xff08 => 0x2a,          // BackSpace
        0xff09 | 0xfe20 => 0x2b, // Tab, ISO_Left_Tab
        0x20 => 0x2c,
        0x2d | 0x5f => 0x2d,                               // - _
        0x3d | 0x2b => 0x2e,                               // = +
        0x5b | 0x7b => 0x2f,                               // [ {
        0x5d | 0x7d => 0x30,                               // ] }
        0x5c | 0x7c => 0x31,                               // \ |
        0x3b | 0x3a => 0x33,                               // ; :
        0x27 | 0x22 => 0x34,                               // ' "
        0x60 | 0x7e => 0x35,                               // ` ~
        0x2c | 0x3c => 0x36,                               // , <
        0x2e | 0x3e => 0x37,                               // . >
        0x2f | 0x3f => 0x38,                               // / ?
        0xffe5 => 0x39,                                    // Caps_Lock
        0xffbe..=0xffc9 => 0x3a + (keysym - 0xffbe) as u8, // F1..F12
        0xff61 => 0x46,                                    // Print
        0xff15 => 0x46,                                    // Sys_Req
        0xff14 => 0x47,                                    // Scroll_Lock
        0xff13 | 0xff6b => 0x48,                           // Pause, Break
        0xff63 => 0x49,                                    // Insert
        0xff50 => 0x4a,                                    // Home
        0xff55 => 0x4b,                                    // Prior / Page_Up
        0xffff => 0x4c,                                    // Delete
        0xff57 => 0x4d,                                    // End
        0xff56 => 0x4e,                                    // Next / Page_Down
        0xff53 => 0x4f,                                    // Right
        0xff51 => 0x50,                                    // Left
        0xff54 => 0x51,                                    // Down
        0xff52 => 0x52,                                    // Up
        0xff7f => 0x53,                                    // Num_Lock
        0xffaf => 0x54,                                    // KP_Divide
        0xffaa => 0x55,                                    // KP_Multiply
        0xffad => 0x56,                                    // KP_Subtract
        0xffab => 0x57,                                    // KP_Add
        0xff8d => 0x58,                                    // KP_Enter
        0xffb1..=0xffb9 => 0x59 + (keysym - 0xffb1) as u8, // KP_1..KP_9
        0xffb0 => 0x62,                                    // KP_0
        0xffae => 0x63,                                    // KP_Decimal
        0xff9c => 0x59,                                    // KP_End
        0xff99 => 0x5a,                                    // KP_Down
        0xff9b => 0x5b,                                    // KP_Next
        0xff96 => 0x5c,                                    // KP_Left
        0xff9d => 0x5d,                                    // KP_Begin
        0xff98 => 0x5e,                                    // KP_Right
        0xff95 => 0x5f,                                    // KP_Home
        0xff97 => 0x60,                                    // KP_Up
        0xff9a => 0x61,                                    // KP_Prior
        0xff9e => 0x62,                                    // KP_Insert
        0xff9f => 0x63,                                    // KP_Delete
        0xffbd => 0x67,                                    // KP_Equal
        0xff67 => 0x65,                                    // Menu
        0xffca..=0xffd5 => 0x68 + (keysym - 0xffca) as u8, // F13..F24
        // Modifiers.
        0xffe3 => return Some((0xe0, MOD_LCTRL)),
        0xffe1 => return Some((0xe1, MOD_LSHIFT)),
        0xffe9 | 0xffe7 => return Some((0xe2, MOD_LALT)), // Alt_L, Meta_L
        0xffeb => return Some((0xe3, MOD_LGUI)),          // Super_L
        0xffe4 => return Some((0xe4, MOD_RCTRL)),
        0xffe2 => return Some((0xe5, MOD_RSHIFT)),
        0xffea | 0xffe8 | 0xfe03 => return Some((0xe6, MOD_RALT)), // Alt_R, Meta_R, AltGr
        0xffec => return Some((0xe7, MOD_RGUI)),
        _ => return None,
    };
    Some((usage, MOD_NONE))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basics() {
        assert_eq!(keysym_to_hid('a' as u32), Some((0x04, 0)));
        assert_eq!(keysym_to_hid('Z' as u32), Some((0x1d, 0)));
        assert_eq!(keysym_to_hid('0' as u32), Some((0x27, 0)));
        assert_eq!(keysym_to_hid(0xffc9), Some((0x45, 0))); // F12
        assert_eq!(keysym_to_hid(0xffe1), Some((0xe1, MOD_LSHIFT)));
        assert_eq!(keysym_to_hid(0x12345), None);
    }
}
