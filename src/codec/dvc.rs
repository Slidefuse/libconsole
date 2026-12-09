//! Decoder for Avocent DVC video, the graphics-mode encoding of Avocent-based
//! KVMs such as Cisco CIMC 1.x.
//!
//! A frame is a byte stream of commands that walk a pointer across the
//! framebuffer in raster order. The top three bits pick the command:
//!
//! * `000` no change, `001` copy left, `010` copy above: a run length in the
//!   low five bits, extended five bits at a time by following bytes with the
//!   same top bits;
//! * `011` two-colour bitmap of the last two distinct colours: four pixels in
//!   bits 3..0, then (if bit 4 is set) seven more per extension byte while
//!   bit 7 of the previous one is set;
//! * `1xx` a literal pixel, in one of three colour formats.
//!
//! Frames are deltas against the previous one, so the decoder keeps its own
//! framebuffer.

use crate::framebuffer::Rect;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorFormat {
    /// RGB 5:5:5 across the command byte and the next one.
    Rgb15,
    /// A 7-bit index into a fixed 5x5x5 colour cube plus three greys.
    Index7,
    /// 7-bit grey.
    Gray7,
}

impl ColorFormat {
    /// The 7-bit formats encode run lengths minus two.
    fn run_bias(self) -> usize {
        match self {
            ColorFormat::Rgb15 => 0,
            ColorFormat::Index7 | ColorFormat::Gray7 => 2,
        }
    }
}

#[derive(Default)]
pub struct DvcDecoder {
    width: u16,
    height: u16,
    pixels: Vec<u32>,
}

impl DvcDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn width(&self) -> u16 {
        self.width
    }

    pub fn height(&self) -> u16 {
        self.height
    }

    pub fn pixels(&self) -> &[u32] {
        &self.pixels
    }

    /// Decodes one frame and returns the band of rows it touched.
    pub fn decode(&mut self, format: ColorFormat, width: u16, height: u16, data: &[u8]) -> Option<Rect> {
        if (width, height) != (self.width, self.height) {
            self.width = width;
            self.height = height;
            self.pixels = vec![0; width as usize * height as usize];
        }
        let mut f =
            FrameDecoder { format, width: width as usize, px: &mut self.pixels, data, i: 0, pos: 0, dirty: None };
        f.run();
        let (first, last) = f.dirty?;
        let w = width as usize;
        let (top, bottom) = (first / w, (last / w).min(height as usize - 1));
        Some(Rect::new(0, top as u16, width, (bottom - top + 1) as u16))
    }
}

struct FrameDecoder<'a> {
    format: ColorFormat,
    width: usize,
    px: &'a mut [u32],
    data: &'a [u8],
    i: usize,
    pos: usize,
    dirty: Option<(usize, usize)>,
}

impl FrameDecoder<'_> {
    fn run(&mut self) {
        while let Some(cmd) = self.next() {
            match cmd & 0xe0 {
                0x00 => self.pos += self.run_length(cmd),
                0x20 => {
                    let n = self.run_length(cmd);
                    let color = self.pixel_before();
                    self.fill(n, |_, _| color);
                }
                0x40 => {
                    let n = self.run_length(cmd);
                    if let Some(src) = self.pos.checked_sub(self.width) {
                        // Element by element: a run longer than a row repeats it.
                        self.fill(n, |px, i| px[src + i]);
                    }
                }
                0x60 => self.two_colour(cmd),
                _ => {
                    let color = match self.format {
                        ColorFormat::Rgb15 => {
                            let Some(lo) = self.next() else { return };
                            rgb15(u16::from(cmd & 0x7f) << 8 | u16::from(lo))
                        }
                        ColorFormat::Index7 => INDEX7_COLORS[(cmd & 0x7f) as usize],
                        ColorFormat::Gray7 => 0x010101 * (u32::from(cmd & 0x7f) << 1),
                    };
                    self.fill(1, |_, _| color);
                }
            }
        }
    }

    fn next(&mut self) -> Option<u8> {
        let b = *self.data.get(self.i)?;
        self.i += 1;
        Some(b)
    }

    fn run_length(&mut self, cmd: u8) -> usize {
        let mut n = (cmd & 0x1f) as usize;
        for shift in [5, 10, 15, 20] {
            match self.data.get(self.i) {
                Some(&b) if b & 0xe0 == cmd & 0xe0 => {
                    n |= ((b & 0x1f) as usize) << shift;
                    self.i += 1;
                }
                _ => break,
            }
        }
        n + self.format.run_bias()
    }

    fn pixel_before(&self) -> u32 {
        self.pos.checked_sub(1).and_then(|p| self.px.get(p)).copied().unwrap_or(0)
    }

    /// The bitmap's two colours: the previous pixel, and the nearest
    /// different one before it.
    fn two_colour(&mut self, cmd: u8) {
        let last = self.pixel_before();
        let start = self.pos.saturating_sub(1).min(self.px.len());
        let other = self.px[..start].iter().rev().find(|&&p| p != last).copied().unwrap_or(last);
        let pick = |bit: bool| if bit { other } else { last };
        let bits = cmd;
        self.fill(4, |_, i| pick(bits & (0x08 >> i) != 0));
        if cmd & 0x10 == 0 {
            return;
        }
        while let Some(ext) = self.next() {
            self.fill(7, |_, i| pick(ext & (0x40 >> i) != 0));
            if ext & 0x80 == 0 {
                break;
            }
        }
    }

    /// Writes `n` pixels at the pointer, clipped to the frame, and advances it.
    fn fill(&mut self, n: usize, color: impl Fn(&[u32], usize) -> u32) {
        let start = self.pos.min(self.px.len());
        let end = (self.pos + n).min(self.px.len());
        for (i, p) in (start..end).enumerate() {
            self.px[p] = color(self.px, i);
        }
        if start < end {
            let (first, last) = self.dirty.unwrap_or((start, end - 1));
            self.dirty = Some((first.min(start), last.max(end - 1)));
        }
        self.pos += n;
    }
}

fn rgb15(c: u16) -> u32 {
    let c = u32::from(c);
    (c & 0x7c00) << 9 | (c & 0x03e0) << 6 | (c & 0x001f) << 3
}

/// The hardware's index order over a 5x5x5 colour cube (blue slowest) plus
/// three greys.
const INDEX7_COLORS: [u32; 128] = {
    const LEVELS: [u32; 5] = [0, 70, 127, 191, 255];
    const HARDWARE_ORDER: [u8; 128] = [
        0, 25, 50, 75, 5, 30, 55, 80, 10, 35, 60, 85, 15, 40, 65, 90, 1, 26, 51, 76, 6, 31, 56, 81, 11, 36, 61, 86, 16,
        41, 66, 91, 2, 27, 52, 77, 7, 32, 57, 82, 12, 37, 62, 87, 17, 42, 67, 92, 3, 28, 53, 78, 8, 33, 58, 83, 13, 38,
        63, 88, 18, 43, 68, 93, 100, 101, 102, 103, 105, 106, 107, 108, 110, 111, 112, 113, 115, 116, 117, 118, 20, 45,
        70, 95, 21, 46, 71, 96, 22, 47, 72, 97, 23, 48, 73, 98, 4, 29, 54, 79, 9, 34, 59, 84, 14, 39, 64, 89, 19, 44,
        69, 94, 120, 121, 122, 123, 104, 109, 114, 119, 24, 49, 74, 99, 124, 125, 126, 127,
    ];
    let mut cube = [0u32; 128];
    let mut i = 0;
    while i < 125 {
        cube[i] = LEVELS[i / 25] | LEVELS[i / 5 % 5] << 8 | LEVELS[i % 5] << 16;
        i += 1;
    }
    cube[125] = 0x5f5f5f;
    cube[126] = 0x9f9f9f;
    cube[127] = 0xdfdfdf;
    let mut out = [0u32; 128];
    let mut i = 0;
    while i < 128 {
        out[i] = cube[HARDWARE_ORDER[i] as usize];
        i += 1;
    }
    out
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands() {
        let mut d = DvcDecoder::new();
        // Red pixel, copy left 3, blue pixel, two-colour 0b0101 with one
        // extension byte, then copy above 8 into the second row.
        let data = [0xfc, 0x00, 0x23, 0x80, 0x1f, 0x75, 0x2a, 0x48];
        let dirty = d.decode(ColorFormat::Rgb15, 16, 3, &data).unwrap();
        let (r, b) = (0xf80000, 0x0000f8);
        let row = [r, r, r, r, b, b, r, b, r, b, r, b, r, b, r, b];
        assert_eq!(&d.pixels()[..16], &row);
        assert_eq!(&d.pixels()[16..24], &row[..8]);
        assert_eq!(dirty, Rect::new(0, 0, 16, 2));
        // No change for 6 + 2 pixels, then grey.
        let dirty = d.decode(ColorFormat::Gray7, 16, 3, &[0x06, 0xff]).unwrap();
        assert_eq!(d.pixels()[8], 0xfefefe);
        assert_eq!(dirty, Rect::new(0, 0, 16, 1));
    }

    #[test]
    fn long_runs() {
        let mut d = DvcDecoder::new();
        // A run of 0b00001_00010 = 34 + 2 copy-left in the 7-bit format.
        d.decode(ColorFormat::Index7, 40, 1, &[0x81, 0x22, 0x21]).unwrap();
        assert!(d.pixels()[..37].iter().all(|&p| p == INDEX7_COLORS[1]));
        assert_eq!(d.pixels()[37], 0);
    }
}
