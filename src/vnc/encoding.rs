//! RFB rectangle encoders: Raw, Zlib, and Tight (fill / zlib / JPEG).

use flate2::{Compress, Compression, FlushCompress};

use crate::framebuffer::Rect;

pub const RAW: i32 = 0;
pub const ZLIB: i32 = 6;
pub const TIGHT: i32 = 7;
pub const DESKTOP_SIZE: i32 = -223;
pub const LAST_RECT: i32 = -224;
pub const JPEG_QUALITY_MIN: i32 = -32;
pub const JPEG_QUALITY_MAX: i32 = -23;
pub const COMPRESS_LEVEL_MIN: i32 = -256;
pub const COMPRESS_LEVEL_MAX: i32 = -247;

/// TigerVNC/TurboVNC's mapping from quality level to libjpeg quality.
const JPEG_QUALITY: [u8; 10] = [15, 29, 41, 42, 62, 77, 79, 86, 92, 100];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PixelFormat {
    pub bpp: u8,
    pub depth: u8,
    pub big_endian: bool,
    pub true_color: bool,
    pub red_max: u16,
    pub green_max: u16,
    pub blue_max: u16,
    pub red_shift: u8,
    pub green_shift: u8,
    pub blue_shift: u8,
}

impl PixelFormat {
    /// What we advertise in ServerInit: 32bpp little-endian xRGB.
    pub const SERVER: PixelFormat = PixelFormat {
        bpp: 32,
        depth: 24,
        big_endian: false,
        true_color: true,
        red_max: 255,
        green_max: 255,
        blue_max: 255,
        red_shift: 16,
        green_shift: 8,
        blue_shift: 0,
    };

    pub fn to_bytes(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0] = self.bpp;
        b[1] = self.depth;
        b[2] = self.big_endian as u8;
        b[3] = self.true_color as u8;
        b[4..6].copy_from_slice(&self.red_max.to_be_bytes());
        b[6..8].copy_from_slice(&self.green_max.to_be_bytes());
        b[8..10].copy_from_slice(&self.blue_max.to_be_bytes());
        b[10] = self.red_shift;
        b[11] = self.green_shift;
        b[12] = self.blue_shift;
        b
    }

    pub fn from_bytes(b: &[u8]) -> Self {
        Self {
            bpp: b[0],
            depth: b[1],
            big_endian: b[2] != 0,
            true_color: b[3] != 0,
            red_max: u16::from_be_bytes([b[4], b[5]]),
            green_max: u16::from_be_bytes([b[6], b[7]]),
            blue_max: u16::from_be_bytes([b[8], b[9]]),
            red_shift: b[10],
            green_shift: b[11],
            blue_shift: b[12],
        }
    }

    pub fn bytes_per_pixel(&self) -> usize {
        (self.bpp as usize / 8).max(1)
    }

    /// Tight sends 24-bit colour as 3-byte "TPIXEL"s in this case.
    pub fn is_tight_rgb(&self) -> bool {
        self.true_color
            && self.bpp == 32
            && self.depth == 24
            && self.red_max == 255
            && self.green_max == 255
            && self.blue_max == 255
    }

    fn convert(&self, px: u32, out: &mut Vec<u8>) {
        let r = (px >> 16) & 0xff;
        let g = (px >> 8) & 0xff;
        let b = px & 0xff;
        let v = ((r * self.red_max as u32 / 255) << self.red_shift)
            | ((g * self.green_max as u32 / 255) << self.green_shift)
            | ((b * self.blue_max as u32 / 255) << self.blue_shift);
        match (self.bytes_per_pixel(), self.big_endian) {
            (1, _) => out.push(v as u8),
            (2, false) => out.extend_from_slice(&(v as u16).to_le_bytes()),
            (2, true) => out.extend_from_slice(&(v as u16).to_be_bytes()),
            (_, false) => out.extend_from_slice(&v.to_le_bytes()),
            (_, true) => out.extend_from_slice(&v.to_be_bytes()),
        }
    }

    pub fn encode_pixels(&self, pixels: &[u32], out: &mut Vec<u8>) {
        out.reserve(pixels.len() * self.bytes_per_pixel());
        if *self == Self::SERVER {
            for p in pixels {
                out.extend_from_slice(&p.to_le_bytes());
            }
            return;
        }
        for &p in pixels {
            self.convert(p, out);
        }
    }
}

/// Per-client encoder state (zlib streams persist for the connection).
pub struct Encoder {
    pub pf: PixelFormat,
    pub preferred: i32,
    pub jpeg_quality: Option<u8>,
    pub compress_level: u8,
    zlib: Compress,
    tight: Compress,
    scratch: Vec<u8>,
}

impl Default for Encoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Encoder {
    pub fn new() -> Self {
        Self {
            pf: PixelFormat::SERVER,
            preferred: RAW,
            jpeg_quality: None,
            compress_level: 6,
            zlib: Compress::new(Compression::new(6), true),
            tight: Compress::new(Compression::new(6), true),
            scratch: Vec::new(),
        }
    }

    /// Apply a client's SetEncodings list.
    pub fn set_encodings(&mut self, encodings: &[i32]) -> EncodingCaps {
        let mut caps = EncodingCaps::default();
        let mut chose = false;
        self.preferred = RAW;
        self.jpeg_quality = None;
        for &e in encodings {
            match e {
                TIGHT | ZLIB | RAW if !chose => {
                    self.preferred = e;
                    chose = true;
                }
                DESKTOP_SIZE => caps.desktop_size = true,
                LAST_RECT => caps.last_rect = true,
                JPEG_QUALITY_MIN..=JPEG_QUALITY_MAX => self.jpeg_quality = Some((e - JPEG_QUALITY_MIN) as u8),
                COMPRESS_LEVEL_MIN..=COMPRESS_LEVEL_MAX => self.compress_level = (e - COMPRESS_LEVEL_MIN) as u8,
                _ => {}
            }
        }
        caps
    }

    /// Encode one rectangle (header included) into `out`.
    pub fn encode(&mut self, r: Rect, pixels: &[u32], out: &mut Vec<u8>) {
        let enc = if self.preferred == TIGHT && !self.pf.is_tight_rgb() { ZLIB } else { self.preferred };
        rect_header(r, enc, out);
        match enc {
            TIGHT => self.tight(r, pixels, out),
            ZLIB => {
                self.scratch.clear();
                self.pf.encode_pixels(pixels, &mut self.scratch);
                let data = deflate(&mut self.zlib, &self.scratch);
                out.extend_from_slice(&(data.len() as u32).to_be_bytes());
                out.extend_from_slice(&data);
            }
            _ => self.pf.encode_pixels(pixels, out),
        }
    }

    fn tight(&mut self, r: Rect, pixels: &[u32], out: &mut Vec<u8>) {
        let first = pixels[0];
        if pixels.iter().all(|&p| p == first) {
            out.push(0x80); // fill
            out.extend_from_slice(&[(first >> 16) as u8, (first >> 8) as u8, first as u8]);
            return;
        }
        let mut rgb = Vec::with_capacity(pixels.len() * 3);
        for &p in pixels {
            rgb.extend_from_slice(&[(p >> 16) as u8, (p >> 8) as u8, p as u8]);
        }
        if let Some(level) = self.jpeg_quality {
            if r.w >= 8 && r.h >= 8 {
                let mut jpeg = Vec::new();
                let enc = jpeg_encoder::Encoder::new(&mut jpeg, JPEG_QUALITY[level.min(9) as usize]);
                if enc.encode(&rgb, r.w, r.h, jpeg_encoder::ColorType::Rgb).is_ok() {
                    out.push(0x90);
                    compact_len(jpeg.len(), out);
                    out.extend_from_slice(&jpeg);
                    return;
                }
            }
        }
        out.push(0x00); // basic, stream 0, no filter
        if rgb.len() < 12 {
            out.extend_from_slice(&rgb);
        } else {
            let data = deflate(&mut self.tight, &rgb);
            compact_len(data.len(), out);
            out.extend_from_slice(&data);
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct EncodingCaps {
    pub desktop_size: bool,
    pub last_rect: bool,
}

pub fn rect_header(r: Rect, encoding: i32, out: &mut Vec<u8>) {
    out.extend_from_slice(&r.x.to_be_bytes());
    out.extend_from_slice(&r.y.to_be_bytes());
    out.extend_from_slice(&r.w.to_be_bytes());
    out.extend_from_slice(&r.h.to_be_bytes());
    out.extend_from_slice(&encoding.to_be_bytes());
}

fn compact_len(n: usize, out: &mut Vec<u8>) {
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 0x4000 {
        out.extend_from_slice(&[(n as u8 & 0x7f) | 0x80, (n >> 7) as u8]);
    } else {
        out.extend_from_slice(&[(n as u8 & 0x7f) | 0x80, ((n >> 7) as u8 & 0x7f) | 0x80, (n >> 14) as u8]);
    }
}

/// Deflate `input` into the persistent stream with a sync flush.
fn deflate(z: &mut Compress, input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() / 2 + 64);
    let start_in = z.total_in();
    loop {
        if out.capacity() - out.len() < 64 {
            out.reserve(out.capacity().max(4096));
        }
        let consumed = (z.total_in() - start_in) as usize;
        z.compress_vec(&input[consumed..], &mut out, FlushCompress::Sync).expect("deflate");
        // The flush is complete once all input is in and deflate stopped
        // short of filling the output buffer.
        if (z.total_in() - start_in) as usize == input.len() && out.len() < out.capacity() {
            return out;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Decompress, FlushDecompress};

    #[test]
    fn zlib_roundtrip_across_rects() {
        let mut enc = Encoder::new();
        enc.set_encodings(&[ZLIB]);
        let mut inflate = Decompress::new(true);
        for seed in 0..3u32 {
            let pixels: Vec<u32> =
                (0..64 * 64u32).map(|i| i.wrapping_mul(2654435761).wrapping_add(seed) & 0xffffff).collect();
            let mut out = Vec::new();
            enc.encode(Rect::new(0, 0, 64, 64), &pixels, &mut out);
            let len = u32::from_be_bytes(out[12..16].try_into().unwrap()) as usize;
            let mut raw = Vec::with_capacity(64 * 64 * 4 + 16);
            inflate.decompress_vec(&out[16..16 + len], &mut raw, FlushDecompress::Sync).unwrap();
            assert_eq!(raw.len(), 64 * 64 * 4);
            assert_eq!(u32::from_le_bytes(raw[0..4].try_into().unwrap()), pixels[0]);
        }
    }

    #[test]
    fn tight_fill() {
        let mut enc = Encoder::new();
        enc.set_encodings(&[TIGHT]);
        let mut out = Vec::new();
        enc.encode(Rect::new(0, 0, 4, 4), &[0x112233; 16], &mut out);
        assert_eq!(&out[12..], &[0x80, 0x11, 0x22, 0x33]);
    }

    #[test]
    fn compact_lengths() {
        let mut v = Vec::new();
        compact_len(10, &mut v);
        compact_len(300, &mut v);
        compact_len(100_000, &mut v);
        assert_eq!(v, vec![10, 0xac, 0x02, 0xa0, 0x8d, 0x06]);
    }
}
