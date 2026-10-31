//! Decoder for the ASPEED AST2100/2300/2400/2500 video engine bitstream.
//!
//! Both Supermicro (ATEN iKVM, "AST2100" RFB encoding 87) and AMI MegaRAC
//! (IVTP video packets) ship the raw output of the ASPEED video engine, so a
//! single decoder serves both. The format is a stream of 32-bit little-endian
//! words read MSB-first, carrying a sequence of block records:
//!
//! * JPEG-style blocks (Huffman + quantised DCT) in YUV 4:2:0 (16x16 MCU) or
//!   4:4:4 (8x8 MCU), with optional "skip" headers that jump to a block
//!   position (`txb`, `tyb`) for partial updates;
//! * VQ blocks with a 1/2/4 entry colour cache;
//! * "pass 2" refinement blocks (AMI) that add to the previous YUV values;
//! * a frame-end code.
//!
//! The decoder keeps its own padded RGB framebuffer since frames are deltas.

use super::ast_tables::*;
use crate::framebuffer::Rect;

const JPEG_NO_SKIP: u32 = 0x0;
const JPEG_NO_SKIP_PASS2: u32 = 0x2;
const LOW_JPEG_NO_SKIP: u32 = 0x4;
const VQ_NO_SKIP_1: u32 = 0x5;
const VQ_NO_SKIP_2: u32 = 0x6;
const VQ_NO_SKIP_4: u32 = 0x7;
const JPEG_SKIP: u32 = 0x8;
const FRAME_END: u32 = 0x9;
const JPEG_SKIP_PASS2: u32 = 0xa;
const LOW_JPEG_SKIP: u32 = 0xc;
const VQ_SKIP_1: u32 = 0xd;
const VQ_SKIP_2: u32 = 0xe;
const VQ_SKIP_4: u32 = 0xf;

const START_LENGTH: u32 = 4;
const SKIP_LENGTH: u32 = 20;

/// Per-frame parameters, taken from the vendor-specific frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameParams {
    pub width: u16,
    pub height: u16,
    /// YUV 4:2:0 (16x16 macroblocks) when true, else 4:4:4 (8x8).
    pub mode420: bool,
    pub y_selector: u8,
    pub uv_selector: u8,
    pub advance_selector: u8,
    /// `JPEGYUVTableMapping`: chroma uses the luma tables when 1.
    pub mapping: u8,
}

/// Small behavioural differences between the vendor reference decoders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flavor {
    /// Quant tables are floored to integers after DCT scaling (AMI) rather
    /// than kept fractional (ATEN).
    pub integer_quant: bool,
    /// The VQ colour cache is reset at the start of every frame (ATEN).
    pub reset_vq_each_frame: bool,
    /// Unknown block codes are skipped (AMI) instead of aborting the frame.
    pub skip_unknown_blocks: bool,
}

impl Flavor {
    pub const ATEN: Flavor = Flavor { integer_quant: false, reset_vq_each_frame: true, skip_unknown_blocks: false };
    pub const AMI: Flavor = Flavor { integer_quant: true, reset_vq_each_frame: false, skip_unknown_blocks: true };
}

#[derive(Debug, thiserror::Error)]
pub enum DecodeError {
    #[error("corrupt bitstream at bit {0}")]
    Corrupt(usize),
    #[error("invalid frame geometry {0}x{1}")]
    Geometry(u16, u16),
}

struct HuffTable {
    len: Vec<u8>,
    minor_code: [u16; 17],
    values: Vec<u8>,
}

impl HuffTable {
    fn new(nrcodes: &[u8], values: &[u8], boundaries: &[u32]) -> Self {
        let mut v = vec![0u8; 65536];
        let mut minor_code = [0u16; 17];
        let mut i = 0;
        let mut code: u32 = 0;
        for k in 1..=16usize {
            let n = nrcodes[k] as usize;
            for j in 0..n {
                v[k | (j << 8)] = values[i];
                i += 1;
            }
            minor_code[k] = if n == 0 { 0xffff } else { (code & 0xffff) as u16 };
            code = (code + n as u32) * 2;
        }
        let mut len = vec![0u8; 65536];
        len[0] = 2;
        let mut bi = 2;
        for (code_index, l) in len.iter_mut().enumerate().take(65535).skip(1) {
            if code_index as u32 >= boundaries[bi] {
                bi += 2;
            }
            *l = boundaries[bi + 1] as u8;
        }
        Self { len, minor_code, values: v }
    }

    #[inline]
    fn value(&self, k: u32, code: u32) -> u8 {
        let off = code.wrapping_sub(self.minor_code[k as usize] as u32) & 0xff;
        self.values[(k | (off << 8)) as usize]
    }
}

struct Tables {
    dc: [HuffTable; 2],
    ac: [HuffTable; 2],
    y: [i32; 256],
    cr_to_r: [i32; 256],
    cb_to_b: [i32; 256],
    cr_to_g: [i32; 256],
    cb_to_g: [i32; 256],
}

impl Tables {
    fn new() -> Self {
        let fix = |v: f64| (v * 65536.0 + 0.5).round() as i64;
        let mut t = Tables {
            dc: [
                HuffTable::new(&STD_DC_LUMINANCE_NRCODES, &STD_DC_LUMINANCE_VALUES, &DC_LUMINANCE_HUFFMANCODE),
                HuffTable::new(&STD_DC_CHROMINANCE_NRCODES, &STD_DC_CHROMINANCE_VALUES, &DC_CHROMINANCE_HUFFMANCODE),
            ],
            ac: [
                HuffTable::new(&STD_AC_LUMINANCE_NRCODES, &STD_AC_LUMINANCE_VALUES, &AC_LUMINANCE_HUFFMANCODE),
                HuffTable::new(&STD_AC_CHROMINANCE_NRCODES, &STD_AC_CHROMINANCE_VALUES, &AC_CHROMINANCE_HUFFMANCODE),
            ],
            y: [0; 256],
            cr_to_r: [0; 256],
            cb_to_b: [0; 256],
            cr_to_g: [0; 256],
            cb_to_g: [0; 256],
        };
        for i in 0..256usize {
            let x = i as i64 - 128;
            t.cr_to_r[i] = ((fix(1.597656) * x + 32768) >> 16) as i32;
            t.cb_to_b[i] = ((fix(2.015625) * x + 32768) >> 16) as i32;
            t.cr_to_g[i] = ((-fix(0.8125) * x + 32768) >> 16) as i32;
            t.cb_to_g[i] = ((-fix(0.390625) * x + 32768) >> 16) as i32;
            t.y[i] = ((fix(1.164) * (i as i64 - 16) + 32768) >> 16) as i32;
        }
        t
    }

    #[inline]
    fn rgb(&self, y: u8, cb: u8, cr: u8) -> u32 {
        let yy = self.y[y as usize];
        let r = (yy + self.cr_to_r[cr as usize]).clamp(0, 255) as u32;
        let g = (yy + self.cb_to_g[cb as usize] + self.cr_to_g[cr as usize]).clamp(0, 255) as u32;
        let b = (yy + self.cb_to_b[cb as usize]).clamp(0, 255) as u32;
        (r << 16) | (g << 8) | b
    }
}

/// MSB-first reader over a stream of little-endian 32-bit words.
struct BitReader {
    bytes: Vec<u8>,
    pos: usize,
}

impl BitReader {
    fn new(data: &[u8]) -> Self {
        // Re-serialise each LE word big-endian so we can read MSB-first bytes.
        let mut bytes = Vec::with_capacity(data.len() + 8);
        for chunk in data.chunks(4) {
            let mut w = [0u8; 4];
            w[..chunk.len()].copy_from_slice(chunk);
            bytes.extend_from_slice(&u32::from_le_bytes(w).to_be_bytes());
        }
        bytes.extend_from_slice(&[0; 8]);
        Self { bytes, pos: 0 }
    }

    /// The next 32 bits (zero-padded past the end).
    #[inline]
    fn peek32(&self) -> u32 {
        let byte = self.pos >> 3;
        if byte + 5 > self.bytes.len() {
            return 0;
        }
        let b = &self.bytes[byte..byte + 5];
        let v =
            ((b[0] as u64) << 32) | ((b[1] as u64) << 24) | ((b[2] as u64) << 16) | ((b[3] as u64) << 8) | b[4] as u64;
        (v >> (8 - (self.pos & 7))) as u32
    }

    #[inline]
    fn skip(&mut self, k: u32) {
        self.pos += k as usize;
    }

    #[inline]
    fn get_bits(&mut self, k: u32) -> i32 {
        let raw = (self.peek32() >> (32 - k)) as i32;
        self.skip(k);
        if raw & (1 << (k - 1)) == 0 {
            raw + 1 - (1 << k)
        } else {
            raw
        }
    }

    fn exhausted(&self) -> bool {
        self.pos > (self.bytes.len() - 8) * 8 + 64
    }
}

struct Vq {
    color: [u32; 4],
    index: [usize; 4],
}

impl Vq {
    fn new() -> Self {
        Self { color: [0x008080, 0xff8080, 0x808080, 0xc08080], index: [0, 1, 2, 3] }
    }
}

pub struct AstDecoder {
    flavor: Flavor,
    tables: Box<Tables>,
    params: Option<FrameParams>,
    qt: [[f64; 64]; 4],
    /// Padded geometry (multiple of the MCU size).
    pad_w: usize,
    pad_h: usize,
    fb: Vec<u32>,
    prev_yuv: Vec<[u8; 3]>,
    dirty: Vec<bool>,
    coef: [i32; 384],
    tile: [u8; 384],
    dc: [i32; 3],
    vq: Vq,
    txb: usize,
    tyb: usize,
}

impl AstDecoder {
    pub fn new(flavor: Flavor) -> Self {
        Self {
            flavor,
            tables: Box::new(Tables::new()),
            params: None,
            qt: [[0.0; 64]; 4],
            pad_w: 0,
            pad_h: 0,
            fb: Vec::new(),
            prev_yuv: Vec::new(),
            dirty: Vec::new(),
            coef: [0; 384],
            tile: [0; 384],
            dc: [0; 3],
            vq: Vq::new(),
            txb: 0,
            tyb: 0,
        }
    }

    pub fn width(&self) -> u16 {
        self.params.map_or(0, |p| p.width)
    }

    pub fn height(&self) -> u16 {
        self.params.map_or(0, |p| p.height)
    }

    /// Decoded pixels (`0x00RRGGBB`), `stride()` pixels per row.
    pub fn pixels(&self) -> &[u32] {
        &self.fb
    }

    pub fn stride(&self) -> usize {
        self.pad_w
    }

    fn mcu(&self) -> usize {
        if self.params.is_some_and(|p| p.mode420) {
            16
        } else {
            8
        }
    }

    fn configure(&mut self, p: FrameParams) {
        let prev = self.params.replace(p);
        let mcu = if p.mode420 { 16 } else { 8 };
        let pad_w = (p.width as usize).div_ceil(mcu) * mcu;
        let pad_h = (p.height as usize).div_ceil(mcu) * mcu;
        if pad_w != self.pad_w || pad_h != self.pad_h {
            self.pad_w = pad_w;
            self.pad_h = pad_h;
            self.fb = vec![0; pad_w * pad_h];
            self.prev_yuv = vec![[0, 128, 128]; pad_w * pad_h];
        }
        self.dirty = vec![false; (pad_w / 8) * (pad_h / 8)];
        let tables_changed = prev.map_or(true, |q| {
            (q.y_selector, q.uv_selector, q.advance_selector, q.mapping)
                != (p.y_selector, p.uv_selector, p.advance_selector, p.mapping)
        });
        if tables_changed {
            let luma = |sel: u8| &LUMA_QT[(sel as usize).min(LUMA_QT.len() - 1)];
            let chroma = |sel: u8| {
                if p.mapping == 1 {
                    &LUMA_QT[(sel as usize).min(7)]
                } else {
                    &CHROMA_QT[(sel as usize).min(CHROMA_QT.len() - 1)]
                }
            };
            self.qt[0] = self.scale_qt(luma(p.y_selector));
            self.qt[1] = self.scale_qt(chroma(p.uv_selector));
            self.qt[2] = self.scale_qt(luma(p.advance_selector.min(7)));
            self.qt[3] = self.scale_qt(chroma(p.advance_selector.min(7)));
        }
    }

    fn scale_qt(&self, basic: &[u8; 64]) -> [f64; 64] {
        let mut out = [0.0; 64];
        for (row, &row_scale) in SCALEFACTOR.iter().enumerate() {
            for (col, &col_scale) in SCALEFACTOR.iter().enumerate() {
                let j = row * 8 + col;
                let q = basic[j].max(1) as f64 * row_scale * col_scale;
                out[j] = if self.flavor.integer_quant { q.floor() * 65536.0 } else { q * 65536.0 };
            }
        }
        out
    }

    /// Decode one compressed frame. Returns the changed rectangles, clipped to
    /// the visible area.
    pub fn decode(&mut self, params: FrameParams, data: &[u8]) -> Result<Vec<Rect>, DecodeError> {
        if params.width == 0 || params.height == 0 || params.width > 4096 || params.height > 4096 {
            return Err(DecodeError::Geometry(params.width, params.height));
        }
        self.configure(params);
        if self.flavor.reset_vq_each_frame {
            self.vq = Vq::new();
        }
        self.dc = [0; 3];
        self.txb = 0;
        self.tyb = 0;

        let mut br = BitReader::new(data);
        let max_blocks = ((self.pad_w * self.pad_h) / 64).max(4096) + 1;
        let mut result = Ok(());
        for _ in 0..=max_blocks {
            let word = br.peek32();
            let code = word >> 28;
            match code {
                JPEG_NO_SKIP | LOW_JPEG_NO_SKIP => {
                    br.skip(START_LENGTH);
                    let sel = if code == JPEG_NO_SKIP { 0 } else { 2 };
                    if let Err(e) = self.decompress_jpeg(&mut br, sel) {
                        result = Err(e);
                        break;
                    }
                    self.advance();
                }
                JPEG_SKIP | LOW_JPEG_SKIP => {
                    self.seek(word);
                    br.skip(SKIP_LENGTH);
                    let sel = if code == JPEG_SKIP { 0 } else { 2 };
                    if let Err(e) = self.decompress_jpeg(&mut br, sel) {
                        result = Err(e);
                        break;
                    }
                    self.advance();
                }
                JPEG_NO_SKIP_PASS2 | JPEG_SKIP_PASS2 => {
                    if code == JPEG_SKIP_PASS2 {
                        self.seek(word);
                        br.skip(SKIP_LENGTH);
                    } else {
                        br.skip(START_LENGTH);
                    }
                    if let Err(e) = self.decompress_pass2(&mut br) {
                        result = Err(e);
                        break;
                    }
                    self.advance();
                }
                VQ_NO_SKIP_1 | VQ_NO_SKIP_2 | VQ_NO_SKIP_4 | VQ_SKIP_1 | VQ_SKIP_2 | VQ_SKIP_4 => {
                    if code >= VQ_SKIP_1 {
                        self.seek(word);
                        br.skip(SKIP_LENGTH);
                    } else {
                        br.skip(START_LENGTH);
                    }
                    let (bits, colors) = match code & 0x3 {
                        1 => (0, 1),
                        2 => (1, 2),
                        _ => (2, 4),
                    };
                    for i in 0..colors {
                        self.vq_color_update(&mut br, i);
                    }
                    self.decompress_vq(&mut br, bits);
                    self.advance();
                }
                FRAME_END => break,
                _ => {
                    if self.flavor.skip_unknown_blocks && !br.exhausted() {
                        br.skip(3);
                        self.advance();
                    } else {
                        result = Err(DecodeError::Corrupt(br.pos));
                        break;
                    }
                }
            }
            if br.exhausted() {
                break;
            }
        }
        let rects = self.collect_dirty();
        result.map(|_| rects)
    }

    fn collect_dirty(&self) -> Vec<Rect> {
        let Some(p) = self.params else { return Vec::new() };
        let bw = self.pad_w / 8;
        let mut out = Vec::new();
        for (row, chunk) in self.dirty.chunks(bw).enumerate() {
            let mut x = 0;
            while x < bw {
                if !chunk[x] {
                    x += 1;
                    continue;
                }
                let start = x;
                while x < bw && chunk[x] {
                    x += 1;
                }
                let r = Rect::new((start * 8) as u16, (row * 8) as u16, ((x - start) * 8) as u16, 8);
                if let Some(r) = r.clip(p.width, p.height) {
                    out.push(r);
                }
            }
        }
        out
    }

    fn seek(&mut self, word: u32) {
        self.txb = ((word & 0x0ff0_0000) >> 20) as usize;
        self.tyb = ((word & 0x000f_f000) >> 12) as usize;
    }

    fn advance(&mut self) {
        let mcu = self.mcu();
        self.txb += 1;
        if self.txb >= self.pad_w / mcu {
            self.tyb += 1;
            if self.tyb >= self.pad_h / mcu {
                self.tyb = 0;
            }
            self.txb = 0;
        }
    }

    fn huffman_unit(&mut self, br: &mut BitReader, table: usize, comp: usize, pos: usize) -> Result<(), DecodeError> {
        let t = &self.tables;
        let code = br.peek32();
        let k = t.dc[table].len[(code >> 16) as usize] as u32;
        if k == 0 || k > 16 {
            return Err(DecodeError::Corrupt(br.pos));
        }
        br.skip(k);
        let size = t.dc[table].value(k, code >> (32 - k)) as u32;
        if size != 0 {
            if size > 16 {
                return Err(DecodeError::Corrupt(br.pos));
            }
            self.dc[comp] += br.get_bits(size);
        }
        self.coef[pos] = self.dc[comp];

        let mut nr = 1usize;
        while nr < 64 {
            let code = br.peek32();
            let k = t.ac[table].len[(code >> 16) as usize] as u32;
            if k == 0 || k > 16 {
                return Err(DecodeError::Corrupt(br.pos));
            }
            br.skip(k);
            let byte = t.ac[table].value(k, code >> (32 - k));
            let size = (byte & 0x0f) as u32;
            let run = (byte >> 4) as usize;
            if size == 0 {
                if run != 15 {
                    break;
                }
                nr += 16;
            } else {
                nr += run;
                self.coef[pos + DEZIGZAG[nr.min(DEZIGZAG.len() - 1)]] = br.get_bits(size);
                nr += 1;
            }
        }
        Ok(())
    }

    fn decompress_jpeg(&mut self, br: &mut BitReader, sel: usize) -> Result<(), DecodeError> {
        self.coef = [0; 384];
        let mode420 = self.mcu() == 16;
        let luma_blocks = if mode420 { 4 } else { 1 };
        for b in 0..luma_blocks {
            self.huffman_unit(br, 0, 0, b * 64)?;
        }
        self.huffman_unit(br, 1, 1, luma_blocks * 64)?;
        self.huffman_unit(br, 1, 2, (luma_blocks + 1) * 64)?;
        for b in 0..luma_blocks {
            self.idct(b * 64, sel);
        }
        self.idct(luma_blocks * 64, sel + 1);
        self.idct((luma_blocks + 1) * 64, sel + 1);
        self.yuv_to_rgb();
        Ok(())
    }

    fn decompress_pass2(&mut self, br: &mut BitReader) -> Result<(), DecodeError> {
        self.coef = [0; 384];
        self.huffman_unit(br, 0, 0, 0)?;
        self.huffman_unit(br, 1, 1, 64)?;
        self.huffman_unit(br, 1, 2, 128)?;
        self.idct(0, 2);
        self.idct(64, 3);
        self.idct(128, 3);
        if self.mcu() == 16 {
            // The reference decoders ignore pass-2 data in 4:2:0 mode.
            return Ok(());
        }
        let (x0, y0) = (self.txb * 8, self.tyb * 8);
        if y0 + 8 > self.pad_h || x0 + 8 > self.pad_w {
            return Ok(());
        }
        for j in 0..8 {
            for i in 0..8 {
                let m = j * 8 + i;
                let n = (y0 + j) * self.pad_w + x0 + i;
                let prev = self.prev_yuv[n];
                let y = (prev[0] as i32 + self.tile[m] as i32 - 128).clamp(0, 255) as u8;
                let cb = (prev[1] as i32 + self.tile[m + 64] as i32 - 128).clamp(0, 255) as u8;
                let cr = (prev[2] as i32 + self.tile[m + 128] as i32 - 128).clamp(0, 255) as u8;
                self.fb[n] = self.tables.rgb(y, cb, cr);
            }
        }
        self.mark_block(x0, y0, 8);
        Ok(())
    }

    fn vq_color_update(&mut self, br: &mut BitReader, i: usize) {
        let w = br.peek32();
        self.vq.index[i] = ((w >> 29) & 0x3) as usize;
        if (w >> 31) & 1 == 0 {
            br.skip(3);
        } else {
            self.vq.color[self.vq.index[i]] = (w >> 5) & 0x00ff_ffff;
            br.skip(27);
        }
    }

    fn decompress_vq(&mut self, br: &mut BitReader, bits: u32) {
        for i in 0..64 {
            let idx = if bits == 0 {
                0
            } else {
                let d = (br.peek32() >> (32 - bits)) as usize;
                br.skip(bits);
                d
            };
            let c = self.vq.color[self.vq.index[idx]];
            self.tile[i] = (c >> 16) as u8;
            self.tile[i + 64] = (c >> 8) as u8;
            self.tile[i + 128] = c as u8;
        }
        self.yuv_to_rgb();
    }

    fn mark_block(&mut self, x0: usize, y0: usize, size: usize) {
        let bw = self.pad_w / 8;
        for by in (y0 / 8)..((y0 + size) / 8) {
            for bx in (x0 / 8)..((x0 + size) / 8) {
                if let Some(d) = self.dirty.get_mut(by * bw + bx) {
                    *d = true;
                }
            }
        }
    }

    fn yuv_to_rgb(&mut self) {
        let t = &self.tables;
        if self.mcu() == 8 {
            let (x0, y0) = (self.txb * 8, self.tyb * 8);
            if y0 + 8 > self.pad_h || x0 + 8 > self.pad_w {
                return;
            }
            for j in 0..8 {
                for i in 0..8 {
                    let m = j * 8 + i;
                    let (y, cb, cr) = (self.tile[m], self.tile[m + 64], self.tile[m + 128]);
                    let n = (y0 + j) * self.pad_w + x0 + i;
                    self.prev_yuv[n] = [y, cb, cr];
                    self.fb[n] = t.rgb(y, cb, cr);
                }
            }
            self.mark_block(x0, y0, 8);
        } else {
            let (x0, y0) = (self.txb * 16, self.tyb * 16);
            if y0 + 16 > self.pad_h || x0 + 16 > self.pad_w {
                return;
            }
            for j in 0..16 {
                for i in 0..16 {
                    let block = (j >> 3) * 2 + (i >> 3);
                    let y = self.tile[block * 64 + (j & 7) * 8 + (i & 7)];
                    let m = (j >> 1) * 8 + (i >> 1);
                    let (cb, cr) = (self.tile[256 + m], self.tile[320 + m]);
                    self.fb[(y0 + j) * self.pad_w + x0 + i] = t.rgb(y, cb, cr);
                }
            }
            self.mark_block(x0, y0, 16);
        }
    }

    /// libjpeg "ifast" IDCT with dequantisation folded in, matching the
    /// reference decoders bit for bit (including their 32-bit wraparound).
    fn idct(&mut self, off: usize, qt: usize) {
        const FIX_1_082392200: i32 = 277;
        const FIX_1_414213562: i32 = 362;
        const FIX_1_847759065: i32 = 473;
        const FIX_2_613125930: i32 = 669;
        let mul = |v: i32, c: i32| v.wrapping_mul(c) >> 8;
        let q = &self.qt[qt];
        let input = &self.coef[off..off + 64];
        let deq = |i: usize| -> i32 { ((input[i] as f64 * q[i]) as i64 as i32) >> 16 };
        let mut ws = [0i32; 64];

        for c in 0..8 {
            if (1..8).all(|r| input[c + r * 8] == 0) {
                let dc = deq(c);
                for r in 0..8 {
                    ws[c + r * 8] = dc;
                }
                continue;
            }
            let t0 = deq(c);
            let t1 = deq(c + 16);
            let t2 = deq(c + 32);
            let t3 = deq(c + 48);
            let t10 = t0.wrapping_add(t2);
            let t11 = t0.wrapping_sub(t2);
            let t13 = t1.wrapping_add(t3);
            let t12 = mul(t1.wrapping_sub(t3), FIX_1_414213562).wrapping_sub(t13);
            let (t0, t3) = (t10.wrapping_add(t13), t10.wrapping_sub(t13));
            let (t1, t2) = (t11.wrapping_add(t12), t11.wrapping_sub(t12));

            let t4 = deq(c + 8);
            let t5 = deq(c + 24);
            let t6 = deq(c + 40);
            let t7 = deq(c + 56);
            let z13 = t6.wrapping_add(t5);
            let z10 = t6.wrapping_sub(t5);
            let z11 = t4.wrapping_add(t7);
            let z12 = t4.wrapping_sub(t7);
            let t7 = z11.wrapping_add(z13);
            let t11 = mul(z11.wrapping_sub(z13), FIX_1_414213562);
            let z5 = mul(z10.wrapping_add(z12), FIX_1_847759065);
            let t10 = mul(z12, FIX_1_082392200).wrapping_sub(z5);
            let t12 = mul(z10, -FIX_2_613125930).wrapping_add(z5);
            let t6 = t12.wrapping_sub(t7);
            let t5 = t11.wrapping_sub(t6);
            let t4 = t10.wrapping_add(t5);

            ws[c] = t0.wrapping_add(t7);
            ws[c + 56] = t0.wrapping_sub(t7);
            ws[c + 8] = t1.wrapping_add(t6);
            ws[c + 48] = t1.wrapping_sub(t6);
            ws[c + 16] = t2.wrapping_add(t5);
            ws[c + 40] = t2.wrapping_sub(t5);
            ws[c + 32] = t3.wrapping_add(t4);
            ws[c + 24] = t3.wrapping_sub(t4);
        }

        let out = &mut self.tile[off..off + 64];
        for r in 0..8 {
            let w = &ws[r * 8..r * 8 + 8];
            let t10 = w[0].wrapping_add(w[4]);
            let t11 = w[0].wrapping_sub(w[4]);
            let t13 = w[2].wrapping_add(w[6]);
            let t12 = mul(w[2].wrapping_sub(w[6]), FIX_1_414213562).wrapping_sub(t13);
            let (t0, t3) = (t10.wrapping_add(t13), t10.wrapping_sub(t13));
            let (t1, t2) = (t11.wrapping_add(t12), t11.wrapping_sub(t12));
            let z13 = w[5].wrapping_add(w[3]);
            let z10 = w[5].wrapping_sub(w[3]);
            let z11 = w[1].wrapping_add(w[7]);
            let z12 = w[1].wrapping_sub(w[7]);
            let t7 = z11.wrapping_add(z13);
            let t11 = mul(z11.wrapping_sub(z13), FIX_1_414213562);
            let z5 = mul(z10.wrapping_add(z12), FIX_1_847759065);
            let t10 = mul(z12, FIX_1_082392200).wrapping_sub(z5);
            let t12 = mul(z10, -FIX_2_613125930).wrapping_add(z5);
            let t6 = t12.wrapping_sub(t7);
            let t5 = t11.wrapping_sub(t6);
            let t4 = t10.wrapping_add(t5);
            let o = &mut out[r * 8..r * 8 + 8];
            o[0] = range_limit(t0.wrapping_add(t7));
            o[7] = range_limit(t0.wrapping_sub(t7));
            o[1] = range_limit(t1.wrapping_add(t6));
            o[6] = range_limit(t1.wrapping_sub(t6));
            o[2] = range_limit(t2.wrapping_add(t5));
            o[5] = range_limit(t2.wrapping_sub(t5));
            o[4] = range_limit(t3.wrapping_add(t4));
            o[3] = range_limit(t3.wrapping_sub(t4));
        }
    }
}

/// libjpeg's IDCT range limiting: descale by 3 bits, re-centre on 128 and
/// clamp, with the same 10-bit wraparound as `sample_range_limit`.
#[inline]
fn range_limit(v: i32) -> u8 {
    let idx = ((v >> 3) & 1023) as usize;
    match idx {
        0..=127 => (idx + 128) as u8,
        128..=511 => 255,
        512..=895 => 0,
        _ => (idx - 896) as u8,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitreader_matches_word_semantics() {
        // Two LE words: 0x80000001, 0x40000000.
        let data = [0x01, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x40];
        let mut br = BitReader::new(&data);
        assert_eq!(br.peek32(), 0x8000_0001);
        br.skip(1);
        assert_eq!(br.peek32(), 0x0000_0002);
        br.skip(31);
        assert_eq!(br.peek32(), 0x4000_0000);
    }

    #[test]
    fn range_limit_centres() {
        assert_eq!(range_limit(0), 128);
        assert_eq!(range_limit(127 << 3), 255);
        assert_eq!(range_limit(500 << 3), 255);
        assert_eq!(range_limit(-8), 127);
        assert_eq!(range_limit(-128 << 3), 0);
        assert_eq!(range_limit(-300 << 3), 0);
    }

    #[test]
    fn frame_end_only() {
        let mut d = AstDecoder::new(Flavor::AMI);
        // Single word whose top nibble is FRAME_END.
        let data = 0x9000_0000u32.to_le_bytes();
        let p = FrameParams {
            width: 640,
            height: 480,
            mode420: true,
            y_selector: 4,
            uv_selector: 4,
            advance_selector: 0,
            mapping: 0,
        };
        assert!(d.decode(p, &data).unwrap().is_empty());
    }

    #[test]
    fn vq_single_colour_block() {
        let mut d = AstDecoder::new(Flavor::ATEN);
        // VQ_NO_SKIP_1 (4 bits) + colour update: header bit 1, index 0, 24-bit YUV.
        // Y=0xEB Cb=0x80 Cr=0x80 → white.
        let mut bits: u64 = 0;
        let mut n = 0;
        let mut push = |v: u64, len: u32| {
            bits |= v << (64 - n - len);
            n += len;
        };
        push(0x5, 4);
        push(0b1, 1);
        push(0b00, 2);
        push(0xEB8080, 24);
        push(0x9, 4);
        let words = [(bits >> 32) as u32, bits as u32];
        let mut data = Vec::new();
        for w in words {
            data.extend_from_slice(&w.to_le_bytes());
        }
        let p = FrameParams {
            width: 16,
            height: 16,
            mode420: false,
            y_selector: 4,
            uv_selector: 7,
            advance_selector: 0,
            mapping: 0,
        };
        let rects = d.decode(p, &data).unwrap();
        assert_eq!(rects, vec![Rect::new(0, 0, 8, 8)]);
        assert_eq!(d.pixels()[0], 0xffffff);
    }
}
