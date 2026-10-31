//! Shared, vendor-neutral framebuffer.
//!
//! Backends decode whatever the BMC sends into a [`Display`]; any number of
//! VNC clients read from it. Damage is tracked per tile with a generation
//! stamp so every client can independently ask "what changed since I last
//! looked?" without the backend knowing how many clients exist.

use std::sync::{Arc, RwLock};

use tokio::sync::watch;

/// Tile edge length used for damage tracking.
pub const TILE: u16 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
}

impl Rect {
    pub const fn new(x: u16, y: u16, w: u16, h: u16) -> Self {
        Self { x, y, w, h }
    }

    pub fn area(&self) -> u32 {
        self.w as u32 * self.h as u32
    }

    /// Clip to a `width` x `height` surface, returning `None` when nothing is left.
    pub fn clip(&self, width: u16, height: u16) -> Option<Rect> {
        if self.x >= width || self.y >= height {
            return None;
        }
        let w = self.w.min(width - self.x);
        let h = self.h.min(height - self.y);
        (w > 0 && h > 0).then_some(Rect::new(self.x, self.y, w, h))
    }
}

/// Pixels are stored as `0x00RRGGBB`.
#[derive(Debug, Clone)]
pub struct Frame {
    pub width: u16,
    pub height: u16,
    pub pixels: Vec<u32>,
    tiles_x: u16,
    tiles_y: u16,
    tile_gen: Vec<u64>,
    /// Bumped on every change.
    pub generation: u64,
    /// Generation at which the current geometry was established.
    pub size_generation: u64,
    /// True while the BMC reports no video signal.
    pub no_signal: bool,
}

impl Frame {
    fn new(width: u16, height: u16, generation: u64) -> Self {
        let tiles_x = width.div_ceil(TILE);
        let tiles_y = height.div_ceil(TILE);
        Self {
            width,
            height,
            pixels: vec![0; width as usize * height as usize],
            tiles_x,
            tiles_y,
            tile_gen: vec![generation; tiles_x as usize * tiles_y as usize],
            generation,
            size_generation: generation,
            no_signal: false,
        }
    }

    fn mark(&mut self, r: Rect) {
        let Some(r) = r.clip(self.width, self.height) else { return };
        let tx0 = r.x / TILE;
        let ty0 = r.y / TILE;
        let tx1 = (r.x + r.w - 1) / TILE;
        let ty1 = (r.y + r.h - 1) / TILE;
        for ty in ty0..=ty1 {
            for tx in tx0..=tx1 {
                self.tile_gen[ty as usize * self.tiles_x as usize + tx as usize] = self.generation;
            }
        }
    }

    /// Rectangles that changed after `since`, coalesced into horizontal runs
    /// of tiles (at most `max_width` pixels wide).
    pub fn damage_since(&self, since: u64, max_width: u16) -> Vec<Rect> {
        let mut out = Vec::new();
        let max_tiles = (max_width / TILE).max(1);
        for ty in 0..self.tiles_y {
            let mut tx = 0;
            while tx < self.tiles_x {
                if self.tile_gen[ty as usize * self.tiles_x as usize + tx as usize] <= since {
                    tx += 1;
                    continue;
                }
                let start = tx;
                while tx < self.tiles_x
                    && tx - start < max_tiles
                    && self.tile_gen[ty as usize * self.tiles_x as usize + tx as usize] > since
                {
                    tx += 1;
                }
                let r = Rect::new(start * TILE, ty * TILE, (tx - start) * TILE, TILE);
                if let Some(r) = r.clip(self.width, self.height) {
                    out.push(r);
                }
            }
        }
        out
    }

    pub fn copy_rect(&self, r: Rect, out: &mut Vec<u32>) {
        out.clear();
        out.reserve(r.area() as usize);
        for row in r.y..r.y + r.h {
            let start = row as usize * self.width as usize + r.x as usize;
            out.extend_from_slice(&self.pixels[start..start + r.w as usize]);
        }
    }
}

/// A framebuffer shared between one backend (writer) and many viewers.
#[derive(Debug)]
pub struct Display {
    frame: RwLock<Frame>,
    tx: watch::Sender<u64>,
    name: RwLock<String>,
}

impl Display {
    pub fn new(width: u16, height: u16, name: impl Into<String>) -> Arc<Self> {
        let (tx, _) = watch::channel(1);
        Arc::new(Self {
            frame: RwLock::new(Frame::new(width, height, 1)),
            tx,
            name: RwLock::new(name.into()),
        })
    }

    pub fn name(&self) -> String {
        self.name.read().unwrap().clone()
    }

    pub fn set_name(&self, name: impl Into<String>) {
        *self.name.write().unwrap() = name.into();
    }

    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.tx.subscribe()
    }

    pub fn size(&self) -> (u16, u16) {
        let f = self.frame.read().unwrap();
        (f.width, f.height)
    }

    pub fn generation(&self) -> u64 {
        self.frame.read().unwrap().generation
    }

    /// Read access to the current frame.
    pub fn with_frame<R>(&self, f: impl FnOnce(&Frame) -> R) -> R {
        f(&self.frame.read().unwrap())
    }

    /// Copy dirty rectangles from a source buffer (`src_stride` pixels per row)
    /// into the display, resizing first if the geometry changed.
    pub fn blit(&self, width: u16, height: u16, src: &[u32], src_stride: usize, dirty: &[Rect]) {
        let gen = {
            let mut f = self.frame.write().unwrap();
            let next = f.generation + 1;
            let resized = f.width != width || f.height != height;
            if resized {
                *f = Frame::new(width, height, next);
            }
            f.generation = next;
            f.no_signal = false;
            let full = [Rect::new(0, 0, width, height)];
            let rects: &[Rect] = if resized { &full } else { dirty };
            for r in rects {
                let Some(r) = r.clip(width, height) else { continue };
                for row in r.y..r.y + r.h {
                    let s = row as usize * src_stride + r.x as usize;
                    let d = row as usize * width as usize + r.x as usize;
                    f.pixels[d..d + r.w as usize].copy_from_slice(&src[s..s + r.w as usize]);
                }
                f.mark(r);
            }
            f.generation
        };
        self.tx.send_replace(gen);
    }

    /// Paint the whole screen a single colour (used for "no signal").
    pub fn fill(&self, color: u32, no_signal: bool) {
        let gen = {
            let mut f = self.frame.write().unwrap();
            if f.no_signal == no_signal && f.pixels.iter().all(|&p| p == color) {
                return;
            }
            f.generation += 1;
            f.pixels.fill(color);
            f.no_signal = no_signal;
            let (w, h) = (f.width, f.height);
            f.mark(Rect::new(0, 0, w, h));
            f.generation
        };
        self.tx.send_replace(gen);
    }

    /// Change geometry without new content (e.g. a mode switch announced in-band).
    pub fn resize(&self, width: u16, height: u16) {
        let gen = {
            let mut f = self.frame.write().unwrap();
            if f.width == width && f.height == height {
                return;
            }
            let next = f.generation + 1;
            *f = Frame::new(width, height, next);
            f.generation
        };
        self.tx.send_replace(gen);
    }

    /// Notify viewers that the backend is gone.
    pub fn close(&self) {
        // Dropping all receivers is not possible from here, so bump the
        // generation one last time; viewers watch `Console::closed` too.
        self.tx.send_modify(|g| *g += 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn damage_tracking_coalesces_rows() {
        let d = Display::new(256, 128, "t");
        let g0 = d.generation();
        let src = vec![0xff0000u32; 256 * 128];
        d.blit(256, 128, &src, 256, &[Rect::new(10, 10, 100, 20)]);
        let rects = d.with_frame(|f| f.damage_since(g0, 2048));
        assert_eq!(rects, vec![Rect::new(0, 0, 128, 64)]);
        assert_eq!(d.with_frame(|f| f.pixels[10 * 256 + 10]), 0xff0000);
        assert_eq!(d.with_frame(|f| f.pixels[0]), 0);
    }

    #[test]
    fn resize_marks_everything() {
        let d = Display::new(64, 64, "t");
        let g0 = d.generation();
        let src = vec![1u32; 100 * 70];
        d.blit(100, 70, &src, 100, &[]);
        let rects = d.with_frame(|f| f.damage_since(g0, 2048));
        assert_eq!(rects, vec![Rect::new(0, 0, 100, 64), Rect::new(0, 64, 100, 6)]);
    }
}
