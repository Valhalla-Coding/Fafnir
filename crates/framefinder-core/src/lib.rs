//! Video frame matching from FrameFinder: find where a reference image appears in a video.
//! Needs `ffmpeg` and `ffprobe` on PATH.

use image::{imageops::{self, FilterType}, GrayImage, RgbImage};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
};

pub const VIDEO_EXT: &[&str] = &["mp4", "mkv", "avi", "mov", "wmv", "flv", "webm", "m4v", "mpg", "mpeg", "ts", "3gp"];
pub const IMG_EXT: &[&str] = &["png", "jpg", "jpeg", "bmp", "webp"];
// Template size as a fraction of the frame (its larger side), so references of any size are tried.
pub const SCALES: &[f32] = &[0.06, 0.09, 0.13, 0.18, 0.25, 0.35, 0.5, 0.7, 1.0];

// ---------- matching ----------

pub struct Tmpl { pub w: usize, h: usize, d: Vec<f32>, norm: f64 }

pub fn make_tmpl(g: &GrayImage) -> Option<Tmpl> {
    let (w, h) = (g.width() as usize, g.height() as usize);
    let n = (w * h) as f32;
    let mean = g.as_raw().iter().map(|&p| p as f32).sum::<f32>() / n;
    let d: Vec<f32> = g.as_raw().iter().map(|&p| p as f32 - mean).collect();
    let norm = d.iter().map(|&v| (v as f64).powi(2)).sum::<f64>().sqrt();
    (norm > 1.0).then_some(Tmpl { w, h, d, norm }) // flat template can't be matched
}

pub struct Frame { w: usize, h: usize, d: Vec<f32>, sum: Vec<f64>, sq: Vec<f64> }

impl Frame {
    pub fn new(g: &GrayImage) -> Frame {
        let (w, h) = (g.width() as usize, g.height() as usize);
        let d: Vec<f32> = g.as_raw().iter().map(|&p| p as f32).collect();
        let s = w + 1;
        let (mut sum, mut sq) = (vec![0f64; s * (h + 1)], vec![0f64; s * (h + 1)]);
        for y in 0..h {
            let (mut rs, mut rq) = (0f64, 0f64);
            for x in 0..w {
                let v = d[y * w + x] as f64;
                rs += v;
                rq += v * v;
                sum[(y + 1) * s + x + 1] = sum[y * s + x + 1] + rs;
                sq[(y + 1) * s + x + 1] = sq[y * s + x + 1] + rq;
            }
        }
        Frame { w, h, d, sum, sq }
    }

    pub fn window(&self, x: usize, y: usize, tw: usize, th: usize) -> (f64, f64) {
        let s = self.w + 1;
        let f = |a: &Vec<f64>| a[(y + th) * s + x + tw] - a[y * s + x + tw] - a[(y + th) * s + x] + a[y * s + x];
        (f(&self.sum), f(&self.sq))
    }

    // Zero-mean normalised cross-correlation at one position: -1..1, immune to brightness/contrast shifts.
    pub fn score(&self, t: &Tmpl, x: usize, y: usize) -> f64 {
        let n = (t.w * t.h) as f64;
        let (s, q) = self.window(x, y, t.w, t.h);
        let var = q - s * s / n;
        if var < n * 4.0 { return 0.0; } // flat patch (std < 2 levels)
        let mut num = 0f32;
        for ty in 0..t.h {
            let row = &self.d[(y + ty) * self.w + x..(y + ty) * self.w + x + t.w];
            num += row.iter().zip(&t.d[ty * t.w..(ty + 1) * t.w]).map(|(a, b)| a * b).sum::<f32>();
        }
        num as f64 / (t.norm * var.sqrt())
    }

    // Coarse search at stride 2, then refine +-1 around the best spot. Returns (score, x, y).
    pub fn best_pos(&self, t: &Tmpl) -> (f64, usize, usize) {
        if t.w > self.w || t.h > self.h { return (-1.0, 0, 0); }
        let (mx, my) = (self.w - t.w, self.h - t.h);
        let (mut best, mut bx, mut by) = (-2.0, 0, 0);
        let xs: Vec<usize> = (0..=mx).step_by(2).chain(std::iter::once(mx)).collect();
        let ys: Vec<usize> = (0..=my).step_by(2).chain(std::iter::once(my)).collect();
        for &y in &ys {
            for &x in &xs {
                let s = self.score(t, x, y);
                if s > best { (best, bx, by) = (s, x, y); }
            }
        }
        for y in by.saturating_sub(1)..=(by + 1).min(my) {
            for x in bx.saturating_sub(1)..=(bx + 1).min(mx) {
                let s = self.score(t, x, y);
                if s > best { (best, bx, by) = (s, x, y); }
            }
        }
        (best, bx, by)
    }

    #[cfg(test)]
    fn best(&self, t: &Tmpl) -> f64 { self.best_pos(t).0 }

    // Exhaustive search in a small window around (cx, cy): confirms a half-size hit at full size.
    pub fn near(&self, t: &Tmpl, cx: usize, cy: usize, r: usize) -> (f64, usize, usize) {
        if t.w > self.w || t.h > self.h { return (-1.0, 0, 0); }
        let (mx, my) = (self.w - t.w, self.h - t.h);
        let mut best = (-1.0f64, 0, 0);
        for y in cy.saturating_sub(r)..=(cy + r).min(my) {
            for x in cx.saturating_sub(r)..=(cx + r).min(mx) {
                let sc = self.score(t, x, y);
                if sc > best.0 { best = (sc, x, y); }
            }
        }
        best
    }
}

// ---------- video ----------

#[allow(unused_mut)] // mut is only used on Windows
pub fn cmd(name: &str) -> Command {
    let mut c = Command::new(name);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // no console window flashing
    }
    c
}

pub fn ffmpeg_ok() -> bool {
    ["ffmpeg", "ffprobe"].iter().all(|t| cmd(t).arg("-version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok())
}

pub fn duration(video: &Path) -> Option<f64> {
    let o = cmd("ffprobe").args(["-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0"]).arg(video).output().ok()?;
    String::from_utf8_lossy(&o.stdout).trim().parse::<f64>().ok().filter(|d| d.is_finite() && *d > 0.0)
}

pub const FRAME_W: u32 = 320; // frames are shrunk to this width before matching
pub const CHUNK_S: f64 = 60.0; // video is decoded in chunks this long, so a hit can stop the scan early

// Splits ffmpeg's concatenated BMP output (each BMP header stores its own file size).
pub fn split_bmps(buf: &[u8]) -> Vec<RgbImage> {
    let (mut i, mut v) = (0, vec![]);
    while i + 6 <= buf.len() && &buf[i..i + 2] == b"BM" {
        let sz = u32::from_le_bytes([buf[i + 2], buf[i + 3], buf[i + 4], buf[i + 5]]) as usize;
        if sz == 0 || i + sz > buf.len() { break; }
        if let Ok(img) = image::load_from_memory(&buf[i..i + sz]) { v.push(img.to_rgb8()); }
        i += sz;
    }
    v
}

// One frame every `interval` seconds from [start, start+len), in a single ffmpeg run.
pub fn chunk_frames(video: &Path, start: f64, len: f64, interval: f64) -> Vec<RgbImage> {
    cmd("ffmpeg")
        .args(["-v", "error", "-ss", &format!("{start:.3}"), "-t", &format!("{len:.3}"), "-i"]).arg(video)
        .args(["-vf", &format!("fps={:.6},scale={FRAME_W}:-2", 1.0 / interval), "-f", "image2pipe", "-c:v", "bmp", "-"])
        .stdin(Stdio::null()).stderr(Stdio::null()).output()
        .map(|o| split_bmps(&o.stdout)).unwrap_or_default()
}

#[derive(Clone, Copy, PartialEq)]
pub enum Loc { Source, Matched, Faulty } // which list a file is in = which folder it is in


#[derive(Clone)]
pub struct Row {
    pub path: PathBuf, pub score: f32, pub best_ref: String, pub faulty: bool, pub note: String,
    pub loc: Loc,
    pub orig: Option<PathBuf>, // where it came from, so "No match" can put it back
    pub rejected: bool,        // marked "no match" while still in Videos: skipped by the bulk move
    pub at: f64,                      // seconds into the video where the best match was found
    pub frame: Option<Arc<RgbImage>>, // that frame (colour), for the preview
    pub rect: Option<[usize; 4]>,     // x, y, w, h of the matched area inside that frame
}

impl Row {
    pub fn new(path: &Path, loc: Loc) -> Row {
        Row { path: path.into(), score: 0.0, best_ref: String::new(), faulty: false, note: String::new(), loc, orig: None, rejected: false, at: 0.0, frame: None, rect: None }
    }
}

// first ffmpeg complaint about the file, so the list can say why it counts as faulty
pub fn why_faulty(path: &Path) -> String {
    match cmd("ffmpeg").args(["-v", "error", "-i"]).arg(path).args(["-frames:v", "1", "-f", "null", "-"]).stdin(Stdio::null()).output() {
        Err(_) => "ffmpeg not found".into(),
        Ok(o) => String::from_utf8_lossy(&o.stderr).lines().next().map(|l| l.trim().chars().take(140).collect()).unwrap_or_else(|| "no frame could be decoded".into()),
    }
}

pub struct Ref { pub name: String, pub img: GrayImage, pub rgb: Option<Arc<RgbImage>>, pub lo: f64, pub hi: f64, pub rev: bool }

// "0%-50%" -> (0.0, 0.5, false); "50%-0%" -> (0.0, 0.5, true): reversed means scan the range backwards.
pub fn parse_range(s: &str) -> Option<(f64, f64, bool)> {
    let (a, b) = s.split_once('-')?;
    let p = |x: &str| x.trim().trim_end_matches('%').trim().parse::<f64>().ok().filter(|v| (0.0..=100.0).contains(v));
    let (a, b) = (p(a)? / 100.0, p(b)? / 100.0);
    (a != b).then(|| (a.min(b), a.max(b), a > b))
}

pub struct Scaled { full: Tmpl, half: Option<Tmpl> }

pub fn scaled_templates(r: &Ref, fw: f32, fh: f32) -> Vec<Scaled> {
    let (rw, rh) = (r.img.width() as f32, r.img.height() as f32);
    SCALES.iter().filter_map(|&s| {
        let k = s / (rw / fw).max(rh / fh);
        let (tw, th) = ((rw * k).round() as u32, (rh * k).round() as u32);
        if tw < 12 || th < 12 || tw as f32 > fw || th as f32 > fh { return None; }
        let full = make_tmpl(&imageops::resize(&r.img, tw, th, FilterType::Triangle))?;
        let half = make_tmpl(&imageops::resize(&r.img, (tw / 2).max(6), (th / 2).max(6), FilterType::Triangle));
        Some(Scaled { full, half })
    }).collect()
}

// A small template matches somewhere by luck: the best of N positions on n independent pixels reaches about
// sqrt(2 ln N / n). Subtract that chance level so tiny thumbnails of the reference don't score high.
// (~16 neighbouring pixels count as one, as images are smooth.)
pub fn chance_adjusted(score: f64, t: &Tmpl, fw: usize, fh: usize) -> f64 {
    let positions = ((fw - t.w + 1) * (fh - t.h + 1)).max(2) as f64;
    let null = (2.0 * positions.ln() / (t.w * t.h / 16).max(1) as f64).sqrt();
    if null >= 1.0 { 0.0 } else { ((score - null) / (1.0 - null)).max(0.0) }
}

// Cheap half-size search first; only a promising spot is re-checked at full size, in a small window.
pub fn score_frame(rgb: &RgbImage, tmpls: &[Scaled]) -> (f64, Option<[usize; 4]>) {
    let g = &imageops::grayscale(rgb);
    let full = Frame::new(g);
    let half = Frame::new(&imageops::resize(g, (g.width() / 2).max(1), (g.height() / 2).max(1), FilterType::Triangle));
    let mut best = (-1.0, None);
    for t in tmpls {
        let cand = match &t.half {
            Some(h) => {
                let (hs, hx, hy) = half.best_pos(h);
                if hs < 0.3 { (hs, None) } else {
                    let (fs, fx, fy) = full.near(&t.full, hx * 2, hy * 2, 4);
                    if fs >= hs { (fs, Some([fx, fy, t.full.w, t.full.h])) } else { (hs, Some([hx * 2, hy * 2, t.full.w, t.full.h])) }
                }
            }
            None => { let (sc, x, y) = full.best_pos(&t.full); (sc, Some([x, y, t.full.w, t.full.h])) }
        };
        let cand = (chance_adjusted(cand.0, &t.full, full.w, full.h), cand.1);
        if cand.0 > best.0 { best = cand; }
    }
    best
}

pub struct Best { score: f64, ref_idx: usize, at: f64, frame: Option<RgbImage>, rect: Option<[usize; 4]> }

// interval: seconds between checked frames. stop_at: end the video's scan at the first frame scoring >= this percent.
// After the coarse pass, the best spot is zoomed in on at finer steps, so a match is not lost to the sampling gap.
pub fn scan_video(path: &Path, refs: &[Ref], interval: f64, stop_at: Option<f32>) -> Row {
    let mut row = Row::new(path, Loc::Source);
    let dur = duration(path);
    let mut best = Best { score: -1.0, ref_idx: 0, at: 0.0, frame: None, rect: None };
    let mut any_frame = false;
    let mut hit = false;
    'refs: for (ri, r) in refs.iter().enumerate() {
        let (a, b) = dur.map_or((0.0, 1.0), |d| (d * r.lo, d * r.hi));
        let mut starts: Vec<f64> = std::iter::successors(Some(a), |s| Some(s + CHUNK_S)).take_while(|s| *s < b).collect();
        if r.rev { starts.reverse() }
        let mut tmpls: Option<Vec<Scaled>> = None;
        for s in starts {
            let mut imgs = chunk_frames(path, s, (b - s).min(CHUNK_S), if dur.is_some() { interval } else { 1.0 });
            let n = imgs.len();
            if r.rev { imgs.reverse() }
            for (i, g) in imgs.into_iter().enumerate() {
                any_frame = true;
                let t = tmpls.get_or_insert_with(|| scaled_templates(r, g.width() as f32, g.height() as f32));
                let (sc, rect) = score_frame(&g, t);
                if sc > best.score {
                    let k = if r.rev { n - 1 - i } else { i };
                    best = Best { score: sc, ref_idx: ri, at: s + k as f64 * interval, frame: Some(g), rect };
                }
                if stop_at.is_some_and(|x| best.score * 100.0 >= x as f64) { hit = true; break 'refs; }
            }
        }
    }
    if any_frame && !hit && dur.is_some() && best.score >= 0.3 {
        let r = &refs[best.ref_idx];
        let mut span = interval;
        for _ in 0..2 {
            let step = (span / 10.0).max(0.04);
            let start = (best.at - span).max(0.0);
            let mut tmpls: Option<Vec<Scaled>> = None;
            for (i, g) in chunk_frames(path, start, 2.0 * span + step, step).into_iter().enumerate() {
                let t = tmpls.get_or_insert_with(|| scaled_templates(r, g.width() as f32, g.height() as f32));
                let (sc, rect) = score_frame(&g, t);
                if sc > best.score { best = Best { score: sc, ref_idx: best.ref_idx, at: start + i as f64 * step, frame: Some(g), rect }; }
            }
            span = step * 1.5;
        }
    }
    if !any_frame {
        // faulty only if the video yields no frame at all; a range that just misses the end is not a fault
        row.faulty = chunk_frames(path, 0.0, 1.0, 1.0).is_empty();
        if row.faulty { row.note = why_faulty(path); }
    }
    row.score = (best.score.max(0.0) * 100.0) as f32;
    if best.score >= 0.0 { row.best_ref = refs[best.ref_idx].name.clone(); row.at = best.at; row.rect = best.rect; row.frame = best.frame.map(Arc::new); }
    row
}

pub fn ref_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = fs::read_dir(dir) else { return vec![] };
    let mut v: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| has_ext(p, IMG_EXT)).collect();
    v.sort();
    v
}

// ranges.txt lines: `image1.png, 0%-50%` (a leading folder like ./references/ is ignored)
pub fn read_ranges(dir: &Path) -> std::collections::HashMap<String, String> {
    let txt = fs::read_to_string(dir.join("ranges.txt")).unwrap_or_default();
    txt.lines().filter_map(|l| {
        let (f, r) = l.split_once(',')?;
        Some((Path::new(f.trim()).file_name()?.to_string_lossy().into_owned(), r.trim().to_string()))
    }).collect()
}

pub fn has_ext(p: &Path, exts: &[&str]) -> bool {
    p.extension().is_some_and(|e| exts.contains(&e.to_string_lossy().to_lowercase().as_str()))
}

pub fn move_to(src: &Path, dir: &Path) -> std::io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let (stem, ext) = (src.file_stem().unwrap_or_default().to_string_lossy(), src.extension().map(|e| e.to_string_lossy()));
    let mut dst = dir.join(src.file_name().unwrap_or_default());
    let mut i = 1;
    while dst.exists() {
        dst = dir.join(match &ext { Some(e) => format!("{stem}_{i}.{e}"), None => format!("{stem}_{i}") });
        i += 1;
    }
    // rename fails across drives; fall back to copy + delete
    fs::rename(src, &dst).or_else(|_| fs::copy(src, &dst).and_then(|_| fs::remove_file(src)))?;
    Ok(dst)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noise(w: u32, h: u32, seed: u32) -> GrayImage {
        let mut s = seed;
        GrayImage::from_fn(w, h, |x, y| {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            image::Luma([((s >> 24) as u8 / 2).saturating_add(((x + y) % 64) as u8)])
        })
    }

    #[test]
    fn chance_level_discounts_small_templates() {
        let small = Tmpl { w: 20, h: 12, d: vec![], norm: 1.0 };
        let full = Tmpl { w: 320, h: 180, d: vec![], norm: 1.0 };
        assert!(chance_adjusted(0.9, &small, 320, 180) < 0.2);
        assert!(chance_adjusted(0.9, &full, 320, 180) > 0.89);
    }

    #[test]
    fn move_to_never_overwrites() {
        let base = std::env::temp_dir().join(format!("ff_test_{}", std::process::id()));
        let (src, dst) = (base.join("src"), base.join("dst"));
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&dst).unwrap();
        fs::write(src.join("a.mp4"), b"new").unwrap();
        fs::write(dst.join("a.mp4"), b"old").unwrap();
        let moved = move_to(&src.join("a.mp4"), &dst).unwrap();
        assert_eq!(moved, dst.join("a_1.mp4"));
        assert_eq!(fs::read(dst.join("a.mp4")).unwrap(), b"old");
        assert!(!src.join("a.mp4").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn ranges() {
        assert_eq!(parse_range("0%-50%"), Some((0.0, 0.5, false)));
        assert_eq!(parse_range(" 50% - 0% "), Some((0.0, 0.5, true)));
        assert_eq!(parse_range("20-80"), Some((0.2, 0.8, false)));
        assert!(parse_range("50%-50%").is_none() && parse_range("abc").is_none() && parse_range("0%-120%").is_none());
    }

    #[test]
    fn finds_shifted_template_despite_brightness_change() {
        let frame = noise(256, 144, 7);
        let crop = imageops::crop_imm(&frame, 100, 60, 40, 30).to_image();
        // brighter + lower contrast, like a lightly recoloured copy
        let crop = GrayImage::from_fn(40, 30, |x, y| image::Luma([(crop.get_pixel(x, y)[0] as f32 * 0.8 + 25.0) as u8]));
        let f = Frame::new(&frame);
        let hit = f.best(&make_tmpl(&crop).unwrap());
        let miss = f.best(&make_tmpl(&noise(40, 30, 99)).unwrap());
        assert!(hit > 0.9, "hit {hit}");
        assert!(miss < 0.5, "miss {miss}");
    }

    #[test]
    #[ignore] // needs FF_DIR with refs/ and some videos; run: FF_DIR=... cargo test --release e2e -- --ignored --nocapture
    fn e2e() {
        let dir = PathBuf::from(std::env::var("FF_DIR").unwrap());
        let img = image::open(ref_files(&dir.join("refs"))[0].clone()).unwrap().to_luma8();
        for (range, name) in [("0%-100%", "full"), ("0%-50%", "first half"), ("50%-100%", "second half"), ("100%-0%", "reversed")] {
            let (lo, hi, rev) = parse_range(range).unwrap();
            let refs = vec![Ref { name: "logo".into(), img: img.clone(), rgb: None, lo, hi, rev }];
            for v in ["match.mp4", "nomatch.mp4", "broken.mp4"] {
                let t = std::time::Instant::now();
                let r = scan_video(&dir.join(v), &refs, 1.0, None);
                println!("{name:12} {v:12} score {:5.1}% faulty {} ({:?})", r.score, r.faulty, t.elapsed());
            }
        }
    }

    #[test]
    #[ignore] // FF_LONG=dir with long.mp4 + refs/snap.png (a frame taken from that video)
    fn long_video() {
        let dir = PathBuf::from(std::env::var("FF_LONG").unwrap());
        let img = image::open(ref_files(&dir.join("refs"))[0].clone()).unwrap().to_luma8();
        for (range, interval) in [("0%-100%", 1.0), ("50%-100%", 1.0), ("100%-50%", 1.0), ("0%-50%", 1.0), ("0%-100%", 5.0)] {
            let (lo, hi, rev) = parse_range(range).unwrap();
            let refs = vec![Ref { name: "snap".into(), img: img.clone(), rgb: None, lo, hi, rev }];
            let t = std::time::Instant::now();
            let r = scan_video(&dir.join("long.mp4"), &refs, interval, None);
            println!("{range:9} every {interval}s -> {:5.1}% at {:.2}s ({:?})", r.score, r.at, t.elapsed());
        }
    }
}

/// Reference images in `dir`, with their ranges.txt ranges (default the whole video).
pub fn load_refs(dir: &Path) -> Vec<Ref> {
    let ranges = read_ranges(dir);
    ref_files(dir).into_iter().filter_map(|p| {
        let name = p.file_name()?.to_string_lossy().into_owned();
        let img = image::open(&p).ok()?;
        let (lo, hi, rev) = ranges.get(&name).and_then(|r| parse_range(r)).unwrap_or((0.0, 1.0, false));
        Some(Ref { name, img: img.to_luma8(), rgb: None, lo, hi, rev })
    }).collect()
}

/// Frames per second of the first video stream.
pub fn fps(video: &Path) -> Option<f64> {
    let o = cmd("ffprobe").args(["-v", "error", "-select_streams", "v:0", "-show_entries", "stream=avg_frame_rate", "-of", "csv=p=0"]).arg(video).output().ok()?;
    let s = String::from_utf8_lossy(&o.stdout);
    let (n, d) = s.trim().split_once('/')?;
    let f = n.parse::<f64>().ok()? / d.parse::<f64>().ok()?;
    (f.is_finite() && f > 0.0).then_some(f)
}
