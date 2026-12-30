//! App icons as PNG data URLs.

use std::path::Path;

use base64::Engine;
use windows::core::PCWSTR;
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::UI::Shell::SHDefExtractIconW;
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO};

use crate::model::{App, AppKind};
use crate::util::*;

pub fn for_app(app: &App) -> Option<String> {
    if app.kind == AppKind::Store {
        let bytes = std::fs::read(&app.icon).ok()?;
        return bytes.starts_with(b"\x89PNG").then(|| data_url(&bytes));
    }
    let mut tries: Vec<(String, i32)> = Vec::new();
    if !app.icon.is_empty() {
        tries.push(split_index(&app.icon));
    }
    if !app.uninstall_string.is_empty() && app.product_code.is_empty() {
        tries.push((exe_from_command(&app.uninstall_string), 0));
    }
    // Installer packages keep their own icon in Windows Installer's cache.
    if let Some(packed) = crate::scan::pack_guid(&app.product_code) {
        for base in ["HKLM\\SOFTWARE\\Classes\\Installer", "HKCU\\SOFTWARE\\Microsoft\\Installer"] {
            if let Some(k) = crate::reg::open(&format!("{base}\\Products\\{packed}")) {
                tries.push(split_index(&crate::reg::get(&k, "ProductIcon")));
            }
        }
    }
    // Last resort: the program itself, somewhere shallow in its folder.
    for d in crate::fingerprint::claimed_dirs(app) {
        if let Some(p) = main_exe(Path::new(&d), &app.name, 0) {
            tries.push((p, 0));
        }
    }
    tries
        .into_iter()
        .filter(|(p, _)| Path::new(p).is_file())
        .find_map(|(p, i)| extract(&p, i))
}

fn main_exe(dir: &Path, name: &str, depth: u32) -> Option<String> {
    let want = crate::fingerprint::squash(&crate::fingerprint::clean_name(name));
    let mut dirs = Vec::new();
    for e in std::fs::read_dir(dir).ok()?.flatten() {
        let p = e.path();
        if p.is_dir() {
            dirs.push(p);
        } else if p.extension().is_some_and(|x| x.eq_ignore_ascii_case("exe")) {
            let stem = crate::fingerprint::squash(&p.file_stem()?.to_string_lossy());
            if stem.len() >= 3 && want.contains(&stem) {
                return Some(p.to_string_lossy().into_owned());
            }
        }
    }
    if depth > 0 {
        return None;
    }
    dirs.iter().rev().take(12).find_map(|d| main_exe(d, name, depth + 1))
}

fn split_index(raw: &str) -> (String, i32) {
    let raw = raw.trim();
    if let Some((p, i)) = raw.rsplit_once(',') {
        if let Ok(i) = i.trim().parse::<i32>() {
            return (clean_path(p), i);
        }
    }
    (clean_path(raw), 0)
}

pub fn extract(path: &str, index: i32) -> Option<String> {
    let w = wide(path);
    unsafe {
        let mut icon = HICON::default();
        // S_FALSE means "no icon" and leaves the handle empty.
        SHDefExtractIconW(PCWSTR(w.as_ptr()), index, 0, Some(&mut icon), None, 48).ok().ok()?;
        if icon.is_invalid() {
            return None;
        }
        let png = to_png(icon);
        let _ = DestroyIcon(icon);
        png.map(|b| data_url(&b))
    }
}

fn data_url(png: &[u8]) -> String {
    format!("data:image/png;base64,{}", base64::engine::general_purpose::STANDARD.encode(png))
}

unsafe fn to_png(icon: HICON) -> Option<Vec<u8>> {
    let mut info = ICONINFO::default();
    GetIconInfo(icon, &mut info).ok()?;
    let out = (|| {
        if info.hbmColor.is_invalid() {
            return None;
        }
        let mut bm = BITMAP::default();
        GetObjectW(info.hbmColor.into(), std::mem::size_of::<BITMAP>() as i32, Some(&mut bm as *mut _ as *mut _));
        let (w, h) = (bm.bmWidth, bm.bmHeight);
        if w <= 0 || h <= 0 || w > 512 || h > 512 {
            return None;
        }
        let dc = GetDC(None);
        let read = |bmp: HBITMAP| {
            let mut bi = BITMAPINFO::default();
            bi.bmiHeader = BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w,
                biHeight: -h,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            };
            let mut px = vec![0u8; (w * h * 4) as usize];
            GetDIBits(dc, bmp, 0, h as u32, Some(px.as_mut_ptr() as *mut _), &mut bi, DIB_RGB_COLORS);
            px
        };
        let mut px = read(info.hbmColor);
        // Old icons carry no alpha; take it from the mask instead.
        if px.chunks_exact(4).all(|p| p[3] == 0) {
            let mask = read(info.hbmMask);
            for (p, m) in px.chunks_exact_mut(4).zip(mask.chunks_exact(4)) {
                p[3] = if m[0] == 0 { 255 } else { 0 };
            }
        }
        ReleaseDC(None, dc);
        for p in px.chunks_exact_mut(4) {
            p.swap(0, 2);
        }
        let mut out = Vec::new();
        let mut enc = png::Encoder::new(&mut out, w as u32, h as u32);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        enc.write_header().ok()?.write_image_data(&px).ok()?;
        Some(out)
    })();
    let _ = DeleteObject(info.hbmColor.into());
    let _ = DeleteObject(info.hbmMask.into());
    out
}
