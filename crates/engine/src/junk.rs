//! Junk files: a fixed list of places Windows and programs treat as
//! disposable. Only files untouched for a day are counted or removed.

use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{bail, Result};
use serde::Serialize;
use windows::core::PCWSTR;
use windows::Win32::UI::Shell::*;

use crate::util::*;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JunkGroup {
    pub id: &'static str,
    pub name: &'static str,
    pub detail: &'static str,
    pub size: u64,
    pub files: u64,
}

const DAY: Duration = Duration::from_secs(86_400);

fn places(id: &str) -> Vec<PathBuf> {
    let f = folders();
    let v: Vec<String> = match id {
        "user-temp" => vec![format!("{}\\Temp", f.local)],
        "windows-temp" => vec![format!("{}\\Temp", f.windows)],
        "crash" => vec![
            format!("{}\\CrashDumps", f.local),
            format!("{}\\Microsoft\\Windows\\WER\\ReportArchive", f.local),
            format!("{}\\Microsoft\\Windows\\WER\\ReportQueue", f.local),
            format!("{}\\Microsoft\\Windows\\WER\\ReportArchive", f.program_data),
            format!("{}\\Microsoft\\Windows\\WER\\ReportQueue", f.program_data),
        ],
        "shader" => vec![format!("{}\\D3DSCache", f.local)],
        _ => vec![],
    };
    v.into_iter().map(PathBuf::from).filter(|p| p.is_dir() && !is_reparse(p)).collect()
}

pub fn scan() -> Vec<JunkGroup> {
    let mut v = Vec::new();
    for (id, name, detail) in [
        ("user-temp", "Your temporary files", "AppData\\Local\\Temp"),
        ("windows-temp", "Windows temporary files", "Windows\\Temp"),
        ("crash", "Crash reports", "Dumps and error reports programs left after failing"),
        ("shader", "DirectX shader cache", "Rebuilt automatically the next time a game or app needs it"),
    ] {
        let (mut size, mut files) = (0, 0);
        for p in places(id) {
            walk(&p, &mut |_, len| {
                size += len;
                files += 1;
            });
        }
        v.push(JunkGroup { id, name, detail, size, files });
    }
    let mut q = SHQUERYRBINFO {
        cbSize: std::mem::size_of::<SHQUERYRBINFO>() as u32,
        ..Default::default()
    };
    if unsafe { SHQueryRecycleBinW(PCWSTR::null(), &mut q) }.is_ok() {
        v.push(JunkGroup {
            id: "recycle",
            name: "Recycle Bin",
            detail: "Everything you have deleted, on all drives",
            size: q.i64Size as u64,
            files: q.i64NumItems as u64,
        });
    }
    v
}

fn walk(dir: &Path, f: &mut dyn FnMut(&Path, u64)) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let Ok(m) = e.metadata() else { continue };
        if m.file_attributes() & 0x400 != 0 {
            continue;
        }
        let p = e.path();
        if m.is_dir() {
            walk(&p, f);
        } else {
            let newest = [m.modified(), m.created()].into_iter().flatten().max();
            let old = newest.is_some_and(|t| SystemTime::now().duration_since(t).is_ok_and(|d| d > DAY));
            if old {
                f(&p, m.len());
            }
        }
    }
}

fn prune_empty(dir: &Path, top: bool) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() && !is_reparse(&p) {
            prune_empty(&p, false);
        }
    }
    let old = std::fs::metadata(dir)
        .and_then(|m| m.created())
        .is_ok_and(|t| SystemTime::now().duration_since(t).is_ok_and(|d| d > DAY));
    if !top && old {
        // Fails on anything that still has contents, which is the point.
        let _ = std::fs::remove_dir(dir);
    }
}

/// Returns (bytes freed, files skipped because they are in use).
pub fn clean(ids: &[String]) -> Result<(u64, u64)> {
    let (mut freed, mut skipped) = (0, 0);
    for id in ids {
        if id == "recycle" {
            let before = scan().into_iter().find(|g| g.id == "recycle").map_or(0, |g| g.size);
            let r = unsafe {
                SHEmptyRecycleBinW(None, PCWSTR::null(), SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND)
            };
            if r.is_ok() {
                freed += before;
            }
            continue;
        }
        let dirs = places(id);
        if dirs.is_empty() && !["user-temp", "windows-temp", "crash", "shader"].contains(&id.as_str()) {
            bail!("unknown junk group");
        }
        for d in dirs {
            walk(&d, &mut |p, len| {
                if std::fs::remove_file(p).is_ok() {
                    freed += len;
                } else {
                    skipped += 1;
                }
            });
            prune_empty(&d, true);
        }
    }
    Ok((freed, skipped))
}
