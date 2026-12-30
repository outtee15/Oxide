//! One folder per removal: `manifest.json`, `registry.reg`, exported tasks and
//! the moved files. Restoring never overwrites something that exists now.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use windows::core::w;
use windows::Win32::Foundation::{LPARAM, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::*;
use winreg::enums::*;
use winreg::RegValue;

use crate::model::Kind;
use crate::reg;
use crate::store::{data_dir, save_json};
use crate::util::*;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    pub kind: Kind,
    pub path: String,
    pub value: Option<String>,
    /// Location inside the backup folder, for files and tasks.
    pub stored: Option<String>,
    pub done: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Manifest {
    pub id: String,
    pub app: String,
    pub created: u64,
    pub restored: bool,
    pub entries: Vec<Entry>,
    #[serde(default)]
    pub size: u64,
}

pub fn root() -> PathBuf {
    data_dir().join("Backups")
}

/// Backup ids come back from the UI, so they are checked before use in a path.
pub fn dir_of(id: &str) -> Result<PathBuf> {
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        bail!("bad backup id");
    }
    Ok(root().join(id))
}

pub fn create(app: &str) -> Result<Manifest> {
    let slug: String = app
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(24)
        .collect();
    let mut id = format!("{}-{}", now_secs(), slug);
    let mut n = 1;
    while root().join(&id).exists() {
        n += 1;
        id = format!("{}-{}-{n}", now_secs(), slug);
    }
    std::fs::create_dir_all(root().join(&id).join("files"))?;
    std::fs::create_dir_all(root().join(&id).join("tasks"))?;
    let m = Manifest {
        id,
        app: app.into(),
        created: now_secs(),
        restored: false,
        entries: vec![],
        size: 0,
    };
    save(&m)?;
    Ok(m)
}

pub fn save(m: &Manifest) -> Result<()> {
    save_json(&dir_of(&m.id)?.join("manifest.json"), m)
}

pub fn list() -> Vec<Manifest> {
    let mut v: Vec<Manifest> = std::fs::read_dir(root())
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| serde_json::from_slice(&std::fs::read(e.path().join("manifest.json")).ok()?).ok())
                .collect()
        })
        .unwrap_or_default();
    for m in &mut v {
        if let Ok(d) = dir_of(&m.id) {
            m.size = measure(&d).0;
        }
    }
    v.sort_by_key(|m| std::cmp::Reverse(m.created));
    v
}

pub fn delete(id: &str) -> Result<()> {
    let d = dir_of(id)?;
    if !d.join("manifest.json").is_file() {
        bail!("no such backup");
    }
    std::fs::remove_dir_all(d)?;
    Ok(())
}

/// Move `src` to `dst`, merging into folders that exist. Files that exist at
/// the destination are left alone. Returns the paths that could not be moved.
pub fn move_tree(src: &Path, dst: &Path) -> Vec<PathBuf> {
    if !dst.exists() {
        if let Some(p) = dst.parent() {
            let _ = std::fs::create_dir_all(p);
        }
        if std::fs::rename(src, dst).is_ok() {
            return vec![];
        }
    }
    if !src.is_dir() || is_reparse(src) || (dst.exists() && !dst.is_dir()) {
        return vec![src.to_path_buf()];
    }
    // Something inside is in use: move what we can, one level at a time.
    if std::fs::create_dir_all(dst).is_err() {
        return vec![src.to_path_buf()];
    }
    let mut left = Vec::new();
    match std::fs::read_dir(src) {
        Ok(rd) => {
            for e in rd.flatten() {
                left.extend(move_tree(&e.path(), &dst.join(e.file_name())));
            }
        }
        Err(_) => return vec![src.to_path_buf()],
    }
    if left.is_empty() && std::fs::remove_dir(src).is_err() {
        left.push(src.to_path_buf());
    }
    left
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreReport {
    pub restored: u32,
    pub problems: Vec<String>,
    pub needs_restart: bool,
}

pub fn restore(id: &str) -> Result<RestoreReport> {
    let dir = dir_of(id)?;
    let mut m: Manifest = serde_json::from_slice(&std::fs::read(dir.join("manifest.json"))?)?;
    let mut rep = RestoreReport {
        restored: 0,
        problems: vec![],
        needs_restart: false,
    };

    // Files first: services and shortcuts are useless without them.
    for e in m.entries.iter().filter(|e| e.done) {
        let Some(st) = &e.stored else { continue };
        let stored = dir.join(st);
        if e.kind.is_file() {
            if !stored.exists() {
                continue;
            }
            let left = move_tree(&stored, Path::new(&e.path));
            if left.is_empty() {
                rep.restored += 1;
            } else {
                rep.problems.push(format!("{}: {} item(s) already exist there or are in use, and were kept in the backup", e.path, left.len()));
            }
        }
    }
    let regs = m
        .entries
        .iter()
        .filter(|e| e.done && matches!(e.kind, Kind::RegKey | Kind::RegValue | Kind::Service))
        .count() as u32;
    if regs > 0 {
        match reg::import_reg_file(&dir.join("registry.reg")) {
            Ok(()) => {
                rep.restored += regs;
                rep.needs_restart = m.entries.iter().any(|e| e.done && e.kind == Kind::Service);
            }
            Err(e) => rep.problems.push(format!("Registry: {e}")),
        }
    }
    for e in m.entries.iter().filter(|e| e.done) {
        match e.kind {
            Kind::Task => {
                let xml = dir.join(e.stored.as_deref().unwrap_or(""));
                let r = run_hidden(
                    &system32("schtasks.exe"),
                    &["/create", "/tn", &e.path, "/xml", &xml.to_string_lossy(), "/f"],
                );
                match r {
                    Ok((true, _)) => rep.restored += 1,
                    Ok((_, o)) => rep.problems.push(format!("Task {}: {o}", e.path)),
                    Err(x) => rep.problems.push(format!("Task {}: {x}", e.path)),
                }
            }
            Kind::PathEntry => match add_path_entry(&e.path, e.value.as_deref().unwrap_or("")) {
                Ok(()) => rep.restored += 1,
                Err(x) => rep.problems.push(format!("PATH: {x}")),
            },
            _ => {}
        }
    }
    m.restored = rep.problems.is_empty();
    save(&m)?;
    Ok(rep)
}

fn add_path_entry(key: &str, entry: &str) -> Result<()> {
    crate::guard::check_path_entry(key, entry).map_err(|e| anyhow!(e))?;
    let (_, root, sub) = reg::split(key).ok_or_else(|| anyhow!("bad key"))?;
    let k = root.open_subkey_with_flags(sub, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY)?;
    let old = k.get_raw_value("Path")?;
    let cur = reg::text(&old).ok_or_else(|| anyhow!("PATH is not a string"))?;
    if !cur.split(';').any(|s| s == entry) {
        let new = if cur.is_empty() || cur.ends_with(';') { format!("{cur}{entry}") } else { format!("{cur};{entry}") };
        let bytes: Vec<u8> = new.encode_utf16().chain(Some(0)).flat_map(u16::to_le_bytes).collect();
        k.set_raw_value("Path", &RegValue { bytes: bytes.into(), vtype: old.vtype.clone() })?;
        broadcast_environment();
    }
    Ok(())
}

pub fn broadcast_environment() {
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            WPARAM(0),
            LPARAM(w!("Environment").as_ptr() as isize),
            SMTO_ABORTIFHUNG,
            2000,
            None,
        );
    }
}
