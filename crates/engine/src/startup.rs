//! Programs that start with Windows. Turning one off uses the same
//! StartupApproved switch as Task Manager, so nothing is lost.

use std::path::Path;

use anyhow::{anyhow, bail, Result};
use serde::Serialize;
use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
use winreg::enums::*;
use winreg::RegValue;

use crate::model::*;
use crate::reg;
use crate::util::*;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupItem {
    pub id: String,
    pub name: String,
    pub command: String,
    pub exe: String,
    pub exists: bool,
    pub enabled: bool,
    pub scope: &'static str,
    pub source: &'static str,
    #[serde(skip)]
    location: String,
    #[serde(skip)]
    approved: String,
}

const CV: &str = "Microsoft\\Windows\\CurrentVersion";

pub fn list() -> Vec<StartupItem> {
    let mut v = Vec::new();
    for (hive, scope) in [("HKCU", "Just you"), ("HKLM", "All users")] {
        for (wow, leaf) in [("", "Run"), ("WOW6432Node\\", "Run32")] {
            let key = format!("{hive}\\SOFTWARE\\{wow}{CV}\\Run");
            let approved = format!("{hive}\\SOFTWARE\\{CV}\\Explorer\\StartupApproved\\{leaf}");
            for (name, command) in reg::strings(&key) {
                if name.is_empty() || command.is_empty() {
                    continue;
                }
                let exe = exe_from_command(&command);
                v.push(StartupItem {
                    id: format!("{key}|{name}"),
                    exists: !exe.contains('\\') || Path::new(&exe).is_file(),
                    enabled: enabled(&approved, &name),
                    name,
                    command,
                    exe,
                    scope,
                    source: "Registry",
                    location: key.clone(),
                    approved: approved.clone(),
                });
            }
        }
    }
    let f = folders();
    let com = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }.is_ok();
    for (dir, hive, scope) in [(&f.startup, "HKCU", "Just you"), (&f.common_startup, "HKLM", "All users")] {
        let approved = format!("{hive}\\SOFTWARE\\{CV}\\Explorer\\StartupApproved\\StartupFolder");
        let Ok(rd) = std::fs::read_dir(dir) else { continue };
        for e in rd.flatten() {
            let file = e.file_name().to_string_lossy().into_owned();
            if file.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let path = e.path();
            let (exe, args) = crate::scan::link_target(&path)
                .unwrap_or_else(|| (path.to_string_lossy().into_owned(), String::new()));
            v.push(StartupItem {
                id: format!("{}|{file}", path.display()),
                name: path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(),
                command: format!("{exe} {args}").trim().to_string(),
                exists: Path::new(&exe).exists(),
                enabled: enabled(&approved, &file),
                exe,
                scope,
                source: "Startup folder",
                location: path.to_string_lossy().into_owned(),
                approved: approved.clone(),
            });
        }
    }
    if com {
        unsafe { CoUninitialize() };
    }
    v.sort_by_key(|i| i.name.to_lowercase());
    v
}

fn enabled(approved: &str, name: &str) -> bool {
    reg::open(approved)
        .and_then(|k| k.get_raw_value(name).ok())
        .and_then(|v| v.bytes.first().copied())
        .is_none_or(|b| b & 1 == 0)
}

fn find(id: &str) -> Result<StartupItem> {
    list().into_iter().find(|i| i.id == id).ok_or_else(|| anyhow!("that startup entry no longer exists"))
}

pub fn set_enabled(id: &str, on: bool) -> Result<()> {
    let it = find(id)?;
    let (_, root, sub) = reg::split(&it.approved).ok_or_else(|| anyhow!("bad key"))?;
    let (k, _) = root.create_subkey_with_flags(sub, KEY_SET_VALUE | KEY_WOW64_64KEY)?;
    let mut b = vec![0u8; 12];
    b[0] = if on { 2 } else { 3 };
    if !on {
        let ft = (now_secs() + 11_644_473_600) * 10_000_000;
        b[4..].copy_from_slice(&ft.to_le_bytes());
    }
    let name = it.id.rsplit_once('|').map_or("", |(_, n)| n);
    k.set_raw_value(name, &RegValue { bytes: b.into(), vtype: REG_BINARY })?;
    Ok(())
}

/// Remove the entry for good. Goes through the normal backup path.
pub fn remove(id: &str) -> Result<()> {
    let it = find(id)?;
    let in_registry = it.source == "Registry";
    let l = Leftover {
        id: 0,
        kind: if in_registry { Kind::RegValue } else { Kind::Shortcut },
        path: it.location.clone(),
        value: in_registry.then(|| it.id.rsplit_once('|').map_or(String::new(), |(_, n)| n.to_string())),
        reason: String::new(),
        confidence: Confidence::Certain,
        selected: true,
        size: 0,
        files: 0,
        app: it.name.clone(),
    };
    let s = crate::remove::run(&format!("{} startup entry", it.name), &[l], DeleteMethod::Vault, &[], &|_, _, _| {})?;
    if s.removed != 1 {
        bail!("{}", s.results.first().map(|r| r.message.clone()).unwrap_or_default());
    }
    Ok(())
}
