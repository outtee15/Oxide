//! Installed desktop programs, read from the three Uninstall registry roots.

use std::path::Path;

use crate::model::{App, AppKind};
use crate::reg;
use crate::util::*;

pub const UNINSTALL_ROOTS: [(&str, &str, &str); 4] = [
    (
        "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        "machine",
        "64-bit",
    ),
    (
        "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        "machine",
        "32-bit",
    ),
    (
        "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        "user",
        "",
    ),
    (
        "HKCU\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        "user",
        "32-bit",
    ),
];

pub fn list() -> Vec<App> {
    let mut out: Vec<App> = Vec::new();
    for (root, scope, arch) in UNINSTALL_ROOTS {
        for sub in reg::subkeys(root) {
            let id = format!("{root}\\{sub}");
            if let Some(app) = read(&id, scope, arch) {
                out.push(app);
            }
        }
    }
    out.sort_by_key(|a| a.name.to_lowercase());
    out
}

pub fn find(id: &str) -> Option<App> {
    let (_, scope, arch) = UNINSTALL_ROOTS
        .iter()
        .find(|(r, _, _)| id.len() > r.len() && id[..r.len()].eq_ignore_ascii_case(r))?;
    read(id, scope, arch)
}

fn read(id: &str, scope: &str, arch: &str) -> Option<App> {
    let k = reg::open(id)?;
    let name = reg::get(&k, "DisplayName");
    if name.is_empty() {
        return None;
    }
    let sub = file_name(id).to_string();
    let uninstall = reg::get(&k, "UninstallString");
    let release = reg::get(&k, "ReleaseType").to_lowercase();
    let is_msi = reg::get_u32(&k, "WindowsInstaller") == 1;
    let guid = is_guid(&sub);

    let mut app = App::blank(AppKind::Desktop, id.to_string(), name);
    app.registry_key = id.to_string();
    app.scope = scope.into();
    app.publisher = reg::get(&k, "Publisher");
    app.version = reg::get(&k, "DisplayVersion");
    app.install_location = clean_path(&reg::get(&k, "InstallLocation"));
    app.quiet_uninstall_string = reg::get(&k, "QuietUninstallString");
    app.icon = reg::get(&k, "DisplayIcon");
    app.website = [reg::get(&k, "URLInfoAbout"), reg::get(&k, "HelpLink")]
        .into_iter()
        .find(|s| s.starts_with("http"))
        .unwrap_or_default();
    app.comment = reg::get(&k, "Comments");
    app.size = u64::from(reg::get_u32(&k, "EstimatedSize")) * 1024;
    app.hidden = reg::get_u32(&k, "SystemComponent") == 1
        || !reg::get(&k, "ParentKeyName").is_empty()
        || release.contains("update")
        || release == "hotfix"
        || (uninstall.is_empty() && !is_msi);
    if guid && (is_msi || uninstall.to_lowercase().contains("msiexec")) {
        app.product_code = sub.to_uppercase();
    }
    app.arch = if arch.is_empty() {
        // Per-user keys are shared by both architectures.
        if app.install_location.to_lowercase().contains("(x86)") { "32-bit" } else { "" }.into()
    } else {
        arch.into()
    };
    app.installer = installer_kind(&sub, &uninstall, &app.product_code).into();
    app.uninstall_string = uninstall;
    app.install_date = install_date(&k);
    Some(app)
}

fn install_date(k: &winreg::RegKey) -> String {
    let raw = reg::get(k, "InstallDate");
    let digits: String = raw.chars().filter(char::is_ascii_digit).collect();
    if digits.len() == 8 && raw.len() == 8 {
        let (y, m, d) = (&digits[..4], &digits[4..6], &digits[6..]);
        if ("1990".."2100").contains(&y) && ("01"..="12").contains(&m) && ("01"..="31").contains(&d)
        {
            return format!("{y}-{m}-{d}");
        }
    }
    // Otherwise the last time the installer touched its own entry.
    k.query_info()
        .map(|i| {
            let ft = (u64::from(i.last_write_time.dwHighDateTime) << 32)
                | u64::from(i.last_write_time.dwLowDateTime);
            date_from_unix((ft / 10_000_000) as i64 - 11_644_473_600)
        })
        .unwrap_or_default()
}

pub fn is_guid(s: &str) -> bool {
    s.len() == 38
        && s.starts_with('{')
        && s.ends_with('}')
        && s[1..37]
            .chars()
            .enumerate()
            .all(|(i, c)| match i {
                8 | 13 | 18 | 23 => c == '-',
                _ => c.is_ascii_hexdigit(),
            })
}

fn installer_kind(sub: &str, uninstall: &str, product_code: &str) -> &'static str {
    let u = uninstall.to_lowercase();
    let exe = exe_from_command(uninstall);
    let exe_name = file_name(&exe).to_lowercase();
    if u.contains("steam://") {
        "Steam"
    } else if u.contains("com.epicgames.launcher://") {
        "Epic Games"
    } else if !product_code.is_empty() {
        "MSI"
    } else if sub.ends_with("_is1") || (exe_name.starts_with("unins0") && exe_name.ends_with(".exe"))
    {
        "Inno Setup"
    } else if u.contains("\\package cache\\") {
        "WiX bundle"
    } else if exe_name == "update.exe" && u.contains("--uninstall") {
        "Squirrel"
    } else if u.contains("installshield installation information") || u.contains("-runfromtemp") {
        "InstallShield"
    } else if exe_name.contains("uninst") && is_nsis(&exe) {
        "NSIS"
    } else if exe.is_empty() {
        ""
    } else {
        "Custom"
    }
}

fn is_nsis(exe: &str) -> bool {
    use std::io::Read;
    let Ok(f) = std::fs::File::open(exe) else {
        return false;
    };
    let mut buf = Vec::new();
    if f.take(1 << 20).read_to_end(&mut buf).is_err() {
        return false;
    }
    [&b"NullsoftInst"[..], b"Nullsoft.NSIS", b"nsis.sf.net"]
        .iter()
        .any(|pat| buf.windows(pat.len()).any(|w| w == *pat))
}

/// Apps whose name appears in the list but whose uninstaller is missing.
pub fn uninstaller_missing(app: &App) -> bool {
    if app.kind != AppKind::Desktop || !app.product_code.is_empty() {
        return false;
    }
    if app.uninstall_string.is_empty() {
        return true;
    }
    let exe = exe_from_command(&app.uninstall_string);
    // Bare names such as `rundll32` resolve through the system directory.
    exe.contains('\\') && !Path::new(&exe).is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guids() {
        assert!(is_guid("{FD7196C9-BD86-4736-AF9D-7CFCB9E03E67}"));
        assert!(!is_guid("{FD7196C9-BD86-4736-AF9D-7CFCB9E03E6Z}"));
        assert!(!is_guid("Steam"));
    }

    #[test]
    fn lists_something_on_a_real_machine() {
        let apps = list();
        assert!(apps.iter().any(|a| !a.hidden));
        for a in &apps {
            assert_eq!(find(&a.id).map(|x| x.name), Some(a.name.clone()));
        }
    }
}
