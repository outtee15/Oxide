//! The last line of defence. Every path is checked here when it is found and
//! again immediately before it is removed. The scanner can be wrong; this
//! module must not be.
//!
//! Files use a deny list of roots plus "never an ancestor of anything that
//! matters". The registry uses an allow list of key shapes: anything that does
//! not look exactly like a removable key is refused.

use std::path::Path;
use std::sync::OnceLock;

use crate::inventory::is_guid;
use crate::model::Kind;
use crate::util::*;

struct Roots {
    /// May not be removed, nor may any folder that contains them.
    exact: Vec<String>,
    /// Nothing at or below these may be removed.
    trees: Vec<String>,
    /// Exceptions inside `trees` where single shortcuts may be removed.
    shortcut_areas: Vec<String>,
}

fn roots() -> &'static Roots {
    static R: OnceLock<Roots> = OnceLock::new();
    R.get_or_init(|| {
        let f = folders();
        let mut exact: Vec<String> = vec![
            f.windows.clone(),
            f.program_files.clone(),
            f.program_files_x86.clone(),
            f.common_files.clone(),
            f.common_files_x86.clone(),
            f.program_data.clone(),
            f.profile.clone(),
            parent(&f.profile).to_string(),
            f.public.clone(),
            parent(&f.local).to_string(),
            f.roaming.clone(),
            f.local.clone(),
            f.local_low.clone(),
            f.user_programs.clone(),
            format!("{}\\Temp", f.local),
            format!("{}\\VirtualStore", f.local),
            format!("{}\\Packages", f.local),
            format!("{}\\CrashDumps", f.local),
            format!("{}\\Package Cache", f.program_data),
            format!("{}\\My Games", f.documents),
            f.start_menu.clone(),
            f.common_start_menu.clone(),
            format!("{}\\Programs", f.start_menu),
            format!("{}\\Programs", f.common_start_menu),
            f.startup.clone(),
            f.common_startup.clone(),
        ];
        exact.extend(f.personal.iter().cloned());

        let drive = f.windows.get(..2).unwrap_or("C:").to_string();
        let mut trees: Vec<String> = vec![
            f.windows.clone(),
            format!("{}\\Microsoft", f.program_data),
            format!("{}\\Microsoft", f.roaming),
            format!("{}\\Microsoft", f.local),
            format!("{drive}\\Recovery"),
            format!("{drive}\\Boot"),
            format!("{drive}\\EFI"),
            format!("{drive}\\$WinREAgent"),
            format!("{drive}\\Documents and Settings"),
        ];
        for pf in [&f.program_files, &f.program_files_x86] {
            for d in [
                "Microsoft", "WindowsApps", "ModifiableWindowsApps", "Windows Defender",
                "Windows Defender Advanced Threat Protection", "Windows Mail", "Windows NT",
                "Windows Media Player", "Windows Photo Viewer", "Windows Security",
                "Windows Sidebar", "Windows Portable Devices", "Windows Kits", "Internet Explorer",
                "WindowsPowerShell", "PowerShell", "Reference Assemblies", "MSBuild",
                "Uninstall Information", "InstallShield Installation Information",
            ] {
                trees.push(format!("{pf}\\{d}"));
            }
        }
        for cf in [&f.common_files, &f.common_files_x86] {
            for d in ["Microsoft Shared", "System", "Services", "InstallShield"] {
                trees.push(format!("{cf}\\{d}"));
            }
        }
        // Ourselves.
        if let Ok(exe) = std::env::current_exe() {
            if let Some(d) = exe.parent() {
                exact.push(d.to_string_lossy().into_owned());
            }
            exact.push(exe.to_string_lossy().into_owned());
        }
        trees.push(crate::store::data_dir().to_string_lossy().into_owned());

        let shortcut_areas = vec![
            f.start_menu.clone(),
            f.common_start_menu.clone(),
            format!("{}\\Microsoft\\Internet Explorer\\Quick Launch", f.roaming),
        ];
        let n = |v: Vec<String>| -> Vec<String> {
            v.iter().map(|s| norm(s)).filter(|s| !s.is_empty()).collect()
        };
        Roots {
            exact: n(exact),
            trees: n(trees),
            shortcut_areas: n(shortcut_areas),
        }
    })
}

/// `p` is a well-known folder, or contains one. Such a folder can never be an
/// app's own install folder. Expects a normalised path.
pub fn is_protected_root(p: &str) -> bool {
    p.len() <= 3 || roots().exact.iter().any(|r| within(r, p))
}

pub fn in_windows(p: &str) -> bool {
    within(p, &norm(&folders().windows))
}

/// May this file or folder be removed? `other_dirs` are the install folders of
/// everything that is still installed.
pub fn check_path(raw: &str, kind: Kind, other_dirs: &[String]) -> Result<(), String> {
    let p = norm(raw);
    if p.is_empty() {
        return Err("not a local path".into());
    }
    check_normed(&p, kind, other_dirs)?;
    // The same rules must hold for where the path really leads, in case one of
    // its parents is a junction.
    if let Ok(real) = std::fs::canonicalize(raw) {
        let real = norm(&real.to_string_lossy());
        if real.is_empty() {
            return Err("leads to a network location".into());
        }
        if real != p {
            check_normed(&real, kind, other_dirs)?;
        }
    }
    if is_reparse(Path::new(raw)) {
        return Err("is a link to another location".into());
    }
    Ok(())
}

fn check_normed(p: &str, kind: Kind, other_dirs: &[String]) -> Result<(), String> {
    if p.len() <= 3 {
        return Err("is a drive root".into());
    }
    if p.contains(['*', '?', '<', '>', '|', '"']) || p[2..].contains(':') {
        return Err("has invalid characters".into());
    }
    let r = roots();
    if is_protected_root(p) {
        return Err("is, or contains, a folder Windows or your files depend on".into());
    }
    let first = p[3..].split('\\').next().unwrap_or("");
    if ["$recycle.bin", "system volume information", "windows.old", "$windows.~bt", "msocache"].contains(&first) {
        return Err("is a system area".into());
    }
    // .lnk/.url only: a folder in the Start menu goes through this check too,
    // but may only hold shortcuts (the scanner verifies that).
    let in_shortcut_area = r.shortcut_areas.iter().any(|a| within(p, a) && p != a);
    let shortcut_ok = in_shortcut_area
        && match kind {
            Kind::Shortcut => p.ends_with(".lnk") || p.ends_with(".url"),
            Kind::Folder => true,
            _ => false,
        };
    if !shortcut_ok && r.trees.iter().any(|t| within(p, t)) {
        return Err("is inside a protected system area".into());
    }
    if let Some(o) = other_dirs.iter().find(|o| within(o, p)) {
        return Err(format!("contains another installed app ({o})"));
    }
    Ok(())
}

// ---------------------------------------------------------------- registry

const DENY_VENDORS: &[&str] = &[
    "microsoft", "classes", "clients", "policies", "wow6432node", "windows", "windows nt",
    "registeredapplications", "odbc", "dotnet", "default", "openssh", "setup", "partner",
    "regisered applications", "khronos", "appdatalow", "netscape", "software",
];

const DENY_CLASSES: &[&str] = &[
    "*", "clsid", "interface", "typelib", "appid", "directory", "folder", "drive", "file",
    "applications", "installer", "local settings", "allfilesystemobjects", "protocols", "mime",
    "systemfileassociations", "wow6432node", "activatableclasses", "exefile", "lnkfile",
    "comfile", "batfile", "cmdfile", "dllfile", "sysfile", "regfile", "inffile", "txtfile",
    "http", "https", "ftp", "mailto", "ms-settings", "unknown", "network", "printers",
    "component categories", "record", "filter", "media type", "packagedcom", "extensions",
    "virtualstore", "kindmap", "userchoice", "search", "searchfolder", "shell",
];

fn hex32(s: &str) -> bool {
    s.len() == 32 && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn starts(parts: &[&str], prefix: &[&str]) -> bool {
    parts.len() >= prefix.len() && parts.iter().zip(prefix).all(|(a, b)| a == b)
}

/// May this whole key be removed?
pub fn check_key(full: &str) -> Result<(), String> {
    let no = |m: &str| Err(m.to_string());
    let lower = full.to_lowercase();
    let parts: Vec<&str> = lower.split('\\').collect();
    if parts.iter().any(|p| p.is_empty()) {
        return no("malformed key");
    }
    let (hive, mut p) = (parts[0], &parts[1..]);
    if hive != "hklm" && hive != "hkcu" {
        return no("unsupported hive");
    }

    if starts(p, &["system", "currentcontrolset", "services"]) {
        // Services themselves go through check_service; only event sources here.
        return match p.len() {
            6 if p[3] == "eventlog" && ["application", "system"].contains(&p[4]) && hive == "hklm" => Ok(()),
            _ => no("protected system key"),
        };
    }
    if p.first() != Some(&"software") || p.len() < 2 {
        return no("outside the removable areas");
    }
    p = &p[1..];
    if p[0] == "wow6432node" {
        p = &p[1..];
        if p.is_empty() {
            return no("protected key");
        }
    }
    match p[0] {
        "classes" => check_class(&p[1..]),
        "microsoft" => {
            let cv = ["microsoft", "windows", "currentversion"];
            let ok = (starts(p, &cv) && p.len() == 5 && ["uninstall", "app paths"].contains(&p[3]))
                || (starts(p, &["microsoft", "tracing"]) && p.len() == 3)
                || (starts(p, &cv)
                    && p.len() == 8
                    && p[3] == "installer"
                    && p[4] == "userdata"
                    && p[6] == "products"
                    && hex32(p[7]));
            if ok { Ok(()) } else { no("belongs to Windows") }
        }
        "clients" => {
            if p.len() == 3 && ["startmenuinternet", "media", "mail"].contains(&p[1]) {
                Ok(())
            } else {
                no("shared by several programs")
            }
        }
        v if DENY_VENDORS.contains(&v) => no("belongs to Windows"),
        _ => Ok(()),
    }
}

fn check_class(p: &[&str]) -> Result<(), String> {
    let no = |m: &str| Err(m.to_string());
    let p = if p.first() == Some(&"wow6432node") { &p[1..] } else { p };
    if p.is_empty() {
        return no("protected key");
    }
    if p.len() == 2 {
        let leaf = p[1];
        let ok = match p[0] {
            "clsid" | "typelib" => is_guid(leaf),
            "appid" => is_guid(leaf) || leaf.ends_with(".exe"),
            "applications" => leaf.ends_with(".exe"),
            _ => false,
        };
        return if ok { Ok(()) } else { no("shared class registration") };
    }
    if p.len() == 3 && p[0] == "installer" {
        return if ["products", "features"].contains(&p[1]) && hex32(p[2]) {
            Ok(())
        } else {
            no("Windows Installer data")
        };
    }
    // {*, Directory, Directory\Background, ...}\{shell\X | shellex\ContextMenuHandlers\X}
    let holders: [&[&str]; 6] = [
        &["*"],
        &["directory"],
        &["directory", "background"],
        &["folder"],
        &["drive"],
        &["allfilesystemobjects"],
    ];
    for h in holders {
        if starts(p, h) {
            let rest = &p[h.len()..];
            if rest.len() == 3 && rest[0] == "shellex" && ["contextmenuhandlers", "propertysheethandlers", "dragdrophandlers", "copyhookhandlers"].contains(&rest[1]) {
                return Ok(());
            }
            if rest.len() == 2 && rest[0] == "shell" {
                let builtin = ["open", "explore", "find", "runas", "cmd", "powershell", "opennewwindow", "opennewprocess", "opennewtab", "print", "edit", "none", "updateencryptionsettings", "pintohome", "pintostartscreen"];
                return if builtin.contains(&rest[1]) { no("built-in menu command") } else { Ok(()) };
            }
        }
    }
    if p.len() == 1 && !p[0].starts_with('.') && !DENY_CLASSES.contains(&p[0]) && p[0].len() >= 3 {
        return Ok(());
    }
    no("shared class registration")
}

/// Keys whose individual values may be removed. The key itself never is.
const VALUE_HOLDERS: &[&str] = &[
    "software\\microsoft\\windows\\currentversion\\run",
    "software\\microsoft\\windows\\currentversion\\runonce",
    "software\\microsoft\\windows\\currentversion\\explorer\\startupapproved\\run",
    "software\\microsoft\\windows\\currentversion\\explorer\\startupapproved\\run32",
    "software\\microsoft\\windows\\currentversion\\explorer\\startupapproved\\startupfolder",
    "software\\microsoft\\windows\\currentversion\\shareddlls",
    "software\\microsoft\\windows\\currentversion\\installer\\folders",
    "software\\microsoft\\windows nt\\currentversion\\appcompatflags\\layers",
    "software\\microsoft\\windows nt\\currentversion\\appcompatflags\\compatibility assistant\\store",
    "software\\classes\\local settings\\software\\microsoft\\windows\\shell\\muicache",
    "software\\registeredapplications",
    "system\\currentcontrolset\\services\\sharedaccess\\parameters\\firewallpolicy\\firewallrules",
];

pub fn check_value(full: &str, name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("default value".into());
    }
    let lower = full.to_lowercase();
    let Some((hive, sub)) = lower.split_once('\\') else {
        return Err("malformed key".into());
    };
    if hive != "hklm" && hive != "hkcu" {
        return Err("unsupported hive".into());
    }
    let sub = sub.replacen("software\\wow6432node\\", "software\\", 1);
    if VALUE_HOLDERS.contains(&sub.as_str()) {
        Ok(())
    } else {
        Err("not a removable value".into())
    }
}

pub const ENV_KEYS: [&str; 2] = [
    "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
    "HKCU\\Environment",
];

pub fn check_path_entry(key: &str, entry: &str) -> Result<(), String> {
    if !ENV_KEYS.iter().any(|k| k.eq_ignore_ascii_case(key)) {
        return Err("not an environment key".into());
    }
    let p = norm(entry);
    if p.is_empty() || in_windows(&p) || is_protected_root(&p) {
        return Err("PATH entry is needed by Windows".into());
    }
    Ok(())
}

/// Service removal is refused for anything that runs out of the Windows folder.
pub fn check_service(name: &str, image: &str) -> Result<(), String> {
    if name.is_empty() || name.contains(['\\', '/']) {
        return Err("malformed service name".into());
    }
    let exe = norm(&exe_from_command(image));
    if exe.is_empty() || in_windows(&exe) {
        return Err("is a Windows service".into());
    }
    Ok(())
}

pub fn check_task(path: &str) -> Result<(), String> {
    let l = path.to_lowercase();
    if !l.starts_with('\\') || l.len() < 2 || l.contains("..") || l.contains(['"', '/', '*']) {
        return Err("malformed task path".into());
    }
    if l.starts_with("\\microsoft\\") {
        return Err("is a Windows task".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path_ok(p: &str) -> bool {
        check_path(p, Kind::Folder, &[]).is_ok()
    }

    #[test]
    fn protected_files_are_refused() {
        let f = folders();
        for p in [
            "C:\\".to_string(),
            "C:".into(),
            "".into(),
            "\\\\server\\share\\app".into(),
            f.windows.clone(),
            format!("{}\\System32\\drivers", f.windows),
            f.program_files.clone(),
            format!("{}\\", f.program_files),
            format!("{}\\.\\x\\..", f.program_files),
            f.program_files_x86.clone(),
            f.common_files.clone(),
            f.program_data.clone(),
            f.profile.clone(),
            parent(&f.profile).into(),
            f.local.clone(),
            f.roaming.clone(),
            parent(&f.local).into(),
            f.user_programs.clone(),
            f.desktop.clone(),
            f.documents.clone(),
            f.downloads.clone(),
            format!("{}\\Microsoft", f.roaming),
            format!("{}\\Microsoft\\Windows", f.local),
            format!("{}\\WindowsApps\\X", f.program_files),
            format!("{}\\Common Files\\Microsoft Shared\\Ink", f.program_files),
            format!("{}\\foo:stream", f.program_files),
            "C:\\System Volume Information\\x".into(),
        ] {
            assert!(!path_ok(&p), "should refuse {p}");
        }
    }

    #[test]
    fn app_folders_are_allowed() {
        let f = folders();
        assert!(path_ok(&format!("{}\\SomeApp", f.program_files)));
        assert!(path_ok(&format!("{}\\SomeVendor\\SomeApp", f.roaming)));
        assert!(path_ok("C:\\SomePortableApp"));
    }

    #[test]
    fn neighbours_block_parents_but_not_siblings() {
        let other = vec!["c:\\suite\\word".to_string()];
        assert!(check_path("C:\\Suite", Kind::Folder, &other).is_err());
        assert!(check_path("C:\\Suite\\Word", Kind::Folder, &other).is_err());
        assert!(check_path("C:\\Suite\\Excel", Kind::Folder, &other).is_ok());
    }

    #[test]
    fn start_menu_allows_only_shortcuts() {
        let base = format!("{}\\Programs", folders().start_menu);
        assert!(check_path(&format!("{base}\\Foo.lnk"), Kind::Shortcut, &[]).is_ok());
        assert!(check_path(&format!("{base}\\Foo.exe"), Kind::File, &[]).is_err());
        assert!(check_path(&base, Kind::Folder, &[]).is_err());
    }

    #[test]
    fn protected_keys_are_refused() {
        for k in [
            "HKLM\\SOFTWARE",
            "HKLM\\SOFTWARE\\",
            "HKLM\\SOFTWARE\\Microsoft",
            "HKLM\\SOFTWARE\\Microsoft\\Windows",
            "HKLM\\SOFTWARE\\WOW6432Node",
            "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft",
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            "HKLM\\SOFTWARE\\Classes",
            "HKLM\\SOFTWARE\\Classes\\CLSID",
            "HKLM\\SOFTWARE\\Classes\\*",
            "HKLM\\SOFTWARE\\Classes\\.txt",
            "HKLM\\SOFTWARE\\Classes\\exefile",
            "HKLM\\SOFTWARE\\Classes\\Directory\\shell\\cmd",
            "HKLM\\SOFTWARE\\Policies\\Foo",
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip",
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog\\Application",
            "HKLM\\SYSTEM\\Setup",
            "HKLM\\SAM\\x",
            "HKU\\x\\SOFTWARE\\Foo",
            "HKCU\\Environment",
            "HKCU\\Control Panel\\Desktop",
        ] {
            assert!(check_key(k).is_err(), "should refuse {k}");
        }
    }

    #[test]
    fn app_keys_are_allowed() {
        for k in [
            "HKCU\\SOFTWARE\\Vendor",
            "HKLM\\SOFTWARE\\WOW6432Node\\Vendor\\Product",
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Foo",
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\foo.exe",
            "HKLM\\SOFTWARE\\Classes\\Foo.Document",
            "HKLM\\SOFTWARE\\Classes\\CLSID\\{FD7196C9-BD86-4736-AF9D-7CFCB9E03E67}",
            "HKCU\\SOFTWARE\\Classes\\Directory\\Background\\shell\\Open with Foo",
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog\\Application\\Foo",
        ] {
            assert!(check_key(k).is_ok(), "should allow {k}");
        }
    }

    #[test]
    fn values_services_tasks_and_path() {
        assert!(check_value("HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "Foo").is_ok());
        assert!(check_value("HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", "Foo").is_ok());
        assert!(check_value("HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "").is_err());
        assert!(check_value("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "Shell").is_err());
        assert!(check_service("Foo", "\"C:\\Program Files\\Foo\\svc.exe\" -k").is_ok());
        assert!(check_service("Foo", "%SystemRoot%\\system32\\svchost.exe -k x").is_err());
        assert!(check_service("Foo", "system32\\drivers\\x.sys").is_err());
        assert!(check_task("\\Foo\\Update").is_ok());
        assert!(check_task("\\Microsoft\\Windows\\Defrag\\ScheduledDefrag").is_err());
        assert!(check_path_entry(ENV_KEYS[1], "C:\\Foo\\bin").is_ok());
        assert!(check_path_entry(ENV_KEYS[0], "%SystemRoot%\\system32").is_err());
    }
}
