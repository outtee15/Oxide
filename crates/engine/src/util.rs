use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::Storage::FileSystem::GetLongPathNameW;
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::*;

pub fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

pub fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    OsString::from_wide(&buf[..end]).to_string_lossy().into_owned()
}

pub fn expand_env(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let src = wide(s);
    unsafe {
        let n = ExpandEnvironmentStringsW(PCWSTR(src.as_ptr()), None);
        if n == 0 {
            return s.to_string();
        }
        let mut buf = vec![0u16; n as usize + 1];
        ExpandEnvironmentStringsW(PCWSTR(src.as_ptr()), Some(&mut buf));
        from_wide(&buf)
    }
}

/// Human-facing cleanup of a path found in the registry: quotes, environment
/// variables, NT prefixes and doubled separators. Keeps the original case.
pub fn clean_path(raw: &str) -> String {
    let mut s = expand_env(raw.trim().trim_matches('"').trim());
    s = s.replace('/', "\\");
    for p in ["\\\\?\\", "\\??\\"] {
        if let Some(rest) = s.strip_prefix(p) {
            s = rest.to_string();
        }
    }
    let lower = s.to_lowercase();
    if lower.starts_with("\\systemroot\\") {
        s = format!("{}{}", folders().windows, &s[11..]);
    } else if lower.starts_with("system32\\") {
        s = format!("{}\\{}", folders().windows, s);
    }
    let unc = s.starts_with("\\\\");
    while s[if unc { 2 } else { 0 }..].contains("\\\\") {
        let head = if unc { "\\\\" } else { "" };
        let rest = s[head.len()..].replace("\\\\", "\\");
        s = format!("{head}{rest}");
    }
    if s.len() > 3 {
        s = s.trim_end_matches(['\\', ' ']).to_string();
    }
    s
}

fn is_drive_path(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
}

/// Canonical comparison form: cleaned, absolute, long names, lower case.
/// Returns an empty string for anything that is not a local drive path.
pub fn norm(raw: &str) -> String {
    let s = clean_path(raw);
    if !is_drive_path(&s) {
        return String::new();
    }
    let abs = std::path::absolute(&s)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or(s);
    let mut out = if abs.contains('~') { long_name(&abs) } else { abs };
    if out.len() > 3 {
        out = out.trim_end_matches('\\').to_string();
    }
    out.to_lowercase()
}

fn long_name(p: &str) -> String {
    let src = wide(p);
    let mut buf = vec![0u16; 32768];
    let n = unsafe { GetLongPathNameW(PCWSTR(src.as_ptr()), Some(&mut buf)) } as usize;
    if n == 0 || n >= buf.len() {
        p.to_string()
    } else {
        from_wide(&buf)
    }
}

/// `child` equals `parent` or lies beneath it. Both must be `norm`ed.
pub fn within(child: &str, parent: &str) -> bool {
    if parent.is_empty() || child.len() < parent.len() || !child.starts_with(parent) {
        return false;
    }
    child.len() == parent.len()
        || parent.ends_with('\\')
        || child.as_bytes()[parent.len()] == b'\\'
}

pub fn file_name(p: &str) -> &str {
    p.rsplit('\\').next().unwrap_or(p)
}

pub fn parent(p: &str) -> &str {
    p.rfind('\\').map(|i| &p[..i]).unwrap_or("")
}

/// Pull the executable out of a command line. Handles quotes, unquoted paths
/// with spaces, and trailing arguments or `,index` icon suffixes.
pub fn exe_from_command(cmd: &str) -> String {
    let cmd = expand_env(cmd.trim());
    if let Some(rest) = cmd.strip_prefix('"') {
        return clean_path(rest.split('"').next().unwrap_or(rest));
    }
    split_unquoted(&cmd).0
}

/// Split an unquoted command into (exe, args) by growing the prefix until it
/// names a real file, the same order CreateProcess uses.
pub fn split_unquoted(cmd: &str) -> (String, String) {
    let cuts: Vec<usize> = cmd
        .char_indices()
        .filter(|(_, c)| *c == ' ')
        .map(|(i, _)| i)
        .chain(Some(cmd.len()))
        .collect();
    for &i in &cuts {
        let head = clean_path(&cmd[..i]);
        if Path::new(&head).is_file() {
            return (head, cmd[i..].trim().to_string());
        }
    }
    // `rundll32 foo.dll,Entry`: the tool is the first word, not the .dll.
    let first = cuts[0];
    if !cmd[..first].contains(['\\', '/']) {
        return (cmd[..first].to_string(), cmd[first..].trim().to_string());
    }
    // The file may already be gone: fall back to the first ".exe" boundary.
    let lower = cmd.to_ascii_lowercase();
    for ext in [".exe", ".dll", ".sys", ".bat", ".cmd"] {
        if let Some(i) = lower.find(ext) {
            let end = i + ext.len();
            if cmd.is_char_boundary(end) {
                return (clean_path(&cmd[..end]), cmd[end..].trim().to_string());
            }
        }
    }
    (clean_path(&cmd[..first]), cmd[first..].trim().to_string())
}

fn known(id: &GUID) -> String {
    unsafe {
        match SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY, None) {
            Ok(p) => {
                let s = pwstr(p);
                CoTaskMemFree(Some(p.0 as _));
                s
            }
            Err(_) => String::new(),
        }
    }
}

pub fn pwstr(p: PWSTR) -> String {
    if p.is_null() {
        String::new()
    } else {
        unsafe { p.to_string().unwrap_or_default() }
    }
}

pub struct Folders {
    pub windows: String,
    pub program_files: String,
    pub program_files_x86: String,
    pub common_files: String,
    pub common_files_x86: String,
    pub program_data: String,
    pub profile: String,
    pub public: String,
    pub roaming: String,
    pub local: String,
    pub local_low: String,
    pub user_programs: String,
    pub start_menu: String,
    pub common_start_menu: String,
    pub startup: String,
    pub common_startup: String,
    pub desktop: String,
    pub common_desktop: String,
    pub documents: String,
    pub downloads: String,
    pub saved_games: String,
    /// Personal folders that must never be removed as a whole.
    pub personal: Vec<String>,
}

pub fn folders() -> &'static Folders {
    static F: OnceLock<Folders> = OnceLock::new();
    F.get_or_init(|| {
        let local = known(&FOLDERID_LocalAppData);
        Folders {
            windows: known(&FOLDERID_Windows),
            program_files: known(&FOLDERID_ProgramFiles),
            program_files_x86: known(&FOLDERID_ProgramFilesX86),
            common_files: known(&FOLDERID_ProgramFilesCommon),
            common_files_x86: known(&FOLDERID_ProgramFilesCommonX86),
            program_data: known(&FOLDERID_ProgramData),
            profile: known(&FOLDERID_Profile),
            public: known(&FOLDERID_Public),
            roaming: known(&FOLDERID_RoamingAppData),
            local_low: known(&FOLDERID_LocalAppDataLow),
            user_programs: format!("{local}\\Programs"),
            local,
            start_menu: known(&FOLDERID_StartMenu),
            common_start_menu: known(&FOLDERID_CommonStartMenu),
            startup: known(&FOLDERID_Startup),
            common_startup: known(&FOLDERID_CommonStartup),
            desktop: known(&FOLDERID_Desktop),
            common_desktop: known(&FOLDERID_PublicDesktop),
            documents: known(&FOLDERID_Documents),
            downloads: known(&FOLDERID_Downloads),
            saved_games: known(&FOLDERID_SavedGames),
            personal: [
                &FOLDERID_Desktop,
                &FOLDERID_Documents,
                &FOLDERID_Downloads,
                &FOLDERID_Pictures,
                &FOLDERID_Music,
                &FOLDERID_Videos,
                &FOLDERID_SavedGames,
                &FOLDERID_Favorites,
                &FOLDERID_Contacts,
                &FOLDERID_Links,
                &FOLDERID_SavedSearches,
                &FOLDERID_SkyDrive,
                &FOLDERID_PublicDesktop,
                &FOLDERID_PublicDocuments,
                &FOLDERID_PublicDownloads,
                &FOLDERID_PublicMusic,
                &FOLDERID_PublicPictures,
                &FOLDERID_PublicVideos,
            ]
            .iter()
            .map(|g| known(g))
            .filter(|s| !s.is_empty())
            .collect(),
        }
    })
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut tok = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok).is_err() {
            return false;
        }
        let mut e = TOKEN_ELEVATION::default();
        let mut n = 0u32;
        let ok = GetTokenInformation(
            tok,
            TokenElevation,
            Some(&mut e as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut n,
        )
        .is_ok();
        let _ = CloseHandle(tok);
        ok && e.TokenIsElevated != 0
    }
}

pub fn is_reparse(p: &Path) -> bool {
    std::fs::symlink_metadata(p)
        .map(|m| m.file_attributes() & 0x400 != 0)
        .unwrap_or(false)
}

/// Total size and file count. Never follows links or junctions.
pub fn measure(p: &Path) -> (u64, u64) {
    let Ok(m) = std::fs::symlink_metadata(p) else {
        return (0, 0);
    };
    if m.file_attributes() & 0x400 != 0 {
        return (0, 0);
    }
    if m.is_file() {
        return (m.len(), 1);
    }
    let (mut size, mut files) = (0, 0);
    let mut stack: Vec<PathBuf> = vec![p.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let Ok(m) = e.metadata() else { continue };
            if m.file_attributes() & 0x400 != 0 {
                continue;
            }
            if m.is_dir() {
                stack.push(e.path());
            } else {
                size += m.len();
                files += 1;
            }
        }
    }
    (size, files)
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

/// Days since 1970 to (y, m, d). Howard Hinnant's civil_from_days.
pub fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

pub fn date_from_unix(secs: i64) -> String {
    let (y, m, d) = civil(secs.div_euclid(86_400));
    format!("{y:04}-{m:02}-{d:02}")
}

/// Run a console tool without flashing a window; returns (success, output).
pub fn run_hidden(exe: &str, args: &[&str]) -> std::io::Result<(bool, String)> {
    use std::os::windows::process::CommandExt;
    let out = std::process::Command::new(exe)
        .args(args)
        .creation_flags(0x0800_0000)
        .stdin(std::process::Stdio::null())
        .output()?;
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    Ok((out.status.success(), text.trim().to_string()))
}

/// Absolute path of a System32 tool, so PATH can never redirect us.
pub fn system32(tool: &str) -> String {
    format!("{}\\System32\\{}", folders().windows, tool)
}

pub fn powershell() -> String {
    system32("WindowsPowerShell\\v1.0\\powershell.exe")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn within_respects_component_boundaries() {
        assert!(within("c:\\apps\\foo\\x.exe", "c:\\apps\\foo"));
        assert!(within("c:\\apps\\foo", "c:\\apps\\foo"));
        assert!(!within("c:\\apps\\foobar", "c:\\apps\\foo"));
        assert!(!within("c:\\apps\\foo", ""));
    }

    #[test]
    fn norm_handles_registry_noise() {
        assert_eq!(norm("\"C:\\Foo\\\\Bar\\\""), "c:\\foo\\bar");
        assert_eq!(norm("C:/Foo/../Baz/"), "c:\\baz");
        assert_eq!(norm("\\\\server\\share\\x"), "");
        assert_eq!(norm("\\??\\C:\\Foo\\a.sys"), "c:\\foo\\a.sys");
        assert_eq!(norm("not a path"), "");
    }

    #[test]
    fn commands_split_without_quotes() {
        assert_eq!(
            exe_from_command("\"C:\\A b\\un.exe\" /S"),
            "C:\\A b\\un.exe"
        );
        assert_eq!(
            exe_from_command("C:\\No Such Dir\\Setup.exe /uninstall"),
            "C:\\No Such Dir\\Setup.exe"
        );
    }

    #[test]
    fn civil_dates() {
        assert_eq!(date_from_unix(0), "1970-01-01");
        assert_eq!(date_from_unix(951_782_400), "2000-02-29");
    }
}
