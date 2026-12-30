//! Oxide's own files: settings, history, unfinished uninstalls and backups.
//!
//! When elevated they live in ProgramData behind an Administrators-only ACL.
//! Backups are replayed with full rights, so an ordinary process must not be
//! able to plant or edit one.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use anyhow::Result;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Authorization::*;
use windows::Win32::Security::*;
use windows::Win32::Storage::FileSystem::CreateDirectoryW;

use crate::fingerprint::Fingerprint;
use crate::model::{DeleteMethod, ScanMode};
use crate::util::*;

pub fn data_dir() -> &'static Path {
    static D: OnceLock<PathBuf> = OnceLock::new();
    D.get_or_init(|| {
        #[cfg(debug_assertions)]
        if let Some(d) = std::env::var_os("OXIDE_DATA_DIR") {
            let d = PathBuf::from(d);
            let _ = std::fs::create_dir_all(&d);
            return d;
        }
        if is_elevated() {
            let d = PathBuf::from(format!("{}\\Oxide", folders().program_data));
            if secure_dir(&d).is_ok() {
                return d;
            }
        }
        let d = PathBuf::from(format!("{}\\Oxide", folders().local));
        let _ = std::fs::create_dir_all(&d);
        d
    })
}

fn secure_dir(d: &Path) -> Result<()> {
    if d.exists() && (is_reparse(d) || !d.is_dir() || !owned_by_admins(d)) {
        // Somebody else made it first. Move it aside, never trust it.
        std::fs::rename(d, d.with_extension(format!("untrusted-{}", now_secs())))?;
    }
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w!("O:BAG:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )?;
        let path = wide(d);
        let r = if d.exists() {
            let info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
            SetFileSecurityW(PCWSTR(path.as_ptr()), info, sd).ok()
        } else {
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd.0,
                bInheritHandle: false.into(),
            };
            CreateDirectoryW(PCWSTR(path.as_ptr()), Some(&sa))
        };
        LocalFree(Some(HLOCAL(sd.0)));
        r?;
    }
    Ok(())
}

fn owned_by_admins(d: &Path) -> bool {
    unsafe {
        let path = wide(d);
        let mut owner = PSID::default();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let r = GetNamedSecurityInfoW(
            PCWSTR(path.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            &mut sd,
        );
        if r.is_err() {
            return false;
        }
        let ok = IsWellKnownSid(owner, WinBuiltinAdministratorsSid).as_bool()
            || IsWellKnownSid(owner, WinLocalSystemSid).as_bool();
        LocalFree(Some(HLOCAL(sd.0)));
        ok
    }
}

fn load<T: DeserializeOwned>(name: &str) -> Option<T> {
    serde_json::from_slice(&std::fs::read(data_dir().join(name)).ok()?).ok()
}

/// Write to a temporary file first so a crash cannot leave half a file.
pub fn save_json<T: Serialize>(path: &Path, v: &T) -> Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(v)?)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

// --------------------------------------------------------------- settings

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub restore_point: bool,
    pub scan_mode: ScanMode,
    pub delete_method: DeleteMethod,
    pub show_hidden: bool,
    /// Use the uninstaller's silent mode when several apps are removed at once.
    pub quiet_batch: bool,
    /// Look for a newer version when Oxide opens.
    pub check_updates: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            restore_point: true,
            scan_mode: ScanMode::Moderate,
            delete_method: DeleteMethod::Vault,
            show_hidden: false,
            quiet_batch: false,
            check_updates: true,
        }
    }
}

pub fn settings() -> Settings {
    load("settings.json").unwrap_or_default()
}

pub fn save_settings(s: &Settings) -> Result<()> {
    save_json(&data_dir().join("settings.json"), s)
}

// ---------------------------------------------------------------- history

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryEntry {
    pub time: u64,
    pub app: String,
    pub version: String,
    pub publisher: String,
    pub forced: bool,
    pub removed: u32,
    pub failed: u32,
    pub freed: u64,
    pub backup_id: Option<String>,
    pub restore_point: bool,
}

pub fn history() -> Vec<HistoryEntry> {
    load("history.json").unwrap_or_default()
}

pub fn add_history(e: HistoryEntry) -> Result<()> {
    let mut h = history();
    h.insert(0, e);
    h.truncate(500);
    save_json(&data_dir().join("history.json"), &h)
}

pub fn clear_history() -> Result<()> {
    save_json(&data_dir().join("history.json"), &Vec::<HistoryEntry>::new())
}

// ---------------------------------------------------------------- pending

/// Written before an uninstaller starts, so the leftover scan can continue
/// even if the uninstaller restarts the PC.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Pending {
    pub time: u64,
    pub apps: Vec<Fingerprint>,
}

pub fn pending() -> Option<Pending> {
    load("pending.json")
}

pub fn set_pending(apps: &[Fingerprint]) -> Result<()> {
    save_json(
        &data_dir().join("pending.json"),
        &Pending {
            time: now_secs(),
            apps: apps.to_vec(),
        },
    )
}

pub fn clear_pending() {
    let _ = std::fs::remove_file(data_dir().join("pending.json"));
}
