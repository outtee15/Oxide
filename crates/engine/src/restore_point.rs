//! System Restore points through SRSetRestorePointW.
//!
//! The API needs process-wide COM security that lets SYSTEM and the service
//! accounts call back. A WebView2 process has already fixed its COM security
//! by the time we get here, so the call is made in a short-lived copy of our
//! own executable (`--make-restore-point`), which then prints one JSON line.

use std::ffi::c_void;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use windows::core::{s, w, BOOL};
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    MakeAbsoluteSD, ACL, PSECURITY_DESCRIPTOR, PSID,
};
use windows::Win32::System::Com::*;
use windows::Win32::System::LibraryLoader::*;
use windows::Win32::System::Restore::*;
use winreg::enums::*;
use winreg::HKLM;

use crate::util::*;

pub const HELPER_FLAG: &str = "--make-restore-point";
const SR_KEY: &str = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SystemRestore";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PointResult {
    pub ok: bool,
    pub sequence: i64,
    /// System Protection is turned off for the Windows drive.
    pub disabled: bool,
    pub message: String,
}

/// Called by the app: run the helper and wait for its answer.
pub fn create(description: &str) -> Result<PointResult> {
    if !is_elevated() {
        return Ok(PointResult {
            ok: false,
            sequence: 0,
            disabled: false,
            message: "Creating a restore point needs administrator rights.".into(),
        });
    }
    let mut child = Command::new(std::env::current_exe()?)
        .arg(HELPER_FLAG)
        .arg(description)
        .creation_flags(0x0800_0000)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(300);
    while child.try_wait()?.is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            bail!("Windows did not finish the restore point within five minutes");
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    let out = child.wait_with_output()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text
        .lines()
        .find(|l| l.starts_with('{'))
        .ok_or_else(|| anyhow!("the restore point helper gave no answer"))?;
    Ok(serde_json::from_str(line)?)
}

/// Entry point of the helper process. Returns true if the arguments were ours.
pub fn helper_main() -> bool {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) != Some(HELPER_FLAG) {
        return false;
    }
    let desc = args.get(2).cloned().unwrap_or_else(|| "Oxide".into());
    let r = make(&desc).unwrap_or_else(|e| PointResult {
        ok: false,
        sequence: 0,
        disabled: false,
        message: e.to_string(),
    });
    println!("{}", serde_json::to_string(&r).unwrap_or_default());
    true
}

/// Windows silently skips a new point when one was made in the last 24 hours,
/// and still reports success. The documented switch is this registry value; it
/// is put back exactly as it was when the guard drops.
struct NoFrequencyLimit {
    before: Option<u32>,
}

const FREQ: &str = "SystemRestorePointCreationFrequency";

impl NoFrequencyLimit {
    fn new() -> Result<Self> {
        let k = HKLM.open_subkey_with_flags(SR_KEY, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY)?;
        let before = k.get_value::<u32, _>(FREQ).ok();
        k.set_value(FREQ, &0u32)?;
        Ok(Self { before })
    }
}

impl Drop for NoFrequencyLimit {
    fn drop(&mut self) {
        if let Ok(k) = HKLM.open_subkey_with_flags(SR_KEY, KEY_SET_VALUE | KEY_WOW64_64KEY) {
            let _ = match self.before {
                Some(v) => k.set_value(FREQ, &v),
                None => k.delete_value(FREQ),
            };
        }
    }
}

fn make(description: &str) -> Result<PointResult> {
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok()?;
        com_security()?;

        // Load by full path from System32 only.
        let lib = LoadLibraryExW(w!("srclient.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32)
            .map_err(|_| anyhow!("System Restore is not available on this edition of Windows"))?;
        type SetPoint = unsafe extern "system" fn(*const RESTOREPOINTINFOW, *mut STATEMGRSTATUS) -> BOOL;
        let f = GetProcAddress(lib, s!("SRSetRestorePointW"))
            .ok_or_else(|| anyhow!("System Restore is not available on this edition of Windows"))?;
        let set: SetPoint = std::mem::transmute::<unsafe extern "system" fn() -> isize, SetPoint>(f);

        let _limit = NoFrequencyLimit::new().ok();
        let mut info = RESTOREPOINTINFOW {
            dwEventType: BEGIN_SYSTEM_CHANGE,
            dwRestorePtType: APPLICATION_UNINSTALL,
            llSequenceNumber: 0,
            szDescription: [0; 256],
        };
        let text: Vec<u16> = description.encode_utf16().take(200).collect();
        let mut d = [0u16; 256];
        d[..text.len()].copy_from_slice(&text);
        info.szDescription = d;
        let mut status = STATEMGRSTATUS::default();
        if !set(&info, &mut status).as_bool() {
            let code = status.nStatus.0;
            let disabled = code == 1058;
            return Ok(PointResult {
                ok: false,
                sequence: 0,
                disabled,
                message: if disabled {
                    "System Protection is turned off for your Windows drive.".into()
                } else {
                    format!("Windows could not create the restore point (error {code}).")
                },
            });
        }
        let seq = status.llSequenceNumber;
        // Success here only means the snapshot was started. If the calling
        // process exits before it is finished, Windows drops it silently, so
        // stay alive until the point can really be found.
        let mut found = wait_for(seq, Duration::from_secs(90));
        info.dwEventType = END_SYSTEM_CHANGE;
        info.llSequenceNumber = seq;
        let mut end = STATEMGRSTATUS::default();
        let _ = set(&info, &mut end);
        if found {
            std::thread::sleep(Duration::from_secs(2));
            found = wait_for(seq, Duration::ZERO);
        }
        Ok(PointResult {
            ok: found,
            sequence: seq,
            disabled: false,
            message: if found {
                String::new()
            } else {
                "Windows started a restore point but did not keep it. The space set aside for restore points may be full.".into()
            },
        })
    }
}

fn wait_for(sequence: i64, limit: Duration) -> bool {
    let start = Instant::now();
    loop {
        if list().iter().any(|p| p.sequence == sequence) {
            return true;
        }
        if start.elapsed() >= limit {
            return false;
        }
        std::thread::sleep(Duration::from_millis(700));
    }
}

/// Same descriptor as Microsoft's "Using System Restore" sample: SYSTEM,
/// LocalService, NetworkService, Self and Administrators may call back.
unsafe fn com_security() -> Result<()> {
    let sddl = w!("O:BAG:BAD:(A;;0x3;;;LS)(A;;0x3;;;NS)(A;;0x3;;;PS)(A;;0x3;;;SY)(A;;0x3;;;BA)");
    let mut rel = PSECURITY_DESCRIPTOR::default();
    ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &mut rel, None)?;
    // CoInitializeSecurity insists on an absolute descriptor.
    let (mut sd_n, mut dacl_n, mut sacl_n, mut own_n, mut grp_n) = (0u32, 0u32, 0u32, 0u32, 0u32);
    let _ = MakeAbsoluteSD(rel, None, &mut sd_n, None, &mut dacl_n, None, &mut sacl_n, None, &mut own_n, None, &mut grp_n);
    let buf = |n: u32| vec![0u64; (n as usize).div_ceil(8).max(1)];
    let (mut sd, mut dacl, mut sacl, mut own, mut grp) =
        (buf(sd_n), buf(dacl_n), buf(sacl_n), buf(own_n), buf(grp_n));
    let abs = PSECURITY_DESCRIPTOR(sd.as_mut_ptr() as *mut c_void);
    MakeAbsoluteSD(
        rel,
        Some(abs),
        &mut sd_n,
        Some(dacl.as_mut_ptr() as *mut ACL),
        &mut dacl_n,
        Some(sacl.as_mut_ptr() as *mut ACL),
        &mut sacl_n,
        Some(PSID(own.as_mut_ptr() as *mut c_void)),
        &mut own_n,
        Some(PSID(grp.as_mut_ptr() as *mut c_void)),
        &mut grp_n,
    )?;
    let r = CoInitializeSecurity(
        Some(abs),
        -1,
        None,
        None,
        RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
        RPC_C_IMP_LEVEL_IDENTIFY,
        None,
        EOLE_AUTHENTICATION_CAPABILITIES(EOAC_DISABLE_AAA.0 | EOAC_NO_CUSTOM_MARSHAL.0),
        None,
    );
    LocalFree(Some(HLOCAL(rel.0)));
    r?;
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestorePoint {
    pub sequence: i64,
    pub description: String,
    pub created: String,
}

/// Existing points, newest first. Needs elevation; empty otherwise.
pub fn list() -> Vec<RestorePoint> {
    // WMI declares CreationTime as text (20261230004100.123456-000), not a date.
    let script = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; \
        $when={ param($t) if ($t -isnot [datetime]) { $t=[Management.ManagementDateTimeConverter]::ToDateTime([string]$t) }; $t.ToString('yyyy-MM-dd HH:mm') }; @(Get-CimInstance -Namespace root/default -ClassName SystemRestore | \
        Sort-Object SequenceNumber -Descending | ForEach-Object { [pscustomobject]@{ sequence=[int64]$_.SequenceNumber; \
        description=[string]$_.Description; created=(&$when $_.CreationTime) } }) | ConvertTo-Json -Compress";
    let Ok((_, out)) = run_hidden(&powershell(), &["-NoProfile", "-NonInteractive", "-Command", script]) else {
        return vec![];
    };
    serde_json::from_str::<Vec<RestorePoint>>(&out)
        .or_else(|_| serde_json::from_str::<RestorePoint>(&out).map(|p| vec![p]))
        .unwrap_or_default()
}

/// Turn on System Protection for the Windows drive (user asked for it).
pub fn enable_protection() -> Result<()> {
    let drive = folders().windows.get(..2).unwrap_or("C:").to_string();
    let (ok, out) = run_hidden(
        &powershell(),
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!("Enable-ComputerRestore -Drive '{drive}\\' -ErrorAction Stop"),
        ],
    )?;
    if !ok {
        bail!("{}", out.lines().next().unwrap_or("Windows refused the change"));
    }
    Ok(())
}

pub fn open_wizard() -> Result<()> {
    Command::new(system32("rstrui.exe")).spawn()?;
    Ok(())
}

