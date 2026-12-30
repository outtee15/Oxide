//! Runs the program's own uninstaller and waits for all of it.
//!
//! Most uninstallers copy themselves to TEMP, start the copy and exit, so
//! waiting on the first process is not enough. The process is started inside a
//! job object and we wait until the job is empty.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::Serialize;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, STILL_ACTIVE};
use windows::Win32::System::Diagnostics::ToolHelp::*;
use windows::Win32::System::JobObjects::*;
use windows::Win32::System::Threading::*;

use crate::inventory;
use crate::model::{App, AppKind};
use crate::util::*;

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Command {
    pub exe: String,
    pub args: String,
}

/// Turn the registered uninstall string into something we can start.
pub fn command_for(app: &App, quiet: bool) -> Result<Command> {
    if !app.product_code.is_empty() {
        // Many MSI entries register `/I{code}`, which opens Change/Repair.
        // Always ask for removal, and never let it reboot on its own.
        let mut args = format!("/X{} REBOOT=ReallySuppress", app.product_code);
        if quiet {
            args.push_str(" /qb-!");
        }
        return Ok(Command {
            exe: system32("msiexec.exe"),
            args,
        });
    }
    let raw = if quiet && !app.quiet_uninstall_string.is_empty() {
        &app.quiet_uninstall_string
    } else {
        &app.uninstall_string
    };
    if raw.trim().is_empty() {
        bail!("{} has no uninstaller registered", app.name);
    }
    let mut cmd = parse(raw);
    if cmd.exe.is_empty() {
        bail!("the uninstall command could not be understood: {raw}");
    }
    if quiet && app.quiet_uninstall_string.is_empty() {
        match app.installer.as_str() {
            "NSIS" => push_arg(&mut cmd.args, "/S"),
            "Inno Setup" => push_arg(&mut cmd.args, "/SILENT /NORESTART"),
            _ => {}
        }
    } else if app.installer == "Inno Setup" && !cmd.args.to_uppercase().contains("/NORESTART") {
        push_arg(&mut cmd.args, "/NORESTART");
    }
    Ok(cmd)
}

fn push_arg(args: &mut String, extra: &str) {
    if !args.is_empty() {
        args.push(' ');
    }
    args.push_str(extra);
}

pub fn parse(raw: &str) -> Command {
    let s = expand_env(raw.trim());
    let (exe, args) = if let Some(rest) = s.strip_prefix('"') {
        let (e, a) = rest.split_once('"').unwrap_or((rest, ""));
        (clean_path(e), a.trim().to_string())
    } else {
        split_unquoted(&s)
    };
    // Bare tool names (msiexec, rundll32) resolve only to System32.
    let exe = if !exe.is_empty() && !exe.contains('\\') {
        let name = if exe.to_lowercase().ends_with(".exe") { exe } else { format!("{exe}.exe") };
        let sys = system32(&name);
        let win = format!("{}\\{}", folders().windows, name);
        if Path::new(&sys).is_file() {
            sys
        } else if Path::new(&win).is_file() {
            win
        } else {
            String::new()
        }
    } else {
        exe
    };
    Command { exe, args }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Outcome {
    pub exit_code: u32,
    /// The app is still registered afterwards: cancelled, failed, or pending.
    pub still_installed: bool,
    pub reboot_required: bool,
    /// The user pressed "continue" before every process had finished.
    pub skipped_wait: bool,
    pub message: String,
}

/// Programs an uninstaller may open as a goodbye page. They must not keep us
/// waiting.
const NOT_UNINSTALLERS: &[&str] = &[
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe",
    "iexplore.exe", "explorer.exe", "conhost.exe", "msedgewebview2.exe", "openwith.exe",
    "werfault.exe",
];

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

pub fn run(app: &App, quiet: bool, stop_waiting: &AtomicBool) -> Result<Outcome> {
    if app.kind == AppKind::Store {
        let msg = crate::store_apps::remove(&app.id);
        let still = crate::store_apps::is_installed(&app.id);
        return Ok(Outcome {
            exit_code: u32::from(msg.is_err()),
            still_installed: still,
            reboot_required: false,
            skipped_wait: false,
            message: msg.err().map(|e| e.to_string()).unwrap_or_default(),
        });
    }

    let cmd = command_for(app, quiet)?;
    if !Path::new(&cmd.exe).is_file() {
        bail!("the uninstaller is missing: {}", cmd.exe);
    }
    let exit_code = run_tree(&cmd, stop_waiting)?;
    let skipped_wait = stop_waiting.load(Ordering::SeqCst);

    // Some uninstallers delete their own entry a moment after they exit.
    let gone_by = Instant::now() + Duration::from_secs(4);
    let mut still = is_installed(app);
    while still && !skipped_wait && Instant::now() < gone_by {
        std::thread::sleep(Duration::from_millis(250));
        still = is_installed(app);
    }

    let msi = !app.product_code.is_empty();
    let message = match exit_code {
        0 => String::new(),
        1602 if msi => "The uninstall was cancelled.".into(),
        1605 if msi => "Windows Installer says this product is not installed.".into(),
        1618 if msi => "Another installation is running. Let it finish, then try again.".into(),
        3010 | 1641 => "Windows needs a restart to finish this uninstall.".into(),
        c if still => format!("The uninstaller ended with code {c}."),
        _ => String::new(),
    };
    Ok(Outcome {
        exit_code,
        still_installed: still,
        reboot_required: matches!(exit_code, 3010 | 1641),
        skipped_wait,
        message,
    })
}

pub fn is_installed(app: &App) -> bool {
    match app.kind {
        AppKind::Desktop => inventory::find(&app.id).is_some(),
        AppKind::Store => crate::store_apps::is_installed(&app.id),
        AppKind::Forced => false,
    }
}

fn run_tree(cmd: &Command, stop_waiting: &AtomicBool) -> Result<u32> {
    unsafe {
        let job = Handle(CreateJobObjectW(None, PCWSTR::null())?);
        // Let children that insist on leaving the job do so; without this they
        // would fail to start at all.
        let mut lim = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        lim.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_BREAKAWAY_OK;
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            &lim as *const _ as *const _,
            std::mem::size_of_val(&lim) as u32,
        )?;

        let app_name = wide(&cmd.exe);
        let mut line = wide(if cmd.args.is_empty() {
            format!("\"{}\"", cmd.exe)
        } else {
            format!("\"{}\" {}", cmd.exe, cmd.args)
        });
        let si = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();
        // Not the app folder: a process cannot delete its own working directory.
        let cwd = wide(&folders().windows);
        CreateProcessW(
            PCWSTR(app_name.as_ptr()),
            Some(PWSTR(line.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            None,
            PCWSTR(cwd.as_ptr()),
            &si,
            &mut pi,
        )
        .map_err(|e| {
            if e.code().0 as u32 == 0x8007_02E4 {
                anyhow::anyhow!("this uninstaller needs administrator rights. Restart Oxide as administrator and try again")
            } else {
                anyhow::anyhow!("the uninstaller could not be started: {}", e.message())
            }
        })?;
        let process = Handle(pi.hProcess);
        let thread = Handle(pi.hThread);
        // If the job cannot be used, fall back to waiting on the process only.
        let in_job = AssignProcessToJobObject(job.0, process.0).is_ok();
        ResumeThread(thread.0);

        let mut code = 0u32;
        loop {
            if stop_waiting.load(Ordering::SeqCst) {
                return Ok(exit_code(process.0).unwrap_or(0));
            }
            let running = exit_code(process.0).is_none();
            if let Some(c) = exit_code(process.0) {
                code = c;
            }
            let busy = running || (in_job && job_busy(job.0)) || detached_uninstaller_running();
            if !busy {
                return Ok(code);
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

unsafe fn exit_code(h: HANDLE) -> Option<u32> {
    // Wait on the handle rather than trusting STILL_ACTIVE (259), which is
    // also a legal exit code.
    if WaitForSingleObject(h, 0).0 != 0 {
        return None;
    }
    let mut c = STILL_ACTIVE.0 as u32;
    GetExitCodeProcess(h, &mut c).ok()?;
    Some(c)
}

unsafe fn job_busy(job: HANDLE) -> bool {
    #[repr(C)]
    struct List {
        head: JOBOBJECT_BASIC_PROCESS_ID_LIST,
        rest: [usize; 512],
    }
    let mut l: List = std::mem::zeroed();
    let ok = QueryInformationJobObject(
        Some(job),
        JobObjectBasicProcessIdList,
        &mut l as *mut _ as *mut _,
        std::mem::size_of::<List>() as u32,
        None,
    );
    if ok.is_err() {
        return false;
    }
    let n = l.head.NumberOfProcessIdsInList as usize;
    let ids = std::slice::from_raw_parts(l.head.ProcessIdList.as_ptr(), n.min(513));
    ids.iter().any(|&pid| {
        let name = image_of(pid as u32)
            .map(|p| file_name(&p).to_lowercase())
            .unwrap_or_default();
        !name.is_empty() && !NOT_UNINSTALLERS.contains(&name.as_str())
    })
}

pub fn image_of(pid: u32) -> Option<String> {
    unsafe {
        let h = Handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?);
        let mut buf = vec![0u16; 1024];
        let mut n = buf.len() as u32;
        QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut n).ok()?;
        Some(from_wide(&buf[..n as usize]))
    }
}

/// (pid, exe name) of everything running.
pub fn processes() -> Vec<(u32, String)> {
    let mut v = Vec::new();
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return v;
        };
        let snap = Handle(snap);
        let mut e = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut ok = Process32FirstW(snap.0, &mut e).is_ok();
        while ok {
            v.push((e.th32ProcessID, from_wide(&e.szExeFile)));
            ok = Process32NextW(snap.0, &mut e).is_ok();
        }
    }
    v
}

/// Known TEMP copies that NSIS and Inno Setup run from, in case one was
/// started through the shell and so escaped the job.
fn detached_uninstaller_running() -> bool {
    processes().iter().any(|(_, n)| {
        let n = n.to_lowercase();
        (n.starts_with("au_") && n.ends_with(".exe"))
            || (n.starts_with("un_") && n.ends_with(".exe"))
            || (n.starts_with("_iu") && n.ends_with(".tmp"))
    })
}

/// Processes whose image is inside one of `dirs`.
pub fn running_from(dirs: &[String]) -> Vec<(u32, String)> {
    let me = std::process::id();
    processes()
        .into_iter()
        .filter(|(pid, _)| *pid > 4 && *pid != me)
        .filter_map(|(pid, name)| {
            let img = norm(&image_of(pid)?);
            dirs.iter().any(|d| within(&img, d)).then_some((pid, name))
        })
        .collect()
}

pub fn stop_process(pid: u32) -> Result<()> {
    unsafe {
        let h = Handle(OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, false, pid).context("no access")?);
        TerminateProcess(h.0, 1)?;
        WaitForSingleObject(h.0, 3000);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(uninstall: &str) -> App {
        let mut a = App::blank(AppKind::Desktop, "x".into(), "X".into());
        a.uninstall_string = uninstall.into();
        a
    }

    #[test]
    fn msi_change_entries_become_removals() {
        let mut a = app("MsiExec.exe /I{FD7196C9-BD86-4736-AF9D-7CFCB9E03E67}");
        a.product_code = "{FD7196C9-BD86-4736-AF9D-7CFCB9E03E67}".into();
        let c = command_for(&a, false).unwrap();
        assert!(c.exe.to_lowercase().ends_with("\\system32\\msiexec.exe"));
        assert!(c.args.starts_with("/X{FD71") && !c.args.contains("/I"));
        assert!(!c.args.contains("/q"));
    }

    #[test]
    fn quoted_commands_keep_their_arguments() {
        let c = parse("\"C:\\Program Files (x86)\\Steam\\steam.exe\" steam://uninstall/105600");
        assert_eq!(c.exe, "C:\\Program Files (x86)\\Steam\\steam.exe");
        assert_eq!(c.args, "steam://uninstall/105600");
    }

    #[test]
    fn bare_tools_come_from_system32() {
        assert!(parse("rundll32 foo.dll,Bar").exe.to_lowercase().ends_with("system32\\rundll32.exe"));
        assert_eq!(parse("no-such-tool-xyz /S").exe, "");
    }

    #[test]
    fn silent_flags_match_the_installer() {
        let mut a = app("\"C:\\X\\uninst.exe\"");
        a.installer = "NSIS".into();
        assert_eq!(command_for(&a, true).unwrap().args, "/S");
        assert_eq!(command_for(&a, false).unwrap().args, "");
        assert!(command_for(&app(""), false).is_err());
    }
}
