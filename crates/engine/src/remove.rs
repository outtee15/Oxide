//! Removes reviewed leftovers. Order matters: back up, then remove, and refuse
//! to remove anything whose backup failed.

use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Result};
use serde::Serialize;
use windows::core::PCWSTR;
use windows::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};
use windows::Win32::System::Com::*;
use windows::Win32::System::Services::*;
use windows::Win32::UI::Shell::*;

use crate::backup::{self, Entry};
use crate::guard;
use crate::model::*;
use crate::reg;
use crate::util::*;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemResult {
    pub id: u32,
    /// `removed`, `restart` (finishes at next boot) or `failed`
    pub status: &'static str,
    pub message: String,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub removed: u32,
    pub failed: u32,
    pub restart: u32,
    pub freed: u64,
    pub backup_id: Option<String>,
    pub results: Vec<ItemResult>,
}

/// `other_dirs`: install folders of everything still installed, read afresh by
/// the caller just before this call.
pub fn run(
    app: &str,
    items: &[Leftover],
    method: DeleteMethod,
    other_dirs: &[String],
    progress: &dyn Fn(usize, usize, &str),
) -> Result<Summary> {
    let mut sum = Summary::default();
    if items.is_empty() {
        return Ok(sum);
    }
    let mut man = backup::create(app)?;
    let dir = backup::dir_of(&man.id)?;

    // Pass 1: re-check every item and back up everything but the files.
    let mut body = String::new();
    let mut plan: Vec<(&Leftover, usize)> = Vec::new();
    for l in items {
        match prepare(l, other_dirs, &dir, &mut body, man.entries.len()) {
            Ok(stored) => {
                plan.push((l, man.entries.len()));
                man.entries.push(Entry {
                    kind: l.kind,
                    path: l.path.clone(),
                    value: l.value.clone(),
                    stored,
                    done: false,
                });
            }
            Err(e) => sum.push(l.id, "failed", format!("Left alone: {e}")),
        }
    }
    if !body.is_empty() {
        // If this fails nothing has been removed yet, so just stop.
        reg::save_reg_file(&dir.join("registry.reg"), &body)?;
    }
    backup::save(&man)?;

    // Pass 2: services, tasks, registry, PATH, then files.
    let rank = |k: Kind| match k {
        Kind::Service => 0,
        Kind::Task => 1,
        Kind::RegValue => 2,
        Kind::RegKey => 3,
        Kind::PathEntry => 4,
        Kind::Shortcut => 5,
        Kind::File => 6,
        Kind::Folder => 7,
    };
    plan.sort_by_key(|(l, _)| rank(l.kind));
    let total = plan.len();
    let mut path_changed = false;
    for (n, (l, idx)) in plan.iter().enumerate() {
        progress(n, total, &l.path);
        // Vault moves are recorded first, so a crash mid-move stays restorable.
        if l.kind.is_file() && method == DeleteMethod::Vault {
            man.entries[*idx].done = true;
            backup::save(&man)?;
        }
        let r = match l.kind {
            Kind::Service => delete_service(&l.path).map(|()| None),
            Kind::Task => run_hidden(&system32("schtasks.exe"), &["/delete", "/tn", &l.path, "/f"])
                .map_err(Into::into)
                .and_then(|(ok, out)| if ok { Ok(None) } else { Err(anyhow!(out)) }),
            Kind::RegValue => reg::delete_value(&l.path, l.value.as_deref().unwrap_or("")).map(|()| None),
            Kind::RegKey => reg::delete_key(&l.path).map(|()| None),
            Kind::PathEntry => {
                path_changed = true;
                reg::remove_path_entry(&l.path, "Path", l.value.as_deref().unwrap_or("")).map(|()| None)
            }
            _ => remove_file(l, method, &dir, man.entries[*idx].stored.as_deref(), other_dirs),
        };
        match r {
            Ok(note) => {
                man.entries[*idx].done = method == DeleteMethod::Vault || !l.kind.is_file();
                match note {
                    Some(FileNote::Restart(k)) => {
                        sum.push(l.id, "restart", format!("{k} file(s) in use. They go when Windows restarts"));
                    }
                    Some(FileNote::Recycled) => {
                        man.entries[*idx].done = false;
                        man.entries[*idx].stored = None;
                        sum.push(l.id, "removed", "On another drive, so it went to the Recycle Bin".into());
                        sum.freed += l.size;
                    }
                    None => {
                        sum.push(l.id, "removed", String::new());
                        sum.freed += l.size;
                    }
                }
            }
            Err(e) => {
                if l.kind.is_file() {
                    // Keep the record if part of the folder did move.
                    let moved = man.entries[*idx].stored.as_ref().is_some_and(|s| dir.join(s).exists());
                    man.entries[*idx].done = moved;
                }
                sum.push(l.id, "failed", plain(&e));
            }
        }
    }
    if path_changed {
        backup::broadcast_environment();
    }
    progress(total, total, "");

    man.entries.retain(|e| e.done);
    if man.entries.is_empty() {
        let _ = std::fs::remove_dir_all(&dir);
    } else {
        backup::save(&man)?;
        sum.backup_id = Some(man.id);
    }
    Ok(sum)
}

impl Summary {
    fn push(&mut self, id: u32, status: &'static str, message: String) {
        match status {
            "removed" => self.removed += 1,
            "restart" => self.restart += 1,
            _ => self.failed += 1,
        }
        self.results.push(ItemResult { id, status, message });
    }
}

fn plain(e: &anyhow::Error) -> String {
    if let Some(io) = e.downcast_ref::<std::io::Error>() {
        return match io.raw_os_error() {
            Some(5) => "Access denied".into(),
            Some(2 | 3) => "Already gone".into(),
            Some(32) => "In use by a running program".into(),
            _ => io.to_string(),
        };
    }
    e.to_string()
}

/// Guard check plus backup of one item. Returns where a file or task will be
/// stored, relative to the backup folder.
fn prepare(l: &Leftover, other_dirs: &[String], dir: &Path, body: &mut String, n: usize) -> Result<Option<String>> {
    let g = |r: Result<(), String>| r.map_err(|e| anyhow!(e));
    match l.kind {
        Kind::RegKey => {
            g(guard::check_key(&l.path))?;
            reg::export_key(body, &l.path)?;
            Ok(None)
        }
        Kind::RegValue => {
            let v = l.value.as_deref().unwrap_or("");
            g(guard::check_value(&l.path, v))?;
            reg::export_value(body, &l.path, v)?;
            Ok(None)
        }
        Kind::PathEntry => {
            g(guard::check_path_entry(&l.path, l.value.as_deref().unwrap_or("")))?;
            Ok(None)
        }
        Kind::Service => {
            let key = format!("HKLM\\SYSTEM\\CurrentControlSet\\Services\\{}", l.path);
            let image = reg::open(&key).map(|k| reg::get(&k, "ImagePath")).unwrap_or_default();
            g(guard::check_service(&l.path, &image))?;
            reg::export_key(body, &key)?;
            Ok(None)
        }
        Kind::Task => {
            g(guard::check_task(&l.path))?;
            // The file on disk is the task's XML, already in the right encoding.
            let src = format!("{}{}", system32("Tasks"), l.path);
            let rel = format!("tasks\\{n}.xml");
            std::fs::copy(src, dir.join(&rel))?;
            Ok(Some(rel))
        }
        k => {
            g(guard::check_path(&l.path, k, other_dirs))?;
            if !Path::new(&l.path).exists() {
                bail!("already gone");
            }
            Ok(Some(format!("files\\{n}\\{}", file_name(&l.path))))
        }
    }
}

enum FileNote {
    Restart(usize),
    Recycled,
}

fn same_volume(a: &Path, b: &Path) -> bool {
    let d = |p: &Path| p.to_string_lossy().get(..2).map(str::to_lowercase);
    d(a) == d(b)
}

fn remove_file(
    l: &Leftover,
    method: DeleteMethod,
    dir: &Path,
    stored: Option<&str>,
    other_dirs: &[String],
) -> Result<Option<FileNote>> {
    let p = Path::new(&l.path);
    // Checked in `prepare` too; seconds may have passed since.
    guard::check_path(&l.path, l.kind, other_dirs).map_err(|e| anyhow!(e))?;
    match method {
        DeleteMethod::Vault if same_volume(p, dir) => {
            let dst = dir.join(stored.ok_or_else(|| anyhow!("no backup location"))?);
            let left = backup::move_tree(p, &dst);
            if left.is_empty() {
                return Ok(None);
            }
            // Finish the move at the next boot, into the same backup.
            let mut n = 0;
            for f in &left {
                let rel = f.strip_prefix(p).unwrap_or(Path::new(""));
                let to = if rel.as_os_str().is_empty() { dst.clone() } else { dst.join(rel) };
                if to.exists() || !at_reboot(f, Some(&to)) {
                    bail!("{} file(s) are in use by a running program", left.len());
                }
                n += 1;
            }
            // Then the emptied folders, deepest first.
            if p.is_dir() {
                schedule_dirs(p);
            }
            Ok(Some(FileNote::Restart(n)))
        }
        DeleteMethod::Vault => {
            recycle(p)?;
            Ok(Some(FileNote::Recycled))
        }
        DeleteMethod::Recycle => recycle(p).map(|()| None),
        DeleteMethod::Permanent => {
            let r = if p.is_dir() { std::fs::remove_dir_all(p) } else { delete_one(p) };
            if r.is_ok() || !p.exists() {
                return Ok(None);
            }
            let mut left = Vec::new();
            sweep(p, &mut left);
            if !p.exists() {
                return Ok(None);
            }
            if left.is_empty() || !left.iter().all(|f| at_reboot(f, None)) {
                r?;
                bail!("could not be removed");
            }
            if p.is_dir() {
                schedule_dirs(p);
            }
            Ok(Some(FileNote::Restart(left.len())))
        }
    }
}

fn delete_one(p: &Path) -> std::io::Result<()> {
    if let Ok(m) = std::fs::symlink_metadata(p) {
        if m.permissions().readonly() && m.file_attributes() & 0x400 == 0 {
            let mut perm = m.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perm.set_readonly(false);
            let _ = std::fs::set_permissions(p, perm);
        }
    }
    std::fs::remove_file(p)
}

/// Delete what can be deleted; collect the files that cannot. Links are
/// removed as links and never followed.
fn sweep(p: &Path, left: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(p) else { return };
    for e in rd.flatten() {
        let c = e.path();
        let link = is_reparse(&c);
        if c.is_dir() && !link {
            sweep(&c, left);
        } else {
            let r = if link && c.is_dir() { std::fs::remove_dir(&c) } else { delete_one(&c) };
            if r.is_err() {
                left.push(c);
            }
        }
    }
    let _ = std::fs::remove_dir(p);
}

fn at_reboot(from: &Path, to: Option<&Path>) -> bool {
    let a = wide(from);
    let b = to.map(wide);
    let dst = b.as_ref().map_or(PCWSTR::null(), |b| PCWSTR(b.as_ptr()));
    unsafe { MoveFileExW(PCWSTR(a.as_ptr()), dst, MOVEFILE_DELAY_UNTIL_REBOOT) }.is_ok()
}

fn schedule_dirs(p: &Path) {
    if let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            let c = e.path();
            if c.is_dir() && !is_reparse(&c) {
                schedule_dirs(&c);
            }
        }
    }
    at_reboot(p, None);
}

pub fn recycle(p: &Path) -> Result<()> {
    unsafe {
        let com = CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_ok();
        let r = (|| -> Result<()> {
            let op: IFileOperation = CoCreateInstance(&FileOperation, None, CLSCTX_ALL)?;
            op.SetOperationFlags(
                FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT | FOFX_RECYCLEONDELETE | FOFX_EARLYFAILURE,
            )?;
            let w = wide(p);
            let item: IShellItem = SHCreateItemFromParsingName(PCWSTR(w.as_ptr()), None)?;
            op.DeleteItem(&item, None)?;
            op.PerformOperations()?;
            if op.GetAnyOperationsAborted()?.as_bool() || p.exists() {
                bail!("in use by a running program");
            }
            Ok(())
        })();
        if com {
            CoUninitialize();
        }
        r
    }
}

struct Sc(SC_HANDLE);
impl Drop for Sc {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}

fn delete_service(name: &str) -> Result<()> {
    unsafe {
        let m = Sc(OpenSCManagerW(None, None, SC_MANAGER_CONNECT)?);
        let w = wide(name);
        // 0x10000 is DELETE.
        let s = Sc(OpenServiceW(m.0, PCWSTR(w.as_ptr()), SERVICE_STOP | SERVICE_QUERY_STATUS | 0x10000)?);
        let mut st = SERVICE_STATUS::default();
        if ControlService(s.0, SERVICE_CONTROL_STOP, &mut st).is_ok() {
            let end = Instant::now() + Duration::from_secs(10);
            while Instant::now() < end && QueryServiceStatus(s.0, &mut st).is_ok() && st.dwCurrentState != SERVICE_STOPPED {
                std::thread::sleep(Duration::from_millis(200));
            }
        }
        DeleteService(s.0)?;
    }
    Ok(())
}
