//! Everything the window can ask for. Items are referred to by id only, and
//! looked up in state held here, so the page can never name a path to delete.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use oxide_engine::fingerprint::{claimed_dirs, clean_name, is_generic, squash, Fingerprint};
use oxide_engine::model::*;
use oxide_engine::*;
use serde::Serialize;
use tauri::{AppHandle, Emitter};
use tauri_plugin_dialog::DialogExt;

use crate::shell;

type Res<T> = Result<T, String>;

#[derive(Default)]
pub struct State {
    apps: Arc<Mutex<Vec<App>>>,
    session: Arc<Mutex<Session>>,
    stop_waiting: Arc<AtomicBool>,
    cancel_scan: Arc<AtomicBool>,
}

impl State {
    pub fn uninstalling(&self) -> bool {
        !self.session.lock().unwrap().apps.is_empty()
    }
}

#[derive(Default)]
struct Session {
    apps: Vec<Fingerprint>,
    forced: bool,
    found: Vec<Leftover>,
    restore_point: bool,
}

type St<'a> = tauri::State<'a, State>;

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Res<T> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(err)
}

fn inventory_all() -> Vec<App> {
    let store = std::thread::spawn(store_apps::list);
    let mut v = inventory::list();
    v.extend(store.join().unwrap_or_default());
    v
}

// ---------------------------------------------------------------- overview

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    elevated: bool,
    version: String,
    pending: Vec<String>,
    data_dir: String,
}

#[tauri::command]
pub fn status(app: AppHandle) -> Status {
    Status {
        elevated: util::is_elevated(),
        version: app.package_info().version.to_string(),
        pending: store::pending()
            .map(|p| p.apps.into_iter().map(|a| a.app.name).collect())
            .unwrap_or_default(),
        data_dir: store::data_dir().to_string_lossy().into_owned(),
    }
}

#[tauri::command]
pub fn restart_elevated(app: AppHandle) -> Res<()> {
    // Let go of the single-instance lock before the new copy starts.
    tauri_plugin_single_instance::destroy(&app);
    shell::restart_elevated()?;
    app.exit(0);
    Ok(())
}

#[tauri::command]
pub async fn enable_protection() -> Res<()> {
    blocking(restore_point::enable_protection).await?.map_err(err)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Listed {
    #[serde(flatten)]
    app: App,
    broken: bool,
}

#[tauri::command]
pub async fn list_apps(st: St<'_>) -> Res<Vec<Listed>> {
    let cache = st.apps.clone();
    blocking(move || {
        let v = inventory_all();
        *cache.lock().unwrap() = v.clone();
        v.into_iter()
            .map(|app| Listed { broken: inventory::uninstaller_missing(&app), app })
            .collect()
    })
    .await
}

/// The installed copy of this program that is running right now.
fn is_self(app: &App) -> bool {
    let home = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| util::norm(&d.to_string_lossy())));
    home.is_some_and(|h| !h.is_empty() && util::norm(&util::clean_path(&app.install_location)) == h)
}

fn cached(st: &St<'_>, id: &str) -> Res<App> {
    st.apps
        .lock()
        .unwrap()
        .iter()
        .find(|a| a.id == id)
        .cloned()
        .ok_or_else(|| "That app is no longer in the list. Refresh and try again.".into())
}

#[tauri::command]
pub async fn icons(st: St<'_>, ids: Vec<String>) -> Res<HashMap<String, String>> {
    let picked: Vec<App> = {
        let all = st.apps.lock().unwrap();
        all.iter().filter(|a| ids.contains(&a.id)).cloned().collect()
    };
    blocking(move || {
        picked
            .iter()
            .filter_map(|a| icons::for_app(a).map(|i| (a.id.clone(), i)))
            .collect()
    })
    .await
}

#[tauri::command]
pub async fn size_of(st: St<'_>, id: String) -> Res<u64> {
    let a = cached(&st, &id)?;
    let all = st.apps.lock().unwrap().clone();
    blocking(move || {
        Fingerprint::capture(&a, &all)
            .dirs
            .iter()
            .map(|d| util::measure(std::path::Path::new(d)).0)
            .sum()
    })
    .await
}

#[tauri::command]
pub async fn reveal_app(st: St<'_>, id: String) -> Res<()> {
    let a = cached(&st, &id)?;
    let all = st.apps.lock().unwrap().clone();
    blocking(move || {
        let fp = Fingerprint::capture(&a, &all);
        match fp.dirs.first().or(fp.loose_dirs.first()) {
            Some(d) => shell::reveal(d),
            None => Err("This app does not say where it is installed.".into()),
        }
    })
    .await?
}

#[tauri::command]
pub fn open_website(st: St<'_>, id: String) -> Res<()> {
    shell::open_url(&cached(&st, &id)?.website)
}

#[tauri::command]
pub fn open_app_key(st: St<'_>, id: String) -> Res<()> {
    shell::open_key(&cached(&st, &id)?.registry_key)
}

#[tauri::command]
pub async fn export_list(app: AppHandle, st: St<'_>) -> Res<Option<String>> {
    let apps: Vec<App> = st.apps.lock().unwrap().iter().filter(|a| !a.hidden).cloned().collect();
    blocking(move || {
        let Some(path) = app
            .dialog()
            .file()
            .set_file_name("installed-apps.csv")
            .add_filter("Spreadsheet (CSV)", &["csv"])
            .blocking_save_file()
            .and_then(|p| p.into_path().ok())
        else {
            return Ok(None);
        };
        let q = |s: &str| {
            // A leading = + - @ would run as a formula in Excel.
            let s = if s.starts_with(['=', '+', '-', '@']) { format!("'{s}") } else { s.to_string() };
            format!("\"{}\"", s.replace('"', "\"\""))
        };
        let mut out = String::from("\u{feff}Name,Version,Publisher,Installed,Size (MB),Type,Location\r\n");
        for a in apps {
            out.push_str(&format!(
                "{},{},{},{},{:.1},{},{}\r\n",
                q(&a.name), q(&a.version), q(&a.publisher), a.install_date,
                a.size as f64 / 1_048_576.0, q(&a.installer), q(&a.install_location)
            ));
        }
        std::fs::write(&path, out).map_err(err)?;
        Ok(Some(path.to_string_lossy().into_owned()))
    })
    .await?
}

#[tauri::command]
pub async fn pick_folder(app: AppHandle) -> Res<Option<String>> {
    blocking(move || {
        app.dialog()
            .file()
            .blocking_pick_folder()
            .and_then(|p| p.into_path().ok())
            .map(|p| p.to_string_lossy().into_owned())
    })
    .await
}

// ----------------------------------------------------------------- session

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionApp {
    id: String,
    name: String,
    version: String,
    publisher: String,
    command: String,
    has_uninstaller: bool,
    folders: Vec<String>,
}

fn describe(s: &Session) -> Vec<SessionApp> {
    s.apps
        .iter()
        .map(|f| {
            let cmd = uninstall::command_for(&f.app, false).ok();
            SessionApp {
                id: f.app.id.clone(),
                name: f.app.name.clone(),
                version: f.app.version.clone(),
                publisher: f.app.publisher.clone(),
                has_uninstaller: f.app.kind == AppKind::Store
                    || cmd.as_ref().is_some_and(|c| std::path::Path::new(&c.exe).is_file()),
                command: cmd.map(|c| format!("{} {}", c.exe, c.args).trim().to_string()).unwrap_or_default(),
                folders: f.dirs.iter().chain(&f.loose_dirs).cloned().collect(),
            }
        })
        .collect()
}

#[tauri::command]
pub async fn begin(st: St<'_>, ids: Vec<String>, forced: bool) -> Res<Vec<SessionApp>> {
    let mut picked = Vec::new();
    for id in &ids {
        let app = cached(&st, id)?;
        if is_self(&app) {
            return Err("Oxide cannot uninstall itself while it is open. Close it, then remove it in Windows Settings under Apps.".into());
        }
        picked.push(app);
    }
    let (session, all) = (st.session.clone(), st.apps.lock().unwrap().clone());
    blocking(move || {
        let mut s = session.lock().unwrap();
        *s = Session {
            apps: picked.iter().map(|a| Fingerprint::capture(a, &all)).collect(),
            forced,
            ..Default::default()
        };
        describe(&s)
    })
    .await
}

/// Forced removal from a folder and/or a name, for programs that are not in
/// the list any more.
#[tauri::command]
pub async fn begin_forced(st: St<'_>, folder: String, name: String) -> Res<Vec<SessionApp>> {
    let folder = util::clean_path(&folder);
    let name = name.trim().to_string();
    let all = st.apps.lock().unwrap().clone();
    let session = st.session.clone();
    blocking(move || {
        let dir = util::norm(&folder);
        if !folder.is_empty() {
            if dir.is_empty() || !std::path::Path::new(&dir).is_dir() {
                return Err("That folder does not exist.".to_string());
            }
            guard::check_path(&dir, Kind::Folder, &[]).map_err(|e| format!("Oxide will not remove this folder: it {e}."))?;
        }
        let guess = if name.is_empty() { util::file_name(&folder).to_string() } else { name };
        let sq = squash(&clean_name(&guess));
        if sq.chars().count() < 3 || is_generic(&sq) {
            return Err("Enter a more specific program name, at least three letters long.".into());
        }
        // If it is a registered app after all, use everything known about it.
        let known = all.iter().find(|a| {
            !a.hidden
                && ((!dir.is_empty() && util::norm(&a.install_location) == dir)
                    || (dir.is_empty() && squash(&clean_name(&a.name)) == sq))
        });
        let app = match known {
            Some(a) => a.clone(),
            None => {
                let mut a = App::blank(AppKind::Forced, format!("forced:{dir}|{sq}"), guess);
                a.install_location = folder;
                a
            }
        };
        let mut s = session.lock().unwrap();
        *s = Session {
            apps: vec![Fingerprint::capture(&app, &all)],
            forced: true,
            ..Default::default()
        };
        Ok(describe(&s))
    })
    .await?
}

#[tauri::command]
pub fn resume_pending(st: St<'_>) -> Res<Vec<SessionApp>> {
    let p = store::pending().ok_or("There is nothing to continue.")?;
    let mut s = st.session.lock().unwrap();
    *s = Session { apps: p.apps, ..Default::default() };
    Ok(describe(&s))
}

#[tauri::command]
pub fn discard_pending() {
    store::clear_pending();
}

#[tauri::command]
pub async fn make_restore_point(st: St<'_>) -> Res<restore_point::PointResult> {
    let session = st.session.clone();
    let names: Vec<String> = session.lock().unwrap().apps.iter().map(|f| f.app.name.clone()).collect();
    let desc = match names.as_slice() {
        [one] => format!("Before removing {one}"),
        many => format!("Before removing {} apps", many.len()),
    };
    blocking(move || {
        let r = restore_point::create(&desc).map_err(err)?;
        session.lock().unwrap().restore_point = r.ok;
        Ok(r)
    })
    .await?
}

#[tauri::command]
pub async fn run_uninstaller(st: St<'_>, index: usize, quiet: bool) -> Res<uninstall::Outcome> {
    let (app, all) = {
        let s = st.session.lock().unwrap();
        (s.apps.get(index).ok_or("No such app.")?.app.clone(), s.apps.clone())
    };
    st.stop_waiting.store(false, Ordering::SeqCst);
    let stop = st.stop_waiting.clone();
    blocking(move || {
        // Survives a restart triggered by the uninstaller.
        store::set_pending(&all).map_err(err)?;
        uninstall::run(&app, quiet, &stop).map_err(err)
    })
    .await?
}

#[tauri::command]
pub fn stop_waiting(st: St<'_>) {
    st.stop_waiting.store(true, Ordering::SeqCst);
}

#[derive(Clone, Serialize)]
struct Progress {
    label: String,
    percent: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Found {
    items: Vec<Leftover>,
    running: Vec<String>,
}

#[tauri::command]
pub async fn scan(app: AppHandle, st: St<'_>, indices: Vec<usize>, mode: ScanMode) -> Res<Found> {
    st.cancel_scan.store(false, Ordering::SeqCst);
    let (cancel, session) = (st.cancel_scan.clone(), st.session.clone());
    blocking(move || {
        let fps: Vec<Fingerprint> = {
            let s = session.lock().unwrap();
            indices.iter().filter_map(|&i| s.apps.get(i).cloned()).collect()
        };
        let installed = inventory_all();
        let n = fps.len().max(1);
        let mut items: Vec<Leftover> = Vec::new();
        let mut running = Vec::new();
        for (i, fp) in fps.into_iter().enumerate() {
            let name = fp.app.name.clone();
            for (_, p) in uninstall::running_from(&fp.dirs) {
                if !running.contains(&p) {
                    running.push(p);
                }
            }
            let h = app.clone();
            let found = scan::run(fp, &installed, mode, &cancel, &move |label, pct| {
                let label = if n > 1 { format!("{name}: {label}") } else { label.to_string() };
                let _ = h.emit("scan", Progress { label, percent: (i * 100 + pct) / n });
            });
            for l in found {
                let dup = items.iter().any(|o| o.kind == l.kind && o.path.eq_ignore_ascii_case(&l.path) && o.value == l.value);
                if !dup {
                    items.push(l);
                }
            }
        }
        for (i, l) in items.iter_mut().enumerate() {
            l.id = i as u32;
        }
        session.lock().unwrap().found = items.clone();
        Found { items, running }
    })
    .await
}

#[tauri::command]
pub fn cancel_scan(st: St<'_>) {
    st.cancel_scan.store(true, Ordering::SeqCst);
}

#[tauri::command]
pub fn reveal_item(st: St<'_>, id: u32) -> Res<()> {
    let l = {
        let s = st.session.lock().unwrap();
        s.found.iter().find(|l| l.id == id).cloned().ok_or("No such item.")?
    };
    match l.kind {
        k if k.is_file() => shell::reveal(&l.path),
        Kind::Service => shell::open_key(&format!("HKLM\\SYSTEM\\CurrentControlSet\\Services\\{}", l.path)),
        Kind::Task => shell::launch_tool("tasks"),
        _ => shell::open_key(&l.path),
    }
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Removed {
    removed: u32,
    failed: u32,
    restart: u32,
    freed: u64,
    backups: Vec<String>,
    results: Vec<remove::ItemResult>,
}

#[tauri::command]
pub async fn remove_items(
    app: AppHandle,
    st: St<'_>,
    ids: Vec<u32>,
    method: DeleteMethod,
    close_running: bool,
) -> Res<Removed> {
    let session = st.session.clone();
    blocking(move || {
        let (fps, found, forced, restore) = {
            let s = session.lock().unwrap();
            (s.apps.clone(), s.found.clone(), s.forced, s.restore_point)
        };
        let installed = inventory_all();
        let mut total = Removed::default();
        let mut taken: Vec<u32> = Vec::new();
        for fp in fps {
            // `taken` keeps two apps with the same name from sharing items.
            let items: Vec<Leftover> = found
                .iter()
                .filter(|l| l.app == fp.app.name && ids.contains(&l.id) && !taken.contains(&l.id))
                .cloned()
                .collect();
            taken.extend(items.iter().map(|l| l.id));
            if close_running && !items.is_empty() {
                for (pid, _) in uninstall::running_from(&fp.dirs) {
                    let _ = uninstall::stop_process(pid);
                }
            }
            let others: Vec<String> = installed
                .iter()
                .filter(|a| !a.id.eq_ignore_ascii_case(&fp.app.id))
                // Hidden components registered in this app's own folder go with it.
                .filter(|a| !(a.hidden && claimed_dirs(a).iter().any(|d| fp.dirs.iter().any(|o| util::within(d, o)))))
                .flat_map(claimed_dirs)
                .collect();
            let h = app.clone();
            let s = remove::run(&fp.app.name, &items, method, &others, &move |n, of, what| {
                let _ = h.emit("remove", Progress { label: what.to_string(), percent: n * 100 / of.max(1) });
            })
            .map_err(err)?;
            let _ = store::add_history(store::HistoryEntry {
                time: util::now_secs(),
                app: fp.app.name.clone(),
                version: fp.app.version.clone(),
                publisher: fp.app.publisher.clone(),
                forced,
                removed: s.removed + s.restart,
                failed: s.failed,
                freed: s.freed,
                backup_id: s.backup_id.clone(),
                restore_point: restore,
            });
            total.removed += s.removed;
            total.failed += s.failed;
            total.restart += s.restart;
            total.freed += s.freed;
            total.backups.extend(s.backup_id);
            total.results.extend(s.results);
        }
        store::clear_pending();
        Ok(total)
    })
    .await?
}

/// `keep_pending`: a restart is due and the scan should be offered again.
#[tauri::command]
pub fn end_session(st: St<'_>, keep_pending: bool) {
    *st.session.lock().unwrap() = Session::default();
    if !keep_pending {
        store::clear_pending();
    }
}

// ------------------------------------------------------- history and backups

#[tauri::command]
pub fn history() -> Vec<store::HistoryEntry> {
    store::history()
}

#[tauri::command]
pub fn clear_history() -> Res<()> {
    store::clear_history().map_err(err)
}

#[tauri::command]
pub async fn backups() -> Res<Vec<backup::Manifest>> {
    blocking(backup::list).await
}

#[tauri::command]
pub async fn restore_backup(id: String) -> Res<backup::RestoreReport> {
    blocking(move || backup::restore(&id)).await?.map_err(err)
}

#[tauri::command]
pub async fn delete_backup(id: String) -> Res<()> {
    blocking(move || backup::delete(&id)).await?.map_err(err)
}

#[tauri::command]
pub async fn restore_points() -> Res<Vec<restore_point::RestorePoint>> {
    blocking(restore_point::list).await
}

#[tauri::command]
pub fn open_restore_wizard() -> Res<()> {
    shell::launch_tool("restore")
}

// ------------------------------------------------------------------- tools

#[tauri::command]
pub async fn startup_list() -> Res<Vec<startup::StartupItem>> {
    blocking(startup::list).await
}

#[tauri::command]
pub async fn startup_toggle(id: String, on: bool) -> Res<()> {
    blocking(move || startup::set_enabled(&id, on)).await?.map_err(err)
}

#[tauri::command]
pub async fn startup_remove(id: String) -> Res<()> {
    blocking(move || startup::remove(&id)).await?.map_err(err)
}

#[tauri::command]
pub async fn junk_scan() -> Res<Vec<junk::JunkGroup>> {
    blocking(junk::scan).await
}

#[tauri::command]
pub async fn junk_clean(ids: Vec<String>) -> Res<(u64, u64)> {
    blocking(move || junk::clean(&ids)).await?.map_err(err)
}

#[tauri::command]
pub fn get_settings() -> store::Settings {
    store::settings()
}

#[tauri::command]
pub fn set_settings(settings: store::Settings) -> Res<()> {
    store::save_settings(&settings).map_err(err)
}

#[tauri::command]
pub fn launch_tool(id: String) -> Res<()> {
    shell::launch_tool(&id)
}

#[tauri::command]
pub fn pick_target(st: St<'_>) -> Option<hunter::Target> {
    hunter::under_cursor(&st.apps.lock().unwrap())
}
