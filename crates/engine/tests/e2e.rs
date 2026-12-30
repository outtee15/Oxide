//! Full life of an uninstall against a made-up app in the current user's
//! profile. Needs no administrator rights and cleans up after itself.

use std::fs;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use oxide_engine::fingerprint::{claimed_dirs, Fingerprint};
use oxide_engine::model::*;
use oxide_engine::util::folders;
use oxide_engine::*;
use winreg::HKCU;

const UN: &str = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
const RUN: &str = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run";

struct Fake {
    name: String,
    dir: PathBuf,
    data: PathBuf,
}

impl Fake {
    fn install(name: &str) -> Fake {
        let f = Fake {
            name: name.into(),
            dir: PathBuf::from(format!("{}\\{name}", folders().user_programs)),
            data: PathBuf::from(format!("{}\\{name}", folders().roaming)),
        };
        fs::create_dir_all(f.dir.join("lib")).unwrap();
        fs::create_dir_all(&f.data).unwrap();
        let exe = std::env::current_exe().unwrap();
        let fixture = exe.parent().unwrap().parent().unwrap().join("examples\\fixture.exe");
        fs::copy(&fixture, f.dir.join("uninstall.exe")).unwrap();
        fs::write(f.dir.join("app.exe"), b"MZ").unwrap();
        fs::write(f.dir.join("lib\\left.dll"), vec![7u8; 5000]).unwrap();
        fs::write(f.data.join("settings.json"), b"{\"a\":1}").unwrap();

        let (k, _) = HKCU.create_subkey(format!("{UN}\\{name}")).unwrap();
        k.set_value("DisplayName", &format!("{name} 1.2.3")).unwrap();
        k.set_value("Publisher", &"Oxide Test Works").unwrap();
        k.set_value("InstallLocation", &f.dir.to_string_lossy().into_owned()).unwrap();
        k.set_value("DisplayIcon", &format!("{},0", f.dir.join("app.exe").display())).unwrap();
        k.set_value(
            "UninstallString",
            &format!(
                "\"{}\" --uninstall \"{}\" \"HKCU\\{UN}\\{name}\"",
                f.dir.join("uninstall.exe").display(),
                f.dir.display()
            ),
        )
        .unwrap();
        let (k, _) = HKCU.create_subkey(format!("SOFTWARE\\{name}\\Recent")).unwrap();
        k.set_value("file", &"C:\\x.txt").unwrap();
        let (k, _) = HKCU.create_subkey(RUN).unwrap();
        k.set_value(name, &format!("\"{}\" --tray", f.dir.join("app.exe").display())).unwrap();
        let (k, _) = HKCU
            .create_subkey(format!("SOFTWARE\\Classes\\{}.Doc\\shell\\open\\command", name.replace(' ', "")))
            .unwrap();
        k.set_value("", &format!("\"{}\" \"%1\"", f.dir.join("app.exe").display())).unwrap();
        f
    }

    fn app(&self) -> App {
        inventory::find(&format!("HKCU\\{UN}\\{}", self.name)).expect("registered")
    }

    fn class(&self) -> String {
        format!("HKCU\\SOFTWARE\\Classes\\{}.Doc", self.name.replace(' ', ""))
    }

    fn intact(&self) -> bool {
        self.dir.join("app.exe").exists()
            && self.dir.join("lib\\left.dll").exists()
            && self.data.join("settings.json").exists()
            && reg::exists(&format!("HKCU\\SOFTWARE\\{}", self.name))
            && reg::exists(&self.class())
            && reg::value_exists(&format!("HKCU\\{RUN}"), &self.name)
            && reg::exists(&format!("HKCU\\{UN}\\{}", self.name))
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
        let _ = fs::remove_dir_all(&self.data);
        let _ = reg::delete_key(&format!("HKCU\\SOFTWARE\\{}", self.name));
        let _ = reg::delete_key(&self.class());
        let _ = reg::delete_key(&format!("HKCU\\{UN}\\{}", self.name));
        let _ = reg::delete_value(&format!("HKCU\\{RUN}"), &self.name);
    }
}

fn use_test_store() {
    let d = std::env::temp_dir().join("oxide-e2e-store");
    std::env::set_var("OXIDE_DATA_DIR", d);
}

fn others(skip: &App) -> (Vec<App>, Vec<String>) {
    let all = inventory::list();
    let dirs = all.iter().filter(|a| a.id != skip.id).flat_map(claimed_dirs).collect();
    (all, dirs)
}

fn has(found: &[Leftover], path: &str) -> bool {
    found.iter().any(|l| l.path.eq_ignore_ascii_case(path))
}

#[test]
fn uninstall_scan_remove_restore() {
    use_test_store();
    let app = Fake::install("Zorblax Notes");
    let pro = Fake::install("Zorblax Notes Pro");
    let a = app.app();
    assert_eq!(a.version, "");
    let fp = Fingerprint::capture(&a, &inventory::list());
    assert_eq!(fp.dirs, vec![app.dir.to_string_lossy().to_lowercase()]);
    assert!(fp.exes.contains(&"app.exe".to_string()));

    // The first process exits at once; the real work happens 1.5 s later in a
    // copy. Returning early here would scan a half-removed app.
    let t = Instant::now();
    let out = uninstall::run(&a, false, &AtomicBool::new(false)).unwrap();
    assert!(t.elapsed() >= Duration::from_millis(1400), "did not wait for the whole tree");
    assert!(!out.still_installed, "{out:?}");
    assert!(!app.dir.join("app.exe").exists());

    let go = AtomicBool::new(false);
    let (all, dirs) = others(&a);
    let scan = |m| scan::run(fp.clone(), &all, m, &go, &|_, _| {});
    let (safe, moderate, advanced) = (scan(ScanMode::Safe), scan(ScanMode::Moderate), scan(ScanMode::Advanced));
    let key = "HKCU\\SOFTWARE\\Zorblax Notes";
    assert!(has(&safe, &app.dir.to_string_lossy()));
    assert!(has(&safe, &format!("HKCU\\{RUN}")));
    assert!(!has(&safe, &app.data.to_string_lossy()), "safe mode must not use names alone");
    for p in [app.dir.to_str().unwrap(), app.data.to_str().unwrap(), key, &app.class()] {
        assert!(has(&moderate, p), "moderate missed {p}");
    }
    assert!(safe.len() <= moderate.len() && moderate.len() <= advanced.len());
    // The neighbour must never show up, in any mode.
    for l in &advanced {
        assert!(!l.path.contains("Notes Pro") && !l.path.contains("NotesPro"), "claimed neighbour: {l:?}");
        assert!(l.value.as_deref() != Some("Zorblax Notes Pro"));
        assert!(!(l.selected && l.confidence == Confidence::Possible));
    }

    let sum = remove::run("Zorblax Notes", &moderate, DeleteMethod::Vault, &dirs, &|_, _, _| {}).unwrap();
    assert_eq!((sum.failed, sum.restart), (0, 0), "{:?}", sum.results);
    assert_eq!(sum.removed as usize, moderate.len());
    assert!(!app.dir.exists() && !app.data.exists() && !reg::exists(key) && !reg::exists(&app.class()));
    assert!(!reg::value_exists(&format!("HKCU\\{RUN}"), "Zorblax Notes"));
    assert!(pro.intact(), "the neighbour was damaged");

    let id = sum.backup_id.unwrap();
    assert!(backup::list().iter().any(|b| b.id == id && b.size > 5000));
    let rep = backup::restore(&id).unwrap();
    assert!(rep.problems.is_empty(), "{:?}", rep.problems);
    assert_eq!(fs::read(app.dir.join("lib\\left.dll")).unwrap(), vec![7u8; 5000]);
    assert_eq!(fs::read(app.data.join("settings.json")).unwrap(), b"{\"a\":1}");
    assert!(reg::exists("HKCU\\SOFTWARE\\Zorblax Notes\\Recent") && reg::exists(&app.class()));
    assert!(reg::value_exists(&format!("HKCU\\{RUN}"), "Zorblax Notes"));
    backup::delete(&id).unwrap();
}

#[test]
fn cancelled_uninstall_is_reported_and_neighbours_block_removal() {
    use_test_store();
    let f = Fake::install("Quuxifier Tool");
    let mut a = f.app();
    // No arguments: exits with code 1 and removes nothing, like Cancel.
    a.uninstall_string = format!("{}", f.dir.join("uninstall.exe").display());
    let out = uninstall::run(&a, false, &AtomicBool::new(false)).unwrap();
    assert!(out.still_installed && out.exit_code == 1 && !out.message.is_empty());
    assert!(f.intact());

    // A forged item list cannot get past the guard.
    let forge = |kind, path: String, value: Option<&str>| Leftover {
        id: 0, kind, path, value: value.map(Into::into), reason: String::new(),
        confidence: Confidence::Certain, selected: true, size: 0, files: 0, app: String::new(),
    };
    let own = vec![f.dir.to_string_lossy().to_lowercase()];
    let items = [
        forge(Kind::Folder, f.dir.to_string_lossy().into_owned(), None),
        forge(Kind::Folder, folders().user_programs.clone(), None),
        forge(Kind::Folder, folders().documents.clone(), None),
        forge(Kind::RegKey, "HKCU\\SOFTWARE\\Microsoft".into(), None),
        forge(Kind::RegValue, "HKCU\\Control Panel\\Desktop".into(), Some("Wallpaper")),
        forge(Kind::Service, "Winmgmt".into(), None),
        forge(Kind::Task, "\\Microsoft\\Windows\\Defrag\\ScheduledDefrag".into(), None),
    ];
    for m in [DeleteMethod::Vault, DeleteMethod::Permanent] {
        let s = remove::run("forged", &items, m, &own, &|_, _, _| {}).unwrap();
        assert_eq!((s.removed, s.failed as usize), (0, items.len()), "{:?}", s.results);
    }
    assert!(f.intact());
}

#[test]
fn files_in_use_and_junctions() {
    use_test_store();
    let f = Fake::install("Wibblestorm Player");
    let outside = std::env::temp_dir().join("oxide-outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("precious.txt"), b"keep").unwrap();
    let link = f.dir.join("link");
    std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J", link.to_str().unwrap(), outside.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(link.exists());
    // Share mode 0: nobody else may open, move or delete it.
    let held = fs::OpenOptions::new().read(true).share_mode(0).open(f.dir.join("lib\\left.dll")).unwrap();

    let a = f.app();
    let (all, dirs) = others(&a);
    let fp = Fingerprint::capture(&a, &all);
    let found = scan::run(fp, &all, ScanMode::Safe, &AtomicBool::new(false), &|_, _| {});
    let folder: Vec<Leftover> = found.into_iter().filter(|l| l.kind == Kind::Folder).collect();
    let s = remove::run("Wibblestorm", &folder, DeleteMethod::Vault, &dirs, &|_, _, _| {}).unwrap();
    // Without elevation the leftover file cannot be queued for the next boot.
    assert_eq!(s.removed, 0);
    assert!(s.results.iter().any(|r| r.message.contains("in use") || r.status == "restart"), "{:?}", s.results);
    assert!(f.dir.join("lib\\left.dll").exists());
    drop(held);
    // What did move is on record and comes back.
    if let Some(id) = s.backup_id {
        backup::restore(&id).unwrap();
        backup::delete(&id).unwrap();
    }
    assert!(f.dir.join("app.exe").exists());

    let s = remove::run("Wibblestorm", &folder, DeleteMethod::Permanent, &dirs, &|_, _, _| {}).unwrap();
    assert_eq!(s.removed, 1, "{:?}", s.results);
    assert!(!f.dir.exists());
    assert_eq!(fs::read(outside.join("precious.txt")).unwrap(), b"keep", "followed a junction!");
    let _ = fs::remove_dir_all(outside);
    let _ = Path::new("");
}
