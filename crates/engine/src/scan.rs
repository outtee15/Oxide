//! Leftover scanner. Reads only; nothing here changes the system.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use windows::core::{Interface, PCWSTR};
use windows::Win32::System::Com::*;
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};

use crate::fingerprint::{squash, Fingerprint, Hit, Matcher};
use crate::guard;
use crate::inventory;
use crate::model::*;
use crate::reg;
use crate::util::*;

pub struct Scan<'a> {
    m: Matcher,
    mode: ScanMode,
    cancel: &'a AtomicBool,
    progress: &'a dyn Fn(&str, usize),
    out: Vec<Leftover>,
    seen: HashSet<String>,
}

const CV: &str = "Microsoft\\Windows\\CurrentVersion";
const SERVICES: &str = "HKLM\\SYSTEM\\CurrentControlSet\\Services";

/// Find what `fp`'s app left behind. `installed` is the current inventory; the
/// app itself is ignored if it is still listed.
pub fn run(
    fp: Fingerprint,
    installed: &[App],
    mode: ScanMode,
    cancel: &AtomicBool,
    progress: &dyn Fn(&str, usize),
) -> Vec<Leftover> {
    let others: Vec<App> = installed
        .iter()
        .filter(|a| !a.id.eq_ignore_ascii_case(&fp.app.id))
        .cloned()
        .collect();
    let mut s = Scan {
        m: Matcher::new(fp, &others),
        mode,
        cancel,
        progress,
        out: Vec::new(),
        seen: HashSet::new(),
    };
    let com = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }.is_ok();

    type Step<'a> = (&'static str, ScanMode, fn(&mut Scan<'a>));
    let steps: [Step; 15] = [
        ("Install folder", ScanMode::Safe, Scan::install_dirs),
        ("Uninstall entry", ScanMode::Safe, Scan::uninstall_entry),
        ("Program folders", ScanMode::Safe, Scan::program_folders),
        ("App data", ScanMode::Safe, Scan::app_data),
        ("Shortcuts", ScanMode::Safe, Scan::shortcuts),
        ("Software keys", ScanMode::Safe, Scan::software_keys),
        ("Startup entries", ScanMode::Safe, Scan::startup),
        ("Services", ScanMode::Safe, Scan::services),
        ("Scheduled tasks", ScanMode::Safe, Scan::tasks),
        ("App paths", ScanMode::Safe, Scan::app_paths),
        ("Shared values", ScanMode::Safe, Scan::shared_values),
        ("PATH variable", ScanMode::Safe, Scan::path_env),
        ("File types and COM classes", ScanMode::Moderate, Scan::classes),
        ("Installer records", ScanMode::Advanced, Scan::installer_records),
        ("Personal folders", ScanMode::Advanced, Scan::personal),
    ];
    let total = steps.len();
    for (i, (label, min, f)) in steps.into_iter().enumerate() {
        if s.cancel.load(Ordering::SeqCst) {
            break;
        }
        (s.progress)(label, i * 100 / total);
        if mode >= min {
            f(&mut s);
        }
    }
    if com {
        unsafe { CoUninitialize() };
    }
    (s.progress)("Measuring", 98);
    s.finish()
}

impl Scan<'_> {
    // ------------------------------------------------------------ results

    fn finish(mut self) -> Vec<Leftover> {
        // Drop anything already covered by a parent that is also listed.
        let folders: Vec<(String, Confidence)> = self
            .out
            .iter()
            .filter(|l| l.kind == Kind::Folder)
            .map(|l| (norm(&l.path), l.confidence))
            .collect();
        let keys: Vec<(String, Confidence)> = self
            .out
            .iter()
            .filter(|l| l.kind == Kind::RegKey)
            .map(|l| (l.path.to_lowercase(), l.confidence))
            .collect();
        self.out.retain(|l| {
            let (p, set) = match l.kind {
                k if k.is_file() => (norm(&l.path), &folders),
                Kind::RegKey => (l.path.to_lowercase(), &keys),
                _ => return true,
            };
            !set.iter().any(|(o, c)| *o != p && within(&p, o) && *c >= l.confidence)
        });
        self.out.sort_by(|a, b| {
            (a.kind.is_file(), b.confidence, a.path.to_lowercase())
                .cmp(&(b.kind.is_file(), a.confidence, b.path.to_lowercase()))
        });
        for (i, l) in self.out.iter_mut().enumerate() {
            l.id = i as u32;
            if l.kind.is_file() && !self.cancel.load(Ordering::SeqCst) {
                (l.size, l.files) = measure(Path::new(&l.path));
            }
        }
        self.out
    }

    fn push(&mut self, kind: Kind, path: String, value: Option<String>, reason: String, c: Confidence) {
        if !self.mode.admits(c) {
            return;
        }
        let ok = match kind {
            k if k.is_file() => guard::check_path(&path, k, &self.m.other_dirs),
            Kind::RegKey => guard::check_key(&path),
            Kind::RegValue => guard::check_value(&path, value.as_deref().unwrap_or("")),
            Kind::PathEntry => guard::check_path_entry(&path, value.as_deref().unwrap_or("")),
            Kind::Task => guard::check_task(&path),
            _ => Ok(()),
        };
        if ok.is_err() {
            return;
        }
        let key = format!(
            "{}|{}",
            if kind.is_file() { norm(&path) } else { path.to_lowercase() },
            value.as_deref().unwrap_or("").to_lowercase()
        );
        if !self.seen.insert(key) {
            // Found twice: keep the stronger evidence.
            if let Some(e) = self.out.iter_mut().find(|l| {
                l.kind == kind && l.path.eq_ignore_ascii_case(&path) && l.value == value && l.confidence < c
            }) {
                e.confidence = c;
                e.reason = reason;
                e.selected = c > Confidence::Possible;
            }
            return;
        }
        self.out.push(Leftover {
            id: 0,
            kind,
            path,
            value,
            reason,
            confidence: c,
            selected: c > Confidence::Possible,
            size: 0,
            files: 0,
            app: self.m.fp.app.name.clone(),
        });
    }

    fn grade(&self, h: Hit, under_publisher: bool) -> (Confidence, &'static str) {
        match h {
            Hit::Exact if self.m.fp.names.iter().all(|n| n.len() <= 3) && !under_publisher => {
                (Confidence::Possible, "Same short name as the app")
            }
            Hit::Exact => (Confidence::Strong, "Named after the app"),
            Hit::Alias if under_publisher => (Confidence::Strong, "Named after the app, in its publisher's folder"),
            Hit::Alias => (Confidence::Possible, "Name resembles the app"),
            Hit::Fuzzy if under_publisher => (Confidence::Strong, "Contains the app's name, in its publisher's folder"),
            Hit::Fuzzy => (Confidence::Possible, "Contains the app's name"),
        }
    }

    // -------------------------------------------------------------- files

    fn install_dirs(&mut self) {
        for d in self.m.fp.dirs.clone() {
            if Path::new(&d).exists() {
                let kind = if Path::new(&d).is_dir() { Kind::Folder } else { Kind::File };
                self.push(kind, display_path(&d), None, "The app's install folder".into(), Confidence::Certain);
            }
            // An emptied publisher folder above it.
            let up = parent(&d).to_string();
            if !Path::new(&d).exists() && self.m.is_publisher(file_name(&up)) && is_empty_tree(Path::new(&up)) {
                self.push(Kind::Folder, display_path(&up), None, "Empty publisher folder".into(), Confidence::Strong);
            }
        }
        for d in self.m.fp.loose_dirs.clone() {
            if Path::new(&d).is_dir() {
                self.push(
                    Kind::Folder,
                    display_path(&d),
                    None,
                    "Registered install folder, but it may be shared. Check the contents".into(),
                    Confidence::Possible,
                );
            }
        }
    }

    fn program_folders(&mut self) {
        let f = folders();
        for root in [&f.program_files, &f.program_files_x86, &f.common_files, &f.common_files_x86, &f.user_programs] {
            self.walk_root(Path::new(root));
        }
    }

    fn app_data(&mut self) {
        let f = folders();
        for root in [&f.roaming, &f.local, &f.local_low, &f.program_data] {
            self.walk_root(Path::new(root));
        }
        let vs = PathBuf::from(format!("{}\\VirtualStore", f.local));
        for d in list_dirs(&vs) {
            self.walk_root(&d);
        }
        for d in list_dirs(Path::new(&format!("{}\\Temp", f.local))) {
            if self.m.hit(&name_of(&d)) == Some(Hit::Exact) {
                self.push(Kind::Folder, show(&d), None, "Temporary files named after the app".into(), Confidence::Strong);
            }
        }
        // AppData\Local\CrashDumps\app.exe.1234.dmp
        if let Ok(rd) = std::fs::read_dir(format!("{}\\CrashDumps", f.local)) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_lowercase();
                if n.ends_with(".dmp") && self.m.fp.exes.iter().any(|x| x.len() > 7 && n.starts_with(&format!("{x}."))) {
                    self.push(Kind::File, show(&e.path()), None, "Crash report from the app".into(), Confidence::Strong);
                }
            }
        }
        if !self.m.fp.app.package_family.is_empty() {
            let d = format!("{}\\Packages\\{}", f.local, self.m.fp.app.package_family);
            if Path::new(&d).is_dir() {
                self.push(Kind::Folder, d, None, "The app's package data".into(), Confidence::Certain);
            }
        }
    }

    /// Look at `root\X` and, for publisher folders, `root\Publisher\X`.
    fn walk_root(&mut self, root: &Path) {
        for d in list_dirs(root) {
            if self.cancel.load(Ordering::SeqCst) {
                return;
            }
            let n = name_of(&d);
            if self.m.is_publisher(&n) && (self.m.publisher_shared() || self.m.hit(&n).is_none() || has_dirs(&d)) {
                self.publisher_dir(&d);
                continue;
            }
            if let Some(h) = self.m.hit(&n) {
                let (c, why) = self.grade(h, false);
                self.push(Kind::Folder, show(&d), None, why.into(), c);
            } else if self.mode == ScanMode::Advanced {
                for sub in list_dirs(&d) {
                    if self.m.hit(&name_of(&sub)) == Some(Hit::Exact) {
                        self.push(
                            Kind::Folder,
                            show(&sub),
                            None,
                            format!("Named after the app, inside {n}"),
                            Confidence::Possible,
                        );
                    }
                }
            }
        }
    }

    fn publisher_dir(&mut self, d: &Path) {
        let subs = list_dirs(d);
        let mut matched = 0;
        let mut found = Vec::new();
        for s in &subs {
            if let Some(h) = self.m.hit(&name_of(s)) {
                let (c, why) = self.grade(h, true);
                found.push((show(s), c, why));
                matched += 1;
            }
        }
        let n = name_of(d);
        let own_name = self.m.fp.names.contains(&squash(&n));
        let loose_files = std::fs::read_dir(d)
            .map(|r| r.flatten().any(|e| e.file_type().is_ok_and(|t| !t.is_dir())))
            .unwrap_or(true);
        let alone = !self.m.publisher_shared();
        if alone && own_name {
            // Publisher and product share one name ("Discord" by Discord Inc.).
            self.push(Kind::Folder, show(d), None, "Named after the app".into(), Confidence::Strong);
        } else if alone && matched == subs.len() && !loose_files {
            let why = if matched == 0 { "Empty publisher folder" } else { "Publisher folder holding only this app" };
            self.push(Kind::Folder, show(d), None, why.into(), Confidence::Strong);
        } else {
            for (p, c, why) in found {
                self.push(Kind::Folder, p, None, why.into(), c);
            }
            if alone && self.mode == ScanMode::Advanced {
                self.push(
                    Kind::Folder,
                    show(d),
                    None,
                    "Publisher's folder. No other installed app from this publisher was found".into(),
                    Confidence::Possible,
                );
            }
        }
    }

    fn shortcuts(&mut self) {
        let f = folders();
        let quick = format!("{}\\Microsoft\\Internet Explorer\\Quick Launch", f.roaming);
        let steam_id = self.m.fp.app.uninstall_string.rsplit_once("steam://uninstall/").map(|(_, id)| id.trim().to_string());
        let roots = [
            (f.start_menu.clone(), 5),
            (f.common_start_menu.clone(), 5),
            (quick, 4),
            (f.desktop.clone(), 0),
            (f.common_desktop.clone(), 0),
        ];
        for (root, depth) in roots {
            let mut files = Vec::new();
            collect_links(Path::new(&root), depth, &mut files);
            for p in files {
                let stem = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("url")) {
                    let body = std::fs::read_to_string(&p).unwrap_or_default();
                    let ours = steam_id.as_ref().is_some_and(|id| {
                        body.lines().any(|l| l.trim().ends_with(&format!("steam://rungameid/{id}")))
                    });
                    if ours {
                        self.push(Kind::Shortcut, show(&p), None, "Shortcut to this game".into(), Confidence::Certain);
                    }
                    continue;
                }
                let Some((target, args)) = link_target(&p) else { continue };
                let t = norm(&target);
                // Squirrel shortcuts go through Update.exe --processStart.
                if self.m.owns(&t) || self.m.owns_command(&format!("\"{target}\" {args}")) {
                    self.push(Kind::Shortcut, show(&p), None, format!("Points to {target}"), Confidence::Certain);
                } else if !t.is_empty() && !Path::new(&t).exists() && self.m.hit(&stem) == Some(Hit::Exact) {
                    self.push(Kind::Shortcut, show(&p), None, "Broken shortcut named after the app".into(), Confidence::Strong);
                }
            }
            // Start menu folders that hold nothing but this app's shortcuts.
            if depth >= 5 {
                for d in list_dirs(Path::new(&format!("{root}\\Programs"))) {
                    let mut inside = Vec::new();
                    let only_links = only_links(&d, &mut inside, 0);
                    let all_ours = inside.iter().all(|p| {
                        let k = norm(&show(p));
                        self.out.iter().any(|l| l.kind == Kind::Shortcut && norm(&l.path) == k)
                    });
                    let named = self.m.hit(&name_of(&d)).is_some();
                    if only_links && all_ours && (named || !inside.is_empty()) {
                        self.push(Kind::Folder, show(&d), None, "Start menu folder for the app".into(), Confidence::Strong);
                    }
                }
            }
        }
    }

    fn personal(&mut self) {
        let f = folders();
        for root in [f.documents.clone(), format!("{}\\My Games", f.documents), f.saved_games.clone()] {
            for d in list_dirs(Path::new(&root)) {
                if matches!(self.m.hit(&name_of(&d)), Some(Hit::Exact)) {
                    self.push(
                        Kind::Folder,
                        show(&d),
                        None,
                        "May hold your own documents or saved games".into(),
                        Confidence::Possible,
                    );
                }
            }
        }
        for d in list_dirs(Path::new(&f.profile)) {
            let n = name_of(&d);
            if n.starts_with('.') && matches!(self.m.hit(&n), Some(Hit::Exact)) {
                self.push(Kind::Folder, show(&d), None, "Settings folder in your profile".into(), Confidence::Possible);
            }
        }
    }

    // ----------------------------------------------------------- registry

    fn uninstall_entry(&mut self) {
        let k = self.m.fp.app.registry_key.clone();
        if !k.is_empty() && reg::exists(&k) {
            self.push(Kind::RegKey, k, None, "The app's uninstall entry".into(), Confidence::Certain);
        }
        // Forced removals may leave one that points at the folder.
        for (root, _, _) in inventory::UNINSTALL_ROOTS {
            for sub in reg::subkeys(root) {
                let full = format!("{root}\\{sub}");
                let Some(a) = reg::open(&full) else { continue };
                let loc = norm(&reg::get(&a, "InstallLocation"));
                if !loc.is_empty() && self.m.fp.dirs.contains(&loc) {
                    self.push(Kind::RegKey, full, None, "Uninstall entry for this folder".into(), Confidence::Certain);
                }
            }
        }
    }

    fn software_keys(&mut self) {
        for root in [
            "HKCU\\SOFTWARE",
            "HKLM\\SOFTWARE",
            "HKLM\\SOFTWARE\\WOW6432Node",
            "HKCU\\SOFTWARE\\WOW6432Node",
            "HKCU\\SOFTWARE\\Classes\\VirtualStore\\MACHINE\\SOFTWARE",
            "HKCU\\SOFTWARE\\Classes\\VirtualStore\\MACHINE\\SOFTWARE\\WOW6432Node",
        ] {
            for n in reg::subkeys(root) {
                if self.cancel.load(Ordering::SeqCst) {
                    return;
                }
                let full = format!("{root}\\{n}");
                // Skips Microsoft, Classes, Policies and the rest up front.
                if guard::check_key(&full).is_err() {
                    continue;
                }
                if self.m.is_publisher(&n) {
                    self.publisher_key(&full);
                } else if let Some(h) = self.m.hit(&n) {
                    self.named_key(full, h, false);
                } else if self.mode == ScanMode::Advanced {
                    self.foreign_vendor(&full, &n);
                }
            }
        }
        if self.mode == ScanMode::Advanced {
            for hive in ["HKLM", "HKCU"] {
                let root = format!("{hive}\\SOFTWARE\\Microsoft\\Tracing");
                for n in reg::subkeys(&root) {
                    let exe = n.rsplit_once('_').map_or(n.as_str(), |(a, _)| a).to_lowercase();
                    if self.m.fp.exes.iter().any(|x| x.strip_suffix(".exe") == Some(&exe)) {
                        self.push(Kind::RegKey, format!("{root}\\{n}"), None, "Windows tracing key for the app's executable".into(), Confidence::Possible);
                    }
                }
            }
        }
    }

    fn named_key(&mut self, full: String, h: Hit, under_publisher: bool) {
        if let Some(v) = self.value_pointing_home(&full) {
            self.push(Kind::RegKey, full, None, format!("Named after the app, and its “{v}” value points to the install folder"), Confidence::Certain);
        } else {
            let (c, why) = self.grade(h, under_publisher);
            self.push(Kind::RegKey, full, None, why.into(), c);
        }
    }

    fn value_pointing_home(&self, full: &str) -> Option<String> {
        reg::strings(full)
            .into_iter()
            .find(|(_, d)| self.m.mentions(d) && (self.m.owns(&norm(d)) || self.m.owns(&norm(&exe_from_command(d)))))
            .map(|(n, _)| if n.is_empty() { "(Default)".into() } else { n })
    }

    fn publisher_key(&mut self, full: &str) {
        let subs = reg::subkeys(full);
        let hits: Vec<(String, Hit)> = subs.iter().filter_map(|s| self.m.hit(s).map(|h| (s.clone(), h))).collect();
        let alone = !self.m.publisher_shared();
        let own_name = self.m.fp.names.contains(&squash(file_name(full)));
        let bare = reg::value_names(full).is_empty();
        if alone && own_name {
            self.named_key(full.to_string(), Hit::Exact, false);
        } else if alone && bare && hits.len() == subs.len() {
            let why = if subs.is_empty() { "Empty publisher key" } else { "Publisher key holding only this app" };
            self.push(Kind::RegKey, full.into(), None, why.into(), Confidence::Strong);
        } else {
            for (s, h) in hits {
                self.named_key(format!("{full}\\{s}"), h, true);
            }
            if alone {
                self.push(
                    Kind::RegKey,
                    full.into(),
                    None,
                    "Publisher's key. No other installed app from this publisher was found".into(),
                    Confidence::Possible,
                );
            }
        }
    }

    /// Another vendor's key: only worth showing when a subkey both carries our
    /// name and points at our folder.
    fn foreign_vendor(&mut self, full: &str, vendor: &str) {
        for s in reg::subkeys(full) {
            if self.m.hit(&s) == Some(Hit::Exact) {
                let sub = format!("{full}\\{s}");
                let c = if self.value_pointing_home(&sub).is_some() { Confidence::Certain } else { Confidence::Possible };
                self.push(Kind::RegKey, sub, None, format!("Named after the app, under {vendor}"), c);
            }
        }
    }

    fn startup(&mut self) {
        for hive in ["HKCU", "HKLM"] {
            for wow in ["", "WOW6432Node\\"] {
                for leaf in ["Run", "RunOnce"] {
                    let key = format!("{hive}\\SOFTWARE\\{wow}{CV}\\{leaf}");
                    for (n, d) in reg::strings(&key) {
                        if !self.m.owns_command(&d) {
                            continue;
                        }
                        self.push(Kind::RegValue, key.clone(), Some(n.clone()), format!("Starts {}", exe_from_command(&d)), Confidence::Certain);
                        let approved = format!(
                            "{hive}\\SOFTWARE\\{CV}\\Explorer\\StartupApproved\\{}",
                            if wow.is_empty() { "Run" } else { "Run32" }
                        );
                        if reg::value_exists(&approved, &n) {
                            self.push(Kind::RegValue, approved, Some(n), "On/off state of that startup entry".into(), Confidence::Certain);
                        }
                    }
                }
            }
        }
    }

    fn services(&mut self) {
        for n in reg::subkeys(SERVICES) {
            let Some(k) = reg::open(&format!("{SERVICES}\\{n}")) else { continue };
            let image = reg::get(&k, "ImagePath");
            if image.is_empty() || guard::check_service(&n, &image).is_err() || !self.m.owns_command(&image) {
                continue;
            }
            // Types 1 and 2 are kernel and file system drivers.
            let driver = reg::get_u32(&k, "Type") <= 2;
            let label = Some(reg::get(&k, "DisplayName")).filter(|s| !s.is_empty() && !s.starts_with('@'));
            self.push(
                Kind::Service,
                n,
                label,
                format!("{} running {}", if driver { "Driver" } else { "Service" }, exe_from_command(&image)),
                if driver { Confidence::Possible } else { Confidence::Certain },
            );
        }
        for log in ["Application", "System"] {
            let root = format!("{SERVICES}\\EventLog\\{log}");
            for n in reg::subkeys(&root) {
                let Some(k) = reg::open(&format!("{root}\\{n}")) else { continue };
                let msg = reg::get(&k, "EventMessageFile");
                if msg.split(';').any(|p| self.m.owns(&norm(p))) {
                    self.push(Kind::RegKey, format!("{root}\\{n}"), None, "Event log source in the install folder".into(), Confidence::Certain);
                }
            }
        }
    }

    fn tasks(&mut self) {
        let root = PathBuf::from(system32("Tasks"));
        let mut stack = vec![root.clone()];
        while let Some(d) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&d) else { continue };
            for e in rd.flatten() {
                let p = e.path();
                let Ok(rel) = p.strip_prefix(&root) else { continue };
                let task = format!("\\{}", rel.to_string_lossy());
                if guard::check_task(&format!("{task}\\x")).is_err() {
                    continue;
                }
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                for cmd in task_commands(&p) {
                    if self.m.owns_command(&cmd) {
                        self.push(Kind::Task, task.clone(), None, format!("Runs {}", exe_from_command(&cmd)), Confidence::Certain);
                        break;
                    }
                }
            }
        }
    }

    fn app_paths(&mut self) {
        for hive in ["HKLM", "HKCU"] {
            for wow in ["", "WOW6432Node\\"] {
                let root = format!("{hive}\\SOFTWARE\\{wow}{CV}\\App Paths");
                for n in reg::subkeys(&root) {
                    let full = format!("{root}\\{n}");
                    if self.m.owns(&norm(&reg::default_of(&full))) {
                        self.push(Kind::RegKey, full, None, "Run-dialog alias for the app".into(), Confidence::Certain);
                    }
                }
            }
        }
    }

    fn shared_values(&mut self) {
        // Value names are paths.
        for (key, why) in [
            (format!("HKLM\\SOFTWARE\\{CV}\\SharedDLLs"), "Shared file counter in the install folder"),
            (format!("HKLM\\SOFTWARE\\WOW6432Node\\{CV}\\SharedDLLs"), "Shared file counter in the install folder"),
            (format!("HKLM\\SOFTWARE\\{CV}\\Installer\\Folders"), "Windows Installer's note of the install folder"),
            ("HKCU\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers".into(), "Compatibility setting for the app"),
            ("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers".into(), "Compatibility setting for the app"),
            ("HKCU\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store".into(), "Compatibility history for the app"),
            ("HKCU\\SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache".into(), "Cached display name of the app"),
        ] {
            for n in reg::value_names(&key) {
                let path = n.strip_suffix(".FriendlyAppName").or_else(|| n.strip_suffix(".ApplicationCompany")).unwrap_or(&n);
                if self.m.owns(&norm(path)) {
                    self.push(Kind::RegValue, key.clone(), Some(n), why.into(), Confidence::Certain);
                }
            }
        }
        let fw = format!("{SERVICES}\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules");
        for (n, d) in reg::strings(&fw) {
            let app = d.split('|').find_map(|p| p.strip_prefix("App=")).unwrap_or("");
            if self.m.owns(&norm(app)) {
                self.push(Kind::RegValue, fw.clone(), Some(n), format!("Firewall rule for {app}"), Confidence::Certain);
            }
        }
        for hive in ["HKLM", "HKCU"] {
            for wow in ["", "WOW6432Node\\"] {
                let key = format!("{hive}\\SOFTWARE\\{wow}RegisteredApplications");
                for (n, _) in reg::strings(&key) {
                    if self.m.hit(&n) == Some(Hit::Exact) {
                        self.push(Kind::RegValue, key.clone(), Some(n), "Listed as a default-app choice".into(), Confidence::Strong);
                    }
                }
                let root = format!("{hive}\\SOFTWARE\\{wow}Clients\\StartMenuInternet");
                for n in reg::subkeys(&root) {
                    let full = format!("{root}\\{n}");
                    if self.m.owns_command(&reg::default_of(&format!("{full}\\shell\\open\\command"))) {
                        self.push(Kind::RegKey, full, None, "Registered as a web browser".into(), Confidence::Certain);
                    }
                }
            }
        }
    }

    fn path_env(&mut self) {
        for key in guard::ENV_KEYS {
            let Some(k) = reg::open(key) else { continue };
            for entry in reg::get(&k, "Path").split(';') {
                if !entry.is_empty() && self.m.owns(&norm(entry)) {
                    self.push(Kind::PathEntry, key.into(), Some(entry.into()), "PATH entry for the install folder".into(), Confidence::Certain);
                }
            }
        }
    }

    fn classes(&mut self) {
        if self.m.fp.dirs.is_empty() {
            return;
        }
        for base in ["HKLM\\SOFTWARE\\Classes", "HKCU\\SOFTWARE\\Classes"] {
            for n in reg::subkeys(base) {
                if self.cancel.load(Ordering::SeqCst) {
                    return;
                }
                let full = format!("{base}\\{n}");
                if n.starts_with('.') || guard::check_key(&full).is_err() {
                    continue;
                }
                if self.m.owns_command(&reg::default_of(&format!("{full}\\shell\\open\\command"))) {
                    self.push(Kind::RegKey, full, None, "File type or link handler that opens the app".into(), Confidence::Certain);
                }
            }
            for n in reg::subkeys(&format!("{base}\\Applications")) {
                let full = format!("{base}\\Applications\\{n}");
                if self.m.owns_command(&reg::default_of(&format!("{full}\\shell\\open\\command"))) {
                    self.push(Kind::RegKey, full, None, "“Open with” entry for the app".into(), Confidence::Certain);
                }
            }
            let mut ours: HashSet<String> = HashSet::new();
            for wow in ["", "WOW6432Node\\"] {
                let root = format!("{base}\\{wow}CLSID");
                for id in reg::subkeys(&root) {
                    let full = format!("{root}\\{id}");
                    let hit = ["InprocServer32", "LocalServer32"].iter().any(|s| {
                        let d = reg::default_of(&format!("{full}\\{s}"));
                        !d.is_empty() && self.m.owns_command(&d)
                    });
                    if hit {
                        ours.insert(id.to_lowercase());
                        self.push(Kind::RegKey, full, None, "COM class served from the install folder".into(), Confidence::Certain);
                    }
                }
            }
            for holder in ["*", "Directory", "Directory\\Background", "Folder", "Drive", "AllFilesystemObjects"] {
                for h in ["ContextMenuHandlers", "PropertySheetHandlers", "DragDropHandlers", "CopyHookHandlers"] {
                    let root = format!("{base}\\{holder}\\shellex\\{h}");
                    for n in reg::subkeys(&root) {
                        let full = format!("{root}\\{n}");
                        if ours.contains(&n.to_lowercase()) || ours.contains(&reg::default_of(&full).to_lowercase()) {
                            self.push(Kind::RegKey, full, None, "Explorer menu extension of the app".into(), Confidence::Certain);
                        }
                    }
                }
                let root = format!("{base}\\{holder}\\shell");
                for n in reg::subkeys(&root) {
                    let full = format!("{root}\\{n}");
                    if self.m.owns_command(&reg::default_of(&format!("{full}\\command"))) {
                        self.push(Kind::RegKey, full, None, "Explorer menu command of the app".into(), Confidence::Certain);
                    }
                }
            }
            if self.mode == ScanMode::Advanced {
                let root = format!("{base}\\TypeLib");
                for id in reg::subkeys(&root) {
                    let full = format!("{root}\\{id}");
                    let hit = reg::subkeys(&full).iter().any(|v| {
                        ["0\\win32", "0\\win64"].iter().any(|a| {
                            let d = reg::default_of(&format!("{full}\\{v}\\{a}"));
                            self.m.mentions(&d) && self.m.owns(&norm(&d))
                        })
                    });
                    if hit {
                        self.push(Kind::RegKey, full, None, "Type library in the install folder".into(), Confidence::Certain);
                    }
                }
            }
        }
    }

    /// Windows Installer's own records of an MSI product that is already gone.
    fn installer_records(&mut self) {
        let code = self.m.fp.app.product_code.clone();
        if code.is_empty() || reg::exists(&self.m.fp.app.registry_key) {
            return;
        }
        let Some(packed) = pack_guid(&code) else { return };
        let mut keys = vec![
            format!("HKLM\\SOFTWARE\\Classes\\Installer\\Products\\{packed}"),
            format!("HKLM\\SOFTWARE\\Classes\\Installer\\Features\\{packed}"),
        ];
        let ud = format!("HKLM\\SOFTWARE\\{CV}\\Installer\\UserData");
        for sid in reg::subkeys(&ud) {
            keys.push(format!("{ud}\\{sid}\\Products\\{packed}"));
        }
        for k in keys {
            if reg::exists(&k) {
                self.push(Kind::RegKey, k, None, "Windows Installer record of the removed product".into(), Confidence::Possible);
            }
        }
    }
}

// -------------------------------------------------------------------- helpers

/// `{12345678-9ABC-DEF0-1234-56789ABCDEF0}` in Windows Installer's shuffled form.
pub fn pack_guid(g: &str) -> Option<String> {
    if !inventory::is_guid(g) {
        return None;
    }
    let p: Vec<&str> = g[1..37].split('-').collect();
    let rev = |s: &str| s.chars().rev().collect::<String>();
    let swap = |s: &str| {
        s.as_bytes().chunks(2).map(|c| format!("{}{}", c[1] as char, c[0] as char)).collect::<String>()
    };
    Some(format!("{}{}{}{}{}", rev(p[0]), rev(p[1]), rev(p[2]), swap(p[3]), swap(p[4])).to_uppercase())
}

/// Give a normalised (lower-case) path its real casing back.
fn display_path(p: &str) -> String {
    std::fs::canonicalize(p)
        .map(|r| clean_path(&r.to_string_lossy()))
        .ok()
        .filter(|r| r.to_lowercase() == p)
        .unwrap_or_else(|| p.to_string())
}

fn show(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn name_of(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Real subfolders only: links and junctions are never entered or listed.
fn list_dirs(p: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(p)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir() && !is_reparse(p))
                .collect()
        })
        .unwrap_or_default()
}

fn has_dirs(p: &Path) -> bool {
    !list_dirs(p).is_empty()
}

fn is_empty_tree(p: &Path) -> bool {
    p.is_dir() && !is_reparse(p) && measure(p).1 == 0
}

fn collect_links(d: &Path, depth: u32, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(d) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            if depth > 0 && !is_reparse(&p) {
                collect_links(&p, depth - 1, out);
            }
        } else if p.extension().is_some_and(|x| x.eq_ignore_ascii_case("lnk") || x.eq_ignore_ascii_case("url")) {
            out.push(p);
        }
    }
}

/// True if the folder holds only shortcuts (and desktop.ini), collecting them.
fn only_links(d: &Path, out: &mut Vec<PathBuf>, depth: u32) -> bool {
    let Ok(rd) = std::fs::read_dir(d) else { return false };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            if depth > 3 || is_reparse(&p) || !only_links(&p, out, depth + 1) {
                return false;
            }
        } else if p.extension().is_some_and(|x| x.eq_ignore_ascii_case("lnk") || x.eq_ignore_ascii_case("url")) {
            out.push(p);
        } else if !name_of(&p).eq_ignore_ascii_case("desktop.ini") {
            return false;
        }
    }
    true
}

/// Target and arguments of a .lnk. The caller must have initialised COM.
pub fn link_target(p: &Path) -> Option<(String, String)> {
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()?;
        let file: IPersistFile = link.cast().ok()?;
        let w = wide(p);
        file.Load(PCWSTR(w.as_ptr()), STGM_READ).ok()?;
        let mut t = vec![0u16; 1024];
        link.GetPath(&mut t, std::ptr::null_mut(), 0).ok()?;
        let mut a = vec![0u16; 2048];
        let _ = link.GetArguments(&mut a);
        Some((from_wide(&t), from_wide(&a)))
    }
}

fn task_commands(p: &Path) -> Vec<String> {
    let Ok(b) = std::fs::read(p) else { return vec![] };
    let xml = if b.starts_with(&[0xFF, 0xFE]) {
        let w: Vec<u16> = b[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&w)
    } else {
        String::from_utf8_lossy(&b).into_owned()
    };
    let tag = |chunk: &str, t: &str| -> String {
        chunk
            .split_once(&format!("<{t}>"))
            .and_then(|(_, r)| r.split_once(&format!("</{t}>")))
            .map(|(v, _)| v.replace("&quot;", "\"").replace("&apos;", "'").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&"))
            .unwrap_or_default()
    };
    xml.split("<Exec")
        .skip(1)
        .map(|c| format!("\"{}\" {}", tag(c, "Command").trim().trim_matches('"'), tag(c, "Arguments")))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packs_guids_like_windows_installer() {
        assert_eq!(
            pack_guid("{12345678-9ABC-DEF0-1234-56789ABCDEF0}").unwrap(),
            "87654321CBA90FED2143658 7A9CBED0F".replace(' ', "")
        );
    }

    #[test]
    fn modes_nest() {
        for c in [Confidence::Certain, Confidence::Strong, Confidence::Possible] {
            if ScanMode::Safe.admits(c) {
                assert!(ScanMode::Moderate.admits(c));
            }
            if ScanMode::Moderate.admits(c) {
                assert!(ScanMode::Advanced.admits(c));
            }
        }
    }
}
