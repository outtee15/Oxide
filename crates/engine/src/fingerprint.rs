//! What an app looks like on disk and in the registry, and whether a given
//! folder or key name belongs to it rather than to something still installed.
//!
//! A fingerprint is taken *before* the uninstaller runs, because the evidence
//! (install folder, executables) is gone afterwards.

use std::collections::HashSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::guard;
use crate::inventory::is_guid;
use crate::model::{App, AppKind};
use crate::util::*;

/// Names too generic to identify a product by themselves.
const GENERIC: &[&str] = &[
    "app", "apps", "application", "applications", "bin", "binaries", "browser", "build", "cache",
    "client", "common", "commonfiles", "community", "config", "configuration", "content", "core",
    "current", "data", "default", "desktop", "dist", "driver", "drivers", "enterprise", "files",
    "game", "games", "helper", "host", "install", "installer", "launcher", "lib", "local", "logs",
    "main", "manager", "microsoft", "packages", "player", "plugins", "portable", "professional",
    "program", "programs", "reader", "release", "resources", "runtime", "sdk", "server", "service",
    "settings", "setup", "shared", "software", "studio", "system", "temp", "test", "tools",
    "uninst", "uninstall", "uninstaller", "update", "updater", "user", "users", "version",
    "win32", "win64", "windows", "x64", "x86",
];

/// Trailing folders that sit inside an install folder rather than being it.
const INNER: &[&str] = &[
    "bin", "uninstall", "uninst", "_uninst", "uninstaller", "installer", "setup", "current", "x64",
    "x86", "win64", "win32", "resources", "app",
];

pub fn squash(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

pub fn is_generic(squashed: &str) -> bool {
    GENERIC.contains(&squashed) || squashed.chars().all(|c| c.is_ascii_digit())
}

fn strip_brackets(s: &str) -> String {
    let mut depth = 0;
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' if depth > 0 => depth -= 1,
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

fn is_version_token(t: &str) -> bool {
    let l = t.trim_matches(|c: char| ",;-–".contains(c)).to_lowercase();
    if l.is_empty() || matches!(l.as_str(), "version" | "x64" | "x86" | "64-bit" | "32-bit" | "amd64" | "arm64") {
        return true;
    }
    let body = l.strip_prefix('v').unwrap_or(&l);
    let starts_digit = body.starts_with(|c: char| c.is_ascii_digit());
    // "Portal 2" keeps its number; "Foo 1.2" and "Foo v2" lose theirs.
    starts_digit && (body.contains('.') || l.starts_with('v'))
}

fn is_year(t: &str) -> bool {
    t.len() == 4 && (t.starts_with("19") || t.starts_with("20")) && t.chars().all(|c| c.is_ascii_digit())
}

/// Product name without version, architecture and language decorations.
pub fn clean_name(display: &str) -> String {
    let plain = strip_brackets(display);
    let mut tokens: Vec<&str> = plain.split_whitespace().collect();
    while tokens.len() > 1 && is_version_token(tokens[tokens.len() - 1]) {
        tokens.pop();
    }
    tokens.join(" ")
}

pub fn clean_publisher(p: &str) -> String {
    const SUFFIX: &[&str] = &[
        "inc", "llc", "ltd", "limited", "gmbh", "corp", "corporation", "co", "company", "sro",
        "ab", "bv", "ag", "sa", "srl", "oy", "as", "pty", "plc", "kg",
    ];
    let mut tokens: Vec<&str> = p
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|t| !t.is_empty())
        .collect();
    while tokens.len() > 1 && SUFFIX.contains(&squash(tokens[tokens.len() - 1]).as_str()) {
        tokens.pop();
    }
    if tokens.len() > 1 && tokens[0].eq_ignore_ascii_case("the") {
        tokens.remove(0);
    }
    squash(&tokens.join(" "))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Fingerprint {
    pub app: App,
    /// Squashed names that identify the product on their own.
    pub names: Vec<String>,
    /// Weaker alternates; only strong when found under the publisher's folder.
    pub aliases: Vec<String>,
    pub publisher: String,
    /// Install folders we trust to belong to this app alone (normalised).
    pub dirs: Vec<String>,
    /// Declared install folders that look shared, e.g. `D:\Games`.
    pub loose_dirs: Vec<String>,
    /// Executable file names seen in the install folders, lower case.
    pub exes: Vec<String>,
}

/// Names only, without touching the disk. Used for every *other* app.
fn names_of(app: &App) -> (Vec<String>, Vec<String>) {
    let mut names = Vec::new();
    let mut aliases = Vec::new();
    let push = |v: &mut Vec<String>, s: String| {
        if s.chars().count() >= 3 && !is_generic(&s) && !v.contains(&s) {
            v.push(s);
        }
    };
    let clean = clean_name(&app.name);
    push(&mut names, squash(&strip_brackets(&app.name)));
    push(&mut names, squash(&clean));

    let publisher = clean_publisher(&app.publisher);
    let main = squash(&clean);
    if publisher.len() >= 3 && main.len() > publisher.len() && main.starts_with(&publisher) {
        push(&mut aliases, main[publisher.len()..].to_string());
    }
    let tokens: Vec<&str> = clean.split_whitespace().collect();
    if tokens.len() > 1 && is_year(tokens[tokens.len() - 1]) {
        push(&mut aliases, squash(&tokens[..tokens.len() - 1].join(" ")));
    }

    let mut hints = Vec::new();
    if !app.install_location.is_empty() {
        hints.push(file_name(&app.install_location).to_string());
    }
    let icon = exe_from_command(app.icon.rsplit_once(',').map_or(app.icon.as_str(), |(p, _)| p));
    if let Some(stem) = file_name(&icon).to_lowercase().strip_suffix(".exe") {
        if !stem.contains("unins") && !stem.contains("setup") {
            hints.push(stem.to_string());
        }
    }
    let key = file_name(&app.registry_key);
    if !key.is_empty() && !is_guid(key) {
        hints.push(key.trim_end_matches("_is1").to_string());
    }
    for h in hints {
        let h = squash(&h);
        // A folder or key named after the product is as good as the name.
        if main.len() >= 4 && h.contains(&main) {
            push(&mut names, h);
        } else {
            push(&mut aliases, h);
        }
    }
    let updaters: Vec<String> = names
        .iter()
        .filter(|n| n.len() >= 4)
        .map(|n| format!("{n}updater"))
        .collect();
    for u in updaters {
        push(&mut names, u);
    }
    aliases.retain(|a| !names.contains(a));
    (names, aliases)
}

/// Folders an installed app occupies: where it says it lives, and where its
/// uninstaller and icon are. Only folders that still exist count.
pub fn claimed_dirs(app: &App) -> Vec<String> {
    let mut v = Vec::new();
    let mut add = |d: String| {
        if !d.is_empty() && !guard::is_protected_root(&d) && !guard::in_windows(&d) && !v.contains(&d) && Path::new(&d).is_dir() {
            v.push(d);
        }
    };
    add(norm(&app.install_location));
    for exe in evidence_exes(app) {
        add(climb(parent(&norm(&exe))));
    }
    v
}

fn evidence_exes(app: &App) -> Vec<String> {
    let icon = app.icon.rsplit_once(',').map_or(app.icon.as_str(), |(p, _)| p);
    [app.uninstall_string.as_str(), icon]
        .iter()
        .filter(|s| !s.is_empty())
        .map(|s| exe_from_command(s))
        .collect()
}

/// Walk up out of `bin`, `uninstall`, `1.2.3` and similar inner folders.
fn climb(dir: &str) -> String {
    let mut d = dir.to_string();
    for _ in 0..3 {
        let leaf = file_name(&d);
        let versiony = leaf.strip_prefix("app-").unwrap_or(leaf);
        let is_version = versiony.contains('.') && versiony.chars().all(|c| c.is_ascii_digit() || c == '.');
        let up = parent(&d).to_string();
        if (INNER.contains(&leaf) || is_version) && !up.is_empty() && !guard::is_protected_root(&up) {
            d = up;
        } else {
            break;
        }
    }
    d
}

/// Areas where every subfolder is some program's own folder.
fn in_program_area(d: &str) -> bool {
    let f = folders();
    [
        &f.program_files,
        &f.program_files_x86,
        &f.program_data,
        &f.local,
        &f.roaming,
    ]
    .iter()
    .any(|a| within(d, &norm(a)))
        || d.contains("\\steamapps\\common\\")
}

impl Fingerprint {
    pub fn capture(app: &App, all: &[App]) -> Self {
        let (names, aliases) = names_of(app);
        let publisher = clean_publisher(&app.publisher);
        let related = |d: &str| {
            [file_name(d), file_name(parent(d))].iter().any(|c| {
                let c = squash(c);
                c.len() >= 3
                    && !is_generic(&c)
                    && names
                        .iter()
                        .chain(&aliases)
                        .any(|n| *n == c || (n.len() >= 5 && c.contains(n.as_str())) || (c.len() >= 5 && n.contains(c.as_str())))
            })
        };

        let mut dirs: Vec<String> = Vec::new();
        let mut loose: Vec<String> = Vec::new();
        let declared = norm(&app.install_location);
        if !declared.is_empty() && !guard::is_protected_root(&declared) && !guard::in_windows(&declared) {
            if app.kind == AppKind::Forced || related(&declared) || in_program_area(&declared) {
                dirs.push(declared);
            } else {
                loose.push(declared);
            }
        }
        let launcher = matches!(app.installer.as_str(), "Steam" | "Epic Games");
        if dirs.is_empty() && loose.is_empty() && app.kind == AppKind::Desktop && !launcher {
            for exe in evidence_exes(app) {
                let d = climb(parent(&norm(&exe)));
                if d.is_empty() || guard::is_protected_root(&d) || guard::in_windows(&d) || dirs.contains(&d) {
                    continue;
                }
                // Several apps can share one uninstaller folder; only trust it
                // when it carries this app's name or nobody else is using it.
                let exact = names.contains(&squash(file_name(&d)));
                let shared = || {
                    all.iter()
                        .filter(|o| o.id != app.id)
                        .any(|o| claimed_dirs(o).iter().any(|c| within(c, &d)))
                };
                if exact || (in_program_area(&d) && !shared()) {
                    dirs.push(d);
                }
            }
        }
        // Keep only the outermost of nested folders.
        let snapshot = dirs.clone();
        dirs.retain(|d| !snapshot.iter().any(|o| o != d && within(d, o)));

        let mut exes = Vec::new();
        for d in &dirs {
            collect_exes(Path::new(d), 0, &mut exes);
        }
        Fingerprint {
            app: app.clone(),
            names,
            aliases,
            publisher,
            dirs,
            loose_dirs: loose,
            exes,
        }
    }
}

fn collect_exes(dir: &Path, depth: u32, out: &mut Vec<String>) {
    if depth > 3 || out.len() > 400 || is_reparse(dir) {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let Ok(t) = e.file_type() else { continue };
        if t.is_dir() {
            collect_exes(&e.path(), depth + 1, out);
        } else {
            let n = e.file_name().to_string_lossy().to_lowercase();
            if n.ends_with(".exe") && !out.contains(&n) {
                out.push(n);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hit {
    Exact,
    Alias,
    Fuzzy,
}

/// Decides ownership given everything else that is still installed.
pub struct Matcher {
    pub fp: Fingerprint,
    other_names: HashSet<String>,
    other_aliases: HashSet<String>,
    other_publishers: HashSet<String>,
    pub other_dirs: Vec<String>,
}

impl Matcher {
    /// `others` must not contain the app itself.
    pub fn new(fp: Fingerprint, others: &[App]) -> Self {
        let mut m = Matcher {
            fp,
            other_names: HashSet::new(),
            other_aliases: HashSet::new(),
            other_publishers: HashSet::new(),
            other_dirs: Vec::new(),
        };
        for o in others {
            // Hidden entries are often components of the app being removed, so
            // they only protect their folders, not their names.
            if !o.hidden {
                let (n, a) = names_of(o);
                m.other_names.extend(n);
                m.other_aliases.extend(a);
                let p = clean_publisher(&o.publisher);
                if p.len() >= 2 {
                    m.other_publishers.insert(p);
                }
            }
            for d in claimed_dirs(o) {
                // A hidden component registered in our own folder is ours.
                if o.hidden && m.fp.dirs.iter().any(|own| within(&d, own)) {
                    continue;
                }
                if !m.other_dirs.contains(&d) {
                    m.other_dirs.push(d);
                }
            }
        }
        m
    }

    pub fn hit(&self, item: &str) -> Option<Hit> {
        let q = squash(item);
        if q.chars().count() < 3 || is_generic(&q) || self.other_names.contains(&q) {
            return None;
        }
        // Shared vendor folder: never the product itself.
        if self.other_publishers.contains(&q) {
            return None;
        }
        if self.fp.names.contains(&q) {
            return Some(Hit::Exact);
        }
        if self.other_aliases.contains(&q) {
            return None;
        }
        if self.fp.aliases.contains(&q) {
            return Some(Hit::Alias);
        }
        let best = self
            .fp
            .names
            .iter()
            .filter(|n| {
                (n.len() >= 5 && (q.starts_with(n.as_str()) || q.ends_with(n.as_str())))
                    || (n.len() >= 7 && q.contains(n.as_str()))
            })
            .map(|n| n.len())
            .max()?;
        // "Foo Extended" belongs to Foo Extended when that is installed too.
        let taken = self
            .other_names
            .iter()
            .any(|o| o.len() >= best && q.contains(o.as_str()));
        (!taken).then_some(Hit::Fuzzy)
    }

    pub fn is_publisher(&self, item: &str) -> bool {
        self.fp.publisher.len() >= 2 && squash(item) == self.fp.publisher
    }

    pub fn publisher_shared(&self) -> bool {
        self.other_publishers.contains(&self.fp.publisher)
    }

    /// Path lies in our install folder, and not in a more specific folder of
    /// something that is still installed (a Steam game inside Steam's folder).
    pub fn owns(&self, path: &str) -> bool {
        if path.is_empty() {
            return false;
        }
        self.fp.dirs.iter().any(|d| {
            within(path, d)
                && !self
                    .other_dirs
                    .iter()
                    .any(|o| o.len() > d.len() && within(path, o))
        })
    }

    /// Cheap text test that rules out almost everything before the path is
    /// resolved against the disk. `~` may hide a short 8.3 name.
    pub fn mentions(&self, text: &str) -> bool {
        let t = text.to_lowercase();
        t.contains('~') || self.fp.dirs.iter().any(|d| t.contains(file_name(d)))
    }

    /// The command line's executable, or any quoted argument, is ours.
    pub fn owns_command(&self, cmd: &str) -> bool {
        if !self.mentions(cmd) {
            return false;
        }
        if self.owns(&norm(&exe_from_command(cmd))) {
            return true;
        }
        // rundll32 "C:\App\x.dll",Entry and similar wrappers.
        let wrapper = file_name(&exe_from_command(cmd)).to_lowercase();
        matches!(wrapper.as_str(), "rundll32.exe" | "regsvr32.exe" | "cmd.exe" | "wscript.exe" | "powershell.exe" | "rundll32" | "conhost.exe")
            && expand_env(cmd)
                .split('"')
                .flat_map(|s| s.split(','))
                .any(|s| self.owns(&norm(s)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(name: &str, publisher: &str) -> App {
        let mut a = App::blank(AppKind::Desktop, name.into(), name.into());
        a.publisher = publisher.into();
        a
    }

    fn matcher(name: &str, publisher: &str, others: &[(&str, &str)]) -> Matcher {
        let others: Vec<App> = others.iter().map(|(n, p)| app(n, p)).collect();
        Matcher::new(Fingerprint::capture(&app(name, publisher), &others), &others)
    }

    #[test]
    fn cleans_names() {
        assert_eq!(clean_name("Mozilla Firefox (x64 en-US)"), "Mozilla Firefox");
        assert_eq!(clean_name("BSManager 1.6.0"), "BSManager");
        assert_eq!(clean_name("Windhawk v1.7.3"), "Windhawk");
        assert_eq!(clean_name("Everything 1.4.1.1032 (x86)"), "Everything");
        assert_eq!(clean_name("Portal 2"), "Portal 2");
        assert_eq!(clean_publisher("VS Revo Group, Ltd."), "vsrevogroup");
        assert_eq!(clean_publisher("Google LLC"), "google");
    }

    #[test]
    fn matches_own_names_only() {
        let m = matcher("BSManager 1.6.0", "Zagrios", &[]);
        assert_eq!(m.hit("bs-manager"), Some(Hit::Exact));
        assert_eq!(m.hit("bs-manager-updater"), Some(Hit::Exact));
        assert_eq!(m.hit("bsmanager_cache"), Some(Hit::Fuzzy));
        assert_eq!(m.hit("manager"), None);
        assert_eq!(m.hit("Zagrios Other"), None);
    }

    #[test]
    fn never_claims_a_longer_named_neighbour() {
        let m = matcher("ExoPanda", "", &[("ExoPanda Fischer", "")]);
        assert_eq!(m.hit("ExoPanda"), Some(Hit::Exact));
        assert_eq!(m.hit("ExoPanda Fischer"), None);
        assert_eq!(m.hit("ExoPanda-Fischer-cache"), None);
        let m = matcher("Visual Studio", "Acme", &[("Visual Studio Code", "Acme")]);
        assert_eq!(m.hit("Visual Studio Code"), None);
    }

    #[test]
    fn never_claims_a_shorter_named_neighbour() {
        let m = matcher("ExoPanda Fischer", "", &[("ExoPanda", "")]);
        assert_eq!(m.hit("ExoPanda"), None);
    }

    #[test]
    fn side_by_side_versions_block_each_other() {
        let m = matcher("Python 3.12.1", "Python Software Foundation", &[("Python 3.11.2", "Python Software Foundation")]);
        assert_eq!(m.hit("Python"), None);
    }

    #[test]
    fn publisher_folder_is_not_a_product() {
        let m = matcher("Google Chrome", "Google LLC", &[("Google Drive", "Google LLC")]);
        assert_eq!(m.hit("Google"), None);
        assert!(m.is_publisher("Google"));
        assert!(m.publisher_shared());
        assert_eq!(m.hit("Chrome"), Some(Hit::Alias));
    }

    #[test]
    fn generic_names_never_match() {
        let m = matcher("Launcher", "", &[]);
        assert_eq!(m.hit("Launcher"), None);
    }

    #[test]
    fn a_game_inside_steam_stays_with_the_game() {
        let mut m = matcher("Steam", "Valve", &[]);
        m.fp.dirs = vec!["c:\\steam".into()];
        m.other_dirs = vec!["c:\\steam\\steamapps\\common\\terraria".into()];
        assert!(m.owns("c:\\steam\\steam.exe"));
        assert!(!m.owns("c:\\steam\\steamapps\\common\\terraria\\t.exe"));
        assert!(!m.owns("c:\\steamy\\x.exe"));
    }
}
