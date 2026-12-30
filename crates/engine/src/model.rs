use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppKind {
    Desktop,
    Store,
    /// Built from a folder or name the user typed in, not from the registry.
    Forced,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct App {
    /// Registry key path for desktop apps, package full name for store apps.
    pub id: String,
    pub kind: AppKind,
    pub name: String,
    pub publisher: String,
    pub version: String,
    /// `yyyy-mm-dd`, or empty when unknown.
    pub install_date: String,
    pub size: u64,
    pub install_location: String,
    pub uninstall_string: String,
    pub quiet_uninstall_string: String,
    pub icon: String,
    pub registry_key: String,
    /// `machine` or `user`
    pub scope: String,
    pub arch: String,
    pub installer: String,
    pub product_code: String,
    pub website: String,
    pub comment: String,
    /// Hidden from Windows' own list (SystemComponent, updates, child entries).
    pub hidden: bool,
    pub package_family: String,
}

impl App {
    pub fn blank(kind: AppKind, id: String, name: String) -> Self {
        App {
            id,
            kind,
            name,
            publisher: String::new(),
            version: String::new(),
            install_date: String::new(),
            size: 0,
            install_location: String::new(),
            uninstall_string: String::new(),
            quiet_uninstall_string: String::new(),
            icon: String::new(),
            registry_key: String::new(),
            scope: "user".into(),
            arch: String::new(),
            installer: String::new(),
            product_code: String::new(),
            website: String::new(),
            comment: String::new(),
            hidden: false,
            package_family: String::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanMode {
    Safe,
    Moderate,
    Advanced,
}

/// How sure we are that an item belongs to the removed app. The order matters:
/// each scan mode includes everything at or above its own level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    /// Loose match. Never pre-selected.
    Possible,
    /// Exact product name in a standard location.
    Strong,
    /// Is, or points into, the app's own install folder or registration.
    Certain,
}

impl ScanMode {
    pub fn admits(self, c: Confidence) -> bool {
        match self {
            ScanMode::Safe => c >= Confidence::Certain,
            ScanMode::Moderate => c >= Confidence::Strong,
            ScanMode::Advanced => true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Kind {
    Folder,
    File,
    Shortcut,
    RegKey,
    RegValue,
    Service,
    Task,
    /// One entry inside a PATH variable; the rest of the variable is kept.
    PathEntry,
}

impl Kind {
    pub fn is_file(self) -> bool {
        matches!(self, Kind::Folder | Kind::File | Kind::Shortcut)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Leftover {
    pub id: u32,
    pub kind: Kind,
    /// File path, registry key, service name or task path.
    pub path: String,
    /// Registry value name, or the PATH segment for `PathEntry`.
    pub value: Option<String>,
    pub reason: String,
    pub confidence: Confidence,
    pub selected: bool,
    pub size: u64,
    pub files: u64,
    /// Name of the app this was found for (batch uninstalls have several).
    pub app: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeleteMethod {
    /// Moved into Oxide's own backup, restorable with one click.
    Vault,
    Recycle,
    Permanent,
}
