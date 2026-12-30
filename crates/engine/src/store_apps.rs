//! Microsoft Store (MSIX/AppX) apps through the WinRT package manager.

use std::path::Path;

use anyhow::{anyhow, Result};
use windows::core::HSTRING;
use windows::ApplicationModel::{Package, PackageSignatureKind};
use windows::Management::Deployment::PackageManager;
use windows::Win32::System::WinRT::{RoInitialize, RO_INIT_MULTITHREADED};

use crate::model::{App, AppKind};
use crate::util::*;

fn manager() -> Result<PackageManager> {
    unsafe {
        let _ = RoInitialize(RO_INIT_MULTITHREADED);
    }
    Ok(PackageManager::new()?)
}

pub fn list() -> Vec<App> {
    let Ok(pm) = manager() else { return vec![] };
    let Ok(all) = pm.FindPackagesByUserSecurityId(&HSTRING::new()) else {
        return vec![];
    };
    let mut v: Vec<App> = all.into_iter().filter_map(|p| read(&p).ok().flatten()).collect();
    v.sort_by_key(|a| a.name.to_lowercase());
    v
}

fn read(p: &Package) -> windows::core::Result<Option<App>> {
    if p.IsFramework()? || p.IsResourcePackage().unwrap_or(false) || p.IsBundle().unwrap_or(false) {
        return Ok(None);
    }
    // Parts of Windows itself cannot be removed safely.
    if p.SignatureKind()? == PackageSignatureKind::System {
        return Ok(None);
    }
    let id = p.Id()?;
    let family = id.FamilyName()?.to_string();
    let mut name = p.DisplayName().map(|s| s.to_string()).unwrap_or_default();
    if name.is_empty() || name.starts_with("ms-resource:") {
        name = id.Name()?.to_string();
    }
    let mut a = App::blank(AppKind::Store, id.FullName()?.to_string(), name);
    a.publisher = p.PublisherDisplayName().map(|s| s.to_string()).unwrap_or_default();
    if a.publisher.starts_with("ms-resource:") {
        a.publisher.clear();
    }
    let ver = id.Version()?;
    a.version = format!("{}.{}.{}.{}", ver.Major, ver.Minor, ver.Build, ver.Revision);
    if let Ok(d) = p.InstalledDate() {
        a.install_date = date_from_unix(d.UniversalTime / 10_000_000 - 11_644_473_600);
    }
    a.install_location = p.InstalledPath().map(|s| s.to_string()).unwrap_or_default();
    a.icon = p
        .Logo()
        .and_then(|u| u.RawUri())
        .map(|s| logo_file(&s.to_string()))
        .unwrap_or_default();
    a.installer = "Microsoft Store".into();
    a.package_family = family;
    Ok(Some(a))
}

/// Package logos exist only as `name.scale-200.png` and the like.
fn logo_file(uri: &str) -> String {
    let p = uri.trim_start_matches("file:///").replace('/', "\\").replace("%20", " ");
    if Path::new(&p).is_file() {
        return p;
    }
    let (Some((stem, ext)), dir) = (p.rsplit_once('.'), parent(&p)) else {
        return String::new();
    };
    let stem = file_name(stem).to_lowercase();
    let mut best: Option<(u64, String)> = None;
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_lowercase();
            if n.starts_with(&format!("{stem}.")) && n.ends_with(&ext.to_lowercase()) && !n.contains("contrast") {
                let len = e.metadata().map(|m| m.len()).unwrap_or(0);
                if len < 200_000 && best.as_ref().is_none_or(|(b, _)| len > *b) {
                    best = Some((len, e.path().to_string_lossy().into_owned()));
                }
            }
        }
    }
    best.map(|b| b.1).unwrap_or_default()
}

pub fn is_installed(full_name: &str) -> bool {
    manager()
        .and_then(|pm| Ok(pm.FindPackageByUserSecurityIdPackageFullName(&HSTRING::new(), &HSTRING::from(full_name))?))
        .is_ok()
}

pub fn remove(full_name: &str) -> Result<()> {
    let op = manager()?.RemovePackageAsync(&HSTRING::from(full_name))?;
    let r = op.join().map_err(|e| anyhow!("Windows could not remove this app: {}", e.message()))?;
    r.ExtendedErrorCode()?
        .ok()
        .map_err(|_| anyhow!("{}", r.ErrorText().map(|t| t.to_string()).unwrap_or_default()))
}
