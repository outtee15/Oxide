//! Finding and installing newer versions.
//!
//! The updater plugin only accepts an installer signed with our private key.
//! That matters more than usual here, because Oxide runs as administrator.

use tauri::{AppHandle, Emitter};
use tauri_plugin_updater::{Error, Update, UpdaterExt};

use crate::{commands::State, shell};

const RELEASES: &str = "https://github.com/outtee15/Oxide/releases/latest";

async fn newer(app: &AppHandle) -> Result<Option<Update>, String> {
    let updater = app.updater().map_err(|e| e.to_string())?;
    updater.check().await.map_err(|e| match e {
        Error::Reqwest(_) | Error::Network(_) => "Could not reach GitHub to check for updates. Check your internet connection.".into(),
        e => format!("Could not check for updates: {e}"),
    })
}

/// The newer version's number, or nothing when this one is current.
#[tauri::command]
pub async fn check_update(app: AppHandle) -> Result<Option<String>, String> {
    Ok(newer(&app).await?.map(|u| u.version))
}

/// Downloads, checks the signature, starts the installer and exits.
#[tauri::command]
pub async fn install_update(app: AppHandle, st: tauri::State<'_, State>) -> Result<(), String> {
    if st.uninstalling() {
        return Err("Finish the uninstall that is open first.".into());
    }
    let update = newer(&app).await?.ok_or("Oxide is already up to date.")?;
    let (mut got, mut shown) = (0u64, 0u64);
    let file = update
        .download(
            |n, total| {
                got += n as u64;
                let percent = total.filter(|t| *t > 0).map_or(0, |t| (got * 100 / t).min(100));
                if percent != shown {
                    shown = percent;
                    let _ = app.emit("update", percent);
                }
            },
            || {},
        )
        .await
        .map_err(|e| format!("The update was not installed: {e}"))?;
    let _ = app.emit("update", 100);
    update.install(file).map_err(|e| format!("The update was not installed: {e}"))
}

#[tauri::command]
pub fn open_release_page() -> Result<(), String> {
    shell::open_url(RELEASES)
}
