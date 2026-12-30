//! Target mode: which installed app does the window under the cursor belong to?

use serde::Serialize;
use windows::Win32::Foundation::POINT;
use windows::Win32::UI::WindowsAndMessaging::*;

use crate::fingerprint::claimed_dirs;
use crate::model::App;
use crate::uninstall::image_of;
use crate::util::*;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Target {
    pub exe: String,
    pub folder: String,
    pub app_id: Option<String>,
    pub app_name: Option<String>,
    pub is_self: bool,
    pub is_windows: bool,
}

pub fn under_cursor(apps: &[App]) -> Option<Target> {
    unsafe {
        let mut p = POINT::default();
        GetCursorPos(&mut p).ok()?;
        let w = WindowFromPoint(p);
        if w.is_invalid() {
            return None;
        }
        let mut pid = 0;
        GetWindowThreadProcessId(GetAncestor(w, GA_ROOT), Some(&mut pid));
        let exe = image_of(pid)?;
        let n = norm(&exe);
        // The longest matching folder is the most specific owner.
        let hit = apps
            .iter()
            .filter(|a| !a.hidden)
            .filter_map(|a| {
                claimed_dirs(a)
                    .into_iter()
                    .filter(|d| within(&n, d))
                    .map(|d| d.len())
                    .max()
                    .map(|l| (l, a))
            })
            .max_by_key(|(l, _)| *l);
        Some(Target {
            folder: parent(&exe).to_string(),
            app_id: hit.map(|(_, a)| a.id.clone()),
            app_name: hit.map(|(_, a)| a.name.clone()),
            is_self: pid == std::process::id(),
            is_windows: crate::guard::in_windows(&n),
            exe,
        })
    }
}
