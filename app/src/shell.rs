//! Small bits of window and Explorer plumbing.

use std::process::Command;

use oxide_engine::util::{folders, is_elevated, system32, wide};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::HWND;
use windows::Win32::Graphics::Dwm::*;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use winreg::HKCU;

/// Keep the native title bar (snap layouts, accessibility) but paint it the
/// same colour as the app.
pub fn blend_title_bar(w: &tauri::WebviewWindow) {
    let Ok(h) = w.hwnd() else { return };
    let set = |attr, v: u32| unsafe {
        let _ = DwmSetWindowAttribute(HWND(h.0), attr, &v as *const _ as *const _, 4);
    };
    // COLORREF is 0x00BBGGRR.
    set(DWMWA_USE_IMMERSIVE_DARK_MODE, 1);
    set(DWMWA_CAPTION_COLOR, 0x0015_1410);
    set(DWMWA_BORDER_COLOR, 0x0031_2C28);
    set(DWMWA_TEXT_COLOR, 0x009A_948C);
}

pub fn restart_elevated() -> Result<(), String> {
    if is_elevated() {
        return Ok(());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let e = wide(&exe);
    let r = unsafe { ShellExecuteW(None, w!("runas"), PCWSTR(e.as_ptr()), None, None, SW_SHOWNORMAL) };
    if r.0 as isize <= 32 {
        return Err("Administrator rights were not granted.".into());
    }
    Ok(())
}

fn explorer() -> Command {
    Command::new(format!("{}\\explorer.exe", folders().windows))
}

pub fn reveal(path: &str) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let p = std::path::Path::new(path);
    if !p.exists() {
        return Err("That location no longer exists.".into());
    }
    if path.contains('"') {
        return Err("Bad path.".into());
    }
    explorer().raw_arg(format!("/select,\"{path}\"")).spawn().map_err(|e| e.to_string())?;
    Ok(())
}

/// Through Explorer, so the browser does not inherit our administrator rights.
pub fn open_url(url: &str) -> Result<(), String> {
    let ok = (url.starts_with("https://") || url.starts_with("http://"))
        && !url.contains(['"', ' ', '\n', '\r', '\t']);
    if !ok {
        return Err("That is not a web address.".into());
    }
    explorer().arg(url).spawn().map_err(|e| e.to_string())?;
    Ok(())
}

pub fn open_key(key: &str) -> Result<(), String> {
    let full = key
        .replacen("HKLM\\", "HKEY_LOCAL_MACHINE\\", 1)
        .replacen("HKCU\\", "HKEY_CURRENT_USER\\", 1);
    let (k, _) = HKCU
        .create_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Applets\\Regedit")
        .map_err(|e| e.to_string())?;
    k.set_value("LastKey", &format!("Computer\\{full}")).map_err(|e| e.to_string())?;
    let exe = wide(format!("{}\\regedit.exe", folders().windows));
    unsafe { ShellExecuteW(None, w!("open"), PCWSTR(exe.as_ptr()), w!("/m"), None, SW_SHOWNORMAL) };
    Ok(())
}

pub fn launch_tool(id: &str) -> Result<(), String> {
    let file = match id {
        "restore" => system32("rstrui.exe"),
        "services" => system32("services.msc"),
        "tasks" => system32("taskschd.msc"),
        "events" => system32("eventvwr.msc"),
        "disk" => system32("cleanmgr.exe"),
        "device" => system32("devmgmt.msc"),
        "taskmgr" => system32("Taskmgr.exe"),
        "sysinfo" => system32("msinfo32.exe"),
        "features" => system32("OptionalFeatures.exe"),
        "protection" => system32("SystemPropertiesProtection.exe"),
        "registry" => format!("{}\\regedit.exe", folders().windows),
        _ => return Err("Unknown tool.".into()),
    };
    let f = wide(&file);
    let r = unsafe { ShellExecuteW(None, w!("open"), PCWSTR(f.as_ptr()), None, None, SW_SHOWNORMAL) };
    if r.0 as isize <= 32 {
        return Err("Windows could not open that tool.".into());
    }
    Ok(())
}
