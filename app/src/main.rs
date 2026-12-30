#![windows_subsystem = "windows"]

mod commands;
mod shell;
mod update;

use tauri::Manager;

fn main() {
    // A short-lived copy of this program makes restore points; see the engine.
    if oxide_engine::restore_point::helper_main() {
        return;
    }
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.unminimize();
                let _ = w.set_focus();
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(commands::State::default())
        .setup(|app| {
            let w = app.get_webview_window("main").expect("main window");
            shell::blend_title_bar(&w);
            w.show()?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::status,
            update::check_update,
            update::install_update,
            update::open_release_page,
            commands::restart_elevated,
            commands::enable_protection,
            commands::list_apps,
            commands::icons,
            commands::size_of,
            commands::reveal_app,
            commands::open_website,
            commands::open_app_key,
            commands::export_list,
            commands::pick_folder,
            commands::begin,
            commands::begin_forced,
            commands::resume_pending,
            commands::discard_pending,
            commands::make_restore_point,
            commands::run_uninstaller,
            commands::stop_waiting,
            commands::scan,
            commands::cancel_scan,
            commands::reveal_item,
            commands::remove_items,
            commands::end_session,
            commands::history,
            commands::clear_history,
            commands::backups,
            commands::restore_backup,
            commands::delete_backup,
            commands::restore_points,
            commands::open_restore_wizard,
            commands::startup_list,
            commands::startup_toggle,
            commands::startup_remove,
            commands::junk_scan,
            commands::junk_clean,
            commands::get_settings,
            commands::set_settings,
            commands::launch_tool,
            commands::pick_target,
        ])
        .run(tauri::generate_context!())
        .expect("Oxide could not start");
}
