//! Behaves like NSIS and Inno Setup do: the first process copies itself to
//! TEMP, starts the copy and exits straight away. The copy waits a moment,
//! deletes the main program and the uninstall entry, and leaves the rest.
use std::{env, fs, path::Path, process::Command, thread, time::Duration};

fn main() {
    let a: Vec<String> = env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("--uninstall") => {
            let copy = env::temp_dir().join(format!("oxide-fixture-{}.exe", std::process::id()));
            fs::copy(env::current_exe().unwrap(), &copy).unwrap();
            Command::new(copy).arg("--stage2").args(&a[2..]).spawn().unwrap();
        }
        Some("--stage2") => {
            thread::sleep(Duration::from_millis(1500));
            let _ = fs::remove_file(Path::new(&a[2]).join("app.exe"));
            Command::new("reg").args(["delete", &a[3], "/f"]).output().unwrap();
        }
        // Pressing Cancel in an uninstaller.
        _ => std::process::exit(1),
    }
}
