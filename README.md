# Oxide

A Windows 11 uninstaller, inspired by
[Revo Uninstaller](https://www.revouninstaller.com/). It runs an app's own
uninstaller first, waits for it to finish, then finds what was left behind and
lets you choose what to remove.

The engine and app are Rust (Tauri 2). The interface is plain HTML, CSS and
JavaScript, with no Node and no bundler.

## Install it

Download `Oxide_1.1.0_x64-setup.exe` from the
[latest release](https://github.com/outtee15/Oxide/releases/latest) and run it.
It installs for all users and adds Oxide to the Start menu. To remove it later,
use Windows Settings under Apps.

The installer is not code-signed, so Windows SmartScreen may warn about an
unknown publisher. **More info**, then **Run anyway** continues.

Oxide asks for administrator rights each time it opens, because most
uninstallers, restore points and system-wide leftovers need them. It uses the
WebView2 runtime that ships with Windows 11.

When a newer version is out, Oxide shows an **Update** button. It downloads the
installer from this repository, checks its signature and installs it. The check
at launch can be turned off in Settings.

## An uninstall, step by step

1. **Prepare.** Choose whether to make a restore point (on by default) and how
   deep to scan: Safe, Moderate or Advanced.
2. **Restore point.** If Windows cannot make one, Oxide stops and asks. It never
   goes on without one unless you say so.
3. **Its own uninstaller.** Oxide waits for the whole process tree, including
   uninstallers that restart themselves from the Temp folder. If the app is
   still installed afterwards, you can retry, skip it or remove it by force.
4. **Scan.** Files, shortcuts, registry, services, scheduled tasks, startup
   entries, firewall rules, PATH and more. Reading only.
5. **Review.** Every item says why it was matched. Loose matches are never
   ticked for you.
6. **Remove**, with an undo.

If a restart or crash interrupts this, Oxide offers to pick up from the scan the
next time it opens.

## Other features

- Uninstall several apps in one go, silently where the uninstaller allows it
- Store apps
- Remove a program that is not in the list, by its folder
- Find a program by dragging the target onto its window
- Startup manager, junk files, backups, history, shortcuts to Windows tools

## How it stays safe

- What belongs to the app is recorded *before* it is uninstalled, so the scan
  works from facts and not only from names.
- Anything that belongs to another installed app is rejected.
- Windows folders, user folders, drive roots and shared registry areas are on a
  deny list, checked at scan time and again just before removal.
- Registry entries are exported before they are removed. Files are moved to a
  backup by default. Both can be restored under **Backups**.
- Links and junctions are removed as links. What they point to is not touched.

Backups and history live in `%ProgramData%\Oxide`, readable only by
administrators. Delete a backup under **Backups** to get its space back.

### One temporary system change

Windows silently skips a restore point if another was made in the last 24 hours.
While making one, Oxide sets `SystemRestorePointCreationFrequency` to 0 and then
puts back whatever was there.

## Limits

- No install tracing (Revo Pro's "traced programs"), browser extension manager,
  or history and evidence cleaner.
- If you approve the administrator prompt with a *different* account, Oxide
  scans that account's profile, not yours.
- Files on a drive other than the Windows one go to the Recycle Bin instead of
  an Oxide backup.

## Build

Needs Rust (MSVC) and the Visual Studio C++ build tools.

```powershell
cargo build --release -p oxide
```

The result is `target\release\oxide.exe`. Debug builds do not ask for
administrator rights, which is handy during development.

To build the installer, use the Tauri CLI. It downloads NSIS the first time.

```powershell
npx @tauri-apps/cli@2.13.1 build
```

The result is in `target\release\bundle\nsis`.

### Making a release

Updates are signed. The public key is in `app/tauri.conf.json`; the private key
is not in this repository, and without it Oxide will refuse an update.

```powershell
.\scripts\release.ps1
```

This builds the signed installer and `latest.json` into `dist`. Attach both to a
GitHub release named after the version (`v1.1.0`). Installed copies find the
update through `latest.json` on the newest release, so never leave it out.

## Test

```powershell
cargo test -p oxide-engine
```

The end-to-end tests install made-up apps for the current user, uninstall them
with a stand-in uninstaller, clean up and restore. They remove the made-up apps
afterwards; a few small `oxide-*` files stay in `%TEMP%`.

`cargo run --release -p oxide-engine --example survey` scans every installed app
without changing anything, and prints what Oxide would tick. It is the quickest
way to spot a false match after changing the matching rules.

## Layout

| Path | What it holds |
| --- | --- |
| `crates/engine` | Everything that reads or changes the system. No interface code |
| `crates/engine/src/fingerprint.rs` | What identifies an app, and the matching rules |
| `crates/engine/src/guard.rs` | What must never be removed |
| `app` | The Tauri shell and its commands |
| `ui` | The interface |

## Credits

Oxide is inspired by [Revo Uninstaller](https://www.revouninstaller.com/) by
VS Revo Group. It is an independent project: it shares no code with Revo
Uninstaller, and VS Revo Group is not affiliated with it and does not endorse it.

## License

[MIT](LICENSE)
