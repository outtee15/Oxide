//! Registry access. Every key is a full string such as `HKLM\SOFTWARE\Foo`,
//! always in the 64-bit view; 32-bit data is addressed through WOW6432Node.

use anyhow::{anyhow, bail, Context, Result};
use winreg::enums::*;
use winreg::{RegKey, RegValue, HKCU, HKLM};

const VIEW: u32 = KEY_WOW64_64KEY;

pub fn split(full: &str) -> Option<(&'static str, &'static RegKey, &str)> {
    let (hive, sub) = full.split_once('\\')?;
    match hive.to_ascii_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => Some(("HKEY_LOCAL_MACHINE", HKLM, sub)),
        "HKCU" | "HKEY_CURRENT_USER" => Some(("HKEY_CURRENT_USER", HKCU, sub)),
        _ => None,
    }
}

pub fn open(full: &str) -> Option<RegKey> {
    let (_, root, sub) = split(full)?;
    root.open_subkey_with_flags(sub, KEY_READ | VIEW).ok()
}

pub fn exists(full: &str) -> bool {
    open(full).is_some()
}

pub fn subkeys(full: &str) -> Vec<String> {
    open(full)
        .map(|k| k.enum_keys().flatten().collect())
        .unwrap_or_default()
}

pub fn text(v: &RegValue) -> Option<String> {
    match &v.vtype {
        REG_SZ | REG_EXPAND_SZ | REG_MULTI_SZ => {
            let w: Vec<u16> = v
                .bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            Some(
                String::from_utf16_lossy(&w)
                    .trim_end_matches('\0')
                    .to_string(),
            )
        }
        _ => None,
    }
}

pub fn get(key: &RegKey, name: &str) -> String {
    key.get_raw_value(name)
        .ok()
        .and_then(|v| text(&v))
        .unwrap_or_default()
        .trim()
        .to_string()
}

pub fn get_u32(key: &RegKey, name: &str) -> u32 {
    key.get_value::<u32, _>(name).unwrap_or(0)
}

/// Default value of `full`, or empty.
pub fn default_of(full: &str) -> String {
    open(full).map(|k| get(&k, "")).unwrap_or_default()
}

/// All string-like values as (name, data).
pub fn strings(full: &str) -> Vec<(String, String)> {
    open(full)
        .map(|k| {
            k.enum_values()
                .flatten()
                .filter_map(|(n, v)| text(&v).map(|t| (n, t)))
                .collect()
        })
        .unwrap_or_default()
}

pub fn value_names(full: &str) -> Vec<String> {
    open(full)
        .map(|k| k.enum_values().flatten().map(|(n, _)| n).collect())
        .unwrap_or_default()
}

pub fn value_exists(full: &str, name: &str) -> bool {
    open(full).is_some_and(|k| k.get_raw_value(name).is_ok())
}

// ---------------------------------------------------------------- export

pub const REG_HEADER: &str = "Windows Registry Editor Version 5.00\r\n";

fn escape(name: &str) -> Result<String> {
    if name.chars().any(|c| c.is_control()) {
        bail!("name contains control characters and cannot be backed up");
    }
    Ok(name.replace('\\', "\\\\").replace('"', "\\\""))
}

fn write_value(out: &mut String, name: &str, v: &RegValue) -> Result<()> {
    if v.vtype == REG_LINK {
        bail!("contains a registry link");
    }
    let mut line = if name.is_empty() {
        "@=".to_string()
    } else {
        format!("\"{}\"=", escape(name)?)
    };
    // Raw bytes for every type: lossless, and no quoting rules to get wrong.
    match &v.vtype {
        REG_BINARY => line.push_str("hex:"),
        t => line.push_str(&format!("hex({:x}):", (*t).clone() as u32)),
    }
    let mut col = line.len();
    let last = v.bytes.len().saturating_sub(1);
    for (i, b) in v.bytes.iter().enumerate() {
        line.push_str(&format!("{b:02x}"));
        col += 2;
        if i != last {
            line.push(',');
            col += 1;
            if col > 76 {
                line.push_str("\\\r\n  ");
                col = 2;
            }
        }
    }
    out.push_str(&line);
    out.push_str("\r\n");
    Ok(())
}

fn export_open_key(out: &mut String, name: &str, key: &RegKey, depth: u32) -> Result<()> {
    if depth > 64 {
        bail!("registry tree is too deep");
    }
    if name.chars().any(|c| c.is_control()) {
        bail!("key name contains control characters");
    }
    out.push_str(&format!("\r\n[{name}]\r\n"));
    for item in key.enum_values() {
        let (n, v) = item.context("a value could not be read")?;
        write_value(out, &n, &v)?;
    }
    for sub in key.enum_keys() {
        let sub = sub.context("a subkey could not be read")?;
        // Open the link itself, not its target, so a link shows up as
        // REG_LINK above and the whole export is refused.
        let child = key
            .open_subkey_with_options_flags(&sub, REG_OPTION_OPEN_LINK, KEY_READ | VIEW)
            .with_context(|| format!("no access to {sub}"))?;
        export_open_key(out, &format!("{name}\\{sub}"), &child, depth + 1)?;
    }
    Ok(())
}

/// Append a complete, lossless dump of `full` to `out`. Fails rather than
/// producing a partial backup.
pub fn export_key(out: &mut String, full: &str) -> Result<()> {
    let (hive, root, sub) = split(full).ok_or_else(|| anyhow!("unsupported hive"))?;
    let key = root.open_subkey_with_options_flags(sub, REG_OPTION_OPEN_LINK, KEY_READ | VIEW)?;
    let mut part = String::new();
    export_open_key(&mut part, &format!("{hive}\\{sub}"), &key, 0)?;
    out.push_str(&part);
    Ok(())
}

pub fn export_value(out: &mut String, full: &str, name: &str) -> Result<()> {
    let (hive, root, sub) = split(full).ok_or_else(|| anyhow!("unsupported hive"))?;
    let key = root.open_subkey_with_flags(sub, KEY_READ | VIEW)?;
    let v = key.get_raw_value(name)?;
    let mut part = format!("\r\n[{hive}\\{sub}]\r\n");
    write_value(&mut part, name, &v)?;
    out.push_str(&part);
    Ok(())
}

/// .reg files must be UTF-16LE with a BOM to keep non-ASCII names intact.
pub fn save_reg_file(path: &std::path::Path, body: &str) -> Result<()> {
    use std::io::Write;
    let mut bytes = vec![0xFF, 0xFE];
    for u in format!("{REG_HEADER}{body}\r\n").encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    let mut f = std::fs::File::create(path)?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    Ok(())
}

pub fn import_reg_file(path: &std::path::Path) -> Result<()> {
    let p = path.to_string_lossy();
    let (ok, out) = crate::util::run_hidden(
        &crate::util::system32("reg.exe"),
        &["import", &p, "/reg:64"],
    )?;
    if !ok {
        bail!("reg import failed: {out}");
    }
    Ok(())
}

// ---------------------------------------------------------------- delete

pub fn delete_key(full: &str) -> Result<()> {
    let (_, root, sub) = split(full).ok_or_else(|| anyhow!("unsupported hive"))?;
    let (parent, leaf) = sub
        .rsplit_once('\\')
        .ok_or_else(|| anyhow!("refusing to delete a top-level key"))?;
    if leaf.is_empty() {
        // An empty name would make RegDeleteTree wipe the parent instead.
        bail!("refusing to delete an unnamed key");
    }
    let p = root.open_subkey_with_flags(parent, KEY_ALL_ACCESS | VIEW)?;
    p.delete_subkey_all(leaf)?;
    Ok(())
}

pub fn delete_value(full: &str, name: &str) -> Result<()> {
    let (_, root, sub) = split(full).ok_or_else(|| anyhow!("unsupported hive"))?;
    root.open_subkey_with_flags(sub, KEY_SET_VALUE | VIEW)?
        .delete_value(name)?;
    Ok(())
}

/// Remove one `;`-separated entry from a PATH-style value, keeping its type.
pub fn remove_path_entry(full: &str, name: &str, entry: &str) -> Result<()> {
    let (_, root, sub) = split(full).ok_or_else(|| anyhow!("unsupported hive"))?;
    let key = root.open_subkey_with_flags(sub, KEY_READ | KEY_SET_VALUE | VIEW)?;
    let old = key.get_raw_value(name)?;
    let cur = text(&old).ok_or_else(|| anyhow!("{name} is not a string"))?;
    let kept: Vec<&str> = cur.split(';').filter(|s| *s != entry).collect();
    if kept.len() == cur.split(';').count() {
        bail!("entry is no longer in {name}");
    }
    let bytes: Vec<u8> = kept
        .join(";")
        .encode_utf16()
        .chain(Some(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    key.set_raw_value(
        name,
        &RegValue {
            bytes: bytes.into(),
            vtype: old.vtype.clone(),
        },
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_import_round_trip_is_lossless() {
        let base = "HKCU\\SOFTWARE\\OxideRegTest";
        let (k, _) = HKCU.create_subkey("SOFTWARE\\OxideRegTest\\Süb \"q\" back").unwrap();
        k.set_value("plain", &"héllo \\ \"x\"").unwrap();
        k.set_value("num", &7u32).unwrap();
        k.set_value("", &"default").unwrap();
        let blob: Vec<u8> = (0..300u32).map(|i| i as u8).collect();
        k.set_raw_value("blob", &RegValue { bytes: blob.clone().into(), vtype: REG_BINARY })
            .unwrap();
        k.set_raw_value("empty", &RegValue { bytes: vec![].into(), vtype: REG_BINARY })
            .unwrap();
        let mut before = String::new();
        export_key(&mut before, base).unwrap();
        let file = std::env::temp_dir().join("oxide-reg-test.reg");
        save_reg_file(&file, &before).unwrap();

        delete_key(base).unwrap();
        assert!(!exists(base));
        import_reg_file(&file).unwrap();
        let mut after = String::new();
        export_key(&mut after, base).unwrap();
        assert_eq!(before, after);
        delete_key(base).unwrap();
        let _ = std::fs::remove_file(file);
    }

    #[test]
    fn path_entry_removal_keeps_type_and_neighbours() {
        let (k, _) = HKCU.create_subkey("SOFTWARE\\OxidePathTest").unwrap();
        let raw: Vec<u8> = "%A%\\x;C:\\Gone;C:\\Stay;\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        k.set_raw_value("Path", &RegValue { bytes: raw.into(), vtype: REG_EXPAND_SZ })
            .unwrap();
        remove_path_entry("HKCU\\SOFTWARE\\OxidePathTest", "Path", "C:\\Gone").unwrap();
        let v = k.get_raw_value("Path").unwrap();
        assert_eq!(v.vtype, REG_EXPAND_SZ);
        assert_eq!(text(&v).unwrap(), "%A%\\x;C:\\Stay;");
        delete_key("HKCU\\SOFTWARE\\OxidePathTest").unwrap();
    }

    #[test]
    fn never_deletes_unnamed_or_top_level() {
        assert!(delete_key("HKCU\\SOFTWARE").is_err());
        assert!(delete_key("HKCU\\SOFTWARE\\").is_err());
    }
}
