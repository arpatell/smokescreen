//! A value typed as an argument lands in the shell's history file, where any
//! program could read it. Remove it from there, and keep it out: bash holds
//! its history in memory and writes all of it again when it closes.

use crate::vault;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};
use zeroize::Zeroizing;

/// The history files of PowerShell (PSReadLine), bash, zsh and fish.
fn files() -> Vec<PathBuf> {
    let home = PathBuf::from(
        std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).unwrap_or_default(),
    );
    let mut dirs = vec![home.join(".local/share/powershell/PSReadLine")];
    if let Some(appdata) = std::env::var_os("APPDATA") {
        dirs.push(PathBuf::from(appdata).join("Microsoft/Windows/PowerShell/PSReadLine"));
    }
    let mut files: Vec<PathBuf> = dirs
        .iter()
        .filter_map(|d| std::fs::read_dir(d).ok())
        .flat_map(|e| e.flatten().map(|e| e.path()))
        .filter(|p| p.to_string_lossy().ends_with("_history.txt"))
        .collect();
    files.extend(
        [
            ".bash_history",
            ".zsh_history",
            ".local/share/fish/fish_history",
        ]
        .iter()
        .map(|f| home.join(f)),
    );
    files
}

/// `text` without the lines holding the value of key `name`, or None if there
/// are none. A short value could be part of any line, so for those the line
/// must name the key too. On bytes: zsh's history isn't UTF-8.
fn without(text: &[u8], name: &str, value: &str) -> Option<Vec<u8>> {
    if value.is_empty() {
        return None;
    }
    let has = |l: &[u8], s: &str| l.windows(s.len().max(1)).any(|w| w == s.as_bytes());
    let short = value.chars().count() < vault::MIN_VALUE;
    let holds = |l: &[u8]| has(l, value) && (!short || has(l, name));
    if !text.split(|b| *b == b'\n').any(holds) {
        return None;
    }
    Some(
        text.split_inclusive(|b| *b == b'\n')
            .filter(|l| !holds(l))
            .flatten()
            .copied()
            .collect(),
    )
}

fn scrub_file(path: &Path, name: &str, value: &str) -> bool {
    std::fs::read(path)
        .ok()
        .and_then(|text| without(&text, name, value))
        .is_some_and(|kept| vault::write_atomic(path, &kept).is_ok())
}

/// Remove the lines holding the value of key `name` from the history files.
/// Whether any had one.
pub fn scrub(name: &str, value: &str) -> bool {
    let changed = files()
        .iter()
        .filter(|f| scrub_file(f, name, value))
        .count();
    changed > 0
}

/// Names and values typed in a terminal since the safe started.
static TYPED: Mutex<Vec<(String, Zeroizing<String>)>> = Mutex::new(Vec::new());

/// Keep the value of key `name` out of the history files for as long as the
/// safe runs.
pub fn keep_out(name: &str, value: &str) {
    let mut typed = TYPED.lock().unwrap();
    if !typed.iter().any(|(n, v)| n == name && v.as_str() == value) {
        typed.push((name.to_string(), Zeroizing::new(value.to_string())));
    }
}

/// Run by the safe: scrub a history file again whenever a shell rewrites it.
pub fn watch() {
    let mut seen: std::collections::HashMap<PathBuf, SystemTime> = Default::default();
    let mut count = 0;
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let typed = TYPED.lock().unwrap().clone();
        if typed.is_empty() {
            continue;
        }
        if typed.len() != count {
            count = typed.len();
            seen.clear();
        }
        for f in files() {
            let modified = || std::fs::metadata(&f).and_then(|m| m.modified()).ok();
            let Some(at) = modified() else { continue };
            if seen.get(&f) == Some(&at) {
                continue;
            }
            for (n, v) in &typed {
                scrub_file(&f, n, v);
            }
            // The time from before the scrub: a write in between is seen next
            // time round.
            seen.insert(f, at);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::without;

    #[test]
    fn removes_only_the_lines_with_the_value() {
        assert_eq!(
            without(b"ls\nsmk K abc-12345\ncd \xff\n", "K", "abc-12345").unwrap(),
            b"ls\ncd \xff\n"
        );
        assert_eq!(without(b"ls\n", "K", "abc-12345"), None);
        assert_eq!(without(b"ls\n", "K", ""), None);
        // A short value: only the line that names its key.
        assert_eq!(without(b"ls\nsmk PIN l\n", "PIN", "l").unwrap(), b"ls\n");
    }
}
