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

/// `text` without the lines holding `value`, or None if there are none. On
/// bytes: zsh's history isn't UTF-8.
fn without(text: &[u8], value: &[u8]) -> Option<Vec<u8>> {
    let holds = |l: &[u8]| l.windows(value.len()).any(|w| w == value);
    if value.is_empty() || !holds(text) {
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

fn scrub_file(path: &Path, value: &str) -> bool {
    std::fs::read(path)
        .ok()
        .and_then(|text| without(&text, value.as_bytes()))
        .is_some_and(|kept| vault::write_atomic(path, &kept).is_ok())
}

/// Remove every line holding `value` from the history files. Whether any had one.
pub fn scrub(value: &str) -> bool {
    let changed = files().iter().filter(|f| scrub_file(f, value)).count();
    changed > 0
}

/// Values typed in a terminal since the safe started.
static TYPED: Mutex<Vec<Zeroizing<String>>> = Mutex::new(Vec::new());

/// Keep `value` out of the history files for as long as the safe runs.
pub fn keep_out(value: &str) {
    let mut typed = TYPED.lock().unwrap();
    if value.len() >= vault::MIN_VALUE && !typed.iter().any(|t| t.as_str() == value) {
        typed.push(Zeroizing::new(value.to_string()));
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
            for v in &typed {
                scrub_file(&f, v);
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
            without(b"ls\nsmk K abc-12345\ncd \xff\n", b"abc-12345").unwrap(),
            b"ls\ncd \xff\n"
        );
        assert_eq!(without(b"ls\n", b"abc-12345"), None);
        assert_eq!(without(b"ls\n", b""), None);
    }
}
