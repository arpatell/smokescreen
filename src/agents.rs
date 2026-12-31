//! `smk agents`: tell the AI agents on this computer that smk exists. Each
//! reads a rules file of yours in every project; this puts one short note
//! there, between two markers, so it can be updated or taken out again.

use crate::vault::{self, Result};
use std::path::{Path, PathBuf};

const START: &str =
    "<!-- smokescreen:start (added by `smk agents`; `smk agents --remove` takes it out) -->";
const START_MARK: &str = "<!-- smokescreen:start";
const END: &str = "<!-- smokescreen:end -->";

/// Agent, the variable that moves its folder, its folder, its rules file.
const AGENTS: &[(&str, &str, &str, &str)] = &[
    ("Claude Code", "CLAUDE_CONFIG_DIR", ".claude", "CLAUDE.md"),
    ("Codex", "CODEX_HOME", ".codex", "AGENTS.md"),
    ("Gemini CLI", "", ".gemini", "GEMINI.md"),
    (
        "Copilot CLI",
        "COPILOT_HOME",
        ".copilot",
        "copilot-instructions.md",
    ),
];

/// What agents are told. `exe`: where smk is, for an agent whose PATH is from
/// before the install.
pub fn note(exe: &Path) -> String {
    format!(
        "## API keys: smk (Smokescreen)

`smk` holds this computer's API keys. Use it whenever a task needs an API key or token, or the user says something like \"add X to smk\". If the command isn't found, run it as `{}`.

- `smk list` shows each key's name and site, never its value. To use a key, write `smk:NAME` where the key would go (`Authorization: Bearer smk:NAME`), or read the variable `NAME` as usual.
- To add a key: in the API's official docs, find its host and exactly where the key goes in a request. Run `smk reserve NAME \"api.host.com\"`, then ask the user to run `smk set NAME` in their own terminal (it asks for the key and doesn't show it). `Authorization`, `X-Api-Key` and `?api_key=` need nothing more; for another header add `--header api_key`, for a key in the URL write `\"https://api.host.com/v2/{{key}}\"`.
- Check that smk can deliver the key before you ask for it. It can't if the key goes in the request's body, signs requests (AWS, webhook secrets), or isn't sent over HTTPS (databases, SSH). Then say so instead of having the user add a key that won't work.
- If a request fails as if the key were wrong, run `smk status`: it says if the user has to allow something in the Smokescreen window.
- Never ask for a key's value, print one or look for one. More: `smk --help`.
",
        exe.display()
    )
}

/// `text` with the note put in, updated in place, or (None) taken out.
/// Everything else stays as it is. None if a marker is missing its pair.
fn with_note(text: &str, note: Option<&str>) -> Option<String> {
    let eol = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let block = note.map(|n| format!("{START}\n{n}{END}\n").replace('\n', eol));
    let Some(start) = text.find(START_MARK) else {
        if text.contains(END) {
            return None;
        }
        return Some(match block {
            None => text.to_string(),
            Some(b) if text.trim().is_empty() => b,
            Some(b) => format!("{}{eol}{eol}{b}", text.trim_end()),
        });
    };
    let end = start + text[start..].find(END)? + END.len();
    let after = text[end..]
        .strip_prefix("\r\n")
        .or_else(|| text[end..].strip_prefix('\n'))
        .unwrap_or(&text[end..]);
    let before = &text[..start];
    Some(match block {
        Some(b) => format!("{before}{b}{after}"),
        None if before.trim().is_empty() => after.trim_start().to_string(),
        None if after.trim().is_empty() => format!("{}{eol}", before.trim_end()),
        None => format!("{}{eol}{eol}{}", before.trim_end(), after.trim_start()),
    })
}

/// The rules files of the agents that have a folder here.
fn found() -> Vec<(&'static str, PathBuf)> {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(PathBuf::from)
        .unwrap_or_default();
    AGENTS
        .iter()
        .filter_map(|(agent, var, folder, file)| {
            let dir = std::env::var_os(var)
                .filter(|d| !var.is_empty() && !d.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(folder));
            dir.is_dir().then(|| (*agent, dir.join(file)))
        })
        .collect()
}

/// Put the note in every agent's rules file, or take it out again.
pub fn run(remove: bool, dry_run: bool) -> Result<()> {
    let note = note(&std::env::current_exe().map_err(|e| e.to_string())?);
    let agents = found();
    let mut failed = 0;
    for (agent, path) in &agents {
        // Your rules file may be a link into a dotfiles folder: write to
        // where it points, don't replace the link.
        let real = std::fs::canonicalize(path).unwrap_or_else(|_| path.clone());
        let old = match std::fs::read_to_string(&real) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => {
                eprintln!("smk: {agent}: cannot read {}: {e}", path.display());
                failed += 1;
                continue;
            }
        };
        let Some(new) = with_note(&old, (!remove).then_some(note.as_str())) else {
            eprintln!(
                "smk: {agent}: half of smk's note is missing in {}; remove the rest by hand, then run this again",
                path.display()
            );
            failed += 1;
            continue;
        };
        let what = match (new == old, remove, dry_run) {
            (true, true, _) => "has no note",
            (true, false, _) => "already knows about smk",
            (false, true, false) => "note removed",
            (false, false, false) => "now knows about smk",
            (false, true, true) => "would lose the note",
            (false, false, true) => "would get the note",
        };
        if new != old
            && !dry_run
            && let Err(e) = vault::write_atomic(&real, new.as_bytes())
        {
            eprintln!("smk: {agent}: {e}");
            failed += 1;
            continue;
        }
        println!("{agent}: {what} ({})", path.display());
    }
    if dry_run && !remove {
        println!("\nThe note:\n\n{note}");
    } else if agents.is_empty() && !remove {
        println!(
            "Found no Claude Code, Codex, Gemini CLI or Copilot CLI here. For another agent, paste this into its global rules:\n\n{note}"
        );
    } else if !remove {
        println!(
            "New sessions pick it up. For another agent, `smk agents --dry-run` prints the note to paste into its global rules."
        );
    }
    if failed > 0 {
        return Err(format!("{failed} rules file(s) left as they were"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn note_goes_in_once_and_comes_out_again() {
        for rules in ["", "# Mine\n\nBe brief.\n", "# Mine\r\n\r\nBe brief.\r\n"] {
            let one = with_note(rules, Some("old note\n")).unwrap();
            assert!(one.starts_with(rules.trim_end()) && one.contains("old note"));
            assert_eq!(one.contains("\r\n"), rules.contains("\r\n"));
            let two = with_note(&one, Some("new note\n")).unwrap();
            assert!(two.contains("new note") && !two.contains("old note"));
            assert_eq!(two.matches(START_MARK).count(), 1);
            assert_eq!(with_note(&two, Some("new note\n")).unwrap(), two);
            assert_eq!(with_note(&two, None).unwrap(), rules);
            // Text added below the note stays.
            let below = format!("{two}\nMore.\n");
            let gone = with_note(&below, None).unwrap();
            assert!(gone.ends_with("More.\n") && !gone.contains("note"));
        }
        assert!(with_note(&format!("a\n{START}\nb\n"), None).is_none());
        assert!(with_note(&format!("a\n{END}\nb\n"), Some("n\n")).is_none());
    }
}
