//! Reads `KEY=value` text (the .env format) for `smk import`, and rewrites it
//! with the values blanked for `smk import --clear`.
//! Error messages carry line numbers only, never file content.

use std::path::{Path, PathBuf};

/// Folders never searched by `--find`: dependencies, builds, VCS data.
const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    ".nuxt",
    "vendor",
    ".cache",
    ".terraform",
    ".smokescreen",
];
/// `.env.<suffix>` files that are templates or not plain KEY=value.
const NOT_SECRETS: &[&str] = &[
    "example", "sample", "template", "tpl", "dist", "defaults", "schema", "vault",
];

pub fn is_dotenv(file_name: &str) -> bool {
    if file_name == ".env" {
        return true;
    }
    match file_name.strip_prefix(".env.") {
        Some(rest) if !rest.is_empty() => {
            let last = rest.rsplit('.').next().unwrap_or(rest).to_ascii_lowercase();
            !NOT_SECRETS.contains(&last.as_str())
        }
        _ => false,
    }
}

/// Every dotenv file under `dir`, sorted. Symlinks are not followed.
pub fn find(dir: &Path) -> Vec<PathBuf> {
    fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            if kind.is_dir() && depth < 12 && !SKIP_DIRS.contains(&name.as_str()) {
                walk(&entry.path(), depth + 1, out);
            } else if kind.is_file() && is_dotenv(&name) {
                out.push(entry.path());
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, 0, &mut out);
    out.sort();
    out
}

pub struct Item {
    pub name: String,
    pub value: String,
    /// First and last line (0-based) the entry spans.
    pub lines: (usize, usize),
}

pub struct Parsed {
    pub items: Vec<Item>,
    /// 1-based numbers of lines that are not comments, blank or KEY=value.
    pub skipped: Vec<usize>,
}

pub fn parse(text: &str) -> Parsed {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let lines: Vec<&str> = text
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let mut items = Vec::new();
    let mut skipped = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let start = i;
        let line = lines[i].trim_start();
        i += 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(line);
        let Some(eq) = line.find('=') else {
            skipped.push(start + 1);
            continue;
        };
        let name = line[..eq].trim();
        if !crate::vault::valid_name(name) {
            skipped.push(start + 1);
            continue;
        }
        let rest = line[eq + 1..].trim_start();
        let value = match rest.chars().next() {
            Some(q @ ('"' | '\'' | '`')) => {
                // A quoted value may run over several lines.
                let mut body = String::new();
                let mut chunk = &rest[1..];
                let mut closed = None;
                loop {
                    if let Some(end) = closing_quote(chunk, q) {
                        body.push_str(&chunk[..end]);
                        closed = Some(());
                        break;
                    }
                    body.push_str(chunk);
                    if i >= lines.len() {
                        break;
                    }
                    body.push('\n');
                    chunk = lines[i];
                    i += 1;
                }
                if closed.is_none() {
                    skipped.push(start + 1);
                    i = start + 1;
                    continue;
                }
                if q == '"' { unescape(&body) } else { body }
            }
            _ => {
                // Unquoted: stop at a ` #` comment.
                let cut = rest
                    .char_indices()
                    .find(|&(j, c)| c == '#' && j > 0 && rest[..j].ends_with([' ', '\t']))
                    .map(|(j, _)| j)
                    .unwrap_or(rest.len());
                rest[..cut].trim_end().to_string()
            }
        };
        items.push(Item {
            name: name.to_string(),
            value,
            lines: (start, i - 1),
        });
    }
    Parsed { items, skipped }
}

fn closing_quote(s: &str, q: char) -> Option<usize> {
    let mut escaped = false;
    for (j, c) in s.char_indices() {
        if q == '"' && c == '\\' && !escaped {
            escaped = true;
            continue;
        }
        if c == q && !escaped {
            return Some(j);
        }
        escaped = false;
    }
    None
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

/// The same text with each listed entry rewritten as `NAME=smk:NAME`: the name
/// stays, the value is replaced by its placeholder, which still works through smk.
pub fn clear(text: &str, parsed: &Parsed, names: &[&str]) -> String {
    let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let body = text.strip_prefix('\u{feff}').unwrap_or(text);
    let lines: Vec<&str> = body
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        match parsed
            .items
            .iter()
            .find(|it| it.lines.0 == i && names.contains(&it.name.as_str()))
        {
            Some(item) => {
                let export = if lines[i].trim_start().starts_with("export ") {
                    "export "
                } else {
                    ""
                };
                out.push(format!(
                    "{export}{}={}",
                    item.name,
                    crate::vault::placeholder(&item.name)
                ));
                i = item.lines.1 + 1;
            }
            None => {
                out.push(lines[i].to_string());
                i += 1;
            }
        }
    }
    let bom = if text.starts_with('\u{feff}') {
        "\u{feff}"
    } else {
        ""
    };
    format!("{bom}{}", out.join(newline))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "# comment\n\
        PLAIN=abc\n\
        export EXPORTED = spaced value  \n\
        WITH_COMMENT=abc # trailing\n\
        HASH_INSIDE=abc#def\n\
        DQ=\"line1\\nline2 \\\"q\\\"\"\n\
        SQ='raw \\n # kept'\n\
        MULTI=\"first\n\
        second\"\n\
        EMPTY=\n\
        not a pair\n\
        1BAD=x\n\
        URL=https://x.example/?a=b&c=d\n";

    fn get<'a>(p: &'a Parsed, n: &str) -> &'a str {
        &p.items.iter().rev().find(|i| i.name == n).unwrap().value
    }

    #[test]
    fn parses_common_forms() {
        let p = parse(SAMPLE);
        assert_eq!(get(&p, "PLAIN"), "abc");
        assert_eq!(get(&p, "EXPORTED"), "spaced value");
        assert_eq!(get(&p, "WITH_COMMENT"), "abc");
        assert_eq!(get(&p, "HASH_INSIDE"), "abc#def");
        assert_eq!(get(&p, "DQ"), "line1\nline2 \"q\"");
        assert_eq!(get(&p, "SQ"), "raw \\n # kept");
        assert_eq!(get(&p, "MULTI"), "first\nsecond");
        assert_eq!(get(&p, "EMPTY"), "");
        assert_eq!(get(&p, "URL"), "https://x.example/?a=b&c=d");
        assert_eq!(p.skipped, vec![11, 12]);
    }

    #[test]
    fn clear_keeps_names_and_layout() {
        let p = parse(SAMPLE);
        let names: Vec<&str> = p.items.iter().map(|i| i.name.as_str()).collect();
        let out = clear(SAMPLE, &p, &names);
        let expected = "# comment\nPLAIN=smk:PLAIN\nexport EXPORTED=smk:EXPORTED\nWITH_COMMENT=smk:WITH_COMMENT\n\
            HASH_INSIDE=smk:HASH_INSIDE\nDQ=smk:DQ\nSQ=smk:SQ\nMULTI=smk:MULTI\n\
            EMPTY=smk:EMPTY\nnot a pair\n1BAD=x\nURL=smk:URL\n";
        assert_eq!(out, expected);
    }

    #[test]
    fn crlf_and_bom() {
        let text = "\u{feff}A=1\r\nB=\"x\r\ny\"\r\n";
        let p = parse(text);
        assert_eq!(get(&p, "A"), "1");
        assert_eq!(get(&p, "B"), "x\ny");
        assert_eq!(
            clear(text, &p, &["A", "B"]),
            "\u{feff}A=smk:A\r\nB=smk:B\r\n"
        );
    }

    #[test]
    fn dotenv_names() {
        for yes in [
            ".env",
            ".env.local",
            ".env.production",
            ".env.development.local",
            ".env.keys",
        ] {
            assert!(is_dotenv(yes), "{yes}");
        }
        for no in [
            ".env.example",
            ".env.sample",
            ".env.local.template",
            ".env.vault",
            "env",
            ".envrc",
            "app.env",
            ".env.",
        ] {
            assert!(!is_dotenv(no), "{no}");
        }
    }

    #[test]
    fn find_skips_dependencies() {
        let root = std::env::temp_dir().join(format!("smk-find-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for dir in ["app", "app/node_modules/pkg", "svc/deep", ".git"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        for file in [
            "app/.env",
            "app/.env.example",
            "app/node_modules/pkg/.env",
            "svc/deep/.env.local",
            ".git/.env",
        ] {
            std::fs::write(root.join(file), "A=1\n").unwrap();
        }
        let found: Vec<String> = find(&root)
            .iter()
            .map(|p| {
                p.strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(found, ["app/.env", "svc/deep/.env.local"]);
    }

    #[test]
    fn unclosed_quote_is_skipped_not_swallowed() {
        let p = parse("A=\"never closed\nB=2\n");
        assert!(p.items.iter().all(|i| i.name != "A"));
        assert_eq!(get(&p, "B"), "2");
        assert_eq!(p.skipped, vec![1]);
    }
}
