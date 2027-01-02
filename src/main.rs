mod agents;
mod dotenv;
mod history;
mod platform;
mod proxy;
mod safe;
mod spots;
mod vault;
mod window;

use serde_json::{Value, json};
use std::io::{IsTerminal, Read, Write};
use std::net::TcpStream;
use std::process::ExitCode;
use std::time::{Duration, Instant};
use vault::{Result, Vault};

fn main() -> ExitCode {
    // Values pass through this process (a typed or piped value on its way to
    // the safe), so lock it the same way: no other program may read it.
    if let Err(e) = platform::lock_cli() {
        eprintln!("smk: {e}");
        return ExitCode::FAILURE;
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    match dispatch(args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("smk: {e}");
            ExitCode::FAILURE
        }
    }
}

const NO_VALUES: &str = "smk never prints values in the terminal. To see one, approve it in the Smokescreen window: smk reveal NAME";

fn dispatch(args: Vec<String>) -> Result<ExitCode> {
    let Some(first) = args.first().map(String::as_str) else {
        print!("{}", help());
        return Ok(ExitCode::SUCCESS);
    };
    let rest = &args[1..];
    if rest.iter().any(|a| a == "--help" || a == "-h")
        && let Some(text) = help_for(first)
    {
        print!("{text}");
        return Ok(ExitCode::SUCCESS);
    }
    match first {
        "help" | "-h" | "--help" => match rest.first() {
            Some(c) => print!("{}", help_for(c).unwrap_or_else(help)),
            None => print!("{}", help()),
        },
        "version" | "-V" | "--version" => println!("smk {}", safe::VERSION),
        "list" | "ls" => list(rest)?,
        "reserve" | "set" => {
            let Some((name, rest)) = rest.split_first() else {
                return Err(format!("usage: {}", help_for(first).unwrap_or_default()));
            };
            let given = if first == "set" {
                Given::Value
            } else {
                Given::Sites
            };
            add(name, rest, given)?
        }
        "import" => import(rest)?,
        "reveal" | "rotate" | "sites" | "rm" | "delete" => open_action(first, rest)?,
        "ui" | "open" => {
            no_args(rest)?;
            open_window("", "")?;
            println!("Opened the Smokescreen window.");
        }
        "status" => status()?,
        "unlock" => {
            no_args(rest)?;
            unlock()?;
        }
        "passwd" | "passphrase" | "init" | "setup" => {
            no_args(rest)?;
            open_window("", "")?;
            println!(
                "Your passphrase is only ever typed into the Smokescreen window, which just opened."
            );
        }
        "start" => {
            no_args(rest)?;
            let st = ensure_running()?;
            println!("The safe is running (pid {}).", st["pid"]);
        }
        "stop" => {
            no_args(rest)?;
            stop()?;
        }
        "agents" => {
            if let Some(bad) = rest.iter().find(|a| *a != "--remove" && *a != "--dry-run") {
                return Err(format!("unexpected `{bad}`. usage: smk agents [--remove]"));
            }
            let has = |f: &str| rest.iter().any(|a| a == f);
            agents::run(has("--remove"), has("--dry-run"))?;
        }
        "uninstall" => uninstall(rest)?,
        // Internal, run by the install scripts and the startup entries.
        "__setup" => setup(rest)?,
        "__safe" => {
            safe::run()?;
        }
        // Internal: what the login entry and the startup task run, under a
        // hidden console. Starts the safe with no console at all, then exits.
        "__launch" => {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            if running().is_none() {
                platform::spawn_detached(&exe, false)?;
            }
        }
        "get" | "show" | "cat" | "print" | "value" | "export" | "env" | "run" => {
            return Err(NO_VALUES.into());
        }
        name if vault::valid_name(name) => add(name, rest, Given::Either)?,
        other => return Err(format!("unknown command `{other}`. See: smk help")),
    }
    Ok(ExitCode::SUCCESS)
}

fn help() -> String {
    format!(
        "smk {} - secrets your AI agents can name but never read

  smk set NAME [- \"site\"]      paste a key's value here, not shown: it never
                              lands in a command line or your shell's history
  smk NAME \"value\" \"site\"      add a key, sent only to that site
                              (known names like OPENAI_API_KEY need no site)
  smk NAME \"site\"              set up a key's site now, its value later
                              (an agent can do this part for you)
  smk NAME \"value\"             fill in the value of a key set up that way
                              (shows its site and asks y/N first)
  smk NAME - [\"site\"] < file   the same, value read from stdin
  smk list [--json]           names and sites, never values
  smk import FILE... [NAME=site...]
                              add every key from dotenv files; NAME=site
                              for names smk doesn't know
  smk import --find [DIR]     find dotenv files under DIR and add their keys
      --dry-run               show what would be added
      --clear                 then replace each value in the file with smk:NAME

  For scripts and agents, saying which one is meant:
  smk reserve NAME \"site\"      a key's site only, never a value
  smk set NAME \"value\" [\"site\"]
                              a key's value, even if it looks like a site
      --dry-run               check any of these without changing anything

  These open the Smokescreen window and need your passphrase there:
  smk reveal NAME             show a value
  smk sites NAME              change where a key may be sent
  smk rm NAME                 delete a key
  smk ui                      open the window

  smk unlock                  type your passphrase here (hidden) so programs can use keys
  smk rotate NAME             replace a value: your passphrase, then the value, both hidden
  smk status | start | stop   the safe (the background process holding keys)
  smk agents                  tell your AI agents about smk: adds a short note to
                              their global rules (--remove takes it out)
  smk uninstall               remove smk's startup entry and global settings
  smk COMMAND --help          more about one command

{SITES}
{USING}
{LIMITS}",
        safe::VERSION
    )
}

const SITES: &str = "\
Sites: a host (api.example.com), a full URL (https://api.example.com/v1, only
its host is kept) or *.example.com for every subdomain. Several go in
one list with commas: \"a.com,b.com\". Example:
  smk reserve ACME_API_KEY \"https://mcp.acme.com/mcp\"
";

const USING: &str = "\
Using a key: programs see NAME=smk:NAME. When one sends that placeholder over
HTTPS to the key's site, the safe swaps in the real key on the way out. Write
it wherever the key would go, also in a config file:
  curl -H \"Authorization: Bearer smk:ACME_API_KEY\" https://api.acme.com/v1/me
  {\"headers\": {\"Authorization\": \"Bearer smk:ACME_API_KEY\"}}
Every key works in the standard places: Authorization, X-Api-Key and
X-<Vendor>-Token headers, and ?key=, ?api_key= and ?token= in the URL. If the
API wants it anywhere else, say where when you set the key up:
  smk reserve NAME \"api.acme.com\" --header api_key
  smk reserve NAME \"https://api.acme.com/v2/{key}\"
  smk reserve NAME \"https://api.acme.com/data?appid={key}\"
A key put in any other place is not sent; the Smokescreen window asks first.
";

const LIMITS: &str = "\
smk can't deliver a key (check the API's docs before asking anyone for one):
  - in a request's body (many OAuth client secrets), or in WebSocket messages
  - that signs requests instead of being sent (AWS keys, webhook secrets)
  - to anything but HTTPS on port 443 (databases, SSH, gRPC, http://)
  - from a program that ignores HTTPS_PROXY or checks the key's format itself
";

/// `smk COMMAND --help`. None for a command without help of its own.
fn help_for(command: &str) -> Option<String> {
    let text = match command {
        "reserve" => format!(
            "smk reserve NAME \"site\" [--header NAME] [--dry-run]\n\nSet up a key with only its site; its value is added later with\n`smk NAME \"value\"`. Never takes a value: anything that isn't a site is refused.\nRun it again to change the site, until the key has a value.\n\n{SITES}\n{USING}\n{LIMITS}"
        ),
        "set" => format!(
            "smk set NAME [- \"site\"]\nsmk set NAME \"value\" [\"site\"] [--dry-run]\nsmk set NAME - [\"site\"] < file\n\nAdd a key's value. With no value, in a terminal, it asks you to paste it and\ndoesn't show it, so it never appears in a command line, your shell's history or\nthe terminal's scrollback. Run by a program, `-` reads it from stdin instead. Same as\n`smk NAME \"value\"`, but the value is never taken for a site.\nThe site can be left out if the key already has one (smk reserve) or has a\nknown name like OPENAI_API_KEY.\n\n{SITES}"
        ),
        "list" | "ls" => "smk list [--json]\n\nNames, sites and dates, never values. NO VALUE: set up with its site, waiting\nfor its value. --json: [{\"name\", \"sites\", \"updated\", \"pending\", \"tampered\",\n\"spots\", \"asks\"}]. spots: places the key may go besides the standard ones.\nasks: places a program tried, waiting for the user in the window (smk ui).\n".into(),
        "import" => "smk import FILE... [NAME=site...] [--dry-run] [--clear]\nsmk import --find [DIR] [NAME=site...] [--dry-run] [--clear]\n\nAdd every key from dotenv files. Keys already in the vault are left alone.\n  NAME=site   the site for a name smk doesn't know\n  --find      search DIR (default: here) for dotenv files\n  --dry-run   show what would be added, change nothing\n  --clear     then replace each added value in the file with smk:NAME\n".into(),
        "reveal" => "smk reveal NAME\n\nOpens the Smokescreen window, which shows the value after your passphrase.\n".into(),
        "rotate" => "smk rotate NAME\n\nReplaces the key's value; its sites stay the same. In your own terminal it asks\nfor your passphrase, then the new value, and shows neither. Run by a program\n(or piped), it opens the Smokescreen window instead.\n".into(),
        "sites" => "smk sites NAME\n\nOpens the Smokescreen window to change where a key may be sent, after your\npassphrase. For a key without a value yet, use: smk reserve NAME \"site\"\n".into(),
        "rm" | "delete" => "smk rm NAME\n\nOpens the Smokescreen window to delete a key, after your passphrase.\n".into(),
        "ui" | "open" => "smk ui\n\nOpens the Smokescreen window.\n".into(),
        "unlock" => "smk unlock\n\nAsks for your passphrase in this terminal, without showing it, and unlocks the safe so programs can use keys. Showing, changing or deleting a key still needs the passphrase in the window. Run by a program rather than typed in a terminal, it opens the window instead.\n".into(),
        "status" => "smk status\n\nShows the vault, the safe, and whether this terminal uses smk.\n".into(),
        "start" | "stop" => "smk start | stop\n\nStart or stop the safe. While it is stopped, programs can't use keys.\n".into(),
        "agents" => "smk agents [--remove] [--dry-run]\n\nTells the AI agents on this computer that smk exists, so \"add X to smk\" works in\nany project: adds a short note to the global rules of Claude Code, Codex, Gemini\nCLI and Copilot CLI (the ones you have). Run it again to update the note.\n  --remove    take the note out again\n  --dry-run   show the note and the files, change nothing\n".into(),
        "uninstall" => "smk uninstall\n\nRemoves smk's startup entry, PATH entry, global settings and the note from\n`smk agents`. Keeps your vault.\n".into(),
        "help" | "-h" | "--help" | "version" | "-V" | "--version" => help(),
        name if vault::valid_name(name) && !name.starts_with("__") => format!(
            "smk NAME \"value\" \"site\"      add a key (in either order)\nsmk NAME \"site\"              its site now, its value later\nsmk NAME \"value\"             the value of a key set up that way\nsmk NAME - [\"site\"] < file   the value from stdin\n  --dry-run   check it, change nothing\n\nTo say which one is meant: smk reserve NAME \"site\", smk set NAME \"value\"\n\n{SITES}\n{USING}\n{LIMITS}"
        ),
        _ => return None,
    };
    Some(text)
}

fn no_args(rest: &[String]) -> Result<()> {
    match rest.first() {
        None => Ok(()),
        Some(a) => Err(format!("unexpected `{a}`")),
    }
}

// ---------- talking to the safe ----------

fn call(method: &str, path: &str, body: Option<&Value>) -> Result<(u16, Value)> {
    let port = platform::port();
    let mut s = TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_secs(2))
        .map_err(|_| "the safe is not running".to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(60))).ok();
    let text = body.map(Value::to_string).unwrap_or_default();
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Smk: 1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    )
    .map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let raw = String::from_utf8_lossy(&raw);
    let (head, body) = raw
        .split_once("\r\n\r\n")
        .ok_or("bad reply from the safe")?;
    let code = head
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let value = serde_json::from_str(body).unwrap_or(Value::Null);
    Ok((code, value))
}

fn running() -> Option<Value> {
    match call("GET", "/smk/status", None) {
        Ok((200, v)) if v["smokescreen"].is_string() => Some(v),
        _ => None,
    }
}

fn ensure_running() -> Result<Value> {
    if let Some(v) = running() {
        return Ok(v);
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    platform::spawn_detached(&exe, platform::touch_global())?;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(100));
        if let Some(v) = running() {
            return Ok(v);
        }
    }
    Err("the safe did not start. Run `smk __safe` to see why.".into())
}

/// Values only go to a safe that is this same smk binary and locked.
fn send_values(path: &str, body: &Value) -> Result<(u16, Value)> {
    platform::listener_is_genuine(platform::port())?;
    call("POST", path, Some(body))
}

fn open_window(action: &str, name: &str) -> Result<()> {
    ensure_running()?;
    let (code, v) = call(
        "POST",
        "/smk/open",
        Some(&json!({ "action": action, "name": name })),
    )?;
    if code != 200 {
        return Err(v["error"]
            .as_str()
            .unwrap_or("could not open the window")
            .to_string());
    }
    Ok(())
}

/// Before adding anything there must be a vault. Creating one needs a
/// passphrase, which is only ever typed into the Smokescreen window.
fn need_vault() -> Result<()> {
    if ensure_running()?["vault"].as_bool() == Some(true) {
        return Ok(());
    }
    open_window("", "")?;
    Err("no vault yet. Set your passphrase in the Smokescreen window that just opened, then run this again.".into())
}

// ---------- commands ----------

fn interactive() -> bool {
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

/// A value pasted in the terminal, not shown, so it is never in a command
/// line, the shell's history or the scrollback.
fn ask_value(name: &str) -> Result<String> {
    eprint!("Paste the value of {name} (not shown), then Enter: ");
    let _ = std::io::stderr().flush();
    let Some(v) = platform::read_hidden() else {
        return Err(format!(
            "nothing saved. This terminal can't hide what you type: add {name} in the Smokescreen window (smk ui), or pipe it in: smk {name} - < file"
        ));
    };
    Ok(v.trim().to_string())
}

/// Everything piped in on stdin, without its final line break.
fn read_value() -> Result<String> {
    let mut buf = String::new();
    std::io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| format!("cannot read stdin: {e}"))?;
    if let Some(s) = buf.strip_suffix('\n') {
        return Ok(s.strip_suffix('\r').unwrap_or(s).to_string());
    }
    Ok(buf)
}

/// What the arguments after a key's name are.
#[derive(PartialEq, Clone, Copy)]
enum Given {
    /// `smk NAME ...`: a value, unless every argument is a site.
    Either,
    /// `smk reserve NAME ...`
    Sites,
    /// `smk set NAME ...`
    Value,
}

/// `smk NAME "value" "site"`, `smk NAME "site"` (set up a key's site
/// now, its value later) and `smk NAME "value"` (fill in that value, or a
/// well-known name whose site smk knows).
fn add(name: &str, rest: &[String], given: Given) -> Result<()> {
    if !vault::valid_name(name) {
        return Err(vault::bad_name(name));
    }
    if vault::reserved(name) {
        return Err(format!(
            "{name} is a system or smk setting, so smk won't take it over"
        ));
    }
    let usage = || match given {
        Given::Sites => format!("usage: smk reserve {name} \"api.example.com\""),
        Given::Value => format!("usage: smk set {name} \"value\" \"site\""),
        Given::Either => format!(
            "usage: smk {name} \"value\" \"site\"   (or the site now and the value later: smk {name} \"site\", then smk {name} \"value\")"
        ),
    };
    let dry_run = rest.iter().any(|a| a == "--dry-run");
    let (rest, spots) = take_spots(rest)?;
    if let Some(bad) = rest.iter().find(|a| a.starts_with("--")) {
        return Err(format!("unknown option `{bad}`. {}", usage()));
    }
    let (value, site) = value_and_site(name, &rest, given, &usage())?;
    let keys = keys()?;
    if let Some(twin) = keys
        .iter()
        .filter_map(|k| k["name"].as_str())
        .find(|k| k.eq_ignore_ascii_case(name) && *k != name)
    {
        return Err(format!(
            "{twin} is already in the vault, and {name} differs only in case"
        ));
    }
    let existing = keys.iter().find(|k| k["name"] == name);
    let has_value = existing.is_some_and(|e| e["pending"].as_bool() != Some(true));
    let given_sites = vault::normalize_hosts(&site.into_iter().collect::<Vec<_>>())?;
    let spots = spots::settle(&given_sites, &spots)?;
    // Only a site, no value: set the key up without one.
    let Some(typed) = value else {
        let hosts = given_sites;
        if has_value {
            return Err(format!(
                "{name} is already in the vault with a value. Changing its sites needs your approval: smk sites {name}"
            ));
        }
        if dry_run {
            println!(
                "Would set up {name}, sent only to {}{}. Nothing changed.",
                hosts.join(", "),
                spots::described(&spots)
            );
            return Ok(());
        }
        need_vault()?;
        let (code, v) = send_values(
            "/smk/declare",
            &json!({ "name": name, "hosts": hosts, "spots": spots }),
        )?;
        if code != 201 {
            return Err(v["error"]
                .as_str()
                .unwrap_or("the safe refused")
                .to_string());
        }
        println!(
            "{name} will only be sent to {}{}. Add its value, pasted where it isn't shown: smk set {name}",
            sites_of(&v),
            spots::described(&spots)
        );
        if !std::io::stdout().is_terminal() {
            println!(
                "Before asking the user for it, check the API's docs: smk can't put a key in a request's body, sign with it, or send it other than by HTTPS (smk reserve --help)."
            );
        }
        return Ok(());
    };
    if has_value {
        return Err(format!(
            "{name} is already in the vault. Replacing it needs your approval: smk rotate {name}"
        ));
    }
    let mut sites = given_sites;
    let mut spots = spots;
    // The same site again: what it was set up with still holds.
    let same = existing.is_some_and(|e| {
        !texts_of(e, "spots").is_empty() && spots.is_empty() && texts_of(e, "sites") == sites
    });
    if sites.is_empty() || same {
        match existing {
            // Waiting for its value, with the sites and spots it was set up
            // with (maybe by an agent): show them and ask before the key goes
            // there. What you confirm is sent with the value, so a change in
            // between can't slip in.
            Some(e) => {
                sites = texts_of(e, "sites");
                let given = std::mem::replace(&mut spots, texts_of(e, "spots"));
                spots.extend(given);
                spots = spots::settle(&sites, &spots)?;
                if !dry_run
                    && (typed != "-" || interactive())
                    && std::io::stdin().is_terminal()
                    && !confirm(name, &sites, &spots)?
                {
                    forget_typed(name, typed);
                    return Err(format!(
                        "nothing saved. To send {name} somewhere else: smk {name} \"value\" \"site\""
                    ));
                }
            }
            None => sites = vault::default_hosts(name),
        }
    }
    if sites.is_empty() {
        return Err(format!(
            "{name} needs a site, where the key may be sent: smk {name} \"value\" \"api.example.com\" (or set the site first: smk {name} \"api.example.com\")"
        ));
    }
    if dry_run {
        println!(
            "Would add {name}, sent only to {}{}. Nothing changed.",
            sites.join(", "),
            spots::described(&spots)
        );
        return Ok(());
    }
    let value = if typed == "-" && interactive() {
        ask_value(name)?
    } else if typed == "-" {
        read_value()?
    } else {
        typed.to_string()
    };
    need_vault()?;
    if value.is_empty() {
        return Err("the value is empty".into());
    }
    if value == vault::placeholder(name) {
        return Err(format!(
            "that is the placeholder, not the real value of {name}"
        ));
    }
    let (code, v) = send_values(
        "/smk/add",
        &json!({ "name": name, "value": value, "hosts": sites, "spots": spots }),
    )?;
    if code != 201 {
        return Err(v["error"]
            .as_str()
            .unwrap_or("the safe refused")
            .to_string());
    }
    if value.chars().count() < vault::MIN_VALUE {
        println!(
            "Saved {name}. It is under {} characters, so programs can't use it: smk can't hide something that short in a site's replies. See it in the window: smk reveal {name}",
            vault::MIN_VALUE
        );
    } else {
        println!(
            "Added {name} (sent only to {}{})",
            sites_of(&v),
            spots::described(&spots)
        );
    }
    if typed != "-" {
        forget_typed(name, &value);
    }
    Ok(())
}

/// Take what says where the key goes in a request out of the arguments:
/// `--header NAME`, and `{key}` in a site's URL (which leaves the site).
fn take_spots(args: &[String]) -> Result<(Vec<String>, Vec<String>)> {
    let (mut rest, mut spots) = (Vec::new(), Vec::new());
    let mut args = args.iter().filter(|a| *a != "--dry-run");
    while let Some(a) = args.next() {
        if a == "--header" || a.starts_with("--header=") {
            let name = match a.split_once('=') {
                Some((_, n)) => n,
                None => args.next().ok_or("--header needs the header's name")?,
            };
            spots.extend(spots::header(name)?);
        } else if a.contains(spots::KEY) {
            let (hosts, found) = spots::split_sites(&[a])?;
            // Kept with their site: there may be others in the next step.
            for s in found {
                spots.push(match hosts.as_slice() {
                    [h] if !s.contains(" on ") => format!("{s} on {h}"),
                    _ => s,
                });
            }
            rest.push(hosts.join(","));
        } else {
            rest.push(a.clone());
        }
    }
    Ok((rest, spots))
}

/// Which argument is the value and which the site (or several sites, with
/// commas between them). With both, either may come first. A value taken for a
/// site would be stored in plain text, so anything unclear is refused, without
/// repeating it.
fn value_and_site<'a>(
    name: &str,
    args: &'a [String],
    given: Given,
    usage: &str,
) -> Result<(Option<&'a str>, Option<&'a str>)> {
    let every = |arg: &str, test: fn(&str) -> bool| {
        let mut parts = arg.split([',', ' ']).filter(|p| !p.is_empty()).peekable();
        parts.peek().is_some() && parts.all(test)
    };
    let is_site = |a: &str| every(a, vault::looks_like_site);
    let shaped = |a: &str| every(a, vault::site_shaped);
    let not_a_site = || {
        format!("that isn't a site, so nothing was saved. {usage} (a host, a URL or *.example.com)")
    };
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if args.len() > 1 && args.iter().all(|a| is_site(a)) && given != Given::Value {
        return Err(format!(
            "those are all sites. For several, use one list with commas: smk {}{name} \"{}\"",
            if given == Given::Sites {
                "reserve "
            } else {
                ""
            },
            args.join(",")
        ));
    }
    match (given, args.as_slice()) {
        // `smk set NAME`: asked for in the terminal, not shown.
        (Given::Value, []) => Ok((Some("-"), None)),
        (_, []) => Err(usage.into()),
        (Given::Sites, [a]) if is_site(a) => Ok((None, Some(a))),
        (Given::Sites, [_]) => Err(not_a_site()),
        (Given::Either, [a]) if is_site(a) => Ok((None, Some(a))),
        (Given::Either | Given::Value, [a]) => Ok((Some(a), None)),
        (Given::Either, [site, value]) if is_site(site) && !shaped(value) => {
            Ok((Some(value), Some(site)))
        }
        (Given::Either, [a, b]) if is_site(a) && !is_site(b) => Err(format!(
            "can't tell which one is the site, so nothing was saved. Say it with: smk set {name} \"value\" \"site\""
        )),
        (Given::Either | Given::Value, [value, site]) if shaped(site) => {
            Ok((Some(value), Some(site)))
        }
        (Given::Either | Given::Value, [_, _]) => Err(not_a_site()),
        _ => Err(format!(
            "too many arguments. Several sites go in one list with commas: \"a.com,b.com\". {usage}"
        )),
    }
}

/// A value typed as an argument is in the shell's history: take it out, and
/// have the safe keep it out (bash writes its history again when it closes).
fn forget_typed(name: &str, value: &str) {
    let kept_out = send_values("/smk/forget", &json!({ "name": name, "value": value }))
        .is_ok_and(|(code, _)| code == 200);
    if history::scrub(name, value) {
        println!("Took the value out of your shell's history file.");
    }
    if std::io::stdout().is_terminal() {
        println!(
            "This window still shows it, and the up arrow brings it back: close it when you're done.{}",
            if kept_out {
                ""
            } else {
                " Closing it may write the value to the history file again."
            }
        );
    }
}

/// `smk unlock`: let programs use keys, with the passphrase typed in this
/// terminal and never shown. Only in a terminal a person types in: run by a
/// program (an agent's tool, a pipe) it opens the window instead.
fn unlock() -> Result<()> {
    let st = ensure_running()?;
    if st["vault"].as_bool() != Some(true) {
        open_window("", "")?;
        return Err(
            "no vault yet. Set your passphrase in the Smokescreen window that just opened.".into(),
        );
    }
    if st["unlocked"].as_bool() == Some(true) {
        println!("Already unlocked: programs can use keys.");
        return Ok(());
    }
    if !interactive() {
        open_window("", "")?;
        return Err("type the passphrase in a terminal of your own (smk unlock there), or in the Smokescreen window, which just opened.".into());
    }
    eprint!("Passphrase (not shown as you type): ");
    let _ = std::io::stderr().flush();
    let Some(pass) = platform::read_hidden() else {
        return Err("nothing unlocked. In this terminal smk can't hide what you type: use the Smokescreen window (smk ui).".into());
    };
    if pass.is_empty() {
        return Err("nothing typed, nothing unlocked".into());
    }
    let (code, v) = send_values("/smk/unlock", &json!({ "passphrase": pass.as_str() }))?;
    if code != 200 {
        return Err(v["error"]
            .as_str()
            .unwrap_or("the safe refused")
            .to_string());
    }
    println!(
        "Unlocked: programs can use keys until you log out or lock it. Showing or changing a key still asks for the passphrase in the window."
    );
    Ok(())
}

/// Ask in the terminal whether the key may go to these sites, and there.
fn confirm(name: &str, sites: &[String], spots: &[String]) -> Result<bool> {
    eprint!(
        "Send {name} only to {}{}? [y/N] ",
        sites.join(", "),
        spots::described(spots)
    );
    let _ = std::io::stderr().flush();
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .map_err(|e| format!("cannot read your answer: {e}"))?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn texts_of(v: &Value, key: &str) -> Vec<String> {
    v[key]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn sites_of(v: &Value) -> String {
    texts_of(v, "sites").join(", ")
}

/// Keys a program tried to put in a new place, waiting for the user.
fn print_asks(keys: &[Value]) {
    for k in keys {
        for a in texts_of(k, "asks") {
            println!(
                "Not sent: {} {}. Waiting for the user's ALLOW in the Smokescreen window (smk ui).",
                k["name"].as_str().unwrap_or(""),
                spots::describe(&a)
            );
        }
    }
}

/// Every key's name, sites, date and state, as the safe reports them. A
/// sandboxed agent may reach the safe but not the vault file, so the file is
/// only read when the safe isn't there.
fn keys() -> Result<Vec<Value>> {
    if let Ok((200, v)) = call("GET", "/smk/list", None)
        && let Some(keys) = v["keys"].as_array()
    {
        return Ok(keys.clone());
    }
    match std::fs::File::open(vault::vault_path()).map_err(|e| e.kind()) {
        Err(std::io::ErrorKind::NotFound) => return Ok(Vec::new()),
        Err(std::io::ErrorKind::PermissionDenied) => {
            return Err(format!(
                "can't reach the safe on 127.0.0.1:{} and may not read {}. If this runs in a sandbox, allow connections to 127.0.0.1:{0}",
                platform::port(),
                vault::vault_path().display()
            ));
        }
        _ => {}
    }
    Ok(Vault::load()?
        .secrets
        .iter()
        .map(|(n, e)| json!({ "name": n, "sites": e.hosts, "spots": e.spots, "asks": [], "updated": vault::date(e.updated), "pending": e.pending, "tampered": false }))
        .collect())
}

fn list(rest: &[String]) -> Result<()> {
    let json_out = match rest {
        [] => false,
        [f] if f == "--json" => true,
        [a, ..] => return Err(format!("unexpected `{a}`")),
    };
    let keys = keys()?;
    if json_out {
        println!("{}", Value::Array(keys));
        return Ok(());
    }
    if keys.is_empty() {
        println!("No keys yet. Add one: smk NAME \"value\" \"site\"");
        return Ok(());
    }
    let width = keys
        .iter()
        .filter_map(|k| k["name"].as_str())
        .map(str::len)
        .max()
        .unwrap_or(4)
        .max(4);
    println!("{:width$}  {:10}  SITES", "NAME", "UPDATED");
    for k in &keys {
        let sites = texts_of(k, "sites");
        let waiting = k["pending"].as_bool() == Some(true);
        let sites = if k["tampered"].as_bool() == Some(true) {
            "CHANGED OUTSIDE SMK - not used".to_string()
        } else if sites.is_empty() {
            "(no site - never sent; set one: smk sites NAME)".to_string()
        } else {
            sites.join(", ") + &spots::described(&texts_of(k, "spots"))
        };
        println!(
            "{:width$}  {:10}  {sites}",
            k["name"].as_str().unwrap_or(""),
            if waiting {
                "NO VALUE"
            } else {
                k["updated"].as_str().unwrap_or("")
            }
        );
    }
    print_asks(&keys);
    Ok(())
}

fn import(args: &[String]) -> Result<()> {
    // NAME=site gives the site for a name smk doesn't know (repeatable).
    let mut given: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    let mut rest_args = Vec::new();
    for a in args {
        match a.split_once('=') {
            Some((n, h)) if !a.starts_with("--") && vault::valid_name(n) => {
                given.entry(n.to_string()).or_default().push(h.to_string());
            }
            _ => rest_args.push(a.clone()),
        }
    }
    let args = rest_args.as_slice();
    let site_of = |n: &str| -> Result<Vec<String>> {
        match given.get(n) {
            Some(h) => vault::normalize_hosts(h),
            None => Ok(vault::default_hosts(n)),
        }
    };
    let has = |f: &str| args.iter().any(|a| a == f);
    let (dry_run, clear, find) = (has("--dry-run"), has("--clear"), has("--find"));
    let pos: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    if let Some(bad) = args
        .iter()
        .find(|a| a.starts_with("--") && !["--dry-run", "--clear", "--find"].contains(&a.as_str()))
    {
        return Err(format!("unknown option `{bad}`"));
    }
    let files: Vec<std::path::PathBuf> = if find {
        let dir = match pos.as_slice() {
            [] => ".".to_string(),
            [d] => d.to_string(),
            _ => return Err("usage: smk import --find [DIR]".into()),
        };
        if !std::path::Path::new(&dir).is_dir() {
            return Err(format!("{dir} is not a folder"));
        }
        dotenv::find(std::path::Path::new(&dir))
    } else if pos.is_empty() {
        return Err("usage: smk import FILE... or smk import --find [DIR]".into());
    } else {
        pos.iter().map(std::path::PathBuf::from).collect()
    };
    if files.is_empty() {
        println!("No dotenv files found.");
        return Ok(());
    }

    struct Source {
        path: std::path::PathBuf,
        text: String,
        parsed: dotenv::Parsed,
    }
    let mut sources = Vec::new();
    for path in &files {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let parsed = dotenv::parse(&text);
        if !parsed.skipped.is_empty() {
            let lines: Vec<String> = parsed.skipped.iter().map(usize::to_string).collect();
            println!(
                "{}: not KEY=value, skipped line {}",
                path.display(),
                lines.join(", ")
            );
        }
        sources.push(Source {
            path: path.clone(),
            text,
            parsed,
        });
    }

    // One value per name: the last one in a file wins (as dotenv loaders do);
    // across files, the first file wins and a different value is reported.
    let existing: std::collections::BTreeSet<String> = keys()?
        .iter()
        .filter_map(|k| k["name"].as_str().map(str::to_string))
        .collect();
    let mut chosen: std::collections::BTreeMap<String, (String, usize)> = Default::default();
    let mut conflicts = Vec::new();
    let mut skipped = Vec::new();
    for (i, src) in sources.iter().enumerate() {
        let mut last: std::collections::BTreeMap<&str, &str> = Default::default();
        for item in &src.parsed.items {
            last.insert(&item.name, &item.value);
        }
        for (name, value) in last {
            if value.is_empty() || value == vault::placeholder(name) {
                continue;
            }
            if vault::reserved(name) {
                skipped.push(name.to_string());
                continue;
            }
            match chosen.get(name) {
                Some((v, _)) if v != value => {
                    conflicts.push(format!("{name} ({})", src.path.display()))
                }
                Some(_) => {}
                None => {
                    chosen.insert(name.to_string(), (value.to_string(), i));
                }
            }
        }
    }
    let mut nosite = Vec::new();
    for n in chosen.keys() {
        if !existing.contains(n) && site_of(n)?.is_empty() {
            nosite.push(n.clone());
        }
    }
    chosen.retain(|n, _| !nosite.contains(n));
    let (old, new): (Vec<&String>, Vec<&String>) =
        chosen.keys().partition(|n| existing.contains(*n));
    let show = |label: &str, names: &[&String]| {
        if !names.is_empty() {
            let n: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
            println!("{label} ({}): {}", n.len(), n.join(", "));
        }
    };
    if dry_run {
        for f in &files {
            println!("  {}", f.display());
        }
        show("Would add", &new);
        show("Already in the vault, would leave", &old);
        show(
            "No known site, would skip (add NAME=site)",
            &nosite.iter().collect::<Vec<_>>(),
        );
        return Ok(());
    }
    need_vault()?;
    let mut items: Vec<Value> = Vec::new();
    for (n, (v, _)) in chosen.iter().filter(|(n, _)| !existing.contains(*n)) {
        items.push(json!({ "name": n, "value": v, "hosts": site_of(n)? }));
    }
    let (code, report) = send_values("/smk/import", &json!({ "items": items }))?;
    if code != 200 {
        return Err(report["error"]
            .as_str()
            .unwrap_or("the safe refused")
            .to_string());
    }
    let names = |k: &str| -> Vec<String> {
        report[k]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    let added = names("added");
    show("Added", &added.iter().collect::<Vec<_>>());
    show("Already in the vault, left as is", &old);
    show(
        "No known site, not imported (add NAME=site)",
        &nosite.iter().collect::<Vec<_>>(),
    );
    show(
        "Different value in a later file, not imported",
        &conflicts.iter().collect::<Vec<_>>(),
    );
    show(
        "System settings, not imported",
        &skipped.iter().collect::<Vec<_>>(),
    );
    if let Some(f) = report["failed"].as_array().filter(|f| !f.is_empty()) {
        for x in f {
            println!(
                "Failed {}: {}",
                x["name"].as_str().unwrap_or(""),
                x["error"].as_str().unwrap_or("")
            );
        }
    }
    if clear {
        for (i, src) in sources.iter().enumerate() {
            let mine: Vec<&str> = chosen
                .iter()
                .filter(|(n, (_, from))| *from == i && added.contains(n))
                .map(|(n, _)| n.as_str())
                .collect();
            if mine.is_empty() {
                continue;
            }
            let cleared = dotenv::clear(&src.text, &src.parsed, &mine);
            vault::write_atomic(&src.path, cleared.as_bytes())?;
            println!(
                "Replaced {} value(s) in {} with smk:NAME",
                mine.len(),
                src.path.display()
            );
        }
    } else if !added.is_empty() {
        println!(
            "The values are still in the file(s). Run again with --clear to replace them with smk:NAME."
        );
    }
    Ok(())
}

fn open_action(action: &str, rest: &[String]) -> Result<()> {
    let action = if action == "rm" { "delete" } else { action };
    let name = match rest {
        [n] => n.as_str(),
        _ => return Err(format!("usage: smk {action} NAME")),
    };
    if !vault::valid_name(name) {
        return Err(vault::bad_name(name));
    }
    if !keys()?.iter().any(|k| k["name"] == name) {
        if action == "rotate" && interactive() {
            eprint!("{name} is not in the vault. Add it? [y/N] ");
            let mut line = String::new();
            std::io::stdin()
                .read_line(&mut line)
                .map_err(|e| e.to_string())?;
            if line.trim().eq_ignore_ascii_case("y") || line.trim().eq_ignore_ascii_case("yes") {
                return add(name, &[], Given::Either);
            }
            return Ok(());
        }
        return Err(format!(
            "{name} is not in the vault. Add it: smk {name} \"value\" \"site\""
        ));
    }
    if action == "rotate" && interactive() {
        return rotate(name);
    }
    open_window(action, name)?;
    println!("Opened the Smokescreen window: {action} {name} after your passphrase.");
    Ok(())
}

/// `smk rotate NAME` in a terminal a person types in: the passphrase, then
/// the new value, neither shown. The key keeps its sites.
fn rotate(name: &str) -> Result<()> {
    let key = keys()?.into_iter().find(|k| k["name"] == name);
    let sites: Vec<String> = key
        .as_ref()
        .and_then(|k| k["sites"].as_array())
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if key
        .as_ref()
        .is_some_and(|k| k["tampered"].as_bool() == Some(true))
        || sites.is_empty()
    {
        open_window("rotate", name)?;
        return Err(format!(
            "{name} needs fixing in the Smokescreen window, which just opened"
        ));
    }
    eprintln!(
        "Replacing the value of {name}. It stays sent only to {}.",
        sites.join(", ")
    );
    eprint!("Passphrase (not shown as you type): ");
    let _ = std::io::stderr().flush();
    let Some(pass) = platform::read_hidden() else {
        open_window("rotate", name)?;
        return Err("nothing changed. In this terminal smk can't hide what you type: replace it in the Smokescreen window, which just opened.".into());
    };
    if pass.is_empty() {
        return Err("nothing typed, nothing changed".into());
    }
    let value = ask_value(name)?;
    if value.is_empty() {
        return Err("nothing pasted, nothing changed".into());
    }
    let (code, v) = send_values(
        "/smk/rotate",
        &json!({ "name": name, "passphrase": pass.as_str(), "value": value }),
    )?;
    if code != 200 {
        return Err(v["error"]
            .as_str()
            .unwrap_or("the safe refused")
            .to_string());
    }
    println!("Replaced the value of {name}. Programs send the new one from their next request.");
    if v["unlocked"].as_bool() == Some(true) {
        println!("Your passphrase also unlocked the safe: programs can use keys.");
    }
    Ok(())
}

fn status() -> Result<()> {
    let safe = running();
    let exists = match &safe {
        Some(v) => v["vault"].as_bool() == Some(true),
        None => Vault::exists(),
    };
    println!(
        "vault:  {} ({})",
        vault::vault_path().display(),
        if exists {
            format!("{} keys", keys().map(|k| k.len()).unwrap_or(0))
        } else {
            "not created".into()
        }
    );
    match safe {
        Some(v) => println!(
            "safe:   running, pid {}, {}",
            v["pid"],
            if v["unlocked"].as_bool() == Some(true) {
                "ready (programs can use keys)"
            } else {
                "keys off until you unlock: smk unlock in your own terminal, or your passphrase in the Smokescreen window"
            }
        ),
        None => println!("safe:   not running (smk start)"),
    }
    print_asks(&keys().unwrap_or_default());
    let n = std::fs::read_dir(platform::ca_dir())
        .map(|d| d.flatten().count())
        .unwrap_or(0);
    let old = platform::trusted_smk_certs().len();
    if n > 0 || old > 0 {
        let mut line = format!("certificates: {n}, in smk's files (nothing to approve)");
        if old > 0 {
            line.push_str(&format!(
                "; {old} old one(s) from an earlier smk in Windows - remove in smk ui > CERTIFICATES"
            ));
        }
        println!("{line}");
    }
    let proxy = std::env::var("HTTPS_PROXY").unwrap_or_default();
    let want = format!("http://127.0.0.1:{}", platform::port());
    println!(
        "this terminal: {}",
        if proxy == want {
            "uses smk"
        } else {
            "doesn't use smk yet (open a new one; if that says the same, restart the app it runs in)"
        }
    );
    Ok(())
}

fn stop() -> Result<()> {
    if running().is_none() {
        println!("The safe is not running.");
        return Ok(());
    }
    let _ = call("POST", "/smk/stop", None);
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        if running().is_none() {
            println!(
                "Stopped the safe. Until it starts again (smk start), programs that use HTTPS_PROXY can't reach any site, not only the ones with keys."
            );
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("the safe did not stop".into())
}

/// What the install scripts run after putting the binary in place: start at
/// login, put smk on PATH, set the global variables, start the safe and open
/// the window for the passphrase. Safe to run again.
fn setup(rest: &[String]) -> Result<()> {
    no_args(rest)?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    if platform::touch_global() {
        platform::autostart_install(&exe)?;
        #[cfg(windows)]
        if let Some(dir) = exe.parent()
            && platform::path_add(dir)?
        {
            println!("Added {} to your PATH.", dir.display());
        }
    }
    std::fs::create_dir_all(vault::home()).map_err(|e| e.to_string())?;
    safe::sync_env();
    // Certificates are trusted by the safe when you unlock, from its memory:
    // never from the files here, which other programs could swap.
    ensure_running()?;
    if !Vault::exists() {
        open_window("", "")?;
        println!("Next: choose your passphrase in the Smokescreen window that just opened.");
    }
    println!("The safe starts when you log in. Open a new terminal so programs use smk.");
    println!("To tell your AI agents about smk, in every project: smk agents");
    Ok(())
}

fn uninstall(rest: &[String]) -> Result<()> {
    no_args(rest)?;
    if platform::touch_global() {
        platform::autostart_remove()?;
        platform::untrust_ca();
        // A rules file it can't change is reported, not a reason to stop here.
        let _ = agents::run(true, false);
        #[cfg(windows)]
        if let Some(dir) = std::env::current_exe()
            .ok()
            .and_then(|e| e.parent().map(|d| d.to_path_buf()))
        {
            platform::path_remove(&dir)?;
        }
    }
    safe::restore_env()?;
    if running().is_some() {
        stop()?;
    }
    println!(
        "Uninstalled: the safe no longer starts at login and the global variables are back as they were.\nYour vault is still at {} (delete that folder to remove it).",
        vault::home().display()
    );
    Ok(())
}
