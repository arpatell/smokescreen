//! The vault: one JSON file per user. Names and sites are plain text so agents
//! can see what exists. Every value is age-encrypted (ML-KEM-768 + X25519) to a
//! key pair whose private half is itself encrypted with the user's passphrase.
//! The value is sealed together with its name and its sites, so editing the
//! file cannot point a key at a different site or swap two keys.

use age::secrecy::{ExposeSecret, SecretString};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

pub type Result<T> = std::result::Result<T, String>;

pub const FORMAT: u32 = 2;
pub const MIN_PASSPHRASE: usize = 8;
/// Shorter values can be kept but are never sent to a site: they could match
/// ordinary text in replies (every match is masked), and are easy to guess.
pub const MIN_VALUE: usize = 8;
const MAX_VALUE: usize = 1 << 20;
pub const TAMPERED: &str = "was changed outside smk";

/// Passwords seen most often in breaches (NCSC's top 100,000, from SecLists,
/// MIT licence), only those of 8 or more characters, lower case, sorted.
const COMMON_PASSWORDS: &str = include_str!("../assets/common-passwords.txt");

/// Why a new passphrase is too weak, in the window's words, or None.
pub fn passphrase_problem(p: &str) -> Option<String> {
    if p.chars().count() < MIN_PASSPHRASE {
        return Some(format!("AT LEAST {MIN_PASSPHRASE} CHARACTERS"));
    }
    let lower = p.to_ascii_lowercase();
    let letters: String = lower.chars().filter(|c| c.is_alphabetic()).collect();
    let mut chars = lower.chars();
    let first = chars.next();
    let one_char = chars.all(|c| Some(c) == first);
    let common = COMMON_PASSWORDS
        .lines()
        .collect::<Vec<_>>()
        .binary_search(&lower.as_str())
        .is_ok();
    if one_char
        || common
        || ["smokescreen", "smk", "password", "passphrase"].contains(&letters.as_str())
    {
        return Some("TOO COMMON - PICK ANOTHER".into());
    }
    None
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Entry {
    /// Sites this key may be sent to. A copy of what is sealed in `value`.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Places in a request it may go besides the standard ones (see `spots`).
    /// A copy of what is sealed in `value`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spots: Vec<String>,
    /// base64 age ciphertext of the sealed `{n, h, s, v}` record.
    pub value: String,
    pub updated: u64,
    /// Set up with its sites but no value yet (`smk NAME "site"`): the next
    /// `smk NAME "value"` fills it in. Only for display; the safe goes by the
    /// sealed record, whose value is then empty.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pending: bool,
}

#[derive(Serialize, Deserialize)]
pub struct Vault {
    pub smokescreen: u32,
    pub recipient: String,
    pub identity: String,
    pub secrets: BTreeMap<String, Entry>,
    /// The local certificate authority used to add keys to HTTPS requests,
    /// sealed like a value. Its private key exists only inside the safe.
    /// From smk before 0.1.1: one authority valid for every site. Replaced by
    /// `cas` the next time the vault is unlocked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<String>,
    /// Local certificate authorities, each limited (X.509 name constraints) to
    /// the domains its keys are sent to: whoever got one could only ever pose
    /// as those domains. A new one is made when a key names a new domain.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cas: Vec<CaEntry>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct CaEntry {
    /// The domains it may vouch for. A copy of what is sealed in `key`.
    pub domains: Vec<String>,
    /// Its certificate (public), PEM.
    pub cert: String,
    /// base64 age ciphertext of `{"domains": [...], "key": "<PEM>"}`.
    pub key: String,
}

#[derive(Serialize, Deserialize)]
struct Sealed {
    n: String,
    h: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    s: Vec<String>,
    v: String,
}

impl Drop for Sealed {
    fn drop(&mut self) {
        self.v.zeroize();
    }
}

/// A decrypted secret. Only ever exists inside the safe.
#[derive(Clone, Default)]
pub struct Secret {
    pub value: Zeroizing<String>,
    pub hosts: Vec<String>,
    pub spots: Vec<String>,
}

pub fn home() -> PathBuf {
    if let Some(dir) = std::env::var_os("SMOKESCREEN_HOME").filter(|d| !d.is_empty()) {
        return PathBuf::from(dir);
    }
    let vars: &[&str] = if cfg!(windows) {
        &["USERPROFILE", "HOME"]
    } else {
        &["HOME", "USERPROFILE"]
    };
    let base = vars
        .iter()
        .find_map(|v| std::env::var_os(v).filter(|d| !d.is_empty()))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join(".smokescreen")
}

pub fn vault_path() -> PathBuf {
    home().join("vault.json")
}

pub fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c == '_' || c.is_ascii_alphabetic())
        && chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
        && name.len() <= 128
}

/// Names smk must never set globally: the system's own variables and the
/// ones smk uses to route traffic. Compared without case (Windows ignores it).
pub fn reserved(name: &str) -> bool {
    const RESERVED: &[&str] = &[
        "PATH",
        "PATHEXT",
        "HOME",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "TEMP",
        "TMP",
        "TMPDIR",
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "WINDIR",
        "COMSPEC",
        "OS",
        "SHELL",
        "USER",
        "USERNAME",
        "LOGNAME",
        "LANG",
        "TERM",
        "PWD",
        "PSMODULEPATH",
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "NODE_USE_ENV_PROXY",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        "NODE_OPTIONS",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
    ];
    let upper = name.to_ascii_uppercase();
    RESERVED.contains(&upper.as_str())
        || upper.starts_with("SMOKESCREEN")
        || upper.starts_with("SMK_")
}

pub fn placeholder(name: &str) -> String {
    format!("smk:{name}")
}

/// A host name or `*.domain` pattern, lower-cased. No schemes, ports or paths.
pub fn normalize_host(raw: &str) -> Result<String> {
    let mut h = raw.trim().to_ascii_lowercase();
    for scheme in ["https://", "http://"] {
        if let Some(rest) = h.strip_prefix(scheme) {
            h = rest.to_string();
        }
    }
    let h = h
        .split('/')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_string();
    let bare = h.strip_prefix("*.").unwrap_or(&h);
    let ok = !bare.is_empty()
        && bare.len() <= 253
        && bare.contains('.')
        && bare
            .split('.')
            .all(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
    if !ok {
        return Err(format!(
            "`{raw}` is not a site name. Use a host like api.example.com (or *.example.com)"
        ));
    }
    if h.starts_with("*.") && public_suffix(bare) {
        return Err(format!(
            "`{raw}` would send the key to anyone's site: anybody can make a name under {bare}. \
             Name the exact host instead, like api.{bare}"
        ));
    }
    Ok(h)
}

/// A name under which anyone can register their own: `com`, `co.uk`, and
/// shared hosting like `github.io` or `vercel.app` (the Public Suffix List).
pub fn public_suffix(domain: &str) -> bool {
    psl::suffix(domain.as_bytes())
        .is_some_and(|s| s.is_known() && s.as_bytes() == domain.as_bytes())
}

/// The domain a site belongs to (`api.example.co.uk` -> `example.co.uk`),
/// which gets its own certificate authority. A host that is itself a public
/// suffix (`s3.amazonaws.com`) is its own domain.
pub fn ca_domain(pattern: &str) -> String {
    let bare = pattern.strip_prefix("*.").unwrap_or(pattern);
    psl::domain_str(bare).unwrap_or(bare).to_string()
}

pub fn normalize_hosts<S: AsRef<str>>(raw: &[S]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for r in raw {
        for part in r
            .as_ref()
            .split([',', ' '])
            .filter(|p| !p.trim().is_empty())
        {
            let h = normalize_host(part)?;
            if !out.contains(&h) {
                out.push(h);
            }
        }
    }
    out.sort();
    Ok(out)
}

pub fn host_matches(pattern: &str, host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    match pattern.strip_prefix("*.") {
        // A wildcard over a public suffix (only possible in a vault from an
        // older smk) matches nothing.
        Some(domain) => !public_suffix(domain) && host.ends_with(&format!(".{domain}")),
        None => host == pattern,
    }
}

/// Sites for well-known key names, so most keys need no setup.
pub fn default_hosts(name: &str) -> Vec<String> {
    const KNOWN: &[(&[&str], &[&str])] = &[
        (&["OPENAI_API_KEY"], &["api.openai.com"]),
        (&["ANTHROPIC_API_KEY"], &["api.anthropic.com"]),
        (
            &[
                "GEMINI_API_KEY",
                "GOOGLE_API_KEY",
                "GOOGLE_GENERATIVE_AI_API_KEY",
            ],
            &["generativelanguage.googleapis.com"],
        ),
        (&["GROQ_API_KEY"], &["api.groq.com"]),
        (&["MISTRAL_API_KEY"], &["api.mistral.ai"]),
        (&["OPENROUTER_API_KEY"], &["openrouter.ai"]),
        (&["DEEPSEEK_API_KEY"], &["api.deepseek.com"]),
        (&["XAI_API_KEY"], &["api.x.ai"]),
        (&["COHERE_API_KEY", "CO_API_KEY"], &["api.cohere.com"]),
        (&["TOGETHER_API_KEY"], &["api.together.xyz"]),
        (&["FIREWORKS_API_KEY"], &["api.fireworks.ai"]),
        (
            &["PERPLEXITY_API_KEY", "PPLX_API_KEY"],
            &["api.perplexity.ai"],
        ),
        (
            &["HF_TOKEN", "HUGGINGFACE_API_KEY", "HUGGING_FACE_HUB_TOKEN"],
            &["huggingface.co", "router.huggingface.co"],
        ),
        (&["GITHUB_TOKEN", "GH_TOKEN"], &["api.github.com"]),
        (
            &["STRIPE_SECRET_KEY", "STRIPE_API_KEY"],
            &["api.stripe.com"],
        ),
        (&["RESEND_API_KEY"], &["api.resend.com"]),
        (&["SENDGRID_API_KEY"], &["api.sendgrid.com"]),
        (&["SLACK_BOT_TOKEN", "SLACK_TOKEN"], &["slack.com"]),
        (&["NOTION_API_KEY", "NOTION_TOKEN"], &["api.notion.com"]),
        (&["LINEAR_API_KEY"], &["api.linear.app"]),
        (&["CLOUDFLARE_API_TOKEN"], &["api.cloudflare.com"]),
        (&["VERCEL_TOKEN"], &["api.vercel.com"]),
        (&["ELEVENLABS_API_KEY"], &["api.elevenlabs.io"]),
        (&["REPLICATE_API_TOKEN"], &["api.replicate.com"]),
    ];
    KNOWN
        .iter()
        .find(|(names, _)| names.contains(&name))
        .map(|(_, hosts)| hosts.iter().map(|h| h.to_string()).collect())
        .unwrap_or_default()
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `YYYY-MM-DD` (UTC) for a unix time.
pub fn date(secs: u64) -> String {
    let days = (secs / 86_400) as i64 + 719_468;
    let era = days.div_euclid(146_097);
    let doe = days.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

impl Vault {
    pub fn exists() -> bool {
        vault_path().is_file()
    }

    pub fn load() -> Result<Vault> {
        let path = vault_path();
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err("no vault yet. Run `smk ui` to set your passphrase.".into());
            }
            Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
        };
        let vault: Vault = serde_json::from_slice(&bytes)
            .map_err(|e| format!("{} is damaged: {e}", path.display()))?;
        if vault.smokescreen > FORMAT {
            return Err(format!(
                "{} was written by a newer smk (format {}). Update smk.",
                path.display(),
                vault.smokescreen
            ));
        }
        if vault.smokescreen < FORMAT {
            return Err(format!(
                "{} is from smk 0.1 (format {}). Move it aside and import your keys again.",
                path.display(),
                vault.smokescreen
            ));
        }
        Ok(vault)
    }

    /// A new vault with a fresh key pair, its private key locked by `passphrase`.
    pub fn create(passphrase: &SecretString) -> Result<(Vault, age::pq::Identity)> {
        let identity = age::pq::Identity::generate();
        let mut vault = Vault {
            smokescreen: FORMAT,
            recipient: identity.to_public().to_string(),
            identity: String::new(),
            secrets: BTreeMap::new(),
            ca: None,
            cas: Vec::new(),
        };
        vault.lock_identity(&identity, passphrase)?;
        Ok((vault, identity))
    }

    fn lock_identity(
        &mut self,
        identity: &age::pq::Identity,
        passphrase: &SecretString,
    ) -> Result<()> {
        let mut recipient = age::scrypt::Recipient::new(passphrase.clone());
        if let Some(log_n) = test_work_factor() {
            recipient.set_work_factor(log_n);
        }
        let sealed = age::encrypt(&recipient, identity.to_string().expose_secret().as_bytes())
            .map_err(|e| format!("could not lock the vault key: {e}"))?;
        self.identity = B64.encode(sealed);
        Ok(())
    }

    /// Decrypt the private key with the passphrase.
    pub fn unlock(&self, passphrase: &SecretString) -> Result<age::pq::Identity> {
        let sealed = B64
            .decode(&self.identity)
            .map_err(|_| "the vault key is damaged".to_string())?;
        let mut scrypt = age::scrypt::Identity::new(passphrase.clone());
        if test_work_factor().is_some() {
            scrypt.set_max_work_factor(22);
        }
        let plain = age::decrypt(&scrypt, &sealed).map_err(|e| match e {
            age::DecryptError::DecryptionFailed | age::DecryptError::NoMatchingKeys => {
                "wrong passphrase".to_string()
            }
            other => format!("could not unlock the vault: {other}"),
        })?;
        let text = String::from_utf8(plain).map_err(|_| "the vault key is damaged".to_string())?;
        let identity: age::pq::Identity = text
            .trim()
            .parse()
            .map_err(|_| "the vault key is damaged".to_string())?;
        if identity.to_public().to_string() != self.recipient {
            return Err(format!(
                "the vault's public key {TAMPERED}: it does not match the private key. Keys added \
                 since then may be readable by whoever changed it."
            ));
        }
        Ok(identity)
    }

    pub fn rekey(
        &mut self,
        identity: &age::pq::Identity,
        new_passphrase: &SecretString,
    ) -> Result<()> {
        self.lock_identity(identity, new_passphrase)
    }

    fn recipient(&self) -> Result<age::pq::Recipient> {
        self.recipient
            .parse()
            .map_err(|_| "the vault's public key is damaged".to_string())
    }

    pub fn seal_bytes(&self, plain: &[u8]) -> Result<String> {
        let sealed = age::encrypt(&self.recipient()?, plain)
            .map_err(|e| format!("could not encrypt: {e}"))?;
        Ok(B64.encode(sealed))
    }

    pub fn open_bytes(identity: &age::pq::Identity, sealed: &str) -> Result<Vec<u8>> {
        let sealed = B64.decode(sealed).map_err(|_| "damaged".to_string())?;
        age::decrypt(identity, &sealed)
            .map_err(|_| "cannot be decrypted with this vault's key".into())
    }

    pub fn open(&self, identity: &age::pq::Identity, name: &str) -> Result<Secret> {
        let entry = self
            .secrets
            .get(name)
            .ok_or_else(|| format!("{name} is not in the vault"))?;
        let plain = Zeroizing::new(
            Self::open_bytes(identity, &entry.value).map_err(|e| format!("{name} {e}"))?,
        );
        let mut sealed: Sealed =
            serde_json::from_slice(&plain).map_err(|_| format!("{name} is damaged"))?;
        if sealed.n != name || sealed.h != entry.hosts || sealed.s != entry.spots {
            return Err(format!("{name} {TAMPERED}: its name or sites were edited"));
        }
        Ok(Secret {
            value: Zeroizing::new(std::mem::take(&mut sealed.v)),
            hosts: std::mem::take(&mut sealed.h),
            spots: std::mem::take(&mut sealed.s),
        })
    }

    /// A name and its sites, with no value yet.
    pub fn put_pending(&mut self, name: &str, hosts: &[String], spots: &[String]) -> Result<()> {
        if !valid_name(name) {
            return Err(bad_name(name));
        }
        self.seal(name, "", hosts, spots, true)
    }

    pub fn put(
        &mut self,
        name: &str,
        value: &str,
        hosts: &[String],
        spots: &[String],
    ) -> Result<()> {
        if !valid_name(name) {
            return Err(bad_name(name));
        }
        if value.is_empty() {
            return Err(format!("{name}: the value is empty"));
        }
        if value.len() > MAX_VALUE {
            return Err(format!("{name}: the value is larger than 1 MiB"));
        }
        self.seal(name, value, hosts, spots, false)
    }

    fn seal(
        &mut self,
        name: &str,
        value: &str,
        hosts: &[String],
        spots: &[String],
        pending: bool,
    ) -> Result<()> {
        let hosts = normalize_hosts(hosts)?;
        let spots = crate::spots::settle(&hosts, spots)?;
        let record = Sealed {
            n: name.to_string(),
            h: hosts.clone(),
            s: spots.clone(),
            v: value.to_string(),
        };
        let json = Zeroizing::new(serde_json::to_vec(&record).map_err(|e| e.to_string())?);
        let sealed = self.seal_bytes(&json)?;
        self.secrets.insert(
            name.to_string(),
            Entry {
                hosts,
                spots,
                value: sealed,
                updated: now(),
                pending,
            },
        );
        Ok(())
    }

    pub fn save(&self) -> Result<()> {
        let dir = home();
        fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        restrict_dir(&dir);
        let json = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        write_atomic(&vault_path(), &json)
    }
}

/// Whether a lone argument is a site rather than a key's value: a host name
/// (or URL) under a known public suffix, like `api.example.com`. Keys never
/// end in a real top-level domain, so a value is never mistaken for a site
/// (which would store it in plain text).
pub fn looks_like_site(arg: &str) -> bool {
    if !site_shaped(arg) {
        return false;
    }
    let Ok(h) = normalize_host(arg) else {
        return false;
    };
    let bare = h.strip_prefix("*.").unwrap_or(&h);
    bare.split('.').all(|l| l.len() <= 63)
        && psl::suffix(bare.as_bytes()).is_some_and(|s| s.is_known())
}

/// Whether an argument is written like a site, even one no public suffix
/// covers (`api.corp.internal`). A token such as a JWT isn't.
pub fn site_shaped(arg: &str) -> bool {
    // Keys mix cases and use `_ = +`; site names as people type them don't.
    // The path of a URL can hold anything: only its host counts.
    let host = match arg.split_once("://") {
        Some(("https" | "http", rest)) => rest.split('/').next().unwrap_or(""),
        _ => arg,
    };
    host.contains('.')
        && host
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-.*:/".contains(c))
}

pub fn bad_name(name: &str) -> String {
    format!(
        "`{name}` is not a valid name: use letters, digits and _, not starting with a digit (like OPENAI_API_KEY)"
    )
}

fn test_work_factor() -> Option<u8> {
    if cfg!(test) {
        return Some(10);
    }
    // Only honoured by builds made for the end-to-end tests, never by releases.
    if cfg!(feature = "e2e") {
        return std::env::var("SMK_E2E_WORK_FACTOR")
            .ok()
            .and_then(|v| v.parse().ok());
    }
    None
}

/// Write to a temp file in the same folder, then rename over the target.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    let result = (|| -> std::io::Result<()> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        let mut tries = 0;
        loop {
            match fs::rename(&tmp, path) {
                Ok(()) => return Ok(()),
                // Windows refuses while another program holds the file open.
                Err(_) if tries < 40 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(e) => return Err(e),
            }
        }
    })();
    result.map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("cannot write {}: {e}", path.display())
    })
}

fn restrict_dir(_dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(_dir, fs::Permissions::from_mode(0o700));
    }
}

/// A lock file so two writers never write the vault at once.
pub struct Lock(PathBuf);

impl Lock {
    pub fn acquire() -> Result<Lock> {
        let dir = home();
        fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        let path = dir.join("vault.lock");
        let start = Instant::now();
        loop {
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(_) => return Ok(Lock(path)),
                // Windows reports "access denied" while another writer is still deleting the lock.
                Err(e)
                    if e.kind() == ErrorKind::AlreadyExists
                        || (cfg!(windows) && e.kind() == ErrorKind::PermissionDenied) =>
                {
                    let stale = fs::metadata(&path)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.elapsed().ok())
                        .is_some_and(|age| age > Duration::from_secs(30));
                    if stale {
                        let _ = fs::remove_file(&path);
                        continue;
                    }
                    if start.elapsed() > Duration::from_secs(10) {
                        return Err(format!(
                            "the vault is busy. If nothing else is writing it, delete {}",
                            path.display()
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(format!("cannot lock {}: {e}", path.display())),
            }
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for ok in ["A", "_x", "OPENAI_API_KEY", "a1_b2"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in ["", "1A", "A-B", "A B", "A.B", "é", "A=B"] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn hosts() {
        assert_eq!(
            normalize_host("https://API.Helios.com/v1").unwrap(),
            "api.helios.com"
        );
        assert_eq!(normalize_host("*.helios.com").unwrap(), "*.helios.com");
        for bad in ["", "localhost", "a b.com", "http://", "*.com."] {
            assert!(normalize_host(bad).is_err(), "{bad}");
        }
        assert!(host_matches("api.helios.com", "API.helios.com."));
        assert!(!host_matches("api.helios.com", "evil.api.helios.com"));
        assert!(host_matches("*.helios.com", "eu.api.helios.com"));
        assert!(!host_matches("*.helios.com", "helios.com.evil.net"));
        assert!(!host_matches("*.helios.com", "evilhelios.com"));
        assert_eq!(default_hosts("OPENAI_API_KEY"), ["api.openai.com"]);
        assert!(default_hosts("HELIOS_API_KEY").is_empty());
    }

    /// Wildcards over names anyone can register under would send a key to
    /// strangers' servers.
    #[test]
    fn no_wildcards_over_public_suffixes() {
        for bad in [
            "*.co.uk",
            "*.github.io",
            "*.vercel.app",
            "*.s3.amazonaws.com",
            "*.com.au",
        ] {
            assert!(normalize_host(bad).is_err(), "{bad}");
            // Nor do they match anything if an older vault has one.
            assert!(!host_matches(bad, "someone.github.io"), "{bad}");
        }
        for ok in [
            "*.example.co.uk",
            "*.helius-rpc.com",
            "me.github.io",
            "api.example.com",
        ] {
            assert!(normalize_host(ok).is_ok(), "{ok}");
        }
        assert!(host_matches("*.example.co.uk", "api.example.co.uk"));
    }

    #[test]
    fn ca_domains() {
        assert_eq!(ca_domain("mainnet.helius-rpc.com"), "helius-rpc.com");
        assert_eq!(ca_domain("*.example.co.uk"), "example.co.uk");
        assert_eq!(ca_domain("api.example.co.uk"), "example.co.uk");
        assert_eq!(ca_domain("me.github.io"), "me.github.io");
        assert_eq!(ca_domain("s3.amazonaws.com"), "s3.amazonaws.com");
    }

    #[test]
    fn tells_sites_from_values() {
        for site in [
            "api.example.com",
            "mainnet.helius-rpc.com",
            "https://api.openai.com/v1",
            "https://api.example.com/V1/Some_Path?x=1",
            "*.example.co.uk",
            "example.io",
        ] {
            assert!(looks_like_site(site), "{site} is a site");
        }
        for value in [
            "sk-proj-abc123def456",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.SflKxwRJSMeKKF2QT4fwpM",
            "abc.def",
            "ghp_16C7e42F292c6912E7710c838347Ae178B4a",
            "Api.Example.com",
            "a-value-1",
            "key.with.notatld",
        ] {
            assert!(!looks_like_site(value), "{value} is a value");
        }
    }

    #[test]
    fn keys_can_wait_for_their_value() {
        let pass = SecretString::from("correct horse".to_string());
        let (mut v, id) = Vault::create(&pass).unwrap();
        v.put_pending("LATER_KEY", &["api.example.com".to_string()], &[])
            .unwrap();
        let hosts = v.secrets["LATER_KEY"].hosts.clone();
        assert!(v.secrets["LATER_KEY"].pending);
        assert_eq!(hosts, vec!["api.example.com"]);
        let s = v.open(&id, "LATER_KEY").unwrap();
        assert!(s.value.is_empty());
        assert_eq!(s.hosts, hosts);
        v.put("LATER_KEY", "the-real-value", &hosts, &[]).unwrap();
        assert!(!v.secrets["LATER_KEY"].pending);
        assert_eq!(*v.open(&id, "LATER_KEY").unwrap().value, "the-real-value");
    }

    #[test]
    fn values_can_have_any_length() {
        let pass = SecretString::from("correct horse".to_string());
        let (mut vault, id) = Vault::create(&pass).unwrap();
        let site = ["api.example.com".to_string()];
        for value in ["1", "a short message", "12345678"] {
            vault.put("K", value, &site, &[]).unwrap();
            assert_eq!(*vault.open(&id, "K").unwrap().value, value);
        }
        assert!(vault.put("K", "", &site, &[]).is_err());
    }

    #[test]
    fn weak_passphrases() {
        for weak in [
            "short",
            "password",
            "Password1",
            "PASSWORD123",
            "qwertyuiop",
            "iloveyou2",
            "aaaaaaaaaa",
            "smokescreen1!",
            "12345678",
        ] {
            assert!(passphrase_problem(weak).is_some(), "{weak}");
        }
        for ok in [
            "correct horse battery",
            "plum-otter-31-lantern",
            "Tr0ub4dor&3x!",
        ] {
            assert_eq!(passphrase_problem(ok), None, "{ok}");
        }
    }

    #[test]
    fn dates() {
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(951_782_400), "2000-02-29");
        assert_eq!(date(1_797_465_600), "2026-12-17");
    }

    #[test]
    fn seal_unlock_open() {
        let pass = SecretString::from("correct horse".to_string());
        let (mut vault, _) = Vault::create(&pass).unwrap();
        vault
            .put(
                "API_KEY",
                "s3cret value\nline2",
                &["api.example.com".into()],
                &[],
            )
            .unwrap();
        let json = serde_json::to_string(&vault).unwrap();
        assert!(json.contains("API_KEY") && json.contains("api.example.com"));
        assert!(!json.contains("s3cret"));

        let wrong = SecretString::from("wrong passphrase".to_string());
        assert_eq!(vault.unlock(&wrong).err().unwrap(), "wrong passphrase");

        let id = vault.unlock(&pass).unwrap();
        let s = vault.open(&id, "API_KEY").unwrap();
        assert_eq!(*s.value, "s3cret value\nline2");
        assert_eq!(s.hosts, ["api.example.com"]);

        let new_pass = SecretString::from("another passphrase".to_string());
        vault.rekey(&id, &new_pass).unwrap();
        assert!(vault.unlock(&pass).is_err());
        let id2 = vault.unlock(&new_pass).unwrap();
        assert_eq!(
            *vault.open(&id2, "API_KEY").unwrap().value,
            "s3cret value\nline2"
        );
    }

    #[test]
    fn edited_sites_and_swapped_entries_are_detected() {
        let pass = SecretString::from("correct horse".to_string());
        let (mut vault, id) = Vault::create(&pass).unwrap();
        vault
            .put(
                "A",
                "a-value-1",
                &["a.example.com".into()],
                &["header api_key".into()],
            )
            .unwrap();
        vault
            .put("B", "b-value-2", &["b.example.com".into()], &[])
            .unwrap();
        assert_eq!(vault.open(&id, "A").unwrap().spots, ["header api_key"]);
        // Let A's key into another place, or at another site, by editing the
        // plain-text copy.
        vault.secrets.get_mut("A").unwrap().spots = vec!["header title".into()];
        assert!(vault.open(&id, "A").err().unwrap().contains(TAMPERED));
        vault.secrets.get_mut("A").unwrap().spots = vec!["header api_key".into()];
        vault.secrets.get_mut("A").unwrap().hosts = vec!["evil.example.com".into()];
        assert!(vault.open(&id, "A").err().unwrap().contains(TAMPERED));
        // Move B's sealed value under A's name.
        let b = vault.secrets["B"].clone();
        vault.secrets.insert("A".into(), b);
        assert!(vault.open(&id, "A").err().unwrap().contains(TAMPERED));
    }

    #[test]
    fn swapped_public_key_is_detected() {
        let pass = SecretString::from("correct horse".to_string());
        let (mut vault, _) = Vault::create(&pass).unwrap();
        vault.recipient = age::pq::Identity::generate().to_public().to_string();
        let err = vault.unlock(&pass).err().unwrap();
        assert!(err.contains(TAMPERED), "{err}");
    }
}
