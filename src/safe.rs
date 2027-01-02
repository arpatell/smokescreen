//! The safe: one locked background process per user. It is the only place a
//! key's value ever exists outside the encrypted vault file. It runs the proxy,
//! the control interface the CLI talks to, and the approval window.

use crate::platform;
use crate::proxy::{self, Head, Key};
use crate::spots;
use crate::vault::{self, CaEntry, Result, Secret, Vault};
use age::secrecy::SecretString;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// How many times a key's own site may stall on what could be the start of
/// the key before smk stops sending that key (see `proxy::Masker`).
const PROBE_LIMIT: u32 = 3;

pub struct Unlocked {
    pub identity: age::pq::Identity,
    pub keys: HashMap<String, Secret>,
    cas: Vec<Ca>,
}

/// A local certificate authority, limited to some domains.
struct Ca {
    domains: Vec<String>,
    /// When it was made (seconds since 1970); 0 for one made before smk
    /// recorded it, which is renewed at the next unlock.
    made: u64,
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    der: rustls::pki_types::CertificateDer<'static>,
}

fn check_name(name: &str) -> Result<()> {
    if !vault::valid_name(name) {
        return Err(vault::bad_name(name));
    }
    if vault::reserved(name) {
        return Err(format!(
            "{name} is a system or smk setting, so smk won't take it over"
        ));
    }
    Ok(())
}

fn no_case_twin(v: &Vault, name: &str) -> Result<()> {
    match v
        .secrets
        .keys()
        .find(|k| k.eq_ignore_ascii_case(name) && *k != name)
    {
        Some(other) => Err(format!(
            "{other} is already in the vault, and {name} differs only in case"
        )),
        None => Ok(()),
    }
}

fn already(name: &str) -> String {
    format!("{name} is already in the vault. Replacing it needs your approval: smk rotate {name}")
}

/// Whether a certificate authority for `domain` may vouch for `host`.
fn covers(domain: &str, host: &str) -> bool {
    host == domain
        || host
            .strip_suffix(domain)
            .is_some_and(|rest| rest.ends_with('.'))
}

/// A program put a key's placeholder somewhere the key isn't approved for.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Ask {
    pub name: String,
    /// The site the request was for.
    pub host: String,
    /// `header NAME`, `param NAME` or `path /v2/{key}` (see `spots`).
    pub spot: String,
}

/// More than this many questions waiting for you: further ones are dropped.
const MAX_ASKS: usize = 10;

pub struct State {
    pub unlocked: Option<Unlocked>,
    /// Keys whose name or sites were edited outside smk. Never sent anywhere.
    pub tampered: Vec<String>,
    last_prompt: Option<Instant>,
    certs: HashMap<String, Arc<rustls::ServerConfig>>,
    /// An empty revocation list per local CA (by its first domain). Windows'
    /// TLS (Schannel: curl, PowerShell) refuses certificates whose revocation
    /// it can't check, so every certificate points to its CA's list.
    crls: HashMap<String, Vec<u8>>,
    /// The local CAs' certificates (public), by first domain, as proven by
    /// their sealed keys. These are the ones written for programs to trust.
    ca_pems: BTreeMap<String, String>,
    /// Sites whose programs refused smk's certificate: tunnelled untouched.
    passthrough: HashSet<String>,
    /// Times a key's site stalled on what could be the start of the key.
    probes: HashMap<String, u32>,
    /// Keys no longer sent anywhere until the passphrase is typed again,
    /// because something kept probing them.
    suspended: HashSet<String>,
    /// New places programs tried to put keys, waiting for your ALLOW or DENY,
    /// and when the window last came up for each.
    asks: Vec<(Ask, Instant)>,
    /// Those you denied: not asked again while the safe runs.
    denied: HashSet<Ask>,
}

/// What a passphrase was typed for.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Pass {
    Create,
    Unlock,
    Change,
}

pub enum UiEvent {
    Open {
        action: String,
        name: String,
    },
    Prompt {
        reason: String,
    },
    Changed,
    /// Unlocked from a terminal (`smk unlock`): the window's request for the
    /// passphrase is answered.
    Unlocked,
    /// The passphrase work the window started in the background is done.
    Passed(Pass, Result<()>),
    /// Once a second, so the window's timers (hiding a revealed value, ending
    /// an idle session) run even when nothing else happens.
    Tick,
}

pub struct Safe {
    pub state: Mutex<State>,
    pub ui: Mutex<Option<winit::event_loop::EventLoopProxy<UiEvent>>>,
    /// The vault's public key, as proven by your passphrase (create or unlock)
    /// since the safe started. New keys are only ever sealed to this one, so
    /// a public key swapped into vault.json can never receive a value.
    trusted: Mutex<Option<String>>,
    upstream: Arc<rustls::ClientConfig>,
    pub port: u16,
    /// Wrong passphrases typed in a terminal (`smk unlock`). Held while one is
    /// tried, so guesses wait in line.
    tries: Mutex<Tries>,
}

/// Any program can ask the safe to unlock, so guessing must stay slow: after
/// five wrong passphrases it waits a minute, then twice as long after each
/// further five, up to an hour.
#[derive(Default)]
struct Tries {
    wrong: u32,
    rounds: u32,
    until: Option<Instant>,
}

const MAX_WRONG: u32 = 5;

impl Tries {
    /// Seconds left to wait, if any.
    fn wait(&self, now: Instant) -> Option<u64> {
        let until = self.until?;
        (now < until).then(|| (until - now).as_secs() + 1)
    }

    fn failed(&mut self, now: Instant) {
        self.wrong += 1;
        if self.wrong >= MAX_WRONG {
            self.wrong = 0;
            self.rounds += 1;
            let secs = 60u64 << (self.rounds - 1).min(6);
            self.until = Some(now + Duration::from_secs(secs.min(3600)));
        }
    }
}

fn err_json(code: u16, msg: &str) -> (u16, Value) {
    (code, json!({ "error": msg }))
}

impl Safe {
    pub fn new(port: u16) -> Safe {
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Safe {
            state: Mutex::new(State {
                unlocked: None,
                tampered: Vec::new(),
                last_prompt: None,
                crls: HashMap::new(),
                ca_pems: BTreeMap::new(),
                certs: HashMap::new(),
                passthrough: HashSet::new(),
                probes: HashMap::new(),
                suspended: HashSet::new(),
                asks: Vec::new(),
                denied: HashSet::new(),
            }),
            ui: Mutex::new(None),
            trusted: Mutex::new(None),
            upstream: Arc::new(cfg),
            port,
            tries: Mutex::new(Tries::default()),
        }
    }

    pub fn notify(&self, ev: UiEvent) {
        if let Some(p) = self.ui.lock().unwrap().as_ref() {
            let _ = p.send_event(ev);
        }
    }

    pub fn upstream_config(&self) -> Arc<rustls::ClientConfig> {
        self.upstream.clone()
    }

    /// The keys that may be added to requests for `host`. None when no key
    /// belongs to the site, the client refused smk's certificate for it
    /// before, or the safe is locked (then it asks you to unlock).
    pub fn keys_for(&self, host: &str) -> Option<Vec<Key>> {
        let mut st = self.state.lock().unwrap();
        if st.passthrough.contains(host) {
            return None;
        }
        match &st.unlocked {
            Some(u) => {
                let keys: Vec<Key> = u
                    .keys
                    .iter()
                    // A short value is kept but not sent: its echoes could
                    // not be masked reliably.
                    .filter(|(n, k)| {
                        !st.suspended.contains(*n)
                            && k.value.chars().count() >= vault::MIN_VALUE
                            && k.hosts.iter().any(|p| vault::host_matches(p, host))
                    })
                    .map(|(n, k)| Key {
                        name: n.clone(),
                        value: k.value.clone(),
                        spots: spots::for_host(&k.spots, host),
                    })
                    .collect();
                (!keys.is_empty()).then_some(keys)
            }
            None => {
                let wanted = Vault::load()
                    .map(|v| {
                        v.secrets
                            .values()
                            .any(|e| e.hosts.iter().any(|p| vault::host_matches(p, host)))
                    })
                    .unwrap_or(false);
                let quiet = st
                    .last_prompt
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(120));
                if wanted && !quiet {
                    st.last_prompt = Some(Instant::now());
                    drop(st);
                    self.notify(UiEvent::Prompt {
                        reason: format!("A PROGRAM IS CALLING {}", host.to_ascii_uppercase()),
                    });
                }
                None
            }
        }
    }

    /// The places `name` may go now in requests to `host`: you may have
    /// allowed one since the connection was opened.
    pub fn spots_for(&self, name: &str, host: &str) -> Vec<String> {
        let st = self.state.lock().unwrap();
        st.unlocked
            .as_ref()
            .and_then(|u| u.keys.get(name))
            .map(|k| spots::for_host(&k.spots, host))
            .unwrap_or_default()
    }

    /// Bring up the window to ask whether a key may go in a new place. The
    /// request itself goes on with only the placeholder.
    pub fn ask(&self, ask: Ask) {
        let mut st = self.state.lock().unwrap();
        if st.denied.contains(&ask) {
            return;
        }
        let full = st.asks.len() >= MAX_ASKS;
        match st.asks.iter_mut().find(|(a, _)| *a == ask) {
            Some((_, at)) if at.elapsed() < Duration::from_secs(120) => return,
            Some((_, at)) => *at = Instant::now(),
            None if full => return,
            None => st.asks.push((ask.clone(), Instant::now())),
        }
        drop(st);
        self.notify(UiEvent::Prompt {
            reason: format!("{} NEEDS YOUR OK", ask.name),
        });
    }

    /// The question to show in the window, oldest first.
    pub fn next_ask(&self) -> Option<Ask> {
        let st = self.state.lock().unwrap();
        st.asks.first().map(|(a, _)| a.clone())
    }

    /// Your answer, from the window. Allowing adds exactly that place, for
    /// that key and site, to its sealed record.
    pub fn answer(&self, ask: &Ask, allow: bool) -> Result<()> {
        if allow {
            let mut spots = {
                let st = self.state.lock().unwrap();
                let u = st.unlocked.as_ref().ok_or("locked")?;
                let k = u
                    .keys
                    .get(&ask.name)
                    .ok_or_else(|| format!("{} is gone", ask.name))?;
                k.spots.clone()
            };
            spots.push(format!("{} on {}", ask.spot, ask.host));
            self.replace(&ask.name, None, None, Some(&spots))?;
        }
        let mut st = self.state.lock().unwrap();
        st.asks.retain(|(a, _)| a != ask);
        if !allow {
            st.denied.insert(ask.clone());
        }
        Ok(())
    }

    /// A program refused smk's certificate for `host` (it doesn't use the
    /// system's trusted certificates). Tunnel that site untouched from now on.
    pub fn pass_through(&self, host: &str) {
        self.state
            .lock()
            .unwrap()
            .passthrough
            .insert(host.to_string());
    }

    /// A key's own site stalled on text that could be the start of the key:
    /// something may be guessing it a character at a time. After a few times
    /// the key is no longer sent until you type your passphrase again.
    pub fn probe(&self, name: &str) {
        let mut st = self.state.lock().unwrap();
        let n = st.probes.entry(name.to_string()).or_insert(0);
        *n += 1;
        if *n >= PROBE_LIMIT && st.suspended.insert(name.to_string()) {
            drop(st);
            self.notify(UiEvent::Prompt {
                reason: format!("{name} PAUSED - SOMETHING PROBED IT"),
            });
        }
    }

    pub fn server_config(&self, host: &str) -> Result<Arc<rustls::ServerConfig>> {
        let mut st = self.state.lock().unwrap();
        if let Some(c) = st.certs.get(host) {
            return Ok(c.clone());
        }
        let u = st.unlocked.as_ref().ok_or("locked")?;
        let ca = u
            .cas
            .iter()
            .find(|c| c.domains.iter().any(|d| covers(d, host)))
            .ok_or("no certificate authority for this site")?;
        let mut params =
            rcgen::CertificateParams::new(vec![host.to_string()]).map_err(|e| e.to_string())?;
        let (y, m, d) = ymd(vault::now().saturating_sub(86_400));
        let until = (vault::now() + 300 * DAY).min(ca.made + CA_LIFE);
        let (y2, m2, d2) = ymd(until);
        params.not_before = rcgen::date_time_ymd(y, m, d);
        params.not_after = rcgen::date_time_ymd(y2, m2, d2);
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.use_authority_key_identifier_extension = true;
        params.crl_distribution_points = vec![rcgen::CrlDistributionPoint {
            uris: vec![format!(
                "http://127.0.0.1:{}{CRL_PATH}{}",
                self.port, ca.domains[0]
            )],
        }];
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, host);
        let key = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
        let cert = params
            .signed_by(&key, &ca.issuer)
            .map_err(|e| e.to_string())?;
        let key_der = rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der())
            .map_err(|e| e.to_string())?;
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone(), ca.der.clone()], key_der)
            .map_err(|e| e.to_string())?;
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let cfg = Arc::new(cfg);
        st.certs.insert(host.to_string(), cfg.clone());
        Ok(cfg)
    }

    /// Unlock with the passphrase: decrypt every key into this locked process.
    pub fn unlock(&self, passphrase: &SecretString) -> Result<()> {
        let _lock = vault::Lock::acquire()?;
        let mut v = Vault::load()?;
        let identity = v.unlock(passphrase)?;
        *self.trusted.lock().unwrap() = Some(v.recipient.clone());
        let mut keys = HashMap::new();
        let mut tampered = Vec::new();
        for name in v.secrets.keys().cloned().collect::<Vec<_>>() {
            match v.open(&identity, &name) {
                Ok(s) => {
                    keys.insert(name, s);
                }
                Err(_) => tampered.push(name),
            }
        }
        // Every authority whose sealed key still matches; a damaged or edited
        // one is dropped (and replaced below if a key needs it).
        let mut cas = Vec::new();
        let mut pems = BTreeMap::new();
        v.cas.retain(|e| match open_ca(e, &identity) {
            Some(ca) => {
                pems.insert(e.domains[0].clone(), e.cert.clone());
                cas.push(ca);
                true
            }
            None => false,
        });
        // Each authority older than six months is replaced by new ones, one
        // per domain. At unlock, when programs are usually freshly started (a
        // program keeps the certificates it read when it started).
        let due: Vec<String> = cas
            .iter()
            .filter(|c| vault::now() >= c.made + renew_after())
            .map(|c| c.domains[0].clone())
            .collect();
        v.cas.retain(|e| !due.contains(&e.domains[0]));
        cas.retain(|c| !due.contains(&c.domains[0]));
        pems.retain(|id, _| !due.contains(id));
        let missing = uncovered(&cas, &needed_domains(&v));
        for (ca, pem) in new_cas(&mut v, missing)? {
            pems.insert(ca.domains[0].clone(), pem);
            cas.push(ca);
        }
        // An authority from smk 0.1.0 is valid for every site: drop it (the
        // OS stops trusting it in trust_later, once the new ones are trusted).
        v.ca = None;
        v.save()?;
        write_ca_files(&pems)?;
        let mut crls = HashMap::new();
        for ca in &cas {
            crls.insert(ca.domains[0].clone(), make_crl(&ca.issuer)?);
        }
        let mut st = self.state.lock().unwrap();
        st.crls = crls;
        st.ca_pems = pems;
        st.unlocked = Some(Unlocked {
            identity,
            keys,
            cas,
        });
        st.tampered = tampered;
        st.certs.clear();
        st.probes.clear();
        st.suspended.clear();
        drop(st);
        // The certificate files may have just been (re)written.
        sync_env();
        Ok(())
    }

    /// Stop adding keys to requests until the passphrase is typed again.
    pub fn pause(&self) {
        let mut st = self.state.lock().unwrap();
        st.unlocked = None;
        st.certs.clear();
    }

    pub fn is_unlocked(&self) -> bool {
        self.state.lock().unwrap().unlocked.is_some()
    }

    /// The vault on disk must still have the public key your passphrase proved.
    fn check_recipient(&self, v: &Vault) -> Result<()> {
        match self.trusted.lock().unwrap().as_deref() {
            Some(r) if r == v.recipient => Ok(()),
            Some(_) => Err(format!(
                "vault.json {}: its public key is not yours. Nothing was saved.",
                vault::TAMPERED
            )),
            None => {
                self.notify(UiEvent::Prompt {
                    reason: "UNLOCK TO ADD KEYS".into(),
                });
                Err("unlock Smokescreen first: type your passphrase in its window (it just opened), then run this again".into())
            }
        }
    }

    /// Add a new key, or fill in the value of one set up with only its sites
    /// (`smk NAME "site"`, then `smk NAME "value"`). Never replaces a value:
    /// that needs your approval in the window. Returns the key's sites.
    pub fn add(
        &self,
        name: &str,
        value: &str,
        hosts: &[String],
        spots: &[String],
    ) -> Result<Vec<String>> {
        check_name(name)?;
        let given = vault::normalize_hosts(hosts)?;
        let (made, key) = {
            let _lock = vault::Lock::acquire()?;
            let mut v = Vault::load()?;
            no_case_twin(&v, name)?;
            let given = (given, spots.to_vec());
            let (hosts, spots) = match v.secrets.get(name) {
                None => given,
                Some(e) if !e.pending => return Err(already(name)),
                // vault.json says it waits for a value; the sealed record decides.
                Some(_) => match self.pending_sites(name)? {
                    Some(set_up) if given.0.is_empty() => set_up,
                    Some(_) => given,
                    None => return Err(already(name)),
                },
            };
            if hosts.is_empty() {
                return Err(format!(
                    "{name} needs a site, where the key may be sent (like api.example.com)"
                ));
            }
            self.check_recipient(&v)?;
            let spots = spots::settle(&hosts, &spots)?;
            v.put(name, value, &hosts, &spots)?;
            let made = cover(&mut v, &hosts)?;
            v.save()?;
            let value = Zeroizing::new(value.to_string());
            let key = Secret {
                value,
                hosts,
                spots,
            };
            (made, key)
        };
        let hosts = key.hosts.clone();
        if let Some(u) = self.state.lock().unwrap().unlocked.as_mut() {
            u.keys.insert(name.to_string(), key);
        }
        self.adopt(made)?;
        sync_env();
        self.notify(UiEvent::Changed);
        Ok(hosts)
    }

    /// Set up a key by its name and sites only, for its value to be added
    /// later (`smk NAME "site"`). Agents can do this; only whoever has the
    /// value can fill it in. The sites of a key still without a value may be
    /// set again; a key with a value needs the window for that.
    pub fn declare(&self, name: &str, hosts: &[String], spots: &[String]) -> Result<Vec<String>> {
        check_name(name)?;
        let hosts = vault::normalize_hosts(hosts)?;
        let spots = spots::settle(&hosts, spots)?;
        if hosts.is_empty() {
            return Err(format!("{name} needs a site (like api.example.com)"));
        }
        let made = {
            let _lock = vault::Lock::acquire()?;
            let mut v = Vault::load()?;
            no_case_twin(&v, name)?;
            if let Some(e) = v.secrets.get(name)
                && (!e.pending || self.pending_sites(name)?.is_none())
            {
                return Err(format!(
                    "{name} is already in the vault with a value. Changing its sites needs your approval: smk sites {name}"
                ));
            }
            self.check_recipient(&v)?;
            v.put_pending(name, &hosts, &spots)?;
            let made = cover(&mut v, &hosts)?;
            v.save()?;
            made
        };
        if let Some(u) = self.state.lock().unwrap().unlocked.as_mut() {
            let key = Secret {
                hosts: hosts.clone(),
                spots,
                ..Secret::default()
            };
            u.keys.insert(name.to_string(), key);
        }
        self.adopt(made)?;
        sync_env();
        self.notify(UiEvent::Changed);
        Ok(hosts)
    }

    /// The sites and spots of a key that has no value yet, from its sealed
    /// record, or None if it has a value. Needs the safe unlocked to know.
    #[allow(clippy::type_complexity)]
    fn pending_sites(&self, name: &str) -> Result<Option<(Vec<String>, Vec<String>)>> {
        let st = self.state.lock().unwrap();
        match &st.unlocked {
            Some(u) => Ok(u
                .keys
                .get(name)
                .filter(|k| k.value.is_empty())
                .map(|k| (k.hosts.clone(), k.spots.clone()))),
            None => {
                drop(st);
                self.notify(UiEvent::Prompt {
                    reason: "UNLOCK TO ADD KEYS".into(),
                });
                Err("unlock Smokescreen first: type your passphrase in its window (it just opened), then run this again".into())
            }
        }
    }

    /// Start using a certificate authority just made for new domains: serve
    /// its revocation list, write it for programs, and ask the system to trust it.
    fn adopt(&self, made: Vec<(Ca, String)>) -> Result<()> {
        if made.is_empty() {
            return Ok(());
        }
        let mut st = self.state.lock().unwrap();
        for (ca, pem) in made {
            let id = ca.domains[0].clone();
            st.crls.insert(id.clone(), make_crl(&ca.issuer)?);
            st.ca_pems.insert(id, pem);
            if let Some(u) = st.unlocked.as_mut() {
                u.cas.push(ca);
            }
        }
        let pems = st.ca_pems.clone();
        drop(st);
        write_ca_files(&pems)?;
        Ok(())
    }

    /// RENEW in the window: replace one certificate (`which`, by its first
    /// domain) or, with None (RENEW ALL), every one. Each domain gets its own
    /// new certificate, never one shared with other domains. Programs find
    /// them in smk's certificate files, so nothing outside smk asks anything.
    /// Returns how many were made.
    pub fn renew_certs(&self, which: Option<&[String]>) -> Result<usize> {
        if self.state.lock().unwrap().unlocked.is_none() {
            return Err("unlock Smokescreen first".into());
        }
        let (removed, made) = {
            let _lock = vault::Lock::acquire()?;
            let mut v = Vault::load()?;
            self.check_recipient(&v)?;
            let needed = needed_domains(&v);
            let mut removed = Vec::new();
            let mut domains = BTreeSet::new();
            v.cas.retain(|e| {
                let hit = which.is_none_or(|ids| ids.contains(&e.domains[0]));
                if hit {
                    removed.push(e.domains[0].clone());
                    domains.extend(e.domains.iter().cloned());
                }
                !hit
            });
            if which.is_some() && removed.is_empty() {
                return Err("that certificate is already gone".into());
            }
            if which.is_none() {
                domains.extend(needed.iter().cloned());
            }
            let domains: Vec<String> = domains
                .into_iter()
                .filter(|d| needed.contains(d) && !v.cas.iter().any(|e| e.domains.contains(d)))
                .collect();
            let made = new_cas(&mut v, domains)?;
            v.save()?;
            (removed, made)
        };
        let n = made.len();
        {
            let mut st = self.state.lock().unwrap();
            for id in &removed {
                st.crls.remove(id);
                st.ca_pems.remove(id);
            }
            if let Some(u) = st.unlocked.as_mut() {
                u.cas.retain(|c| !removed.contains(&c.domains[0]));
            }
            st.certs.clear();
        }
        self.adopt(made)?;
        let pems = self.state.lock().unwrap().ca_pems.clone();
        write_ca_files(&pems)?;
        sync_env();
        Ok(n)
    }

    /// Each current authority: its domains, when it was made and when it
    /// will be renewed (seconds since 1970).
    pub fn cert_info(&self) -> Vec<(Vec<String>, u64, u64)> {
        let st = self.state.lock().unwrap();
        st.unlocked
            .as_ref()
            .map(|u| {
                u.cas
                    .iter()
                    .map(|c| (c.domains.clone(), c.made, c.made + renew_after()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Checked every hour while the safe runs: renewals happen at unlock,
    /// but if you stay logged in for a year, renew before anything expires.
    pub fn renew_if_expiring(&self) {
        let soon: Vec<String> = {
            let st = self.state.lock().unwrap();
            st.unlocked
                .as_ref()
                .map(|u| {
                    u.cas
                        .iter()
                        .filter(|c| vault::now() + 30 * DAY >= c.made + CA_LIFE)
                        .map(|c| c.domains[0].clone())
                        .collect()
                })
                .unwrap_or_default()
        };
        if !soon.is_empty() {
            let _ = self.renew_certs(Some(&soon));
            self.notify(UiEvent::Changed);
        }
    }

    /// Replace a key's value, sites and/or spots. Only called from the
    /// window, and for a value from `smk rotate` after the passphrase.
    pub fn replace(
        &self,
        name: &str,
        value: Option<&str>,
        hosts: Option<&[String]>,
        spots: Option<&[String]>,
    ) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        let u = st.unlocked.as_mut().ok_or("locked")?;
        let _lock = vault::Lock::acquire()?;
        let mut v = Vault::load()?;
        let current = u.keys.get(name).cloned();
        let old = match current {
            Some(c) => c,
            None if v.secrets.contains_key(name) => {
                return Err(format!("{name} {}", vault::TAMPERED));
            }
            None => Secret::default(),
        };
        let value = match value {
            Some(v) => Zeroizing::new(v.to_string()),
            None => old.value,
        };
        let hosts = match hosts {
            Some(h) => vault::normalize_hosts(h)?,
            None => old.hosts,
        };
        if hosts.is_empty() {
            return Err(format!("{name} needs a site first (SITES)"));
        }
        let spots = spots::settle(&hosts, spots.unwrap_or(&old.spots))?;
        self.check_recipient(&v)?;
        if value.is_empty() {
            v.put_pending(name, &hosts, &spots)?;
        } else {
            v.put(name, &value, &hosts, &spots)?;
        }
        let made = cover(&mut v, &hosts)?;
        v.save()?;
        let key = Secret {
            value,
            hosts,
            spots,
        };
        u.keys.insert(name.to_string(), key);
        st.tampered.retain(|n| n != name);
        st.suspended.remove(name);
        st.probes.remove(name);
        st.certs.clear();
        drop(st);
        self.adopt(made)?;
        sync_env();
        Ok(())
    }

    pub fn delete(&self, name: &str) -> Result<()> {
        let mut st = self.state.lock().unwrap();
        st.unlocked.as_ref().ok_or("locked")?;
        let _lock = vault::Lock::acquire()?;
        let mut v = Vault::load()?;
        v.secrets.remove(name);
        v.save()?;
        if let Some(u) = st.unlocked.as_mut() {
            u.keys.remove(name);
        }
        st.tampered.retain(|n| n != name);
        st.asks.retain(|(a, _)| a.name != name);
        drop(st);
        sync_env();
        Ok(())
    }

    pub fn reveal(&self, name: &str) -> Result<Zeroizing<String>> {
        let st = self.state.lock().unwrap();
        let u = st.unlocked.as_ref().ok_or("locked")?;
        u.keys
            .get(name)
            .map(|k| k.value.clone())
            .ok_or_else(|| format!("{name} cannot be opened"))
    }

    pub fn create(&self, passphrase: &SecretString) -> Result<()> {
        if Vault::exists() {
            return Err("a vault already exists".into());
        }
        // No certificate authority yet: one is made (and trusted) for the
        // domains of the first keys you add.
        let (v, identity) = Vault::create(passphrase)?;
        v.save()?;
        write_ca_files(&BTreeMap::new())?;
        *self.trusted.lock().unwrap() = Some(v.recipient.clone());
        let mut st = self.state.lock().unwrap();
        st.crls.clear();
        st.ca_pems.clear();
        st.unlocked = Some(Unlocked {
            identity,
            keys: HashMap::new(),
            cas: Vec::new(),
        });
        drop(st);
        sync_env();
        Ok(())
    }

    pub fn change_passphrase(&self, new: &SecretString) -> Result<()> {
        // Not under the state's lock: this takes a while, and programs' requests
        // and the window need it.
        let identity = {
            let st = self.state.lock().unwrap();
            st.unlocked.as_ref().ok_or("locked")?.identity.clone()
        };
        let _lock = vault::Lock::acquire()?;
        let mut v = Vault::load()?;
        v.rekey(&identity, new)?;
        v.save()
    }
}

/// aws-lc-rs, whose default key exchange puts the post-quantum hybrid
/// X25519MLKEM768 first.
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn ymd(secs: u64) -> (i32, u8, u8) {
    let d = vault::date(secs);
    let mut p = d.split('-');
    (
        p.next().and_then(|x| x.parse().ok()).unwrap_or(2026),
        p.next().and_then(|x| x.parse().ok()).unwrap_or(1),
        p.next().and_then(|x| x.parse().ok()).unwrap_or(1),
    )
}

/// Revocation lists are served at this path plus a CA's first domain.
const CRL_PATH: &str = "/smk/crl/";

fn make_crl(issuer: &rcgen::Issuer<'static, rcgen::KeyPair>) -> Result<Vec<u8>> {
    let (y, m, d) = ymd(vault::now().saturating_sub(86_400));
    let (y2, m2, d2) = ymd(vault::now() + 30 * 86_400);
    let crl = rcgen::CertificateRevocationListParams {
        this_update: rcgen::date_time_ymd(y, m, d),
        next_update: rcgen::date_time_ymd(y2, m2, d2),
        crl_number: rcgen::SerialNumber::from_slice(&vault::now().to_be_bytes()),
        issuing_distribution_point: None,
        revoked_certs: Vec::new(),
        key_identifier_method: rcgen::KeyIdMethod::Sha256,
    }
    .signed_by(issuer)
    .map_err(|e| e.to_string())?;
    Ok(crl.der().to_vec())
}

/// A local CA that can only vouch for `domains` (and names under them): the
/// name constraints are part of the certificate every program checks, so
/// even whoever got its private key could not pose as any other site.
const DAY: u64 = 86_400;
/// How long a local authority is valid: well past its renewal, so a computer
/// left unlocked for months keeps working.
const CA_LIFE: u64 = 395 * DAY;

/// Six months; test builds may shorten it (SMK_E2E_RENEW_AFTER, seconds).
fn renew_after() -> u64 {
    if cfg!(feature = "e2e")
        && let Some(s) = std::env::var("SMK_E2E_RENEW_AFTER")
            .ok()
            .and_then(|v| v.parse().ok())
    {
        return s;
    }
    182 * DAY
}

fn ca_params(domains: &[String], made: u64) -> rcgen::CertificateParams {
    let mut p = rcgen::CertificateParams::default();
    let mut cn = format!("Smokescreen local CA {}", domains[0]);
    if domains.len() > 1 {
        cn.push_str(&format!(" +{}", domains.len() - 1));
    }
    cn.truncate(64);
    p.distinguished_name = rcgen::DistinguishedName::new();
    p.distinguished_name.push(rcgen::DnType::CommonName, cn);
    p.distinguished_name
        .push(rcgen::DnType::OrganizationName, "Smokescreen");
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    p.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    p.name_constraints = Some(rcgen::NameConstraints {
        permitted_subtrees: domains
            .iter()
            .map(|d| rcgen::GeneralSubtree::DnsName(d.clone()))
            .collect(),
        // Not for any IP address either (those are not limited by names).
        excluded_subtrees: vec![
            rcgen::GeneralSubtree::IpAddress(rcgen::CidrSubnet::V4([0; 4], [0; 4])),
            rcgen::GeneralSubtree::IpAddress(rcgen::CidrSubnet::V6([0; 16], [0; 16])),
        ],
    });
    let (y, m, d) = ymd(made.saturating_sub(DAY));
    let (y2, m2, d2) = ymd(made + CA_LIFE);
    p.not_before = rcgen::date_time_ymd(y, m, d);
    p.not_after = rcgen::date_time_ymd(y2, m2, d2);
    p
}

/// Every domain some key is sent to.
fn needed_domains(v: &Vault) -> BTreeSet<String> {
    v.secrets
        .values()
        .flat_map(|e| e.hosts.iter().map(|h| vault::ca_domain(h)))
        .collect()
}

fn uncovered(cas: &[Ca], want: &BTreeSet<String>) -> Vec<String> {
    want.iter()
        .filter(|d| !cas.iter().any(|c| c.domains.contains(d)))
        .cloned()
        .collect()
}

/// Make one authority for whichever of `hosts`' domains has none yet.
fn cover(v: &mut Vault, hosts: &[String]) -> Result<Vec<(Ca, String)>> {
    let missing: Vec<String> = hosts
        .iter()
        .map(|h| vault::ca_domain(h))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|d| !v.cas.iter().any(|e| e.domains.contains(d)))
        .collect();
    new_cas(v, missing)
}

/// A separate new authority for each domain, so one that leaked could only
/// vouch for its own domain.
fn new_cas(v: &mut Vault, domains: Vec<String>) -> Result<Vec<(Ca, String)>> {
    domains.into_iter().map(|d| new_ca(v, vec![d])).collect()
}

/// A new authority for `domains`, its private key sealed into the vault.
fn new_ca(v: &mut Vault, domains: Vec<String>) -> Result<(Ca, String)> {
    let key = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
    let made = vault::now();
    let cert = ca_params(&domains, made)
        .self_signed(&key)
        .map_err(|e| e.to_string())?;
    let pem = cert.pem();
    // `made` is sealed with the key, so editing vault.json can't postpone a renewal.
    let record = Zeroizing::new(
        json!({ "domains": domains, "made": made, "key": *Zeroizing::new(key.serialize_pem()) })
            .to_string(),
    );
    v.cas.push(CaEntry {
        domains: domains.clone(),
        cert: pem.clone(),
        key: v.seal_bytes(record.as_bytes())?,
    });
    let der = cert.der().clone();
    Ok((
        Ca {
            issuer: rcgen::Issuer::new(ca_params(&domains, made), key),
            domains,
            made,
            der,
        },
        pem,
    ))
}

/// Open an authority from the vault. None if its key can't be opened, its
/// domains were edited, or its certificate is not its key's.
fn open_ca(e: &CaEntry, identity: &age::pq::Identity) -> Option<Ca> {
    let bytes = Zeroizing::new(Vault::open_bytes(identity, &e.key).ok()?);
    let stored: Value = serde_json::from_slice(&bytes).ok()?;
    let domains: Vec<String> = serde_json::from_value(stored["domains"].clone()).ok()?;
    if domains.is_empty() || domains != e.domains {
        return None;
    }
    let key = rcgen::KeyPair::from_pem(stored["key"].as_str()?).ok()?;
    let der = pem_to_der(&e.cert).ok()?;
    let public = key.public_key_raw();
    if !der.windows(public.len()).any(|w| w == public) {
        return None;
    }
    let made = stored["made"].as_u64().unwrap_or(0);
    Some(Ca {
        issuer: rcgen::Issuer::new(ca_params(&domains, made), key),
        domains,
        made,
        der,
    })
}

fn pem_to_der(pem: &str) -> Result<rustls::pki_types::CertificateDer<'static>> {
    use base64::{Engine, engine::general_purpose::STANDARD as B64};
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    Ok(B64.decode(body).map_err(|e| e.to_string())?.into())
}

fn der_to_pem(der: &[u8]) -> String {
    use base64::{Engine, engine::general_purpose::STANDARD as B64};
    let b = B64.encode(der);
    let lines: Vec<&str> = b
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

/// ca/<domain>.pem (each local authority, public), ca.pem (all of them) and
/// ca-bundle.pem (Mozilla's roots plus smk's), for programs that read
/// SSL_CERT_FILE and friends. ca.pem only exists once there is an authority.
fn write_ca_files(pems: &BTreeMap<String, String>) -> Result<()> {
    let dir = platform::ca_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    for (id, pem) in pems {
        vault::write_atomic(&dir.join(format!("{id}.pem")), pem.as_bytes())?;
    }
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name
                .strip_suffix(".pem")
                .is_none_or(|id| !pems.contains_key(id))
            {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    let ours: String = pems.values().map(String::as_str).collect();
    if ours.is_empty() {
        let _ = std::fs::remove_file(platform::ca_path());
    } else {
        vault::write_atomic(&platform::ca_path(), ours.as_bytes())?;
    }
    let mut bundle = String::new();
    for c in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        bundle.push_str(&der_to_pem(c.as_ref()));
    }
    bundle.push_str(&ours);
    vault::write_atomic(&platform::bundle_path(), bundle.as_bytes())?;
    // Windows curl ignores CURL_CA_BUNDLE; it reads this file (CURL_HOME).
    let curl = platform::curl_home();
    std::fs::create_dir_all(&curl).map_err(|e| e.to_string())?;
    let path = platform::bundle_path()
        .display()
        .to_string()
        .replace('\\', "/");
    vault::write_atomic(
        &curl.join(".curlrc"),
        format!("cacert = \"{path}\"\n").as_bytes(),
    )
}

/// Make the global environment match the vault: the proxy settings plus one
/// placeholder per key name. Previous values are saved once, for uninstall.
pub fn sync_env() {
    let names: Vec<String> = Vault::load()
        .map(|v| v.secrets.keys().cloned().collect())
        .unwrap_or_default();
    // Certificate settings only once the files exist (they are made with the
    // vault): a setting pointing at a missing file breaks every HTTPS client.
    let mut want: Vec<(String, Option<String>)> = platform::proxy_vars()
        .into_iter()
        .filter(|(k, v)| {
            if k == "CURL_HOME" {
                std::path::Path::new(v).join(".curlrc").exists()
            } else {
                !v.ends_with(".pem") || std::path::Path::new(v).exists()
            }
        })
        .map(|(k, v)| (k, Some(v)))
        .collect();
    want.extend(
        names
            .iter()
            .map(|n| (n.clone(), Some(vault::placeholder(n)))),
    );
    let applied_path = vault::home().join("env-applied.json");
    let applied: Vec<String> = std::fs::read(&applied_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    for old in &applied {
        if !want.iter().any(|(k, _)| k == old) {
            want.push((old.clone(), None));
        }
    }
    let names_now: Vec<String> = want
        .iter()
        .filter(|(_, v)| v.is_some())
        .map(|(k, _)| k.clone())
        .collect();
    let _ = vault::write_atomic(&applied_path, json!(names_now).to_string().as_bytes());
    if !platform::touch_global() {
        let file: serde_json::Map<String, Value> = want
            .iter()
            .filter_map(|(k, v)| v.as_ref().map(|v| (k.clone(), json!(v))))
            .collect();
        let _ = vault::write_atomic(
            &vault::home().join("env.json"),
            Value::Object(file).to_string().as_bytes(),
        );
        return;
    }
    let backup_path = vault::home().join("env-backup.json");
    let mut backup: serde_json::Map<String, Value> = std::fs::read(&backup_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    if let Ok(previous) = platform::set_global_env(&want) {
        for (k, old) in previous {
            let ours = old.as_deref().is_some_and(|o| {
                o.starts_with("smk:")
                    || platform::proxy_vars()
                        .iter()
                        .any(|(pk, pv)| pk == &k && pv == o)
            });
            if !backup.contains_key(&k) && !ours {
                backup.insert(k, old.map(Value::String).unwrap_or(Value::Null));
            }
        }
        let _ = vault::write_atomic(&backup_path, Value::Object(backup).to_string().as_bytes());
    }
}

/// Put back what was there before smk, and drop smk's variables.
pub fn restore_env() -> Result<()> {
    let applied: Vec<String> = std::fs::read(vault::home().join("env-applied.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let backup: serde_json::Map<String, Value> =
        std::fs::read(vault::home().join("env-backup.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
    let vars: Vec<(String, Option<String>)> = applied
        .iter()
        .map(|k| {
            (
                k.clone(),
                backup.get(k).and_then(|v| v.as_str()).map(str::to_string),
            )
        })
        .collect();
    if platform::touch_global() {
        platform::set_global_env(&vars)?;
    }
    let _ = std::fs::remove_file(vault::home().join("env-applied.json"));
    Ok(())
}

// ---------- control interface (the CLI's door into the safe) ----------

fn respond(mut s: &TcpStream, code: u16, body: Value) -> std::io::Result<()> {
    let text = body.to_string();
    let reason = match code {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        _ => "Error",
    };
    write!(
        s,
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{text}",
        text.len()
    )
}

pub fn control(
    safe: &Arc<Safe>,
    mut s: TcpStream,
    head: Head,
    mut carry: Vec<u8>,
) -> std::io::Result<()> {
    // The revocation list is public (it lists nothing), and Windows fetches it
    // without smk's header.
    if head.method == "GET"
        && let Some(id) = head.target.strip_prefix(CRL_PATH)
    {
        let crl = safe.state.lock().unwrap().crls.get(id).cloned();
        return match crl {
            Some(der) => {
                write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    der.len()
                )?;
                s.write_all(&der)
            }
            None => respond(&s, 404, json!({ "error": "locked" })),
        };
    }
    // Only smk's own CLI: a custom header no web page can send without a CORS
    // preflight (which is never answered), no browser Origin, and a Host that
    // is this machine (blocks DNS rebinding).
    let host_ok = head.get("host").is_some_and(|h| {
        let h = h.to_ascii_lowercase();
        h == format!("127.0.0.1:{}", safe.port) || h == format!("localhost:{}", safe.port)
    });
    if head.get("x-smk") != Some("1") || head.get("origin").is_some() || !host_ok {
        return respond(&s, 403, json!({ "error": "forbidden" }));
    }
    let len: usize = head
        .get("content-length")
        .and_then(|l| l.parse().ok())
        .unwrap_or(0);
    if len > 8 << 20 {
        return respond(&s, 400, json!({ "error": "too large" }));
    }
    while carry.len() < len {
        let mut buf = vec![0u8; len - carry.len()];
        let n = s.read(&mut buf)?;
        if n == 0 {
            break;
        }
        carry.extend_from_slice(&buf[..n]);
    }
    let body: Value = serde_json::from_slice(&carry).unwrap_or(Value::Null);
    let (code, out) = route(safe, &head.method, &head.target, &body);
    let stop = code == 200 && head.target == "/smk/stop";
    respond(&s, code, out)?;
    if stop {
        std::process::exit(0);
    }
    Ok(())
}

fn route(safe: &Arc<Safe>, method: &str, path: &str, body: &Value) -> (u16, Value) {
    let s = |k: &str| body[k].as_str().unwrap_or("").to_string();
    let texts = |b: &Value, k: &str| -> Vec<String> {
        b[k].as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|h| h.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    match (method, path) {
        ("GET", "/smk/status") => (
            200,
            json!({
                "smokescreen": VERSION,
                "pid": std::process::id(),
                "vault": Vault::exists(),
                "unlocked": safe.is_unlocked(),
            }),
        ),
        ("GET", "/smk/list") => match Vault::load() {
            Ok(v) => {
                let (tampered, asks) = {
                    let st = safe.state.lock().unwrap();
                    let asks: Vec<Ask> = st.asks.iter().map(|(a, _)| a.clone()).collect();
                    (st.tampered.clone(), asks)
                };
                let keys: Vec<Value> = v
                    .secrets
                    .iter()
                    .map(|(n, e)| {
                        json!({
                            "name": n,
                            "sites": e.hosts,
                            "spots": e.spots,
                            "asks": asks
                                .iter()
                                .filter(|a| a.name == *n)
                                .map(|a| format!("{} on {}", a.spot, a.host))
                                .collect::<Vec<_>>(),
                            "updated": vault::date(e.updated),
                            "pending": e.pending,
                            "tampered": tampered.contains(n),
                        })
                    })
                    .collect();
                (200, json!({ "keys": keys, "unlocked": safe.is_unlocked() }))
            }
            Err(e) => err_json(404, &e),
        },
        ("POST", "/smk/declare") => {
            match safe.declare(&s("name"), &texts(body, "hosts"), &texts(body, "spots")) {
                Ok(sites) => (201, json!({ "declared": s("name"), "sites": sites })),
                Err(e) => err_json(400, &e),
            }
        }
        ("POST", "/smk/add") => match safe.add(
            &s("name"),
            &s("value"),
            &texts(body, "hosts"),
            &texts(body, "spots"),
        ) {
            Ok(sites) => (201, json!({ "added": s("name"), "sites": sites })),
            Err(e) if e.contains("already in the vault") => err_json(409, &e),
            Err(e) => err_json(400, &e),
        },
        ("POST", "/smk/import") => {
            let mut added = Vec::new();
            let mut kept = Vec::new();
            let mut nosite = Vec::new();
            let mut failed = Vec::new();
            for item in body["items"].as_array().cloned().unwrap_or_default() {
                let name = item["name"].as_str().unwrap_or("").to_string();
                let value = item["value"].as_str().unwrap_or("");
                let mut sites = texts(&item, "hosts");
                if sites.is_empty() {
                    sites = vault::default_hosts(&name);
                }
                match safe.add(&name, value, &sites, &[]) {
                    Ok(_) => {
                        if sites.is_empty() {
                            nosite.push(name.clone());
                        }
                        added.push(name);
                    }
                    Err(e) if e.contains("already in the vault") => kept.push(name),
                    Err(e) => failed.push(json!({ "name": name, "error": e })),
                }
            }
            (
                200,
                json!({ "added": added, "kept": kept, "nosite": nosite, "failed": failed }),
            )
        }
        ("POST", "/smk/open") => {
            let action = s("action");
            let name = s("name");
            if !["", "reveal", "rotate", "delete", "sites"].contains(&action.as_str()) {
                return err_json(400, "unknown action");
            }
            if !name.is_empty()
                && !Vault::load()
                    .map(|v| v.secrets.contains_key(&name))
                    .unwrap_or(false)
            {
                return err_json(404, &format!("{name} is not in the vault"));
            }
            safe.notify(UiEvent::Open { action, name });
            (200, json!({ "opened": true }))
        }
        // Typed as a command's argument: keep it out of the shells' history.
        ("POST", "/smk/forget") => {
            crate::history::keep_out(&s("name"), &s("value"));
            (200, json!({}))
        }
        // `smk unlock` in a terminal. It only lets programs use keys: the
        // window still asks for the passphrase itself before showing anything.
        ("POST", "/smk/unlock") => match passphrase(safe, &s("passphrase")) {
            Ok(_) => (200, json!({ "unlocked": true })),
            Err(refused) => refused,
        },
        // `smk rotate NAME` in a terminal: the passphrase, then the new value,
        // both typed there. Without the passphrase nothing changes, so a
        // program can't replace a key.
        ("POST", "/smk/rotate") => {
            let (name, value) = (s("name"), Zeroizing::new(s("value")));
            if !vault::valid_name(&name) {
                return err_json(400, &vault::bad_name(&name));
            }
            if value.is_empty() {
                return err_json(400, "no value");
            }
            let was_locked = match passphrase(safe, &s("passphrase")) {
                Ok(was_locked) => was_locked,
                Err(refused) => return refused,
            };
            match safe.replace(&name, Some(&value), None, None) {
                Ok(()) => {
                    safe.notify(UiEvent::Changed);
                    (200, json!({ "rotated": true, "unlocked": was_locked }))
                }
                Err(e) => err_json(400, &e),
            }
        }
        ("POST", "/smk/stop") => (200, json!({ "stopping": true })),
        _ => err_json(404, "no such endpoint. The safe never hands out values."),
    }
}

/// `smk __safe`: lock this process first, then serve.
/// Check a passphrase typed in a terminal, with the safe unlocking on it (as
/// the window does). Wrong guesses slow down. Ok(true) if it was locked.
fn passphrase(safe: &Safe, typed: &str) -> std::result::Result<bool, (u16, Value)> {
    let pass = Zeroizing::new(typed.to_string());
    if pass.is_empty() {
        return Err(err_json(400, "no passphrase"));
    }
    let mut tries = safe.tries.lock().unwrap();
    if let Some(secs) = tries.wait(Instant::now()) {
        return Err(err_json(
            429,
            &format!("too many wrong passphrases: wait {secs}s"),
        ));
    }
    let was_locked = !safe.is_unlocked();
    match safe.unlock(&SecretString::from(pass.to_string())) {
        Ok(()) => {
            *tries = Tries::default();
            drop(tries);
            if was_locked {
                safe.notify(UiEvent::Unlocked);
            }
            Ok(was_locked)
        }
        Err(e) if e == "wrong passphrase" => {
            tries.failed(Instant::now());
            let left = match tries.wait(Instant::now()) {
                Some(secs) => format!("wait {secs}s before trying again"),
                None => format!("{} tries left", MAX_WRONG - tries.wrong),
            };
            Err(err_json(403, &format!("wrong passphrase ({left})")))
        }
        Err(e) => Err(err_json(500, &e)),
    }
}

pub fn run() -> Result<()> {
    platform::lock_process()?;
    let port = platform::port();
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| {
        format!("cannot listen on 127.0.0.1:{port} ({e}). Is the safe already running?")
    })?;
    let safe = Arc::new(Safe::new(port));
    if Vault::exists() {
        sync_env();
    }
    let s2 = safe.clone();
    std::thread::spawn(move || proxy::serve(s2, listener));
    std::thread::spawn(crate::history::watch);
    crate::window::run(safe)
}

#[cfg(test)]
mod tests {
    #[test]
    fn guessing_the_passphrase_gets_slower() {
        let t0 = std::time::Instant::now();
        let mut t = super::Tries::default();
        for _ in 0..4 {
            t.failed(t0);
        }
        assert_eq!(t.wait(t0), None, "four wrong: no wait yet");
        t.failed(t0);
        assert_eq!(t.wait(t0), Some(61));
        for _ in 0..5 {
            t.failed(t0);
        }
        assert_eq!(t.wait(t0), Some(121), "twice as long the next time");
        for _ in 0..50 {
            t.failed(t0);
        }
        assert_eq!(t.wait(t0), Some(3601), "never more than an hour");
        assert_eq!(t.wait(t0 + std::time::Duration::from_secs(3601)), None);
    }

    use super::*;
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::{ServerName, UnixTime};

    fn leaf(ca: &Ca, name: &str) -> rustls::pki_types::CertificateDer<'static> {
        let mut p = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
        p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let key = rcgen::KeyPair::generate().unwrap();
        p.signed_by(&key, &ca.issuer).unwrap().der().clone()
    }

    /// Even with its private key, a local CA can't vouch for any site
    /// outside its domains, nor for an IP address.
    #[test]
    fn local_cas_are_limited_to_their_domains() {
        let pass = SecretString::from("correct horse".to_string());
        let (mut v, identity) = Vault::create(&pass).unwrap();
        let (ca, _pem) = new_ca(&mut v, vec!["example.com".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.der.clone()).unwrap();
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            provider(),
        )
        .build()
        .unwrap();
        let check = |cert_name: &str, sni: &str| {
            verifier
                .verify_server_cert(
                    &leaf(&ca, cert_name),
                    &[],
                    &ServerName::try_from(sni.to_string()).unwrap(),
                    &[],
                    UnixTime::now(),
                )
                .is_ok()
        };
        assert!(check("api.example.com", "api.example.com"));
        assert!(check("example.com", "example.com"));
        assert!(!check("bank.com", "bank.com"));
        assert!(!check("example.com.evil.net", "example.com.evil.net"));
        assert!(!check("notexample.com", "notexample.com"));
        assert!(!check("127.0.0.1", "127.0.0.1"));

        // Sealed in the vault and opened again: the same, limited authority.
        let entry = v.cas[0].clone();
        let reopened = open_ca(&entry, &identity).unwrap();
        assert_eq!(reopened.domains, ["example.com"]);
        // Its domains edited in vault.json: refused.
        let mut edited = entry.clone();
        edited.domains = vec!["bank.com".into()];
        assert!(open_ca(&edited, &identity).is_none());
        // Another authority's certificate swapped in: refused.
        let (_, other_pem) = new_ca(&mut v, vec!["other.com".into()]).unwrap();
        let mut swapped = entry;
        swapped.cert = other_pem;
        assert!(open_ca(&swapped, &identity).is_none());
    }

    #[test]
    fn each_new_domain_gets_its_own_ca() {
        let pass = SecretString::from("correct horse".to_string());
        let (mut v, _) = Vault::create(&pass).unwrap();
        let made = cover(&mut v, &["api.a.com".into(), "*.b.co.uk".into()]).unwrap();
        let doms: Vec<_> = made.iter().map(|(c, _)| c.domains.clone()).collect();
        assert_eq!(doms, [vec!["a.com"], vec!["b.co.uk"]]);
        assert!(cover(&mut v, &["eu.api.a.com".into()]).unwrap().is_empty());
        let made = cover(&mut v, &["a.com".into(), "c.io".into()]).unwrap();
        assert_eq!(made.len(), 1);
        assert_eq!(made[0].0.domains, ["c.io"]);
        assert_eq!(v.cas.len(), 3);
        assert!(covers("a.com", "x.a.com") && covers("a.com", "a.com"));
        assert!(!covers("a.com", "xa.com"));
    }
}
