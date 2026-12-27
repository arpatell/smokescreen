//! The local HTTP proxy every program is pointed at (HTTPS_PROXY).
//!
//! - Traffic to sites that no key belongs to passes straight through, still
//!   encrypted end to end; smk never sees inside it.
//! - For a site a key belongs to, smk ends the program's TLS with a certificate
//!   from its own local authority, swaps `smk:NAME` for the real key where
//!   that key may go, and opens its own verified TLS connection (post-quantum
//!   key exchange first) to the real site.
//! - A key is only ever added to requests for its own sites, only in
//!   the standard credential headers and URL parameters or a place the user
//!   approved for that key (see `spots`), never in a body, and only when the
//!   Host header matches the site the connection was opened to.
//! - Requests on those connections are parsed strictly: anything a site could
//!   read differently (two lengths, stray line breaks, odd encodings) is
//!   refused, so a key can never end up inside what the site takes as data.
//! - Replies are read message by message and any echo of a key (as is, or
//!   JSON-, percent- or base64-encoded) is masked before the program sees it.
//!   Compressed replies, which can't be checked, are refused.

use crate::safe::Safe;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD},
};
use rustls::pki_types::ServerName;
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

const MAX_HEAD: usize = 64 * 1024;
const MAX_HEADERS: usize = 200;
/// Connections handled at once; more are refused so a flood can't exhaust
/// the safe's memory or threads.
const MAX_CONNECTIONS: usize = 512;

static ACTIVE: AtomicUsize = AtomicUsize::new(0);

struct Slot;

impl Drop for Slot {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::SeqCst);
    }
}

pub fn serve(safe: Arc<Safe>, listener: TcpListener) {
    for stream in listener.incoming().flatten() {
        if ACTIVE.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            ACTIVE.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let slot = Slot;
        let safe = safe.clone();
        std::thread::spawn(move || {
            let _slot = slot;
            let peer_ok = stream.peer_addr().is_ok_and(|a| a.ip().is_loopback());
            if peer_ok {
                let _ = handle(&safe, stream);
            }
        });
    }
}

/// One parsed request head.
pub struct Head {
    pub method: String,
    pub target: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
}

/// A head may hold a key once it has been swapped in.
impl Drop for Head {
    fn drop(&mut self) {
        self.target.zeroize();
        for (_, v) in &mut self.headers {
            v.zeroize();
        }
    }
}

impl Head {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    fn remove(&mut self, name: &str) {
        self.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    }

    fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = format!("{} {} {}\r\n", self.method, self.target, self.version);
        for (k, v) in &self.headers {
            out.push_str(k);
            out.push_str(": ");
            out.push_str(v);
            out.push_str("\r\n");
        }
        out.push_str("\r\n");
        Zeroizing::new(out.into_bytes())
    }
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

/// RFC 9110 token characters (method and header names).
fn is_tchar(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
}

/// Header values: visible characters, spaces, tabs and non-ASCII (UTF-8)
/// text. Never NUL, CR, LF or other control characters.
fn value_ok(v: &str) -> bool {
    v.bytes().all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

/// Parse a request head strictly (RFC 9112): lines end in CRLF and nowhere
/// else hold a CR or LF, header names are tokens directly followed by a
/// colon, no folded lines, a known HTTP/1 version.
pub fn parse_head(raw: &[u8]) -> io::Result<Head> {
    let text = std::str::from_utf8(raw).map_err(|_| bad("request head is not UTF-8"))?;
    let mut lines = text.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(bad("bad request line"));
    };
    if method.is_empty()
        || !method.bytes().all(is_tchar)
        || target.is_empty()
        || !target.bytes().all(|b| b > 0x20 && b != 0x7f)
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
    {
        return Err(bad("bad request line"));
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.contains(['\r', '\n']) {
            return Err(bad("stray line break in request head"));
        }
        let (k, v) = line.split_once(':').ok_or_else(|| bad("bad header line"))?;
        if k.is_empty() || !k.bytes().all(is_tchar) {
            return Err(bad("bad header name"));
        }
        let v = v.trim_matches([' ', '\t']);
        if !value_ok(v) {
            return Err(bad("bad header value"));
        }
        headers.push((k.to_string(), v.to_string()));
        if headers.len() > MAX_HEADERS {
            return Err(bad("too many headers"));
        }
    }
    if first.contains(['\r', '\n']) {
        return Err(bad("stray line break in request line"));
    }
    Ok(Head {
        method: method.to_string(),
        target: target.to_string(),
        version: version.to_string(),
        headers,
    })
}

/// Read up to the end of a request head. Returns the head and any bytes after it.
pub fn read_head(r: &mut impl Read, carry: &mut Vec<u8>) -> io::Result<Option<Head>> {
    let mut buf = [0u8; 8192];
    loop {
        if let Some(end) = find(carry, b"\r\n\r\n") {
            let head = parse_head(&carry[..end]);
            carry.drain(..end + 4);
            return head.map(Some);
        }
        if carry.len() > MAX_HEAD {
            return Err(bad("request head too large"));
        }
        let n = r.read(&mut buf)?;
        if n == 0 {
            return if carry.is_empty() {
                Ok(None)
            } else {
                Err(io::ErrorKind::UnexpectedEof.into())
            };
        }
        carry.extend_from_slice(&buf[..n]);
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn handle(safe: &Arc<Safe>, mut client: TcpStream) -> io::Result<()> {
    client.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut carry = Vec::new();
    let head = match read_head(&mut client, &mut carry) {
        Ok(Some(h)) => h,
        Ok(None) => return Ok(()),
        Err(e) => {
            let _ = client.write_all(BAD_REQUEST);
            return Err(e);
        }
    };
    client.set_read_timeout(None)?;
    if head.method.eq_ignore_ascii_case("CONNECT") {
        let target = head.target.clone();
        connect(safe, client, &target, carry)
    } else if head.target.starts_with("/smk/") {
        crate::safe::control(safe, client, head, carry)
    } else if head.target.to_ascii_lowercase().starts_with("http://") {
        plain_http(client, head, carry)
    } else {
        client.write_all(BAD_REQUEST)
    }
}

const BAD_REQUEST: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

fn split_host_port(target: &str, default: u16) -> (String, u16) {
    if let Some(rest) = target.strip_prefix('[') {
        let (h, p) = rest.split_once(']').unwrap_or((rest, ""));
        let port = p
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(default);
        return (h.to_string(), port);
    }
    match target.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => {
            (h.to_string(), p.parse().unwrap_or(default))
        }
        _ => (target.to_string(), default),
    }
}

/// Plain http:// requests are forwarded as they are. Keys are never added to
/// unencrypted requests.
fn plain_http(client: TcpStream, mut head: Head, carry: Vec<u8>) -> io::Result<()> {
    let rest = head.target["http://".len()..].to_string();
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest.as_str(), "/".to_string()),
    };
    let (host, port) = split_host_port(authority, 80);
    let mut upstream = TcpStream::connect((host.as_str(), port))?;
    head.target = path;
    head.remove("proxy-connection");
    head.remove("connection");
    head.headers.push(("Connection".into(), "close".into()));
    upstream.write_all(&head.to_bytes())?;
    upstream.write_all(&carry)?;
    pipe(client, upstream)
}

/// Copy both directions until either side closes.
///
/// Sockets are shared between the two threads, never duplicated: duplicating
/// one needs the right to duplicate handles in this process, which the safe's
/// lock takes away from everyone, itself included.
fn pipe(a: TcpStream, b: TcpStream) -> io::Result<()> {
    let _ = a.set_nodelay(true);
    let _ = b.set_nodelay(true);
    let (a, b) = (Arc::new(a), Arc::new(b));
    let (a2, b2) = (a.clone(), b.clone());
    let t = std::thread::spawn(move || {
        let _ = io::copy(&mut &*a2, &mut &*b2);
        let _ = b2.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut &*b, &mut &*a);
    let _ = a.shutdown(Shutdown::Write);
    let _ = t.join();
    Ok(())
}

fn connect(
    safe: &Arc<Safe>,
    mut client: TcpStream,
    target: &str,
    carry: Vec<u8>,
) -> io::Result<()> {
    const OK: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
    let (host, port) = split_host_port(target, 443);
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let _ = client.set_nodelay(true);
    // Keys only ever go to the standard HTTPS port of their sites.
    let keys = if port == 443 {
        safe.keys_for(&host)
    } else {
        None
    };
    // Answer CONNECT at once and reach the site in parallel, so the proxy adds
    // no wait of its own (some clients only check for the answer on a timer).
    // If the site can't be reached, the program sees the connection close.
    let Some(keys) = keys else {
        // No key belongs to this site (or the safe is locked): a blind tunnel.
        client.write_all(OK)?;
        let mut upstream = TcpStream::connect((host.as_str(), port))?;
        upstream.write_all(&carry)?;
        return pipe(client, upstream);
    };
    let server_cfg = match safe.server_config(&host) {
        Ok(c) => c,
        Err(_) => {
            return client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
        }
    };
    let name = ServerName::try_from(host.clone()).map_err(io::Error::other)?;
    let up_cfg = safe.upstream_config();
    let up_host = host.clone();
    let upstream = std::thread::spawn(move || -> io::Result<Tls> {
        let tcp = TcpStream::connect((up_host.as_str(), port))?;
        // Small TLS records must go out at once, not wait on Nagle's algorithm.
        tcp.set_nodelay(true)?;
        let conn = rustls::ClientConnection::new(up_cfg, name).map_err(io::Error::other)?;
        let up = Tls::new(rustls::Connection::Client(conn), tcp, Vec::new())?;
        up.handshake()?;
        Ok(up)
    });

    client.write_all(OK)?;
    let server_conn = rustls::ServerConnection::new(server_cfg).map_err(io::Error::other)?;
    let down = Tls::new(rustls::Connection::Server(server_conn), client, carry)?;
    if let Err(e) = down.handshake() {
        // A program that read smk's certificate and then gave up doesn't trust
        // it (it brings its own list): leave this site alone from now on so its
        // next try works. A connection that closed before even saying hello is
        // just a cancelled request and changes nothing.
        if down.got_hello() {
            safe.pass_through(&host);
        }
        return Err(e);
    }
    let up = match upstream.join() {
        Ok(Ok(up)) => up,
        Ok(Err(e)) => {
            down.close();
            return Err(e);
        }
        Err(_) => {
            down.close();
            return Err(io::Error::other("upstream thread panicked"));
        }
    };

    let patterns = Arc::new(Patterns::new(&keys));
    let queue: Queue = Arc::new(Mutex::new(VecDeque::new()));
    let (down2, up2, q2, safe2, p2) = (
        down.clone(),
        up.clone(),
        queue.clone(),
        safe.clone(),
        patterns.clone(),
    );
    let responses = std::thread::spawn(move || {
        let _ = relay_responses(&up2, &down2, &p2, &q2, &safe2);
        down2.close();
        up2.close();
    });
    let _ = relay_requests(&down, &up, &host, &keys, &queue, safe);
    up.close();
    let _ = responses.join();
    Ok(())
}

/// A key that may be added to requests for one site.
#[derive(Clone)]
pub struct Key {
    pub name: String,
    pub value: Zeroizing<String>,
    /// Places it may go at this site besides the standard ones (see `spots`).
    pub spots: Vec<String>,
}

impl Key {
    fn may_go(&self, spot: &str) -> bool {
        self.spots.iter().any(|s| s == spot)
    }
}

/// Header names that carry credentials. Every key may go into these:
/// `Authorization`, the common API key headers, and a vendor's own
/// (`X-Goog-Api-Key`, `DD-API-KEY`, `X-Shopify-Access-Token`).
pub fn credential_header(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    if matches!(
        n.as_str(),
        "authorization"
            | "api-key"
            | "apikey"
            | "x-api-key"
            | "x-apikey"
            | "x-api-token"
            | "x-auth-token"
            | "x-access-token"
            | "x-token"
            | "private-token"
            | "ocp-apim-subscription-key"
    ) {
        return true;
    }
    let rest = n.strip_prefix("x-").unwrap_or(&n);
    let Some((vendor, kind)) = rest.split_once('-') else {
        return false;
    };
    !vendor.is_empty()
        && vendor.bytes().all(|b| b.is_ascii_alphanumeric())
        && matches!(
            kind,
            "api-key"
                | "apikey"
                | "key"
                | "token"
                | "api-token"
                | "access-token"
                | "auth-token"
                | "secret"
                | "api-secret"
        )
}

/// URL parameters that carry credentials (`?api-key=`, `?key=`, `?token=`).
pub fn credential_param(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "key"
            | "apikey"
            | "api-key"
            | "api_key"
            | "token"
            | "access_token"
            | "access-token"
            | "api_token"
            | "api-token"
            | "auth"
            | "auth_token"
    )
}

/// A value that can go into a header as it is: printable ASCII only, so it
/// can never add a line or a header of its own.
fn header_safe(v: &str) -> bool {
    v.bytes().all(|b| (0x20..0x7f).contains(&b))
}

/// Swap placeholders in one header value. Handles `Basic base64(user:pass)`.
pub fn substitute(name: &str, value: &str, keys: &[Key]) -> Option<String> {
    let standard = credential_header(name);
    let spot = format!("header {}", name.to_ascii_lowercase());
    let swap = |s: &str, raw: bool| -> Option<String> {
        let mut out = s.to_string();
        let mut changed = false;
        for k in keys.iter().filter(|k| standard || k.may_go(&spot)) {
            if raw && !header_safe(&k.value) {
                continue;
            }
            let ph = crate::vault::placeholder(&k.name);
            // Exact token match: smk:A never matches inside smk:AB.
            let mut i = 0;
            while let Some(pos) = out[i..].find(&ph) {
                let at = i + pos;
                let end = at + ph.len();
                let next = out[end..].chars().next();
                if next.is_some_and(|c| c == '_' || c.is_ascii_alphanumeric()) {
                    i = end;
                    continue;
                }
                out.replace_range(at..end, &k.value);
                i = at + k.value.len();
                changed = true;
            }
        }
        if changed {
            Some(out)
        } else {
            out.zeroize();
            None
        }
    };
    if let Some(rest) = value
        .strip_prefix("Basic ")
        .or_else(|| value.strip_prefix("basic "))
    {
        let decoded = Zeroizing::new(B64.decode(rest.trim()).ok()?);
        let text = std::str::from_utf8(&decoded).ok()?;
        let swapped = Zeroizing::new(swap(text, false)?);
        return Some(format!("Basic {}", B64.encode(swapped.as_bytes())));
    }
    swap(value, true)
}

/// The placeholders of `name` as they may arrive in a URL.
fn url_placeholders(name: &str) -> [String; 3] {
    [":", "%3A", "%3a"].map(|colon| format!("smk{colon}{name}"))
}

/// Where a key's placeholder first stands in a URL's path: where it starts and
/// ends. Only as a whole: nothing but a `/` or the end may follow it.
fn in_path(path: &str, name: &str) -> Option<(usize, usize)> {
    url_placeholders(name)
        .iter()
        .filter_map(|ph| {
            let at = path.find(ph.as_str())?;
            let end = at + ph.len();
            (end == path.len() || path[end..].starts_with('/')).then_some((at, end))
        })
        .min()
}

/// Swap a placeholder in a URL's path (`/v2/smk:NAME`), where exactly what
/// comes before it was approved for that key.
pub fn substitute_path(target: &str, keys: &[Key]) -> Option<String> {
    let start = path_start(target);
    let path_end = target.find(['?', '#']).unwrap_or(target.len());
    let path = target.get(start..path_end)?;
    let (key, at, end) = keys.iter().find_map(|k| {
        let (at, end) = in_path(path, &k.name)?;
        k.may_go(&format!("path {}{}", &path[..at], crate::spots::KEY))
            .then_some((k, at, end))
    })?;
    // Characters a path may hold as they are stay so: some sites (Telegram)
    // compare the key without decoding it.
    let as_is = key
        .value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._~:@!$&'()*+,;=".contains(&b));
    let value = if as_is {
        key.value.clone()
    } else {
        url_encode(key.value.as_bytes(), true)
    };
    Some(format!(
        "{}{}{}",
        &target[..start + at],
        *value,
        &target[start + end..]
    ))
}

/// Where the path starts: after `https://host` in an absolute URL.
fn path_start(target: &str) -> usize {
    match target.find("://") {
        Some(i) if !target[..i].contains(['/', '?', '#']) => target[i + 3..]
            .find(['/', '?', '#'])
            .map_or(target.len(), |j| i + 3 + j),
        _ => 0,
    }
}

/// Places in a request where a key's placeholder stands but the key may not
/// go: worth asking the user about. Not bodies, nor headers that describe the
/// connection or the program.
fn unapproved(head: &Head, keys: &[Key]) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let path_end = head.target.find(['?', '#']).unwrap_or(head.target.len());
    let path = head
        .target
        .get(path_start(&head.target)..path_end)
        .unwrap_or("");
    let query = head.target[path_end..]
        .trim_start_matches('?')
        .split('#')
        .next()
        .unwrap_or("");
    for k in keys {
        let mut wants = Vec::new();
        let ph = crate::vault::placeholder(&k.name);
        for (h, v) in &head.headers {
            let here = v.match_indices(&ph).any(|(i, _)| {
                !v[i + ph.len()..].starts_with(|c: char| c == '_' || c.is_ascii_alphanumeric())
            });
            if here {
                wants.push(crate::spots::header(h));
            }
        }
        for (n, v) in query.split('&').filter_map(|p| p.split_once('=')) {
            if url_placeholders(&k.name).iter().any(|p| p == v) {
                wants.push(crate::spots::param(n));
            }
        }
        if let Some((at, _)) = in_path(path, &k.name) {
            wants.push(crate::spots::path(&format!(
                "{}{}",
                &path[..at],
                crate::spots::KEY
            )));
        }
        // An error: a place no key can go. None: a standard one.
        for spot in wants.into_iter().flatten().flatten() {
            if !k.may_go(&spot) {
                found.push((k.name.clone(), spot));
            }
        }
    }
    found
}

/// Swap a placeholder that is the whole value of a credential URL parameter,
/// like `?api-key=smk:NAME`, or of one approved for that key. Some APIs
/// (Helius RPC) only take keys in the URL. The placeholder may arrive with
/// its colon percent-encoded.
pub fn substitute_query(target: &str, keys: &[Key]) -> Option<String> {
    let (path, query) = target.split_once('?')?;
    let (query, frag) = match query.split_once('#') {
        Some((q, f)) => (q, Some(f)),
        None => (query, None),
    };
    let mut changed = false;
    let parts: Vec<String> = query
        .split('&')
        .map(|pair| {
            let Some((k, v)) = pair.split_once('=') else {
                return pair.to_string();
            };
            let standard = credential_param(k);
            let spot = format!("param {k}");
            match keys.iter().find(|key| {
                (standard || key.may_go(&spot))
                    && url_placeholders(&key.name).iter().any(|p| p == v)
            }) {
                Some(key) => {
                    changed = true;
                    format!("{k}={}", *url_encode(key.value.as_bytes(), true))
                }
                None => pair.to_string(),
            }
        })
        .collect();
    if !changed {
        return None;
    }
    let mut out = format!("{path}?{}", parts.join("&"));
    for mut p in parts {
        p.zeroize();
    }
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    Some(out)
}

fn url_encode(s: &[u8], upper: bool) -> Zeroizing<String> {
    let mut out = String::with_capacity(s.len());
    for &b in s {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else if upper {
            out.push_str(&format!("%{b:02X}"));
        } else {
            out.push_str(&format!("%{b:02x}"));
        }
    }
    Zeroizing::new(out)
}

fn host_of(authority: &str) -> String {
    split_host_port(authority, 443)
        .0
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Requests sent on a connection, oldest first: whether each was a HEAD
/// (whose reply has no body). Shared with the thread reading the replies.
type Queue = Arc<Mutex<VecDeque<bool>>>;

/// How a request's body is framed. Anything a site could read differently
/// from smk is refused.
fn request_framing(head: &Head) -> io::Result<Option<u64>> {
    let te = head.all("transfer-encoding");
    let cl = head.all("content-length");
    if !te.is_empty() {
        if te.len() != 1
            || !te[0].eq_ignore_ascii_case("chunked")
            || !cl.is_empty()
            || head.version == "HTTP/1.0"
        {
            return Err(bad("ambiguous request framing"));
        }
        return Ok(None);
    }
    match cl.as_slice() {
        [] => Ok(Some(0)),
        [one] if !one.is_empty() && one.len() <= 18 && one.bytes().all(|b| b.is_ascii_digit()) => {
            Ok(Some(one.parse().map_err(|_| bad("bad length"))?))
        }
        _ => Err(bad("ambiguous request framing")),
    }
}

fn relay_requests(
    down: &Tls,
    up: &Tls,
    host: &str,
    keys: &[Key],
    queue: &Queue,
    safe: &Safe,
) -> io::Result<()> {
    let mut keys = keys.to_vec();
    let mut reader = TlsReader { tls: down.clone() };
    let mut carry = std::mem::take(&mut *down.pending.lock().unwrap());
    loop {
        let Some(mut head) = read_head(&mut reader, &mut carry)? else {
            return Ok(());
        };
        let framing = request_framing(&head)?;
        if head.all("host").len() > 1 {
            return Err(bad("two Host headers"));
        }
        // The Host header (or an absolute URL) must name the site this
        // connection was opened to; otherwise no key is added.
        let lower = head.target.to_ascii_lowercase();
        let named = if lower.starts_with("https://") || lower.starts_with("http://") {
            let rest = head.target.split_once("://").map(|x| x.1).unwrap_or("");
            host_of(rest.split(['/', '?', '#']).next().unwrap_or(""))
        } else {
            head.get("host").map(host_of).unwrap_or_default()
        };
        if named == host {
            if !unapproved(&head, &keys).is_empty() {
                // Maybe allowed since this connection was opened.
                for k in keys.iter_mut() {
                    k.spots = safe.spots_for(&k.name, host);
                }
                for (name, spot) in unapproved(&head, &keys) {
                    let host = host.to_string();
                    safe.ask(crate::safe::Ask { name, host, spot });
                }
            }
            for swap in [substitute_path, substitute_query] {
                if let Some(t) = swap(&head.target, &keys) {
                    head.target.zeroize();
                    head.target = t;
                }
            }
            for (k, v) in head.headers.iter_mut() {
                if let Some(new) = substitute(k, v, &keys) {
                    v.zeroize();
                    *v = new;
                }
            }
        }
        // Ask for uncompressed replies (including WebSocket messages) so
        // echoed keys can be found and masked.
        head.remove("accept-encoding");
        head.remove("te");
        head.remove("sec-websocket-extensions");
        head.headers
            .push(("Accept-Encoding".into(), "identity".into()));
        queue
            .lock()
            .unwrap()
            .push_back(head.method.eq_ignore_ascii_case("HEAD"));
        up.write_all(&head.to_bytes())?;

        if head.get("upgrade").is_some() {
            // From here on the program and the site may speak another protocol
            // (WebSocket): copied as is, nothing more is swapped in.
            up.write_all(&carry)?;
            carry.clear();
            let mut buf = [0u8; 16384];
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    return Ok(());
                }
                up.write_all(&buf[..n])?;
            }
        }
        match framing {
            None => forward_chunked(&mut reader, &mut carry, up)?,
            Some(len) => forward_exact(&mut reader, &mut carry, up, len)?,
        }
    }
}

fn take(reader: &mut TlsReader, carry: &mut Vec<u8>, want: usize) -> io::Result<Vec<u8>> {
    if carry.is_empty() {
        let mut buf = vec![0u8; want.clamp(1, 65536)];
        let n = reader.read(&mut buf)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buf.truncate(n);
        return Ok(buf);
    }
    let n = want.min(carry.len());
    Ok(carry.drain(..n).collect())
}

fn forward_exact(
    reader: &mut TlsReader,
    carry: &mut Vec<u8>,
    up: &Tls,
    mut len: u64,
) -> io::Result<()> {
    while len > 0 {
        let chunk = take(reader, carry, len.min(65536) as usize)?;
        len -= chunk.len() as u64;
        up.write_all(&chunk)?;
    }
    Ok(())
}

/// One line ending in CRLF (returned with it). A bare CR or LF is refused.
fn read_line(reader: &mut TlsReader, carry: &mut Vec<u8>) -> io::Result<Vec<u8>> {
    loop {
        if let Some(i) = find(carry, b"\r\n") {
            let line: Vec<u8> = carry.drain(..i + 2).collect();
            if line[..i].iter().any(|&b| b == b'\r' || b == b'\n') {
                return Err(bad("stray line break"));
            }
            return Ok(line);
        }
        if carry.len() > 8192 {
            return Err(bad("line too long"));
        }
        let more = take(reader, &mut Vec::new(), 8192)?;
        carry.extend_from_slice(&more);
    }
}

/// A chunk-size line: hex digits, then nothing or `;extensions`.
pub fn chunk_size(line: &[u8]) -> io::Result<u64> {
    let line = line.strip_suffix(b"\r\n").unwrap_or(line);
    let digits = line.split(|&b| b == b';').next().unwrap_or(b"");
    if digits.is_empty()
        || digits.len() > 15
        || !digits.iter().all(|b| b.is_ascii_hexdigit())
        || !line.iter().all(|&b| b == b'\t' || (b >= 0x20 && b != 0x7f))
    {
        return Err(bad("bad chunk size"));
    }
    u64::from_str_radix(std::str::from_utf8(digits).unwrap_or("x"), 16)
        .map_err(|_| bad("bad chunk size"))
}

fn forward_chunked(reader: &mut TlsReader, carry: &mut Vec<u8>, up: &Tls) -> io::Result<()> {
    loop {
        let line = read_line(reader, carry)?;
        let size = chunk_size(&line)?;
        up.write_all(&line)?;
        if size == 0 {
            // Trailer fields, then the blank line.
            loop {
                let t = read_line(reader, carry)?;
                if t != b"\r\n" {
                    let text =
                        std::str::from_utf8(&t[..t.len() - 2]).map_err(|_| bad("bad trailer"))?;
                    let (k, v) = text.split_once(':').ok_or_else(|| bad("bad trailer"))?;
                    if k.is_empty() || !k.bytes().all(is_tchar) || !value_ok(v) {
                        return Err(bad("bad trailer"));
                    }
                }
                up.write_all(&t)?;
                if t == b"\r\n" {
                    return Ok(());
                }
            }
        }
        forward_exact(reader, carry, up, size)?;
        let mut end = take(reader, carry, 2)?;
        if end.len() < 2 {
            end.extend(take(reader, carry, 2 - end.len())?);
        }
        if end != b"\r\n" {
            return Err(bad("chunk not followed by CRLF"));
        }
        up.write_all(&end)?;
    }
}

// ---------- replies: find and mask echoed keys ----------

/// Every form a key's value is masked in: as it is, JSON-escaped,
/// percent-encoded and base64 (standard and URL-safe, at each of the three
/// alignments it can sit at inside longer base64 text).
pub struct Patterns {
    names: Vec<String>,
    /// (index into names, bytes to mask, how many leading bytes a stall must
    /// cover to count as a probe: see `probe_at`)
    forms: Vec<(usize, Zeroizing<Vec<u8>>, usize)>,
}

/// Prefixes that every key of a service starts with (`github_pat_` on every
/// fine-grained GitHub token). They are public, so seeing a reply pause on
/// one says nothing about the key: only text past the prefix counts as a
/// probe. Longest first; matched exactly, never guessed from a key's shape.
const PUBLIC_PREFIXES: &[&str] = &[
    "sk-ant-admin01-",
    "sk-ant-api03-",
    "sk-svcacct-",
    "github_pat_",
    "sk-or-v1-",
    "sk-proj-",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "sk-ant-",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xapp-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "AKIA",
    "AIza",
    "gsk_",
    "hf_",
    "sk-",
];

/// How many characters random text uses, at the fewest, to contain all of
/// `w`: only digits, hex, letters of one or both cases, plus its symbols.
fn alphabet(w: &[u8]) -> usize {
    let has = |f: fn(&u8) -> bool| w.iter().any(f);
    let hex_lower = w
        .iter()
        .all(|b| !b.is_ascii_lowercase() || (b'a'..=b'f').contains(b));
    let hex_upper = w
        .iter()
        .all(|b| !b.is_ascii_uppercase() || (b'A'..=b'F').contains(b));
    let mut n = 0;
    if has(u8::is_ascii_digit) {
        n += 10;
    }
    if has(u8::is_ascii_lowercase) {
        n += if hex_lower { 6 } else { 26 };
    }
    if has(u8::is_ascii_uppercase) {
        n += if hex_upper { 6 } else { 26 };
    }
    let mut other: Vec<u8> = w
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_alphanumeric())
        .collect();
    other.sort_unstable();
    other.dedup();
    n + other.len()
}

/// How many leading bytes of a key form a stall must cover to count as a
/// probe. Its public prefix says nothing. Past it, random text written in the
/// same characters (hex replies against a hex key, say) matches the first few
/// secret characters now and then by chance; only a match that chance would
/// give about once in 2^32 counts. Capped at half the secret, so guessing a
/// key a character at a time is still stopped well before the end.
fn probe_at(form: &[u8], public: usize) -> usize {
    let secret = &form[public.min(form.len())..];
    let cap = (secret.len() / 2).max(PROBE_MIN);
    let need = (1..=secret.len())
        .find(|&k| k as f64 * (alphabet(&secret[..k]) as f64).log2() >= 32.0)
        .unwrap_or(cap);
    public + need.clamp(PROBE_MIN, cap)
}

/// The length of `value`'s public prefix (0 if it has none we know).
fn public_prefix(value: &[u8]) -> usize {
    PUBLIC_PREFIXES
        .iter()
        .filter(|p| value.starts_with(p.as_bytes()) && value.len() > p.len())
        .map(|p| p.len())
        .max()
        .unwrap_or(0)
}

impl Patterns {
    pub fn new(keys: &[Key]) -> Patterns {
        let mut forms: Vec<(usize, Zeroizing<Vec<u8>>, usize)> = Vec::new();
        let mut add = |i: usize, f: Vec<u8>, public: usize| {
            let f = Zeroizing::new(f);
            if f.len() >= 6 && !forms.iter().any(|(_, g, _)| **g == *f) {
                let at = probe_at(&f, public);
                forms.push((i, f, at));
            }
        };
        for (i, k) in keys.iter().enumerate() {
            let v = k.value.as_bytes();
            // The known prefixes are letters, digits, `-` and `_`: the same
            // in JSON and percent-encoding.
            let plen = public_prefix(v);
            add(i, v.to_vec(), plen);
            if let Ok(json) = serde_json::to_string(&*k.value) {
                let inner = json[1..json.len() - 1].to_string();
                add(i, inner.replace('/', "\\/").into_bytes(), plen);
                add(i, inner.into_bytes(), plen);
            }
            add(i, url_encode(v, true).as_bytes().to_vec(), plen);
            add(i, url_encode(v, false).as_bytes().to_vec(), plen);
            for offset in 0..3usize {
                let mut padded = Zeroizing::new(vec![0u8; offset]);
                padded.extend_from_slice(v);
                // Only the 4-character groups made entirely of the value's
                // bytes are the same whatever surrounds it.
                let first = offset.div_ceil(3);
                let last = (offset + v.len()) / 3;
                if last > first {
                    // The base64 groups made only of prefix bytes are public too.
                    let public = ((offset + plen) / 3).saturating_sub(first) * 4;
                    for engine in [&B64, &URL_SAFE_NO_PAD] {
                        let enc = Zeroizing::new(engine.encode(&*padded));
                        add(i, enc.as_bytes()[first * 4..last * 4].to_vec(), public);
                    }
                }
            }
        }
        Patterns {
            names: keys.iter().map(|k| k.name.clone()).collect(),
            forms,
        }
    }

    /// Mask every form found in `data` with `*` (same length, so lengths and
    /// framing stay valid). Returns which bytes were masked.
    pub fn mask(&self, data: &mut [u8]) -> Vec<bool> {
        let mut masked = vec![false; data.len()];
        let mut hits = Vec::new();
        for (_, f, _) in &self.forms {
            let f: &[u8] = f;
            let mut i = 0;
            while i + f.len() <= data.len() {
                if data[i] == f[0] && data[i..i + f.len()] == *f {
                    hits.push((i, f.len()));
                    i += f.len();
                } else {
                    i += 1;
                }
            }
        }
        for (at, len) in hits {
            data[at..at + len].fill(b'*');
            masked[at..at + len].fill(true);
        }
        masked
    }

    /// The longest suffix of `data` that is the start of some form (but not a
    /// whole one): (its length, the key it belongs to, that form's
    /// `probe_at`).
    pub fn partial_tail(&self, data: &[u8]) -> (usize, usize, usize) {
        let mut best = (0, 0, 0);
        for (key, f, at) in &self.forms {
            for len in (best.0 + 1..f.len().min(data.len() + 1)).rev() {
                if data[data.len() - len..] == f[..len] {
                    best = (len, *key, *at);
                    break;
                }
            }
        }
        best
    }
}

/// Masks a stream of reply bytes. Only "payload" bytes (heads, bodies,
/// WebSocket message data) are searched, as one run, so a key split by
/// chunk or frame boundaries is still found. Bytes are released in their
/// original order; only a tail that could be the start of a key is held
/// until the next bytes show whether it is.
pub struct Masker {
    pats: Arc<Patterns>,
    bytes: Vec<u8>,
    payload: Vec<bool>,
    /// Payload bytes at the start of `bytes` held last time: (count, key,
    /// that key form's `probe_at`).
    held: (usize, usize, usize),
}

/// A stall needs at least this many bytes past a key's public prefix to say
/// anything about the key (`probe_at` usually asks for more).
const PROBE_MIN: usize = 4;

impl Masker {
    pub fn new(pats: Arc<Patterns>) -> Masker {
        Masker {
            pats,
            bytes: Vec::new(),
            payload: Vec::new(),
            held: (0, 0, 0),
        }
    }

    pub fn push(&mut self, data: &[u8], payload: bool) {
        self.bytes.extend_from_slice(data);
        self.payload.resize(self.bytes.len(), payload);
    }

    /// Bytes safe to send on. `end`: the message is over, release everything.
    /// Calls `probe(key)` when a held tail (what might have been the start of
    /// that key) turns out not to be: something may be guessing the key a
    /// character at a time by watching for the pause.
    pub fn release(&mut self, end: bool, probe: &mut dyn FnMut(&str)) -> Zeroizing<Vec<u8>> {
        let idx: Vec<usize> = (0..self.bytes.len()).filter(|&i| self.payload[i]).collect();
        let mut view = Zeroizing::new(idx.iter().map(|&i| self.bytes[i]).collect::<Vec<u8>>());
        let masked = self.pats.mask(&mut view);
        for (j, &i) in idx.iter().enumerate() {
            self.bytes[i] = view[j];
        }
        let keep = if end {
            (0, 0, 0)
        } else {
            self.pats.partial_tail(&view)
        };
        let cut = if keep.0 == 0 {
            self.bytes.len()
        } else {
            idx[idx.len() - keep.0]
        };
        // How many of the bytes held last time go out now, and were they a key?
        let (held, key, at) = self.held;
        let start = idx.len() - keep.0;
        let released = held.min(start).min(masked.len());
        if held >= at && released > 0 && !masked[..released].iter().all(|&m| m) {
            probe(&self.pats.names[key]);
        }
        self.held = keep;
        let out = Zeroizing::new(self.bytes.drain(..cut).collect::<Vec<u8>>());
        self.payload.drain(..cut);
        out
    }
}

enum Body {
    /// Waiting for (the rest of) a reply head.
    Head,
    Length(u64),
    ChunkSize,
    ChunkData(u64),
    ChunkEnd,
    Trailers,
    UntilClose,
    WsHeader,
    WsPayload(u64),
    Raw,
}

/// Why a reply can't be passed on.
enum Refuse {
    /// Compressed: echoed keys could not be found in it.
    Compressed,
    Malformed,
}

/// Status code and header values of a reply head.
fn parse_reply_head(raw: &[u8]) -> Option<(u16, Vec<(String, String)>)> {
    let text = std::str::from_utf8(raw).ok()?;
    let mut lines = text.split("\r\n");
    let status = lines.next()?;
    let mut parts = status.splitn(3, ' ');
    let version = parts.next()?;
    let code: u16 = parts.next()?.parse().ok()?;
    if !version.starts_with("HTTP/1.") || !(100..1000).contains(&code) {
        return None;
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.contains(['\r', '\n']) || line.starts_with([' ', '\t']) {
            return None;
        }
        let (k, v) = line.split_once(':')?;
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }
    Some((code, headers))
}

/// How the body after a reply head is framed (RFC 9112 section 6.3).
fn reply_framing(
    code: u16,
    headers: &[(String, String)],
    head_request: bool,
) -> Result<Body, Refuse> {
    let all = |n: &str| -> Vec<String> {
        headers
            .iter()
            .filter(|(k, _)| k == n)
            .flat_map(|(_, v)| v.split(',').map(|s| s.trim().to_ascii_lowercase()))
            .filter(|s| !s.is_empty())
            .collect()
    };
    if code == 101 {
        let ws = all("upgrade").iter().any(|u| u == "websocket");
        return Ok(if ws { Body::WsHeader } else { Body::Raw });
    }
    if head_request || code == 204 || code == 304 || (100..200).contains(&code) {
        return Ok(Body::Head);
    }
    if all("content-encoding").iter().any(|c| c != "identity") {
        return Err(Refuse::Compressed);
    }
    let te = all("transfer-encoding");
    let cl: Vec<String> = headers
        .iter()
        .filter(|(k, _)| k == "content-length")
        .map(|(_, v)| v.clone())
        .collect();
    if !te.is_empty() {
        if !cl.is_empty() {
            return Err(Refuse::Malformed);
        }
        return match te.as_slice() {
            [c] if c == "chunked" => Ok(Body::ChunkSize),
            _ => Err(Refuse::Compressed),
        };
    }
    match cl.as_slice() {
        [] => Ok(Body::UntilClose),
        [one, rest @ ..] if rest.iter().all(|r| r == one) => {
            if one.is_empty() || one.len() > 18 || !one.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Refuse::Malformed);
            }
            match one.parse::<u64>() {
                Ok(0) => Ok(Body::Head),
                Ok(n) => Ok(Body::Length(n)),
                Err(_) => Err(Refuse::Malformed),
            }
        }
        _ => Err(Refuse::Malformed),
    }
}

/// A WebSocket frame header's total length once its first bytes are known,
/// and its payload length once all of it is.
fn ws_header(b: &[u8]) -> Option<Result<(usize, u64), Refuse>> {
    if b.len() < 2 {
        return None;
    }
    if b[1] & 0x80 != 0 {
        // Frames from a server are never masked.
        return Some(Err(Refuse::Malformed));
    }
    let (len, ext) = match b[1] & 0x7f {
        126 => (2 + 2, 2),
        127 => (2 + 8, 8),
        n => return Some(Ok((2, u64::from(n)))),
    };
    if b.len() < len {
        return None;
    }
    let mut n = 0u64;
    for &x in &b[2..2 + ext] {
        n = (n << 8) | u64::from(x);
    }
    Some(Ok((len, n)))
}

/// Reads replies from the site, keeps track of where each message's bytes
/// are, and passes them on masked.
fn relay_responses(
    up: &Tls,
    down: &Tls,
    pats: &Arc<Patterns>,
    queue: &Queue,
    safe: &Arc<Safe>,
) -> io::Result<()> {
    let mut reader = TlsReader { tls: up.clone() };
    let mut buf = vec![0u8; 65536];
    let mut masker = Masker::new(pats.clone());
    let mut state = Body::Head;
    let mut pending: Vec<u8> = Vec::new();
    let mut probe = |name: &str| safe.probe(name);
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            // The site closed: pass on the rest, masked.
            masker.push(&pending, true);
            down.write_all(&masker.release(true, &mut probe))?;
            return Ok(());
        }
        pending.extend_from_slice(&buf[..n]);
        let mut ended = false;
        loop {
            match state {
                Body::Head => {
                    let Some(end) = find(&pending, b"\r\n\r\n") else {
                        if pending.len() > MAX_HEAD {
                            return Err(bad("reply head too large"));
                        }
                        break;
                    };
                    let head: Vec<u8> = pending.drain(..end + 4).collect();
                    let Some((code, headers)) = parse_reply_head(&head[..end]) else {
                        return Err(bad("bad reply head"));
                    };
                    let informational = (100..200).contains(&code) && code != 101;
                    let head_request = if informational {
                        false
                    } else {
                        queue.lock().unwrap().pop_front().unwrap_or(false)
                    };
                    match reply_framing(code, &headers, head_request) {
                        Ok(next) => {
                            masker.push(&head, true);
                            if matches!(next, Body::Head) {
                                ended = true;
                            }
                            state = next;
                        }
                        Err(why) => {
                            down.write_all(&masker.release(true, &mut probe))?;
                            if matches!(why, Refuse::Compressed) {
                                let msg = "Smokescreen: the site sent a compressed reply, which smk can't check for your keys.";
                                let _ = down.write_all(format!(
                                    "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                                    msg.len()
                                ).as_bytes());
                            }
                            return Err(bad("reply refused"));
                        }
                    }
                }
                Body::Length(left) => {
                    if pending.is_empty() {
                        break;
                    }
                    let take = (left.min(pending.len() as u64)) as usize;
                    masker.push(&pending[..take], true);
                    pending.drain(..take);
                    state = if left == take as u64 {
                        ended = true;
                        Body::Head
                    } else {
                        Body::Length(left - take as u64)
                    };
                }
                Body::ChunkSize => {
                    let Some(i) = find(&pending, b"\r\n") else {
                        if pending.len() > 4096 {
                            return Err(bad("bad chunk"));
                        }
                        break;
                    };
                    let line: Vec<u8> = pending.drain(..i + 2).collect();
                    let size = chunk_size(&line)?;
                    masker.push(&line, false);
                    state = if size == 0 {
                        Body::Trailers
                    } else {
                        Body::ChunkData(size)
                    };
                }
                Body::ChunkData(left) => {
                    if pending.is_empty() {
                        break;
                    }
                    let take = (left.min(pending.len() as u64)) as usize;
                    masker.push(&pending[..take], true);
                    pending.drain(..take);
                    state = if left == take as u64 {
                        Body::ChunkEnd
                    } else {
                        Body::ChunkData(left - take as u64)
                    };
                }
                Body::ChunkEnd => {
                    if pending.len() < 2 {
                        break;
                    }
                    if &pending[..2] != b"\r\n" {
                        return Err(bad("bad chunk"));
                    }
                    masker.push(&pending[..2], false);
                    pending.drain(..2);
                    state = Body::ChunkSize;
                }
                Body::Trailers => {
                    let Some(i) = find(&pending, b"\r\n") else {
                        if pending.len() > MAX_HEAD {
                            return Err(bad("bad trailer"));
                        }
                        break;
                    };
                    let line: Vec<u8> = pending.drain(..i + 2).collect();
                    let last = line == b"\r\n";
                    masker.push(&line, true);
                    if last {
                        ended = true;
                        state = Body::Head;
                    }
                }
                Body::UntilClose | Body::Raw => {
                    masker.push(&pending, true);
                    pending.clear();
                    break;
                }
                Body::WsHeader => match ws_header(&pending) {
                    None => break,
                    Some(Err(_)) => return Err(bad("bad WebSocket frame")),
                    Some(Ok((len, size))) => {
                        masker.push(&pending[..len], false);
                        pending.drain(..len);
                        state = if size == 0 {
                            Body::WsHeader
                        } else {
                            Body::WsPayload(size)
                        };
                    }
                },
                Body::WsPayload(left) => {
                    if pending.is_empty() {
                        break;
                    }
                    let take = (left.min(pending.len() as u64)) as usize;
                    masker.push(&pending[..take], true);
                    pending.drain(..take);
                    state = if left == take as u64 {
                        Body::WsHeader
                    } else {
                        Body::WsPayload(left - take as u64)
                    };
                }
            }
            if ended {
                // A message is over: nothing in it can continue into the next.
                down.write_all(&masker.release(true, &mut probe))?;
                ended = false;
            }
        }
        down.write_all(&masker.release(false, &mut probe))?;
    }
}

/// A TLS connection shared by a reader thread and a writer thread.
#[derive(Clone)]
pub struct Tls {
    conn: Arc<Mutex<rustls::Connection>>,
    sock: Arc<TcpStream>,
    write_lock: Arc<Mutex<()>>,
    /// Bytes that arrived before the handshake started (from the CONNECT read).
    raw_pending: Arc<Mutex<Vec<u8>>>,
    /// Decrypted bytes read during the handshake, not yet consumed.
    pending: Arc<Mutex<Vec<u8>>>,
}

impl Tls {
    fn new(conn: rustls::Connection, sock: TcpStream, raw: Vec<u8>) -> io::Result<Tls> {
        Ok(Tls {
            conn: Arc::new(Mutex::new(conn)),
            sock: Arc::new(sock),
            write_lock: Arc::new(Mutex::new(())),
            raw_pending: Arc::new(Mutex::new(raw)),
            pending: Arc::new(Mutex::new(Vec::new())),
        })
    }

    fn flush_tls(&self, conn: &mut rustls::Connection) -> io::Result<()> {
        let _guard = self.write_lock.lock().unwrap();
        let mut sock = &*self.sock;
        while conn.wants_write() {
            conn.write_tls(&mut sock)?;
        }
        sock.flush()
    }

    fn feed(&self) -> io::Result<bool> {
        let mut raw = std::mem::take(&mut *self.raw_pending.lock().unwrap());
        if raw.is_empty() {
            raw.resize(16384, 0);
            let n = (&*self.sock).read(&mut raw)?;
            if n == 0 {
                return Ok(false);
            }
            raw.truncate(n);
        }
        let mut conn = self.conn.lock().unwrap();
        let mut slice = &raw[..];
        while !slice.is_empty() {
            conn.read_tls(&mut slice)?;
            if let Err(e) = conn.process_new_packets() {
                let _ = self.flush_tls(&mut conn);
                return Err(io::Error::other(e));
            }
        }
        self.flush_tls(&mut conn)?;
        Ok(true)
    }

    fn handshake(&self) -> io::Result<()> {
        {
            let mut conn = self.conn.lock().unwrap();
            self.flush_tls(&mut conn)?;
        }
        while self.conn.lock().unwrap().is_handshaking() {
            if !self.feed()? {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
        Ok(())
    }

    fn read_plain(&self, buf: &mut [u8]) -> io::Result<usize> {
        {
            let mut p = self.pending.lock().unwrap();
            if !p.is_empty() {
                let n = buf.len().min(p.len());
                buf[..n].copy_from_slice(&p[..n]);
                p.drain(..n);
                return Ok(n);
            }
        }
        loop {
            {
                let mut conn = self.conn.lock().unwrap();
                match conn.reader().read(buf) {
                    Ok(n) => return Ok(n),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
                    Err(e) => return Err(e),
                }
            }
            if !self.feed()? {
                return Ok(0);
            }
        }
    }

    fn write_all(&self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock().unwrap();
        conn.writer().write_all(data)?;
        self.flush_tls(&mut conn)
    }

    /// Whether the other side's TLS hello has arrived (a server-side
    /// connection that has read the client's hello knows the name it asked for).
    fn got_hello(&self) -> bool {
        match &*self.conn.lock().unwrap() {
            rustls::Connection::Server(s) => s.server_name().is_some(),
            rustls::Connection::Client(_) => true,
        }
    }

    fn close(&self) {
        let mut conn = self.conn.lock().unwrap();
        conn.send_close_notify();
        let _ = self.flush_tls(&mut conn);
        let _ = self.sock.shutdown(Shutdown::Write);
    }
}

struct TlsReader {
    tls: Tls,
}

impl Read for TlsReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.tls.read_plain(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(name: &str, value: &str) -> Key {
        Key {
            name: name.into(),
            value: Zeroizing::new(value.into()),
            spots: Vec::new(),
        }
    }

    fn request(target: &str, headers: &[(&str, &str)]) -> Head {
        Head {
            method: "GET".into(),
            target: target.into(),
            version: "HTTP/1.1".into(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    /// A key goes to the exact places approved for it, and nowhere else.
    #[test]
    fn keys_go_only_where_approved() {
        let mut k = keys();
        let api = |k: &[Key]| substitute("api_key", "smk:HELIOS_API_KEY", k);
        let path = |t: &str, k: &[Key]| substitute_path(t, k);
        assert!(api(&k).is_none() && path("/v2/smk:HELIOS_API_KEY", &k).is_none());
        k[0].spots = vec![
            "header api_key".into(),
            "param appid".into(),
            "path /v2/{key}".into(),
        ];
        assert_eq!(api(&k).unwrap(), "hk-REAL-123");
        assert!(substitute("API_KEY", "smk:HELIOS_API_KEY", &k).is_some());
        assert_eq!(
            substitute_query("/?q=1&appid=smk%3AHELIOS_API_KEY", &k).unwrap(),
            "/?q=1&appid=hk-REAL-123"
        );
        for (from, to) in [
            ("/v2/smk:HELIOS_API_KEY", "/v2/hk-REAL-123"),
            ("/v2/smk%3aHELIOS_API_KEY/a?b=c", "/v2/hk-REAL-123/a?b=c"),
            (
                "https://a.com/v2/smk:HELIOS_API_KEY#x",
                "https://a.com/v2/hk-REAL-123#x",
            ),
        ] {
            assert_eq!(path(from, &k).unwrap(), to);
        }
        // Any other place, a longer name, or another key: untouched.
        for t in [
            "/files/smk:HELIOS_API_KEY",
            "/files/v2/smk:HELIOS_API_KEY",
            "/v2/x/smk:HELIOS_API_KEY",
            "/v2/smk:HELIOS_API_KEY_2",
            "/v2/smk:HELIOS_API_KEY.txt",
            "/v2/smk:PASS",
            "/x?y=/v2/smk:HELIOS_API_KEY",
        ] {
            assert!(path(t, &k).is_none(), "{t}");
        }
        assert!(substitute("title", "smk:HELIOS_API_KEY", &k).is_none());
        assert!(substitute("api_key", "smk:PASS", &k).is_none());
        assert!(substitute_query("/?AppId=smk:HELIOS_API_KEY", &k).is_none());
        // Percent-encoded only if the path can't hold it as it is.
        k[1].spots = vec!["path /bot{key}".into()];
        assert_eq!(
            path("/botsmk:PASS/getMe", &k).unwrap(),
            "/botp%40ss-word%2F9/getMe"
        );
        k[1].value = Zeroizing::new("123:AAbb".into());
        assert_eq!(path("/botsmk:PASS/x", &k).unwrap(), "/bot123:AAbb/x");
    }

    #[test]
    fn asks_only_about_places_a_key_could_go() {
        let mut k = keys();
        let ask = |t: &str, h: &[(&str, &str)], k: &[Key]| -> Vec<String> {
            unapproved(&request(t, h), k)
                .into_iter()
                .map(|(n, s)| format!("{n} {s}"))
                .collect()
        };
        let api = [("Api_Key", "smk:HELIOS_API_KEY")];
        assert_eq!(ask("/", &api, &k), ["HELIOS_API_KEY header api_key"]);
        assert_eq!(
            ask("/files/smk:PASS?appid=smk%3APASS&b", &[], &k),
            ["PASS param appid", "PASS path /files/{key}"]
        );
        // Standard places, a longer name, and headers no key goes in.
        assert!(
            ask(
                "/?token=smk:PASS",
                &[
                    ("Authorization", "Bearer smk:PASS"),
                    ("x-note", "smk:PASS_2"),
                    ("User-Agent", "smk:PASS"),
                    ("Referer", "https://a.com/smk:PASS"),
                ],
                &k
            )
            .is_empty()
        );
        k[0].spots = vec!["header api_key".into()];
        assert!(ask("/", &api, &k).is_empty());
    }

    fn keys() -> Vec<Key> {
        vec![
            key("HELIOS_API_KEY", "hk-REAL-123"),
            key("PASS", "p@ss-word/9"),
        ]
    }

    #[test]
    fn swaps_credential_url_parameters() {
        let k = keys();
        assert_eq!(
            substitute_query("/?api-key=smk:HELIOS_API_KEY", &k).unwrap(),
            "/?api-key=hk-REAL-123"
        );
        assert_eq!(
            substitute_query("/v0/x?cluster=main&api-key=smk%3AHELIOS_API_KEY#top", &k).unwrap(),
            "/v0/x?cluster=main&api-key=hk-REAL-123#top"
        );
        // Special characters are percent-encoded.
        assert_eq!(
            substitute_query("/?token=smk:PASS", &k).unwrap(),
            "/?token=p%40ss-word%2F9"
        );
        // Not a credential parameter, not the whole value, or no query: untouched.
        assert!(substitute_query("/?q=smk:HELIOS_API_KEY", &k).is_none());
        assert!(substitute_query("/?note_key=smk:HELIOS_API_KEY", &k).is_none());
        assert!(substitute_query("/?api-key=xsmk:HELIOS_API_KEY", &k).is_none());
        assert!(substitute_query("/?api-key=smk:HELIOS_API_KEY_2", &k).is_none());
        assert!(substitute_query("/smk:HELIOS_API_KEY", &k).is_none());
    }

    #[test]
    fn swaps_only_credential_headers() {
        let k = keys();
        assert_eq!(
            substitute("Authorization", "Bearer smk:HELIOS_API_KEY", &k).unwrap(),
            "Bearer hk-REAL-123"
        );
        for h in [
            "x-api-key",
            "Api-Key",
            "X-Goog-Api-Key",
            "DD-API-KEY",
            "xi-api-key",
            "X-Shopify-Access-Token",
            "PRIVATE-TOKEN",
            "Ocp-Apim-Subscription-Key",
        ] {
            assert_eq!(
                substitute(h, "smk:HELIOS_API_KEY", &k).as_deref(),
                Some("hk-REAL-123"),
                "{h}"
            );
        }
        for h in [
            "X-Request-Id",
            "User-Agent",
            "X-My-Saved-Note-Token",
            "Cookie",
            "X-Comment",
            "Password",
        ] {
            assert!(substitute(h, "smk:HELIOS_API_KEY", &k).is_none(), "{h}");
        }
        // A longer name that merely starts with a key's name is left alone.
        assert!(substitute("Authorization", "Bearer smk:HELIOS_API_KEY_2", &k).is_none());
        // Basic auth: the placeholder is inside base64(user:pass).
        let basic = format!("Basic {}", B64.encode("me:smk:PASS"));
        assert_eq!(
            substitute("Authorization", &basic, &k).unwrap(),
            format!("Basic {}", B64.encode("me:p@ss-word/9"))
        );
    }

    #[test]
    fn never_puts_a_line_break_into_a_header() {
        let k = vec![key("MULTI", "line one\r\nX-Evil: 1")];
        assert!(substitute("Authorization", "Bearer smk:MULTI", &k).is_none());
        // Inside base64 it can't break anything.
        let basic = format!("Basic {}", B64.encode("u:smk:MULTI"));
        assert!(substitute("Authorization", &basic, &k).is_some());
    }

    fn head(raw: &str) -> io::Result<Head> {
        parse_head(raw.as_bytes())
    }

    #[test]
    fn parses_clean_heads() {
        let h = head(
            "POST /v1/x?a=b HTTP/1.1\r\nHost: api.x.com\r\nContent-Length: 5\r\nX-A:\tsp aced \t",
        )
        .unwrap();
        assert_eq!(h.method, "POST");
        assert_eq!(h.get("x-a"), Some("sp aced"));
        assert_eq!(request_framing(&h).unwrap(), Some(5));
        let h = head("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: Chunked").unwrap();
        assert_eq!(request_framing(&h).unwrap(), None);
        let h = head("GET / HTTP/1.1\r\nHost: a").unwrap();
        assert_eq!(request_framing(&h).unwrap(), Some(0));
    }

    /// Request smuggling (CWE-444): every head a site could read differently.
    #[test]
    fn refuses_ambiguous_requests() {
        for raw in [
            // A bare LF hides a second header from a CRLF-only reader.
            "POST / HTTP/1.1\r\nHost: a\r\nX-A: b\nContent-Length: 40",
            "POST / HTTP/1.1\r\nHost: a\r\nX-A: b\rContent-Length: 40",
            // Folded line (obs-fold).
            "POST / HTTP/1.1\r\nHost: a\r\nX-A: b\r\n c",
            // Space before the colon.
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length : 5",
            // Control characters.
            "POST / HTTP/1.1\r\nHost: a\r\nX-A: b\u{0}c",
            "POST / HTTP/1.1\r\nHost: a\r\nX-A: b\u{7f}c",
            // Odd request lines.
            "POST  / HTTP/1.1\r\nHost: a",
            "POST / HTTP/1.1 \r\nHost: a",
            "POST / HTTP/2\r\nHost: a",
            "POST /a b HTTP/1.1\r\nHost: a",
            "P@ST / HTTP/1.1\r\nHost: a",
        ] {
            assert!(head(raw).is_err(), "{raw:?}");
        }
        for raw in [
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 40\r\nContent-Length: 0",
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nContent-Length: 4",
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked",
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, identity",
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: identity",
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +5",
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5,5",
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0x5",
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: ",
            "POST / HTTP/1.0\r\nHost: a\r\nTransfer-Encoding: chunked",
        ] {
            let h = head(raw).unwrap();
            assert!(request_framing(&h).is_err(), "{raw:?}");
        }
    }

    #[test]
    fn chunk_sizes_are_strict() {
        assert_eq!(chunk_size(b"1a\r\n").unwrap(), 26);
        assert_eq!(chunk_size(b"0;ext=1\r\n").unwrap(), 0);
        for bad in [
            &b" 5\r\n"[..],
            b"5 \r\n",
            b"0x5\r\n",
            b"\r\n",
            b"-1\r\n",
            b"5\x00\r\n",
            b"ffffffffffffffff\r\n",
        ] {
            assert!(chunk_size(bad).is_err(), "{bad:?}");
        }
    }

    fn pats(values: &[&str]) -> Arc<Patterns> {
        let keys: Vec<Key> = values
            .iter()
            .enumerate()
            .map(|(i, v)| key(&format!("K{i}"), v))
            .collect();
        Arc::new(Patterns::new(&keys))
    }

    #[test]
    fn masks_encoded_echoes() {
        let p = pats(&["hk-REAL/123+x"]);
        let echoes = [
            "hk-REAL/123+x".to_string(),
            "hk-REAL\\/123+x".to_string(),
            "hk-REAL%2F123%2Bx".to_string(),
            "hk-REAL%2f123%2bx".to_string(),
            // httpbin-style echo of `Authorization: Basic base64(user:key)`,
            // with users of each length mod 3.
            B64.encode("me:hk-REAL/123+x"),
            B64.encode("m:hk-REAL/123+x"),
            B64.encode("mee:hk-REAL/123+x"),
            URL_SAFE_NO_PAD.encode("me:hk-REAL/123+x"),
        ];
        for e in echoes {
            let mut data = format!("{{\"echo\":\"{e}\"}}").into_bytes();
            p.mask(&mut data);
            let text = String::from_utf8(data).unwrap();
            assert!(!text.contains(&e), "{e} survived in {text}");
            assert!(text.contains("****"), "{text}");
        }
        // Ordinary text is untouched.
        let mut data = b"nothing to see".to_vec();
        p.mask(&mut data);
        assert_eq!(data, b"nothing to see");
    }

    fn run(m: &mut Masker, parts: &[(&[u8], bool)], end: bool) -> (Vec<u8>, Vec<String>) {
        let mut probes = Vec::new();
        let mut out = Vec::new();
        for (bytes, payload) in parts {
            m.push(bytes, *payload);
            out.extend_from_slice(&m.release(false, &mut |n| probes.push(n.to_string())));
        }
        if end {
            out.extend_from_slice(&m.release(true, &mut |n| probes.push(n.to_string())));
        }
        (out, probes)
    }

    #[test]
    fn masks_keys_split_by_chunks_and_reads() {
        let p = pats(&["hk-REAL-123"]);
        // A chunked body that splits the key across two chunks and two reads.
        let mut m = Masker::new(p.clone());
        let (out, probes) = run(
            &mut m,
            &[
                (b"{\"k\":\"hk-RE", true),
                (b"\r\n6\r\n", false),
                (b"AL-123\"}", true),
            ],
            true,
        );
        assert_eq!(out, b"{\"k\":\"*****\r\n6\r\n******\"}");
        assert!(probes.is_empty());
        // Bytes come out in their original order, the tail only once known.
        let mut m = Masker::new(p);
        let (out, _) = run(&mut m, &[(b"abc hk-R", true)], false);
        assert_eq!(out, b"abc ");
    }

    /// A key's site that stalls on what an agent made it echo would show,
    /// by the pause, whether that text starts the key. After a few such
    /// stalls the key is paused.
    #[test]
    fn reports_probes() {
        let p = pats(&["hk-REAL-123"]);
        let mut m = Masker::new(p.clone());
        let (out, probes) = run(&mut m, &[(b"guess: hk-RE", true), (b"X\"}", true)], true);
        assert_eq!(out, b"guess: hk-REX\"}");
        assert_eq!(probes, ["K0"]);
        // Also when the message ends on it.
        let mut m = Masker::new(p.clone());
        let (_, probes) = run(&mut m, &[(b"guess: hk-RE", true)], true);
        assert_eq!(probes, ["K0"]);
        // A tail too short to say anything, or a key that really follows, is not a probe.
        let mut m = Masker::new(p.clone());
        let (_, probes) = run(&mut m, &[(b"a hk", true), (b"x", true)], true);
        assert!(probes.is_empty());
        let mut m = Masker::new(p);
        let (_, probes) = run(&mut m, &[(b"a hk-RE", true), (b"AL-123", true)], true);
        assert!(probes.is_empty());
    }

    /// Every fine-grained GitHub token starts with `github_pat_`, and GitHub's
    /// replies are full of "github": pausing on that public prefix is not a
    /// probe.
    #[test]
    fn public_prefixes_are_not_probes() {
        let key = "github_pat_11SECRETvalue_xyz";
        let p = pats(&[key]);
        // A reply split right after "github", many times over: no probe.
        let mut m = Masker::new(p.clone());
        let mut parts: Vec<(&[u8], bool)> = Vec::new();
        for _ in 0..5 {
            parts.push((b"{\"url\":\"https://api.github", true));
            parts.push((b".com/repos\"}", true));
            parts.push((b"{\"by\":\"github_pat_", true));
            parts.push((b"tokens\"}", true));
        }
        let (out, probes) = run(&mut m, &parts, true);
        assert!(probes.is_empty(), "{probes:?}");
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("github_pat_tokens")
        );
        // The whole key, split across reads, is still masked.
        let mut m = Masker::new(p.clone());
        let (out, _) = run(
            &mut m,
            &[(b"k=github_pat_11SEC", true), (b"RETvalue_xyz;", true)],
            true,
        );
        assert_eq!(out, format!("k={};", "*".repeat(key.len())).into_bytes());
        assert_eq!(public_prefix(b"github_pat_11SECRET"), 11);
        assert_eq!(public_prefix(b"sk-ant-api03-abc"), 13);
        assert_eq!(public_prefix(b"hk-REAL-123"), 0);
        assert_eq!(public_prefix(b"github_pat_"), 0);
        // In base64, the groups made only of prefix bytes are public too.
        let b64 = B64.encode(key);
        let (len, _, at) = p.partial_tail(&b64.as_bytes()[..20]);
        assert_eq!(len, 20);
        assert!(at >= 12 + PROBE_MIN, "{at}");
    }

    /// For each kind of key: a reply that stalls on the key's first `len`
    /// characters and then goes another way is a probe exactly when `len`
    /// reaches the key's `probe_at`, and never before.
    #[test]
    fn stalls_count_only_past_the_chance_floor() {
        let cases = [
            // (key, expected probe_at)
            ("9f86d081884c7d659a2feaa0c55ad015", 8), // hex: 8 x 4 bits
            ("c0ffee12-3456-4789-abcd-ef0123456789", 8), // UUID (Helius)
            ("github_pat_11SECRETvalue_xyz", 11 + 7), // prefix + 7 x log2(36)
            ("Zx81kQp2LmN7rTy4", 6),                 // base62: 6 x 5.95 bits
            ("Zx81kQp2", 4),                         // short: half the key
        ];
        for (key, want) in cases {
            assert_eq!(
                probe_at(key.as_bytes(), public_prefix(key.as_bytes())),
                want,
                "{key}"
            );
            for len in 1..key.len() {
                let mut m = Masker::new(pats(&[key]));
                let head = format!("x {}", &key[..len]);
                let (_, probes) = run(&mut m, &[(head.as_bytes(), true), (b"\x01", true)], true);
                assert_eq!(
                    probes.len(),
                    usize::from(len >= want),
                    "{key} stalled at {len}"
                );
            }
        }
    }

    /// Stream `reads` random reads (1 to 64 bytes) drawn from `alphabet`
    /// through a masker for `key`; count the probes reported. Random text
    /// from the key's own alphabet is the worst case for chance matches.
    fn chance_probes(key: &str, alphabet: &[u8], reads: usize, seed: u64) -> usize {
        let mut s = seed;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let mut m = Masker::new(pats(&[key]));
        let mut probes = 0;
        let mut buf = Vec::new();
        for _ in 0..reads {
            buf.clear();
            for _ in 0..1 + next() % 64 {
                buf.push(alphabet[(next() % alphabet.len() as u64) as usize]);
            }
            m.push(&buf, true);
            m.release(false, &mut |_| probes += 1);
        }
        probes
    }

    const HEX: &[u8] = b"0123456789abcdef";
    const B62: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const CHANCE_CASES: &[(&str, &[u8])] = &[
        ("9f86d081884c7d659a2feaa0c55ad015", HEX),
        ("c0ffee12-3456-4789-abcd-ef0123456789", b"0123456789abcdef-"),
        ("github_pat_11ABCDEFG0abcdefghijKLMNOP", B62),
        ("Zx81kQp2LmN7rTy4", B62),
    ];

    /// Ordinary traffic never pauses a key by chance. With the old rule
    /// (4 characters) the hex keys got about 10 false probes per million
    /// reads of hex text: `cargo test --release measure_chance_probes --
    /// --ignored --nocapture` prints the numbers for a million.
    #[test]
    fn random_traffic_is_not_a_probe() {
        for (key, alpha) in CHANCE_CASES {
            assert_eq!(
                chance_probes(key, alpha, 100_000, 0x9e37_79b9_7f4a_7c15),
                0,
                "{key}"
            );
        }
    }

    #[test]
    #[ignore]
    fn measure_chance_probes() {
        for (key, alpha) in CHANCE_CASES {
            let n = chance_probes(key, alpha, 1_000_000, 0x9e37_79b9_7f4a_7c15);
            println!("{key}: {n} false probes in 1,000,000 reads");
        }
    }

    fn reply(raw: &str, head_request: bool) -> Result<Body, Refuse> {
        let (code, headers) = parse_reply_head(raw.as_bytes()).ok_or(Refuse::Malformed)?;
        reply_framing(code, &headers, head_request)
    }

    #[test]
    fn reads_reply_framing() {
        assert!(matches!(
            reply("HTTP/1.1 200 OK\r\nContent-Length: 12", false),
            Ok(Body::Length(12))
        ));
        assert!(matches!(
            reply("HTTP/1.1 200 OK\r\nContent-Length: 12", true),
            Ok(Body::Head)
        ));
        assert!(matches!(
            reply("HTTP/1.1 204 No Content", false),
            Ok(Body::Head)
        ));
        assert!(matches!(
            reply("HTTP/1.1 100 Continue", false),
            Ok(Body::Head)
        ));
        assert!(matches!(
            reply("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked", false),
            Ok(Body::ChunkSize)
        ));
        assert!(matches!(
            reply("HTTP/1.1 200 OK", false),
            Ok(Body::UntilClose)
        ));
        assert!(matches!(
            reply(
                "HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Length: 1",
                false
            ),
            Ok(Body::Length(1))
        ));
        assert!(matches!(
            reply(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket",
                false
            ),
            Ok(Body::WsHeader)
        ));
        // Compressed replies can't be checked for keys: refused.
        for raw in [
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 10",
            "HTTP/1.1 200 OK\r\nContent-Encoding: br",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked",
        ] {
            assert!(
                matches!(reply(raw, false), Err(Refuse::Compressed)),
                "{raw}"
            );
        }
        for raw in [
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nTransfer-Encoding: chunked",
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 5",
            "HTTP/1.1 200 OK\r\nContent-Length: -1",
        ] {
            assert!(matches!(reply(raw, false), Err(Refuse::Malformed)), "{raw}");
        }
    }

    #[test]
    fn websocket_frames() {
        assert!(ws_header(&[0x81]).is_none());
        assert!(matches!(ws_header(&[0x81, 5]), Some(Ok((2, 5)))));
        assert!(ws_header(&[0x81, 126, 1]).is_none());
        assert!(matches!(ws_header(&[0x81, 126, 1, 0]), Some(Ok((4, 256)))));
        assert!(matches!(ws_header(&[0x81, 0x85]), Some(Err(_))));
    }

    #[test]
    fn host_port() {
        assert_eq!(
            split_host_port("api.x.com:443", 443),
            ("api.x.com".into(), 443)
        );
        assert_eq!(split_host_port("api.x.com", 443), ("api.x.com".into(), 443));
        assert_eq!(split_host_port("[::1]:8080", 443), ("::1".into(), 8080));
    }
}
