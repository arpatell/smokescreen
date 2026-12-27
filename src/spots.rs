//! Where in a request a key may go, beyond the standard places every key may
//! use (`Authorization`, `X-Api-Key`, `?api_key=`...). Each such spot is exact
//! and was approved by the user, with the key or in the window:
//!   `header api_key`      a header, by name
//!   `param appid`         a URL parameter, by name
//!   `path /v2/{key}`      right after exactly this start of the URL's path
//! followed by ` on SITE` when it is for only one of the key's sites.
//! Nothing is guessed: a key put anywhere else stays a placeholder.

use crate::proxy::{credential_header, credential_param};
use crate::vault::{self, Result};

/// Stands for the key in a URL: `https://api.example.com/v2/{key}`.
pub const KEY: &str = "{key}";
const MAX: usize = 160;

/// Headers about the connection or the request itself. A key never goes there.
pub fn framing(header: &str) -> bool {
    let n = header.to_ascii_lowercase();
    ["content-", "proxy-", "accept", "if-", "access-control-"]
        .iter()
        .any(|p| n.starts_with(p))
        || [
            "host",
            "origin",
            "referer",
            "user-agent",
            "connection",
            "keep-alive",
            "transfer-encoding",
            "te",
            "trailer",
            "upgrade",
            "expect",
            "range",
            "via",
            "forwarded",
            "sec-websocket-key",
            "sec-websocket-version",
            "sec-websocket-extensions",
        ]
        .contains(&n.as_str())
}

/// Characters a spot may be made of: visible, and none that separate spots,
/// sites or the parts of a URL.
fn plain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && !b"?#,&={}\\\"".contains(&b))
}

pub fn header(name: &str) -> Result<Option<String>> {
    let n = name.trim().to_ascii_lowercase();
    let ok = plain(&n)
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
    if !ok {
        return Err(
            "that is not a header's name. Give only the name, like: --header api_key".into(),
        );
    }
    if framing(&n) {
        return Err(format!("a key can't go in the `{n}` header"));
    }
    Ok((!credential_header(&n)).then(|| format!("header {n}")))
}

pub fn param(name: &str) -> Result<Option<String>> {
    if !plain(name) {
        return Err("that is not a URL parameter's name".into());
    }
    Ok((!credential_param(name)).then(|| format!("param {name}")))
}

/// `path`: the URL's path with the key written as {key}. What follows the key
/// is left out: only what comes before it decides.
pub fn path(path: &str) -> Result<Option<String>> {
    let bad = || {
        "write the start of the URL's path exactly, with the key as {key}, like https://api.example.com/v2/{key}"
            .to_string()
    };
    let (before, after) = path.split_once(KEY).ok_or_else(bad)?;
    if !before.starts_with('/') || !plain(before) || !(after.is_empty() || after.starts_with('/')) {
        return Err(bad());
    }
    Ok(Some(format!("path {before}{KEY}")))
}

/// A spot as it is written down, checked. None for a standard place, which
/// needs no approval.
fn parse(text: &str) -> Result<Option<String>> {
    let words: Vec<&str> = text.split_whitespace().collect();
    let (kind, what, site) = match words.as_slice() {
        [k, w] => (*k, *w, None),
        [k, w, "on", s] => (*k, *w, Some(vault::normalize_host(s)?)),
        _ => return Err("write a place as: header NAME, param NAME or path /v2/{key}".into()),
    };
    let spot = match kind.to_ascii_lowercase().as_str() {
        "header" => header(what)?,
        "param" => param(what)?,
        "path" => path(what)?,
        _ => return Err("write a place as: header NAME, param NAME or path /v2/{key}".into()),
    };
    Ok(match (spot, site) {
        (Some(s), Some(site)) => Some(format!("{s} on {site}")),
        (s, _) => s,
    })
}

/// A URL with the key's place marked: `https://api.example.com/v2/{key}` or
/// `https://api.example.com/data?appid={key}`. Its site and the spot.
pub fn from_url(url: &str) -> Result<(String, Option<String>)> {
    let bare = url
        .split_once("://")
        .map_or(url, |(_, rest)| rest)
        .split('#')
        .next()
        .unwrap_or("");
    let at = bare.find(['/', '?']).unwrap_or(bare.len());
    let (host, rest) = bare.split_at(at);
    if host.contains(['{', '}']) {
        return Err("the key can't be part of the site's name".into());
    }
    let host = vault::normalize_host(host)?;
    let (p, query) = rest.split_once('?').unwrap_or((rest, ""));
    let spot = if p.contains(KEY) {
        path(p)?
    } else {
        let name = query
            .split('&')
            .filter_map(|q| q.split_once('='))
            .find(|(_, v)| *v == KEY)
            .map(|(n, _)| n)
            .ok_or("write the key as a parameter's whole value: ?name={key}")?;
        param(name)?
    };
    Ok((host.clone(), spot.map(|s| format!("{s} on {host}"))))
}

/// Sites and spots as typed in one list: `api.example.com, header api_key` or
/// `https://api.example.com/v2/{key}`.
pub fn split_sites<S: AsRef<str>>(texts: &[S]) -> Result<(Vec<String>, Vec<String>)> {
    let (mut hosts, mut spots) = (Vec::new(), Vec::new());
    for part in texts.iter().flat_map(|t| t.as_ref().split(',')) {
        let part = part.trim();
        let kind = part.split_whitespace().next().unwrap_or("");
        if ["header", "param", "path"].contains(&kind.to_ascii_lowercase().as_str()) {
            spots.extend(parse(part)?);
            continue;
        }
        for word in part.split_whitespace() {
            if word.contains(KEY) {
                let (host, spot) = from_url(word)?;
                hosts.push(host);
                spots.extend(spot);
            } else {
                hosts.push(word.to_string());
            }
        }
    }
    let hosts = vault::normalize_hosts(&hosts)?;
    let spots = settle(&hosts, &spots)?;
    Ok((hosts, spots))
}

/// Spots as they are kept for a key with these sites: checked, sorted, without
/// those for a site the key no longer has.
pub fn settle(hosts: &[String], spots: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for s in spots {
        let Some(spot) = parse(s)? else { continue };
        let spot = match spot.split_once(" on ") {
            Some((bare, site)) if hosts == [site.to_string()] => bare.to_string(),
            Some((_, site))
                if !hosts
                    .iter()
                    .any(|h| h == site || vault::host_matches(h, site)) =>
            {
                continue;
            }
            _ => spot,
        };
        if !out.contains(&spot) {
            out.push(spot);
        }
    }
    out.sort();
    Ok(out)
}

/// The spots that hold for requests to `host`, without their site.
pub fn for_host(spots: &[String], host: &str) -> Vec<String> {
    spots
        .iter()
        .filter_map(|s| match s.split_once(" on ") {
            Some((bare, site)) => vault::host_matches(site, host).then(|| bare.to_string()),
            None => Some(s.clone()),
        })
        .collect()
}

/// In words: `in the header api_key`.
pub fn describe(spot: &str) -> String {
    let (bare, site) = spot
        .split_once(" on ")
        .map_or((spot, None), |(b, s)| (b, Some(s)));
    let mut out = match bare.split_once(' ') {
        Some(("header", n)) => format!("in the header {n}"),
        Some(("param", n)) => format!("in the URL as ?{n}={KEY}"),
        Some(("path", p)) => format!("in the URL as {p}"),
        _ => bare.to_string(),
    };
    if let Some(site) = site {
        out.push_str(&format!(" on {site}"));
    }
    out
}

/// `, in the header api_key and in the URL as /v2/{key}`, or nothing.
pub fn described<S: AsRef<str>>(spots: &[S]) -> String {
    if spots.is_empty() {
        return String::new();
    }
    let all: Vec<String> = spots.iter().map(|s| describe(s.as_ref())).collect();
    format!(", {}", all.join(" and "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strs(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn reads_sites_and_spots() {
        for (text, hosts, spots) in [
            ("api.a.com", vec!["api.a.com"], vec![]),
            (
                "api.a.com, header Api_Key",
                vec!["api.a.com"],
                vec!["header api_key"],
            ),
            // A standard place needs no approval, so it isn't kept.
            (
                "api.a.com, header X-Api-Key, param token",
                vec!["api.a.com"],
                vec![],
            ),
            (
                "https://eth.g.alchemy.com/v2/{key}",
                vec!["eth.g.alchemy.com"],
                vec!["path /v2/{key}"],
            ),
            (
                "api.telegram.org/bot{key}/getMe",
                vec!["api.telegram.org"],
                vec!["path /bot{key}"],
            ),
            (
                "https://api.w.org/data?q=x&appid={key}",
                vec!["api.w.org"],
                vec!["param appid"],
            ),
            // With several sites, a URL's spot is only for its own.
            (
                "https://a.com/v2/{key}, b.com",
                vec!["a.com", "b.com"],
                vec!["path /v2/{key} on a.com"],
            ),
        ] {
            let got = split_sites(&[text]).unwrap();
            assert_eq!(got, (strs(&hosts), strs(&spots)), "{text}");
            // Written out and read again: the same.
            let again = [got.0.clone(), got.1.clone()].concat().join(", ");
            assert_eq!(split_sites(&[again]).unwrap(), got, "{text}");
        }
        for bad in [
            "a.com, header",
            "a.com, header Host",
            "a.com, header Content-Disposition",
            "a.com, header a:b",
            "a.com, path /v2",
            "https://a.com/{account}/{key}",
            "https://a.com/x{key}y",
            "https://{key}.a.com/",
            "https://a.com/?auth=Bearer {key}",
        ] {
            assert!(split_sites(&[bad]).is_err(), "{bad}");
        }
    }

    #[test]
    fn spots_follow_their_site() {
        let spots = strs(&["header api_key", "path /v2/{key} on a.com"]);
        assert_eq!(for_host(&spots, "a.com").len(), 2);
        assert_eq!(for_host(&spots, "b.com"), ["header api_key"]);
        // The site is gone: so is its spot.
        assert_eq!(
            settle(&strs(&["b.com"]), &spots).unwrap(),
            ["header api_key"]
        );
        assert_eq!(
            settle(&strs(&["*.x.com"]), &strs(&["header k on api.x.com"])).unwrap(),
            ["header k on api.x.com"]
        );
    }
}
