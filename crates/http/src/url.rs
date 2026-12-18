// SPDX-License-Identifier: MIT OR Apache-2.0

//! The URLs this client fetches: `http[s]://host[:port][/path]`. No userinfo, no IPv6 literals.

use alloc::format;
use alloc::string::String;

/// A parsed `http://` or `https://` URL.
#[derive(Debug, PartialEq, Eq)]
pub struct Url<'a> {
    pub tls: bool,
    pub host: &'a str,
    pub port: u16,
    /// The request target, `/` when the URL has none.
    pub path: &'a str,
}

impl<'a> Url<'a> {
    /// Parse `url`; `None` for any other scheme or a malformed authority.
    #[must_use]
    pub fn parse(url: &'a str) -> Option<Url<'a>> {
        let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
            (true, r)
        } else {
            (false, url.strip_prefix("http://")?)
        };
        let slash = rest.find('/').unwrap_or(rest.len());
        let authority = &rest[..slash];
        let path = if slash < rest.len() {
            &rest[slash..]
        } else {
            "/"
        };
        let default_port = if tls { 443 } else { 80 };
        let (host, port) = match authority.split_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().ok()?),
            None => (authority, default_port),
        };
        if host.is_empty() || host.contains('@') || !path.chars().all(|c| c.is_ascii_graphic()) {
            return None;
        }
        Some(Url {
            tls,
            host,
            port,
            path,
        })
    }

    /// The `Host` header value: the host, with the port when it is not the scheme's default.
    #[must_use]
    pub fn authority(&self) -> String {
        let default_port = if self.tls { 443 } else { 80 };
        if self.port == default_port {
            String::from(self.host)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}
