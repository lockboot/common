// SPDX-License-Identifier: MIT OR Apache-2.0

//! A minimal HTTP/1.1 client with TLS 1.3, shared by stage0 (UEFI) and stage1 (Linux).
//!
//! `no_std` + `alloc`. The caller supplies what differs between the two: a [`Connector`] that
//! opens a byte stream to `host:port` (stage0: EFI_DNS4 + EFI_TCP4; stage1: `std::net`), and a
//! clock for certificate validity ([`TimeProvider`]: UEFI `GetTime` / the system clock). On a
//! target with no OS randomness (UEFI) the caller also registers a getrandom backend.
//!
//! Policy, the same in both stages:
//! - HTTP/1.1 with `Connection: close`: the body is everything until the peer closes.
//! - `https://` is TLS 1.3 only (rustls's unbuffered client, RustCrypto provider, webpki-roots CA
//!   set, server name and validity checked). TLS 1.2 is not compiled in.
//! - [`Client::get`] follows up to [`MAX_REDIRECTS`] redirects to `http(s)://` URLs and requires a
//!   2xx status.
//!
//! Transport security is not what admits a payload: the stages admit every fetched binary by its
//! pinned sha256 or ed25519 signature, whichever host served it. TLS lets them fetch from
//! HTTPS-only hosts (GitHub release assets) and keeps fetches confidential in transit.

#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod tls;
mod url;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

pub use rustls::pki_types::UnixTime;
pub use rustls::time_provider::TimeProvider;

pub use url::Url;

/// Redirects [`Client::get`] follows before giving up (a GitHub release asset takes one).
pub const MAX_REDIRECTS: usize = 5;

/// A byte stream to one peer (a TCP connection).
pub trait Stream {
    /// Send all of `data`.
    fn send(&mut self, data: &[u8]) -> Result<(), Error>;
    /// The next bytes received, or `None` at end of stream (the peer closed).
    fn recv(&mut self) -> Result<Option<Vec<u8>>, Error>;
}

/// Opens [`Stream`]s: resolves `host` (a name or an IPv4 literal) and connects to `port`.
pub trait Connector {
    type Stream: Stream;
    fn connect(&mut self, host: &str, port: u16) -> Result<Self::Stream, Error>;
}

/// Why a request failed.
#[derive(Debug)]
pub enum Error {
    /// Not an `http://` or `https://` URL this client can fetch.
    Url(String),
    /// The connector or stream failed (resolve, connect, send, receive).
    Transport(String),
    /// TLS failed: handshake, certificate verification, or a record error.
    Tls(String),
    /// The response could not be parsed.
    Response(&'static str),
    /// [`Client::get`] got a non-2xx, non-redirect status.
    Status(u16),
    /// [`Client::get`] was redirected more than [`MAX_REDIRECTS`] times.
    Redirects,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Url(u) => write!(f, "unsupported URL (need http[s]://host[:port]/path): {u}"),
            Error::Transport(m) => write!(f, "transport: {m}"),
            Error::Tls(m) => write!(f, "TLS: {m}"),
            Error::Response(m) => write!(f, "bad response: {m}"),
            Error::Status(s) => write!(f, "non-2xx status {s}"),
            Error::Redirects => write!(f, "more than {MAX_REDIRECTS} redirects"),
        }
    }
}

/// Request method. GET for everything but the IMDSv2 token, which is a PUT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Get,
    Put,
}

impl Method {
    fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Put => "PUT",
        }
    }
}

/// A complete response: status, headers, and the body (everything up to the peer's close).
#[derive(Debug)]
pub struct Response {
    pub status: u16,
    head: String,
    pub body: Vec<u8>,
}

impl Response {
    /// `true` for a 2xx status.
    #[must_use]
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// The value of the first `name` header (case-insensitive).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.head.split("\r\n").skip(1).find_map(|line| {
            let (n, v) = line.split_once(':')?;
            n.trim().eq_ignore_ascii_case(name).then(|| v.trim())
        })
    }

    /// Split a raw HTTP/1.x response into status, head and body.
    fn parse(mut raw: Vec<u8>) -> Result<Response, Error> {
        let sep = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or(Error::Response("no header terminator"))?;
        // Reuse `raw`'s allocation for the body (drop the head in place): payloads are large.
        let body = raw.split_off(sep + 4);
        raw.truncate(sep);
        let head = String::from_utf8(raw).map_err(|_| Error::Response("head is not UTF-8"))?;
        let status = head
            .split("\r\n")
            .next()
            .filter(|l| l.starts_with("HTTP/1."))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or(Error::Response("bad status line"))?;
        Ok(Response { status, head, body })
    }
}

/// The client: TLS configuration (built once) and the `User-Agent` it sends.
pub struct Client {
    tls: Arc<rustls::ClientConfig>,
    user_agent: String,
}

impl Client {
    /// A client identifying as `user_agent`, checking certificate validity against `clock`.
    pub fn new(user_agent: &str, clock: Arc<dyn TimeProvider>) -> Result<Client, Error> {
        Ok(Client {
            tls: tls::config(clock)?,
            user_agent: user_agent.to_string(),
        })
    }

    /// One request (no redirects), returning whatever status the server sent. `headers` are
    /// added verbatim; a `Host` among them replaces the one derived from the URL.
    pub fn request<C: Connector>(
        &self,
        conn: &mut C,
        method: Method,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<Response, Error> {
        let u = Url::parse(url).ok_or_else(|| Error::Url(url.to_string()))?;
        let mut req = format!("{} {} HTTP/1.1\r\n", method.as_str(), u.path);
        if !headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("host")) {
            req.push_str("Host: ");
            req.push_str(&u.authority());
            req.push_str("\r\n");
        }
        for (name, value) in headers {
            req.push_str(name);
            req.push_str(": ");
            req.push_str(value);
            req.push_str("\r\n");
        }
        req.push_str("Connection: close\r\nUser-Agent: ");
        req.push_str(&self.user_agent);
        req.push_str("\r\n\r\n");

        let mut stream = conn.connect(u.host, u.port)?;
        let raw = if u.tls {
            tls::exchange(&self.tls, &mut stream, u.host, req.as_bytes())?
        } else {
            stream.send(req.as_bytes())?;
            let mut out = Vec::new();
            while let Some(chunk) = stream.recv()? {
                out.extend_from_slice(&chunk);
            }
            out
        };
        Response::parse(raw)
    }

    /// GET `url`, following up to [`MAX_REDIRECTS`] redirects to `http(s)://` URLs, and return
    /// the body of a 2xx response. Any host may serve the bytes: callers admit them by pin or
    /// signature.
    pub fn get<C: Connector>(&self, conn: &mut C, url: &str) -> Result<Vec<u8>, Error> {
        let mut url = url.to_string();
        for _ in 0..=MAX_REDIRECTS {
            let resp = self.request(conn, Method::Get, &url, &[])?;
            if resp.is_success() {
                return Ok(resp.body);
            }
            if !matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
                return Err(Error::Status(resp.status));
            }
            let loc = resp
                .header("location")
                .ok_or(Error::Response("redirect without a Location"))?;
            if Url::parse(loc).is_none() {
                return Err(Error::Url(loc.to_string()));
            }
            url = loc.to_string();
        }
        Err(Error::Redirects)
    }
}

#[cfg(test)]
mod tests;
