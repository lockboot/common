// SPDX-License-Identifier: MIT OR Apache-2.0

//! A minimal HTTP/1.1 client with TLS 1.3, shared by stage0 (UEFI) and stage1 (Linux).
//!
//! `no_std` + `alloc`. The caller supplies what differs between the two: a [`Connector`] that
//! opens a byte stream to `host:port` (stage0: EFI_DNS4 + EFI_TCP4; stage1: `std::net`), and a
//! clock for certificate validity ([`TimeProvider`]: UEFI `GetTime` / the system clock). On a
//! target with no OS randomness (UEFI) the caller also registers a getrandom backend.
//! Feature `std` adds [`net`]: a `std::net` connector and the system clock, for callers with an OS.
//!
//! Policy, the same in both stages:
//! - HTTP/1.1 with `Connection: close`: the body is everything until the peer closes.
//! - `https://` is TLS 1.3 only (rustls's unbuffered client, RustCrypto provider, webpki-roots CA
//!   set, server name and validity checked). TLS 1.2 is not compiled in.
//! - [`Client::get`] follows up to [`MAX_REDIRECTS`] redirects to `http(s)://` URLs and requires a
//!   2xx status. [`Client::get_into`] does the same but streams the body into a [`Sink`] as it
//!   arrives, so a large download never has to fit in memory.
//!
//! Transport security is not what admits a payload: the stages admit every fetched binary by its
//! pinned sha256 or ed25519 signature, whichever host served it. TLS lets them fetch from
//! HTTPS-only hosts (GitHub release assets) and keeps fetches confidential in transit.

#![no_std]

extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

#[cfg(feature = "std")]
pub mod net;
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

/// Largest response head (status line + headers) accepted before the body starts.
pub const MAX_HEAD: usize = 64 * 1024;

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

/// Where a response body goes, chunk by chunk, as it arrives.
pub trait Sink {
    /// Consume the next chunk of the body.
    fn write(&mut self, data: &[u8]) -> Result<(), Error>;
}

impl Sink for Vec<u8> {
    fn write(&mut self, data: &[u8]) -> Result<(), Error> {
        self.extend_from_slice(data);
        Ok(())
    }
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
    /// The [`Sink`] refused a chunk of the body.
    Sink(String),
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
            Error::Sink(m) => write!(f, "body sink: {m}"),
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

/// A response's status line and headers.
#[derive(Debug)]
pub struct Head {
    pub status: u16,
    head: String,
}

impl Head {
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

    /// Parse a raw HTTP/1.x head (without the terminating blank line).
    fn parse(raw: &[u8]) -> Result<Head, Error> {
        let head = core::str::from_utf8(raw)
            .map_err(|_| Error::Response("head is not UTF-8"))?
            .to_string();
        let status = head
            .split("\r\n")
            .next()
            .filter(|l| l.starts_with("HTTP/1."))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or(Error::Response("bad status line"))?;
        Ok(Head { status, head })
    }
}

/// A complete response: status, headers, and the body (everything up to the peer's close).
#[derive(Debug)]
pub struct Response {
    pub status: u16,
    head: Head,
    pub body: Vec<u8>,
}

impl Response {
    /// `true` for a 2xx status.
    #[must_use]
    pub fn is_success(&self) -> bool {
        self.head.is_success()
    }

    /// The value of the first `name` header (case-insensitive).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.head.header(name)
    }
}

/// Splits the incoming bytes into the head (buffered, at most [`MAX_HEAD`]) and the body, which
/// goes to `sink` only if `keep(status)`; otherwise it is dropped as it arrives.
struct Splitter<'a> {
    buf: Vec<u8>,
    head: Option<(Head, bool)>,
    sink: &'a mut dyn Sink,
    keep: fn(u16) -> bool,
}

impl Splitter<'_> {
    fn push(&mut self, data: &[u8]) -> Result<(), Error> {
        if let Some((_, keep)) = &self.head {
            return if *keep { self.sink.write(data) } else { Ok(()) };
        }
        // The terminator may straddle chunks: search from 3 bytes before the new data.
        let from = self.buf.len().saturating_sub(3);
        self.buf.extend_from_slice(data);
        let Some(pos) = self.buf[from..].windows(4).position(|w| w == b"\r\n\r\n") else {
            return if self.buf.len() > MAX_HEAD {
                Err(Error::Response("head too large"))
            } else {
                Ok(())
            };
        };
        let sep = from + pos;
        let head = Head::parse(&self.buf[..sep])?;
        let keep = (self.keep)(head.status);
        let body = self.buf.split_off(sep + 4);
        self.buf = Vec::new();
        self.head = Some((head, keep));
        if keep && !body.is_empty() {
            self.sink.write(&body)?;
        }
        Ok(())
    }

    fn finish(self) -> Result<Head, Error> {
        self.head
            .map(|(h, _)| h)
            .ok_or(Error::Response("no header terminator"))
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
        let mut body = Vec::new();
        let head = self.exchange(conn, method, url, headers, &mut body, |_| true)?;
        Ok(Response {
            status: head.status,
            head,
            body,
        })
    }

    /// GET `url`, following up to [`MAX_REDIRECTS`] redirects to `http(s)://` URLs, and return
    /// the body of a 2xx response. Any host may serve the bytes: callers admit them by pin or
    /// signature.
    pub fn get<C: Connector>(&self, conn: &mut C, url: &str) -> Result<Vec<u8>, Error> {
        let mut body = Vec::new();
        self.get_into(conn, url, &mut body)?;
        Ok(body)
    }

    /// [`Client::get`], streaming the 2xx body into `sink` as it arrives instead of returning it.
    /// Only the final 2xx response's body reaches `sink`: redirect and error bodies are dropped.
    /// On an error, part of the body may already have been written.
    pub fn get_into<C: Connector>(
        &self,
        conn: &mut C,
        url: &str,
        sink: &mut dyn Sink,
    ) -> Result<(), Error> {
        let mut url = url.to_string();
        for _ in 0..=MAX_REDIRECTS {
            let head = self.exchange(conn, Method::Get, &url, &[], sink, |s| {
                (200..300).contains(&s)
            })?;
            if head.is_success() {
                return Ok(());
            }
            if !matches!(head.status, 301 | 302 | 303 | 307 | 308) {
                return Err(Error::Status(head.status));
            }
            let loc = head
                .header("location")
                .ok_or(Error::Response("redirect without a Location"))?;
            if Url::parse(loc).is_none() {
                return Err(Error::Url(loc.to_string()));
            }
            url = loc.to_string();
        }
        Err(Error::Redirects)
    }

    /// One request; the body goes to `sink` if `keep(status)`, else it is dropped as it arrives.
    fn exchange<C: Connector>(
        &self,
        conn: &mut C,
        method: Method,
        url: &str,
        headers: &[(&str, &str)],
        sink: &mut dyn Sink,
        keep: fn(u16) -> bool,
    ) -> Result<Head, Error> {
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

        let mut split = Splitter {
            buf: Vec::new(),
            head: None,
            sink,
            keep,
        };
        let mut stream = conn.connect(u.host, u.port)?;
        if u.tls {
            tls::exchange(&self.tls, &mut stream, u.host, req.as_bytes(), &mut |d| {
                split.push(d)
            })?;
        } else {
            stream.send(req.as_bytes())?;
            while let Some(chunk) = stream.recv()? {
                split.push(&chunk)?;
            }
        }
        split.finish()
    }
}

#[cfg(test)]
mod tests;
