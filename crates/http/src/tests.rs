// SPDX-License-Identifier: MIT OR Apache-2.0

//! Host tests over a scripted connector: URL parsing, request bytes, response parsing, redirects,
//! and that an https:// URL never falls back to plaintext. The TLS handshake itself is exercised
//! by the stages' boot tests against real servers.

use alloc::collections::VecDeque;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::time::Duration;

use super::*;

#[derive(Debug)]
struct FixedClock;
impl TimeProvider for FixedClock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(
            1_800_000_000,
        )))
    }
}

fn client() -> Client {
    Client::new("test", Arc::new(FixedClock)).unwrap()
}

/// Serves one canned response per connection and records each connection's target and request.
#[derive(Default)]
struct Script {
    responses: VecDeque<&'static [u8]>,
    seen: Vec<(String, u16, Vec<u8>)>,
}

#[derive(Clone, Default)]
struct Scripted(Rc<RefCell<Script>>);

struct ScriptStream {
    script: Rc<RefCell<Script>>,
    reply: Option<Vec<u8>>,
}

impl Stream for ScriptStream {
    fn send(&mut self, data: &[u8]) -> Result<(), Error> {
        let mut s = self.script.borrow_mut();
        s.seen.last_mut().unwrap().2.extend_from_slice(data);
        Ok(())
    }
    /// The reply in 3-byte chunks, so the head/body split is exercised across chunk boundaries.
    fn recv(&mut self) -> Result<Option<Vec<u8>>, Error> {
        Ok(self.reply.as_mut().and_then(|r| {
            if r.is_empty() {
                None
            } else {
                Some(r.drain(..r.len().min(3)).collect())
            }
        }))
    }
}

impl Connector for Scripted {
    type Stream = ScriptStream;
    fn connect(&mut self, host: &str, port: u16) -> Result<ScriptStream, Error> {
        let mut s = self.0.borrow_mut();
        let reply = s.responses.pop_front().map(<[u8]>::to_vec);
        s.seen.push((String::from(host), port, Vec::new()));
        Ok(ScriptStream {
            script: self.0.clone(),
            reply,
        })
    }
}

fn run<T>(responses: &[&'static [u8]], f: impl FnOnce(&mut Scripted) -> T) -> (T, Script) {
    let mut conn = Scripted::default();
    conn.0.borrow_mut().responses = responses.iter().copied().collect();
    let out = f(&mut conn);
    let script = conn.0.take();
    (out, script)
}

#[test]
fn url_parsing() {
    let u = Url::parse("https://github.com/a/b?x=1").unwrap();
    assert_eq!(
        (u.tls, u.host, u.port, u.path),
        (true, "github.com", 443, "/a/b?x=1")
    );
    let u = Url::parse("http://10.0.2.1:8000").unwrap();
    assert_eq!(
        (u.tls, u.host, u.port, u.path),
        (false, "10.0.2.1", 8000, "/")
    );
    assert_eq!(u.authority(), "10.0.2.1:8000");
    assert_eq!(Url::parse("http://h/p").unwrap().authority(), "h");
    for bad in [
        "ftp://h/p",
        "https:///p",
        "http://h:99999/",
        "http://u@h/",
        "http://h/a b",
        "h/p",
    ] {
        assert!(Url::parse(bad).is_none(), "{bad}");
    }
}

#[test]
fn request_bytes_and_response() {
    let (resp, script) = run(&[b"HTTP/1.1 200 OK\r\nX-A: b\r\n\r\nbody"], |c| {
        client().request(c, Method::Put, "http://169.254.169.254/t", &[("X-T", "60")])
    });
    let resp = resp.unwrap();
    assert_eq!((resp.status, resp.body.as_slice()), (200, &b"body"[..]));
    assert_eq!(resp.header("x-a"), Some("b"));
    let (host, port, req) = &script.seen[0];
    assert_eq!((host.as_str(), *port), ("169.254.169.254", 80));
    assert_eq!(
        req.as_slice(),
        &b"PUT /t HTTP/1.1\r\nHost: 169.254.169.254\r\nX-T: 60\r\nConnection: close\r\nUser-Agent: test\r\n\r\n"[..]
    );
}

#[test]
fn host_header_override() {
    let (_, script) = run(&[b"HTTP/1.1 200 OK\r\n\r\n"], |c| {
        client().request(c, Method::Get, "http://10.0.0.1/x", &[("Host", "metadata")])
    });
    let req = String::from_utf8(script.seen[0].2.clone()).unwrap();
    assert!(req.contains("Host: metadata\r\n") && !req.contains("Host: 10.0.0.1"));
}

#[test]
fn get_follows_redirects_and_requires_2xx() {
    let (body, script) = run(
        &[
            b"HTTP/1.1 302 Found\r\nLocation: http://cdn:8080/obj\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n\r\npayload",
        ],
        |c| client().get(c, "http://origin/asset"),
    );
    assert_eq!(body.unwrap(), b"payload");
    assert_eq!(
        script
            .seen
            .iter()
            .map(|s| (s.0.as_str(), s.1))
            .collect::<Vec<_>>(),
        vec![("origin", 80), ("cdn", 8080)]
    );

    let (r, _) = run(&[b"HTTP/1.1 404 Not Found\r\n\r\n"], |c| {
        client().get(c, "http://h/x")
    });
    assert!(matches!(r, Err(Error::Status(404))));

    let (r, _) = run(
        &[b"HTTP/1.1 302 Found\r\nLocation: file:///etc/passwd\r\n\r\n"],
        |c| client().get(c, "http://h/x"),
    );
    assert!(matches!(r, Err(Error::Url(_))));

    let loop_resp: &'static [u8] = b"HTTP/1.1 301 Moved\r\nLocation: http://h/x\r\n\r\n";
    let (r, script) = run(&[loop_resp; MAX_REDIRECTS + 2], |c| {
        client().get(c, "http://h/x")
    });
    assert!(matches!(r, Err(Error::Redirects)));
    assert_eq!(script.seen.len(), MAX_REDIRECTS + 1);
}

#[test]
fn bad_responses() {
    let raws: [&'static [u8]; 3] = [b"garbage", b"HTTP/1.1 abc\r\n\r\n", b"SSH-2.0 x\r\n\r\n"];
    for raw in raws {
        let (r, _) = run(&[raw], |c| {
            client().request(c, Method::Get, "http://h/", &[])
        });
        assert!(matches!(r, Err(Error::Response(_))), "{raw:?}");
    }
}

#[test]
fn https_never_falls_back_to_plaintext() {
    // A plaintext HTTP server on an https:// URL: the first bytes on the wire are a TLS
    // ClientHello (not the request), and the plaintext reply is rejected as a TLS error.
    let (r, script) = run(&[b"HTTP/1.1 200 OK\r\n\r\nbody"], |c| {
        client().request(c, Method::Get, "https://h/secret", &[])
    });
    assert!(matches!(r, Err(Error::Tls(_))), "{r:?}");
    let sent = &script.seen[0].2;
    assert_eq!(sent[0], 0x16, "TLS handshake record");
    assert!(!sent.windows(7).any(|w| w == b"/secret"));
    assert_eq!(script.seen[0].1, 443);
}

/// A sink that records what it got, optionally failing once it has seen `fail_after` bytes.
struct Collect {
    got: Vec<u8>,
    fail_after: Option<usize>,
}

impl Sink for Collect {
    fn write(&mut self, data: &[u8]) -> Result<(), Error> {
        self.got.extend_from_slice(data);
        match self.fail_after {
            Some(n) if self.got.len() >= n => Err(Error::Sink(String::from("full"))),
            _ => Ok(()),
        }
    }
}

#[test]
fn get_into_streams_only_the_final_2xx_body() {
    let mut sink = Collect {
        got: Vec::new(),
        fail_after: None,
    };
    let (r, _) = run(
        &[
            b"HTTP/1.1 302 Found\r\nLocation: http://cdn/obj\r\n\r\nredirect body",
            b"HTTP/1.1 200 OK\r\nContent-Type: x\r\n\r\nthe payload bytes",
        ],
        |c| client().get_into(c, "http://origin/asset", &mut sink),
    );
    r.unwrap();
    assert_eq!(sink.got, b"the payload bytes");

    let mut sink = Collect {
        got: Vec::new(),
        fail_after: None,
    };
    let (r, _) = run(&[b"HTTP/1.1 404 Not Found\r\n\r\nnot found page"], |c| {
        client().get_into(c, "http://h/x", &mut sink)
    });
    assert!(matches!(r, Err(Error::Status(404))));
    assert!(sink.got.is_empty(), "an error body never reaches the sink");
}

#[test]
fn get_into_propagates_sink_errors() {
    let mut sink = Collect {
        got: Vec::new(),
        fail_after: Some(4),
    };
    let (r, _) = run(&[b"HTTP/1.1 200 OK\r\n\r\n0123456789"], |c| {
        client().get_into(c, "http://h/x", &mut sink)
    });
    assert!(matches!(r, Err(Error::Sink(_))), "{r:?}");
}

#[test]
fn oversized_head_is_rejected() {
    let mut raw = Vec::from(&b"HTTP/1.1 200 OK\r\nX: "[..]);
    raw.resize(MAX_HEAD + 16, b'a');
    let raw: &'static [u8] = raw.leak();
    let (r, _) = run(&[raw], |c| client().get(c, "http://h/x"));
    assert!(matches!(r, Err(Error::Response("head too large"))), "{r:?}");
}
