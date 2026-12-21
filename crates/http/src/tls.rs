// SPDX-License-Identifier: MIT OR Apache-2.0

//! One TLS 1.3 exchange over a [`Stream`], driving rustls's `no_std` unbuffered client.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use rustls::client::UnbufferedClientConnection;
use rustls::pki_types::ServerName;
use rustls::unbuffered::{
    ConnectionState, EncodeError, EncryptError, InsufficientSizeError, UnbufferedStatus,
};
use rustls::{ClientConfig, RootCertStore};

use crate::{Error, Stream, TimeProvider};

fn tls_err(what: &str, e: impl core::fmt::Debug) -> Error {
    Error::Tls(format!("{what}: {e:?}"))
}

/// TLS 1.3 only, the RustCrypto provider, the webpki-roots CA set, no client auth. Session
/// resumption is off (rustls's no_std default): every fetch is one connection.
pub(crate) fn config(clock: Arc<dyn TimeProvider>) -> Result<Arc<ClientConfig>, Error> {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let cfg = ClientConfig::builder_with_details(Arc::new(rustls_rustcrypto::provider()), clock)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| tls_err("config", e))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// What to do after handling a state: the I/O happens outside the match, because the state
/// borrows the incoming buffer.
enum Next {
    Continue,
    Recv,
    Done,
}

/// Handshake with `host` (SNI and the certificate's name) over `stream`, send `request`, and
/// hand each decrypted chunk of the response to `on_data` up to the peer's close (close_notify,
/// or the TCP close some servers send instead once the response is complete).
pub(crate) fn exchange<S: Stream>(
    config: &Arc<ClientConfig>,
    stream: &mut S,
    host: &str,
    request: &[u8],
    on_data: &mut dyn FnMut(&[u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    let name = ServerName::try_from(String::from(host)).map_err(|e| tls_err("server name", e))?;
    let mut tls =
        UnbufferedClientConnection::new(config.clone(), name).map_err(|e| tls_err("client", e))?;

    let mut incoming: Vec<u8> = Vec::new();
    let mut outgoing: Vec<u8> = vec![0u8; 16 * 1024];
    let mut out_len = 0usize;
    let mut request_sent = false;

    loop {
        let UnbufferedStatus { mut discard, state } = tls.process_tls_records(&mut incoming);
        let next = match state.map_err(|e| tls_err("error", e))? {
            ConnectionState::ReadTraffic(mut r) => {
                while let Some(rec) = r.next_record() {
                    let rec = rec.map_err(|e| tls_err("record", e))?;
                    discard += rec.discard;
                    on_data(rec.payload)?;
                }
                Next::Continue
            }
            ConnectionState::EncodeTlsData(mut e) => {
                let n = match e.encode(&mut outgoing[out_len..]) {
                    Ok(n) => n,
                    Err(EncodeError::InsufficientSize(InsufficientSizeError { required_size })) => {
                        outgoing.resize(out_len + required_size, 0);
                        e.encode(&mut outgoing[out_len..])
                            .map_err(|e| tls_err("encode", e))?
                    }
                    Err(err) => return Err(tls_err("encode", err)),
                };
                out_len += n;
                Next::Continue
            }
            ConnectionState::TransmitTlsData(t) => {
                stream.send(&outgoing[..out_len])?;
                out_len = 0;
                t.done();
                Next::Continue
            }
            ConnectionState::BlockedHandshake => Next::Recv,
            ConnectionState::WriteTraffic(mut w) => {
                if request_sent {
                    Next::Recv
                } else {
                    let n = match w.encrypt(request, &mut outgoing) {
                        Ok(n) => n,
                        Err(EncryptError::InsufficientSize(InsufficientSizeError {
                            required_size,
                        })) => {
                            outgoing.resize(required_size, 0);
                            w.encrypt(request, &mut outgoing)
                                .map_err(|e| tls_err("encrypt", e))?
                        }
                        Err(err) => return Err(tls_err("encrypt", err)),
                    };
                    stream.send(&outgoing[..n])?;
                    request_sent = true;
                    Next::Continue
                }
            }
            ConnectionState::PeerClosed | ConnectionState::Closed => Next::Done,
            other => return Err(tls_err("unexpected state", other)),
        };
        incoming.drain(..discard);
        match next {
            Next::Continue => {}
            Next::Done => break,
            Next::Recv => match stream.recv()? {
                Some(chunk) => incoming.extend_from_slice(&chunk),
                // Closed before the request went out: a failed handshake. After it: the end of
                // the response (some servers close without close_notify).
                None if request_sent => break,
                None => return Err(Error::Tls(String::from("connection closed in handshake"))),
            },
        }
    }
    Ok(())
}
