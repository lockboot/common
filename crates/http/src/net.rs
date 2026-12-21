// SPDX-License-Identifier: MIT OR Apache-2.0

//! The transport and clock for consumers with an OS (feature `std`).

use alloc::format;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
use core::time::Duration;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{Connector, Error, Stream, TimeProvider, UnixTime};

/// Connects over `std::net`: the system resolver, then each resolved address in turn.
#[derive(Clone, Copy, Debug)]
pub struct TcpConnector {
    /// Limit on each connect, send and receive: a server that stops answering fails the request
    /// instead of hanging it.
    pub timeout: Duration,
}

/// A connection made by [`TcpConnector`].
#[derive(Debug)]
pub struct TcpConn(TcpStream);

/// The system clock, for certificate validity.
#[derive(Clone, Copy, Debug)]
pub struct SystemClock;

fn io_err(e: std::io::Error) -> Error {
    Error::Transport(e.to_string())
}

impl Connector for TcpConnector {
    type Stream = TcpConn;
    fn connect(&mut self, host: &str, port: u16) -> Result<TcpConn, Error> {
        let mut last = Error::Transport(format!("{host}: no address"));
        for addr in (host, port).to_socket_addrs().map_err(io_err)? {
            match TcpStream::connect_timeout(&addr, self.timeout) {
                Ok(s) => {
                    s.set_read_timeout(Some(self.timeout)).map_err(io_err)?;
                    s.set_write_timeout(Some(self.timeout)).map_err(io_err)?;
                    return Ok(TcpConn(s));
                }
                Err(e) => last = io_err(e),
            }
        }
        Err(last)
    }
}

impl Stream for TcpConn {
    fn send(&mut self, data: &[u8]) -> Result<(), Error> {
        self.0.write_all(data).map_err(io_err)
    }
    fn recv(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let mut buf = vec![0u8; 64 * 1024];
        match self.0.read(&mut buf).map_err(io_err)? {
            0 => Ok(None),
            n => {
                buf.truncate(n);
                Ok(Some(buf))
            }
        }
    }
}

impl TimeProvider for SystemClock {
    fn current_time(&self) -> Option<UnixTime> {
        let since = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
        Some(UnixTime::since_unix_epoch(since))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Client;
    use alloc::sync::Arc;
    use std::net::TcpListener;

    /// A real loopback connection, end to end; and a server that never answers times out.
    #[test]
    fn loopback_get_and_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/x", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = [0u8; 1024];
            let n = s.read(&mut req).unwrap();
            assert!(req[..n].starts_with(b"GET /x HTTP/1.1\r\n"));
            s.write_all(b"HTTP/1.1 200 OK\r\n\r\nhello").unwrap();
            drop(s);
            listener.accept().unwrap() // second connection: held open, never answered
        });
        let client = Client::new("test", Arc::new(SystemClock)).unwrap();
        let mut conn = TcpConnector {
            timeout: Duration::from_millis(300),
        };
        assert_eq!(client.get(&mut conn, &url).unwrap(), b"hello");
        let r = client.get(&mut conn, &url);
        assert!(matches!(r, Err(Error::Transport(_))), "{r:?}");
        drop(server.join().unwrap());
    }
}
