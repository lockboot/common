// SPDX-License-Identifier: MIT OR Apache-2.0

//! An instance's user-data from its cloud's metadata service, for stage0 and stage1.
//!
//! There is no reliable way to tell which cloud this is before asking, so the providers are tried
//! in order and the first that answers with a 2xx wins. A provider that is not there does not
//! connect, or answers another cloud's request with an error status, whose body is ignored. All
//! are reached at fixed link-local addresses: no DNS is needed.
//!
//! The document is untrusted input. What it leads to is admitted by pin or signature.
//!
//! `no_std` + `alloc`: the caller supplies the client and the connector.

#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use lockboot_http::{Client, Connector, Error, Method};

/// A cloud whose metadata service carries user-data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    /// AWS EC2, IMDSv2.
    Ec2,
    /// Google Compute Engine.
    Gcp,
    /// Azure IMDS.
    Azure,
    /// Alibaba Cloud ECS.
    Alibaba,
}

impl Provider {
    /// Every provider, in the order [`fetch`] tries them.
    pub const ALL: [Provider; 4] = [
        Provider::Ec2,
        Provider::Gcp,
        Provider::Azure,
        Provider::Alibaba,
    ];

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Provider::Ec2 => "EC2 (IMDSv2)",
            Provider::Gcp => "GCP",
            Provider::Azure => "Azure",
            Provider::Alibaba => "Alibaba Cloud",
        }
    }

    /// The user-data, from this provider only.
    pub fn fetch<C: Connector>(self, client: &Client, conn: &mut C) -> Result<Vec<u8>, Error> {
        match self {
            Provider::Ec2 => {
                let token = request(
                    client,
                    conn,
                    Method::Put,
                    "http://169.254.169.254/latest/api/token",
                    &[("X-aws-ec2-metadata-token-ttl-seconds", "21600")],
                )?;
                let token = String::from_utf8(token)
                    .map_err(|_| Error::Response("the session token is not text"))?;
                request(
                    client,
                    conn,
                    Method::Get,
                    "http://169.254.169.254/latest/user-data",
                    &[("X-aws-ec2-metadata-token", token.trim())],
                )
            }
            Provider::Gcp => request(
                client,
                conn,
                Method::Get,
                "http://169.254.169.254/computeMetadata/v1/instance/attributes/user-data",
                &[
                    ("Metadata-Flavor", "Google"),
                    ("Host", "metadata.google.internal"),
                ],
            ),
            Provider::Azure => {
                let body = request(
                    client,
                    conn,
                    Method::Get,
                    "http://169.254.169.254/metadata/instance/compute/userData?api-version=2021-02-01&format=text",
                    &[("Metadata", "true")],
                )?;
                STANDARD
                    .decode(body.trim_ascii())
                    .map_err(|_| Error::Response("Azure user-data is not base64"))
            }
            Provider::Alibaba => request(
                client,
                conn,
                Method::Get,
                "http://100.100.100.200/latest/user-data",
                &[],
            ),
        }
    }
}

/// The user-data from the first provider that has it. If none does, what each one said.
pub fn fetch<C: Connector>(client: &Client, conn: &mut C) -> Result<(Provider, Vec<u8>), String> {
    let mut said = String::from("no metadata service has user-data");
    for provider in Provider::ALL {
        match provider.fetch(client, conn) {
            Ok(data) => return Ok((provider, data)),
            Err(e) => said.push_str(&format!("; {}: {e}", provider.name())),
        }
    }
    Err(said)
}

/// One request, no redirects; the body of a 2xx response.
fn request<C: Connector>(
    client: &Client,
    conn: &mut C,
    method: Method,
    url: &str,
    headers: &[(&str, &str)],
) -> Result<Vec<u8>, Error> {
    let r = client.request(conn, method, url, headers)?;
    if !r.is_success() {
        return Err(Error::Status(r.status));
    }
    Ok(r.body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::sync::Arc;
    use core::time::Duration;
    use lockboot_http::{Stream, TimeProvider, UnixTime};

    #[derive(Debug)]
    struct Clock;
    impl TimeProvider for Clock {
        fn current_time(&self) -> Option<UnixTime> {
            Some(UnixTime::since_unix_epoch(Duration::from_secs(1)))
        }
    }

    /// A metadata service: answers a request (as text) at an address, or does not exist there.
    type Service = fn(host: &str, request: &str) -> Option<&'static str>;

    struct Net(Service);
    struct Conn(Service, String, Option<&'static str>);

    impl Connector for Net {
        type Stream = Conn;
        fn connect(&mut self, host: &str, port: u16) -> Result<Conn, Error> {
            assert_eq!(port, 80);
            (self.0)(host, "")
                .map(|_| Conn(self.0, host.to_string(), None))
                .ok_or_else(|| Error::Transport("unreachable".to_string()))
        }
    }

    impl Stream for Conn {
        fn send(&mut self, data: &[u8]) -> Result<(), Error> {
            self.2 = (self.0)(&self.1, core::str::from_utf8(data).unwrap());
            Ok(())
        }
        fn recv(&mut self) -> Result<Option<Vec<u8>>, Error> {
            Ok(self.2.take().map(|r| r.as_bytes().to_vec()))
        }
    }

    fn run(service: Service) -> Result<(Provider, Vec<u8>), String> {
        fetch(
            &Client::new("test", Arc::new(Clock)).unwrap(),
            &mut Net(service),
        )
    }

    /// What every service here says to a request that is not its own: JSON, like real user-data.
    const ERROR: &str = "HTTP/1.1 400 Bad Request\r\n\r\n{\"error\":\"unknown request\"}";
    const LINK_LOCAL: &str = "169.254.169.254";

    #[test]
    fn ec2() {
        let r = run(|host, req| {
            (host == LINK_LOCAL).then(|| {
                if req.starts_with("PUT /latest/api/token ")
                    && req.contains("token-ttl-seconds: 21600\r\n")
                {
                    "HTTP/1.1 200 OK\r\n\r\nTOKEN\n"
                } else if req.starts_with("GET /latest/user-data ")
                    && req.contains("X-aws-ec2-metadata-token: TOKEN\r\n")
                {
                    "HTTP/1.1 200 OK\r\n\r\n{\"a\":1}"
                } else {
                    ERROR
                }
            })
        });
        assert_eq!(r, Ok((Provider::Ec2, b"{\"a\":1}".to_vec())));
    }

    #[test]
    fn gcp() {
        let r = run(|host, req| {
            (host == LINK_LOCAL).then(|| {
                if req.starts_with("GET /computeMetadata/v1/instance/attributes/user-data ")
                    && req.contains("Metadata-Flavor: Google\r\n")
                    && req.contains("Host: metadata.google.internal\r\n")
                {
                    "HTTP/1.1 200 OK\r\n\r\n{\"g\":1}"
                } else {
                    ERROR
                }
            })
        });
        assert_eq!(r, Ok((Provider::Gcp, b"{\"g\":1}".to_vec())));
    }

    /// Azure answers the EC2 and GCP requests with a JSON error: that is not user-data.
    #[test]
    fn azure_after_json_errors() {
        let r = run(|host, req| {
            (host == LINK_LOCAL).then(|| {
                if req.starts_with("GET /metadata/instance/compute/userData?")
                    && req.contains("Metadata: true\r\n")
                {
                    "HTTP/1.1 200 OK\r\n\r\neyJ6IjoxfQ==\n"
                } else {
                    ERROR
                }
            })
        });
        assert_eq!(r, Ok((Provider::Azure, b"{\"z\":1}".to_vec())));
    }

    #[test]
    fn alibaba_at_its_own_address() {
        let r = run(|host, _| (host == "100.100.100.200").then_some("HTTP/1.1 200 OK\r\n\r\n{}"));
        assert_eq!(r, Ok((Provider::Alibaba, b"{}".to_vec())));
    }

    #[test]
    fn none_reports_each() {
        let said = run(|host, _| (host == LINK_LOCAL).then_some(ERROR)).unwrap_err();
        assert!(said.contains("Azure: non-2xx status 400"), "{said}");
        assert!(
            said.contains("Alibaba Cloud: transport: unreachable"),
            "{said}"
        );
    }
}
