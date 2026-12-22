// SPDX-License-Identifier: MIT OR Apache-2.0

//! Admission control, shared by stage0 and stage1: is what a URL served the payload that the
//! resolved entry pins? A gate, never measured.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use lockboot_sign::{verify, verify_digest};

use crate::resolve::{fetch_first, hex, substitute};
use crate::{Admit, Error, Fetch, Resolved, Stage, UrlList};

/// An admitted payload.
#[derive(Debug)]
pub struct Admitted<T> {
    /// What `download` returned for the URL that was admitted.
    pub payload: T,
    /// Its sha256.
    pub sha256: [u8; 32],
    /// The verified bytes of `args_url`, if the entry has one. What they mean is the stage's.
    pub signed_args: Option<Vec<u8>>,
}

/// Try the resolved entry's URLs in order until one serves a payload that its pin or signature
/// admits; any mirror may serve it, since every candidate must pass the same check. `download`
/// puts a URL's body wherever the stage keeps it and returns that with the body's sha256, computed
/// over exactly what it kept.
pub fn admit<F: Fetch, T>(
    resolved: &Resolved,
    stage: Stage,
    net: &mut F,
    mut download: impl FnMut(&mut F, &str) -> Result<(T, [u8; 32]), F::Error>,
) -> Result<Admitted<T>, Error<F::Error>> {
    let mut last = Error::Payload("no payload url provided");
    for url in &resolved.payload.url.0 {
        let candidate = download(net, url).map_err(Error::Fetch);
        match candidate.and_then(|(payload, sha256)| {
            let signed_args = check(&resolved.admit, url, &sha256, stage, net)?;
            Ok(Admitted {
                payload,
                sha256,
                signed_args,
            })
        }) {
            Ok(admitted) => return Ok(admitted),
            Err(e) => {
                net.log(format_args!("payload url rejected: {url} ({e})"));
                last = e;
            }
        }
    }
    Err(last)
}

/// Check one candidate's digest against the entry, and fetch its signed args.
fn check<F: Fetch>(
    mode: &Admit,
    url: &str,
    sha256: &[u8; 32],
    stage: Stage,
    net: &mut F,
) -> Result<Option<Vec<u8>>, Error<F::Error>> {
    let hash = hex(sha256);
    match mode {
        Admit::Sha256(expected) => {
            if !hash.eq_ignore_ascii_case(expected) {
                return Err(Error::PayloadPin {
                    expected: expected.clone(),
                    got: hash,
                });
            }
            net.log(format_args!("verified: sha256:{hash} (sha256 pin)"));
            Ok(None)
        }
        Admit::Ed25519 {
            pubkey,
            sig_url,
            args_url,
            args_sig_url,
        } => {
            let sig_urls = sig_urls(sig_url.as_ref(), &[url.into()], &hash);
            let signature = fetch_first(&sig_urls, net)?;
            verify_digest(pubkey, stage.payload_domain(), sha256, &signature)
                .map_err(Error::PayloadSignature)?;
            net.log(format_args!(
                "verified: sha256:{hash} (ed25519 key:{pubkey})"
            ));
            let Some(args_url) = args_url else {
                return Ok(None);
            };
            let args_urls = substitute(args_url, &hash);
            let args = fetch_first(&args_urls, net)?;
            let signature = fetch_first(
                &self::sig_urls(args_sig_url.as_ref(), &args_urls, &hash),
                net,
            )?;
            verify(pubkey, stage.args_domain(), &args, &signature).map_err(Error::ArgsSignature)?;
            net.log(format_args!("args: {} bytes signed (ed25519)", args.len()));
            Ok(Some(args))
        }
    }
}

/// Where the detached signature of something served at `urls` is: the entry's own list, with
/// `{sha256}` replaced by the payload's digest, else `<url>.sig` for each.
fn sig_urls(explicit: Option<&UrlList>, urls: &[String], payload_hash: &str) -> Vec<String> {
    match explicit {
        Some(u) => substitute(u, payload_hash),
        None => urls.iter().map(|u| format!("{u}.sig")).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolve::tests::{Web, A, B};
    use crate::{resolve, Arch};
    use alloc::string::ToString;
    use lockboot_sign::{pubkey_b64_from_seed, sha256, sha256_hex, Domain};
    use serde_json::{json, Value};

    const BODY: &str = "payload bytes";

    /// Resolve and admit `_stage2.x86_64.payload = entry`.
    fn run(entry: Value, web: &mut Web) -> Result<Admitted<Vec<u8>>, Error<&'static str>> {
        let doc = json!({ "_stage2": { "x86_64": { "payload": entry } } }).to_string();
        let r = resolve(doc.as_bytes(), Stage::Stage2, Arch::X86_64, web)?;
        admit(&r, Stage::Stage2, web, |web, url| {
            let body = web.fetch(url)?;
            let digest = sha256(&body);
            Ok((body, digest))
        })
    }

    fn page(mut web: Web, url: &str, body: &str) -> Web {
        web.pages.insert(url.into(), body.as_bytes().to_vec());
        web
    }

    #[test]
    fn sha256_pin() {
        let pin = sha256_hex(BODY.as_bytes());
        let mut web = page(Web::default(), "http://h/p", BODY);
        let entry = json!({ "url": "http://h/p", "sha256": pin.to_uppercase() });
        let a = run(entry, &mut web).unwrap();
        assert_eq!(
            (a.payload.as_slice(), a.signed_args),
            (BODY.as_bytes(), None)
        );
        assert_eq!(hex(&a.sha256), pin);

        let entry = json!({ "url": "http://h/p", "sha256": "00".repeat(32) });
        assert!(matches!(
            run(entry, &mut web),
            Err(Error::PayloadPin { .. })
        ));
    }

    /// A dead mirror and one serving other bytes are both skipped.
    #[test]
    fn falls_back_across_mirrors() {
        let web = page(Web::default(), "http://bad/p", "something else");
        let mut web = page(web, "http://h/p", BODY);
        let entry = json!({ "url": ["http://dead/p", "http://bad/p", "http://h/p"],
            "sha256": sha256_hex(BODY.as_bytes()) });
        assert_eq!(run(entry, &mut web).unwrap().payload, BODY.as_bytes());
        assert_eq!(web.log.len(), 3, "{:?}", web.log);
    }

    #[test]
    fn signature_must_be_by_the_key_and_for_the_role() {
        let entry = json!({ "url": "http://h/p", "ed25519": pubkey_b64_from_seed(&A) });
        for (seed, domain, ok) in [
            (&A, Domain::Stage2Payload, true),
            (&B, Domain::Stage2Payload, false),
            (&A, Domain::Stage1Uki, false),
            (&A, Domain::Stage2Args, false),
        ] {
            let mut web = Web::default().signed("http://h/p", BODY, seed, domain);
            let r = run(entry.clone(), &mut web);
            assert_eq!(r.is_ok(), ok, "{domain:?}");
            assert!(ok || matches!(r, Err(Error::PayloadSignature(_))));
        }
        let mut unsigned = page(Web::default(), "http://h/p", BODY);
        assert!(matches!(
            run(entry, &mut unsigned),
            Err(Error::Fetch("404"))
        ));
    }

    #[test]
    fn signed_args() {
        let hash = sha256_hex(BODY.as_bytes());
        let entry = json!({ "url": "http://h/p", "ed25519": pubkey_b64_from_seed(&A),
            "args_url": "http://h/args/{sha256}" });
        let args_at = format!("http://h/args/{hash}");
        let web = |domain| {
            Web::default()
                .signed("http://h/p", BODY, &A, Domain::Stage2Payload)
                .signed(&args_at, "[\"--x\"]", &A, domain)
        };
        let a = run(entry.clone(), &mut web(Domain::Stage2Args)).unwrap();
        assert_eq!(a.signed_args.as_deref(), Some(&b"[\"--x\"]"[..]));
        // Args signed as a payload are not args; and an admitted payload with bad args is rejected.
        let r = run(entry, &mut web(Domain::Stage2Payload));
        assert!(matches!(r, Err(Error::ArgsSignature(_))), "{r:?}");
    }
}
