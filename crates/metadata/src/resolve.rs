// SPDX-License-Identifier: MIT OR Apache-2.0

//! The manifest resolution loop, shared by stage0 (`_stage1`) and stage1 (`_stage2`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use lockboot_sign::{sha256_hex, verify};
use serde_json::Value;

use crate::{Admit, Arch, ArchConfig, Entry, ManifestRef, Payload, Stage, UrlList};

/// What resolution needs from its caller: the network and a log.
pub trait Fetch {
    type Error: fmt::Display;
    /// GET `url` and return the body.
    fn fetch(&mut self, url: &str) -> Result<Vec<u8>, Self::Error>;
    /// Report progress: a rejected mirror, a verified manifest.
    fn log(&mut self, msg: fmt::Arguments<'_>);
}

/// Why resolution or admission failed. `E` is the caller's fetch error.
#[derive(Debug)]
pub enum Error<E> {
    /// The received document is not JSON.
    Document(serde_json::Error),
    /// The document has no entry for this stage and architecture.
    NoEntry,
    /// The entry does not parse as a payload or a manifest pointer.
    Entry(serde_json::Error),
    /// The payload entry fails validation.
    Payload(&'static str),
    /// The manifest pointer fails validation.
    Manifest(&'static str),
    /// A payload, manifest, signature or args could not be fetched from any of its URLs.
    Fetch(E),
    /// The manifest does not match its pinned sha256.
    Pin { expected: String, got: String },
    /// The manifest's signature does not verify.
    Signature(&'static str),
    /// The payload does not match its pinned sha256.
    PayloadPin { expected: String, got: String },
    /// The payload's signature does not verify.
    PayloadSignature(&'static str),
    /// The signed args' signature does not verify.
    ArgsSignature(&'static str),
    /// The verified manifest is not JSON.
    ManifestJson(serde_json::Error),
    /// The same manifest came up twice.
    Cycle { url: String, sha256: String },
}

impl<E: fmt::Display> fmt::Display for Error<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Document(e) => write!(f, "user-data is not valid JSON: {e}"),
            Error::NoEntry => write!(f, "no config for this stage and architecture"),
            Error::Entry(e) => write!(f, "invalid entry: {e}"),
            Error::Payload(m) => write!(f, "invalid payload: {m}"),
            Error::Manifest(m) => write!(f, "invalid manifest: {m}"),
            Error::Fetch(e) => write!(f, "{e}"),
            Error::Pin { expected, got } => {
                write!(
                    f,
                    "manifest sha256 mismatch: expected {expected}, got {got}"
                )
            }
            Error::Signature(m) => write!(f, "manifest verification failed: {m}"),
            Error::PayloadPin { expected, got } => {
                write!(f, "payload sha256 mismatch: expected {expected}, got {got}")
            }
            Error::PayloadSignature(m) => write!(f, "payload verification failed: {m}"),
            Error::ArgsSignature(m) => write!(f, "signed args verification failed: {m}"),
            Error::ManifestJson(e) => write!(f, "manifest is not valid JSON: {e}"),
            Error::Cycle { url, sha256 } => {
                write!(f, "manifest resolution cycle at {url} (sha256:{sha256})")
            }
        }
    }
}

/// Where resolution ended: the payload to admit and the document it came from.
#[derive(Debug)]
pub struct Resolved {
    /// The payload entry.
    pub payload: Payload,
    /// Its validated admission mode.
    pub admit: Admit,
    /// Every manifest that was fetched and verified, in order.
    pub history: Vec<ManifestRef>,
    /// The document to hand on: the received bytes unchanged if no manifest was resolved, else the
    /// merged document with `resolved_manifests` set to `history`. stage2 hashes these bytes into
    /// PCR 15, so their exact form is part of the contract.
    pub document: Vec<u8>,
}

/// Resolve `<stage>.<arch>` in `raw` to a concrete payload. A `payload` entry is the answer. A
/// `manifest` entry is fetched, verified against its pinned key, **deep-merged into the document
/// at the top level**, and the merged entry re-evaluated: a loop that follows a chain of signed
/// manifests (per-hop key delegation) until it reaches a payload. A repeated (url, hash) is a cycle
/// and fails closed.
pub fn resolve<F: Fetch>(
    raw: &[u8],
    stage: Stage,
    arch: Arch,
    net: &mut F,
) -> Result<Resolved, Error<F::Error>> {
    let mut doc: Value = serde_json::from_slice(raw).map_err(Error::Document)?;
    // Verifier-authoritative: a signed manifest cannot forge or erase it.
    let mut history: Vec<ManifestRef> = Vec::new();

    loop {
        let entry = doc
            .get(stage.key())
            .and_then(|s| s.get(arch.as_str()))
            .ok_or(Error::NoEntry)?;
        let ac: ArchConfig = serde_json::from_value(entry.clone()).map_err(Error::Entry)?;
        let pointer = match ac.entry {
            Entry::Payload(payload) => {
                let admit = payload.admission().map_err(Error::Payload)?;
                let document = if history.is_empty() {
                    raw.to_vec()
                } else {
                    stamp_history(&mut doc, stage, arch, &history).ok_or(Error::NoEntry)?;
                    serde_json::to_vec(&doc).map_err(Error::Document)?
                };
                return Ok(Resolved {
                    payload,
                    admit,
                    history,
                    document,
                });
            }
            Entry::Manifest(m) => m,
        };

        pointer.validate().map_err(Error::Manifest)?;
        let (url, bytes, sha256) = fetch_manifest(&pointer, stage, net)?;
        if history
            .iter()
            .any(|h| h.sha256.as_deref() == Some(sha256.as_str()) && h.url.0 == [url.as_str()])
        {
            return Err(Error::Cycle { url, sha256 });
        }
        history.push(ManifestRef {
            url: UrlList(vec![url]),
            ed25519: pointer.ed25519,
            sig_url: pointer.sig_url,
            sha256: Some(sha256),
        });
        // Consume the pointer, then merge: the entry re-populates with a `payload` (stop) or a
        // fresh `manifest` (delegate).
        if let Some(e) = entry_mut(&mut doc, stage, arch) {
            e.remove("manifest");
        }
        let manifest: Value = serde_json::from_slice(&bytes).map_err(Error::ManifestJson)?;
        deep_merge(&mut doc, &manifest);
    }
}

/// Replace `{sha256}` in each URL with a content digest (content-addressed signatures).
pub(crate) fn substitute(urls: &UrlList, sha256: &str) -> Vec<String> {
    urls.0
        .iter()
        .map(|u| u.replace("{sha256}", sha256))
        .collect()
}

/// Lowercase hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn entry_mut(
    doc: &mut Value,
    stage: Stage,
    arch: Arch,
) -> Option<&mut serde_json::Map<String, Value>> {
    doc.get_mut(stage.key())?
        .get_mut(arch.as_str())?
        .as_object_mut()
}

/// Overwrite the entry's `resolved_manifests` with the verified chain, so the payload sees exactly
/// the manifests that were fetched + verified (a signed manifest cannot inject its own provenance).
fn stamp_history(doc: &mut Value, stage: Stage, arch: Arch, history: &[ManifestRef]) -> Option<()> {
    let value = serde_json::to_value(history).ok()?;
    entry_mut(doc, stage, arch)?.insert("resolved_manifests".into(), value);
    Some(())
}

/// Fetch and verify the manifest from the first of its URLs that yields an acceptable one. Returns
/// that URL, the verified bytes and their hex sha256; or the last URL's error.
#[allow(clippy::type_complexity)]
fn fetch_manifest<F: Fetch>(
    m: &ManifestRef,
    stage: Stage,
    net: &mut F,
) -> Result<(String, Vec<u8>, String), Error<F::Error>> {
    let mut last = Error::Manifest("no manifest url provided");
    for url in &m.url.0 {
        match try_manifest(m, url, stage, net) {
            Ok((bytes, sha256)) => return Ok((url.clone(), bytes, sha256)),
            Err(e) => {
                net.log(format_args!("manifest rejected: {url} ({e})"));
                last = e;
            }
        }
    }
    Err(last)
}

fn try_manifest<F: Fetch>(
    m: &ManifestRef,
    url: &str,
    stage: Stage,
    net: &mut F,
) -> Result<(Vec<u8>, String), Error<F::Error>> {
    let bytes = net.fetch(url).map_err(Error::Fetch)?;
    let sha256 = sha256_hex(&bytes);
    if let Some(pin) = &m.sha256 {
        if !pin.eq_ignore_ascii_case(&sha256) {
            return Err(Error::Pin {
                expected: pin.clone(),
                got: sha256,
            });
        }
    }
    let sig_urls = match &m.sig_url {
        Some(u) => substitute(u, &sha256),
        None => vec![format!("{url}.sig")],
    };
    let signature = fetch_first(&sig_urls, net)?;
    verify(&m.ed25519, stage.manifest_domain(), &bytes, &signature).map_err(Error::Signature)?;
    net.log(format_args!(
        "manifest verified: sha256:{sha256} (ed25519 key:{})",
        m.ed25519
    ));
    Ok((bytes, sha256))
}

/// The body of the first URL that responds.
pub(crate) fn fetch_first<F: Fetch>(
    urls: &[String],
    net: &mut F,
) -> Result<Vec<u8>, Error<F::Error>> {
    let mut last = Error::Manifest("no signature url provided");
    for url in urls {
        match net.fetch(url) {
            Ok(bytes) => return Ok(bytes),
            Err(e) => {
                net.log(format_args!("url unavailable: {url} ({e})"));
                last = Error::Fetch(e);
            }
        }
    }
    Err(last)
}

/// Recursively merge `overlay` into `base`: two objects merge key-by-key (recursing on shared
/// keys); anything else (a leaf, or a type mismatch) takes `overlay`. `overlay` (the signed
/// manifest) therefore wins on every conflict.
fn deep_merge(base: &mut Value, overlay: &Value) {
    match (base, overlay) {
        (Value::Object(b), Value::Object(o)) => {
            for (k, v) in o {
                match b.get_mut(k) {
                    Some(existing) => deep_merge(existing, v),
                    None => {
                        b.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (b, o) => *b = o.clone(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use alloc::string::ToString;
    use lockboot_sign::{pem_from_seed, pubkey_b64_from_seed, sign, Domain};
    use serde_json::json;

    pub(crate) const A: [u8; 32] = [1; 32];
    pub(crate) const B: [u8; 32] = [2; 32];
    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// A web of canned bodies; anything else is a 404.
    #[derive(Default)]
    pub(crate) struct Web {
        pub(crate) pages: BTreeMap<String, Vec<u8>>,
        pub(crate) log: Vec<String>,
    }

    impl Fetch for Web {
        type Error = &'static str;
        fn fetch(&mut self, url: &str) -> Result<Vec<u8>, &'static str> {
            self.pages.get(url).cloned().ok_or("404")
        }
        fn log(&mut self, msg: fmt::Arguments<'_>) {
            self.log.push(msg.to_string());
        }
    }

    impl Web {
        /// Serve `body` at `url` and its signature at `<url>.sig`.
        pub(crate) fn signed(
            mut self,
            url: &str,
            body: &str,
            seed: &[u8; 32],
            domain: Domain,
        ) -> Web {
            let sig = sign(&pem_from_seed(seed), domain, body.as_bytes()).unwrap();
            self.pages.insert(url.into(), body.as_bytes().to_vec());
            self.pages.insert(format!("{url}.sig"), sig.signature);
            self
        }
    }

    fn stage2(raw: &str, web: &mut Web) -> Result<Resolved, Error<&'static str>> {
        resolve(raw.as_bytes(), Stage::Stage2, Arch::X86_64, web)
    }

    fn pointer(url: &str, seed: &[u8; 32]) -> String {
        json!({ "_stage2": { "x86_64": { "manifest": {
            "url": url, "ed25519": pubkey_b64_from_seed(seed) } } } })
        .to_string()
    }

    fn payload(url: &str) -> String {
        json!({ "_stage2": { "x86_64": { "payload": { "url": url, "sha256": SHA } } } }).to_string()
    }

    /// No manifest: the received bytes are handed on untouched, whitespace and key order included.
    #[test]
    fn direct_payload_keeps_the_document_verbatim() {
        let raw = format!(
            "{{ \"z\": 1,\n \"_stage2\": {{\"x86_64\": {{\"payload\":{{\"url\":\"http://h/p\",\"sha256\":\"{SHA}\"}}}}}}, \"a\":2 }}\n"
        );
        let r = stage2(&raw, &mut Web::default()).unwrap();
        assert_eq!(r.document, raw.as_bytes());
        assert!(r.history.is_empty());
        assert!(matches!(r.admit, Admit::Sha256(h) if h == SHA));
    }

    /// The merged document's exact bytes: stage2 hashes them into PCR 15. `merged.json` is what
    /// stage1's own resolver (lockboot/stage1 e12d6571, before it moved here) produced for the
    /// other two files. The manifest also tries to forge its own `resolved_manifests`.
    #[test]
    fn merged_document_bytes_are_pinned() {
        let mut web = Web::default().signed(
            "http://127.0.0.1:18431/m",
            include_str!("../testdata/manifest.json"),
            &A,
            Domain::Stage2Manifest,
        );
        let r = stage2(include_str!("../testdata/received.json"), &mut web).unwrap();
        assert_eq!(
            core::str::from_utf8(&r.document).unwrap(),
            include_str!("../testdata/merged.json")
        );
    }

    #[test]
    fn follows_a_chain_with_key_delegation() {
        let mut web = Web::default()
            .signed(
                "http://h/root",
                &pointer("http://h/next", &B),
                &A,
                Domain::Stage2Manifest,
            )
            .signed(
                "http://h/next",
                &payload("http://h/p"),
                &B,
                Domain::Stage2Manifest,
            );
        let r = stage2(&pointer("http://h/root", &A), &mut web).unwrap();
        assert_eq!(r.payload.url.0, ["http://h/p"]);
        let hops: Vec<_> = r.history.iter().map(|h| h.url.0[0].as_str()).collect();
        assert_eq!(hops, ["http://h/root", "http://h/next"]);
        assert_eq!(r.history[1].ed25519, pubkey_b64_from_seed(&B));
    }

    #[test]
    fn repeated_manifest_is_a_cycle() {
        let mut web = Web::default().signed(
            "http://h/m",
            &pointer("http://h/m", &A),
            &A,
            Domain::Stage2Manifest,
        );
        let r = stage2(&pointer("http://h/m", &A), &mut web);
        assert!(matches!(r, Err(Error::Cycle { .. })), "{r:?}");
    }

    #[test]
    fn rejects_a_wrong_key_domain_or_pin() {
        let body = payload("http://h/p");
        let url = "http://h/m";
        // Signed by another key; signed for the other hop.
        for (seed, domain) in [(&B, Domain::Stage2Manifest), (&A, Domain::Stage1Manifest)] {
            let mut web = Web::default().signed(url, &body, seed, domain);
            let r = stage2(&pointer(url, &A), &mut web);
            assert!(matches!(r, Err(Error::Signature(_))), "{r:?}");
        }
        // Correctly signed, but not the pinned bytes.
        let raw = json!({ "_stage2": { "x86_64": { "manifest": {
            "url": url, "ed25519": pubkey_b64_from_seed(&A), "sha256": SHA } } } })
        .to_string();
        let mut web = Web::default().signed(url, &body, &A, Domain::Stage2Manifest);
        let r = stage2(&raw, &mut web);
        assert!(matches!(r, Err(Error::Pin { .. })), "{r:?}");
    }

    /// A mirror serving a bad copy is skipped like a dead one.
    #[test]
    fn falls_back_across_mirrors() {
        let body = payload("http://h/p");
        let raw = json!({ "_stage2": { "x86_64": { "manifest": {
            "url": ["http://dead/m", "http://bad/m", "http://h/m"],
            "ed25519": pubkey_b64_from_seed(&A) } } } })
        .to_string();
        let mut web = Web::default()
            .signed("http://bad/m", &body, &B, Domain::Stage2Manifest)
            .signed("http://h/m", &body, &A, Domain::Stage2Manifest);
        let r = stage2(&raw, &mut web).unwrap();
        assert_eq!(r.history[0].url.0, ["http://h/m"]);
        assert_eq!(web.log.len(), 3, "{:?}", web.log);
    }

    /// `sig_url` may be content-addressed.
    #[test]
    fn sig_url_placeholder_is_substituted() {
        let body = payload("http://h/p");
        let raw = json!({ "_stage2": { "x86_64": { "manifest": {
            "url": "http://h/m", "sig_url": "http://h/sigs/{sha256}",
            "ed25519": pubkey_b64_from_seed(&A) } } } })
        .to_string();
        let mut web = Web::default().signed("http://h/m", &body, &A, Domain::Stage2Manifest);
        let sig = web.pages.remove("http://h/m.sig").unwrap();
        let at = format!("http://h/sigs/{}", sha256_hex(body.as_bytes()));
        web.pages.insert(at, sig);
        assert!(stage2(&raw, &mut web).is_ok());
    }

    /// Each hop and architecture reads only its own entry.
    #[test]
    fn missing_entry() {
        let raw = payload("http://h/p");
        for (stage, arch) in [
            (Stage::Stage1, Arch::X86_64),
            (Stage::Stage2, Arch::Aarch64),
        ] {
            let r = resolve(raw.as_bytes(), stage, arch, &mut Web::default());
            assert!(matches!(r, Err(Error::NoEntry)), "{r:?}");
        }
    }
}
