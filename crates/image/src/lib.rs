// SPDX-License-Identifier: MIT OR Apache-2.0

//! The detached stage2 runtime image. The loader carries no payload; the config names the image and
//! pins it, in `_image.<arch>`:
//!
//! ```json
//! { "url": "https://…/rootfs-x86_64.img" | ["mirror1", "mirror2"],
//!   "root_hash": "<hex>", "salt": "<hex>", "data_blocks": N,
//!   "base_block": E, "base_len": L }
//! ```
//!
//! The image is `data_blocks` 4096-byte blocks (the erofs, then the gzipped ext4 base starting at
//! block `base_block`, `base_len` bytes) followed by their dm-verity hash tree, exactly as stage2's
//! `mkruntime.sh --detached` writes it. The URL is transport only: every read is checked by
//! dm-verity against `root_hash`. The table (everything but the URL) is measured into PCR 14 before
//! the image is touched, so attestation and the data key cover the image the loader runs.
//!
//! `no_std` + `alloc`, no I/O: used by the stage2 loader, the CLI, and verifiers.

#![no_std]

extern crate alloc;

mod verity;

pub use verity::{hash_tree_blocks, Checker};

use alloc::format;
use alloc::string::String;
use core::fmt;

use lockboot_metadata::{Arch, UrlList};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Bytes per dm-verity data and hash block.
pub const BLOCK: u64 = 4096;

/// Domain tag for the PCR 14 measurement of an image's table.
const MEASUREMENT_DOMAIN: &str = "lockboot.v1.stage2.image";

/// What pins an image: its dm-verity parameters and where the ext4 base lies. This is the
/// `image.json` that `mkruntime.sh --detached` writes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Table {
    pub root_hash: String,
    pub salt: String,
    pub data_blocks: u64,
    pub base_block: u64,
    pub base_len: u64,
}

/// An `_image.<arch>` entry: where to fetch the image, and its table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Image {
    pub url: UrlList,
    #[serde(flatten)]
    pub table: Table,
}

/// Why a config yields no usable image.
#[derive(Debug)]
pub enum Error {
    /// The config is not JSON.
    Document(serde_json::Error),
    /// The config has no `_image.<arch>`.
    NoEntry(Arch),
    /// The entry does not parse.
    Entry(serde_json::Error),
    /// The entry fails validation.
    Invalid(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Document(e) => write!(f, "config is not JSON: {e}"),
            Error::NoEntry(a) => write!(f, "no _image.{} in the config", a.as_str()),
            Error::Entry(e) => write!(f, "invalid _image entry: {e}"),
            Error::Invalid(m) => write!(f, "invalid _image entry: {m}"),
        }
    }
}

impl core::error::Error for Error {}

fn is_lower_hex(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Table {
    /// The root hash and salt go into a device-mapper table string: lowercase hex only. The base
    /// must lie within the data blocks.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.root_hash.len() != 64 || !is_lower_hex(&self.root_hash) {
            return Err("root_hash must be 64 lowercase hex digits");
        }
        if !self.salt.len().is_multiple_of(2) || !is_lower_hex(&self.salt) {
            return Err("salt must be lowercase hex");
        }
        if self.data_blocks == 0 || self.base_len == 0 {
            return Err("data_blocks and base_len must be non-zero");
        }
        // Twice the data blocks bounds the whole image, so the sizes below cannot overflow.
        let end = self
            .data_blocks
            .checked_mul(2 * BLOCK)
            .map(|b| b / 2)
            .ok_or("data_blocks is too large")?;
        let base_end = self
            .base_block
            .checked_mul(BLOCK)
            .and_then(|o| o.checked_add(self.base_len))
            .ok_or("the base overflows")?;
        if base_end > end {
            return Err("the base lies outside the data blocks");
        }
        Ok(())
    }

    /// The PCR 14 measurement: sha256 over the domain tag and the canonical table (the dm-verity
    /// parameters as the loader maps them, and where the ext4 base lies).
    #[must_use]
    pub fn measurement(&self) -> [u8; 32] {
        let canonical = format!(
            "{MEASUREMENT_DOMAIN}\nverity 1 sha256 {BLOCK} {BLOCK} {n} {n} {root} {salt}\nbase {b} {l}\n",
            n = self.data_blocks,
            root = self.root_hash,
            salt = self.salt,
            b = self.base_block,
            l = self.base_len,
        );
        Sha256::digest(canonical.as_bytes()).into()
    }

    /// Bytes the whole image occupies: the data blocks plus the hash tree.
    #[must_use]
    pub fn size_bytes(&self) -> u64 {
        (self.data_blocks + hash_tree_blocks(self.data_blocks)) * BLOCK
    }

    /// Byte offset of the gzipped ext4 base within the data blocks.
    #[must_use]
    pub fn base_offset(&self) -> u64 {
        self.base_block * BLOCK
    }
}

impl Image {
    /// `_image.<arch>` from a config document, validated.
    pub fn from_config(config: &[u8], arch: Arch) -> Result<Image, Error> {
        let doc: Value = serde_json::from_slice(config).map_err(Error::Document)?;
        let entry = doc
            .get("_image")
            .and_then(|i| i.get(arch.as_str()))
            .ok_or(Error::NoEntry(arch))?;
        let image: Image = serde_json::from_value(entry.clone()).map_err(Error::Entry)?;
        image.validate().map_err(Error::Invalid)?;
        Ok(image)
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.url.is_valid() {
            return Err("url must be a non-empty http(s):// URL (or list), printable ASCII");
        }
        self.table.validate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use serde_json::json;

    const ROOT: &str = "4d2ea4e1b2d8a07f2fbc6e5d2f2f6a1c3c5b8f8b7c6d5e4f3a2b1c0d9e8f7a6b";

    fn entry(url: Value, root: &str, salt: &str, n: u64, b: u64, l: u64) -> Result<Image, Error> {
        let doc = json!({ "_image": { "x86_64": { "url": url, "root_hash": root, "salt": salt,
            "data_blocks": n, "base_block": b, "base_len": l } } });
        Image::from_config(doc.to_string().as_bytes(), Arch::X86_64)
    }

    #[test]
    fn parses_and_sizes() {
        let img = entry(json!("https://h/i"), ROOT, "6c6f636b", 300, 290, 5000).unwrap();
        assert_eq!(img.url.0, ["https://h/i"]);
        assert_eq!(img.table.base_offset(), 290 * 4096);
        // 300 data blocks -> 3 level-0 hash blocks -> 1 top block.
        assert_eq!(img.table.size_bytes(), (300 + 3 + 1) * 4096);
    }

    /// Verifiers recompute this from a release's image.json, so the value is part of the contract.
    /// The URL is not measured; every table field is.
    #[test]
    fn measurement_is_pinned() {
        let m = |url, salt, b| {
            let img = entry(url, ROOT, salt, 300, b, 5000).unwrap();
            hex(&img.table.measurement())
        };
        let want = "304ff8a814279088eb31d84837e48a8c3468024e77702a5886cf013843d5e74c";
        assert_eq!(m(json!("https://h/i"), "6c6f636b", 290), want);
        assert_eq!(
            m(json!(["https://a/i", "https://b/i"]), "6c6f636b", 290),
            want
        );
        assert_ne!(m(json!("https://h/i"), "6c6f636c", 290), want);
        assert_ne!(m(json!("https://h/i"), "6c6f636b", 289), want);
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn rejects_table_injection_and_bad_bounds() {
        let u = || json!("http://h/i");
        // A space would add a dm table parameter.
        assert!(entry(u(), &format!("{ROOT} 1"), "00", 3, 1, 1).is_err());
        assert!(entry(u(), &ROOT.to_uppercase(), "00", 3, 1, 1).is_err());
        assert!(entry(u(), ROOT, "0 0", 3, 1, 1).is_err());
        assert!(entry(u(), ROOT, "000", 3, 1, 1).is_err());
        assert!(entry(u(), ROOT, "00", 3, 3, 1).is_err());
        assert!(entry(u(), ROOT, "00", 0, 0, 1).is_err());
        assert!(entry(u(), ROOT, "00", u64::MAX, 1, 1).is_err());
        assert!(entry(u(), ROOT, "00", 3, u64::MAX, 1).is_err());
        assert!(entry(json!([]), ROOT, "00", 3, 1, 1).is_err());
        assert!(entry(json!("ftp://h/i"), ROOT, "00", 3, 1, 1).is_err());
        assert!(entry(u(), ROOT, "00", 3, 1, 1).is_ok());
        let none = Image::from_config(b"{\"other\":1}", Arch::X86_64);
        assert!(matches!(none, Err(Error::NoEntry(Arch::X86_64))));
    }

    /// An entry serializes back to the flat wire form.
    #[test]
    fn roundtrips() {
        let img = entry(json!("https://h/i"), ROOT, "00", 3, 1, 1).unwrap();
        assert_eq!(
            serde_json::to_value(&img).unwrap(),
            json!({ "url": "https://h/i", "root_hash": ROOT, "salt": "00",
                "data_blocks": 3, "base_block": 1, "base_len": 1 })
        );
    }
}
