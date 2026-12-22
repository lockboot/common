// SPDX-License-Identifier: MIT OR Apache-2.0

//! The dm-verity hash tree (format 1, sha256, 4096-byte blocks, no superblock) of an image.

use alloc::string::String;
use alloc::vec::Vec;

use sha2::{Digest, Sha256};

use crate::{Table, BLOCK};

const BLOCK_LEN: usize = BLOCK as usize;
const DIGEST_LEN: usize = 32;

/// Blocks in the hash tree over `data_blocks`: each level holds one digest per block of the level
/// below, up to a single top block. One data block needs no tree: its digest is the root.
#[must_use]
pub fn hash_tree_blocks(data_blocks: u64) -> u64 {
    let mut total = 0;
    let mut level = data_blocks;
    while level > 1 {
        level = level.div_ceil(BLOCK / DIGEST_LEN as u64);
        total += level;
    }
    total
}

/// Checks a whole image (data blocks, then hash tree) against its table, fed in pieces of any
/// size. Holds the hash tree in memory: under 1% of the image.
pub struct Checker {
    root_hash: String,
    data_blocks: u64,
    salted: Sha256,
    /// The current partial block.
    partial: Vec<u8>,
    blocks: u64,
    /// One digest per data block seen.
    digests: Vec<u8>,
    /// The bytes after the data blocks.
    tree: Vec<u8>,
}

impl Checker {
    /// A checker for the image `table` pins. The table must be valid.
    pub fn new(table: &Table) -> Result<Checker, &'static str> {
        table.validate()?;
        let mut salted = Sha256::new();
        for pair in table.salt.as_bytes().chunks_exact(2) {
            let hex = |c: u8| (c as char).to_digit(16).unwrap_or(0) as u8;
            salted.update([hex(pair[0]) << 4 | hex(pair[1])]);
        }
        Ok(Checker {
            root_hash: table.root_hash.clone(),
            data_blocks: table.data_blocks,
            salted,
            partial: Vec::with_capacity(BLOCK_LEN),
            blocks: 0,
            digests: Vec::new(),
            tree: Vec::new(),
        })
    }

    /// The next bytes of the image.
    pub fn update(&mut self, mut data: &[u8]) -> Result<(), &'static str> {
        while !data.is_empty() && self.blocks < self.data_blocks {
            let take = data.len().min(BLOCK_LEN - self.partial.len());
            self.partial.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.partial.len() == BLOCK_LEN {
                self.digests.extend_from_slice(&self.digest(&self.partial));
                self.partial.clear();
                self.blocks += 1;
            }
        }
        let room = hash_tree_blocks(self.data_blocks) * BLOCK - self.tree.len() as u64;
        if data.len() as u64 > room {
            return Err("the image is longer than its table says");
        }
        self.tree.extend_from_slice(data);
        Ok(())
    }

    /// Every byte was fed: does the image match, its data against the root hash and its stored tree
    /// against the data?
    pub fn finish(self) -> Result<(), &'static str> {
        if self.blocks != self.data_blocks
            || self.tree.len() as u64 != hash_tree_blocks(self.data_blocks) * BLOCK
        {
            return Err("the image is shorter than its table says");
        }
        // Levels bottom-up; the tree is stored top level first, so match it from its end.
        let mut digests = self.digests.clone();
        let mut stored = self.tree.as_slice();
        while digests.len() > DIGEST_LEN {
            digests.resize(digests.len().next_multiple_of(BLOCK_LEN), 0);
            let (above, level) = stored
                .split_at_checked(stored.len().wrapping_sub(digests.len()))
                .ok_or("the hash tree is malformed")?;
            if level != digests {
                return Err("the stored hash tree does not match the data");
            }
            stored = above;
            digests = digests
                .chunks_exact(BLOCK_LEN)
                .flat_map(|b| self.digest(b))
                .collect();
        }
        let root = |i: usize| self.root_hash.as_bytes().get(i).copied();
        let nibble = |n: u8| char::from_digit(u32::from(n), 16).map(|c| c as u8);
        let matches = digests
            .iter()
            .enumerate()
            .all(|(i, b)| root(2 * i) == nibble(b >> 4) && root(2 * i + 1) == nibble(b & 15));
        if digests.len() != DIGEST_LEN || !matches {
            return Err("the data does not match the root hash");
        }
        Ok(())
    }

    fn digest(&self, block: &[u8]) -> [u8; DIGEST_LEN] {
        self.salted.clone().chain_update(block).finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;

    /// (data blocks, tree blocks, root hash, sha256 of the tree) from cryptsetup 2.7.5's
    /// `veritysetup format --no-superblock --hash=sha256 --salt=6c6f636b --format=1`, over blocks
    /// that repeat their own index as 8 decimal digits. They cover zero to three tree levels.
    const VECTORS: [(u64, u64, &str, &str); 5] = [
        (
            1,
            0,
            "45fe7daf8cfcbdaef9452501bb670b51c82b4618565a90f529a8341d1a81c62c",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            128,
            1,
            "52ea5c0ff7055963ef9389cff370d18d1844e9f3318091de2fc8920dc5923a72",
            "4aa2a35fb7d090df1ba4992786c2f8f54bc3c427f8752cc7b140a0ab3bcb7b5c",
        ),
        (
            129,
            3,
            "23e368727c731750b0914abe43ae80e1b29ab57b5475f1d7998d19f8532b7e11",
            "5eaa3b2c8bec35f79e3a2158add64333f3945fe6ebe912681121f2cebbdeb254",
        ),
        (
            300,
            4,
            "e8fb451625a07797ca84e11f0e715c4c386c2e6463e75b1e0a7014943b0c28f4",
            "3250d5b26c137b3340f2cbdf210a4e1144b7183c65f35406c7e7b11a9a452f20",
        ),
        (
            16385,
            132,
            "f5f966977ef7099b6a9b18dd8fb885f1c3d870c862106f320ea7c6499f362862",
            "99514cfba83e5d121f9c8b01e2afd8fdf276af8df41ae652d1f51e58c48adc14",
        ),
    ];

    fn data(n: u64) -> Vec<u8> {
        (0..n)
            .flat_map(|i| format!("{i:08}").repeat(512).into_bytes())
            .collect()
    }

    fn table(n: u64, root: &str) -> Table {
        Table {
            root_hash: root.into(),
            salt: "6c6f636b".into(),
            data_blocks: n,
            base_block: 0,
            base_len: 1,
        }
    }

    /// A tree built by the plain textbook recursion, checked against veritysetup's bytes before it
    /// is used as a stored tree.
    fn tree(data: &[u8]) -> Vec<u8> {
        let hash = |b: &[u8]| -> [u8; 32] {
            Sha256::new()
                .chain_update(b"lock")
                .chain_update(b)
                .finalize()
                .into()
        };
        let mut level: Vec<u8> = data.chunks(4096).flat_map(hash).collect();
        let mut out = vec![];
        while level.len() > 32 {
            level.resize(level.len().next_multiple_of(4096), 0);
            out.splice(0..0, level.iter().copied());
            level = level.chunks(4096).flat_map(hash).collect();
        }
        out
    }

    fn check(t: &Table, image: &[u8], chunk: usize) -> Result<(), &'static str> {
        let mut c = Checker::new(t)?;
        for part in image.chunks(chunk) {
            c.update(part)?;
        }
        c.finish()
    }

    #[test]
    fn matches_veritysetup() {
        for (n, blocks, root, tree_sha) in VECTORS {
            let mut image = data(n);
            let tree = tree(&image);
            assert_eq!(hash_tree_blocks(n), blocks, "{n}");
            let sha: String = Sha256::digest(&tree)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(sha, tree_sha, "{n}");
            image.extend(tree);
            for chunk in [1000, 4096, 1 << 20] {
                assert_eq!(
                    check(&table(n, root), &image, chunk),
                    Ok(()),
                    "{n} by {chunk}"
                );
            }
        }
    }

    #[test]
    fn rejects_any_change() {
        let (n, _, root, _) = VECTORS[3];
        let mut image = data(n);
        image.extend(tree(&image));
        let t = table(n, root);
        let data_len = (n * BLOCK) as usize;
        // First and last data byte, then the top block, a leaf block and the zero padding.
        for at in [0, data_len - 1, data_len, data_len + 4096, image.len() - 1] {
            let mut bad = image.clone();
            bad[at] ^= 1;
            assert!(check(&t, &bad, 1 << 20).is_err(), "byte {at}");
        }
        assert!(check(&t, &image[..image.len() - 1], 4096).is_err());
        let mut long = image.clone();
        long.push(0);
        assert!(check(&t, &long, 4096).is_err());
        assert!(check(&table(n, VECTORS[2].2), &image, 4096).is_err());
    }
}
