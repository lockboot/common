// SPDX-License-Identifier: MIT OR Apache-2.0

//! Which disk Lock.Boot booted from, on Linux. stage1 attests this disk's GPT and identity, and
//! stage2 partitions and encrypts it, so both must pick the same one.
//!
//! In order of confidence, failing on any ambiguity rather than guessing:
//!
//! 1. the disk carrying the lockboot **data** partition (a prior boot made it; it identifies the
//!    disk whatever else is attached);
//! 2. otherwise the one disk with an **EFI System Partition** (the first boot).

use anyhow::{bail, Context, Result};
use std::fs::{self, File};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

/// EFI System Partition type GUID.
pub const ESP_TYPE_GUID: &str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
/// The type GUID of stage2's encrypted data partition.
pub const DATA_TYPE_GUID: &str = "1c8f6b2d-af5e-4d3b-9c4f-2b3c4d5e6f70";

/// The largest partition entry array read, 16x the usual 128 entries of 128 bytes.
const MAX_ENTRIES: usize = 256 * 1024;

/// The boot disk's device node.
pub fn find() -> Result<PathBuf> {
    find_in(Path::new("/sys/block"), Path::new("/dev"))
}

fn find_in(sys_block: &Path, dev: &Path) -> Result<PathBuf> {
    let (esp_type, data_type) = (on_disk(ESP_TYPE_GUID), on_disk(DATA_TYPE_GUID));
    let mut data = Vec::new();
    let mut esp = Vec::new();
    for name in whole_disks(sys_block)? {
        let path = dev.join(&name);
        // No GPT, or not readable: not the boot disk.
        let Ok(types) = partition_types(&sys_block.join(&name), &path) else {
            continue;
        };
        if types.contains(&data_type) {
            data.push(path);
        } else if types.contains(&esp_type) {
            esp.push(path);
        }
    }
    match (data.len(), esp.len()) {
        (1, _) => Ok(data.remove(0)),
        (0, 1) => Ok(esp.remove(0)),
        (0, 0) => bail!("no lockboot boot disk found (no data partition, no ESP)"),
        (0, n) => bail!("{n} disks have an ESP -- cannot identify the boot disk"),
        (n, _) => bail!("{n} disks carry the lockboot data partition -- refusing to guess"),
    }
}

/// Names under /sys/block, less the kinds that are never the boot disk.
fn whole_disks(sys_block: &Path) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(sys_block).with_context(|| format!("read {}", sys_block.display()))? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if !["loop", "ram", "sr", "dm-", "md", "zram", "fd", "nbd"]
            .iter()
            .any(|p| name.starts_with(p))
        {
            out.push(name);
        }
    }
    Ok(out)
}

/// The type GUIDs in a disk's primary GPT, as stored on disk (unused entries are all zero).
fn partition_types(sys: &Path, dev: &Path) -> Result<Vec<[u8; 16]>> {
    let sector: u64 = fs::read_to_string(sys.join("queue/logical_block_size"))?
        .trim()
        .parse()?;
    let f = File::open(dev)?;
    let mut hdr = [0u8; 92];
    f.read_exact_at(&mut hdr, sector)?;
    if &hdr[..8] != b"EFI PART" {
        bail!("no GPT");
    }
    let u32_at = |at: usize| u32::from_le_bytes(hdr[at..at + 4].try_into().unwrap()) as usize;
    let entry_lba = u64::from_le_bytes(hdr[72..80].try_into().unwrap());
    let (count, size) = (u32_at(80), u32_at(84));
    let len = count
        .checked_mul(size)
        .filter(|&n| size >= 16 && n <= MAX_ENTRIES)
        .context("bad GPT entry array")?;
    let mut entries = vec![0u8; len];
    let at = entry_lba.checked_mul(sector).context("bad GPT entry LBA")?;
    f.read_exact_at(&mut entries, at)?;
    Ok(entries
        .chunks_exact(size)
        .map(|e| e[..16].try_into().unwrap())
        .collect())
}

/// A GUID's on-disk bytes: the first three fields are little-endian.
fn on_disk(guid: &str) -> [u8; 16] {
    let hex: Vec<u8> = guid.bytes().filter(|b| *b != b'-').collect();
    let mut g: [u8; 16] = std::array::from_fn(|i| {
        let digit = |c: u8| (c as char).to_digit(16).expect("a GUID constant") as u8;
        digit(hex[2 * i]) << 4 | digit(hex[2 * i + 1])
    });
    g[..4].reverse();
    g[4..6].reverse();
    g[6..8].reverse();
    g
}

#[cfg(test)]
mod tests {
    use super::*;

    const OTHER: &str = "0b7e5a1c-9f4d-4c2a-8b3e-1a2b3c4d5e6f";

    #[test]
    fn guid_byte_order() {
        // The spelled-out bytes stage1 used before this crate.
        assert_eq!(
            on_disk(ESP_TYPE_GUID),
            [
                0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e,
                0xc9, 0x3b
            ]
        );
        assert_eq!(
            on_disk(DATA_TYPE_GUID),
            [
                0x2d, 0x6b, 0x8f, 0x1c, 0x5e, 0xaf, 0x3b, 0x4d, 0x9c, 0x4f, 0x2b, 0x3c, 0x4d, 0x5e,
                0x6f, 0x70
            ]
        );
    }

    /// Fake /sys/block and /dev holding `disks`: (name, sector size, partition types; none = no GPT).
    fn find_among(case: &str, disks: &[(&str, usize, &[&str])]) -> Result<String> {
        let root = std::env::temp_dir().join(format!("bootdisk-{}-{case}", std::process::id()));
        let (sys, dev) = (root.join("sys"), root.join("dev"));
        fs::create_dir_all(&dev)?;
        for (name, sector, types) in disks {
            fs::create_dir_all(sys.join(name).join("queue"))?;
            fs::write(
                sys.join(name).join("queue/logical_block_size"),
                format!("{sector}\n"),
            )?;
            let mut img = vec![0u8; sector * 2 + 128 * 128];
            if !types.is_empty() {
                let h = &mut img[*sector..];
                h[..8].copy_from_slice(b"EFI PART");
                h[72..80].copy_from_slice(&2u64.to_le_bytes());
                h[80..84].copy_from_slice(&128u32.to_le_bytes());
                h[84..88].copy_from_slice(&128u32.to_le_bytes());
                for (i, t) in types.iter().enumerate() {
                    img[sector * 2 + i * 128..][..16].copy_from_slice(&on_disk(t));
                }
            }
            fs::write(dev.join(name), img)?;
        }
        let found = find_in(&sys, &dev);
        fs::remove_dir_all(&root)?;
        Ok(found?.file_name().unwrap().to_string_lossy().into_owned())
    }

    #[test]
    fn picks_the_boot_disk() {
        let esp: &[&str] = &[ESP_TYPE_GUID];
        let used: &[&str] = &[ESP_TYPE_GUID, OTHER, DATA_TYPE_GUID];
        let ok = |case, disks: &[_]| find_among(case, disks).unwrap();
        // First boot: the one ESP, past blank, foreign and never-the-boot-disk devices.
        let first = [
            ("nvme0n1", 512, esp),
            ("nvme1n1", 512, &[][..]),
            ("sda", 512, &[OTHER][..]),
            ("loop0", 512, esp),
        ];
        assert_eq!(ok("first", &first), "nvme0n1");
        assert_eq!(ok("4k", &[("sda", 4096, esp)]), "sda");
        // Later boots: the data partition wins over another bootable disk.
        assert_eq!(
            ok("later", &[("nvme0n1", 512, esp), ("nvme1n1", 512, used)]),
            "nvme1n1"
        );
        // Ambiguous or absent: an error.
        assert!(find_among("two-esp", &[("a", 512, esp), ("b", 512, esp)]).is_err());
        assert!(find_among("two-data", &[("a", 512, used), ("b", 512, used)]).is_err());
        assert!(find_among("none", &[("a", 512, &[OTHER])]).is_err());
    }
}
