// SPDX-License-Identifier: MIT OR Apache-2.0

//! `lockboot-cli`: the tool for everything in Lock.Boot's file formats that is not tied to a
//! platform. Keys and domain-separated signatures, release manifests, operator user-data, and
//! detached runtime images. It uses the crates the stages themselves use, so what it emits is
//! exactly what they accept.
//!
//! `create` + `modify` serve the self-hosted layout: they sign (or hash) the UKI + stage2 for an
//! architecture, compose mirror URL lists from repeated `--base-url`, and emit an upload-ready
//! directory plus a merged `user-data.json` carrying `_stage1` (the UKI hop, admitted by stage0) and
//! `_stage2` (the payload hop, admitted by stage1).
//!
//! `manifest` + `user-data` serve the release-manifest layout: an app release carries one
//! `manifest.json` naming both hops (`_stage1`: the UKI, `_stage2`: the stage2 payload, optionally
//! `_image`: a detached runtime image) plus its own keys, signed once per hop's domain; the
//! operator's user-data only points both hops at it.

use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use lockboot_image::{Checker, Image, Table};
use lockboot_metadata::{ArchConfig, Entry, ManifestRef, Payload, StageConfig, UrlList, UserData};
use lockboot_sign::{pem_from_seed, pubkey_b64_from_seed, sha256_hex, Domain, Signed};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "lockboot-cli",
    version,
    about = "Lock.Boot keys, signatures, release manifests, user-data and runtime images."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate an ed25519 release key (PKCS#8 PEM) and print its base64 public key.
    Keygen(KeygenArgs),
    /// Sign one file for a signing domain (low-level; used by the build/test tooling).
    Sign(SignArgs),
    /// Verify a detached signature for a signing domain.
    VerifySig(VerifySigArgs),
    /// Detached runtime images (`mkruntime.sh --detached`).
    #[command(subcommand)]
    Image(ImageCmd),
    /// Sign/pin the UKI and stage2 for one arch, compose mirror URLs, emit into --out.
    Create(CreateArgs),
    /// Check a user-data document or manifest: the admission rules, and keys the stages would ignore.
    Validate {
        /// A user-data.json file, or a directory containing one.
        path: PathBuf,
    },
    /// Print the JSON Schema of the user-data, for editors and other tools.
    Schema,
    /// Edit an existing deployment's user-data.json: add/remove mirror base URLs.
    Modify(ModifyArgs),
    /// Compose one release manifest naming both hops (and any detached image), signed for both.
    Manifest(ManifestArgs),
    /// Emit operator user-data pointing both hops at one release manifest.
    UserData(UserDataArgs),
}

#[derive(Args)]
struct ManifestArgs {
    /// `ARCH=URL@SOURCE` (repeatable): the stage1 UKI, `_stage1.<arch>.payload`. SOURCE is a file
    /// to hash, or `sha256:<hex>`.
    #[arg(long = "stage1", required = true)]
    stage1: Vec<String>,
    /// `ARCH=URL@SOURCE` (repeatable): the stage2 payload, `_stage2.<arch>.payload`.
    #[arg(long = "stage2", required = true)]
    stage2: Vec<String>,
    /// `ARCH=URL@image.json` (repeatable): a detached runtime image, `_image.<arch>`: the table
    /// `mkruntime.sh --detached` writes, plus `url`.
    #[arg(long = "image")]
    image: Vec<String>,
    /// `KEY=FILE` (repeatable): set top-level KEY to the JSON in FILE (e.g. `app=app-config.json`).
    #[arg(long = "set")]
    set: Vec<String>,
    /// ed25519 PKCS#8 PEM: also write `<out>.stage1.sig` and `<out>.stage2.sig` (stage0 verifies
    /// the manifest under `stage1.manifest`, stage1 under `stage2.manifest`).
    #[arg(long)]
    key: Option<PathBuf>,
    /// Write the manifest here.
    #[arg(long)]
    out: PathBuf,
}

#[derive(Args)]
struct UserDataArgs {
    /// The release manifest's URL (repeatable: mirrors, tried in order). Each hop's signature is
    /// expected next to it, at `<url>.stage1.sig` / `<url>.stage2.sig`.
    #[arg(long = "manifest-url", required = true)]
    manifest_url: Vec<String>,
    /// File holding the release key's base64 public key (as `keygen --pub` writes it).
    #[arg(long = "pub")]
    pub_file: PathBuf,
    /// Architectures to emit (repeatable; default both).
    #[arg(long, value_parser = ["x86_64", "aarch64"])]
    arch: Vec<String>,
    /// Write the user-data here.
    #[arg(long)]
    out: PathBuf,
}

#[derive(Subcommand)]
enum ImageCmd {
    /// Print the PCR 14 measurement of an image, from its image.json.
    Measure {
        /// The table `mkruntime.sh --detached` writes (a manifest's `_image.<arch>` works too).
        table: PathBuf,
    },
    /// Check a whole image against its image.json: every data block and the stored hash tree.
    Verify {
        /// The table that pins the image.
        table: PathBuf,
        /// The image (rootfs.img).
        image: PathBuf,
    },
}

#[derive(Args)]
struct VerifySigArgs {
    /// Signing domain, as for `sign`.
    #[arg(long)]
    domain: String,
    /// File holding the base64 public key (as `keygen --pub` writes it).
    #[arg(long = "pub")]
    pub_file: PathBuf,
    /// The signed file.
    #[arg(long = "in")]
    input: PathBuf,
    /// The detached signature.
    #[arg(long)]
    sig: PathBuf,
}

#[derive(Args)]
struct KeygenArgs {
    /// Write the ed25519 PKCS#8 PEM private key here (created mode 0600).
    #[arg(long)]
    out: PathBuf,
    /// Also write the base64 public key here (the value pinned in `ed25519` metadata fields).
    #[arg(long = "pub")]
    pub_out: Option<PathBuf>,
}

#[derive(Args)]
struct SignArgs {
    /// Signing domain: one of stage1.uki / stage1.args / stage1.manifest /
    /// stage2.payload / stage2.args / stage2.manifest.
    #[arg(long)]
    domain: String,
    /// ed25519 PKCS#8 PEM private key.
    #[arg(long)]
    key: PathBuf,
    /// File to sign.
    #[arg(long = "in")]
    input: PathBuf,
    /// Write the detached signature here.
    #[arg(long)]
    out: PathBuf,
}

#[derive(Args)]
struct CreateArgs {
    #[arg(long, value_parser = ["x86_64", "aarch64"])]
    arch: String,
    /// The UKI (linux.efi) served for the _stage1 hop (admitted by stage0).
    #[arg(long)]
    uki: PathBuf,
    /// The stage2 payload served for the _stage2 hop (admitted by stage1).
    #[arg(long)]
    stage2: PathBuf,
    /// ed25519 PKCS#8 PEM. Given → sign both payloads and pin the pubkey (roll-forward);
    /// omitted → pin an exact sha256 of each.
    #[arg(long)]
    key: Option<PathBuf>,
    /// Mirror base URL (repeatable), http:// or https://; integrity is the pin, not the transport.
    /// URLs are composed as `<base>/<arch>/<file>`.
    #[arg(long = "base-url", required = true)]
    base_url: Vec<String>,
    /// Inline args for stage2: a JSON array of strings, e.g. '["--flag","v"]'.
    #[arg(long)]
    args: Option<String>,
    /// Serve --args as a signed remote blob (ed25519 mode) instead of inline.
    #[arg(long, requires = "key", requires = "args")]
    sign_args: bool,
    /// Wrap each payload in a signed manifest (requires --key): the operator doc pins
    /// `{"manifest":{url,ed25519}}` and the sha256-pinned payload + args ride inside the signed
    /// manifest, binding them under one signature (roll forward by re-signing the manifest).
    #[arg(long, requires = "key")]
    manifest: bool,
    /// Output directory (created if missing). user-data.json is merged across arches.
    #[arg(long)]
    out: PathBuf,
}

#[derive(Args)]
struct ModifyArgs {
    /// A user-data.json file, or a directory containing one.
    path: PathBuf,
    #[arg(long = "add-base-url")]
    add_base_url: Vec<String>,
    #[arg(long = "remove-base-url")]
    remove_base_url: Vec<String>,
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Keygen(a) => keygen(a),
        Cmd::Sign(a) => sign_file(a),
        Cmd::VerifySig(a) => verify_sig(a),
        Cmd::Image(ImageCmd::Measure { table }) => image_measure(&table),
        Cmd::Image(ImageCmd::Verify { table, image }) => image_verify(&table, &image),
        Cmd::Create(a) => create(a),
        Cmd::Validate { path } => validate(&path),
        Cmd::Schema => {
            print!("{SCHEMA}");
            Ok(())
        }
        Cmd::Modify(a) => modify(a),
        Cmd::Manifest(a) => manifest(a),
        Cmd::UserData(a) => user_data(a),
    }
}

/// Generate a random ed25519 key, write the PKCS#8 PEM (mode 0600), and print its base64 pubkey.
fn keygen(a: KeygenArgs) -> Result<()> {
    let seed = random_seed()?;
    let pubkey = pubkey_b64_from_seed(&seed);
    write_private(&a.out, pem_from_seed(&seed).as_bytes())?;
    if let Some(pub_path) = &a.pub_out {
        fs::write(pub_path, &pubkey).with_context(|| format!("writing {}", pub_path.display()))?;
    }
    println!("wrote {} (ed25519 private key, mode 0600)", a.out.display());
    println!("pubkey: {pubkey}");
    Ok(())
}

/// 32 cryptographically-random bytes from the kernel CSPRNG via `/dev/urandom` (std-only, so the
/// tool needs no C toolchain on the host).
fn random_seed() -> Result<[u8; 32]> {
    use std::io::Read;
    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .context("open /dev/urandom")?
        .read_exact(&mut seed)
        .context("read /dev/urandom")?;
    Ok(seed)
}

fn parse_domain(s: &str) -> Result<Domain> {
    s.parse().map_err(|e| anyhow!("--domain {s}: {e}"))
}

fn sign(pem: &str, domain: Domain, message: &[u8]) -> Result<Signed> {
    lockboot_sign::sign(pem, domain, message).map_err(|m| anyhow!(m))
}

/// The base64 public key in a file, as `keygen --pub` writes it.
fn read_pubkey(path: &Path) -> Result<String> {
    Ok(fs::read_to_string(path)
        .with_context(|| format!("reading {}", path.display()))?
        .trim()
        .to_string())
}

fn verify_sig(a: VerifySigArgs) -> Result<()> {
    let domain = parse_domain(&a.domain)?;
    let pubkey = read_pubkey(&a.pub_file)?;
    let bytes = fs::read(&a.input).with_context(|| format!("reading {}", a.input.display()))?;
    let sig = fs::read(&a.sig).with_context(|| format!("reading {}", a.sig.display()))?;
    lockboot_sign::verify(&pubkey, domain, &bytes, &sig)
        .map_err(|m| anyhow!("{}: {m}", a.input.display()))?;
    println!(
        "{}: valid [{}] sha256:{}",
        a.input.display(),
        domain.tag(),
        sha256_hex(&bytes)
    );
    Ok(())
}

/// An image's table, validated.
fn read_table(path: &Path) -> Result<Table> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let table: Table =
        serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    table
        .validate()
        .map_err(|m| anyhow!("{}: {m}", path.display()))?;
    Ok(table)
}

fn image_measure(table: &Path) -> Result<()> {
    let m = read_table(table)?.measurement();
    println!(
        "{}",
        m.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    Ok(())
}

fn image_verify(table_path: &Path, image: &Path) -> Result<()> {
    use std::io::Read;
    let table = read_table(table_path)?;
    let bad = |m: &str| anyhow!("{}: {m}", image.display());
    let mut check = Checker::new(&table).map_err(bad)?;
    let mut f = fs::File::open(image).with_context(|| format!("opening {}", image.display()))?;
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f
            .read(&mut buf)
            .with_context(|| format!("reading {}", image.display()))?;
        if n == 0 {
            break;
        }
        check.update(&buf[..n]).map_err(bad)?;
    }
    check.finish().map_err(bad)?;
    println!("{}: valid, root hash {}", image.display(), table.root_hash);
    Ok(())
}

/// Sign one file for `--domain` with `--key`, writing the detached signature to `--out`.
fn sign_file(a: SignArgs) -> Result<()> {
    let domain = parse_domain(&a.domain)?;
    let pem =
        fs::read_to_string(&a.key).with_context(|| format!("reading key {}", a.key.display()))?;
    let bytes = fs::read(&a.input).with_context(|| format!("reading {}", a.input.display()))?;
    let s = sign(&pem, domain, &bytes)?;
    fs::write(&a.out, &s.signature).with_context(|| format!("writing {}", a.out.display()))?;
    println!(
        "signed {} [{}] -> {} (pubkey {})",
        a.input.display(),
        domain.tag(),
        a.out.display(),
        s.pubkey_b64
    );
    Ok(())
}

/// Write `bytes` to `path`, creating it mode 0600 (private key material).
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    f.write_all(bytes)
        .with_context(|| format!("writing {}", path.display()))
}

fn compose_urls(bases: &[String], arch: &str, filename: &str) -> UrlList {
    UrlList(
        bases
            .iter()
            .map(|b| format!("{b}/{arch}/{filename}"))
            .collect(),
    )
}

/// Per-arch output context shared by the payload/manifest writers: where files land, and how their
/// URLs are composed.
struct ArchCtx<'a> {
    dir: &'a Path,
    arch: &'a str,
    bases: &'a [String],
}

/// Write `src`'s bytes into `<ctx.dir>/<filename>`, then either sign it (→ `.sig` + pinned
/// pubkey, ed25519 mode) or hash it (→ sha256 pin). Returns a [`Payload`] with its composed URL list.
fn build_payload(
    ctx: &ArchCtx,
    filename: &str,
    src: &Path,
    key_pem: Option<&str>,
    domain: Domain,
) -> Result<Payload> {
    let bytes = fs::read(src).with_context(|| format!("reading {}", src.display()))?;
    fs::write(ctx.dir.join(filename), &bytes)
        .with_context(|| format!("writing {}/{filename}", ctx.dir.display()))?;
    let url = compose_urls(ctx.bases, ctx.arch, filename);
    let (sha256, ed25519) = match key_pem {
        Some(pem) => {
            let s = sign(pem, domain, &bytes)?;
            fs::write(ctx.dir.join(format!("{filename}.sig")), &s.signature)?;
            (None, Some(s.pubkey_b64))
        }
        None => (Some(sha256_hex(&bytes)), None),
    };
    Ok(Payload {
        url,
        sha256,
        ed25519,
        sig_url: None,
        args: None,
        args_url: None,
        args_sig_url: None,
    })
}

/// Wrap a `payload` directly in an operator arch entry (direct admission — no manifest).
fn direct_entry(payload: Payload) -> ArchConfig {
    ArchConfig {
        entry: Entry::Payload(payload),
        resolved_manifests: Vec::new(),
    }
}

/// Wrap a `payload` in a **signed manifest** (a `<stage_key>` user-data fragment) written to
/// `<filename>.manifest.json` (+ `.sig`), and return an operator entry that pins
/// `{"manifest":{url,ed25519}}`. The verifier fetches + verifies the manifest and deep-merges it,
/// so the payload + args are bound under the single manifest signature.
fn wrap_manifest(
    ctx: &ArchCtx,
    stage_key: &str,
    filename: &str,
    payload: Payload,
    pem: &str,
    domain: Domain,
) -> Result<ArchConfig> {
    let arch = ctx.arch;
    let manifest = json!({ stage_key: { arch: { "payload": serde_json::to_value(&payload)? } } });
    let bytes = serde_json::to_vec_pretty(&manifest)?;
    let name = format!("{filename}.manifest.json");
    fs::write(ctx.dir.join(&name), &bytes)?;
    let s = sign(pem, domain, &bytes)?;
    fs::write(ctx.dir.join(format!("{name}.sig")), &s.signature)?;
    Ok(ArchConfig {
        entry: Entry::Manifest(ManifestRef {
            url: compose_urls(ctx.bases, ctx.arch, &name),
            ed25519: s.pubkey_b64,
            sig_url: None, // verifier defaults to <url>.sig (co-located)
            sha256: None,
        }),
        resolved_manifests: Vec::new(),
    })
}

fn create(a: CreateArgs) -> Result<()> {
    let bases: Vec<String> = a
        .base_url
        .iter()
        .map(|b| b.trim_end_matches('/').to_string())
        .collect();
    for b in &bases {
        if !(b.starts_with("http://") || b.starts_with("https://")) {
            bail!("--base-url must be http:// or https:// (integrity is the pin, not the transport): {b}");
        }
    }
    let arch_dir = a.out.join(&a.arch);
    fs::create_dir_all(&arch_dir).with_context(|| format!("creating {}", arch_dir.display()))?;

    let key_pem = a
        .key
        .as_ref()
        .map(|p| fs::read_to_string(p).with_context(|| format!("reading key {}", p.display())))
        .transpose()?;

    if a.sign_args && a.manifest {
        bail!("--sign-args is redundant with --manifest (the signed manifest already binds args)");
    }

    // In manifest mode the inner payload is sha256-pinned (the manifest signature covers it);
    // in direct mode the payload itself is signed with the key (or sha256-pinned when no key).
    let payload_key = if a.manifest { None } else { key_pem.as_deref() };
    let ctx = ArchCtx {
        dir: &arch_dir,
        arch: &a.arch,
        bases: &bases,
    };
    let uki_payload = build_payload(&ctx, "linux.efi", &a.uki, payload_key, Domain::Stage1Uki)?;
    let mut stage2_payload = build_payload(
        &ctx,
        "stage2",
        &a.stage2,
        payload_key,
        Domain::Stage2Payload,
    )?;

    // Args ride inside the stage2 payload: inline, or served as a separately-signed blob
    // (ed25519 direct mode). In manifest mode args are always inline (bound by the manifest sig).
    if let Some(args_json) = &a.args {
        let parsed: Vec<String> =
            serde_json::from_str(args_json).context("--args must be a JSON array of strings")?;
        if a.sign_args {
            let blob = serde_json::to_vec(&parsed)?;
            fs::write(arch_dir.join("args.json"), &blob)?;
            let pem = key_pem
                .as_deref()
                .expect("clap requires --key with --sign-args");
            let s = sign(pem, Domain::Stage2Args, &blob)?;
            fs::write(arch_dir.join("args.json.sig"), &s.signature)?;
            stage2_payload.args_url = Some(compose_urls(&bases, &a.arch, "args.json"));
        } else {
            stage2_payload.args = Some(parsed);
        }
    }

    let (uki_entry, stage2_entry) = if a.manifest {
        let pem = key_pem
            .as_deref()
            .expect("clap requires --key with --manifest");
        (
            wrap_manifest(
                &ctx,
                "_stage1",
                "linux.efi",
                uki_payload,
                pem,
                Domain::Stage1Manifest,
            )?,
            wrap_manifest(
                &ctx,
                "_stage2",
                "stage2",
                stage2_payload,
                pem,
                Domain::Stage2Manifest,
            )?,
        )
    } else {
        (direct_entry(uki_payload), direct_entry(stage2_payload))
    };

    // Fail early on a bad config.
    uki_entry
        .validate()
        .map_err(|m| anyhow!("_stage1 entry invalid: {m}"))?;
    stage2_entry
        .validate()
        .map_err(|m| anyhow!("_stage2 entry invalid: {m}"))?;

    let ud_path = a.out.join("user-data.json");
    merge_user_data(&ud_path, &a.arch, uki_entry, stage2_entry)?;
    let mode = match (a.manifest, key_pem.is_some()) {
        (true, _) => "ed25519 signed manifest",
        (false, true) => "ed25519 (signed)",
        (false, false) => "sha256 (pinned)",
    };
    println!(
        "wrote {} + {}/ artifacts [{mode}, {} mirror(s)]",
        ud_path.display(),
        a.arch,
        bases.len()
    );
    Ok(())
}

/// Merge one arch's `_stage1`/`_stage2` entries into `user-data.json` (creating it if absent),
/// preserving any other arch already present.
fn merge_user_data(path: &Path, arch: &str, uki: ArchConfig, stage2: ArchConfig) -> Result<()> {
    let mut doc: Value = if path.exists() {
        serde_json::from_str(&fs::read_to_string(path)?)
            .context("parsing existing user-data.json")?
    } else {
        Value::Object(Map::new())
    };
    let obj = doc
        .as_object_mut()
        .ok_or_else(|| anyhow!("user-data must be a JSON object"))?;
    set_arch(obj, "_stage1", arch, serde_json::to_value(&uki)?)?;
    set_arch(obj, "_stage2", arch, serde_json::to_value(&stage2)?)?;
    fs::write(path, format!("{}\n", serde_json::to_string_pretty(&doc)?))
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

fn set_arch(obj: &mut Map<String, Value>, stage_key: &str, arch: &str, entry: Value) -> Result<()> {
    let stage = obj
        .entry(stage_key)
        .or_insert_with(|| Value::Object(Map::new()));
    let smap = stage
        .as_object_mut()
        .ok_or_else(|| anyhow!("{stage_key} must be a JSON object"))?;
    smap.insert(arch.to_string(), entry);
    Ok(())
}

/// The JSON Schema of the user-data, for editors and tools that are not this one.
const SCHEMA: &str = include_str!("../../../schema/user-data.schema.json");

fn validate(path: &Path) -> Result<()> {
    let path = doc_path(path);
    let text = fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let doc: Value = serde_json::from_str(&text).context("parsing user-data JSON")?;
    let errors = check_document(&doc);
    if errors.is_empty() {
        println!("{}: valid", path.display());
        Ok(())
    } else {
        for e in &errors {
            eprintln!("  {e}");
        }
        bail!("{} invalid ({} problem(s))", path.display(), errors.len())
    }
}

/// Everything wrong with a user-data document or manifest: what the stages would reject, and what
/// they would silently ignore (a misspelled key), which is worse to find out at boot. The workload's
/// own top-level keys are not looked at.
fn check_document(doc: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    if doc.get("_stage1").is_none() && doc.get("_stage2").is_none() {
        errors.push("document has neither _stage1 nor _stage2".to_string());
    }
    for (key, value) in doc.as_object().into_iter().flatten() {
        match key.as_str() {
            "_stage1" | "_stage2" => {
                check_arches(key, value, &mut errors, |e: &ArchConfig| e.validate());
            }
            "_image" => check_arches(key, value, &mut errors, Image::validate),
            _ => {}
        }
    }
    errors
}

/// Check each architecture's entry under a top-level key.
fn check_arches<T: DeserializeOwned + Serialize>(
    key: &str,
    value: &Value,
    errors: &mut Vec<String>,
    validate: impl Fn(&T) -> Result<(), &'static str>,
) {
    let Some(arches) = value.as_object().filter(|a| !a.is_empty()) else {
        errors.push(format!(
            "{key}: must be an object with an x86_64 or aarch64 entry"
        ));
        return;
    };
    for (arch, entry) in arches {
        let at = format!("{key}.{arch}");
        if arch != "x86_64" && arch != "aarch64" {
            errors.push(format!("{at}: not an architecture (x86_64 or aarch64)"));
            continue;
        }
        let typed: T = match serde_json::from_value(entry.clone()) {
            Ok(t) => t,
            Err(e) => {
                errors.push(format!("{at}: {e}"));
                continue;
            }
        };
        if let Err(m) = validate(&typed) {
            errors.push(format!("{at}: {m}"));
        }
        // What the types took in, they write back out: a key that is gone was ignored.
        if let Ok(kept) = serde_json::to_value(&typed) {
            ignored_keys(&at, entry, &kept, errors);
        }
    }
}

/// Report the keys of `given` that are missing from `kept`.
fn ignored_keys(at: &str, given: &Value, kept: &Value, errors: &mut Vec<String>) {
    match (given, kept) {
        (Value::Object(given), Value::Object(kept)) => {
            for (k, v) in given {
                match kept.get(k) {
                    Some(kept) => ignored_keys(&format!("{at}.{k}"), v, kept, errors),
                    None if k == "payload" || k == "manifest" => {
                        errors.push(format!("{at}: has both payload and manifest; use one"));
                    }
                    // Written back empty: the types leave it out.
                    None if k == "resolved_manifests" && v == &json!([]) => {}
                    None => errors.push(format!("{at}.{k}: unknown key, would be ignored")),
                }
            }
        }
        (Value::Array(given), Value::Array(kept)) => {
            for (i, (g, k)) in given.iter().zip(kept).enumerate() {
                ignored_keys(&format!("{at}[{i}]"), g, k, errors);
            }
        }
        _ => {}
    }
}

fn modify(a: ModifyArgs) -> Result<()> {
    let path = doc_path(&a.path);
    let mut doc: Value = serde_json::from_str(
        &fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?,
    )
    .context("parsing user-data JSON")?;
    let adds: Vec<String> = a
        .add_base_url
        .iter()
        .map(|b| b.trim_end_matches('/').to_string())
        .collect();
    let rems: Vec<String> = a
        .remove_base_url
        .iter()
        .map(|b| b.trim_end_matches('/').to_string())
        .collect();
    let obj = doc
        .as_object_mut()
        .ok_or_else(|| anyhow!("user-data must be a JSON object"))?;
    for stage_key in ["_stage1", "_stage2"] {
        let Some(stage) = obj.get_mut(stage_key).and_then(|v| v.as_object_mut()) else {
            continue;
        };
        for (_arch, entry) in stage.iter_mut() {
            let Some(em) = entry.as_object_mut() else {
                continue;
            };
            // URL fields live inside the `payload` / `manifest` sub-object of the union entry.
            for variant in ["payload", "manifest"] {
                let Some(sub) = em.get_mut(variant).and_then(|v| v.as_object_mut()) else {
                    continue;
                };
                for field in ["url", "sig_url", "args_url", "args_sig_url"] {
                    if let Some(v) = sub.get_mut(field) {
                        *v = rewrite_urls(v, &adds, &rems)?;
                    }
                }
            }
        }
    }
    fs::write(&path, format!("{}\n", serde_json::to_string_pretty(&doc)?))?;
    println!(
        "updated {} (+{} / -{} mirror(s))",
        path.display(),
        adds.len(),
        rems.len()
    );
    Ok(())
}

/// Rewrite a url field (string or array): drop entries under any removed base, and append
/// `<add-base><path-suffix>` for each add base (suffix taken from the first entry). Collapses
/// back to a bare string when a single URL remains.
fn rewrite_urls(v: &Value, adds: &[String], rems: &[String]) -> Result<Value> {
    let mut list: Vec<String> = match v {
        Value::String(s) => vec![s.clone()],
        Value::Array(a) => a
            .iter()
            .filter_map(|x| x.as_str().map(String::from))
            .collect(),
        _ => bail!("url field must be a string or array of strings"),
    };
    let suffix = list.first().map(|u| url_path(u).to_string());
    list.retain(|u| !rems.iter().any(|b| u.starts_with(&format!("{b}/"))));
    if let Some(suffix) = suffix {
        for b in adds {
            let cand = format!("{b}{suffix}");
            if !list.contains(&cand) {
                list.push(cand);
            }
        }
    }
    Ok(if list.len() == 1 {
        Value::String(list.remove(0))
    } else {
        Value::Array(list.into_iter().map(Value::String).collect())
    })
}

/// The path portion of an http(s) URL, e.g. `http://cdn/x86_64/linux.efi` → `/x86_64/linux.efi`.
fn url_path(u: &str) -> &str {
    let after = u
        .strip_prefix("http://")
        .or_else(|| u.strip_prefix("https://"))
        .unwrap_or(u);
    match after.find('/') {
        Some(i) => &after[i..],
        None => "",
    }
}

/// Split `ARCH=REST` and check ARCH.
fn split_arch(spec: &str) -> Result<(&str, &str)> {
    let (arch, rest) = spec
        .split_once('=')
        .ok_or_else(|| anyhow!("{spec:?}: expected ARCH=..."))?;
    if arch != "x86_64" && arch != "aarch64" {
        bail!("{spec:?}: arch must be x86_64 or aarch64");
    }
    Ok((arch, rest))
}

/// Split `URL@SOURCE` at the last `@`.
fn split_source(spec: &str) -> Result<(&str, &str)> {
    spec.rsplit_once('@')
        .ok_or_else(|| anyhow!("{spec:?}: expected URL@SOURCE"))
}

/// `ARCH=URL@SOURCE` -> (arch, a sha256-pinned payload entry). SOURCE: `sha256:<hex>` or a file.
fn pinned_entry(spec: &str) -> Result<(String, Value)> {
    let (arch, rest) = split_arch(spec)?;
    let (url, source) = split_source(rest)?;
    let sha256 = match source.strip_prefix("sha256:") {
        Some(hex) => hex.to_ascii_lowercase(),
        None => sha256_hex(&fs::read(source).with_context(|| format!("reading {source}"))?),
    };
    let entry = direct_entry(Payload {
        url: UrlList(vec![url.to_string()]),
        sha256: Some(sha256),
        ed25519: None,
        sig_url: None,
        args: None,
        args_url: None,
        args_sig_url: None,
    });
    entry.validate().map_err(|m| anyhow!("{spec:?}: {m}"))?;
    Ok((arch.to_string(), serde_json::to_value(&entry)?))
}

/// Compose the release manifest and, with `--key`, sign it once per hop's domain.
fn manifest(a: ManifestArgs) -> Result<()> {
    let mut doc = Map::new();
    for (key, specs) in [("_stage1", &a.stage1), ("_stage2", &a.stage2)] {
        let mut per_arch = Map::new();
        for spec in specs {
            let (arch, entry) = pinned_entry(spec)?;
            per_arch.insert(arch, entry);
        }
        doc.insert(key.to_string(), Value::Object(per_arch));
    }
    if !a.image.is_empty() {
        let mut per_arch = Map::new();
        for spec in &a.image {
            let (arch, rest) = split_arch(spec)?;
            let (url, table) = split_source(rest)?;
            let img = Image {
                url: UrlList(vec![url.to_string()]),
                table: read_table(Path::new(table))?,
            };
            let img = serde_json::to_value(&img)?;
            per_arch.insert(arch.to_string(), img);
        }
        doc.insert("_image".into(), Value::Object(per_arch));
    }
    for spec in &a.set {
        let (key, file) = spec
            .split_once('=')
            .ok_or_else(|| anyhow!("--set {spec:?}: expected KEY=FILE"))?;
        if doc.contains_key(key) {
            bail!("--set {key}: already set");
        }
        let v: Value = serde_json::from_str(
            &fs::read_to_string(file).with_context(|| format!("reading {file}"))?,
        )
        .with_context(|| format!("parsing {file}"))?;
        doc.insert(key.to_string(), v);
    }
    let bytes = format!("{}\n", serde_json::to_string_pretty(&Value::Object(doc))?);
    fs::write(&a.out, &bytes).with_context(|| format!("writing {}", a.out.display()))?;
    println!("wrote {}", a.out.display());
    if let Some(key) = &a.key {
        let pem =
            fs::read_to_string(key).with_context(|| format!("reading key {}", key.display()))?;
        for (domain, suffix) in [
            (Domain::Stage1Manifest, "stage1.sig"),
            (Domain::Stage2Manifest, "stage2.sig"),
        ] {
            let s = sign(&pem, domain, bytes.as_bytes())?;
            let path = PathBuf::from(format!("{}.{suffix}", a.out.display()));
            fs::write(&path, &s.signature)
                .with_context(|| format!("writing {}", path.display()))?;
            println!(
                "signed [{}] -> {} (pubkey {})",
                domain.tag(),
                path.display(),
                s.pubkey_b64
            );
        }
    }
    Ok(())
}

/// The operator document: per hop, the manifest URL(s), that hop's signature URL(s) and the key.
fn user_data(a: UserDataArgs) -> Result<()> {
    let pubkey = read_pubkey(&a.pub_file)?;
    let arches = if a.arch.is_empty() {
        vec!["x86_64".to_string(), "aarch64".to_string()]
    } else {
        a.arch
    };
    let hop = |n: &str| -> StageConfig {
        let entry = || ArchConfig {
            entry: Entry::Manifest(ManifestRef {
                url: UrlList(a.manifest_url.clone()),
                ed25519: pubkey.clone(),
                sig_url: Some(UrlList(
                    a.manifest_url
                        .iter()
                        .map(|u| format!("{u}.{n}.sig"))
                        .collect(),
                )),
                sha256: None,
            }),
            resolved_manifests: Vec::new(),
        };
        StageConfig {
            x86_64: arches.iter().any(|x| x == "x86_64").then(entry),
            aarch64: arches.iter().any(|x| x == "aarch64").then(entry),
        }
    };
    // validate() below checks the emitted document against the admission rules.
    let ud = UserData {
        stage1: Some(hop("stage1")),
        stage2: Some(hop("stage2")),
    };
    fs::write(&a.out, format!("{}\n", serde_json::to_string_pretty(&ud)?))
        .with_context(|| format!("writing {}", a.out.display()))?;
    validate(&a.out)
}

fn doc_path(p: &Path) -> PathBuf {
    if p.is_dir() {
        p.join("user-data.json")
    } else {
        p.to_path_buf()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compose_and_url_path() {
        let l = compose_urls(
            &["http://a".into(), "http://b".into()],
            "x86_64",
            "linux.efi",
        );
        assert_eq!(
            l.0,
            vec!["http://a/x86_64/linux.efi", "http://b/x86_64/linux.efi"]
        );
        assert_eq!(url_path("http://cdn/x86_64/linux.efi"), "/x86_64/linux.efi");
        assert_eq!(url_path("https://h:8000/p/q"), "/p/q");
    }

    #[test]
    fn rewrite_urls_add_then_remove() {
        let v = Value::String("http://cdn1/x86_64/stage2".into());
        let v = rewrite_urls(&v, &["http://cdn2".into()], &[]).unwrap();
        assert_eq!(
            v,
            serde_json::json!(["http://cdn1/x86_64/stage2", "http://cdn2/x86_64/stage2"])
        );
        // removing back to one entry collapses to a bare string
        let v = rewrite_urls(&v, &[], &["http://cdn1".into()]).unwrap();
        assert_eq!(v, Value::String("http://cdn2/x86_64/stage2".into()));
    }

    #[test]
    fn create_sha256_roundtrips_through_validate() {
        let dir = std::env::temp_dir().join(format!("lockboot-cli-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let uki = dir.join("uki.bin");
        fs::write(&uki, b"fake uki").unwrap();
        let s2 = dir.join("s2.bin");
        fs::write(&s2, b"fake stage2").unwrap();
        let out = dir.join("out");

        create(CreateArgs {
            arch: "x86_64".into(),
            uki,
            stage2: s2,
            key: None,
            base_url: vec!["http://cdn1".into(), "http://cdn2".into()],
            args: None,
            sign_args: false,
            manifest: false,
            out: out.clone(),
        })
        .unwrap();

        // The emitted doc validates and re-parses into the shared type with both mirrors.
        validate(&out).unwrap();
        let ud: UserData =
            serde_json::from_str(&fs::read_to_string(out.join("user-data.json")).unwrap()).unwrap();
        let Entry::Payload(s2p) = ud.stage2.unwrap().x86_64.unwrap().entry else {
            panic!("expected payload")
        };
        assert_eq!(s2p.url.0.len(), 2);
        let Entry::Payload(ukip) = ud.stage1.unwrap().x86_64.unwrap().entry else {
            panic!("expected payload")
        };
        assert!(ukip.sha256.is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    /// PKCS#8 PEM for an ed25519 key with a fixed 32-byte seed (via the shared signer).
    fn test_pem() -> String {
        pem_from_seed(&[7u8; 32])
    }

    #[test]
    fn create_manifest_emits_verifiable_fragment() {
        let dir = std::env::temp_dir().join(format!("lockboot-cli-test-m-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("uki.bin"), b"fake uki").unwrap();
        fs::write(dir.join("s2.bin"), b"fake stage2").unwrap();
        fs::write(dir.join("key.pem"), test_pem()).unwrap();
        let out = dir.join("out");

        create(CreateArgs {
            arch: "x86_64".into(),
            uki: dir.join("uki.bin"),
            stage2: dir.join("s2.bin"),
            key: Some(dir.join("key.pem")),
            base_url: vec!["http://cdn1".into()],
            args: Some(r#"["--serve","0.0.0.0:8080"]"#.into()),
            sign_args: false,
            manifest: true,
            out: out.clone(),
        })
        .unwrap();

        // The operator doc pins a manifest (not an inline payload) for both hops.
        validate(&out).unwrap();
        let ud: UserData =
            serde_json::from_str(&fs::read_to_string(out.join("user-data.json")).unwrap()).unwrap();
        let Entry::Manifest(mref) = ud.stage2.unwrap().x86_64.unwrap().entry else {
            panic!("expected manifest")
        };

        // The emitted manifest verifies against the pinned key and is a _stage2 fragment whose
        // payload carries the sha256 pin + the (bound) args.
        let mbytes = fs::read(out.join("x86_64/stage2.manifest.json")).unwrap();
        let sig = fs::read(out.join("x86_64/stage2.manifest.json.sig")).unwrap();
        lockboot_sign::verify(&mref.ed25519, Domain::Stage2Manifest, &mbytes, &sig).unwrap();
        let frag: UserData = serde_json::from_slice(&mbytes).unwrap();
        let Entry::Payload(p) = frag.stage2.unwrap().x86_64.unwrap().entry else {
            panic!("expected payload")
        };
        assert!(p.sha256.is_some());
        assert_eq!(p.args.unwrap(), vec!["--serve", "0.0.0.0:8080"]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// `manifest` + `user-data`: one manifest naming both hops, a detached image and an app key,
    /// signed once per hop's domain; the operator doc points both hops at it.
    #[test]
    fn release_manifest_and_user_data() {
        let dir = std::env::temp_dir().join(format!("lockboot-cli-test-r-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("loader"), b"fake loader").unwrap();
        fs::write(dir.join("key.pem"), test_pem()).unwrap();
        let root = "ab".repeat(32);
        let table = json!({ "root_hash": root, "salt": "00", "data_blocks": 3, "base_block": 1,
            "base_len": 5 });
        fs::write(dir.join("image.json"), table.to_string()).unwrap();
        fs::write(dir.join("app.json"), br#"{"port":8080}"#).unwrap();
        let uki_sha = "11".repeat(32);
        let out = dir.join("manifest.json");
        let p = |f: &str| dir.join(f).display().to_string();

        manifest(ManifestArgs {
            stage1: vec![format!(
                "x86_64=https://h/linux-x86_64.efi@sha256:{uki_sha}"
            )],
            stage2: vec![format!(
                "x86_64=https://h/stage2-loader-x86_64@{}",
                p("loader")
            )],
            image: vec![format!(
                "x86_64=https://h/rootfs-x86_64.img@{}",
                p("image.json")
            )],
            set: vec![format!("app={}", p("app.json"))],
            key: Some(dir.join("key.pem")),
            out: out.clone(),
        })
        .unwrap();

        let bytes = fs::read(&out).unwrap();
        let doc: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(doc["_stage1"]["x86_64"]["payload"]["sha256"], uki_sha);
        assert_eq!(
            doc["_stage2"]["x86_64"]["payload"]["sha256"],
            sha256_hex(b"fake loader")
        );
        assert_eq!(
            doc["_image"]["x86_64"]["url"],
            "https://h/rootfs-x86_64.img"
        );
        assert_eq!(doc["_image"]["x86_64"]["root_hash"], root);
        assert_eq!(doc["_image"]["x86_64"]["data_blocks"], 3);
        assert_eq!(doc["app"]["port"], 8080);

        // One signature per hop's domain; neither verifies in the other role.
        let pk = pubkey_b64_from_seed(&[7u8; 32]);
        let s1 = fs::read(format!("{}.stage1.sig", out.display())).unwrap();
        let s2 = fs::read(format!("{}.stage2.sig", out.display())).unwrap();
        assert!(lockboot_sign::verify(&pk, Domain::Stage1Manifest, &bytes, &s1).is_ok());
        assert!(lockboot_sign::verify(&pk, Domain::Stage2Manifest, &bytes, &s2).is_ok());
        assert!(lockboot_sign::verify(&pk, Domain::Stage2Manifest, &bytes, &s1).is_err());

        fs::write(dir.join("release.pub.b64"), format!("{pk}\n")).unwrap();
        let ud = dir.join("user-data.json");
        user_data(UserDataArgs {
            manifest_url: vec!["https://h/manifest.json".into()],
            pub_file: dir.join("release.pub.b64"),
            arch: vec![],
            out: ud.clone(),
        })
        .unwrap();
        let doc: Value = serde_json::from_str(&fs::read_to_string(&ud).unwrap()).unwrap();
        for (hop, sig) in [("_stage1", "stage1"), ("_stage2", "stage2")] {
            for arch in ["x86_64", "aarch64"] {
                let m = &doc[hop][arch]["manifest"];
                assert_eq!(m["url"], "https://h/manifest.json");
                assert_eq!(m["sig_url"], format!("https://h/manifest.json.{sig}.sig"));
                assert_eq!(m["ed25519"], pk);
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// `validate` and the schema are two statements of the same rules: hold them to each other.
    #[test]
    fn validate_agrees_with_the_schema() {
        let schema: Value = serde_json::from_str(SCHEMA).unwrap();
        let validator = jsonschema::draft202012::new(&schema).unwrap();
        let sha = "ab".repeat(32);
        let key = pubkey_b64_from_seed(&[7u8; 32]);
        let payload = json!({ "url": "http://h/p", "sha256": sha });
        let manifest = json!({ "url": "http://h/m", "ed25519": key });
        let image = json!({ "url": "http://h/i", "root_hash": sha, "salt": "00ff",
            "data_blocks": 3, "base_block": 1, "base_len": 5 });
        // `base` with `key` set to `value` (or removed, for null).
        let with = |base: &Value, key: &str, value: Value| {
            let mut v = base.clone();
            match value {
                Value::Null => v.as_object_mut().unwrap().remove(key),
                _ => v.as_object_mut().unwrap().insert(key.into(), value),
            };
            v
        };
        let stage2 = |entry: Value| json!({ "_stage2": { "x86_64": entry } });
        let pay = |p: Value| stage2(json!({ "payload": p }));
        let man = |m: Value| stage2(json!({ "manifest": m }));
        let img = |i: Value| with(&pay(payload.clone()), "_image", json!({ "aarch64": i }));
        let signed = json!({ "url": ["http://h/p", "https://h/p"], "ed25519": key });
        let args = with(&signed, "args_url", json!("http://h/a"));

        let good = [
            pay(payload.clone()),
            pay(with(&payload, "args", json!(["a", "b c"]))),
            pay(with(&signed, "sig_url", json!("http://h/{sha256}.sig"))),
            pay(with(&args, "args_sig_url", json!(["http://h/s"]))),
            man(manifest.clone()),
            man(with(&manifest, "sha256", json!(sha.to_uppercase()))),
            json!({ "_stage1": { "aarch64": { "manifest": manifest } }, "app": { "_any": [1] } }),
            stage2(json!({ "payload": payload, "resolved_manifests": [manifest] })),
            img(image.clone()),
        ];
        let bad = [
            json!({ "app": 1 }),
            json!({ "_stage2": {} }),
            json!({ "_stage2": { "x86-64": { "payload": payload } } }),
            stage2(json!({})),
            stage2(json!({ "payload": payload, "manifest": manifest })),
            stage2(json!({ "payload": payload, "note": 1 })),
            stage2(json!({ "payload": payload, "resolved_manifests": [{ "url": "http://h/m" }] })),
            pay(with(&payload, "arg", json!(["typo"]))),
            pay(with(&payload, "args", json!("not a list"))),
            pay(with(&payload, "url", json!([]))),
            pay(with(&payload, "url", json!("ftp://h/p"))),
            pay(with(&payload, "url", json!("http://h/a b"))),
            pay(with(&payload, "url", Value::Null)),
            pay(with(&payload, "sha256", json!("abcd"))),
            pay(with(&payload, "sha256", Value::Null)),
            pay(with(&payload, "ed25519", json!(key))),
            pay(with(&payload, "args_url", json!("http://h/a"))),
            pay(with(&signed, "args_sig_url", json!("http://h/s"))),
            pay(with(&signed, "ed25519", json!("AAAA"))),
            man(with(&manifest, "ed25519", Value::Null)),
            man(with(&manifest, "sha256", json!("zz"))),
            man(with(&manifest, "sha265", json!(sha))),
            img(with(&image, "root_hash", json!(sha.to_uppercase()))),
            img(with(&image, "salt", json!("0"))),
            img(with(&image, "url", json!("h/i"))),
            img(with(&image, "url", Value::Null)),
            img(with(&image, "data_blocks", json!(0))),
            img(with(&image, "base_len", json!(-1))),
            img(with(&image, "size", json!(1))),
            with(&pay(payload.clone()), "_image", json!({})),
        ];
        for doc in good.iter().chain(schema["examples"].as_array().unwrap()) {
            assert_eq!(check_document(doc), Vec::<String>::new(), "{doc}");
            assert!(validator.is_valid(doc), "schema rejects {doc}");
        }
        for doc in &bad {
            assert!(!check_document(doc).is_empty(), "validate accepts {doc}");
            assert!(!validator.is_valid(doc), "schema accepts {doc}");
        }
        // A schema cannot relate two numbers: only `validate` knows the base must fit.
        let outside = img(with(&image, "base_block", json!(3)));
        assert!(validator.is_valid(&outside) && !check_document(&outside).is_empty());
    }

    #[test]
    fn validate_names_the_key() {
        let doc = json!({ "_stage2": { "x86-64": {}, "aarch64": { "payload": {
            "url": "http://h/p", "sha256": "ab".repeat(32), "arg": [] } } } });
        assert_eq!(
            check_document(&doc),
            [
                "_stage2.aarch64.payload.arg: unknown key, would be ignored",
                "_stage2.x86-64: not an architecture (x86_64 or aarch64)",
            ]
        );
    }
}
