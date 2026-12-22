# common

Part of [Lock.Boot](https://github.com/lockboot). Everything that understands a lockboot format or
makes a trust decision lives here once, for the stages, the command line tool, and verifiers outside
the chain. Code that touches firmware, the kernel, the TPM or a disk stays in its stage. The
libraries are `no_std` + `alloc` (except `lockboot-bootdisk`); consumers pin a commit by `rev` with a `version` guard, as they do
vaportpm.

## Crates

| Crate | What | Used by |
|---|---|---|
| `lockboot-http` | HTTP/1.1 client with TLS 1.3 (rustls's `no_std` unbuffered client, RustCrypto provider, webpki-roots; no TLS 1.2 compiled in). The caller supplies the transport (`Connector` / `Stream`) and the clock. `get` follows up to 5 redirects and requires 2xx; `get_into` streams the body to a `Sink`. Feature `std` adds a `std::net` connector and the system clock. | stage0 (EFI_DNS4 + EFI_TCP4, UEFI clock, TPM randomness), stage1 and stage2 (`std::net`, system clock) |
| `lockboot-sign` | Domain-separated ed25519 signatures over `sha256(tag) \|\| sha256(message)`: sign, verify, verify from a digest. One tag per role, so a signature for one role is invalid in every other. | stage0, stage1, `lockboot-cli` |
| `lockboot-metadata` | The `_stage1` / `_stage2` user-data: wire types, validation, the signed-manifest resolution loop, and payload admission by pin or signature. The caller supplies the fetches. | stage0, stage1, `lockboot-cli` |
| `lockboot-userdata` | An instance's user-data from its cloud's metadata service: EC2, GCP, Azure, Alibaba Cloud. | stage0, stage1 |
| `lockboot-bootdisk` | Which disk Lock.Boot booted from (Linux, `std`): stage1 attests it, stage2 partitions it. | stage1, stage2 |
| `lockboot-image` | stage2's detached runtime image: the `_image` table, its PCR 14 measurement, and its dm-verity hash tree. | stage2, `lockboot-cli` |
| `lockboot-cli` | The command line tool (below). | people, release scripts, boot tests |

Transport security does not admit anything: the stages admit every fetched binary by its pinned
sha256 or ed25519 signature, whichever host served it. TLS lets them fetch from HTTPS-only hosts
(GitHub release assets).

## `lockboot-cli`

For everything in the lockboot formats that is not tied to a platform; a static binary, no network.
`lockboot-cli help <command>` has the details.

| Command | Does |
|---|---|
| `keygen`, `sign`, `verify-sig` | ed25519 release keys, and detached signatures for one signing role |
| `manifest`, `user-data` | one signed release manifest for both hops, and the operator document that points at it |
| `image measure`, `image verify` | a detached image's PCR 14 measurement; check a whole image against its `image.json` |
| `create`, `modify`, `validate` | a self-hosted deployment directory with mirrors; strictly check a user-data document or manifest |
| `schema` | the user-data's JSON Schema ([`schema/user-data.schema.json`](schema/user-data.schema.json)), for editors and other tools |

## Building

`make build-x86_64` / `make build-aarch64` build `lockboot-cli` for that host.

`make ci` (fmt-check, clippy, host tests, and a `no_std` check for `x86_64-unknown-uefi` and
`aarch64-unknown-uefi`, plus `wasm32-unknown-unknown` for the format crates), in the shared
`lockboot:build` image like the other repos.

## License

Apache-2.0 OR MIT, at your option.
