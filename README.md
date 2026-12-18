# common

Part of [Lock.Boot](https://github.com/lockboot). Shared crates for the chain, so stage0 and stage1
(and their tooling) carry one copy of code they both measure into their binaries instead of two.
Each crate is `no_std` + `alloc`; consumers pin a release commit by `rev` with a `version` guard,
as they do vaportpm.

## Crates

| Crate | What | Used by |
|---|---|---|
| `lockboot-http` | HTTP/1.1 client with TLS 1.3 (rustls's `no_std` unbuffered client, RustCrypto provider, webpki-roots; no TLS 1.2 compiled in). The caller supplies the transport (`Connector` / `Stream`) and the clock. `get` follows up to 5 redirects and requires 2xx. | stage0 (EFI_DNS4 + EFI_TCP4, UEFI clock, TPM randomness), stage1 (`std::net`, system clock) |

Transport security does not admit anything: the stages admit every fetched binary by its pinned
sha256 or ed25519 signature, whichever host served it. TLS lets them fetch from HTTPS-only hosts
(GitHub release assets).

## Building

`make ci` (fmt-check, clippy, host tests, and a `no_std` check for `x86_64-unknown-uefi` and
`aarch64-unknown-uefi`), in the shared `lockboot:build` image like the other repos.

## License

Apache-2.0 OR MIT, at your option.
