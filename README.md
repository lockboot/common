# common

Part of [Lock.Boot](https://github.com/lockboot). Shared crates for the chain, so stage0 and stage1
(and their tooling) carry one copy of code they both measure into their binaries instead of two.
Each crate is `no_std` + `alloc`; consumers pin a release commit by `rev` with a `version` guard,
as they do vaportpm.

## License

Apache-2.0 OR MIT, at your option.
