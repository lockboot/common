# common - shared crates for the Lock.Boot chain, and lockboot-cli.
#
#   make ci            fmt-check + clippy -D warnings + tests (host), then `cargo check` of every
#                      crate for the UEFI targets stage0 compiles them for, and of the format crates
#                      for wasm (the branch ruleset's `ci`).
#                      A check, not a build: built alone as libraries at opt-level 3, the RustCrypto
#                      crates' SIMD paths do not codegen for the soft-float UEFI targets; stage0 links
#                      them with LTO (codegen once, at link), and its CI builds them for real.
#   make build-<arch>  lockboot-cli for x86_64 or aarch64 hosts
#   make fmt-fix       apply rustfmt
#   make lock          generate Cargo.lock (first time)
#   make update-lock   re-lock the workspace's own crates after a version bump

all: ci

# ---- Shared build harness (docker images + DOCKER_RUN plumbing) ----
# Vendored byte-identically from stage0/build.mk (the canonical source) via the workspace
# `make sync-harness`; do not hand-edit. `make check-harness` guards against drift.
include build.mk

UEFI_TARGETS := x86_64-unknown-uefi aarch64-unknown-uefi
# The format crates (no I/O) also build for wasm, for verifiers outside the chain.
WASM_TARGET  := wasm32-unknown-unknown
WASM_CRATES  := -p lockboot-sign -p lockboot-metadata -p lockboot-image

# lockboot-cli: a static musl binary per host arch, build/<arch>/lockboot-cli. Built on its own, so
# no other crate's features leak into it.
.PHONY: build-x86_64 build-aarch64
build-x86_64 build-aarch64: build-%: docker-build-base
	mkdir -p build/$*
	$(DOCKER_RUN) $(DOCKER_SAMEUSER) $(BUILD_IMAGE) bash -c "\
		rustup target add $*-unknown-linux-musl && \
		cargo build --release --locked -p lockboot-cli --target $*-unknown-linux-musl && \
		cp -v target/$*-unknown-linux-musl/release/lockboot-cli build/$*/lockboot-cli"

.PHONY: ci fmt-fix lock update-lock
ci: docker-build-base
	$(DOCKER_RUN) $(DOCKER_SAMEUSER) $(BUILD_IMAGE) bash -c "\
		set -e; rustup target add $(UEFI_TARGETS) $(WASM_TARGET); \
		cargo fmt --all --check; \
		cargo clippy --workspace --all-targets --all-features --locked -- -D warnings; \
		cargo test --workspace --all-features --locked; \
		for t in $(UEFI_TARGETS); do echo \">> no_std check for \$$t\"; cargo check --workspace --exclude lockboot-cli --exclude lockboot-bootdisk --locked --target \$$t; done; \
		echo '>> no_std check for $(WASM_TARGET)'; cargo check $(WASM_CRATES) --locked --target $(WASM_TARGET)"

fmt-fix: docker-build-base
	$(DOCKER_RUN) $(DOCKER_SAMEUSER) $(BUILD_IMAGE) cargo fmt --all

lock: docker-build-base
	$(DOCKER_RUN) $(DOCKER_SAMEUSER) $(BUILD_IMAGE) cargo generate-lockfile

# Re-lock the workspace's own crates (after a version bump); every dependency stays as locked.
update-lock: docker-build-base
	$(DOCKER_RUN) $(DOCKER_SAMEUSER) $(BUILD_IMAGE) cargo update --workspace
