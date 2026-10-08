CODESIGN := codesign
CARGO := cargo
ARGS ?=
# Ad-hoc by default. A real identity (e.g. "Apple Development: ...") keeps the binaries' code
# signing identity the same across rebuilds, so e.g. keychain access granted to a guest (which
# the keychain sees as the host binary) sticks.
APPBOX_CODESIGN_IDENTITY ?= -
export APPBOX_CODESIGN_IDENTITY

.PHONY: build
build:
	$(CARGO) build

.PHONY: test
test:
	./scripts/cargo-test-signed.sh $(ARGS)

# Build --release for performance
.PHONY: example-%
example-%:
	$(CARGO) build --example $* --release  
	$(CODESIGN) --entitlements examples/entitlements.xml --force -s "$(APPBOX_CODESIGN_IDENTITY)" target/release/examples/$*
	RUST_BACKTRACE=1 RUST_LOG=info target/release/examples/$* $(ARGS)
