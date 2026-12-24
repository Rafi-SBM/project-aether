.PHONY: check test build

check:
	cargo fmt --check
	cargo clippy --all-targets --all-features -- -D warnings

test:
	cargo test

build:
	cargo build --release
