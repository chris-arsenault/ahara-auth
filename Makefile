.PHONY: ci fmt fmt-check lint test terraform-fmt terraform-fmt-check build

ci: lint fmt-check test terraform-fmt-check

fmt:
	cd backend && cargo fmt
	terraform fmt -recursive infrastructure/terraform

fmt-check:
	cd backend && cargo fmt -- --check

lint:
	cd backend && cargo clippy --workspace --all-targets -- -D warnings -W clippy::cognitive_complexity

test:
	cd backend && cargo test --workspace

terraform-fmt:
	terraform fmt -recursive infrastructure/terraform

terraform-fmt-check:
	terraform fmt -check -recursive infrastructure/terraform

build:
	cd backend && cargo lambda build --release
