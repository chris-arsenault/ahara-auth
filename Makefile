.PHONY: ci fmt fmt-check lint test edge-test frontend-check terraform-fmt terraform-fmt-check build

ci: lint fmt-check test edge-test frontend-check terraform-fmt-check

frontend-check:
	cd frontend && pnpm install --frozen-lockfile && pnpm exec eslint . && pnpm exec tsc -b --noEmit && pnpm exec vitest run

edge-test:
	node --test edge/swapper.test.mjs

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
