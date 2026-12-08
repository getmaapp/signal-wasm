# signal-wasm

Rust 2024 crate compiling libsignal Protocol and zkgroup to browser WebAssembly, with a TypeScript/React demo.

This file holds standing rules, one line each. No dates and no incident narrative. Detail lives in the runbook each rule names.

## Project Map

- `src/lib.rs` — public Rust/WASM API, validation, stores, error mapping and protocol operations.
- `tests/web.rs` — `wasm-bindgen-test` browser integration tests.
- `signal-wasm-demo/` — React, TypeScript and Vite consumer demo with IndexedDB persistence and Playwright tests.
- `scripts/check_rust_comments.py` — forbids comments in Rust source and test code.
- `scripts/release.py` — upstream resolution, release preparation and metadata consistency checks.
- `pkg/` — generated `wasm-pack` npm package; never hand-edit or commit it.
- `.github/workflows/` — Rust verification, upstream release preparation and protected npm publication.
- `RELEASE.md` — release automation and maintainer setup.
- `SECURITY_CHECKLIST.md` — mandatory security review checklist.

## Environment

- Use the Rust channel, components and target pinned in `rust-toolchain.toml`; do not substitute a host toolchain.
- Required release tools: Rust, `wasm-pack`, `protoc`, Node 24, npm and Python 3.11 or later.
- Use npm only for the demo; do not introduce pnpm, Yarn, Bun or a second lockfile format.
- Generate `pkg/` with `wasm-pack build --target web --scope getmaapp` before metadata checks or installing the demo's `file:../pkg` dependency.
- Agents never read, copy, print or write secret values, credentials, private keys or live environment files.

## Core Rules

1. Follow the Google Rust Style Guide, Rust Style Guide and Rust API Guidelines, subject to this file's explicit project overrides.
2. Unsafe Rust is denied; never weaken or bypass the crate's lint policy.
3. Comments and doc comments are forbidden in `.rs` source and tests; names and behaviour-focused tests carry the explanation.
4. Use `Result<T, JsValue>` and the shared error conversion path for failable WASM operations; never expose upstream error details in release builds.
5. Validate every externally supplied length, identifier, key and serialized record before allocation or protocol use.
6. Never use `unwrap`, `expect`, `panic`, `todo` or `unimplemented` on a runtime path; release panics abort and brick the WASM instance.
7. Preserve stable JavaScript error codes and ciphertext numeric values unless an intentional breaking release changes the public contract.
8. Use browser Web Crypto randomness through the configured `getrandom` backends; never add another randomness source.
9. Zeroise secret-bearing Rust buffers where ownership permits, and never claim that bytes exported to JavaScript can be erased.
10. Never log keys, plaintext, secret records or sensitive protocol state.
11. Keep public exported functions in `snake_case`, types in `PascalCase` and `pre_key` as two words at API boundaries.
12. Keep both libsignal dependencies on the same full upstream commit and keep the package version aligned to the upstream release.
13. Mirror upstream Rust version, edition and Cargo resolver through `scripts/release.py`, not isolated manual edits.
14. Preserve one-time pre-key consumption, Kyber anti-replay state, session archiving and sender-key removal semantics with behavioural tests.
15. Review `SECURITY_CHECKLIST.md` for every change affecting keys, randomness, errors, persistence or protocol behaviour.
16. Use British English in documentation, names and commit messages unless an upstream API or protocol term requires otherwise.

## Testing and Verification

- Run `python3 scripts/check_rust_comments.py` for every Rust change.
- Run `cargo fmt --all -- --check` and both host and `wasm32-unknown-unknown` strict Clippy commands before submission.
- Run `cargo test --locked --all-targets --all-features` and `wasm-pack test --headless --chrome` for protocol or API changes.
- Build the release package with `wasm-pack build --target web --scope getmaapp` before `python3 scripts/release.py check`.
- From `signal-wasm-demo/`, run `npm ci`, `npm run build` and `npm run lint` after changing the package or demo.
- Test names must state observable behaviour without comments; prefer real protocol flows over implementation-only assertions.
- Add regression coverage for boundary validation, error mapping, replay resistance, persistence and consumed-key handling when those behaviours change.
- Update `README.md`, `CHANGELOG.md` and security documentation when their described public behaviour or security posture changes.

## Dependencies and Generated Files

- Keep direct Rust dependencies exactly pinned and regenerate `Cargo.lock` through Cargo.
- Change libsignal pins, package versions and upstream toolchain metadata only through the release preparation flow.
- Keep demo dependency and lockfile changes together; install and build through npm rather than editing lockfiles manually.
- Never edit generated `pkg/` JavaScript, declarations or WebAssembly output.
- Do not commit Python caches, test output, browser traces, build logs or other local artefacts.

## Release

- Follow `RELEASE.md` for preparation, review, protected npm publication and GitHub releases.
- Use the preparation workflow for upstream updates; review upstream behavioural changes before merging its pull request.
- Publish only through GitHub OIDC trusted publishing with `npm-production` approval; never publish from a local machine or add an npm token.
- Keep release automation idempotent and verify npm propagation before creating the GitHub release.
- Do not hand-edit generated package files or create speculative tags and prereleases.

## Shell and Git

- Use dedicated Read, Grep, Glob, Write and Edit tools where available; never use Python, Node, `sed` or shell redirection for source edits.
- Stage explicit file paths only; no `git add .`, `git add -A`, directory globs or `git commit -a`.
- No history rewrites, forced pushes, destructive cleanup or branch mutation unless the owner explicitly directs the operation.
- Subagents never commit or push; the lead reviews and stages their work.
- Keep unrelated files and failures untouched; report them instead of expanding the change.

## Agent Guardrails

- Replicate established in-repository patterns before introducing a new abstraction.
- Keep changes narrowly scoped to the requested behaviour while completing all coupled metadata and documentation updates.
- Verify the actual browser or npm consumer path, not only Rust imports or compilation.
- Treat generated output, upstream tags and registry state as external inputs and handle annotated tags, propagation delay and repeat runs correctly.
- When a change alters a rule, command, structure or workflow described here, update this file in the same change.
- Follow Conventional Commits for commit messages.
