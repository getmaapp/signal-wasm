# Release Automation

Releases follow upstream libsignal versions. Preparation is automated, but npm publication requires approval through the protected `npm-production` environment.

## One-time setup

1. In GitHub, create the `npm-production` environment with a required reviewer and restrict deployments to `main`. Optionally enable **Prevent self-review**.
2. In npm package settings for `@getmaapp/signal-wasm`, add a GitHub Actions trusted publisher with:
   - Owner: `getmaapp`
   - Repository: `signal-wasm`
   - Workflow filename: `publish.yml`
   - Environment: `npm-production`
   - Permission: direct `npm publish`
3. Require pull-request review and the `style` status check on `main`. Release workflow changes and `scripts/release.py` are owned by `@thecannabisapp` through `CODEOWNERS`.
4. Keep **Allow GitHub Actions to create pull requests** enabled in the repository Actions settings. No `NPM_TOKEN` is used.

## Prepare a release

Use **Actions → Prepare libsignal release → Run workflow** and enter an upstream semantic version, or `latest`. The workflow also checks for the latest upstream tag weekly.

For a local release, install Rust, `wasm-pack`, `protoc`, Node, npm, and Python 3.11 or later, then run:

```bash
python3 scripts/release.py prepare 0.109.1
```

The command resolves the upstream commit, mirrors its Rust version, edition, and resolver, updates package metadata and the changelog, regenerates lockfiles and `pkg/`, checks version consistency, and runs all Rust, wasm, browser, and demo checks. Use `--skip-tests` only for iterative local development; never use it for a release.

The workflow commits those changes to `release/v<version>` and opens a pull request. Review upstream behavioural changes, the generated diff, and the changelog before merging.

## Publish

Merging a release PR runs the standalone Rust workflow on `main`. Once that workflow succeeds and its commit changes `Cargo.toml`, `publish.yml` starts without re-running the Rust test suite. The workflow:

1. Checks whether the verified commit requires publication.
2. Rebuilds and inspects the npm artifact and verifies the demo.
3. Waits for approval through `npm-production`.
4. Publishes the same artifact with npm trusted publishing and provenance.
5. Verifies the registry version and creates the corresponding GitHub release.

Publishing is idempotent: an existing npm version is not republished, and an existing GitHub release is not recreated. A failed run can be restarted after correcting the underlying issue.

To check metadata without changing files:

```bash
python3 scripts/release.py check
```

This validates package versions, libsignal commit pins, README and changelog entries, demo lock metadata, Cargo resolver, and local/CI toolchain alignment.
