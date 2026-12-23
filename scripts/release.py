#!/usr/bin/env python3
import argparse
import datetime
import json
import re
import shutil
import subprocess
import sys
import tomllib
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UPSTREAM_REPOSITORY = "https://github.com/signalapp/libsignal"
UPSTREAM_RAW_REPOSITORY = "https://raw.githubusercontent.com/signalapp/libsignal"
VERSION_PATTERN = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
SHA_PATTERN = re.compile(r"^[0-9a-f]{40}$")


def run(command, cwd=ROOT):
    print(f"+ {' '.join(command)}", flush=True)
    subprocess.run(command, cwd=cwd, check=True)


def read_text(relative_path):
    return (ROOT / relative_path).read_text()


def write_text(relative_path, content):
    (ROOT / relative_path).write_text(content)


def read_toml(relative_path):
    return tomllib.loads(read_text(relative_path))


def substitute(relative_path, pattern, replacement, expected_count=1):
    content = read_text(relative_path)
    updated, count = re.subn(pattern, replacement, content, flags=re.MULTILINE)
    if count != expected_count:
        raise ValueError(
            f"{relative_path}: expected {expected_count} matches for {pattern!r}, found {count}"
        )
    write_text(relative_path, updated)


def upstream_request(path):
    request = urllib.request.Request(
        f"{UPSTREAM_RAW_REPOSITORY}/{path}",
        headers={"User-Agent": "signal-wasm-release-automation"},
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read().decode()


def latest_upstream_version():
    output = subprocess.check_output(
        [
            "git",
            "ls-remote",
            "--tags",
            "--refs",
            UPSTREAM_REPOSITORY,
        ],
        text=True,
    )
    versions = []
    for line in output.splitlines():
        reference = line.split(maxsplit=1)[1]
        candidate = reference.removeprefix("refs/tags/v")
        if VERSION_PATTERN.fullmatch(candidate):
            numeric_version = tuple(int(part) for part in candidate.split("."))
            versions.append((numeric_version, candidate))
    if versions:
        return max(versions)[1]
    raise ValueError("no semantic-version libsignal tag found")


def resolve_upstream(version):
    if version == "latest":
        version = latest_upstream_version()
    if not VERSION_PATTERN.fullmatch(version):
        raise ValueError(f"invalid semantic version: {version}")
    tag_reference = f"refs/tags/v{version}"
    output = subprocess.check_output(
        [
            "git",
            "ls-remote",
            UPSTREAM_REPOSITORY,
            tag_reference,
            f"{tag_reference}^{{}}",
        ],
        text=True,
    )
    references = {}
    for line in output.splitlines():
        commit, reference = line.split(maxsplit=1)
        references[reference] = commit
    commit = references.get(f"{tag_reference}^{{}}", references.get(tag_reference, ""))
    if not SHA_PATTERN.fullmatch(commit):
        raise ValueError(f"could not resolve libsignal v{version} to a commit")
    manifest = tomllib.loads(upstream_request(f"{commit}/Cargo.toml"))
    package = manifest["workspace"]["package"]
    return (
        version,
        commit,
        package["rust-version"],
        package["edition"],
        manifest["workspace"]["resolver"],
    )


def update_changelog(
    version, commit, previous_version, previous_commit, rust_version, edition, resolver
):
    heading = f"## [{version}]"
    if heading in read_text("CHANGELOG.md"):
        return
    notes = upstream_request(f"{commit}/RELEASE_NOTES.md").strip()
    if notes.startswith("```"):
        notes = notes.removeprefix("```").removesuffix("```").strip()
    notes = re.sub(r"^v?\d+\.\d+\.\d+\s*", "", notes).strip()
    date = datetime.datetime.now(datetime.UTC).date().isoformat()
    entry = f"""{heading} - {date}

### Changed
- **libsignal re-pin:** v{previous_version} (`{previous_commit[:8]}`) →
  [`{commit[:8]}`]({UPSTREAM_REPOSITORY}/commit/{commit}) (v{version}).
- Mirror upstream Rust {rust_version}, edition {edition}, and resolver {resolver}.
- Regenerate Cargo and npm lockfiles and the WebAssembly package.

### Upstream release notes
{notes or "No release notes were published for this version."}
"""
    marker = "and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).\n"
    changelog = read_text("CHANGELOG.md")
    if marker not in changelog:
        raise ValueError("CHANGELOG.md: could not find insertion point")
    write_text("CHANGELOG.md", changelog.replace(marker, f"{marker}\n{entry}\n", 1))


def prepare(version):
    current_manifest = read_toml("Cargo.toml")
    previous_version = current_manifest["package"]["version"]
    previous_commit = current_manifest["dependencies"]["libsignal-protocol"]["rev"]
    version, commit, rust_version, edition, resolver = resolve_upstream(version)
    if previous_version == version and previous_commit == commit:
        run(["wasm-pack", "build", "--target", "web", "--scope", "getmaapp"])
        check(version)
        print(f"libsignal and package metadata are already at v{version}")
        return

    substitute("Cargo.toml", r'^version = "[^"]+"$', f'version = "{version}"')
    substitute("Cargo.toml", r'^edition = "[^"]+"$', f'edition = "{edition}"')
    substitute(
        "Cargo.toml", r'^rust-version = "[^"]+"$', f'rust-version = "{rust_version}"'
    )
    substitute("Cargo.toml", r'^resolver = "[^"]+"$', f'resolver = "{resolver}"')
    substitute(
        "Cargo.toml", r'rev = "[0-9a-f]{40}"', f'rev = "{commit}"', expected_count=2
    )
    substitute(
        "Cargo.toml",
        r"^# Pinned to libsignal v[^\n]+$",
        f"# Pinned to libsignal v{version} @ {commit[:8]}.",
    )
    substitute(
        "rust-toolchain.toml", r'^channel = "[^"]+"$', f'channel = "{rust_version}"'
    )
    substitute("rustfmt.toml", r'^edition = "[^"]+"$', f'edition = "{edition}"')
    substitute(
        "rustfmt.toml", r'^style_edition = "[^"]+"$', f'style_edition = "{edition}"'
    )
    substitute(
        ".github/workflows/rust.yml",
        r"toolchain: [0-9.]+",
        f"toolchain: {rust_version}",
    )
    substitute("README.md", r"Version-[0-9.]+-blue", f"Version-{version}-blue")
    substitute(
        "README.md",
        r"This package is built on \[libsignal\]\(https://github.com/signalapp/libsignal\) v[0-9.]+ \(commit \[`[0-9a-f]+`\]\(https://github.com/signalapp/libsignal/commit/[0-9a-f]{40}\)\) by Signal Technology Foundation\.",
        f"This package is built on [libsignal]({UPSTREAM_REPOSITORY}) v{version} (commit [`{commit[:8]}`]({UPSTREAM_REPOSITORY}/commit/{commit})) by Signal Technology Foundation.",
    )
    update_changelog(
        version,
        commit,
        previous_version,
        previous_commit,
        rust_version,
        edition,
        resolver,
    )

    run(["cargo", "generate-lockfile"])
    run(["wasm-pack", "build", "--target", "web", "--scope", "getmaapp"])
    run(
        ["npm", "install", "--package-lock-only", "--ignore-scripts"],
        ROOT / "signal-wasm-demo",
    )
    check(version)
    run(["git", "diff", "--check"])


def verify():
    run(["cargo", "fmt", "--all", "--", "--check"])
    run(["cargo", "clippy", "--locked", "--all-targets", "--all-features"])
    run(
        [
            "cargo",
            "clippy",
            "--locked",
            "--target",
            "wasm32-unknown-unknown",
            "--all-targets",
            "--all-features",
        ]
    )
    run(["cargo", "test", "--locked", "--all-targets", "--all-features"])
    run(["wasm-pack", "test", "--headless", "--chrome"])
    run(["npm", "run", "build"], ROOT / "signal-wasm-demo")
    run(["npm", "run", "lint"], ROOT / "signal-wasm-demo")


def check(expected_version=None):
    manifest = read_toml("Cargo.toml")
    package = manifest["package"]
    version = package["version"]
    if expected_version and version != expected_version.removeprefix("v"):
        raise ValueError(
            f"release is v{version}, not expected v{expected_version.removeprefix('v')}"
        )

    npm_package = json.loads(read_text("pkg/package.json"))
    if npm_package["version"] != version:
        raise ValueError("Cargo.toml and pkg/package.json versions differ")

    lock = read_toml("Cargo.lock")
    lock_package = next(
        item for item in lock["package"] if item["name"] == "signal-wasm"
    )
    if lock_package["version"] != version:
        raise ValueError("Cargo.lock and Cargo.toml versions differ")

    demo_lock = json.loads(read_text("signal-wasm-demo/package-lock.json"))
    if demo_lock["packages"]["../pkg"]["version"] != version:
        raise ValueError("demo lockfile and package versions differ")

    dependencies = manifest["dependencies"]
    commit = dependencies["libsignal-protocol"]["rev"]
    if not SHA_PATTERN.fullmatch(commit) or dependencies["zkgroup"]["rev"] != commit:
        raise ValueError("libsignal dependencies do not share one full commit pin")

    if f"Version-{version}-blue" not in read_text("README.md"):
        raise ValueError("README version badge is stale")
    if f"v{version} (commit [`{commit[:8]}`]" not in read_text("README.md"):
        raise ValueError("README libsignal footer is stale")
    if f"## [{version}]" not in read_text("CHANGELOG.md"):
        raise ValueError("CHANGELOG.md has no entry for the current release")

    toolchain = read_toml("rust-toolchain.toml")["toolchain"]
    if toolchain["channel"] != package["rust-version"]:
        raise ValueError("rust-toolchain.toml and Cargo.toml toolchain versions differ")
    workflow = read_text(".github/workflows/rust.yml")
    if f"toolchain: {toolchain['channel']}" not in workflow:
        raise ValueError("CI and Cargo.toml toolchain versions differ")

    rustfmt = read_toml("rustfmt.toml")
    if (
        rustfmt["edition"] != package["edition"]
        or rustfmt["style_edition"] != package["edition"]
    ):
        raise ValueError("rustfmt and Cargo editions differ")
    if manifest["workspace"]["resolver"] != "3":
        raise ValueError("Cargo resolver must be 3")

    print(
        f"release metadata is consistent for signal-wasm v{version} at libsignal {commit[:8]}"
    )


def require_tools():
    missing = [
        tool
        for tool in ("git", "cargo", "wasm-pack", "node", "npm", "protoc")
        if shutil.which(tool) is None
    ]
    if missing:
        raise ValueError(f"missing required tools: {', '.join(missing)}")


def main():
    parser = argparse.ArgumentParser(
        description="Prepare and verify signal-wasm releases"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    prepare_parser = subparsers.add_parser("prepare")
    prepare_parser.add_argument("version", help="upstream semantic version, or latest")
    prepare_parser.add_argument("--skip-tests", action="store_true")
    check_parser = subparsers.add_parser("check")
    check_parser.add_argument("--expected-version")
    args = parser.parse_args()

    try:
        if args.command == "prepare":
            require_tools()
            prepare(args.version)
            if not args.skip_tests:
                verify()
        else:
            check(args.expected_version)
    except (ValueError, KeyError, subprocess.CalledProcessError) as error:
        print(f"error: {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
