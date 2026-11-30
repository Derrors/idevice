#!/usr/bin/env python3
"""Release management helper for the Derrors/idevice fork.

Strategy:
- Keep Cargo.toml and Cargo.lock versions aligned with upstream (e.g. 0.1.68)
  so syncing upstream never causes version-bump merge conflicts and consumers
  can use either direct `git + tag` or `[patch.crates-io]`.
- Distinguish fork releases purely via Git tags: v<upstream>-1, v<upstream>-2, ...
  (or pre-releases like v<upstream>-1-rc.1).

Uses only the Python standard library (compatible with Python 3.9+).
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

MANIFESTS = (
    "idevice/Cargo.toml",
    "ffi/Cargo.toml",
    "tools/Cargo.toml",
)
LOCKFILE = "Cargo.lock"
WORKSPACE_CRATES = (
    "idevice",
    "idevice-ffi",
    "idevice-tools",
)

SEMVER_RE = re.compile(
    r"^(?P<major>0|[1-9]\d*)\."
    r"(?P<minor>0|[1-9]\d*)\."
    r"(?P<patch>0|[1-9]\d*)"
    r"(?:-(?P<prerelease>(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)"
    r"(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+(?P<build>[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$"
)

PRERELEASE_TOKEN_RE = re.compile(
    r"^(?:alpha|beta|rc|pre|dev|nightly)(?:\d+)?$",
    re.IGNORECASE,
)

SECTION_RE = re.compile(r"^\s*\[([^\]]+)\]\s*$")
VERSION_LINE_RE = re.compile(r'^(\s*version\s*=\s*")([^"]+)(".*)$')


class ReleaseError(RuntimeError):
    """Raised when version validation or release tagging fails."""


def normalize_version(raw: str) -> str:
    """Strip an optional leading 'v' and validate SemVer 2.0 syntax."""
    version = raw.strip()
    if version.startswith("v"):
        version = version[1:]
    if not SEMVER_RE.match(version):
        raise ReleaseError(
            f"Invalid SemVer version: {raw!r} (expected e.g. v0.1.68-1 or v0.1.68-1-rc.1)"
        )
    return version


def base_version(version: str) -> str:
    """Return X.Y.Z without prerelease or build metadata."""
    match = SEMVER_RE.match(normalize_version(version))
    if not match:
        raise ReleaseError(f"Invalid SemVer version: {version!r}")
    return f"{match.group('major')}.{match.group('minor')}.{match.group('patch')}"


def is_prerelease(version_or_tag: str) -> bool:
    """Determine whether a fork release tag should be marked as a GitHub pre-release.

    Fork tags like v0.1.68-1 and v0.1.68-2 are treated as regular fork releases
    so /releases/latest stays usable. Only explicit pre-release markers
    (alpha, beta, rc, pre, dev, nightly) mark a release as prerelease.
    """
    version = normalize_version(version_or_tag)
    match = SEMVER_RE.match(version)
    assert match is not None
    pre = match.group("prerelease")
    if not pre:
        return False
    tokens = [tok for tok in re.split(r"[.-]+", pre) if tok]
    return any(PRERELEASE_TOKEN_RE.match(tok) for tok in tokens)


def read_manifest_version(path: Path) -> str:
    """Read [package].version from a Cargo.toml file."""
    in_package = False
    for line in path.read_text(encoding="utf-8").splitlines():
        section = SECTION_RE.match(line)
        if section:
            in_package = section.group(1).strip() == "package"
            continue
        if in_package:
            match = VERSION_LINE_RE.match(line)
            if match:
                return match.group(2)
    raise ReleaseError(f"Could not find [package].version in {path}")


def _split_lockfile_blocks(text: str) -> tuple[str, list[str]]:
    """Split Cargo.lock into preamble and [[package]] blocks."""
    marker = "[[package]]"
    first = text.find(marker)
    if first == -1:
        raise ReleaseError("Cargo.lock contains no [[package]] entries")
    preamble = text[:first]
    parts = text[first:].split(f"\n{marker}")
    blocks = [parts[0]] + [f"\n{marker}{part}" for part in parts[1:]]
    return preamble, blocks


def _parse_lock_block(block: str) -> tuple[str | None, str | None, bool]:
    """Return (name, version, has_source) for a single Cargo.lock [[package]] block."""
    name = None
    version = None
    has_source = False
    for line in block.splitlines():
        stripped = line.strip()
        if stripped.startswith('name = "') and stripped.endswith('"'):
            name = stripped[len('name = "') : -1]
        elif stripped.startswith('version = "') and stripped.endswith('"'):
            version = stripped[len('version = "') : -1]
        elif stripped.startswith("source = "):
            has_source = True
    return name, version, has_source


def read_lockfile_versions(path: Path) -> dict[str, str]:
    """Read versions of local workspace crates from Cargo.lock."""
    _, blocks = _split_lockfile_blocks(path.read_text(encoding="utf-8"))
    found: dict[str, str] = {}
    targets = set(WORKSPACE_CRATES)
    for block in blocks:
        name, version, has_source = _parse_lock_block(block)
        if name in targets and not has_source and version is not None:
            found[name] = version
    missing = [crate for crate in WORKSPACE_CRATES if crate not in found]
    if missing:
        raise ReleaseError(
            f"Missing local workspace package(s) in {path}: {', '.join(missing)}"
        )
    return found


def run_git(repo_root: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=check,
    )


def list_git_tags(repo_root: Path) -> list[str]:
    result = run_git(repo_root, "tag", "--list", check=False)
    if result.returncode != 0:
        return []
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def compute_next_tag(current_version: str, existing_tags: list[str]) -> str:
    """Compute the next numeric fork tag for the current upstream base version.

    Examples:
      - Cargo.toml 0.1.68, no v0.1.68-<N> tags      -> v0.1.68-1
      - Cargo.toml 0.1.68, tag v0.1.68-1            -> v0.1.68-2
      - Cargo.toml 0.1.68, tags v0.1.68-1, -3       -> v0.1.68-4
      - Cargo.toml 0.1.69, only v0.1.68-* tags      -> v0.1.69-1
    """
    base = base_version(current_version)
    numbered_re = re.compile(rf"^v{re.escape(base)}-(\d+)$")

    max_rev = 0
    for tag in existing_tags:
        match = numbered_re.match(tag)
        if match:
            max_rev = max(max_rev, int(match.group(1)))

    return f"v{base}-{max_rev + 1}"


def validate_repo(
    repo_root: Path,
    tag: str | None = None,
    infer_tag: bool = False,
) -> tuple[str, str]:
    """Validate manifest/lockfile consistency and optional fork tag base match.

    Returns (resolved_tag, cargo_version).
    """
    manifest_versions = {
        rel: read_manifest_version(repo_root / rel) for rel in MANIFESTS
    }
    unique_versions = set(manifest_versions.values())
    if len(unique_versions) != 1:
        details = ", ".join(f"{rel}={ver}" for rel, ver in manifest_versions.items())
        raise ReleaseError(f"Cargo.toml versions do not match: {details}")

    cargo_version = normalize_version(next(iter(unique_versions)))
    cargo_base = base_version(cargo_version)

    lock_versions = read_lockfile_versions(repo_root / LOCKFILE)
    mismatched_lock = {
        crate: ver for crate, ver in lock_versions.items() if ver != cargo_version
    }
    if mismatched_lock:
        details = ", ".join(f"{crate}={ver}" for crate, ver in mismatched_lock.items())
        raise ReleaseError(
            f"Cargo.lock workspace versions do not match Cargo.toml ({cargo_version}): {details}"
        )

    resolved_tag = (tag or "").strip()
    if not resolved_tag:
        if infer_tag:
            resolved_tag = compute_next_tag(cargo_version, list_git_tags(repo_root))
        else:
            return f"v{cargo_version}", cargo_version

    if not resolved_tag.startswith("v"):
        raise ReleaseError(f"Release tag must start with 'v', got: {resolved_tag!r}")

    tag_semver = normalize_version(resolved_tag)
    tag_base = base_version(tag_semver)
    if tag_base != cargo_base:
        raise ReleaseError(
            f"Release tag {resolved_tag!r} has base version {tag_base!r}, "
            f"which does not match Cargo.toml base version {cargo_base!r} "
            f"(expected e.g. v{cargo_base}-1)"
        )

    return resolved_tag, cargo_version


def latest_upstream_tag(repo_root: Path) -> str | None:
    upstream_re = re.compile(r"^v\d+\.\d+\.\d+$")
    result = run_git(repo_root, "tag", "--list", "v*", "--sort=-v:refname", check=False)
    if result.returncode != 0:
        return None
    for line in result.stdout.splitlines():
        tag = line.strip()
        if upstream_re.match(tag):
            return tag
    return None


def latest_fork_tag(repo_root: Path) -> str | None:
    fork_re = re.compile(r"^v\d+\.\d+\.\d+-\d+")
    result = run_git(repo_root, "tag", "--list", "v*-*", "--sort=-creatordate", check=False)
    if result.returncode != 0:
        return None
    for line in result.stdout.splitlines():
        tag = line.strip()
        if fork_re.match(tag):
            return tag
    return None


def cmd_status(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    manifest_versions = {
        rel: read_manifest_version(repo_root / rel) for rel in MANIFESTS
    }
    lock_versions = read_lockfile_versions(repo_root / LOCKFILE)

    print("Manifests (kept aligned with upstream):")
    for rel, ver in manifest_versions.items():
        print(f"  {rel}: {ver}")
    print("Cargo.lock:")
    for crate, ver in lock_versions.items():
        print(f"  {crate}: {ver}")

    try:
        _, cargo_version = validate_repo(repo_root)
        print(f"Consistency: OK ({cargo_version})")
    except ReleaseError as exc:
        print(f"Consistency: ERROR ({exc})")
        cargo_version = manifest_versions[MANIFESTS[0]]

    branch = run_git(repo_root, "rev-parse", "--abbrev-ref", "HEAD", check=False).stdout.strip()
    dirty = bool(run_git(repo_root, "status", "--porcelain", check=False).stdout.strip())
    print(f"Git branch: {branch or '(detached)'} ({'dirty' if dirty else 'clean'})")

    up_tag = latest_upstream_tag(repo_root)
    if up_tag:
        ahead = run_git(repo_root, "rev-list", "--count", f"{up_tag}..HEAD", check=False).stdout.strip()
        print(f"Latest upstream tag: {up_tag} (HEAD is +{ahead or '?'} commits ahead)")
    else:
        print("Latest upstream tag: (none fetched)")

    fork_tag = latest_fork_tag(repo_root)
    print(f"Latest fork tag: {fork_tag or '(none)'}")

    next_tag = compute_next_tag(cargo_version, list_git_tags(repo_root))
    print(f"Suggested next tag: {next_tag}")
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    tag_arg = args.tag
    if not tag_arg and args.from_env:
        ref = os.environ.get("GITHUB_REF", "")
        if ref.startswith("refs/tags/"):
            tag_arg = os.environ.get("GITHUB_REF_NAME") or ref[len("refs/tags/") :]

    resolved_tag, cargo_version = validate_repo(
        repo_root,
        tag=tag_arg,
        infer_tag=args.infer_tag,
    )

    if args.prerelease_mode == "true":
        prerelease = True
    elif args.prerelease_mode == "false":
        prerelease = False
    else:
        prerelease = is_prerelease(resolved_tag)

    if args.github_output:
        with Path(args.github_output).open("a", encoding="utf-8") as fh:
            fh.write(f"tag={resolved_tag}\n")
            fh.write(f"version={cargo_version}\n")
            fh.write(f"prerelease={'true' if prerelease else 'false'}\n")

    print(
        f"Validated release: tag={resolved_tag} cargo_version={cargo_version} "
        f"prerelease={'true' if prerelease else 'false'}"
    )
    return 0


def cmd_tag(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()

    if not args.allow_dirty and not args.dry_run:
        dirty = run_git(repo_root, "status", "--porcelain").stdout.strip()
        if dirty:
            raise ReleaseError(
                "Working tree has uncommitted changes. Commit/stash them first or pass --allow-dirty."
            )

    _, cargo_version = validate_repo(repo_root)
    existing_tags = list_git_tags(repo_root)
    if args.tag == "next":
        target_tag = compute_next_tag(cargo_version, existing_tags)
    else:
        raw = args.tag.strip()
        target_tag = raw if raw.startswith("v") else f"v{raw}"

    # Ensure the chosen tag matches the current Cargo.toml base version.
    validate_repo(repo_root, tag=target_tag)

    if target_tag in existing_tags:
        raise ReleaseError(f"Git tag {target_tag!r} already exists locally")

    if not args.dry_run:
        remote_check = run_git(
            repo_root,
            "ls-remote",
            "--tags",
            args.remote,
            f"refs/tags/{target_tag}",
            check=False,
        )
        if remote_check.returncode == 0 and remote_check.stdout.strip():
            raise ReleaseError(
                f"Git tag {target_tag!r} already exists on remote {args.remote!r}"
            )

    if args.dry_run:
        print(f"[dry-run] Cargo version: {cargo_version}")
        print(f"[dry-run] Target tag:    {target_tag}")
        print(f"[dry-run] Pre-release:   {'true' if is_prerelease(target_tag) else 'false'}")
        return 0

    tag_message = args.message or f"Release {target_tag}"
    run_git(repo_root, "tag", "-a", target_tag, "-m", tag_message)
    print(f"Created annotated tag: {target_tag} (Cargo.toml stays at {cargo_version})")

    if args.push:
        run_git(repo_root, "push", args.remote, f"refs/tags/{target_tag}")
        print(f"Pushed {target_tag} to {args.remote}.")
    else:
        print("\nNext step (push ONLY this single tag, avoid `git push --tags`):")
        print(f"  git push {args.remote} refs/tags/{target_tag}")
    return 0


def cmd_notes(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    tag = args.tag.strip()
    if not tag:
        raise ReleaseError("--tag is required")

    sections: list[str] = []

    tag_type = run_git(repo_root, "cat-file", "-t", tag, check=False)
    if tag_type.returncode == 0 and tag_type.stdout.strip() == "tag":
        body = run_git(
            repo_root,
            "tag",
            "-l",
            "--format=%(contents)",
            tag,
            check=False,
        ).stdout.strip()
        if body and body != f"Release {tag}":
            sections.append(body)

    meta_lines: list[str] = []
    up_tag = latest_upstream_tag(repo_root)
    commit_sha = run_git(repo_root, "rev-parse", "--short", "HEAD", check=False).stdout.strip()
    if up_tag:
        ahead = run_git(repo_root, "rev-list", "--count", f"{up_tag}..HEAD", check=False).stdout.strip()
        meta_lines.append(f"- **Upstream baseline**: `{up_tag}` (+{ahead or '?'} commits, commit `{commit_sha}`)")
    else:
        try:
            inferred_base = f"v{base_version(normalize_version(tag))}"
        except ReleaseError:
            inferred_base = ""
        if inferred_base and commit_sha:
            meta_lines.append(f"- **Upstream baseline**: `{inferred_base}` (commit `{commit_sha}`)")
        elif commit_sha:
            meta_lines.append(f"- **Commit**: `{commit_sha}`")

    if args.assets_dir:
        assets_dir = Path(args.assets_dir)
        zips = sorted(p.name for p in assets_dir.glob("*.zip"))
        if zips:
            meta_lines.append("- **Artifacts**: " + ", ".join(f"`{name}`" for name in zips))
        if (assets_dir / "SHA256SUMS.txt").exists():
            meta_lines.append("- **Verify checksums**: `sha256sum -c SHA256SUMS.txt`")

    if meta_lines:
        sections.append("### Release Info\n\n" + "\n".join(meta_lines))

    repo_slug = os.environ.get("GITHUB_REPOSITORY", "Derrors/idevice")
    sections.append(
        "### Cargo Dependency\n\n"
        "```toml\n"
        f'idevice = {{ git = "https://github.com/{repo_slug}", tag = "{tag}", default-features = false, features = ["ring", ...] }}\n'
        "```"
    )

    content = "\n\n".join(sections) + ("\n" if sections else "")
    if args.output:
        Path(args.output).write_text(content, encoding="utf-8")
    else:
        sys.stdout.write(content)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validate versions and cut fork release tags (v<upstream>-<N>) without modifying Cargo.toml."
    )
    parser.add_argument(
        "--repo-root",
        default=str(REPO_ROOT),
        help="Path to the repository root (defaults to parent of scripts/).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_status = sub.add_parser("status", help="Show Cargo versions, tags, and suggested next fork tag.")
    p_status.set_defaults(func=cmd_status)

    p_validate = sub.add_parser("validate", help="Validate Cargo.toml, Cargo.lock, and optional tag.")
    p_validate.add_argument("--tag", default="", help="Expected git tag (e.g. v0.1.68-1).")
    p_validate.add_argument(
        "--from-env",
        action="store_true",
        help="Read tag from GITHUB_REF_NAME when GITHUB_REF is refs/tags/*.",
    )
    p_validate.add_argument(
        "--infer-tag",
        action="store_true",
        help="If --tag is empty, infer the next v<base>-<N> tag from existing git tags.",
    )
    p_validate.add_argument(
        "--prerelease-mode",
        choices=("auto", "true", "false"),
        default="auto",
        help="How to compute the prerelease output flag.",
    )
    p_validate.add_argument(
        "--github-output",
        default="",
        help="Append tag/version/prerelease outputs to this GitHub Actions output file.",
    )
    p_validate.set_defaults(func=cmd_validate)

    for cmd_name in ("tag", "prepare"):
        p_tag = sub.add_parser(
            cmd_name,
            help="Create an annotated fork release tag (v<upstream>-<N>) without modifying Cargo.toml.",
        )
        p_tag.add_argument(
            "tag",
            nargs="?",
            default="next",
            help="Target tag (e.g. v0.1.68-1, v0.1.68-1-rc.1) or 'next'.",
        )
        p_tag.add_argument("-m", "--message", default="", help="Annotated tag message (included in Release notes).")
        p_tag.add_argument("--push", action="store_true", help="Push ONLY the created tag to remote.")
        p_tag.add_argument("--remote", default="origin", help="Git remote to check/push against (default: origin).")
        p_tag.add_argument("--allow-dirty", action="store_true", help="Allow running with uncommitted changes.")
        p_tag.add_argument("--dry-run", action="store_true", help="Show planned tag without creating it.")
        p_tag.set_defaults(func=cmd_tag)

    p_notes = sub.add_parser("notes", help="Generate release notes header for GitHub Release.")
    p_notes.add_argument("--tag", required=True, help="Release tag name.")
    p_notes.add_argument("--assets-dir", default="", help="Directory containing packaged release assets.")
    p_notes.add_argument("--output", default="", help="Write markdown output to this file instead of stdout.")
    p_notes.set_defaults(func=cmd_notes)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ReleaseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
