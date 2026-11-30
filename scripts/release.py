#!/usr/bin/env python3
"""Release management helper for the Derrors/idevice fork.

Uses only the Python standard library (compatible with Python 3.9+) so it can
run both locally without Cargo installed and inside GitHub Actions runners.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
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
DEFAULT_SUFFIX = "derrors"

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
    """Raised when version validation or release preparation fails."""


def normalize_version(raw: str) -> str:
    """Strip an optional leading 'v' and validate SemVer 2.0 syntax."""
    version = raw.strip()
    if version.startswith("v"):
        version = version[1:]
    if not SEMVER_RE.match(version):
        raise ReleaseError(
            f"Invalid SemVer version: {raw!r} (expected e.g. 0.1.68-derrors or 0.1.68-derrors.1)"
        )
    return version


def base_version(version: str) -> str:
    """Return X.Y.Z without prerelease or build metadata."""
    match = SEMVER_RE.match(version)
    if not match:
        raise ReleaseError(f"Invalid SemVer version: {version!r}")
    return f"{match.group('major')}.{match.group('minor')}.{match.group('patch')}"


def is_prerelease(version_or_tag: str) -> bool:
    """Determine whether a fork release tag should be marked as a GitHub pre-release.

    Fork tags like v0.1.68-derrors and v0.1.68-derrors.1 are treated as normal
    fork releases so /releases/latest stays usable. Only explicit pre-release
    markers (alpha, beta, rc, pre, dev, nightly) mark a release as prerelease.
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


def write_manifest_version(path: Path, new_version: str) -> bool:
    """Update [package].version in a Cargo.toml file. Returns True if modified."""
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    in_package = False
    updated = False
    changed = False
    out: list[str] = []

    for line in lines:
        section = SECTION_RE.match(line)
        if section:
            in_package = section.group(1).strip() == "package"
            out.append(line)
            continue
        if in_package and not updated:
            match = VERSION_LINE_RE.match(line.rstrip("\r\n"))
            if match:
                eol = line[len(line.rstrip("\r\n")) :]
                if match.group(2) != new_version:
                    changed = True
                out.append(f"{match.group(1)}{new_version}{match.group(3)}{eol}")
                updated = True
                continue
        out.append(line)

    if not updated:
        raise ReleaseError(f"Could not find [package].version in {path}")

    if changed:
        path.write_text("".join(out), encoding="utf-8")
    return changed


def _split_lockfile_blocks(text: str) -> tuple[str, list[str]]:
    """Split Cargo.lock into preamble and [[package]] blocks preserving exact formatting."""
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


def update_lockfile_versions_direct(path: Path, new_version: str) -> bool:
    """Directly update local workspace crate versions in Cargo.lock."""
    preamble, blocks = _split_lockfile_blocks(path.read_text(encoding="utf-8"))
    targets = set(WORKSPACE_CRATES)
    seen: set[str] = set()
    changed = False
    new_blocks: list[str] = []

    for block in blocks:
        name, _, has_source = _parse_lock_block(block)
        if name in targets and not has_source:
            seen.add(name)
            lines = block.splitlines(keepends=True)
            replaced = False
            rebuilt: list[str] = []
            for line in lines:
                if not replaced:
                    match = VERSION_LINE_RE.match(line.rstrip("\r\n"))
                    if match:
                        eol = line[len(line.rstrip("\r\n")) :]
                        if match.group(2) != new_version:
                            changed = True
                        rebuilt.append(f"{match.group(1)}{new_version}{match.group(3)}{eol}")
                        replaced = True
                        continue
                rebuilt.append(line)
            if not replaced:
                raise ReleaseError(f"Could not find version line for {name} in {path}")
            new_blocks.append("".join(rebuilt))
        else:
            new_blocks.append(block)

    missing = [crate for crate in WORKSPACE_CRATES if crate not in seen]
    if missing:
        raise ReleaseError(
            f"Missing local workspace package(s) in {path}: {', '.join(missing)}"
        )

    if changed:
        path.write_text(preamble + "".join(new_blocks), encoding="utf-8")
    return changed


def sync_lockfile(repo_root: Path, new_version: str) -> bool:
    """Sync Cargo.lock workspace versions via Cargo if available, else edit directly."""
    lock_path = repo_root / LOCKFILE
    before = lock_path.read_text(encoding="utf-8")
    if shutil.which("cargo"):
        result = subprocess.run(
            ["cargo", "update", "--workspace", "--offline"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode == 0:
            try:
                lock_versions = read_lockfile_versions(lock_path)
                if all(v == new_version for v in lock_versions.values()):
                    return lock_path.read_text(encoding="utf-8") != before
            except ReleaseError:
                pass
    return update_lockfile_versions_direct(lock_path, new_version)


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


def compute_next_version(
    current_version: str,
    existing_tags: list[str],
    suffix: str = DEFAULT_SUFFIX,
) -> str:
    """Compute the next fork version for the current upstream base version.

    Examples (with suffix='derrors'):
      - base 0.1.68, no matching tags          -> 0.1.68-derrors
      - base 0.1.68, tag v0.1.68-derrors       -> 0.1.68-derrors.1
      - base 0.1.68, tag v0.1.68-derrors.2     -> 0.1.68-derrors.3
      - base 0.1.69, no v0.1.69-derrors* tags  -> 0.1.69-derrors
    """
    base = base_version(current_version)
    exact_tag = f"v{base}-{suffix}"
    numbered_re = re.compile(rf"^v{re.escape(base)}-{re.escape(suffix)}\.(\d+)$")

    max_rev: int | None = None
    for tag in existing_tags:
        if tag == exact_tag:
            max_rev = 0 if max_rev is None else max(max_rev, 0)
        else:
            match = numbered_re.match(tag)
            if match:
                rev = int(match.group(1))
                max_rev = rev if max_rev is None else max(max_rev, rev)

    if max_rev is None:
        return f"{base}-{suffix}"
    return f"{base}-{suffix}.{max_rev + 1}"


def validate_repo(
    repo_root: Path,
    tag: str | None = None,
    infer_tag: bool = False,
) -> tuple[str, str]:
    """Validate manifest/lockfile version consistency and optional tag match.

    Returns (tag, version).
    """
    manifest_versions = {
        rel: read_manifest_version(repo_root / rel) for rel in MANIFESTS
    }
    unique_versions = set(manifest_versions.values())
    if len(unique_versions) != 1:
        details = ", ".join(f"{rel}={ver}" for rel, ver in manifest_versions.items())
        raise ReleaseError(f"Cargo.toml versions do not match: {details}")

    version = normalize_version(next(iter(unique_versions)))

    lock_versions = read_lockfile_versions(repo_root / LOCKFILE)
    mismatched_lock = {
        crate: ver for crate, ver in lock_versions.items() if ver != version
    }
    if mismatched_lock:
        details = ", ".join(f"{crate}={ver}" for crate, ver in mismatched_lock.items())
        raise ReleaseError(
            f"Cargo.lock workspace versions do not match Cargo.toml ({version}): {details}"
        )

    resolved_tag = (tag or "").strip()
    if not resolved_tag:
        if infer_tag:
            resolved_tag = f"v{version}"
        else:
            return f"v{version}", version

    if not resolved_tag.startswith("v"):
        raise ReleaseError(f"Release tag must start with 'v', got: {resolved_tag!r}")

    tag_version = normalize_version(resolved_tag)
    if tag_version != version:
        raise ReleaseError(
            f"Release tag {resolved_tag!r} does not match Cargo.toml version {version!r} "
            f"(expected tag 'v{version}')"
        )

    return resolved_tag, version


def bump_repo(
    repo_root: Path,
    target: str,
    suffix: str = DEFAULT_SUFFIX,
    dry_run: bool = False,
) -> str:
    """Bump all release Cargo.toml manifests and Cargo.lock to target (or 'next')."""
    if target == "next":
        current = read_manifest_version(repo_root / MANIFESTS[0])
        new_version = compute_next_version(current, list_git_tags(repo_root), suffix=suffix)
    else:
        new_version = normalize_version(target)

    if dry_run:
        return new_version

    for rel in MANIFESTS:
        write_manifest_version(repo_root / rel, new_version)
    sync_lockfile(repo_root, new_version)
    validate_repo(repo_root, tag=f"v{new_version}")
    return new_version


def latest_matching_tag(repo_root: Path, pattern: str) -> str | None:
    result = run_git(
        repo_root,
        "tag",
        "--list",
        pattern,
        "--sort=-creatordate",
        check=False,
    )
    if result.returncode != 0:
        return None
    tags = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    return tags[0] if tags else None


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


def cmd_status(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    manifest_versions = {
        rel: read_manifest_version(repo_root / rel) for rel in MANIFESTS
    }
    lock_versions = read_lockfile_versions(repo_root / LOCKFILE)

    print("Manifests:")
    for rel, ver in manifest_versions.items():
        print(f"  {rel}: {ver}")
    print("Cargo.lock:")
    for crate, ver in lock_versions.items():
        print(f"  {crate}: {ver}")

    try:
        _, version = validate_repo(repo_root)
        print(f"Consistency: OK ({version})")
    except ReleaseError as exc:
        print(f"Consistency: ERROR ({exc})")
        version = manifest_versions[MANIFESTS[0]]

    branch = run_git(repo_root, "rev-parse", "--abbrev-ref", "HEAD", check=False).stdout.strip()
    dirty = bool(run_git(repo_root, "status", "--porcelain", check=False).stdout.strip())
    print(f"Git branch: {branch or '(detached)'} ({'dirty' if dirty else 'clean'})")

    up_tag = latest_upstream_tag(repo_root)
    if up_tag:
        ahead = run_git(repo_root, "rev-list", "--count", f"{up_tag}..HEAD", check=False).stdout.strip()
        print(f"Latest upstream tag: {up_tag} (HEAD is +{ahead or '?'} commits ahead)")
    else:
        print("Latest upstream tag: (none fetched)")

    fork_tag = latest_matching_tag(repo_root, f"v*-{args.suffix}*")
    print(f"Latest fork tag: {fork_tag or '(none)'}")

    next_ver = compute_next_version(version, list_git_tags(repo_root), suffix=args.suffix)
    print(f"Suggested next version: {next_ver} (tag: v{next_ver})")
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    tag_arg = args.tag
    if not tag_arg and args.from_env:
        ref = os.environ.get("GITHUB_REF", "")
        if ref.startswith("refs/tags/"):
            tag_arg = os.environ.get("GITHUB_REF_NAME") or ref[len("refs/tags/") :]

    resolved_tag, version = validate_repo(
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
            fh.write(f"version={version}\n")
            fh.write(f"prerelease={'true' if prerelease else 'false'}\n")

    print(
        f"Validated release: tag={resolved_tag} version={version} "
        f"prerelease={'true' if prerelease else 'false'}"
    )
    return 0


def cmd_bump(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    new_version = bump_repo(
        repo_root,
        args.version,
        suffix=args.suffix,
        dry_run=args.dry_run,
    )
    prefix = "[dry-run] Would bump" if args.dry_run else "Bumped"
    print(f"{prefix} workspace version to {new_version} (tag: v{new_version})")
    return 0


def cmd_prepare(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()

    if not args.allow_dirty and not args.dry_run:
        dirty = run_git(repo_root, "status", "--porcelain").stdout.strip()
        if dirty:
            raise ReleaseError(
                "Working tree has uncommitted changes. Commit/stash them first or pass --allow-dirty."
            )

    current = read_manifest_version(repo_root / MANIFESTS[0])
    existing_tags = list_git_tags(repo_root)
    new_version = (
        compute_next_version(current, existing_tags, suffix=args.suffix)
        if args.version == "next"
        else normalize_version(args.version)
    )
    tag = f"v{new_version}"

    if not args.no_tag and tag in existing_tags:
        raise ReleaseError(f"Git tag {tag!r} already exists locally")

    if not args.no_tag and not args.dry_run:
        remote_check = run_git(
            repo_root,
            "ls-remote",
            "--tags",
            args.remote,
            f"refs/tags/{tag}",
            check=False,
        )
        if remote_check.returncode == 0 and remote_check.stdout.strip():
            raise ReleaseError(f"Git tag {tag!r} already exists on remote {args.remote!r}")

    if args.dry_run:
        print(f"[dry-run] Current version: {current}")
        print(f"[dry-run] Target version:  {new_version}")
        print(f"[dry-run] Target tag:      {tag}")
        print(f"[dry-run] Pre-release:     {'true' if is_prerelease(tag) else 'false'}")
        return 0

    bump_repo(repo_root, new_version, suffix=args.suffix, dry_run=False)

    changed_files = run_git(
        repo_root,
        "status",
        "--porcelain",
        "--",
        *MANIFESTS,
        LOCKFILE,
    ).stdout.strip()
    if changed_files:
        run_git(repo_root, "add", *MANIFESTS, LOCKFILE)
        run_git(repo_root, "commit", "-m", f"chore: bump version to {new_version}")
        print(f"Committed version bump: {new_version}")
    else:
        print(f"Files already at version {new_version}; skipping version bump commit.")

    if not args.no_tag:
        tag_message = args.message or f"Release {tag}"
        run_git(repo_root, "tag", "-a", tag, "-m", tag_message)
        print(f"Created annotated tag: {tag}")

    branch = run_git(repo_root, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip()

    if args.push:
        run_git(repo_root, "push", args.remote, branch)
        if not args.no_tag:
            run_git(repo_root, "push", args.remote, f"refs/tags/{tag}")
        print(f"Pushed {branch}" + (f" and {tag}" if not args.no_tag else "") + f" to {args.remote}.")
    else:
        print("\nNext steps (push ONLY this single tag, avoid `git push --tags`):")
        print(f"  git push {args.remote} {branch}")
        if not args.no_tag:
            print(f"  git push {args.remote} refs/tags/{tag}")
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
        description="Manage fork version bumps, validation, and release tags."
    )
    parser.add_argument(
        "--repo-root",
        default=str(REPO_ROOT),
        help="Path to the repository root (defaults to parent of scripts/).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_status = sub.add_parser("status", help="Show current versions, tags, and suggested next version.")
    p_status.add_argument("--suffix", default=DEFAULT_SUFFIX, help="Fork version suffix (default: derrors).")
    p_status.set_defaults(func=cmd_status)

    p_validate = sub.add_parser("validate", help="Validate Cargo.toml, Cargo.lock, and optional tag.")
    p_validate.add_argument("--tag", default="", help="Expected git tag (e.g. v0.1.68-derrors).")
    p_validate.add_argument(
        "--from-env",
        action="store_true",
        help="Read tag from GITHUB_REF_NAME when GITHUB_REF is refs/tags/*.",
    )
    p_validate.add_argument(
        "--infer-tag",
        action="store_true",
        help="If --tag is empty, infer v<Cargo.toml version>.",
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

    p_bump = sub.add_parser("bump", help="Update Cargo.toml manifests and Cargo.lock.")
    p_bump.add_argument(
        "version",
        nargs="?",
        default="next",
        help="Target version (e.g. 0.1.68-derrors, v0.1.68-derrors.1) or 'next'.",
    )
    p_bump.add_argument("--suffix", default=DEFAULT_SUFFIX, help="Fork version suffix (default: derrors).")
    p_bump.add_argument("--dry-run", action="store_true", help="Print target version without modifying files.")
    p_bump.set_defaults(func=cmd_bump)

    p_prepare = sub.add_parser(
        "prepare",
        help="Bump version, commit changes, and create an annotated git tag.",
    )
    p_prepare.add_argument(
        "version",
        nargs="?",
        default="next",
        help="Target version (e.g. 0.1.68-derrors, v0.1.68-derrors.1) or 'next'.",
    )
    p_prepare.add_argument("--suffix", default=DEFAULT_SUFFIX, help="Fork version suffix (default: derrors).")
    p_prepare.add_argument("-m", "--message", default="", help="Annotated tag message (included in Release notes).")
    p_prepare.add_argument("--no-tag", action="store_true", help="Commit bump only, do not create git tag.")
    p_prepare.add_argument("--push", action="store_true", help="Push branch and single release tag to remote.")
    p_prepare.add_argument("--remote", default="origin", help="Git remote to check/push against (default: origin).")
    p_prepare.add_argument("--allow-dirty", action="store_true", help="Allow running with uncommitted changes.")
    p_prepare.add_argument("--dry-run", action="store_true", help="Show planned version/tag without changing anything.")
    p_prepare.set_defaults(func=cmd_prepare)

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
