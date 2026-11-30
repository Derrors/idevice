#!/usr/bin/env python3
"""Unit tests for scripts/release.py."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

import release


class ReleaseHelperTests(unittest.TestCase):
    def test_normalize_version(self) -> None:
        self.assertEqual(release.normalize_version("0.1.68-derrors"), "0.1.68-derrors")
        self.assertEqual(release.normalize_version("v0.1.68-derrors.1"), "0.1.68-derrors.1")
        self.assertEqual(release.normalize_version("v0.1.68-derrors-rc.1"), "0.1.68-derrors-rc.1")
        self.assertEqual(release.normalize_version("0.1.69"), "0.1.69")

        for bad in ("", "v0.1", "0.1.68-01", "v0.1.68_derrors", "not-a-version"):
            with self.assertRaises(release.ReleaseError):
                release.normalize_version(bad)

    def test_is_prerelease(self) -> None:
        self.assertFalse(release.is_prerelease("v0.1.68"))
        self.assertFalse(release.is_prerelease("v0.1.68-derrors"))
        self.assertFalse(release.is_prerelease("v0.1.68-derrors.1"))
        self.assertFalse(release.is_prerelease("0.1.68-derrors.12"))

        self.assertTrue(release.is_prerelease("v0.1.68-derrors-rc.1"))
        self.assertTrue(release.is_prerelease("v0.1.68-derrors.1-beta.2"))
        self.assertTrue(release.is_prerelease("v0.1.68-alpha.1"))
        self.assertTrue(release.is_prerelease("v0.1.68-rc1"))
        self.assertTrue(release.is_prerelease("v0.1.68-derrors.dev.1"))

    def test_compute_next_version(self) -> None:
        self.assertEqual(
            release.compute_next_version("0.1.68", ["v0.1.67", "v0.1.68"]),
            "0.1.68-derrors",
        )
        self.assertEqual(
            release.compute_next_version("0.1.68-derrors", ["v0.1.68", "v0.1.68-derrors"]),
            "0.1.68-derrors.1",
        )
        self.assertEqual(
            release.compute_next_version(
                "0.1.68-derrors.1",
                ["v0.1.68-derrors", "v0.1.68-derrors.1", "v0.1.68-derrors.2"],
            ),
            "0.1.68-derrors.3",
        )
        self.assertEqual(
            release.compute_next_version("0.1.69", ["v0.1.68-derrors", "v0.1.68-derrors.2"]),
            "0.1.69-derrors",
        )

    def test_bump_and_validate_on_repo_copy(self) -> None:
        repo_root = release.REPO_ROOT
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            for rel in (*release.MANIFESTS, release.LOCKFILE):
                dst = tmp / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(repo_root / rel, dst)

            tag, version = release.validate_repo(tmp)
            self.assertEqual(tag, f"v{version}")

            # Bump directly (without running cargo against partial copy) to a version guaranteed to differ
            target = "9.9.9-derrors.1"
            for rel in release.MANIFESTS:
                release.write_manifest_version(tmp / rel, target)
            release.update_lockfile_versions_direct(tmp / release.LOCKFILE, target)

            tag2, version2 = release.validate_repo(tmp, tag=f"v{target}")
            self.assertEqual((tag2, version2), (f"v{target}", target))

            # Verify Cargo.lock only changed the 3 workspace crate versions
            orig_lines = (repo_root / release.LOCKFILE).read_text(encoding="utf-8").splitlines()
            new_lines = (tmp / release.LOCKFILE).read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(orig_lines), len(new_lines))
            diffs = [
                (i + 1, a, b)
                for i, (a, b) in enumerate(zip(orig_lines, new_lines))
                if a != b
            ]
            self.assertEqual(len(diffs), 3)
            for _, _, new_line in diffs:
                self.assertEqual(new_line, f'version = "{target}"')

            # Mismatched tag must fail
            with self.assertRaises(release.ReleaseError):
                release.validate_repo(tmp, tag="v9.9.9-derrors.2")

            # Mismatched manifest must fail
            release.write_manifest_version(tmp / "tools/Cargo.toml", "9.9.9-derrors.2")
            with self.assertRaises(release.ReleaseError):
                release.validate_repo(tmp)

    def test_notes_includes_cargo_snippet(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir) / "notes.md"
            rc = release.main(["notes", "--tag", "v0.1.68-derrors", "--output", str(out)])
            self.assertEqual(rc, 0)
            text = out.read_text(encoding="utf-8")
            self.assertIn('tag = "v0.1.68-derrors"', text)
            self.assertIn("### Cargo Dependency", text)


if __name__ == "__main__":
    unittest.main()
