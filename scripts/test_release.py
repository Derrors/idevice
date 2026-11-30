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
        self.assertEqual(release.normalize_version("0.1.68"), "0.1.68")
        self.assertEqual(release.normalize_version("v0.1.68-1"), "0.1.68-1")
        self.assertEqual(release.normalize_version("v0.1.68-2"), "0.1.68-2")
        self.assertEqual(release.normalize_version("v0.1.68-1-rc.1"), "0.1.68-1-rc.1")

        for bad in ("", "v0.1", "0.1.68-01", "v0.1.68_1", "not-a-version"):
            with self.assertRaises(release.ReleaseError):
                release.normalize_version(bad)

    def test_is_prerelease(self) -> None:
        self.assertFalse(release.is_prerelease("v0.1.68"))
        self.assertFalse(release.is_prerelease("v0.1.68-1"))
        self.assertFalse(release.is_prerelease("v0.1.68-12"))

        self.assertTrue(release.is_prerelease("v0.1.68-1-rc.1"))
        self.assertTrue(release.is_prerelease("v0.1.68-beta.2"))
        self.assertTrue(release.is_prerelease("v0.1.68-alpha.1"))
        self.assertTrue(release.is_prerelease("v0.1.68-rc1"))
        self.assertTrue(release.is_prerelease("v0.1.68-1.dev.1"))

    def test_compute_next_tag(self) -> None:
        self.assertEqual(
            release.compute_next_tag("0.1.68", ["v0.1.67", "v0.1.68"]),
            "v0.1.68-1",
        )
        self.assertEqual(
            release.compute_next_tag("0.1.68", ["v0.1.68", "v0.1.68-1"]),
            "v0.1.68-2",
        )
        self.assertEqual(
            release.compute_next_tag(
                "0.1.68",
                ["v0.1.68-1", "v0.1.68-3", "v0.1.68-1-rc.1"],
            ),
            "v0.1.68-4",
        )
        self.assertEqual(
            release.compute_next_tag("0.1.69", ["v0.1.68-1", "v0.1.68-2"]),
            "v0.1.69-1",
        )

    def test_validate_on_repo_copy(self) -> None:
        repo_root = release.REPO_ROOT
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            for rel in (*release.MANIFESTS, release.LOCKFILE):
                dst = tmp / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(repo_root / rel, dst)

            tag, version = release.validate_repo(tmp)
            self.assertEqual(tag, f"v{version}")
            base = release.base_version(version)

            # Fork numeric tag matching Cargo.toml base version must pass
            tag2, version2 = release.validate_repo(tmp, tag=f"v{base}-1")
            self.assertEqual((tag2, version2), (f"v{base}-1", version))

            # Pre-release fork tag matching base version must pass
            tag3, version3 = release.validate_repo(tmp, tag=f"v{base}-1-rc.1")
            self.assertEqual((tag3, version3), (f"v{base}-1-rc.1", version))

            # Tag with wrong base version must fail
            with self.assertRaises(release.ReleaseError):
                release.validate_repo(tmp, tag="v9.9.9-1")

            # Mismatched manifest version must fail
            tools_toml = tmp / "tools/Cargo.toml"
            tools_toml.write_text(
                tools_toml.read_text(encoding="utf-8").replace(
                    f'version = "{version}"', 'version = "9.9.9"', 1
                ),
                encoding="utf-8",
            )
            with self.assertRaises(release.ReleaseError):
                release.validate_repo(tmp)

    def test_notes_includes_cargo_snippet(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir) / "notes.md"
            rc = release.main(["notes", "--tag", "v0.1.68-1", "--output", str(out)])
            self.assertEqual(rc, 0)
            text = out.read_text(encoding="utf-8")
            self.assertIn('tag = "v0.1.68-1"', text)
            self.assertIn("### Cargo Dependency", text)


if __name__ == "__main__":
    unittest.main()
