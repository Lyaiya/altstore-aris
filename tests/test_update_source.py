import hashlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import update_source as updater


class UpdateSourceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        shutil.copytree(updater.ROOT / "data", self.root / "data")
        sources = {
            name: {key: self.root / path.relative_to(updater.ROOT)
                   for key, path in source.items()}
            for name, source in updater.SOURCES.items()
        }
        self.enterContext(patch.multiple(updater, ROOT=self.root, SOURCES=sources))
        self.config = updater.UPSTREAM_APPS[-1]
        self.source = sources[self.config["source"]]["output_path"]
        self.versions = self.root / self.config["versions_path"]
        self.cache = self.versions.with_name(updater.ASSET_CACHE_FILENAME)
        self.report = self.root / "report.json"

    def run_cli(self, *args):
        with patch.object(sys, "argv", ["update_source.py", *args]):
            updater.main()

    def test_reject_invalid_history_before_writing(self):
        version = json.loads(self.versions.read_text(encoding="utf-8"))[0]
        for field, invalid in (
            ("version", " "), ("date", "2025-02-30"),
            ("downloadURL", "/app.ipa"), ("size", True), ("size", 0),
        ):
            with self.subTest(field=field, invalid=invalid):
                updater.write_json(self.versions, [version, {**version, field: invalid}])
                with self.assertRaises(ValueError) as error:
                    self.run_cli("--build-only")
                self.assertIn(f"{self.versions}[1].{field}", str(error.exception))
        updater.write_json(self.versions, [])
        with self.assertRaisesRegex(ValueError, "non-empty version array"):
            self.run_cli("--build-only")
        self.assertFalse((self.root / "dist").exists())

    def test_partial_update_commits_only_generated_files_and_reuses_ipa(self):
        self.run_cli("--build-only")
        git = updater.git
        git("init", "-q")
        git("config", "user.name", "Source Test")
        git("config", "user.email", "test@example.invalid")
        git("config", "commit.gpgsign", "false")
        git("add", ".")
        git("commit", "-qm", "baseline")
        baseline = git("rev-parse", "HEAD").strip()
        note = self.versions.with_name("notes.txt")
        note.write_text("unrelated", encoding="utf-8")
        git("add", "--", note.relative_to(self.root).as_posix())

        payload = b"test asset"
        asset = {
            "id": 123, "name": self.config["asset"].replace("*", "1"),
            "browser_download_url": "https://example.org/app.ipa",
            "digest": "sha256:" + hashlib.sha256(payload).hexdigest(),
            "size": len(payload),
        }
        release = {"assets": [asset], "tag_name": "v9", "published_at": "2026-01-01"}
        info = {
            "CFBundleIdentifier": self.config["bundle_identifier"],
            "CFBundleShortVersionString": "9", "CFBundleVersion": "99",
            "MinimumOSVersion": "16.0",
        }
        failed = updater.UPSTREAM_APPS[0]
        self.enterContext(patch.object(updater, "UPSTREAM_APPS", (failed, self.config)))
        def read_release(url):
            if url.endswith(f"/{failed['repo']}/releases/latest"):
                raise OSError("upstream unavailable")
            return release

        self.enterContext(patch.object(updater, "read_json", side_effect=read_release))
        download = self.enterContext(patch.object(
            updater, "download", side_effect=lambda url, path: path.write_bytes(payload)
        ))
        self.enterContext(patch.object(updater, "app_info_from_ipa", return_value=(info, {}, [])))
        with self.assertRaises(SystemExit) as status:
            self.run_cli("--commit", "--report", str(self.report))
        self.assertEqual(status.exception.code, 1)
        report = json.loads(self.report.read_text(encoding="utf-8"))
        self.assertEqual(list(report["failed"]), [failed["repo"]])
        self.assertEqual(report["updated"][0]["version"], "9")
        committed = git("diff", "--name-only", baseline, "HEAD").splitlines()
        self.assertIn(self.cache.relative_to(self.root).as_posix(), committed)
        self.assertIn(self.source.relative_to(self.root).as_posix(), committed)
        self.assertEqual(git("diff", "--cached", "--name-only").strip(),
                         note.relative_to(self.root).as_posix())

        self.enterContext(patch.object(updater, "UPSTREAM_APPS", (self.config,)))
        release["tag_name"] = "v9.1"
        self.run_cli()
        self.assertEqual(download.call_count, 1)
        latest = json.loads(self.versions.read_text(encoding="utf-8"))[0]
        self.assertEqual(latest["marketingVersion"], "9.1")
        before = self.cache.read_bytes()
        asset["digest"] = "sha256:" + "0" * 64
        with self.assertRaises(SystemExit):
            self.run_cli()
        self.assertEqual(self.cache.read_bytes(), before)
        self.assertEqual(download.call_count, 2)
        del asset["digest"]
        self.run_cli()
        self.run_cli()
        self.assertEqual(download.call_count, 4)
