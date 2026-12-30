"""Проверка, смена и возврат Xray и geo-файлов через публичный CLI."""

import hashlib
import io
import json
from pathlib import Path
import re
import zipfile

from tests.support.system_sandbox import SystemCase


OFFICIAL = "XTLS/Xray-core"
LOYAL = "Loyalsoldier/v2ray-rules-dat"
V2FLY = "v2fly/geoip"
ASSETS = ("geoip.dat", "geosite.dat")
OLD = (b"old-ip", b"old-site")
NEW = (b"new-ip", b"new-site")
ZIP = "Xray-linux-64.zip"


def api(repo):
    return f"https://api.github.com/repos/{repo}/releases/latest"


def release_files():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("xray", b"26.2.2")
        for name, content in zip(ASSETS, NEW):
            archive.writestr(name, content)
    data = buffer.getvalue()
    return {ZIP: data, ZIP + ".dgst": ("SHA2-256= " + hashlib.sha256(data).hexdigest()).encode()}


class UpdateCliTests(SystemCase):
    def setUp(self):
        super().setUp()
        self.p.xray_bin.parent.mkdir(parents=True)
        self.p.xray_bin.write_bytes(b"26.1.1")
        self.p.asset_dir.mkdir(parents=True)
        for name, content in zip(ASSETS, OLD):
            (self.p.asset_dir / name).write_bytes(content)
        self.backups = self.p.lib_dir.parent / "xray-backups"
        self.diagnostics = self.p.sbin_dir / "xray-test"
        self.diagnostics.parent.mkdir(parents=True)
        self.diagnostics.touch()
        self.running_xray()
        self.checks = []
        self.proc.script({(self.diagnostics,): self.proc.ok()})
        self.proc.script_program(str(self.p.xray_bin), self.binary)
        self.proc.script_program("curl", self.download)
        self.files = release_files()
        self.release_urls = {name: f"https://github.com/{OFFICIAL}/releases/latest/download/{name}"
                             for name in self.files}
        self.box.http.script({api(repo): self.box.http.json({"tag_name": tag}) for repo, tag in (
            (OFFICIAL, "v26.2.2"), (LOYAL, "20261006"), (V2FLY, "20261005"))})

    def download(self, argv, **kwargs):
        path, url = Path(argv[-2]), argv[-1]
        self.assertTrue(path.resolve().is_relative_to(self.box.root))
        if path.name in self.files and url == self.release_urls[path.name]:
            path.write_bytes(self.files[path.name])
            if path.name == ZIP:
                self.proc.script_program(str(path.parent / "xray/xray"), self.binary)
            return self.proc.ok()
        for repo, files in ((LOYAL, dict(zip(ASSETS, NEW))), (V2FLY, {ASSETS[0]: NEW[0]})):
            if url == f"https://github.com/{repo}/releases/latest/download/{path.name}":
                path.write_bytes(files[path.name])
                return self.proc.ok()
        self.fail(f"Неожиданный URL {url}")

    def assets(self, folder):
        return tuple((folder / name).read_bytes() for name in ASSETS)

    def binary(self, argv, **kwargs):
        binary = Path(argv[0])
        if argv[1:] == ["version"]:
            return self.proc.ok("Xray " + binary.read_text() + "\n")
        self.assertEqual(argv[1:], ["run", "-test", "-config", str(self.p.config)])
        assets = Path((kwargs.get("env") or {}).get("XRAY_LOCATION_ASSET", self.p.asset_dir))
        self.assertTrue(assets.is_relative_to(self.box.root))
        self.checks.append((binary.read_bytes(), self.assets(assets), self.assets(self.p.asset_dir)))
        return self.proc.ok()

    def check_output(self, name, result, repo=OFFICIAL, code=0):
        requests = [] if repo is None else [(api(repo), {"User-agent": "xray-update"}, 20)]
        self.assertEqual(self.box.http.calls, requests)
        self.golden("update/" + name, result, code=code, normalize=lambda value: re.sub(
            r"/(xray-(?:assets|update))-[a-z0-9_]{8}/", r"/\1-<TMP>/", value))

    def assert_installed(self, version, assets):
        self.assertEqual(self.p.xray_bin.read_bytes(), version)
        self.assertEqual(self.assets(self.p.asset_dir), assets)

    def test_check_only_compares_versions(self):
        result = self.box.run_cli("update", "--check")
        self.check_output("check", result)
        self.assertEqual(self.proc.calls, [(str(self.p.xray_bin), "version")])
        self.assert_installed(b"26.1.1", OLD)
        self.assertFalse(self.backups.exists())

    def test_candidate_is_not_installed(self):
        result = self.box.run_cli("update", "--test-latest")
        self.check_output("test-latest", result)
        self.assertEqual(self.checks, [(b"26.2.2", NEW, OLD)])
        self.assert_installed(b"26.1.1", OLD)
        self.assertFalse(self.backups.exists())
        self.box.assert_restarted(0)

    def test_candidate_uses_release_asset_urls_from_api(self):
        self.release_urls = {name: f"https://releases.invalid/download/v26.2.2/{name}" for name in self.files}
        self.box.http.script({api(OFFICIAL): self.box.http.json({
            "tag_name": "v26.2.2",
            "assets": [{"name": name, "browser_download_url": url}
                       for name, url in reversed(self.release_urls.items())],
        })})
        result = self.box.run_cli("update", "--test-latest")
        self.check_output("release-assets", result)
        self.assertEqual(self.checks, [(b"26.2.2", NEW, OLD)])
        self.assert_installed(b"26.1.1", OLD)

    def test_update_then_rollback(self):
        result = self.box.run_cli("update", "--update")
        self.check_output("update", result)
        self.assertEqual(self.checks, [(b"26.2.2", NEW, OLD), (b"26.2.2", NEW, NEW)])
        self.assert_installed(b"26.2.2", NEW)
        self.box.assert_restarted()
        backup, = self.backups.iterdir()
        self.assertEqual((backup / "xray").read_bytes(), b"26.1.1")
        self.assertEqual(self.assets(backup), OLD)
        self.assertEqual(json.loads((backup / "metadata.json").read_text()), {
            "version": "26.1.1", "targetVersion": "26.2.2", "created": "2026-10-06T12:00:00Z",
        })
        self.proc.calls.clear()
        self.box.http.calls.clear()
        self.checks.clear()
        result = self.box.run_cli("update", "--rollback")
        self.check_output("rollback", result, repo=None)
        self.assertEqual(self.checks, [(b"26.1.1", OLD, OLD)])
        self.assert_installed(b"26.1.1", OLD)
        self.box.assert_restarted()

    def test_installed_backups_accumulate(self):
        """Текущее поведение, баг XR-REV-020"""
        for day in (1, 2, 3):
            folder = self.backups / f"2026100{day}120000-26.1.{day}"
            folder.mkdir(parents=True)
            (folder / "xray").write_bytes(b"26.0.1")
        result = self.box.run_cli("update", "--update")
        self.assertEqual(result.exit_code, 0, result.stderr)
        self.assertEqual(len(list(self.backups.glob("*/xray"))), 4)
        result = self.box.run_cli("update", "--rollback")
        self.assertEqual(result.exit_code, 0, result.stderr)
        self.assert_installed(b"26.1.1", OLD)

    def test_poller_failure_blocks_update(self):
        """Текущее поведение, баг XR-REV-011"""
        self.proc.script({(self.diagnostics,): self.proc.result(1, "FAIL: Telegram poller service: inactive\n")})
        result = self.box.run_cli("update", "--update")
        self.check_output("blocked", result, repo=None, code=1)
        self.assertEqual(self.proc.calls, [(str(self.diagnostics),)])
        self.assertFalse(self.backups.exists())
        self.assert_installed(b"26.1.1", OLD)
        bypass = self.box.run_cli("update", "--update", "--no-test")
        self.assertNotEqual(bypass.exit_code, 0)
        self.assertEqual(self.proc.calls, [(str(self.diagnostics),)])

    def test_unrelated_fatal_after_restart_reverts_xray(self):
        """Текущее поведение, баг XR-REV-011"""
        self.proc.script({(self.diagnostics,): [self.proc.ok(),
                          self.proc.result(1, "FAIL: Telegram poller service: inactive\n")]})
        result = self.box.run_cli("update", "--update")
        self.check_output("reverted", result, code=1)
        self.assert_installed(b"26.1.1", OLD)
        self.box.assert_restarted(2)

    def update_assets(self, source, repo, expected):
        result = self.box.run_cli("update", "--update-assets", source)
        self.check_output(source, result, repo)
        self.assertEqual(self.checks, [(b"26.1.1", expected, OLD), (b"26.1.1", expected, expected)])
        self.assert_installed(b"26.1.1", expected)
        self.box.assert_restarted()

    def test_official_assets(self):
        self.update_assets("official", OFFICIAL, NEW)

    def test_loyalsoldier_assets(self):
        self.update_assets("loyalsoldier", LOYAL, NEW)

    def test_v2fly_only_replaces_geoip(self):
        self.update_assets("v2fly", V2FLY, (NEW[0], OLD[1]))

    def test_failed_installed_assets_check_restores_previous_files(self):
        def reject_new(argv, **kwargs):
            response = self.binary(argv, **kwargs)
            if self.assets(self.p.asset_dir) == NEW:
                return self.proc.result(1, stderr="fixture: invalid assets")
            return response

        self.proc.script_program(str(self.p.xray_bin), reject_new)
        result = self.box.run_cli("update", "--update-assets", "official")
        self.check_output("assets-reverted", result, code=1)
        self.assertEqual(self.checks, [(b"26.1.1", NEW, OLD), (b"26.1.1", NEW, NEW), (b"26.1.1", OLD, OLD)])
        self.assert_installed(b"26.1.1", OLD)
        self.box.assert_restarted()
