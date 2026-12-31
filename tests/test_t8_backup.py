"""Контракт CLI резервных копий и фактическая граница отката после A5."""

from contextlib import closing
import json
import os
import re
import sqlite3
import tarfile

from tests.support.system_sandbox import SystemCase
from xray_vps_manager.core.settings import update_env
from xray_vps_manager.db import database


PREFIX = "usr/local/etc/xray/"
HOST = {"SERVER_ADDR": "target.invalid", "MANAGER_PYTHON": "/opt/python3.12",
        "SECURITY_AUDIT_LAST_RUN": "2026-10-02T00:00:00Z"}
WRITERS = ("xray-traffic-sync.timer", "xray-raw-log-rotate.timer", "xray-client-expire.timer",
           "xray-traffic-sync.service", "xray-raw-log-rotate.service", "xray-client-expire.service",
           "xray-telegram-poller.service")
ACTIVE = (WRITERS[0], WRITERS[2], WRITERS[-1])


def deadline(path):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        return db.execute("SELECT expires_at FROM clients WHERE name='alice'").fetchone()[0]


class BackupCliTests(SystemCase):
    def setUp(self):
        super().setUp()
        self.redirect_exists("/usr/local/sbin/xray-traffic-sync", "/usr/local/sbin/xray-activity")
        self.p.sbin_dir.mkdir(parents=True)
        for name in ("xray-traffic-sync", "xray-activity"):
            (self.p.sbin_dir / name).touch()
        self.proc.script({
            "/usr/local/sbin/xray-traffic-sync --quiet": self.proc.ok(),
            "/usr/local/sbin/xray-activity sync --quiet": self.proc.ok(),
            "/usr/local/bin/xray version": self.proc.ok("Xray 26.1.1\nfixture\n"),
        })
        update_env({"SECURITY_AUDIT_LAST_RUN": "2026-09-01T12:00:00Z"})
        self.source_env = self.box.env()
        self.source_config = self.box.config()
        self.directory = self.p.backup_dir
        self.archive = self.directory / "xray-backup-20261006-120000Z.tar.gz"

    def create(self):
        result = self.box.run_cli("backup", "create")
        self.assertEqual((result.exit_code, result.stderr), (0, ""))
        self.assertEqual(self.archive.stat().st_mode & 0o777, 0o600)
        return result

    def read_archive(self, path, expected_config, expected_env, expected_deadline):
        with tarfile.open(path, "r:gz") as archive:
            names = [PREFIX + name for name in ("config.json", "server.env", "manager.db")]
            self.assertEqual(archive.getnames(), [*names, "manifest.json"])
            manifest = json.loads(archive.extractfile("manifest.json").read())
            self.assertEqual([f["archive"] for f in manifest["files"]], names)
            for item in manifest["files"]:
                member = archive.getmember(item["archive"])
                self.assertEqual(item["size"], member.size)
                # Размер SQLite и длина временного корня зависят от окружения.
                item["size"] = "<SIZE>"
            self.assertEqual(json.loads(archive.extractfile(names[0]).read()), expected_config)
            env = archive.extractfile(names[1]).read().decode()
            self.assertEqual(dict(line.split("=", 1) for line in env.splitlines() if line),
                             {k: v for k, v in expected_env.items() if k not in HOST})
            snapshot = self.box.root / "snapshot.db"
            snapshot.write_bytes(archive.extractfile(names[2]).read())
            self.assertEqual(deadline(snapshot), expected_deadline)
            return {"manifest.json": json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
                    "server.env": env}

    def test_create(self):
        result = self.create()
        contents = self.read_archive(self.archive, self.source_config, self.source_env, None)
        size = f"{self.archive.stat().st_size / 1024:.2f}KB"
        self.assertIn("Size: " + size + "\n", result.stdout)
        self.golden("backup/create", result, normalize=lambda text: text.replace(size, "<SIZE>"), **contents)

    def test_list_transfer_commands_and_delete(self):
        self.create()
        self.proc.calls.clear()
        os.utime(self.archive, (self.box.now.timestamp(),) * 2)
        size = f"{self.archive.stat().st_size / 1024:.2f}KB"
        name = self.archive.name
        # Длина пути влияет на ширину таблицы. Проверяем значения и границы
        # независимо от количества символов в имени временного каталога.
        def table(text):
            self.assertIn(size, text)
            text = text.replace(size, "<SIZE>")
            text = re.sub(r"(?<=\+)-+(?=\+)", "-", text)
            return re.sub(r" +\|", " |", text)

        self.golden("backup/list-table", self.box.run_cli("backup", "list"), calls=False, normalize=table)
        for command, args in (
            ("list", ["--plain"]),
            ("download-command", [name, "root@server.invalid", "~/Backups here"]),
            ("upload-command", ["root@server.invalid", "~/Backups here/file.tar.gz"]),
            ("delete", [name]),
        ):
            with self.subTest(command=command):
                self.assertTrue(self.archive.exists())
                result = self.box.run_cli("backup", command, *args)
                self.golden("backup/" + command, result, calls=False,
                            normalize=lambda text: text.replace(size, "<SIZE>"))
        self.assertFalse(self.archive.exists())

    def prepare_target(self):
        self.create()
        self.proc.calls.clear()
        self.target_config = self.box.config()
        self.target_config["log"]["loglevel"] = "error"
        self.p.config.write_text(json.dumps(self.target_config))
        update_env({**HOST, "SERVER_NAME": "current"})
        self.target_env = self.box.env()
        self.target_deadline = "2026-12-01T00:00:00+03:00"
        with closing(sqlite3.connect(self.p.manager_db)) as db, db:
            db.execute("UPDATE clients SET expires_at=?", (self.target_deadline,))

    def restore(self, fail=False):
        self.prepare_target()
        self.running_xray()
        check = (self.p.xray_bin, "run", "-test", "-config", self.p.config)
        observed = []

        def verify(argv, **kwargs):
            observed.append((self.box.config(), self.box.env(), deadline(self.p.manager_db)))
            if fail and len(observed) == 1:
                return self.proc.result(1, stderr="fixture: config rejected")
            return self.proc.ok()

        self.proc.script({
            **{("systemctl", "is-active", "--quiet", unit): self.proc.result(int(unit not in ACTIVE))
               for unit in (*WRITERS[:3], WRITERS[-1])},
            "systemctl is-active --quiet xray.service": self.proc.ok(),
            ("systemctl", "stop", *WRITERS): self.proc.ok(),
            ("systemctl", "start", *ACTIVE): self.proc.ok(),
            "systemctl disable --now xray-caddy-random-tls.timer": self.proc.ok(),
            "systemctl stop xray-caddy-random-tls.service": self.proc.ok(),
            check: verify,
        })
        result = self.box.run_cli("backup", "restore", self.archive.name)
        self.golden("backup/restore-failure" if fail else "backup/restore", result, code=int(fail))
        expected = [(self.source_config, {**self.source_env, **HOST}, None)]
        if fail:
            expected.append((self.target_config, self.target_env, self.target_deadline))
        self.assertEqual(observed, expected)
        self.assertEqual((self.box.config(), self.box.env(), deadline(self.p.manager_db)), expected[-1])
        pre, = set(self.directory.glob("*.tar.gz")) - {self.archive}
        self.read_archive(pre, self.target_config, self.target_env, self.target_deadline)
        db = self.directory / "manager-db-pre-restore/manager-pre-restore-20261006-120000Z.db"
        self.assertEqual(deadline(db), self.target_deadline)

    def test_restore(self):
        self.restore()

    def test_failed_config_test_rolls_back_before_starting_active_writers(self):
        self.restore(fail=True)

    def test_missing_database_precedes_stop_and_copy(self):
        self.prepare_target()
        incomplete = self.directory / "incomplete.tar.gz"
        with tarfile.open(self.archive) as source, tarfile.open(incomplete, "w:gz") as target:
            for member in source:
                if member.name != PREFIX + "manager.db":
                    target.addfile(member, source.extractfile(member))
        before = [path.read_bytes() for path in (self.p.config, self.p.server_env, self.p.manager_db)]
        result = self.box.run_cli("backup", "restore", str(incomplete))
        self.golden("backup/missing-db", result, code=1, calls=False)
        self.assertEqual(set(self.directory.iterdir()), {self.archive, incomplete})
        self.assertEqual([path.read_bytes() for path in (self.p.config, self.p.server_env, self.p.manager_db)], before)

    def test_previous_cleanup_snapshots_accumulate(self):
        """Текущее поведение, баг XR-REV-020"""
        self.proc.script({
            **{("systemctl", "is-active", "--quiet", unit): self.proc.result(3)
               for unit in (*WRITERS[:3], WRITERS[-1])},
            ("systemctl", "stop", *WRITERS): self.proc.ok(),
        })
        for _ in range(6):
            result = self.box.run_cli("activity", "cleanup", "--yes")
            self.assertEqual(result.exit_code, 0, result.stderr)
        self.assertEqual(len(list(self.p.db_backup_dir.glob("manager-pre-cleanup-*.db"))), 6)

    def test_previous_pre_restore_snapshots_accumulate(self):
        """Текущее поведение, баг XR-REV-020"""
        directory = self.directory / "manager-db-pre-restore"
        directory.mkdir(parents=True)
        old = [database.backup_database(self.p.manager_db, backup_dir=directory, label="pre-restore")
               for _ in range(5)]
        for n, path in enumerate(old):
            path.rename(directory / f"manager-pre-restore-2026100{n + 1}-120000Z.db")
        self.restore()
        self.assertEqual(len(list(directory.glob("*.db"))), 6)
