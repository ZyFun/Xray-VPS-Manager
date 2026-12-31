"""Файлы и внешние процессы временного сервера для характеризационных тестов шага 8."""

from itertools import count
from pathlib import Path
import os
import shlex
import tempfile
import unittest
from unittest.mock import patch

from tests.support.sandbox import Sandbox
from xray_vps_manager.core.interpreter import MAX_SHEBANG_BYTES, shebang_line


class SystemCase(unittest.TestCase):
    def setUp(self):
        # Sandbox добавляет префикс и восемь случайных символов. Только если
        # путь изменит кавычки в CLI или не поместится в shebang, берём короткий.
        parent = Path(tempfile.gettempdir()).resolve()
        python = str(parent / "xray-sandbox-XXXXXXXX" / "python")
        if shlex.quote(python) != python or len(shebang_line(python).encode()) > MAX_SHEBANG_BYTES:
            parent = Path("/tmp")
        with patch("tempfile.tempdir", str(parent)):
            self.box = self.enterContext(Sandbox())
        self.enterContext(patch("tempfile.tempdir", str(self.box.root)))
        self.p = self.box.paths
        self.proc = self.box.processes
        self.maxDiff = None
        self.enterContext(patch.dict(os.environ, {"XRAY_MANAGER_DEBUG": "0"}))

    def redirect_exists(self, *names):
        """Литералы внутри функций до переноса на paths() не должны видеть файлы хоста."""
        mapped = {Path(name): self.box.root / name.lstrip("/") for name in names}
        exists = Path.exists

        def sandbox_exists(path, **kwargs):
            return exists(mapped.get(path, path), **kwargs)

        self.enterContext(patch.object(Path, "exists", sandbox_exists))

    def running_xray(self):
        self.proc.script({
            "systemctl stop xray": self.proc.ok(),
            "systemctl reset-failed xray": self.proc.ok(),
            "systemctl restart xray": self.proc.ok(),
            "systemctl show --property=ActiveState,SubState,NRestarts xray":
                self.proc.ok("ActiveState=active\nSubState=running\nNRestarts=0\n"),
        })
        self.enterContext(patch("time.monotonic", side_effect=count(0, 0.5).__next__))
        self.enterContext(patch("time.sleep"))
        self.enterContext(patch("socket.create_connection"))

    def golden(self, scenario, result, *, code=0, calls=True, normalize=None, format_call=shlex.join, **extra):
        self.assertEqual(result.exit_code, code, result.stderr + result.stdout)
        files = {"stdout.txt": result.stdout, **extra}
        if code:
            files["stderr.txt"] = result.stderr
        else:
            self.assertEqual(result.stderr, "")
        if calls:
            files["calls.txt"] = "".join(format_call(call) + "\n" for call in self.proc.calls)
        else:
            self.assertEqual(self.proc.calls, [])
        if normalize:
            files = {name: normalize(value) for name, value in files.items()}
        self.box.assert_golden(scenario, files)
