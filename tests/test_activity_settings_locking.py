"""Границы manager.lock для настроек активности."""
from contextlib import contextmanager
import fcntl
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

from xray_vps_manager.activity import cleanup
from xray_vps_manager.core import locks, settings
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity
from tests.support.sandbox import Sandbox


# Процесс получает корень Sandbox по stdin. На границе проверки и замены
# server.env он либо удерживает manager.lock, либо повторяет запись после её освобождения.
TRAFFIC_WRITER = """
import sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, sys.argv[1])
from xray_vps_manager.core import paths, settings
from xray_vps_manager.core.errors import LockTimeout

def pause(*args):
    print('ready', flush=True)
    input()

with paths.use(paths.Paths.under(Path(input()))), patch('shutil.chown'):
    changes = {'TRAFFIC_TOTAL_MULTIPLIER': '1.5'}
    try:
        settings.update_env(changes, timeout=0, before_replace=pause)
    except LockTimeout:
        print('busy', flush=True)
        input()
        settings.update_env(changes, timeout=0)
"""


@contextmanager
def occupied_manager_lock(box):
    with box.paths.manager_lock.open('a') as held:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        acquire = locks.acquire_flock
        # Если сценарий ошибочно запросит manager.lock, тест сразу получит
        # настоящий LockTimeout вместо ожидания штатных 60 секунд.
        with mock.patch.object(locks, 'acquire_flock', side_effect=lambda fd, timeout: acquire(fd, 0)):
            yield


class ActivitySettingsLockingTests(unittest.TestCase):
    def test_disable_and_traffic_writer_preserve_both_changes_in_either_order(self):
        for traffic_first in (True, False):
            with self.subTest(traffic_first=traffic_first), subprocess.Popen(
                [sys.executable, '-I', '-B', '-c', TRAFFIC_WRITER, str(Path(__file__).resolve().parents[1])],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
            ) as writer, Sandbox() as box:
                self.assertEqual(box.run_cli('activity', 'enable').exit_code, 0)
                settings.update_env({'TRAFFIC_TOTAL_MULTIPLIER': '1.2'})

                def start_writer():
                    print(box.root, file=writer.stdin, flush=True)
                    return writer.stdout.readline().strip()

                def finish_writer():
                    print('go', file=writer.stdin, flush=True)
                    self.assertEqual(writer.wait(timeout=10), 0)

                if traffic_first:
                    self.assertEqual(start_writer(), 'ready')
                    acquire = locks.acquire_flock
                    with mock.patch.object(locks, 'acquire_flock', lambda fd, timeout: acquire(fd, 0)):
                        blocked = box.run_cli('activity', 'disable')
                    finish_writer()
                    self.assertEqual(blocked.exit_code, 1)
                    self.assertIn(locks.LOCK_TIMEOUT_MESSAGE, blocked.stderr)
                    result = box.run_cli('activity', 'disable')
                else:
                    verify = settings._require_snapshot
                    attempts = []

                    def verify_then_start(current, expected):
                        verify(current, expected)
                        if not attempts:
                            attempts.append(start_writer())

                    with mock.patch.object(settings, '_require_snapshot', verify_then_start):
                        result = box.run_cli('activity', 'disable')
                    finish_writer()
                    self.assertEqual(attempts, ['busy'])

                self.assertEqual((result.exit_code, result.stderr), (0, ''))
                self.assertEqual(box.env()['TRAFFIC_TOTAL_MULTIPLIER'], '1.5')
                self.assertEqual(box.env()['ACTIVITY_LOGGING_ENABLED'], 'false')
                with database.session() as connection:
                    self.assertEqual(activity.get_detail_mode(connection), 'off')
                    self.assertFalse(activity.get_source_metadata(connection)['enabled'])

    def test_settings_cli_succeeds_while_manager_lock_is_occupied(self):
        cases = [
            (('raw-log-rotate-time', '04:00'), 'XRAY_RAW_LOG_ROTATE_TIME', '04:00'),
            (('retention', '30'), 'ACTIVITY_RETENTION_DAYS', '30'),
        ]
        for args, key, value in cases:
            with self.subTest(args=args), Sandbox() as box, occupied_manager_lock(box):
                box.processes.script({
                    ('systemctl', 'daemon-reload'): box.processes.ok(),
                    ('systemctl', 'enable', '--now', 'xray-raw-log-rotate.timer'): box.processes.ok(),
                    ('systemctl', 'restart', 'xray-raw-log-rotate.timer'): box.processes.ok(),
                })
                result = box.run_cli('activity', *args)
                self.assertEqual(result.exit_code, 0, result.stderr)
                self.assertEqual(box.env()[key], value)
                self.assertNotIn('Traceback', result.stderr)

    def test_cleanup_retention_path_does_not_acquire_manager_lock(self):
        """После XR-REV-061 cleanup не пишет настройки и не ждёт занятого manager.lock."""
        with Sandbox() as box, occupied_manager_lock(box):
            before = box.paths.server_env.read_bytes()
            result = cleanup.cleanup_activity_data(retention_days=30, run_systemctl=False)
            self.assertEqual(result.retention_days, 30)
            self.assertEqual(result.removed_events, 0)
            self.assertEqual(box.paths.server_env.read_bytes(), before)
