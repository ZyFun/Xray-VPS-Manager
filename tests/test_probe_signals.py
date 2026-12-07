"""158-R02: сигналы настоящему родителю очищают тестовый listener и приватные файлы.

Реальные локальные процессы необходимы для проверки доставки OS-сигнала.
Вместо Xray запускается Python-listener; службы, внешняя сеть и SQLite не нужны.
"""
import json
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from xray_vps_manager.core.paths import Paths

LISTENER = '''import json,os,socket,sys
from pathlib import Path
config_path=Path(sys.argv[-1])
config=json.loads(config_path.read_text())
listener=socket.socket()
listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
listener.bind(('127.0.0.1',config['inbounds'][0]['port']))
listener.listen()
Path(os.environ['PROBE_SIGNAL_RECORD']).write_text(json.dumps({'pid':os.getpid(),'directory':str(config_path.parent)}))
while True:
    connection,_=listener.accept()
    connection.close()
'''

PARENT = '''import os,signal,sys,time
from unittest import mock
from pathlib import Path
from xray_vps_manager.core import paths,process
from xray_vps_manager.core.errors import Cancelled
from xray_vps_manager.xray import socks
from xray_vps_manager.xray.apply import isolated_probe
location=paths.Paths.under(Path(sys.argv[1]))
config={'inbounds':[socks.inbound('probe',int(sys.argv[2]))],'outbounds':[{'tag':'direct','protocol':'freedom'}],'routing':{'rules':[]}}
previous={s:signal.getsignal(s) for s in (signal.SIGINT,signal.SIGTERM,signal.SIGHUP)}
# Здесь проверяется OS-отмена. Credentials и Linux proc отдельно покрыты фикстурами.
identity=process.ExecutionIdentity(os.getuid(),os.getgid(),tuple(os.getgroups()),(),(),False)
def owns_listener(pid,host,port):
    try:
        return __import__('json').loads(Path(os.environ['PROBE_SIGNAL_RECORD']).read_text())['pid']==pid
    except (OSError,ValueError):
        return False
with paths.use(location), mock.patch('xray_vps_manager.core.systemd.xray_execution_identity',return_value=identity), mock.patch.object(process.ExecutionIdentity,'command',lambda self,argv:list(argv)), mock.patch.object(process,'tcp_listener_owned_by',owns_listener):
    try:
        with isolated_probe(config,{'probe'}):
            print('READY',flush=True)
            time.sleep(60)
    except Cancelled as error:
        print('RESTORED',all(signal.getsignal(s)==handler for s,handler in previous.items()),flush=True)
        raise SystemExit(error.exit_code)
'''


class ProbeSignalTests(unittest.TestCase):
    def test_int_term_and_hup_stop_child_release_port_and_remove_private_directory(self):
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            with self.subTest(sig=sig), TemporaryDirectory(prefix='probe-signal-test-') as directory:
                root = Path(directory)
                location = Paths.under(root)
                location.xray_bin.parent.mkdir(parents=True)
                location.xray_bin.write_text('#!' + sys.executable + '\n' + LISTENER)
                location.xray_bin.chmod(0o700)
                record = root / 'record.json'
                with socket.socket() as reservation:
                    reservation.bind(('127.0.0.1', 0))
                    port = reservation.getsockname()[1]
                parent = subprocess.Popen([sys.executable, '-c', PARENT, str(root), str(port)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    env={**os.environ, 'PROBE_SIGNAL_RECORD': str(record)})
                child = None
                temporary = None
                try:
                    ready, _, _ = select.select([parent.stdout], [], [], 10)
                    self.assertTrue(ready, 'parent did not become ready')
                    self.assertEqual(parent.stdout.readline().strip(), 'READY')
                    info = json.loads(record.read_text())
                    child = info['pid']
                    temporary = Path(info['directory'])
                    self.assertTrue(temporary.exists())
                    os.kill(parent.pid, sig)
                    stdout, stderr = parent.communicate(timeout=10)
                    self.assertEqual(parent.returncode, 128 + sig, stderr)
                    self.assertIn('RESTORED True', stdout)
                    with self.assertRaises(ProcessLookupError):
                        os.kill(child, 0)
                    self.assertFalse(temporary.exists())
                    with socket.socket() as listener:
                        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                        listener.bind(('127.0.0.1', port))
                finally:
                    if parent.poll() is None:
                        parent.kill()
                    parent.communicate(timeout=10)
                    if child is None and record.exists():
                        info = json.loads(record.read_text())
                        child, temporary = info['pid'], Path(info['directory'])
                    if child is not None:
                        try:
                            os.killpg(child, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                    if temporary is not None and temporary.name.startswith('xray-route-probe-'):
                        shutil.rmtree(temporary, ignore_errors=True)


RACE_PARENT = '''import json,os,socket,sys
from pathlib import Path
from unittest import mock
from xray_vps_manager.core import paths,process
from xray_vps_manager.core.errors import ApplyConfigError
from xray_vps_manager.xray import socks
from xray_vps_manager.xray.apply import isolated_probe
location=paths.Paths.under(Path(sys.argv[1]))
port=int(sys.argv[2])
config={'inbounds':[socks.inbound('probe',port)],'outbounds':[{'tag':'direct','protocol':'freedom'}],'routing':{'rules':[]}}
identity=process.ExecutionIdentity(os.getuid(),os.getgid(),tuple(os.getgroups()),(),(),False)
foreign=socket.socket()
foreign.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
real_preflight=process.tcp_port_in_use
real_listener_owner=process.tcp_listener_owned_by
kernel_proc=paths.Paths.default().proc_root
def occupy_after_preflight(port,host):
    assert not real_preflight(port,host)
    foreign.bind((host,port))
    foreign.listen()
    with socket.create_connection((host,port),timeout=1):
        print('FOREIGN_REACHABLE',flush=True)
    return False
try:
    with paths.use(location), mock.patch('xray_vps_manager.core.systemd.xray_execution_identity',return_value=identity), mock.patch.object(process.ExecutionIdentity,'command',lambda self,argv:list(argv)), mock.patch.object(process,'tcp_port_in_use',occupy_after_preflight), mock.patch.object(process,'tcp_listener_owned_by',lambda pid,host,port:real_listener_owner(pid,host,port,proc_root=kernel_proc)):
        try:
            with isolated_probe(config,{'probe'},ready_timeout=2):
                print('UNEXPECTED_READY',flush=True)
                raise SystemExit(2)
        except ApplyConfigError as error:
            print('REJECTED',error.stage,flush=True)
finally:
    foreign.close()
'''

SLOW_CHILD = '''import json,os,sys,time
from pathlib import Path
config=Path(sys.argv[-1])
Path(os.environ['PROBE_SIGNAL_RECORD']).write_text(json.dumps({'pid':os.getpid(),'directory':str(config.parent)}))
time.sleep(30)
'''


class ProbeListenerRaceTests(unittest.TestCase):
    def test_foreign_process_taking_port_after_preflight_cannot_make_child_ready(self):
        """158-R06: родитель занимает проверенный порт, а дочерний процесс ещё не слушает."""
        with TemporaryDirectory(prefix='probe-race-test-') as directory:
            root = Path(directory)
            location = Paths.under(root)
            location.xray_bin.parent.mkdir(parents=True)
            location.xray_bin.write_text('#!' + sys.executable + '\n' + SLOW_CHILD)
            location.xray_bin.chmod(0o700)
            record = root / 'record.json'
            with socket.socket() as reservation:
                reservation.bind(('127.0.0.1', 0))
                port = reservation.getsockname()[1]
            parent = subprocess.Popen([sys.executable, '-c', RACE_PARENT, str(root), str(port)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                env={**os.environ, 'PROBE_SIGNAL_RECORD': str(record)})
            child = None
            temporary = None
            try:
                stdout, stderr = parent.communicate(timeout=10)
                self.assertEqual(parent.returncode, 0, stderr)
                self.assertIn('FOREIGN_REACHABLE', stdout)
                self.assertIn('REJECTED verify', stdout)
                self.assertNotIn('UNEXPECTED_READY', stdout)
                info = json.loads(record.read_text())
                child, temporary = info['pid'], Path(info['directory'])
                with self.assertRaises(ProcessLookupError):
                    os.kill(child, 0)
                self.assertFalse(temporary.exists())
            finally:
                if parent.poll() is None:
                    parent.kill()
                parent.communicate(timeout=10)
                if child is None and record.exists():
                    info = json.loads(record.read_text())
                    child, temporary = info['pid'], Path(info['directory'])
                if child is not None:
                    try:
                        os.killpg(child, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                if temporary is not None and temporary.name.startswith('xray-route-probe-'):
                    shutil.rmtree(temporary, ignore_errors=True)

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Подтверждение ядром /proc доступно только на Linux')
    def test_live_linux_listener_ownership_matches_its_process(self):
        from xray_vps_manager.core import process
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            port = listener.getsockname()[1]
            self.assertTrue(process.tcp_listener_owned_by(os.getpid(), '127.0.0.1', port))
            self.assertFalse(process.tcp_listener_owned_by(os.getppid(), '127.0.0.1', port))
