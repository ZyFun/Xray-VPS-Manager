"""Регрессия XR-REV-001: писатели client-DB в xray-client работают под manager.lock."""

import ast
from contextlib import ExitStack, closing, contextmanager, redirect_stderr, redirect_stdout
import fcntl
from importlib.util import resolve_name
from io import StringIO
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import uuid

from xray_vps_manager.clients import repository as client_repository
from xray_vps_manager.commands import client as client_command
from xray_vps_manager.core import locks as core_locks
from xray_vps_manager.db import database
from xray_vps_manager.traffic import sync as traffic_sync
from tests.support.sandbox import Sandbox
from tests.test_restart_verification import FakeClock, FakeSocket, show_output
from xray_vps_manager.core import process, systemd

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
PACKAGE_DIR = REPO_ROOT / "xray_vps_manager"
CLIENT_DB_WRITES = {
    "save_db",
    "save_config_restart_xray_and_db",
    "normalize_access_deadlines",
    "save_server_env_values",
}
WORKER_TIMEOUT = 30
XRAY_STOP_TIMEOUT_QUERY = (
    "busctl", "--system", "get-property", "org.freedesktop.systemd1",
    "/org/freedesktop/systemd1/unit/xray_2eservice", "org.freedesktop.systemd1.Service", "TimeoutStopUSec",
)
# Сколько медленный писатель держит окно между load_db и save_db, ожидая второго писателя.
SLOW_WRITER_WINDOW = "2.0"


def reality_inbound(tag: str, port: int) -> dict:
    return {
        "tag": tag,
        "listen": "0.0.0.0",
        "port": port,
        "protocol": "vless",
        "settings": {"clients": [], "decryption": "none"},
        "streamSettings": {
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "dest": "example.com:443",
                "serverNames": ["example.com"],
                "privateKey": "test-private-key",
                "shortIds": [""],
            },
        },
    }


def make_sandbox(root: Path) -> None:
    config = {
        "inbounds": [reality_inbound("vless-reality", 443), reality_inbound("vless-reality-2", 8443)],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "blocked", "protocol": "blackhole"}],
        "api": {"tag": "api", "services": ["StatsService"]},
        "routing": {"rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]},
    }
    config["inbounds"].append({"tag": "api", "listen": "127.0.0.1", "port": 10085,
                               "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1", "clients": []}})
    (root / "config.json").write_text(json.dumps(config))
    (root / "server.env").write_text("SERVER_ADDR=vpn.example.com\nMANAGER_TIMEZONE=UTC\n")
    database.initialize(root / "manager.db").close()


def write_config(root: Path, config: dict, suffix: str = "") -> Path:
    config_path = root / "config.json"
    backup = root / f"config.json.bak{suffix}.{time.monotonic_ns()}"
    shutil.copy2(config_path, backup)
    config_path.write_text(json.dumps(config))
    return backup


@contextmanager
def sandbox_patches(root: Path, *, restart=None, config_suffix: str = ""):
    root = root.resolve()
    with Sandbox(existing_config_dir=root) as box, \
        mock.patch.object(systemd, "time", FakeClock()), \
        mock.patch("socket.create_connection", return_value=FakeSocket()):
        script_apply(box, restart=restart)
        yield box


def script_apply(box, *, restart=None, record=None):
    def response(argv, **kwargs):
        if record is not None:
            record("run", " ".join(str(item) for item in argv[1:3]))
        if argv == ["systemctl", "restart", "xray"] and restart is not None:
            restart()
        return box.processes.ok(show_output() if "show" in argv else "")
    box.processes.script({
        ("/usr/local/bin/xray", "uuid"): lambda *_args, **_kwargs: box.processes.ok(str(uuid.uuid4())),
        ("/usr/local/bin/xray", "x25519"): box.processes.ok("PrivateKey: " + "C" * 43 + "\nPublicKey: " + "A" * 43),
        ("/usr/local/bin/xray", "x25519", "-i", "test-private-key"): box.processes.ok("PublicKey: " + "A" * 43),
        (str(box.paths.xray_bin), "run", "-test", "-format", "json", "-config", str(box.paths.config.with_suffix(".tmp.json"))): response,
        (str(box.paths.xray_bin), "run", "-test", "-config", str(box.paths.config)): response,
        "openssl rand -hex 8": box.processes.ok("0123456789abcdef"),
        "systemctl stop xray": response,
        "systemctl reset-failed xray": response,
        "systemctl restart xray": response,
        "systemctl show --property=ActiveState,SubState,NRestarts xray": response,
    })


def db_client_names(root: Path) -> set:
    return set(client_repository.load_db_sql(db_path=root / "manager.db")["clients"])


def config_client_names(root: Path) -> set:
    config = json.loads((root / "config.json").read_text())
    return {
        item["email"].split("|", 1)[0]
        for inbound in config["inbounds"]
        for item in inbound["settings"]["clients"]
    }


def wait_for_file(path: Path, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while not path.exists():
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.02)
    return True


def lock_is_free(path: Path) -> bool:
    fd = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return False
        fcntl.flock(fd, fcntl.LOCK_UN)
        return True
    finally:
        os.close(fd)


@contextmanager
def foreign_lock_holder(path: Path, holder: str):
    """Занимает manager.lock отдельным open file description, как чужой процесс."""
    fd = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        os.write(fd, (holder + "\n").encode("utf-8"))
        yield
    finally:
        os.close(fd)


def is_client_db_lock(node: ast.AST) -> bool:
    return isinstance(node, ast.With) and any(
        isinstance(item.context_expr, ast.Call)
        and isinstance(item.context_expr.func, ast.Name)
        and item.context_expr.func.id == "manager_lock"
        for item in node.items
    )


def unlocked_client_db_writes(tree: ast.Module) -> list:
    found = []

    def visit(node: ast.AST, stack: list, function_name: str) -> None:
        for child in ast.iter_child_nodes(node):
            if (
                isinstance(child, ast.Call)
                and (
                    (isinstance(child.func, ast.Name) and child.func.id in CLIENT_DB_WRITES)
                    or (isinstance(child.func, ast.Attribute) and child.func.attr in CLIENT_DB_WRITES)
                )
                and not any(is_client_db_lock(item) for item in stack)
            ):
                found.append(f"{function_name}:{child.lineno} {ast.unparse(child.func)}")
            visit(child, stack + [child], function_name)

    for function in tree.body:
        if isinstance(function, ast.FunctionDef) and (
            function.name.startswith("cmd_") or function.name == "run_access_update"
        ):
            visit(function, [], function.name)
    return found


@contextmanager
def signal_lock_contention(root: Path):
    """Сообщает первому писателю, когда ядро отклонило flock второго писателя."""
    real_flock = fcntl.flock

    def observed_flock(fd, operation):
        try:
            return real_flock(fd, operation)
        except BlockingIOError:
            if os.path.samestat(os.fstat(fd), (root / "manager.lock").stat()):
                (root / "fast-contended").touch()
            raise

    with mock.patch.object(fcntl, "flock", observed_flock):
        yield


def add_worker(argv: list) -> int:
    """Отдельный процесс xray-client add в общей песочнице.

    role=slow: после load_db ждёт подтверждённого конфликта блокировки внутри окна «xray -test + рестарт».
    role=fast: стартует, когда медленный писатель уже прочитал снимок.
    """
    root, name, role = Path(argv[0]), argv[1], argv[2]
    contention_timed_out = False

    def restart() -> None:
        nonlocal contention_timed_out
        if role == "slow":
            (root / "slow-loaded").touch()
            contention_timed_out = not wait_for_file(root / "fast-contended", WORKER_TIMEOUT // 2)

    if role == "fast" and not wait_for_file(root / "slow-loaded", WORKER_TIMEOUT):
        print("slow writer did not load the snapshot", file=sys.stderr)
        return 2
    try:
        with (
            signal_lock_contention(root),
            sandbox_patches(root, restart=restart, config_suffix=f".{name}"),
            redirect_stdout(StringIO()),
        ):
            client_command.cmd_add(name, prompt_for_access=False, connection_tag="vless-reality")
    finally:
        if role == "fast":
            (root / "fast-done").touch()
    if contention_timed_out:
        print("Второй писатель не встретил занятую manager.lock", file=sys.stderr)
        return 2
    return 0


# Второй писатель меняет подключения или клиента, пока медленный add держит снимок.
P1_001_WRITERS = {
    "add-connection": ("add-connection", "extra", "9443", "example.org"),
    "disable": ("disable", "bob"),
    "remove-connection": ("remove-connection", "vless-reality-2"),
}


def writer_worker(argv: list) -> int:
    """Отдельный процесс xray-client стартует после загрузки снимка медленным писателем."""
    root, action = Path(argv[0]), argv[1]
    if not wait_for_file(root / "slow-loaded", WORKER_TIMEOUT):
        print("slow writer did not load the snapshot", file=sys.stderr)
        return 2
    with signal_lock_contention(root), sandbox_patches(root, config_suffix=f".{action}") as box, \
            mock.patch.object(process, "tcp_port_in_use", return_value=False):
        result = box.run_cli("client", *P1_001_WRITERS[action])
        if result.exit_code:
            print(result.stderr, file=sys.stderr)
        return result.exit_code


def traffic_sync_worker(argv: list) -> int:
    root = Path(argv[0])
    with Sandbox(existing_config_dir=root, now="2026-10-06T12:30:00Z", tz="UTC") as box:
        if lock_is_free(box.paths.manager_lock):
            print("xray-traffic-sync стартовал без занятой manager.lock", file=sys.stderr)
            return 2
        inbound = next(item for item in box.config()["inbounds"] if item["tag"] == "vless-reality")
        email = inbound["settings"]["clients"][0]["email"]
        stats = json.dumps({"stat": [
            {"name": f"user>>>{email}>>>traffic>>>uplink", "value": "15"},
            {"name": f"user>>>{email}>>>traffic>>>downlink", "value": "30"},
        ]})
        command = (str(box.paths.xray_bin), "api", "statsquery", "--server=127.0.0.1:10085", "-pattern", "user>>>")
        box.processes.script({
            command: box.processes.ok(stats),
            XRAY_STOP_TIMEOUT_QUERY: box.processes.ok("t 90000000\n"),
        })
        result = box.run_cli("traffic-sync", "--quiet", "--exec-stop")
        print(result.stdout, end="")
        print(result.stderr, end="", file=sys.stderr)
        return result.exit_code


def start_worker(*args: str, function: str = "add_worker") -> subprocess.Popen:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT)
    code = f"import sys; from tests import test_client_manager_lock as t; sys.exit(t.{function}(sys.argv[1:]))"
    return subprocess.Popen(
        [sys.executable, "-c", code, *args],
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


class ClientWritersLockTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        make_sandbox(self.root)

    def test_concurrent_add_does_not_lose_client(self) -> None:
        """XR-REV-001: клиент, добавленный между load_db и save_db другого процесса, не теряется."""
        with ExitStack() as workers:
            processes = []
            for name, role in (("alice", "slow"), ("bob", "fast")):
                process = workers.enter_context(start_worker(str(self.root), name, role))
                workers.callback(process.kill)
                processes.append(process)
            for process in processes:
                _, stderr = process.communicate(timeout=WORKER_TIMEOUT)
                self.assertEqual(process.returncode, 0, stderr)
        self.assertEqual(db_client_names(self.root), {"alice", "bob"})
        self.assertEqual(config_client_names(self.root), {"alice", "bob"})

    def test_add_asks_access_days_before_taking_lock(self) -> None:
        lock_path = self.root / "manager.lock"
        events = []
        real_load_db = client_repository.load_db_from_sqlite

        def fake_input(_prompt: str) -> str:
            events.append(("input", lock_is_free(lock_path)))
            return "30"

        def spy_load_db(conn):
            events.append(("load_db", lock_is_free(lock_path)))
            return real_load_db(conn)

        with sandbox_patches(self.root) as box, \
            mock.patch("builtins.input", side_effect=fake_input), \
            mock.patch.object(client_repository, "load_db_from_sqlite", side_effect=spy_load_db):
            from tests.test_client_characterization import TerminalInput

            result = box.run_cli("client", "add", "alice", "--connection", "vless-reality", stdin=TerminalInput())

        self.assertEqual(result.exit_code, 0, result.stderr)
        self.assertEqual(events[0:2], [("load_db", True), ("input", True)])
        self.assertTrue(events[2:])
        self.assertTrue(all(event == ("load_db", False) for event in events[2:]))
        self.assertTrue(lock_is_free(lock_path))
        entry = client_repository.load_db_sql(db_path=self.root / "manager.db")["clients"]["alice"]
        self.assertTrue(entry.get("expiresAt"))

    def test_add_credential_for_existing_client_does_not_ask_access_days(self) -> None:
        with sandbox_patches(self.root), redirect_stdout(StringIO()):
            client_command.cmd_add("alice", prompt_for_access=False, connection_tag="vless-reality")

        with sandbox_patches(self.root), \
            mock.patch.object(client_command.sys.stdin, "isatty", return_value=True), \
            mock.patch("builtins.input", side_effect=AssertionError("ACCESS_DAYS must not be asked")), \
            redirect_stdout(StringIO()):
            client_command.cmd_add("alice", connection_tag="vless-reality-2")

        entry = client_repository.load_db_sql(db_path=self.root / "manager.db")["clients"]["alice"]
        self.assertEqual(set(entry["credentials"]), {"vless-reality", "vless-reality-2"})

    def test_add_stops_when_client_was_removed_before_lock(self) -> None:
        """59-R01: вопрос ACCESS_DAYS пропущен по снимку, где клиент был, а под lock его уже нет."""
        with sandbox_patches(self.root), redirect_stdout(StringIO()):
            client_command.cmd_add("alice", prompt_for_access=False, connection_tag="vless-reality")
        real_acquire_flock = core_locks.acquire_flock
        removed = []

        def remove_then_acquire(fd: int, timeout: float) -> None:
            # Другой процесс удалил клиента, пока эта команда ждала manager.lock.
            if not removed:
                removed.append("alice")
                client_command.cmd_remove("alice")
            real_acquire_flock(fd, timeout)

        stderr = StringIO()
        with sandbox_patches(self.root), \
            mock.patch.object(client_command.sys.stdin, "isatty", return_value=True), \
            mock.patch("builtins.input", side_effect=AssertionError("ACCESS_DAYS must not be asked")), \
            mock.patch.object(core_locks, "acquire_flock", side_effect=remove_then_acquire), \
            redirect_stdout(StringIO()), \
            redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as raised:
                client_command.cmd_add("alice", connection_tag="vless-reality-2")

        self.assertEqual(raised.exception.code, 1)
        self.assertIn("Client alice was added or removed by another operation", stderr.getvalue())
        self.assertEqual(db_client_names(self.root), set())
        self.assertEqual(config_client_names(self.root), set())

    def test_add_stops_when_client_appeared_before_lock(self) -> None:
        """59-R01: ACCESS_DAYS спрошен для нового клиента, а под lock клиент с этим именем уже есть."""

        def add_other_client_then_answer(_prompt: str) -> str:
            # Другой процесс добавил клиента с тем же именем, пока админ отвечал на вопрос.
            client_command.cmd_add("alice", prompt_for_access=False, connection_tag="vless-reality")
            return "30"

        stderr = StringIO()
        with sandbox_patches(self.root), \
            mock.patch.object(client_command.sys.stdin, "isatty", return_value=True), \
            mock.patch("builtins.input", side_effect=add_other_client_then_answer), \
            mock.patch.object(client_command.client_settings, "manager_timezone_label", return_value="UTC"), \
            redirect_stdout(StringIO()), \
            redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as raised:
                client_command.cmd_add("alice", connection_tag="vless-reality-2")

        self.assertEqual(raised.exception.code, 1)
        self.assertIn("Client alice was added or removed by another operation", stderr.getvalue())
        entry = client_repository.load_db_sql(db_path=self.root / "manager.db")["clients"]["alice"]
        self.assertEqual(set(entry["credentials"]), {"vless-reality"})
        self.assertFalse(entry.get("expiresAt"))

    def test_busy_lock_stops_writer_with_clear_error(self) -> None:
        holder = "pid=4242 cmd=xray-menu since=2026-10-08T10:00:00Z"
        error_lines = [
            f"ERROR: Другая операция менеджера ещё выполняется: {holder}",
            "Дождись её завершения и повтори команду.",
        ]
        commands = [
            (("add", "alice", "0", "--connection", "vless-reality"), 60, 1, error_lines),
        ]
        for purpose in ("expire-due", "enforce-limits"):
            commands.extend([
                ((purpose,), 30, 1, error_lines),
                ((purpose, "--quiet"), 30, 0, [
                    f"WARN: Другая операция менеджера ещё выполняется: {holder}. "
                    f"Шаг {purpose} пропущен, следующий запуск таймера повторит его."
                ]),
            ])

        config_before = (self.root / "config.json").read_text()
        acquire_flock = core_locks.acquire_flock

        for argv, timeout, exit_code, stderr_lines in commands:
            with self.subTest(argv=argv), sandbox_patches(self.root) as box:
                def acquire(fd, requested):
                    self.assertEqual(requested, timeout)
                    acquire_flock(fd, 0)

                with mock.patch.object(core_locks, "acquire_flock", side_effect=acquire), \
                    foreign_lock_holder(self.root / "manager.lock", holder):
                    result = box.run_cli("client", *argv)

                self.assertEqual(result.exit_code, exit_code)
                self.assertEqual(result.stderr.splitlines(), stderr_lines)
                self.assertEqual(result.stdout, "")

        self.assertEqual(db_client_names(self.root), set())
        self.assertEqual((self.root / "config.json").read_text(), config_before)

    def test_client_db_writes_in_commands_happen_under_lock(self) -> None:
        for module in ("client.py", "client_connections.py"):
            with self.subTest(module=module):
                tree = ast.parse((PACKAGE_DIR / "commands" / module).read_text(encoding="utf-8"))
                self.assertEqual(unlocked_client_db_writes(tree), [])


class LostUpdateScenariosTests(unittest.TestCase):
    """XR-REV-001, репро P1_001: устаревший снимок медленного `add carol` не откатывает чужие изменения."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        make_sandbox(self.root)
        with sandbox_patches(self.root), redirect_stdout(StringIO()):
            client_command.cmd_add("alice", prompt_for_access=False, connection_tag="vless-reality")
            client_command.cmd_add("alice", prompt_for_access=False, connection_tag="vless-reality-2")
            client_command.cmd_add("bob", prompt_for_access=False, connection_tag="vless-reality")

    def run_race(self, action: str) -> dict:
        slow = start_worker(str(self.root), "carol", "slow")
        fast = start_worker(str(self.root), action, function="writer_worker")
        results = []
        for process in (slow, fast):
            try:
                stdout, stderr = process.communicate(timeout=WORKER_TIMEOUT)
            except subprocess.TimeoutExpired:
                process.kill()
                stdout, stderr = process.communicate()
            results.append((process.returncode, stdout, stderr))

        for returncode, _stdout, stderr in results:
            self.assertEqual(returncode, 0, stderr)
        db = client_repository.load_db_sql(db_path=self.root / "manager.db")
        self.assertEqual(set(db["clients"]), {"alice", "bob", "carol"})
        self.assertIn("carol", config_client_names(self.root))
        self.assertTrue(lock_is_free(self.root / "manager.lock"))
        return db

    def inbound_tags(self) -> set:
        return {item["tag"] for item in json.loads((self.root / "config.json").read_text())["inbounds"]}

    def test_connection_added_by_other_process_is_not_lost(self) -> None:
        """Случай A для подключения: подключение, добавленное другим процессом, остаётся в базе и config.json."""
        db = self.run_race("add-connection")

        added = [
            tag
            for tag, item in client_repository.db_managed_connections(db).items()
            if item.get("name") == "extra"
        ]
        self.assertEqual(len(added), 1)
        self.assertIn(added[0], self.inbound_tags())

    def test_client_disabled_by_other_process_stays_disabled(self) -> None:
        """Случай B: устаревший снимок не возвращает отключённому клиенту `enabled`."""
        db = self.run_race("disable")

        self.assertIs(db["clients"]["bob"].get("enabled"), False)
        self.assertNotIn("bob", config_client_names(self.root))

    def test_connection_removed_by_other_process_does_not_come_back(self) -> None:
        """Случай C: удалённые подключение и credential не воскресают из устаревшего снимка."""
        db = self.run_race("remove-connection")

        self.assertNotIn("vless-reality-2", client_repository.db_managed_connections(db))
        self.assertEqual(set(db["clients"]["alice"]["credentials"]), {"vless-reality"})
        self.assertNotIn("vless-reality-2", self.inbound_tags())


def client_repository_write_calls(tree: ast.AST) -> set[str]:
    repository = "xray_vps_manager.clients.repository"
    imports = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    imports[alias.asname] = alias.name
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level:
                module = resolve_name("." * node.level + module, "xray_vps_manager.traffic")
            for alias in node.names:
                imports[alias.asname or alias.name] = f"{module}.{alias.name}"

    def qualified_name(node: ast.expr) -> str:
        if isinstance(node, ast.Name):
            return imports.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            return f"{qualified_name(node.value)}.{node.attr}"
        return ""

    writers = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            module, _, name = qualified_name(node.func).rpartition(".")
            if module == repository and (name.startswith("save_") or name == "write_db_to_sqlite_for_write"):
                writers.add(name)
    return writers


class TrafficSyncWithoutManagerLockTests(unittest.TestCase):
    """traffic-sync вызывается из ExecStop xray.service внутри рестарта под manager.lock."""

    def test_traffic_sync_does_not_take_manager_lock_or_write_clients(self) -> None:
        tree = ast.parse((PACKAGE_DIR / "traffic" / "sync.py").read_text(encoding="utf-8"))
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                names.update(alias.name for alias in node.names)
            elif isinstance(node, ast.Name):
                names.add(node.id)
            elif isinstance(node, ast.Attribute):
                names.add(node.attr)

        self.assertIn("traffic_lock", names)
        self.assertNotIn("manager_lock", names)
        self.assertEqual(client_repository_write_calls(tree), set())

    def test_client_repository_write_check_resolves_imports(self) -> None:
        snippets = (
            "from xray_vps_manager.clients import repository as repo\nrepo.save_client(conn, name, entry)",
            "import xray_vps_manager.clients.repository as repo\nrepo.save_client(conn, name, entry)",
            "import xray_vps_manager.clients.repository\nxray_vps_manager.clients.repository.save_client(conn, name, entry)",
            "from ..clients.repository import save_client as persist\npersist(conn, name, entry)",
        )
        for source in snippets:
            with self.subTest(source=source):
                self.assertEqual(client_repository_write_calls(ast.parse(source)), {"save_client"})

        traffic_write = "from xray_vps_manager.traffic import repository as repo\nrepo.save_totals(totals, history)"
        self.assertEqual(client_repository_write_calls(ast.parse(traffic_write)), set())

    def test_traffic_sync_holds_traffic_lock_during_runtime_query(self) -> None:
        with Sandbox() as box:
            command = (str(box.paths.xray_bin), "api", "statsquery", "--server=127.0.0.1:10085", "-pattern", "user>>>")

            def stats(*args, **kwargs):
                self.assertFalse(lock_is_free(box.paths.traffic_lock))
                return box.processes.ok('{"stat": []}')

            box.processes.script({command: stats})
            result = box.run_cli("traffic-sync", "--quiet")

            self.assertEqual((result.exit_code, result.stdout, result.stderr), (0, "", ""))
            self.assertTrue(lock_is_free(box.paths.traffic_lock))

    def test_traffic_sync_exits_after_traffic_lock_timeout_without_querying_xray(self) -> None:
        with Sandbox() as box, foreign_lock_holder(box.paths.traffic_lock, "cmd=traffic-sync"), \
                mock.patch.object(core_locks, "time") as clock:
            clock.monotonic.side_effect = (0, 60)

            result = box.run_cli("traffic-sync", "--quiet")

            self.assertEqual((result.exit_code, result.stdout), (1, ""))
            self.assertIn("ERROR: Другая операция менеджера ещё выполняется", result.stderr)
            self.assertIn("cmd=traffic-sync", result.stderr)
            self.assertEqual(box.processes.calls, [])
            self.assertFalse(lock_is_free(box.paths.traffic_lock))

    def test_exec_stop_preserves_final_delta_when_lock_is_released_before_deadline(self) -> None:
        for stop_seconds, release_after in ((90, 61), (60, 46)):
            with self.subTest(stop_seconds=stop_seconds, release_after=release_after):
                self.assert_final_traffic_delta(stop_seconds, release_after)

    def assert_final_traffic_delta(self, stop_seconds, release_after) -> None:
        with Sandbox() as box, foreign_lock_holder(box.paths.manager_lock, "cmd=restart"):
            email = next(
                item for item in box.config()["inbounds"] if item["tag"] == "vless-reality"
            )["settings"]["clients"][0]["email"]
            with database.write_session() as connection:
                connection.execute(
                    "INSERT INTO credential_traffic_totals("
                    "client_name, connection_tag, email, last_runtime_uplink, last_runtime_downlink"
                    ") VALUES ('alice', 'vless-reality', ?, 100, 200)",
                    (email,),
                )
            command = (str(box.paths.xray_bin), "api", "statsquery", "--server=127.0.0.1:10085", "-pattern", "user>>>")
            stats = json.dumps({"stat": [
                {"name": f"user>>>{email}>>>traffic>>>uplink", "value": "115"},
                {"name": f"user>>>{email}>>>traffic>>>downlink", "value": "230"},
            ]})
            clock = FakeClock()
            started = clock.now
            advance = clock.sleep

            def read_stats(*args, **kwargs):
                advance(2)
                return box.processes.ok(stats)

            box.processes.script({
                XRAY_STOP_TIMEOUT_QUERY: box.processes.ok(f"t {stop_seconds * 1_000_000}\n"),
                command: read_stats,
            })
            with box.paths.traffic_lock.open("w") as held:
                fcntl.flock(held.fileno(), fcntl.LOCK_EX)

                def advance_and_release(seconds):
                    advance(seconds)
                    if clock.now - started >= release_after:
                        fcntl.flock(held.fileno(), fcntl.LOCK_UN)

                with (
                    mock.patch.object(clock, "sleep", side_effect=advance_and_release),
                    mock.patch.object(core_locks, "time", clock),
                    mock.patch.object(traffic_sync, "time", clock),
                ):
                    result = box.run_cli("traffic-sync", "--quiet", "--exec-stop")

            self.assertEqual((result.exit_code, result.stdout, result.stderr), (0, "", ""))
            self.assertGreaterEqual(clock.now - started, release_after + 2)
            self.assertLess(clock.now - started, stop_seconds)
            self.assertEqual(box.processes.calls, [XRAY_STOP_TIMEOUT_QUERY, command])
            self.assertFalse(lock_is_free(box.paths.manager_lock))
            with database.session() as connection:
                row = connection.execute("SELECT incoming_bytes, outgoing_bytes FROM traffic_totals").fetchone()
                self.assertEqual(tuple(row), (15, 30))

    def test_exec_stop_uses_short_or_fallback_wait(self) -> None:
        cases = (("t 3000000", 3.0, 3.0), ("t 18446744073709551615", 60.0, 5.0), ("invalid", 60.0, 5.0))
        for value, lock_timeout, stats_timeout in cases:
            with self.subTest(value=value), Sandbox() as box:
                command = (
                    str(box.paths.xray_bin), "api", "statsquery", "--server=127.0.0.1:10085", "-pattern", "user>>>",
                )
                box.processes.script({
                    XRAY_STOP_TIMEOUT_QUERY: box.processes.ok(value),
                    command: box.processes.ok('{"stat": []}'),
                })
                with (
                    mock.patch.object(traffic_sync, "time", FakeClock()),
                    mock.patch.object(core_locks, "acquire_flock", wraps=core_locks.acquire_flock) as acquire,
                ):
                    result = box.run_cli("traffic-sync", "--quiet", "--exec-stop")
                self.assertEqual((result.exit_code, result.stdout, result.stderr), (0, "", ""))
                self.assertEqual(acquire.call_args.args[1], lock_timeout)
                self.assertEqual(box.processes.requests[1][1]["timeout"], stats_timeout)

    def test_exec_stop_does_not_start_write_after_deadline(self) -> None:
        with Sandbox() as box:
            command = (str(box.paths.xray_bin), "api", "statsquery", "--server=127.0.0.1:10085", "-pattern", "user>>>")
            clock = FakeClock()

            def read_stats(*args, **kwargs):
                clock.sleep(3)
                return box.processes.ok('{"stat": []}')

            box.processes.script({XRAY_STOP_TIMEOUT_QUERY: box.processes.ok("t 3000000"), command: read_stats})
            before = box.db_rows("traffic_totals", "credential_traffic_totals", "file_offsets")
            with mock.patch.object(traffic_sync, "time", clock):
                result = box.run_cli("traffic-sync", "--exec-stop")

            self.assertEqual(
                (result.exit_code, result.stdout, result.stderr),
                (1, "Traffic sync skipped: Xray stop deadline exceeded.\n", ""),
            )
            self.assertEqual(box.db_rows("traffic_totals", "credential_traffic_totals", "file_offsets"), before)

    def test_traffic_sync_finishes_while_manager_lock_is_busy(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        fixtures = TESTS_DIR / "fixtures"
        shutil.copyfile(fixtures / "config" / "reality-single.json", root / "config.json")
        (root / "server.env").write_text("MANAGER_TIMEZONE=UTC\n")
        with closing(database.initialize(root / "manager.db")) as connection, connection:
            connection.executescript((fixtures / "db" / "one-client.sql").read_text())
            connection.execute("""
                INSERT INTO credential_traffic_totals(
                    client_name, connection_tag, last_runtime_uplink, last_runtime_downlink
                )
                VALUES ('alice', 'vless-reality', 0, 0)
            """)

        lock = root / "manager.lock"
        # Родитель удерживает flock до завершения CLI в отдельном процессе.
        with foreign_lock_holder(lock, f"pid={os.getpid()} cmd=xray-client add"):
            self.assertFalse(lock_is_free(lock))
            with start_worker(str(root), function="traffic_sync_worker") as worker:
                try:
                    stdout, stderr = worker.communicate(timeout=WORKER_TIMEOUT)
                except subprocess.TimeoutExpired:
                    worker.kill()
                    worker.communicate()
                    self.fail("xray-traffic-sync не завершился при занятом manager.lock")
                self.assertEqual(worker.returncode, 0, (stdout, stderr))
            self.assertFalse(lock_is_free(lock))

        with closing(database.open_database(root / "manager.db", initialize=False)) as connection:
            rows = connection.execute("SELECT client_name, incoming_bytes, outgoing_bytes FROM traffic_totals")
            self.assertEqual([tuple(row) for row in rows], [("alice", 15, 30)])


if __name__ == "__main__":
    unittest.main()
