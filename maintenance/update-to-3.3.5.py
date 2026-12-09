#!/usr/bin/env python3
"""Проверенный переход с 3.3.3 и 3.3.4 на 3.3.5."""
from contextlib import closing, contextmanager, ExitStack
from copy import deepcopy
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import shutil
import subprocess
import sys
import time
import tempfile


WINDOW_JOBS = {
    "3.3.3": ("xray-traffic-sync", "xray-client-expire", "xray-raw-log-rotate"),
    "3.3.4": ("xray-traffic-sync",),
}
RUNTIME = Path("/run")
PACKAGE = Path("/usr/local/lib/xray-vps-manager/xray_vps_manager/__init__.py")


def output(*command):
    return subprocess.check_output(command, text=True).strip()


def show(unit, field):
    return output("systemctl", "show", unit, "--property", field, "--value")


def installed_version(package):
    for version in ("3.3.3", "3.3.4", "3.3.5"):
        if f'__version__ = "{version}"' in package.read_text().splitlines():
            return version
    raise RuntimeError("Не удалось определить версию установленного пакета.")


def preflight():
    version = installed_version(PACKAGE)
    if version not in WINDOW_JOBS:
        raise RuntimeError("Эта процедура предназначена для установленной версии 3.3.3 или 3.3.4.")
    if version == "3.3.3":
        check = subprocess.run(["xray-vps-manager", "units", "sync", "--check"], capture_output=True, text=True)
        if check.returncode:
            prefix = "Отличающиеся systemd units: "
            drift = check.stdout.strip()
            if not drift.startswith(prefix) or "xray.service" in drift[len(prefix):].split(", "):
                raise RuntimeError(f"Проверьте определение xray.service до обновления. {drift} {check.stderr.strip()}")
    for job in WINDOW_JOBS[version]:
        if show(job + ".service", "LoadState") != "loaded" or show(job + ".timer", "ActiveState") != "active":
            raise RuntimeError(f"Для полной диагностики нужны загруженная {job}.service и активный {job}.timer.")
    return version


def loaded_condition(job, argv):
    path = "/org/freedesktop/systemd1/unit/" + job.replace("-", "_2d") + "_2eservice"
    reply = json.loads(output("busctl", "--system", "--json=short", "get-property", "org.freedesktop.systemd1",
                              path, "org.freedesktop.systemd1.Service", "ExecCondition"))
    return any(row[0] == argv[0] and row[1] == argv and not row[2] for row in reply["data"])


def manager_python(package):
    wrapper = package.parents[3] / "sbin/xray-manager-update"
    first = wrapper.read_bytes().splitlines()[0].decode()
    interpreter = first[2:]
    if interpreter == "/usr/bin/env python3":
        interpreter = shutil.which("python3") or ""
    if not first.startswith("#!") or not os.path.isabs(interpreter):
        raise RuntimeError("Не удалось подтвердить интерпретатор установленного обновлятора.")
    return interpreter


def verify_source(config, db_path, *, certified_indices=None):
    from xray_vps_manager.core.clock import utc_stamp
    from xray_vps_manager.db import database
    from xray_vps_manager.db.repositories import activity_blocklist
    from xray_vps_manager.xray.blocklist import sync_blocklist_rules
    from xray_vps_manager.xray.config import ensure_api_rule_first
    original = config.read_bytes()
    with closing(database.connect(db_path, read_only=True)) as db, database.transaction(db):
        known = activity_blocklist.list_blocks(db)
        active = activity_blocklist.active_blocks(db, utc_stamp())
        before = json.loads(original)
        candidate = json.loads(original)
        sync_blocklist_rules(candidate, active, known_items=known)
        ensure_api_rule_first(candidate)
        if repr(candidate) != repr(before) and certified_indices is not None:
            # При истечении срока допускается только штатное обновление подтверждённых
            # запретов. Здесь всё выполняется в памяти, а рабочий Xray продолжает обслуживать вход.
            stripped = deepcopy(before)
            from xray_vps_manager.xray import config as source_config
            if hasattr(source_config, "effective_routing_field"):
                independent = source_config.effective_routing_field(stripped, "rules", [])
            else:
                independent = stripped["routing"]["rules"]
            independent[:] = [rule for i, rule in enumerate(independent) if i not in certified_indices]
            without_blocks = deepcopy(before)
            sync_blocklist_rules(without_blocks, [], known_items=known)
            ensure_api_rule_first(without_blocks)
            expected = deepcopy(stripped)
            sync_blocklist_rules(expected, active, known_items=[])
            ensure_api_rule_first(expected)
            if repr(without_blocks) != repr(stripped) or repr(expected) != repr(candidate):
                raise RuntimeError("Старая синхронизация изменит независимые правила. Возврат остановлен.")
        elif repr(candidate) != repr(before):
            raise RuntimeError("Следующая синхронизация исходной версии изменит конфигурацию. Сверьте правила до обновления.")
    if config.read_bytes() != original:
        raise RuntimeError("Файл конфигурации изменился во время проверки.")
    return hashlib.sha256(original).hexdigest()


_VERIFY_CANDIDATE = """
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from xray_vps_manager import __version__, __file__ as origin
from xray_vps_manager.commands.manager_update import check_backup
from xray_vps_manager.routing import blocklist_history as history
from xray_vps_manager.db import database
if __version__ != '3.3.5' or Path(origin).resolve().parent != (Path(sys.argv[1]) / 'xray_vps_manager').resolve():
    sys.exit('Не подтверждён пакет исправления 3.3.5.')
if check_backup(Path(sys.argv[2])) != sys.argv[3]:
    sys.exit('Версия резервной копии отличается от работающей версии.')
if len(sys.argv) == 8 and sys.argv[7] == "check":
    with database.session(Path(sys.argv[5])) as db:
        record, _ = history.read(db, Path(sys.argv[4]).read_bytes())
    if not record or list(record) != json.load(sys.stdin):
        sys.exit("Запись исходного конфига изменилась перед возвратом.")
elif len(sys.argv) == 7:
    print(json.dumps(history.certify_source(Path(sys.argv[4]), Path(sys.argv[5]), sys.argv[3], sys.argv[6])))
"""


def check_marker(db, installed):
    row = db.execute("SELECT value, updated_at FROM manager_metadata WHERE key=?", ("activity.blocklist.appliedRules",)).fetchone()
    if row is None or list(row) != installed:
        raise RuntimeError("Подтверждение правил уже изменилось. Проверьте состояние менеджера.")


def restore_marker(db_path, prior, installed):
    from xray_vps_manager.db import database
    key = "activity.blocklist.appliedRules"
    with database.session(db_path) as db:
        db.execute("PRAGMA synchronous=EXTRA")
        with database.write_transaction(db):
            check_marker(db, installed)
            if prior is None:
                db.execute("DELETE FROM manager_metadata WHERE key=?", (key,))
            else:
                db.execute("UPDATE manager_metadata SET value=?, updated_at=? WHERE key=?", (*prior, key))


@contextmanager
def backup_workspace(destination):
    # Старый список принимает за бэкап любой непосредственный подкаталог.
    # Для отдельного тома можно вложить рабочую папку в существующий комплект:
    # старый restore читает из него только source, package и sbin.
    anchors = [path for path in sorted(destination.iterdir(), reverse=True)
               if not path.is_symlink() and (path / "manifest.json").is_file()
               and all((path / name).is_dir() for name in ("source", "package", "sbin"))]
    parents = [destination.resolve().parent, *anchors]
    for parent in parents:
        with ExitStack() as cleanup:
            try:
                directory = Path(cleanup.enter_context(tempfile.TemporaryDirectory(dir=parent, prefix=".pending-")))
                # Одинаковый st_dev бывает и у разных bind mounts. Проверяем rename
                # пустого файла: старый список видит только каталоги.
                probe = directory / "probe"
                probe.touch()
                with tempfile.NamedTemporaryFile(dir=destination, prefix=".probe-") as target:
                    probe.rename(target.name)
            except OSError as error:
                if parent != parents[-1]:
                    continue
                if error.errno == errno.EXDEV:
                    raise RuntimeError("Невозможно опубликовать проверенную копию через границу монтирования. "
                                       "Разместите каталог бэкапов в подкаталоге тома.") from error
                raise
            yield directory
            return


def verified_backup(update, tag, verify, version):
    destination = update.BACKUP_DIR
    destination.mkdir(parents=True, exist_ok=True)
    with backup_workspace(destination) as directory:
        try:
            update.BACKUP_DIR = directory
            staged = update.create_backup(tag)
        finally:
            update.BACKUP_DIR = destination
        subprocess.run([*verify, str(staged), version], check=True)
        saved = destination / staged.name
        if saved.exists():
            raise RuntimeError(f"Резервная копия уже существует: {saved}")
        staged.rename(saved)
        return saved


def run_stock_update(update, version, package, config, db_path):
    """Используем операции установленной версии; только она знает свой формат резервной копии."""
    from xray_vps_manager.core.locks import manager_lock
    from xray_vps_manager.core.paths import paths

    from xray_vps_manager.db import database

    def locked():
        return manager_lock(path=config.with_name("manager.lock"), purpose="переход на 3.3.5")

    tag = "v3.3.5"
    with update.update_lock("переход на v3.3.5"), tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        archive = update.download_release_archive(tag, tmp)
        source = update.safe_extract_archive(archive, tmp / "extract")
        update.validate_release_source(source)
        verify = [sys.executable, "-I", "-B", "-c", _VERIFY_CANDIDATE, str(source)]
        started = False
        marker = None
        try:
            with locked():
                if installed_version(package) != version:
                    raise RuntimeError("Версия изменилась после начала проверки.")
                digest = verify_source(config, db_path)
                subprocess.run([str(paths().xray_bin), "run", "-test", "-format", "json", "-config", str(config)], check=True)
                preview = tmp / "preview"
                preview.mkdir()
                (preview / "package").symlink_to(package.parents[1], target_is_directory=True)
                (preview / "source").symlink_to(update.SOURCE_DIR, target_is_directory=True)
                (preview / "sbin").symlink_to(update.SBIN_DIR, target_is_directory=True)
                subprocess.run([*verify, str(preview), version], check=True)
                saved = verified_backup(update, tag, verify, version)
                print(f"Резервная копия: {saved}", flush=True)
                marker = json.loads(output(*verify, str(saved), version, str(config), str(db_path), digest))
                if installed_version(package) != version or hashlib.sha256(config.read_bytes()).hexdigest() != digest:
                    raise RuntimeError("Исходные данные изменились до замены пакета.")
                started = True
                update.install_release_source(source)
                if hashlib.sha256(config.read_bytes()).hexdigest() != digest:
                    raise RuntimeError("Исходный файл изменился при замене пакета.")
            update.sync_raw_log_units()
            update.restart_manager_services()
            update.validate_installed_manager(True)
        except (Exception, KeyboardInterrupt):
            watched = {signal.SIGTERM, signal.SIGINT, signal.SIGHUP}
            previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, watched)
            try:
                with locked():
                    if started:
                        with closing(database.connect(db_path, read_only=True)) as db:
                            check_marker(db, marker[1])
                        subprocess.run([*verify, str(saved), version, str(config), str(db_path), digest, "check"],
                                       input=json.dumps(marker[1]), text=True, check=True)
                        verify_source(config, db_path, certified_indices=set(json.loads(marker[1][0])["source"]["indices"]))
                        subprocess.run([str(paths().xray_bin), "run", "-test", "-format", "json", "-config", str(config)], check=True)
                        update.restore_backup(saved)
                    if marker:
                        restore_marker(db_path, *marker)
                if started:
                    try:
                        update.sync_raw_log_units()
                    finally:
                        update.restart_manager_services()
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
            raise
        print(f"Xray VPS Manager обновлён до {tag}.")


def stock_entry(package, version, fd=None):
    if installed_version(package) != version:
        raise RuntimeError("Версия изменилась после предварительной проверки.")
    if version not in WINDOW_JOBS:
        raise RuntimeError("Неизвестная исходная версия.")
    path = window_lock(RUNTIME, version)
    if fd is None or not os.path.samestat(os.fstat(fd), path.stat()):
        raise RuntimeError(f"Для {version} нужно действующее окно менеджера.")
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if not all(loaded_condition(job, condition_command(path)) for job in WINDOW_JOBS[version]):
        raise RuntimeError("Условия окна менеджера изменились.")
    sys.path.insert(0, str(package.parents[1]))
    from xray_vps_manager import __version__, __file__ as origin
    from xray_vps_manager.commands import manager_update
    from xray_vps_manager.core.paths import paths
    if version not in ("3.3.3", "3.3.4") or __version__ != version or Path(origin).resolve() != package.resolve():
        raise RuntimeError("Не удалось подтвердить работающий пакет менеджера.")
    run_stock_update(manager_update, version, package, paths().config, paths().manager_db)


def window_lock(runtime, version):
    # Условия, оставшиеся от аварии на другой версии, не задержат посторонние службы.
    return runtime / f"xray-manager-335-update-{version}.lock"


def condition_command(path):
    return ["/usr/bin/flock", "-n", "-s", str(path), "/usr/bin/true"]


def wait_idle(jobs):
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        for job in jobs:
            service = job + ".service"
            state = show(service, "ActiveState")
            if state not in {"inactive", "activating", "active", "deactivating"}:
                raise RuntimeError(f"Проверьте состояние {service}: {state}")
            if state != "inactive" or output("systemctl", "list-jobs", "--no-legend", "--no-pager", service):
                break
        else:
            return
        time.sleep(1)
    raise RuntimeError("Обработчики менеджера не завершились за две минуты. Установка остановлена.")


@contextmanager
def defer_jobs(runtime, version):
    jobs = WINDOW_JOBS[version]
    # Когда процесс завершится, ядро снимет flock и условия снова разрешат запуски.
    path = window_lock(runtime, version)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    argv = condition_command(path)
    contents = "[Service]\nExecCondition=" + " ".join(argv) + "\n"
    guards = []
    deferred = False
    drained = False
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("Такое окно менеджера уже открыто.") from None
        for job in jobs:
            directory = runtime / "systemd/system" / (job + ".service.d")
            directory.mkdir(parents=True, exist_ok=True)
            if directory.is_symlink():
                raise RuntimeError(f"Проверьте ссылку {directory} перед обновлением.")
            guard = directory / f"95-virei-update-335-from-{version}.conf"
            with tempfile.NamedTemporaryFile(mode="w", dir=directory, prefix=".virei-") as handle:
                handle.write(contents)
                handle.flush()
                try:
                    os.link(handle.name, guard)
                except FileExistsError:
                    if guard.is_symlink() or not guard.is_file() or guard.read_text() != contents:
                        raise RuntimeError(f"Существующий файл {guard} требует проверки.") from None
                    guards.append((guard, guard.stat().st_ino))
                else:
                    guards.append((guard, os.fstat(handle.fileno()).st_ino))
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        deferred = True
        if not all(loaded_condition(job, argv) for job in jobs):
            raise RuntimeError("systemd не подтвердил временные условия запуска выбранных служб.")
        wait_idle(jobs)
        drained = True
        yield fd
    finally:
        try:
            for guard, inode in guards:
                if guard.exists() and not guard.is_symlink() and guard.stat().st_ino == inode and guard.read_text() == contents:
                    guard.unlink()
            if guards:
                subprocess.run(["systemctl", "daemon-reload"], check=True)
        finally:
            os.close(fd)
            if deferred:
                # Выполняются обычные проверки срока, лимитов и необходимости ротации после окна.
                args = ["systemctl", "start"] if drained else ["systemctl", "--no-block", "start"]
                subprocess.run([*args, *(job + ".service" for job in jobs)], check=True)


def launch_stock(package, version, lock_fd):
    args = [manager_python(package), "-I", "-B", __file__, "--stock-update", version]
    if lock_fd is not None:
        args.append(str(lock_fd))
    subprocess.run(args, check=True,
                   start_new_session=True, pass_fds=() if lock_fd is None else (lock_fd,))


def main():
    if os.geteuid() != 0:
        raise RuntimeError("Нужны права root.")
    version = preflight()
    # Завершаем уже начатую замену и её диагностику даже при закрытии терминала.
    # При гибели родителя тот же flock продолжает держать сам обновлятор.
    received = []
    watched = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
    previous = {sig: signal.signal(sig, lambda signum, frame: received.append(signum)) for sig in watched}
    try:
        with defer_jobs(RUNTIME, version) as lock_fd:
            if received:
                raise KeyboardInterrupt
            launch_stock(PACKAGE, version, lock_fd)
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    if received:
        raise KeyboardInterrupt


if __name__ == "__main__":
    def terminate(signum, frame):
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, signal.SIG_IGN)
        raise KeyboardInterrupt
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, terminate)
    try:
        if len(sys.argv) in (3, 4) and sys.argv[1] == "--stock-update" and os.geteuid() == 0:
            stock_entry(PACKAGE, sys.argv[2], int(sys.argv[3]) if len(sys.argv) == 4 else None)
        elif not sys.argv[1:]:
            main()
        else:
            sys.exit("Запустите программу перехода без аргументов с правами root.")
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"Обновление остановлено. {error}")
