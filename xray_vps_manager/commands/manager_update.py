#!/usr/bin/env python3
"""Update Xray VPS Manager from GitHub Releases."""

from __future__ import annotations

import argparse
import ast
from functools import partial
import json
from contextlib import ExitStack, contextmanager
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from xray_vps_manager.core.http import http_json as _http_json
from xray_vps_manager.core.systemd import MANAGER_UNITS
from xray_vps_manager.commands.menu import MENU_VERSION
from xray_vps_manager.core import interpreter as manager_interpreter
from xray_vps_manager.core import transition_window
from xray_vps_manager.core.errors import LockTimeout
from xray_vps_manager.core.fs import recover_directory_swap, replace_directory, tree_digest
from xray_vps_manager.core.locks import manager_lock, manager_update_lock
from xray_vps_manager.core.paths import SERVER_ENV_PATH, paths
from xray_vps_manager.core.terminal import green, print_table, red, yellow
from xray_vps_manager.routing import geoip_warning
from xray_vps_manager.routing.blocklist_rollback import (
    compatible_rollback, complete_downgrade, pending_return, recover_interrupted_writer, require_reinstall_without_handoff,
)
from xray_vps_manager.system import manager_update as system_manager_update
from xray_vps_manager.xray.config import load_config

from xray_vps_manager.runner import command_entry, fail as _fail, require_root as _require_root

REPO_OWNER = "ZyFun"
REPO_NAME = "Xray-VPS-Manager"
REPO_SLUG = f"{REPO_OWNER}/{REPO_NAME}"
GITHUB_API_LATEST = f"https://api.github.com/repos/{REPO_SLUG}/releases/latest"
GITHUB_TAG_ARCHIVE = f"https://github.com/{REPO_SLUG}/archive/refs/tags/{{tag}}.tar.gz"

SOURCE_DIR = Path("/root/xray_server")
SBIN_DIR = Path("/usr/local/sbin")
MANAGER_LIB_DIR = Path("/usr/local/lib/xray-vps-manager")
MANAGER_PACKAGE_DIR = MANAGER_LIB_DIR / "xray_vps_manager"
BACKUP_DIR = Path("/usr/local/lib/xray-vps-manager-backups")
MANAGER_PYTHON_LOCK_TIMEOUT = system_manager_update.MANAGER_PYTHON_LOCK_TIMEOUT
MANAGER_SYSTEMD_UNITS = MANAGER_UNITS

MANAGER_WRAPPERS = (
    "xray-client",
    "xray-set-cascade",
    "xray-set-bypass",
    "xray-menu",
    "xray-activity",
    "xray-traffic-sync",
    "xray-update",
    "xray-backup",
    "xray-test",
    "xray-warp",
    "xray-telegram",
    "xray-vps-manager",
    "xray-manager-update",
)

SOURCE_ITEMS = (
    *MANAGER_WRAPPERS,
    "bootstrap.sh",
    "install.sh",
    "pyproject.toml",
    "README.md",
    "LICENSE",
    "tests",
    "xray_vps_manager",
)

REQUIRED_RELEASE_ITEMS = (
    *MANAGER_WRAPPERS,
    "bootstrap.sh",
    "install.sh",
    "xray_vps_manager",
)


class ManagerUpdateError(RuntimeError):
    """Raised for expected manager update failures."""


def ok(message: str) -> None:
    print(green(f"OK: {message}"))


def warn(message: str) -> None:
    print(yellow(f"WARN: {message}"))


def fail(message: str) -> None:
    print(red(f"FAIL: {message}"))


def run(command: list[str], timeout: int | None = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
    )


def compact_output(result: subprocess.CompletedProcess[str]) -> str:
    detail = (result.stderr or result.stdout or f"exit code {result.returncode}").strip()
    return "\n".join(detail.splitlines()[:12])


def require_root() -> None:
    _require_root(error_type=ManagerUpdateError)


def current_manager_version() -> str:
    return MENU_VERSION


def parse_version_tuple(value: str) -> tuple[int, ...]:
    match = re.search(r"v?(\d+(?:\.\d+){1,3})", value or "")
    if not match:
        return ()
    return tuple(int(part) for part in match.group(1).split("."))


def normalize_tag(tag: str) -> str:
    value = tag.strip()
    if re.fullmatch(r"\d+(?:\.\d+){1,3}(?:[-+][A-Za-z0-9._-]+)?", value):
        return f"v{value}"
    return value


def safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("_") or "unknown"


def release_archive_url(tag: str) -> str:
    return GITHUB_TAG_ARCHIVE.format(tag=tag)


http_json = partial(_http_json, user_agent='xray-manager-update')


def latest_release() -> dict:
    try:
        data = http_json(GITHUB_API_LATEST)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise ManagerUpdateError(
                f"В репозитории {REPO_SLUG} пока нет опубликованных релизов."
            ) from exc
        raise ManagerUpdateError(f"Не удалось получить latest release: HTTP {exc.code}") from exc
    except urllib.error.URLError as exc:
        raise ManagerUpdateError(f"Не удалось подключиться к GitHub: {exc.reason}") from exc

    tag = data.get("tag_name")
    if not tag:
        raise ManagerUpdateError("GitHub latest release не содержит tag_name.")
    return data


def print_update_check() -> int:
    latest = latest_release()
    current = current_manager_version()
    tag = latest["tag_name"]
    current_tuple = parse_version_tuple(current)
    latest_tuple = parse_version_tuple(tag)

    print(f"Current manager version: {current}")
    print(f"Latest GitHub release: {tag}")
    if latest.get("html_url"):
        print(f"Release page: {latest['html_url']}")

    if current_tuple and latest_tuple:
        if latest_tuple > current_tuple:
            ok(f"Доступно обновление менеджера: {current} -> {tag}")
            return 0
        if latest_tuple == current_tuple:
            ok("Установлена версия latest release.")
            return 0
        warn(f"Локальная версия новее latest release: {current} > {tag}")
        return 0

    warn("Не удалось сравнить версии как semver; сравни теги вручную.")
    return 0


def safe_extract_archive(archive: Path, destination: Path) -> Path:
    destination.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "r:gz") as tar:
        destination_root = destination.resolve()
        members = tar.getmembers()
        for member in members:
            if not (member.isfile() or member.isdir()):
                raise ManagerUpdateError(f"Неподдерживаемый тип файла в архиве: {member.name}")
            member_target = (destination / member.name).resolve()
            try:
                member_target.relative_to(destination_root)
            except ValueError as exc:
                raise ManagerUpdateError(f"Небезопасный путь в архиве: {member.name}") from exc
        tar.extractall(destination, filter="data")

    roots = [path for path in destination.iterdir() if path.is_dir()]
    if len(roots) != 1:
        raise ManagerUpdateError("Архив релиза должен содержать одну корневую папку.")
    return roots[0]


def download_release_archive(tag: str, destination: Path) -> Path:
    url = release_archive_url(tag)
    archive = destination / f"{safe_name(tag)}.tar.gz"
    request = urllib.request.Request(url, headers={"User-Agent": "xray-manager-update"})
    try:
        with urllib.request.urlopen(request, timeout=90) as response:
            with archive.open("wb") as output:
                shutil.copyfileobj(response, output)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise ManagerUpdateError(f"Релизный архив не найден для тега {tag}.") from exc
        raise ManagerUpdateError(f"Не удалось скачать архив релиза: HTTP {exc.code}") from exc
    except urllib.error.URLError as exc:
        raise ManagerUpdateError(f"Не удалось скачать архив релиза: {exc.reason}") from exc
    return archive


def remove_path(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path)


def chown_root(path: Path) -> None:
    if os.geteuid() != 0:
        return
    shutil.chown(path, user="root", group="root")


def chown_tree(path: Path) -> None:
    if not path.exists():
        return
    chown_root(path)
    if path.is_dir():
        for child in path.rglob("*"):
            chown_root(child)


def set_tree_permissions(path: Path) -> None:
    if not path.exists():
        return
    if path.is_dir():
        os.chmod(path, 0o755)
        for child in path.rglob("*"):
            if child.is_dir():
                os.chmod(child, 0o755)
            elif child.is_file():
                os.chmod(child, 0o644)
    elif path.is_file():
        os.chmod(path, 0o644)


def cleanup_appledouble(path: Path) -> None:
    if not path.is_dir():
        return
    for child in path.rglob("._*"):
        if child.is_file() or child.is_symlink():
            child.unlink()


def copy_path(source: Path, destination: Path) -> None:
    remove_path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if source.is_dir():
        shutil.copytree(source, destination, symlinks=False)
    else:
        shutil.copy2(source, destination)


def copy_known_items(source_root: Path, target_root: Path, item_names: tuple[str, ...], remove_missing: bool) -> None:
    target_root.mkdir(parents=True, exist_ok=True)
    for item_name in item_names:
        source = source_root / item_name
        target = target_root / item_name
        if source.exists():
            copy_path(source, target)
        elif remove_missing:
            remove_path(target)
    cleanup_appledouble(target_root)
    set_tree_permissions(target_root)
    for wrapper in MANAGER_WRAPPERS:
        wrapper_path = target_root / wrapper
        if wrapper_path.exists():
            os.chmod(wrapper_path, 0o755)
    install_path = target_root / "install.sh"
    if install_path.exists():
        os.chmod(install_path, 0o755)
    bootstrap_path = target_root / "bootstrap.sh"
    if bootstrap_path.exists():
        os.chmod(bootstrap_path, 0o755)
    chown_tree(target_root)


def validate_release_source(source_root: Path) -> None:
    missing = [item for item in REQUIRED_RELEASE_ITEMS if not (source_root / item).exists()]
    if missing:
        raise ManagerUpdateError("В архиве релиза не хватает файлов: " + ", ".join(missing))
    package = source_root / "xray_vps_manager"
    if not (package / "runner.py").exists():
        raise ManagerUpdateError("В архиве релиза нет xray_vps_manager/runner.py.")


def create_backup(target_tag: str, *, identity: dict | None = None) -> Path:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    backup = BACKUP_DIR / f"{timestamp}-{safe_name(current_manager_version())}-to-{safe_name(target_tag)}"
    if backup.exists():
        raise ManagerUpdateError(f"Backup уже существует: {backup}")
    version = package_version(MANAGER_PACKAGE_DIR)
    if not (MANAGER_PACKAGE_DIR / "runner.py").is_file() or not version:
        raise ManagerUpdateError("В установленном менеджере нет полного Python-пакета для резервной копии.")
    if parse_version_tuple(current_manager_version()) != parse_version_tuple(version):
        raise ManagerUpdateError("Установленная версия пакета изменилась. Повторите команду.")
    with tempfile.TemporaryDirectory(dir=BACKUP_DIR, prefix=".pending-") as directory:
        stage = Path(directory) / "backup"
        stage.mkdir()

        copy_known_items(SOURCE_DIR, stage / "source", SOURCE_ITEMS, remove_missing=False)
        copy_known_items(SBIN_DIR, stage / "sbin", MANAGER_WRAPPERS, remove_missing=False)
        copy_path(MANAGER_PACKAGE_DIR, stage / "package" / "xray_vps_manager")
        cleanup_appledouble(stage / "package")
        set_tree_permissions(stage / "package")
        chown_tree(stage / "package")

        manifest = {
            "createdUtc": timestamp,
            "currentVersion": current_manager_version(),
            "targetTag": target_tag,
            "sourceDir": str(SOURCE_DIR),
            "managerLibDir": str(MANAGER_LIB_DIR),
        }
        (stage / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        chown_tree(stage)
        check_backup(stage)
        if identity is not None:
            identity.update(name=backup.name, sha256=tree_digest(stage))
        stage.rename(backup)
    return backup


def report_wrappers(result: system_manager_update.WrappersResult) -> None:
    """Print what system.manager_update.write_wrappers did with the wrappers' interpreter (step 0a)."""
    if result.server_env_error:
        warn(f"{SERVER_ENV_PATH} не прочитан ({result.server_env_error}); MANAGER_PYTHON не учитывается.")
    for path, reason in result.skipped:
        label = f"MANAGER_PYTHON={path}" if path == result.configured else path
        warn(f"{label} пропущен: {reason}.")
    if result.interpreter is None:
        warn(
            f"Python >= 3.12 с модулями {', '.join(manager_interpreter.REQUIRED_MODULES)} не найден: "
            f"обёртки остаются с {manager_interpreter.ENV_SHEBANG}. Код менеджера совместим с Python 3.9 "
            "до версии 3.0.0; установи Python 3.12 рядом с системным python3 (docs/installation.md) "
            "и повтори обновление."
        )
    else:
        ok(
            f"Обёртки менеджера используют {result.interpreter.path} "
            f"(Python {manager_interpreter.format_version(result.interpreter.version)})."
        )
    if result.recorded:
        ok(f"MANAGER_PYTHON={result.interpreter.path} записан в {SERVER_ENV_PATH}.")
    if result.record_error:
        warn(f"MANAGER_PYTHON не записан в {SERVER_ENV_PATH}: {result.record_error}")


def write_wrappers(source_root: Path, *, remove_missing: bool) -> None:
    result = system_manager_update.write_wrappers(
        source_root,
        SBIN_DIR,
        MANAGER_WRAPPERS,
        server_env_path=SERVER_ENV_PATH,
        remove_missing=remove_missing,
        lock_timeout=MANAGER_PYTHON_LOCK_TIMEOUT,
    )
    report_wrappers(result)


def install_wrappers(source_root: Path) -> None:
    write_wrappers(source_root, remove_missing=False)


def restore_wrappers(source_root: Path) -> None:
    # Shebang выставляется заново тем же выбором, что при обновлении (решение 2026-10-21): бэкап до
    # переключения хранит `#!/usr/bin/env python3`, а путь в бэкапе может вести к удалённому интерпретатору.
    write_wrappers(source_root, remove_missing=True)


def prepare_package_tree(path: Path) -> None:
    cleanup_appledouble(path)
    set_tree_permissions(path)
    chown_tree(path)


def install_python_package(source_root: Path) -> None:
    MANAGER_LIB_DIR.mkdir(parents=True, exist_ok=True)
    replace_directory(source_root / "xray_vps_manager", MANAGER_PACKAGE_DIR, prepare=prepare_package_tree)


def install_release_source(source_root: Path, *, validated=False) -> None:
    if not validated:
        validate_release_source(source_root)
    copy_known_items(source_root, SOURCE_DIR, SOURCE_ITEMS, remove_missing=True)
    install_wrappers(source_root)
    install_python_package(source_root)


def sync_raw_log_units() -> None:
    # Имя сохраняется для старых вызывающих мест; новый пакет доставляет все units.
    command = system_manager_update.installed_units_sync_command(SBIN_DIR, MANAGER_PACKAGE_DIR)
    canonical = command[1:] == ["units", "sync"]
    if canonical:
        try:
            # Sync ограничивает ожидание lock и каждый systemctl сам. Общий
            # deadline снаружи мог бы убить его посреди восстановления файлов;
            # число активных экземпляров таймеров заранее неизвестно.
            result = run(command, timeout=None)
        except (subprocess.TimeoutExpired, OSError) as exc:
            raise ManagerUpdateError(f"Systemd units не удалось синхронизировать: {exc}") from exc
        if result.returncode:
            raise ManagerUpdateError(f"Systemd units не удалось синхронизировать: {compact_output(result)}")
        ok("Systemd units синхронизированы из установленного пакета.")
        return
    if not Path(command[0]).exists():
        warn("xray-activity не найден; raw-log rotation units не синхронизированы.")
        return
    try:
        result = run(command, timeout=30)
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise ManagerUpdateError(f"raw-log rotation units не удалось синхронизировать: {exc}") from exc
    if result.returncode == 0:
        ok("raw-log rotation systemd units синхронизированы.")
    else:
        warn(f"raw-log rotation units не удалось синхронизировать: {compact_output(result)}")


def restart_manager_services() -> None:
    systemctl = shutil.which("systemctl")
    if not systemctl:
        warn("systemctl не найден; перезапуск фоновых сервисов пропущен.")
        return

    daemon_reload = run([systemctl, "daemon-reload"], timeout=30)
    if daemon_reload.returncode == 0:
        ok("systemd daemon-reload выполнен.")
    else:
        warn(f"systemd daemon-reload не прошёл: {compact_output(daemon_reload)}")

    for unit in MANAGER_SYSTEMD_UNITS:
        result = run([systemctl, "try-restart", unit], timeout=30)
        if result.returncode == 0:
            ok(f"{unit} обновлён через try-restart.")
        else:
            warn(f"Не удалось обновить {unit}: {compact_output(result)}")

    reset_failed = run([systemctl, "reset-failed", *MANAGER_SYSTEMD_UNITS], timeout=30)
    if reset_failed.returncode != 0:
        warn(f"systemctl reset-failed не прошёл: {compact_output(reset_failed)}")


def validate_installed_manager(run_xray_test: bool) -> None:
    checks = [
        [str(SBIN_DIR / "xray-vps-manager"), "--help"],
        [str(SBIN_DIR / "xray-manager-update"), "--help"],
    ]
    for command in checks:
        result = run(command, timeout=20)
        if result.returncode != 0:
            raise ManagerUpdateError(f"Проверка {' '.join(command)} не прошла: {compact_output(result)}")

    if not run_xray_test:
        warn("xray-test пропущен по параметру --no-test.")
        return

    xray_test = SBIN_DIR / "xray-test"
    if not xray_test.is_file():
        raise ManagerUpdateError("В установленном менеджере отсутствует обязательная команда xray-test.")

    result = run([str(xray_test)], timeout=180)
    if result.returncode != 0:
        raise ManagerUpdateError(f"xray-test не прошёл после обновления:\n{compact_output(result)}")
    ok("xray-test прошёл после обновления.")


def backup_rows() -> list[list[str]]:
    if not BACKUP_DIR.exists():
        return []
    rows = []
    for backup in sorted(path for path in BACKUP_DIR.iterdir() if path.is_dir() and not path.name.startswith(".pending-")):
        manifest_path = backup / "manifest.json"
        manifest = {}
        if manifest_path.exists():
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                manifest = {}
        rows.append(
            [
                backup.name,
                manifest.get("currentVersion", ""),
                manifest.get("targetTag", ""),
                manifest.get("createdUtc", ""),
            ]
        )
    return rows


def list_backups() -> None:
    print_table(["Backup", "From", "Target", "Created UTC"], backup_rows(), empty_message="Бэкапы менеджера не найдены.")


def choose_backup(name: str | None) -> Path:
    if not BACKUP_DIR.exists():
        raise ManagerUpdateError("Бэкапы менеджера не найдены.")
    if name:
        backup = BACKUP_DIR / name
        if Path(name).name != name or name.startswith(".") or not backup.is_dir():
            raise ManagerUpdateError(f"Backup не найден: {name}")
        return backup
    backups = sorted(path for path in BACKUP_DIR.iterdir() if path.is_dir() and not path.name.startswith(".pending-"))
    if not backups:
        raise ManagerUpdateError("Бэкапы менеджера не найдены.")
    return backups[-1]


def package_version(package: Path) -> str | None:
    version_file = package / "__init__.py"
    if not version_file.is_file():
        return None
    try:
        module = ast.parse(version_file.read_bytes())
    except (SyntaxError, ValueError):
        return None
    body = module.body[1:] if ast.get_docstring(module) is not None else module.body
    if body and isinstance(body[0], ast.ImportFrom) and body[0].module == "__future__" and body[0].level == 0:
        if [(name.name, name.asname) for name in body[0].names] == [("annotations", None)]:
            body = body[1:]
    # В выпущенных бандлах __init__.py содержит строку описания и версию.
    # Не исполняем код архива, чтобы определить поколение до резервной копии.
    match body:
        case [ast.Assign(targets=[ast.Name(id="__version__")], value=ast.Constant(value=str() as version))]:
            pass
        case [ast.AnnAssign(target=ast.Name(id="__version__"), annotation=ast.Name(id="str"),
                            value=ast.Constant(value=str() as version))]:
            pass
        case _:
            return None
    return version if re.fullmatch(r"\d+(?:\.\d+){1,3}", version) else None


def check_backup_package(package: Path) -> None:
    # Загрузка точек входа из копии обнаруживает отсутствующие модули до первой записи.
    script = """
import sys, json
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from xray_vps_manager import __version__, __file__ as origin
from xray_vps_manager.cli import main
from xray_vps_manager.runner import COMMAND_MODULES, command_main, run_command
from xray_vps_manager.commands.manager_update import MANAGER_WRAPPERS, REQUIRED_RELEASE_ITEMS
if __version__ != sys.argv[2] or Path(origin).resolve().parent != (Path(sys.argv[1]) / "xray_vps_manager").resolve():
    sys.exit("Версия или каталог загруженного пакета не соответствует копии.")
if not callable(main) or not callable(run_command) or not {"menu", "manager-update"} <= COMMAND_MODULES.keys():
    sys.exit("В пакете отсутствуют команды меню или обновления.")
required_commands = {name.removeprefix("xray-").removeprefix("set-") for name in MANAGER_WRAPPERS if name != "xray-vps-manager"}
if (Path(origin).resolve().parent / 'system' / 'units.py').is_file():
    required_commands.add('units')
for name in set(COMMAND_MODULES) | required_commands:
    if not callable(command_main(name)):
        sys.exit(f"Не удалось загрузить команду {name}.")
print(json.dumps([MANAGER_WRAPPERS, REQUIRED_RELEASE_ITEMS]))
"""
    backup = package.parent.parent
    version = package_version(package)
    for directory in (package.parent, backup / "source"):
        result = run([sys.executable, "-I", "-B", "-c", script, str(directory), version], timeout=30)
        if result.returncode:
            raise ManagerUpdateError(f"Не удалось загрузить команды из backup {directory.name}: {compact_output(result)}")
        wrappers, required = json.loads(result.stdout)
        if directory == package.parent:
            for name in wrappers:
                if not (backup / "sbin" / name).is_file():
                    raise ManagerUpdateError(f"В backup отсутствует sbin/{name}.")
            for name in required:
                path = backup / "source" / name
                if not (path.is_dir() if name == "xray_vps_manager" else path.is_file() and path.stat().st_size):
                    raise ManagerUpdateError(f"В backup отсутствует или пуст source/{name}.")
            for group in ("source", "sbin"):
                for name in wrappers:
                    relative = Path(group) / name
                    if not system_manager_update.valid_backup_wrapper(backup / relative, name, bundled=group == "source"):
                        raise ManagerUpdateError(f"В backup повреждена или изменена штатная команда {relative}.")


def check_backup(backup: Path, *, manifest_out: dict | None = None) -> str:
    package_backup = backup / "package" / "xray_vps_manager"

    if not (package_backup / "runner.py").is_file():
        raise ManagerUpdateError(f"В backup нет Python-пакета: {backup}")
    version = package_version(package_backup)
    if version is None:
        raise ManagerUpdateError("Не удалось подтвердить версию Python-пакета в backup.")
    manifest_file = backup / "manifest.json"
    if manifest_file.is_file():
        try:
            manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
            declared = parse_version_tuple(manifest["currentVersion"])
        except (ValueError, KeyError, TypeError) as exc:
            raise ManagerUpdateError("Не удалось прочитать версию менеджера в manifest.json.") from exc
        if parse_version_tuple(version) != declared:
            raise ManagerUpdateError("Версии менеджера в manifest.json и Python-пакете не согласованы.")
        if manifest_out is not None:
            manifest_out.update(manifest)
    elif re.fullmatch(r"\d{14}-.+-to-.+", backup.name):
        raise ManagerUpdateError("В штатном backup нет завершающего manifest.json. Копирование остановлено.")
    check_backup_package(package_backup)
    return version


def recover_traffic_sync_package() -> None:
    """После проверки Xray вернуть прежний обработчик ExecStop до первого перезапуска."""
    wrapper = SBIN_DIR / "xray-traffic-sync"
    if not wrapper.is_file() or not os.access(wrapper, os.X_OK) or not system_manager_update.valid_backup_wrapper(
            wrapper, wrapper.name, bundled=False):
        raise ManagerUpdateError("Перед перезапуском Xray требуется рабочая обёртка xray-traffic-sync.")
    shebang = manager_interpreter.read_shebang(wrapper)
    command = manager_interpreter.shebang_command(shebang)
    if shebang != manager_interpreter.ENV_SHEBANG and (len(command) != 1 or not manager_interpreter.absolute_interpreter(command)):
        raise ManagerUpdateError("Не подтверждён интерпретатор xray-traffic-sync.")

    def check_old(old: Path) -> None:
        if old.is_symlink() or not old.is_dir():
            raise ManagerUpdateError("Не подтверждён прежний каталог для ExecStop Xray.")
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / "xray_vps_manager").symlink_to(old.resolve(), target_is_directory=True)
            script = ("import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]); "
                      "from xray_vps_manager.runner import command_main, run_command; import xray_vps_manager as p; "
                      "sys.exit(not (Path(p.__file__).resolve().parent == Path(sys.argv[2]).resolve() "
                      "and callable(run_command) and callable(command_main('traffic-sync'))))")
            result = run([*command, "-I", "-B", "-c", script, temp, str(old)], timeout=20)
            if result.returncode:
                raise ManagerUpdateError("Не загружается прежний обработчик ExecStop Xray.")

    recover_directory_swap(MANAGER_PACKAGE_DIR, validate_old=check_old)
    if not MANAGER_PACKAGE_DIR.is_dir():
        raise ManagerUpdateError("Не найден прежний пакет для учёта трафика. Перезапуск Xray остановлен.")


def backup_snapshot(backup: Path, stage: Path) -> dict[str, str]:
    """Привязать имя копии и содержимое одного закрытого снимка к попытке возврата."""
    copy_path(backup, stage)
    return {"name": backup.name, "sha256": tree_digest(stage)}


def restore_files_from(backup: Path, *, expected_package: tuple[Path, str] | None = None,
                       expected_swap: tuple[str, str | None] | None = None):
    if expected_package is not None:
        # Проверка конфигурации и ожидание служб могли занять время.
        package, version = expected_package
        if (package.is_symlink() or package_version(package) != version
                or (package != MANAGER_PACKAGE_DIR and os.path.lexists(MANAGER_PACKAGE_DIR))):
            raise ManagerUpdateError("Поколение пакета изменилось перед возвратом файлов.")
    if expected_swap is not None and system_manager_update.interrupted_swap_digests(MANAGER_PACKAGE_DIR) != expected_swap:
        raise ManagerUpdateError("Содержимое .old или .new изменилось перед возвратом файлов.")
    source = backup / "source"
    if source.exists():
        copy_known_items(source, SOURCE_DIR, SOURCE_ITEMS, remove_missing=True)
    if (backup / "sbin").exists():
        restore_wrappers(backup / "sbin")
    replace_directory(backup / "package/xray_vps_manager", MANAGER_PACKAGE_DIR, prepare=prepare_package_tree)


def restore_backup(backup: Path, *, protected_handoff=None, attempted_version=None, expected_backup=None, retry_stack=None,
                   run_xray_test=True, install_completed=False, named=False) -> None:
    package_backup = backup / "package" / "xray_vps_manager"
    version = package_version(package_backup)
    missing = not os.path.lexists(MANAGER_PACKAGE_DIR)
    # С 3.3.5 менеджер сам подтверждает происхождение правил блокировки.
    # У автоматического возврата всегда есть отпечаток именно этой установки.
    if expected_backup is not None or parse_version_tuple(version or "") >= (3, 3, 5):
        with tempfile.TemporaryDirectory(prefix="xray-manager-restore-") as tmp:
            stage = Path(tmp) / backup.name
            backup_id = backup_snapshot(backup, stage)
            if expected_backup is not None and backup_id != expected_backup:
                raise ManagerUpdateError("Исходная резервная копия изменилась после создания. Возврат остановлен.")
            attempt = pending_return()
            if attempt and attempt[1] != backup_id:
                raise ManagerUpdateError("Для повтора требуется та же неизменённая резервная копия менеджера.")
            manifest = {}
            if check_backup(stage, manifest_out=manifest) != version:
                raise ManagerUpdateError("Версия резервной копии изменилась при подготовке возврата.")

            retry_version = attempt[0] if retry_stack is not None and attempt else None
            target = retry_version or attempted_version
            if not target:
                # После прерывания обычного обновления цель подтверждают вместе манифест и имя копии.
                tag = manifest.get("targetTag")
                created = manifest.get("createdUtc")
                match = re.fullmatch(r"v(\d+(?:\.\d+){1,3})(?:[-+][A-Za-z0-9._-]+)?", tag) if isinstance(tag, str) else None
                if (match and isinstance(created, str) and re.fullmatch(r"\d{14}", created)
                        and manifest.get("currentVersion") == f"v{version}"
                        and stage.name == f"{created}-v{version}-to-{safe_name(tag)}"):
                    target = match[1]
            old = MANAGER_PACKAGE_DIR.with_name(MANAGER_PACKAGE_DIR.name + ".old")
            pending = MANAGER_PACKAGE_DIR.with_name(MANAGER_PACKAGE_DIR.name + ".new")
            live_version = None if missing else package_version(MANAGER_PACKAGE_DIR) or ""
            # До завершения rename мог остаться исходный пакет. После успешной
            # установки его повторное появление означает постороннюю замену.
            if install_completed and live_version != attempted_version:
                if missing:
                    raise ManagerUpdateError("После установки пакет отсутствует. Проверьте каталоги прерванной замены.")
                raise ManagerUpdateError(f"Ожидался установленный пакет {attempted_version}, "
                                         f"обнаружен {live_version or 'неизвестный'}.")
            interrupted_target = ""
            previous_writer = False
            expected_swap = None
            if missing:
                expected_swap = system_manager_update.interrupted_swap_digests(MANAGER_PACKAGE_DIR)
                old_version = package_version(old)
                interrupted_target = package_version(pending) or ""
                if not old_version or not (old / "runner.py").is_file():
                    raise ManagerUpdateError("Не подтверждено поколение прерванной замены пакета.")
                if not interrupted_target and (pending / "__init__.py").exists():
                    raise ManagerUpdateError("Не подтверждена версия пакета .new.")
                previous_writer = old_version == version
                if (not previous_writer and old_version != retry_version
                        and (not named or attempt or expected_backup is not None
                             or old_version in transition_window.WINDOW_JOBS or interrupted_target != version)):
                    raise ManagerUpdateError("Не подтверждено поколение прерванной замены пакета.")

                # В прямом обмене цель находится в .new, в обратном — в .old.
                if not target and interrupted_target:
                    raise ManagerUpdateError("Не подтверждена целевая версия прерванной замены .old и .new.")
                if not previous_writer and old_version != target:
                    raise ManagerUpdateError("Не подтверждена целевая версия прерванной замены пакета.")
                if interrupted_target and (not previous_writer or interrupted_target != target):
                    # После повторного прерывания в .new может быть только точная копия.
                    if interrupted_target != version or expected_swap[1] != tree_digest(stage / "package/xray_vps_manager"):
                        raise ManagerUpdateError("Пакет .new не соответствует резервной копии прерванного возврата.")
                expected_package = old, old_version
            else:
                if MANAGER_PACKAGE_DIR.is_symlink() or (retry_version and live_version not in (version, retry_version)):
                    raise ManagerUpdateError("Не подтверждено установленное поколение пакета.")
                expected_package = MANAGER_PACKAGE_DIR, live_version
            if retry_version:
                open_downgrade_window(retry_stack, retry_version, run_xray_test)
            elif expected_backup is None and not attempt and not missing:
                running_version = current_manager_version().removeprefix("v")
                if live_version == running_version:
                    # Явный откат из работающего выпуска.
                    attempted_version = live_version
                elif named and running_version == version:
                    # Возврат из отдельного исходного бандла до обратной замены пакета.
                    if (parse_version_tuple(target or "") < (3, 3, 5) or live_version != target
                            or not (MANAGER_PACKAGE_DIR / "runner.py").is_file()):
                        raise ManagerUpdateError("Установленный пакет не подтверждён как цель исходного обновления.")
                    attempted_version = target
            restore = partial(restore_files_from, stage, expected_package=expected_package, expected_swap=expected_swap)
            recover_interrupted_writer(interrupted_target, restore, backup_id=backup_id, writer_version=version,
                                       package=stage / "package" / "xray_vps_manager",
                                       live_version=live_version, protected_handoff=protected_handoff,
                                       previous_writer=previous_writer, attempted_version=attempted_version,
                                       retry_version=retry_version)
        return
    if pending_return() is not None:
        raise ManagerUpdateError("Сначала завершите возврат из исходной резервной копии менеджера.")
    version = check_backup(backup)
    with compatible_rollback(package_backup, MANAGER_PACKAGE_DIR, version,
                             before_restart=recover_traffic_sync_package if missing else None):
        restore_files_from(backup)


@contextmanager
def update_lock(purpose: str):
    """Serialize --update/--rollback; a busy lock is reported as a regular update error."""
    stack = ExitStack()
    try:
        stack.enter_context(manager_update_lock(purpose=purpose))
    except LockTimeout as exc:
        raise ManagerUpdateError(f"{exc.message}. {exc.hint}") from None
    with stack:
        yield


def update_to_tag(tag: str, force: bool, run_xray_test: bool) -> None:
    require_root()
    # Догоняющие службы должны получить уже освобождённую блокировку обновления.
    try:
        with ExitStack() as window_stack, update_lock(f"--update {tag}"):
            installed = install_tag(tag, force=force, run_xray_test=run_xray_test, window_stack=window_stack)
    except transition_window.WindowCleanupError as error:
        raise ManagerUpdateError(str(error)) from error
    if installed:
        ok(f"Xray VPS Manager обновлён до {installed}.")


def open_downgrade_window(stack, version, run_xray_test):
    try:
        resume = transition_window.check_units(version, require_active=run_xray_test)
        return stack.enter_context(transition_window.defer_jobs(paths().run_dir, version, resume=resume))
    except (RuntimeError, OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise ManagerUpdateError(f"Не удалось открыть окно менеджера перед возвратом: {error}") from error


def install_tag(tag: str, force: bool, run_xray_test: bool, *, window_stack=None) -> str | None:
    if pending_return() is not None:
        raise ManagerUpdateError("Сначала завершите начатый именованный возврат менеджера.")
    target_tag = normalize_tag(tag)
    current = current_manager_version()
    current_tuple = parse_version_tuple(current)
    target_tuple = parse_version_tuple(target_tag)

    def check_previous(old: Path) -> None:
        version = package_version(old)
        pending = MANAGER_PACKAGE_DIR.with_name(MANAGER_PACKAGE_DIR.name + ".new")
        next_version = package_version(pending) if not pending.is_symlink() else None
        if (old.is_symlink() or pending.is_symlink() or not (old / "runner.py").is_file() or not version
                or next_version not in (None, version) or parse_version_tuple(version) != current_tuple
                or package_version(SOURCE_DIR / "xray_vps_manager") != version):
            raise ManagerUpdateError("После прерванной замены не подтверждён единый комплект пакета и бандла. "
                                     "Выполните --rollback с именем исходной резервной копии из проверенного бандла.")
        recovery.enter_context(manager_lock(purpose="проверка маршрутов прерванной установки"))
        geoip_warning.require_compatible_markers(old, load_config(paths().config))
        require_reinstall_without_handoff()

    try:
        with ExitStack() as recovery:
            recover_directory_swap(MANAGER_PACKAGE_DIR, validate_old=check_previous)
    except OSError as error:
        raise ManagerUpdateError(f"Не удалось завершить прерванную замену пакета: {error}. Повторите команду.") from error
    if not force and current_tuple and target_tuple and target_tuple <= current_tuple:
        if target_tuple == current_tuple:
            ok(f"Версия {current} уже установлена. Для переустановки используй --force.")
        else:
            warn(f"Целевой тег {target_tag} старее текущей версии {current}. Для установки используй --force.")
        return

    with tempfile.TemporaryDirectory(prefix="xray-manager-update-") as tmp, ExitStack() as local_window:
        tmp_path = Path(tmp)
        archive = download_release_archive(target_tag, tmp_path)
        release_source = safe_extract_archive(archive, tmp_path / "extract")
        validate_release_source(release_source)

        target_package = release_source / "xray_vps_manager"
        target_version = package_version(target_package)
        if not target_version or (target_tuple and parse_version_tuple(target_version) != target_tuple):
            raise ManagerUpdateError(f"В архиве {target_tag} не подтверждена версия Python-пакета.")
        window_fd = None
        handoff = []
        if target_version in transition_window.WINDOW_JOBS:
            if not force:
                raise ManagerUpdateError(f"Для понижения до {target_version} нужен --force.")
            window_fd = open_downgrade_window(window_stack or local_window, target_version, run_xray_test)
        original_backup = {}
        backup = create_backup(target_tag, identity=original_backup)
        print(f"Backup: {backup}")
        with compatible_rollback(target_package, MANAGER_PACKAGE_DIR, target_version,
                                 backup_id=original_backup if window_fd is not None else None,
                                 capture_handoff=handoff.append if window_fd is not None else None) as finish_switch:
            install_completed = False
            try:
                if handoff:
                    # Архив проверен до окна. После последней сверки конфига начинаем копирование.
                    install_release_source(release_source, validated=True)
                else:
                    install_release_source(release_source)
                install_completed = True
                finish_switch()
                sync_raw_log_units()
                restart_manager_services()
                if window_fd is not None:
                    transition_window.verify_window(paths().run_dir, target_version, window_fd)
                validate_installed_manager(run_xray_test)
                if window_fd is not None:
                    transition_window.verify_window(paths().run_dir, target_version, window_fd)
            except (Exception, KeyboardInterrupt) as failure:
                warn("Обновление менеджера не прошло; восстанавливаю предыдущую версию.")
                try:
                    if window_fd is not None:
                        finish_switch()
                        transition_window.verify_window(paths().run_dir, target_version, window_fd)
                    restore_backup(backup, attempted_version=target_version, expected_backup=original_backup,
                                   protected_handoff=handoff[0] if handoff else None, install_completed=install_completed)
                    finish_switch()
                except Exception as recovery_error:
                    raise ManagerUpdateError(f"Ошибка обновления: {failure}. Возврат остановлен: {recovery_error}. "
                                             f"Исходная резервная копия: {backup.name}") from recovery_error
                try:
                    sync_raw_log_units()
                except ManagerUpdateError as exc:
                    warn(f"Синхронизация units при откате не прошла: {exc}")
                restart_manager_services()
                raise
            if handoff:
                complete_downgrade(handoff[0])

    return target_tag


def update_latest(force: bool, run_xray_test: bool) -> None:
    release = latest_release()
    update_to_tag(release["tag_name"], force=force, run_xray_test=run_xray_test)


def rollback(name: str | None, run_xray_test: bool) -> None:
    require_root()
    try:
        with ExitStack() as retry_stack, update_lock(f"--rollback {name or ''}".strip()):
            restored = rollback_locked(name, run_xray_test=run_xray_test, retry_stack=retry_stack)
    except transition_window.WindowCleanupError as error:
        raise ManagerUpdateError(str(error)) from error
    ok(f"Xray VPS Manager восстановлен из backup: {restored}")


def rollback_locked(name: str | None, run_xray_test: bool, *, retry_stack=None) -> str:
    if not name and pending_return() is not None:
        raise ManagerUpdateError("Укажите имя исходной резервной копии для продолжения возврата менеджера.")
    backup = choose_backup(name)
    restore_backup(backup, retry_stack=retry_stack, run_xray_test=run_xray_test, named=bool(name))
    sync_error = None
    try:
        sync_raw_log_units()
    except ManagerUpdateError as exc:
        sync_error = exc
        warn(f"Синхронизация units при откате не прошла: {exc}")
    restart_manager_services()
    validate_installed_manager(run_xray_test)
    if sync_error is not None:
        raise sync_error
    return backup.name


def usage() -> str:
    return f"""Usage:
  xray-manager-update --check
  xray-manager-update --update [TAG] [--force] [--no-test]
  xray-manager-update --backups
  xray-manager-update --rollback [BACKUP_NAME] [--no-test]

Examples:
  xray-manager-update --check
  xray-manager-update --update
  xray-manager-update --update {current_manager_version()}
  xray-manager-update --rollback
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(add_help=False, usage=argparse.SUPPRESS)
    parser.add_argument("--help", "-h", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--update", nargs="?", const="latest")
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--no-test", action="store_true")
    parser.add_argument("--backups", action="store_true")
    parser.add_argument("--rollback", nargs="?", const="")
    return parser


def selected_actions(args: argparse.Namespace) -> int:
    return sum(
        [
            bool(args.help),
            bool(args.check),
            args.update is not None,
            bool(args.backups),
            args.rollback is not None,
        ]
    )


@command_entry('manager-update')
def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    if args.help or selected_actions(args) == 0:
        print(usage())
        return
    if selected_actions(args) > 1:
        fail("Выбери только одно действие.")
        print(usage())
        sys.exit(1)

    try:
        if args.check:
            sys.exit(print_update_check())
        if args.backups:
            list_backups()
            return
        if args.rollback is not None:
            rollback(args.rollback or None, run_xray_test=not args.no_test)
            return
        if args.update is not None:
            if args.update == "latest":
                update_latest(force=args.force, run_xray_test=not args.no_test)
            else:
                update_to_tag(args.update, force=args.force, run_xray_test=not args.no_test)
            return
    except ManagerUpdateError as exc:
        _fail(str(exc))


if __name__ == "__main__":
    main()
