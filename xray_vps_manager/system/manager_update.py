"""Manager update scenarios (target architecture, section 5: ``system/manager_update.py``).

For now only the wrappers' interpreter of migration step 0a lives here: which Python the commands in
/usr/local/sbin start with and MANAGER_PYTHON in server.env. Downloading releases, backups and rollback
stay in ``commands/manager_update.py`` until migration step 8 moves them. The scenario does not print:
the command shows WrappersResult.
"""

from __future__ import annotations

import ast
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Sequence, Tuple

from xray_vps_manager.core import interpreter as manager_interpreter
from xray_vps_manager.core.errors import ConflictError, LockTimeout
from xray_vps_manager.core.fs import remove_path, replace_file, set_root_executable, tree_digest
from xray_vps_manager.core.paths import Paths
from xray_vps_manager.core.settings import read_env as read_server_env, update_env as update_server_env

MANAGER_PYTHON_LOCK_TIMEOUT = 60.0


def interrupted_swap_digests(package: Path) -> tuple[str, str | None]:
    """Сверять оба каталога до и после диагностики, включая остатки очистки .new."""
    old = package.with_name(package.name + ".old")
    pending = package.with_name(package.name + ".new")

    def digest(directory: Path) -> str:
        if (directory.is_symlink() or not directory.is_dir()
                or any(p.is_symlink() or not (p.is_file() or p.is_dir()) for p in directory.rglob("*"))):
            raise ConflictError(f"Не подтверждён каталог прерванной замены пакета: {directory.name}.")
        return tree_digest(directory)

    try:
        return digest(old), digest(pending) if os.path.lexists(pending) else None
    except OSError as exc:
        raise ConflictError(f"Не удалось проверить каталоги .old и .new: {exc}") from exc


# Штатная обёртка сначала ищет пакет возле бандла: это аварийный путь при
# недоступном установленном каталоге. Сравниваем код без привязки к shebang.
_WRAPPER_START = f"""import sys
from pathlib import Path
root = Path(__file__).resolve().parent
installed = Path({str(Paths.default().lib_dir)!r})
if (root / "xray_vps_manager").is_dir():
    sys.path.insert(0, str(root))
elif installed.is_dir():
    sys.path.insert(0, str(installed))
"""


def valid_backup_wrapper(path: Path, name: str, *, bundled: bool) -> bool:
    if name == "xray-vps-manager":
        dispatch = "from xray_vps_manager.cli import main"
        call = "main()"
    else:
        command = name.removeprefix("xray-").removeprefix("set-")
        dispatch = "from xray_vps_manager.runner import run_command"
        call = f"run_command({command!r})"
    expected = _WRAPPER_START + f'{dispatch}\nif __name__ == "__main__":\n    {call}\n'
    try:
        data = path.read_bytes()
        if bundled and not data.startswith(manager_interpreter.ENV_SHEBANG.encode() + b"\n"):
            return False
        executable = data if bundled else manager_interpreter.with_shebang(data, manager_interpreter.ENV_SHEBANG)
        actual = ast.parse(executable)
    except (OSError, SyntaxError, ValueError):
        return False
    return ast.dump(actual) == ast.dump(ast.parse(expected))


@dataclass(frozen=True)
class WrappersResult:
    # None: no usable Python >= 3.12, the wrappers keep `#!/usr/bin/env python3`.
    interpreter: Optional[manager_interpreter.Interpreter]
    # MANAGER_PYTHON read from server.env ('' when absent or unreadable).
    configured: str = ""
    # (path, reason) of the rejected candidates, in selection order.
    skipped: Tuple[Tuple[str, str], ...] = ()
    # server.env could not be read, MANAGER_PYTHON was not taken into account.
    server_env_error: str = ""
    # MANAGER_PYTHON was written to server.env.
    recorded: bool = False
    # MANAGER_PYTHON was not written: manager.lock busy or an I/O error.
    record_error: str = ""


def write_wrappers(
    source_root: Path,
    target_dir: Path,
    names: Sequence[str],
    *,
    server_env_path: Path,
    remove_missing: bool,
    lock_timeout: float = MANAGER_PYTHON_LOCK_TIMEOUT,
) -> WrappersResult:
    """Write the wrappers ``names`` from ``source_root`` to ``target_dir`` with the shebang of the selected Python.

    The interpreter comes from ``core.interpreter.select_interpreter`` with MANAGER_PYTHON from
    ``server_env_path``; update and rollback use the same choice (user decision 2026-10-21), so a backup
    with `#!/usr/bin/env python3` or with a removed interpreter does not bring them back. Each wrapper is
    replaced with one rename, mode 0755, owner root; ``remove_missing`` (rollback) removes the wrappers
    absent from ``source_root``. Then MANAGER_PYTHON follows the absolute shebang: written under
    manager_lock only when it changed, a missing server.env is not created. An error writing a wrapper
    propagates; server.env problems are reported in the result and do not stop the update.
    """
    configured, server_env_error = configured_python(server_env_path)
    selection = manager_interpreter.select_interpreter(configured)
    interpreter = selection.interpreter
    shebang = manager_interpreter.shebang_line(interpreter.path if interpreter else "")
    target_dir.mkdir(parents=True, exist_ok=True)
    for name in names:
        source = source_root / name
        target = target_dir / name
        if remove_missing and not source.exists():
            remove_path(target)
            continue
        content = manager_interpreter.with_shebang(source.read_bytes(), shebang)
        replace_file(target, content, prepare=set_root_executable)
    recorded, record_error = record_python(server_env_path, interpreter, lock_timeout)
    return WrappersResult(interpreter, configured, selection.skipped, server_env_error, recorded, record_error)


def configured_python(server_env_path: Path) -> Tuple[str, str]:
    """(MANAGER_PYTHON, "") from server.env, or ("", error) when the file cannot be read."""
    # Автооткат неудачного обновления тоже выбирает интерпретатор: нечитаемый server.env его не прерывает.
    try:
        values = read_server_env(server_env_path)
    except (OSError, UnicodeError) as exc:
        return "", str(exc)
    return values.get(manager_interpreter.MANAGER_PYTHON_KEY, "").strip(), ""


def record_python(
    server_env_path: Path,
    interpreter: Optional[manager_interpreter.Interpreter],
    lock_timeout: float = MANAGER_PYTHON_LOCK_TIMEOUT,
) -> Tuple[bool, str]:
    """(written, error) of recording ``interpreter`` as MANAGER_PYTHON; nothing is written without an interpreter."""
    if interpreter is None or not server_env_path.exists():
        return False, ""
    try:
        if read_server_env(server_env_path).get(manager_interpreter.MANAGER_PYTHON_KEY) == interpreter.path:
            return False, ""
        # Под manager_lock (81-R02); занятая блокировка не прерывает обновление: ключ допишет следующее.
        update_server_env(
            {manager_interpreter.MANAGER_PYTHON_KEY: interpreter.path},
            path=server_env_path,
            timeout=lock_timeout,
        )
    except (OSError, UnicodeError, LockTimeout) as exc:
        return False, str(exc)
    return True, ""


def installed_units_sync_command(sbin_dir: Path, package_dir: Path) -> list[str]:
    """Выбрать CLI установленного пакета, а не канон загруженного обновлятора.

    При откате к версии до units sync остаётся её прежний raw-log CLI.
    Сам wrapper запускается напрямую и использует выбранный абсолютный shebang.
    """
    if (package_dir / "system" / "units.py").is_file():
        return [str(sbin_dir / "xray-vps-manager"), "units", "sync"]
    return [str(sbin_dir / "xray-activity"), "raw-log-timer-sync"]
