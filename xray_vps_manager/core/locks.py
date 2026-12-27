"""Inter-process manager locks (target architecture, section 3.1)."""

from __future__ import annotations

import errno
import fcntl
import os
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from xray_vps_manager.core import paths
from xray_vps_manager.core.errors import LockTimeout
from xray_vps_manager.core.clock import utc_stamp

DEFAULT_TIMEOUT = 60.0
POLL_INTERVAL = 0.2
LOCK_FILE_MODE = 0o600
LOCK_TIMEOUT_MESSAGE = "Другая операция менеджера ещё выполняется"
LOCK_TIMEOUT_HINT = "Дождись её завершения и повтори команду."
MANAGER_UPDATE_LOCK_MESSAGE = "Другое обновление или откат менеджера уже выполняется"

_held_manager_locks: set[tuple[int, Path]] = set()


def lock_holder_line(purpose: str = "") -> str:
    command = Path(sys.argv[0]).name if sys.argv and sys.argv[0] else "python"
    cmd = " ".join(part for part in (command, purpose.strip()) if part)
    return f"pid={os.getpid()} cmd={cmd} since={utc_stamp()}"


def read_lock_holder(fd: int) -> str:
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        return os.read(fd, 4096).decode("utf-8", "replace").strip()
    except OSError:
        return ""


def write_lock_holder(fd: int, line: str) -> None:
    os.ftruncate(fd, 0)
    os.lseek(fd, 0, os.SEEK_SET)
    os.write(fd, (line + "\n").encode("utf-8"))


def acquire_flock(fd: int, timeout: float) -> None:
    deadline = time.monotonic() + max(0.0, float(timeout))
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                holder = read_lock_holder(fd)
                message = f"{LOCK_TIMEOUT_MESSAGE}: {holder}" if holder else LOCK_TIMEOUT_MESSAGE
                raise LockTimeout(message, hint=LOCK_TIMEOUT_HINT) from None
            time.sleep(min(POLL_INTERVAL, remaining))


@contextmanager
def hold_file_lock(
    path: Path, timeout: float, purpose: str = "", message: str = LOCK_TIMEOUT_MESSAGE,
    *, allow_missing_holder_on_enospc: bool = False,
) -> Iterator[None]:
    """Hold an exclusive flock on ``path`` and record the holder in it while the body runs."""
    fd = os.open(str(path), os.O_RDWR | os.O_CREAT, LOCK_FILE_MODE)
    try:
        try:
            acquire_flock(fd, timeout)
        except LockTimeout as exc:
            if message == LOCK_TIMEOUT_MESSAGE:
                raise
            text = exc.message.replace(LOCK_TIMEOUT_MESSAGE, message, 1)
            raise LockTimeout(text, hint=exc.hint) from None
        line = lock_holder_line(purpose)
        try:
            write_lock_holder(fd, line)
        except OSError as exc:
            # Для освобождения места достаточно уже взятого flock без подписи владельца.
            if not allow_missing_holder_on_enospc or exc.errno != errno.ENOSPC:
                raise
        try:
            yield
        finally:
            try:
                os.ftruncate(fd, 0)
            except OSError:
                pass
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


@contextmanager
def manager_lock(timeout: float = DEFAULT_TIMEOUT, *, purpose: str = "", path: Path | None = None) -> Iterator[None]:
    """Hold manager.lock around a state-changing operation.

    Reentrant within the process: a nested call does not take flock again.
    Never use it in traffic sync: it runs from ExecStop of xray.service while
    the Xray restart itself happens under this lock.
    """
    lock_path = path if path is not None else paths.MANAGER_LOCK_PATH
    key = (os.getpid(), lock_path.resolve())
    if key in _held_manager_locks:
        yield
        return

    with hold_file_lock(lock_path, timeout, purpose):
        _held_manager_locks.add(key)
        try:
            yield
        finally:
            _held_manager_locks.remove(key)


@contextmanager
def activity_lock(
    timeout: float = DEFAULT_TIMEOUT, *, purpose: str = "", allow_missing_holder_on_enospc: bool = False,
) -> Iterator[None]:
    """Блокировка парсера. Вложенность при удалении клиента: manager → activity."""
    with hold_file_lock(paths.paths().activity_lock, timeout, purpose,
                        allow_missing_holder_on_enospc=allow_missing_holder_on_enospc):
        yield


@contextmanager
def traffic_lock(timeout: float = DEFAULT_TIMEOUT, *, purpose: str = "") -> Iterator[None]:
    with hold_file_lock(paths.paths().traffic_lock, timeout, purpose):
        yield


def current_manager_operation() -> str:
    """Прочитать владельца без захвата manager.lock из ExecStop."""
    try:
        holder = paths.paths().manager_lock.read_text().strip()
        pid = int(holder.split(" ", 1)[0].removeprefix("pid="))
        if pid > 0:
            os.kill(pid, 0)
            return holder
    except (OSError, ValueError):
        pass
    return ""


def _check_waiting_owner(entry: int, message: str) -> None:
    try:
        os.lockf(entry, os.F_TEST, 0)
    except (BlockingIOError, PermissionError):
        raise LockTimeout(message, hint=LOCK_TIMEOUT_HINT) from None


@contextmanager
def telegram_poller_lock(timeout: float = 0.0, *, purpose: str = "poll-users") -> Iterator[None]:
    """Ожидающий owner входит после текущей пачки, до следующего опроса службы."""
    path = paths.paths().telegram_poller_lock
    message = "Опрос Telegram уже выполняется"
    # Каждый ожидающий владелец блокирует свой байт. F_TEST проверяет весь диапазон
    # без захвата; эксклюзивный байт виден и при проверке на чтение (glibc).
    entry = os.open(path.with_suffix(".entry.lock"), os.O_RDWR | os.O_CREAT, LOCK_FILE_MODE)
    try:
        if purpose == "owner":
            fcntl.lockf(entry, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, os.getpid(), os.SEEK_SET)
        else:
            # Не занимаем основной flock даже на время проверки, если owner уже ждёт.
            _check_waiting_owner(entry, message)
        with hold_file_lock(path, timeout, purpose, message):
            if purpose != "owner":
                # Регистрация могла появиться между первой проверкой и взятием flock.
                _check_waiting_owner(entry, message)
            yield
    finally:
        os.close(entry)


@contextmanager
def manager_update_lock(timeout: float = 0.0, *, purpose: str = "") -> Iterator[None]:
    """Serialize ``xray-manager-update --update/--rollback`` (manager-update.lock).

    Separate from manager.lock: an update holds it for minutes (xray-test), and
    timer writers taking manager.lock must not wait for it. By default a second
    update fails at once instead of waiting.
    """
    paths.MANAGER_UPDATE_LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    with hold_file_lock(paths.MANAGER_UPDATE_LOCK_PATH, timeout, purpose, MANAGER_UPDATE_LOCK_MESSAGE):
        yield


def launched_by_manager_update() -> bool:
    """Штатный обновлятор вызывает units sync в дочернем процессе под своей блокировкой."""
    try:
        with paths.MANAGER_UPDATE_LOCK_PATH.open("rb") as stream:
            try:
                fcntl.flock(stream.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                holder = read_lock_holder(stream.fileno())
                return holder.startswith(f"pid={os.getppid()} cmd=") and " --update " in holder
    except FileNotFoundError:
        pass
    return False
