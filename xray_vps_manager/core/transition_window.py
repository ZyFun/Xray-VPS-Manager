"""Окно фоновых служб для переходов между 3.3.5 и версиями 3.3.3/3.3.4.

Программа перехода также загружает этот модуль до установки пакета.
Поэтому здесь доступны только модули стандартной библиотеки.
"""
from contextlib import contextmanager
import fcntl
import json
import os
import subprocess
import sys
import tempfile
import time

SYSTEMD_UNIT_PATH = "/org/freedesktop/systemd1/unit/"
FLOCK = "/usr/bin/flock"
TRUE = "/usr/bin/true"
WINDOW_JOBS = {
    "3.3.3": ("xray-traffic-sync", "xray-client-expire", "xray-raw-log-rotate"),
    "3.3.4": ("xray-traffic-sync",),
}


def output(*command):
    return subprocess.check_output(command, text=True).strip()


def show(unit, field):
    return output("systemctl", "show", unit, "--property", field, "--value")


def loaded_condition(job, argv):
    path = SYSTEMD_UNIT_PATH + job.replace("-", "_2d") + "_2eservice"
    reply = json.loads(output("busctl", "--system", "--json=short", "get-property", "org.freedesktop.systemd1",
                              path, "org.freedesktop.systemd1.Service", "ExecCondition"))
    return any(row[0] == argv[0] and row[1] == argv and not row[2] for row in reply["data"])


class WindowCleanupError(RuntimeError):
    """Сбой завершения окна с результатом уже выполненного перехода."""


def check_units(version, *, require_active=True):
    active = []
    for job in WINDOW_JOBS[version]:
        if show(job + ".service", "LoadState") != "loaded":
            raise RuntimeError(f"Для окна менеджера нужна загруженная {job}.service.")
        state = show(job + ".timer", "ActiveState")
        if state == "active":
            active.append(job)
        elif require_active or state != "inactive":
            raise RuntimeError(f"Для полной диагностики нужен активный {job}.timer. Текущее состояние: {state}.")
    return tuple(active)


def verify_window(runtime, version, fd):
    path = window_lock(runtime, version)
    if fd is None or not os.path.samestat(os.fstat(fd), path.stat()):
        raise RuntimeError(f"Для {version} нужно действующее окно менеджера.")
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if not all(loaded_condition(job, condition_command(path)) for job in WINDOW_JOBS[version]):
        raise RuntimeError("Условия окна менеджера изменились.")


def window_lock(runtime, version):
    # Условия, оставшиеся от аварии на другой версии, не задержат посторонние службы.
    return runtime / f"xray-manager-335-update-{version}.lock"


def condition_command(path):
    return [FLOCK, "-n", "-s", str(path), TRUE]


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
def defer_jobs(runtime, version, *, resume=None):
    jobs = WINDOW_JOBS[version]
    resume = jobs if resume is None else resume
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
        failure = sys.exc_info()[1]
        errors = []
        for guard, inode in guards:
            try:
                if guard.exists() and not guard.is_symlink() and guard.stat().st_ino == inode and guard.read_text() == contents:
                    guard.unlink()
            except OSError as error:
                errors.append(str(error))
        try:
            if guards:
                subprocess.run(["systemctl", "daemon-reload"], check=True)
        except (OSError, subprocess.CalledProcessError) as error:
            errors.append(str(error))
        finally:
            os.close(fd)
        if deferred and resume:
            args = ["systemctl", "start"] if drained else ["systemctl", "--no-block", "start"]
            try:
                subprocess.run([*args, *(job + ".service" for job in resume)], check=True)
            except (OSError, subprocess.CalledProcessError) as error:
                errors.append(str(error))
        if errors:
            original = f"{failure}. " if failure is not None else ""
            raise WindowCleanupError(original + "Ошибка завершения окна менеджера: " + ", ".join(errors)) from failure
