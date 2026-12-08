"""Запуск процессов, захват вывода и обратимая подмена для тестов."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import errno
import os
from pathlib import Path
import signal
import shutil
import socket
import subprocess
import sys
import threading
from collections.abc import Sequence

from xray_vps_manager.core.errors import Cancelled, ExternalCommandError, StateError
from xray_vps_manager.core.paths import paths

_handler = ContextVar('process_handler', default=None)
_cancellation = ContextVar('process_cancellation', default=None)
_CANCELLATION_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
WILDCARD_LISTEN_HOSTS = ('', '0.0.0.0', '::')


@dataclass(frozen=True)
class ExecutionIdentity:
    uid: int
    gid: int
    groups: tuple[int, ...]
    bounding_caps: tuple[str, ...]
    ambient_caps: tuple[str, ...]
    no_new_privs: bool

    def command(self, command: Sequence[str]) -> list[str]:
        """Выполнить exec с указанными credentials/capabilities без shell и PAM."""
        executable = shutil.which('setpriv')
        if executable is None:
            raise StateError('Для запуска пробы с правами службы нужен setpriv (util-linux).')
        def caps(values):
            return ','.join(('-all', *(f'+{name}' for name in values)))
        result = [executable, f'--reuid={self.uid}', f'--regid={self.gid}',
                  '--groups=' + ','.join(map(str, self.groups)) if self.groups else '--clear-groups',
                  '--inh-caps=' + caps(self.ambient_caps), '--ambient-caps=' + caps(self.ambient_caps),
                  '--bounding-set=' + caps(self.bounding_caps)]
        if self.no_new_privs:
            result.append('--no-new-privs')
        return [*result, '--', *command]


class UnexpectedProcessError(AssertionError):
    """Фейк не описывает команду; запуск настоящего процесса запрещён."""


class _SignalCancellation:
    def __init__(self, signals):
        self.signals = signals
        self.depth = 0
        self.pending = None
        self.delivered = False

    def handle(self, signum, _frame):
        if self.pending is None:
            self.pending = signum
        if not self.depth:
            self.deliver()

    def deliver(self):
        if self.pending is None or self.delivered:
            return
        self.delivered = True
        # Повторный сигнал не должен прервать остановку группы и уборку файлов.
        for sig in self.signals:
            signal.signal(sig, signal.SIG_IGN)
        error = Cancelled(f"Операция прервана сигналом {signal.Signals(self.pending).name}")
        error.exit_code = 128 + self.pending
        raise error


@contextmanager
def cancellation_signals(*, signals: tuple[signal.Signals, ...] = _CANCELLATION_SIGNALS):
    """На время пробы превратить INT/TERM/HUP в отмену с выполнением finally.

    Обработчики восстанавливаются; вложенный контекст использует владельца.
    Регистрация сигналов разрешена Python только в главном потоке.
    """
    if _cancellation.get() is not None:
        yield
        return
    if threading.current_thread() is not threading.main_thread():
        raise StateError("Диагностическую пробу нужно запускать в главном потоке.")
    scope = _SignalCancellation(signals)
    previous = {sig: signal.getsignal(sig) for sig in signals}
    token = _cancellation.set(scope)
    try:
        for sig in previous:
            signal.signal(sig, scope.handle)
        yield
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        _cancellation.reset(token)


@contextmanager
def defer_cancellation():
    """Доставить отмену после регистрации ресурса или завершения его очистки."""
    scope = _cancellation.get()
    if scope is None:
        yield
        return
    scope.depth += 1
    try:
        yield
    finally:
        scope.depth -= 1
        if not scope.depth:
            scope.deliver()


class ProcessCommandError(ExternalCommandError, subprocess.CalledProcessError):
    """Ошибка нового run, совместимая с прежними обработчиками CalledProcessError."""
    def __init__(self, result):
        detail = (result.stderr or result.stdout or '').strip()
        # Не вызываем cooperative super: CalledProcessError требует другой init.
        self.message = detail or f'Command failed: {result.args}'
        Exception.__init__(self, self.message)
        self.command = list(result.args)
        self.returncode = result.returncode
        self.output = result.stdout
        self.detail = detail
        self.hint = ''
        self.cmd = result.args
        self.stderr = result.stderr


@contextmanager
def fake(handler):
    """Подменить процессы и вернуть журнал argv; вложенные контексты обратимы.

    Callable получает argv и возвращает CompletedProcess или None (неизвестная
    команда). Объект с run(argv, **kwargs) дополнительно получает параметры
    запуска — этот протокол использует FakeProcesses песочницы.
    """
    calls = []
    token = _handler.set((handler, calls))
    try:
        yield calls
    finally:
        _handler.reset(token)


def _invoke(command, **kwargs):
    binding = _handler.get()
    if binding is None:
        return subprocess.run(command, **kwargs)
    if isinstance(command, (str, bytes)) or kwargs.get('shell'):
        raise UnexpectedProcessError('Подмена процессов требует argv без shell')
    handler, calls = binding
    argv = list(command)
    calls.append(argv.copy())
    if hasattr(handler, 'run'):
        result = handler.run(argv, **kwargs)
    else:
        result = handler(argv)
        if result is not None:
            result = subprocess.CompletedProcess(argv, result.returncode, result.stdout, result.stderr)
            for name in ('stdout', 'stderr'):
                value = getattr(result, name)
                if kwargs.get(name) is None and not kwargs.get('capture_output'):
                    if value:
                        getattr(sys, name).write(value)
                    setattr(result, name, None)
    if result is None:
        raise UnexpectedProcessError('Не задана внешняя команда: '+repr(argv))
    if kwargs.get('check'):
        result.check_returncode()
    return result


def run(command: Sequence[str], timeout: float | None = 30, *, input_text=None,
        check: bool = False, **kwargs) -> subprocess.CompletedProcess[str]:
    """Текстовый stdout/stderr; прежний позиционный timeout остаётся рабочим."""
    if input_text is not None:
        kwargs['input'] = input_text
    result = _invoke(list(command), text=True, stdout=subprocess.PIPE,
                     stderr=subprocess.PIPE, timeout=timeout, check=False, **kwargs)
    if check and result.returncode:
        raise ProcessCommandError(result)
    return result


def run_capture(command: Sequence[str], timeout: int = 30, input_text=None,
                **kwargs) -> subprocess.CompletedProcess[str]:
    """Совместимый адаптер: input=None и CalledProcessError как до переноса."""
    return _invoke(list(command), input=input_text, text=True, stdout=subprocess.PIPE,
                   stderr=subprocess.PIPE, timeout=timeout, **kwargs)


def run_stream(command: Sequence[str], *, timeout=None, check: bool = False, **kwargs) -> int:
    """Унаследовать stdout/stderr процесса; при check сохранить CalledProcessError."""
    result = _invoke(list(command), text=True, timeout=timeout, **kwargs)
    if check:
        result.check_returncode()
    return result.returncode


@contextmanager
def background(command: Sequence[str], *, output, env=None, stop_timeout: float = 3.0):
    """Владеть отдельной группой процесса: TERM, затем KILL и обязательный wait.

    Вывод идёт в файл, чтобы дочерний процесс не заблокировался на PIPE.
    fake использует start(argv, **kwargs) и тот же протокол poll/terminate/kill/wait.
    """
    with cancellation_signals():
        argv = list(command)
        binding = _handler.get()
        child = None
        simulated = binding is not None
        try:
            with defer_cancellation():
                if simulated:
                    handler, calls = binding
                    calls.append(argv.copy())
                    if not hasattr(handler, 'start'):
                        raise UnexpectedProcessError('Подмена не описывает фоновый процесс: '+repr(argv))
                    child = handler.start(argv, stdout=output, stderr=subprocess.STDOUT,
                                          stdin=subprocess.DEVNULL, env=env, start_new_session=True)
                else:
                    child = subprocess.Popen(argv, stdout=output, stderr=subprocess.STDOUT,
                                             stdin=subprocess.DEVNULL, env=env, start_new_session=True)
            yield child
        finally:
            with defer_cancellation():
                if child is not None:
                    def stop(sig):
                        if simulated:
                            (child.terminate if sig == signal.SIGTERM else child.kill)()
                        else:
                            try:
                                os.killpg(child.pid, sig)
                            except ProcessLookupError:
                                pass
                    try:
                        stop(signal.SIGTERM)
                        try:
                            child.wait(timeout=stop_timeout)
                        except subprocess.TimeoutExpired:
                            pass
                    finally:
                        # Также убираем потомков, если сам родитель уже завершился.
                        stop(signal.SIGKILL)
                        child.wait()


def tcp_endpoint_open(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def tcp_listener_owned_by(pid: int, host: str, port: int, *, proc_root: Path | None = None) -> bool:
    """Все подходящие LISTEN-сокеты должны быть открыты именно дочерним PID.

    Сверяем inode из Linux proc/net с proc/PID/fd. Недоступные сведения не
    считаются подтверждением. proc_root позволяет проверить формат на фикстуре.
    """
    if not isinstance(pid, int) or pid <= 0:
        return False
    binding = _handler.get()
    if binding is not None and proc_root is None:
        handler, _ = binding
        if not hasattr(handler, 'tcp_listener_owned_by'):
            raise UnexpectedProcessError('Подмена не описывает владельца TCP listener')
        return bool(handler.tcp_listener_owned_by(pid, host, port))
    root = (paths().proc_root if proc_root is None else proc_root) / str(pid)
    try:
        family = socket.AF_INET6 if ':' in host else socket.AF_INET
        address = socket.inet_pton(family, host)
        if sys.byteorder == 'little':
            address = b''.join(address[i:i+4][::-1] for i in range(0, len(address), 4))
        expected = address.hex().upper()
        possible = set()
        with (root / 'net' / ('tcp6' if family == socket.AF_INET6 else 'tcp')).open() as records:
            next(records, None)
            for line in records:
                fields = line.split()
                if len(fields) < 10 or fields[3] != '0A':
                    continue
                local, separator, raw_port = fields[1].partition(':')
                if (separator and int(raw_port, 16) == port
                        and local.upper() in (expected, '0' * len(expected))):
                    possible.add(fields[9])
        if not possible:
            return False
        for descriptor in (root / 'fd').iterdir():
            try:
                target = os.readlink(descriptor)
            except FileNotFoundError:
                continue
            if target.startswith('socket:[') and target.endswith(']'):
                possible.discard(target[8:-1])
            if not possible:
                return True
    except (OSError, ValueError):
        return False
    return False


def available_loopback_port() -> int:
    """Получить свободный локальный TCP-порт. Владельца проверяет запускающий процесс."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            return probe.getsockname()[1]
    except OSError as error:
        raise StateError("Cannot allocate a local TCP port for the route probe.", detail=str(error)) from error


def tcp_port_in_use(port: int, host: str = "") -> bool:
    """Занят ли TCP-порт в системе: пробный bind без listen перед созданием inbound или сменой порта (XR-REV-010).

    Пустой или wildcard `host` проверяет все адреса: `::` в dual-stack режиме, как слушает Xray, и `0.0.0.0`
    на случай выключенного IPv6; конкретный адрес — только его. SO_REUSEADDR убирает ложную занятость
    из-за TIME_WAIT, а bind на Linux всё равно отказывает, если порт слушает другой процесс (Caddy, другой
    сервис). Занятым считается только EADDRINUSE. Фактический старт проверит `restart_systemd_unit`.
    Unix-сокеты TCP-порт не занимают.
    """
    host = str(host or "").strip()
    if host.startswith("/") or host.startswith("@"):
        return False
    if host in WILDCARD_LISTEN_HOSTS:
        candidates = ((socket.AF_INET6, "::"), (socket.AF_INET, "0.0.0.0"))
    else:
        candidates = ((socket.AF_INET6 if ":" in host else socket.AF_INET, host),)
    for family, address in candidates:
        try:
            probe = socket.socket(family, socket.SOCK_STREAM)
        except OSError:
            continue
        with probe:
            try:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if family == socket.AF_INET6 and address == "::":
                    probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                probe.bind((address, port))
            except OSError as exc:
                if exc.errno == errno.EADDRINUSE:
                    return True
    return False




_SYSTEMD_COMPAT = ('DEFAULT_VERIFY_TIMEOUT', 'DEFAULT_POLL_INTERVAL', 'SHOW_TIMEOUT_FLOOR', 'UNIT_FAILED_SUBSTATES', 'WRITER_STOP_UNITS', 'WRITER_RESTART_UNITS', 'Runner', 'SystemdUnitStartError', 'active_units', 'stop_writer_units', 'restart_units', 'stop_systemd_unit', 'restart_systemd_unit', 'systemd_unit_state', 'systemd_exec_commands', 'verify_systemd_unit_started')


def __getattr__(name):
    if name in _SYSTEMD_COMPAT:
        from xray_vps_manager.core import systemd
        return getattr(systemd, name)
    raise AttributeError(name)
