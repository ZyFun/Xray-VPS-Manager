"""Применение кандидата config.json с проверкой старта и атомарным откатом."""

from collections.abc import Callable
from dataclasses import dataclass, field
from contextlib import ExitStack, contextmanager
from datetime import timedelta
import json
import os
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory, mkstemp
import time
from subprocess import CalledProcessError, TimeoutExpired

from xray_vps_manager.core import clock, fs, paths, process, systemd
from xray_vps_manager.core.errors import ApplyConfigError, Cancelled, ConflictError, ManagerError, ProbePortConflict
from xray_vps_manager.xray.config import parse_config

CONFIG_BACKUP_KEEP = 20


@dataclass(frozen=True)
class ApplyResult:
    changed: bool
    backup: Path | None = None
    restarted: bool = False
    verified_ports: tuple[int, ...] = ()
    installed_bytes: bytes | None = field(default=None, repr=False, compare=False)


def _permissions(path: Path) -> None:
    fs.chown_xray(path)
    path.chmod(0o640)


def _backup_path(path: Path) -> Path:
    moment = clock.now()
    # Повторное применение в одну микросекунду не должно затирать прежнюю копию.
    while True:
        stamp = moment.strftime("%Y%m%d%H%M%S%f")
        backup = path.with_name(f"{path.name}.bak.{stamp}")
        if not os.path.lexists(backup):
            return backup
        moment += timedelta(microseconds=1)


def _backup_stamp_key(stamp: str, legacy_tag: str | None) -> str | None:
    # install.sh пишет обычные копии с UTC до секунд; Python-пути, включая старый
    # Telegram, — до микросекунд. Иные числовые суффиксы не участвуют в ротации.
    if len(stamp) == 20:
        return stamp
    if legacy_tag is None and len(stamp) == 14:
        return stamp + "000000"
    return None


def _detail(error: BaseException, limit: int = 12) -> str:
    parts = [str(error) or type(error).__name__]
    for name in ("detail", "stderr", "stdout", "output"):
        value = getattr(error, name, "")
        if isinstance(value, bytes):
            value = value.decode(errors="replace")
        if value and value not in parts:
            parts.append(str(value))
    return "\n".join("\n".join(parts).splitlines()[:limit])


def config_test_command(path: Path | None = None, *, binary: Path | None = None,
                        json_format: bool = False) -> list[str]:
    """Команда проверки для обычного запуска и потокового вывода ручного меню."""
    command = [str(binary or paths.paths().xray_bin), "run", "-test"]
    if json_format:
        command.extend(["-format", "json"])
    command.extend(["-config", str(path or paths.paths().config)])
    return command


def test_config_file(path: Path | None = None, *, binary: Path | None = None,
                     asset_dir: Path | None = None, json_format: bool = False,
                     check: bool = True):
    """Проверить указанный файл выбранным бинарником/assets, ничего не устанавливая."""
    command = config_test_command(path, binary=binary, json_format=json_format)
    env = {**os.environ, "XRAY_LOCATION_ASSET": str(asset_dir)} if asset_dir is not None else None
    return process.run(command, timeout=30, check=check, env=env)


def _local_ports(config: dict) -> list[tuple[str, int]]:
    from xray_vps_manager.xray.config import inbound_listen_endpoints
    return [endpoint for endpoint in inbound_listen_endpoints(config)
            if endpoint[0] in {"127.0.0.1", "::1"}]


def restart_installed_config(*, verify_timeout: float = systemd.DEFAULT_VERIFY_TIMEOUT,
                             reason: str = "", expected: bytes | None = None) -> ApplyResult:
    """Проверить и обязательно запустить установленный комплект под lock сценария.

    Байты config.json и технические копии не меняются. Откат архива, бинарника
    или assets выполняет владеющий ими сценарий, включая отмену операции.
    """
    stage = "test"
    try:
        path = paths.paths().config
        config = json.loads(expected if expected is not None else path.read_bytes())
        test_config_file()
        ports = _local_ports(config)
        stage = "restart"
        if expected is None:
            systemd.restart_unit("xray", verify_timeout=verify_timeout, ports=ports)
        else:
            _restart_checked(expected, ports, verify_timeout)
        return ApplyResult(False, restarted=True,
                           verified_ports=tuple(port for _, port in ports) if verify_timeout > 0 else ())
    except BaseException as error:
        failure = ApplyConfigError(
            "Не удалось запустить установленную конфигурацию Xray" + (f" ({reason})" if reason else ""),
            stage="verify" if isinstance(error, systemd.SystemdUnitStartError) else stage,
            detail=_detail(error),
        )
        if isinstance(error, KeyboardInterrupt):
            failure.exit_code = 130
        raise failure from error


class ConfigChangedBeforeInstall(ApplyConfigError):
    """Проверенная версия файла уже заменена другим писателем."""

    installation_not_started = True


def check_current_config(path: Path, expected: bytes) -> None:
    if path.read_bytes() != expected:
        raise ConfigChangedBeforeInstall("Рабочий конфиг изменился после проверки. Повторите операцию.",
                                         stage="write")


def _restart_checked(expected: bytes, ports: list[tuple[str, int]], verify_timeout: float) -> None:
    path = paths.paths().config

    def check_installed() -> None:
        if path.read_bytes() != expected:
            raise ConflictError("Рабочий конфиг изменился во время перезапуска Xray.")

    systemd.restart_unit("xray", verify_timeout=verify_timeout, ports=ports, before_start=check_installed)
    check_installed()


def _install_working_file(path: Path, data: bytes, *, durable: bool, expected: bytes | None = None,
                          before_replace: Callable[[], None] | None = None) -> None:
    def prepare(staged: Path) -> None:
        _permissions(staged)
        if durable:
            fs.sync_path(staged)
        if expected is not None:
            check_current_config(path, expected)
        if before_replace is not None:
            before_replace()

    fs.replace_file(path, data, prepare=prepare)
    if durable:
        fs.sync_path(path.parent)


def _restore(data: bytes, *, restart: bool, verify_timeout: float, durable: bool = False,
             expected: bytes | None = None) -> None:
    ports = _local_ports(json.loads(data)) if restart else ()
    _install_working_file(paths.paths().config, data, durable=durable, expected=expected)
    if restart:
        _restart_checked(data, ports, verify_timeout)


def _restore_probe(original: bytes, probe: bytes, verify_timeout: float) -> None:
    path = paths.paths().config
    if probe != original and path.read_bytes() == original:
        restart_installed_config(verify_timeout=verify_timeout, expected=original)
    else:
        _restore(original, restart=True, verify_timeout=verify_timeout, expected=probe)


def _test_candidate(data: bytes) -> None:
    """Проверить временный файл и убрать его до изменения рабочего конфига."""
    candidate = paths.paths().config.with_suffix(".tmp.json")
    # Сохраняем уже существующий файл оператора и остаток прерванной проверки.
    try:
        fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        fd, name = mkstemp(prefix=".xray-manager-", suffix=".json", dir=candidate.parent)
        candidate = Path(name)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(data)
        _permissions(candidate)
        test_config_file(candidate, json_format=True)
    except BaseException as error:
        try:
            candidate.unlink(missing_ok=True)
        except OSError as cleanup_error:
            raise ApplyConfigError("Не удалось проверить конфигурацию Xray", stage="test",
                                   detail=_detail(error, 6) + "\nОчистка кандидата: "
                                   + _detail(cleanup_error, 6)) from cleanup_error
        raise
    candidate.unlink(missing_ok=True)


@contextmanager
def temporary_config(config: dict, *, verify_timeout: float = systemd.DEFAULT_VERIFY_TIMEOUT):
    """Установить конфиг пробы и обязательно вернуть C0 без технического бэкапа.

    Сценарий держит manager.lock всё время пробы. Диагностика не нормализует
    старый конфиг и не требует инвариантов постоянного apply. Даже совпавший
    кандидат запускается заново. Ошибка возврата всегда фатальна.
    """
    path = paths.paths().config
    stage = "test"
    installed = False
    original = None
    error = None
    try:
        original = path.read_bytes()
        parse_config(original)
        data = (json.dumps(config, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        _test_candidate(data)
        stage = "write"
        ports = _local_ports(config)
        # Отмена после rename также должна вернуть исходные байты.
        installed = True
        _install_working_file(path, data, durable=False, expected=original)
        stage = "restart"
        _restart_checked(data, ports, verify_timeout)
        stage = "probe"
        yield
    except BaseException as exc:
        error = exc
    finally:
        if installed and not (stage == "write" and isinstance(error, ConfigChangedBeforeInstall)):
            try:
                if stage == "write" and path.read_bytes() == original:
                    installed = False
                else:
                    _restore_probe(original, data, verify_timeout)
            except BaseException as rollback_error:
                raise ApplyConfigError(
                    "Не удалось восстановить Xray после временной пробы", stage="rollback",
                    detail=("Проба: " + _detail(error, 6) + "\n" if error else "")
                    + "Возврат: " + _detail(rollback_error, 6),
                ) from rollback_error
    if error is not None:
        if stage == "probe" or isinstance(error, ConfigChangedBeforeInstall):
            raise error
        failure = ApplyConfigError(
            "Не удалось запустить временную конфигурацию Xray",
            stage="verify" if isinstance(error, systemd.SystemdUnitStartError) else stage,
            restored=installed, detail=_detail(error),
        )
        if isinstance(error, KeyboardInterrupt):
            failure.exit_code = 130
        raise failure from error


def restore_config_backup(backup: ApplyResult | Path | None, *, restart: bool = True,
                          verify_timeout: float = systemd.DEFAULT_VERIFY_TIMEOUT, durable: bool = False) -> None:
    """Компенсировать успешный apply после ошибки следующего шага БД/Caddy.

    Не вызывается после ошибки самого apply. None означает, что apply не менял
    файл. Копия возвращается байт-в-байт, без нового бэкапа и без ротации.
    """
    expected = None
    if isinstance(backup, ApplyResult):
        expected = backup.installed_bytes
        backup = backup.backup
    if backup is None:
        return
    try:
        _restore(backup.read_bytes(), restart=restart, verify_timeout=verify_timeout, durable=durable,
                 expected=expected)
    except BaseException as error:
        raise ApplyConfigError("Не удалось восстановить конфигурацию Xray", stage="rollback",
                               backup=backup, detail=_detail(error)) from error


def apply_config(config: dict, *, restart: bool = True,
                 verify_timeout: float = systemd.DEFAULT_VERIFY_TIMEOUT,
                 reason: str = "", on_applied: Callable[[ApplyResult], None] | None = None,
                 before_install: Callable[[], None] | None = None, durable: bool = False,
                 expected_original: bytes | None = None, rewrite_identical: bool = False) -> ApplyResult:
    """Проверить кандидат, записать и применить; manager.lock берёт вызывающий сценарий.

    БД и server.env принадлежат сценарию. При ошибке старый файл восстанавливается
    байт-в-байт; restored=True означает также успешную проверку рестарта отката.
    Перед заменой остаётся до 20 технических копий, включая копию для отката.
    reason — контекст ошибки без вывода. on_applied передаёт результат до
    возврата управления сценарию, которому может понадобиться отменить запись.
    before_install вызывается после проверки кандидата до изменения рабочего файла.
    При durable данные файла и запись каталога закреплены до возврата успешного результата.
    """
    return _apply_config(lambda: config, restart=restart, verify_timeout=verify_timeout,
                         reason=reason, on_applied=on_applied, before_install=before_install, durable=durable,
                         expected_original=expected_original, rewrite_identical=rewrite_identical)


def apply_config_after_probe(probe: dict, final_config: Callable[[], dict], *,
                             on_probe_start_failure: Callable[[ApplyConfigError], dict] | None = None,
                             verify_timeout: float = systemd.DEFAULT_VERIFY_TIMEOUT,
                             reason: str = "") -> ApplyResult:
    """Под manager.lock запустить пробу, затем сразу применить чистый итоговый конфиг.

    final_config вызывается при работающей пробе. Исходные байты до пробы
    служат для сравнения, технической копии и единственного отката. Если итог
    совпал с исходным, второй рестарт только убирает пробу, без бэкапа.
    Для disable итог известен заранее: после отказа Xray проверить или
    запустить пробу on_probe_start_failure может вернуть чистый конфиг.
    Ошибки записи и отмена не запускают этот переход.
    """
    return _apply_config(final_config, restart=True, verify_timeout=verify_timeout, reason=reason,
                         probe=probe, on_probe_start_failure=on_probe_start_failure)


def _apply_config(final_config: Callable[[], dict], *, restart: bool,
                  verify_timeout: float, reason: str, probe: dict | None = None,
                  on_probe_start_failure: Callable[[ApplyConfigError], dict] | None = None,
                  on_applied: Callable[[ApplyResult], None] | None = None,
                  before_install: Callable[[], None] | None = None, durable: bool = False,
                  expected_original: bytes | None = None, rewrite_identical: bool = False) -> ApplyResult:
    from xray_vps_manager.xray import invariants

    path = paths.paths().config
    backup = None
    original = None
    probe_installed = False
    probe_restart_attempted = False
    writing_final = False
    probe_data = None
    stage = "test" if probe is not None else "invariants"
    label = "Не удалось применить конфигурацию Xray" + (f" ({reason})" if reason else "")

    def starting_final_replace() -> None:
        nonlocal writing_final
        writing_final = True

    try:
        if expected_original is None:
            original = path.read_bytes()
        else:
            check_current_config(path, expected_original)
            original = expected_original
        previous_config = parse_config(original)
        try:
            if probe is not None:
                probe_data = (json.dumps(probe, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
                _test_candidate(probe_data)
                stage = "write"
                ports = _local_ports(probe)
                probe_installed = True  # Отмена возможна сразу после rename.
                _install_working_file(path, probe_data, durable=False, expected=original)
                stage = "restart"
                probe_restart_attempted = True
                _restart_checked(probe_data, ports, verify_timeout)
        except (CalledProcessError, TimeoutExpired) as error:
            if on_probe_start_failure is None or stage not in ("test", "restart"):
                raise
            probe_failure = ApplyConfigError(
                "Не удалось запустить временную конфигурацию Xray",
                stage="verify" if isinstance(error, systemd.SystemdUnitStartError) else stage,
                detail=_detail(error),
            )
            stage = "probe"
            config = on_probe_start_failure(probe_failure)
        else:
            stage = "probe"
            config = final_config()
        stage = "invariants"
        invariants.validate(config, previous_config=previous_config)
        stage = "test"
        data = (json.dumps(config, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        _test_candidate(data)
        expected = probe_data if probe_installed else original
        check_current_config(path, expected)
        if before_install is not None:
            stage = "prepare"
            before_install()
        stage = "write"
        check_current_config(path, expected)
        if data == original and not rewrite_identical:
            if probe_installed:
                stage = "rollback"
                _restore_probe(original, probe_data, verify_timeout)
            if durable:
                fs.sync_path(path)
                fs.sync_path(path.parent)
            return ApplyResult(changed=False)
        ports = _local_ports(config)
        backup_path = _backup_path(path)
        fs.replace_file(backup_path, original, prepare=_permissions)
        backup = backup_path
        fs.prune_backups(path, keep=CONFIG_BACKUP_KEEP, protect=(backup,),
                         legacy_tags=("telegram",), timestamp_key=_backup_stamp_key)
        _install_working_file(path, data, durable=durable, expected=expected, before_replace=starting_final_replace)
        if restart:
            stage = "restart"
            _restart_checked(data, ports, verify_timeout)
        result = ApplyResult(True, backup, restart,
                             tuple(port for _, port in ports) if restart and verify_timeout > 0 else (),
                             installed_bytes=data)
        if on_applied is not None:
            on_applied(result)
        return result
    except BaseException as error:
        if probe_restart_attempted and isinstance(error, ConfigChangedBeforeInstall):
            try:
                _restore_probe(original, probe_data, verify_timeout)
            except BaseException as rollback_error:
                raise ApplyConfigError(label, stage="rollback", backup=backup,
                                       detail="После запуска временной пробы состояние Xray не подтверждено.\n"
                                       + _detail(rollback_error)) from rollback_error
            error.restored = True
        needs_restore = (stage != "rollback" and (probe_installed or writing_final)
                         and not isinstance(error, ConfigChangedBeforeInstall))
        if needs_restore:
            try:
                installed_data = data if writing_final else probe_data
                if stage == "write":
                    current = path.read_bytes()
                    if current == original:
                        needs_restore = False
                    elif probe_installed and current == probe_data:
                        installed_data = probe_data
                if probe_restart_attempted and (not writing_final or not needs_restore or installed_data == probe_data):
                    _restore_probe(original, probe_data, verify_timeout)
                    needs_restore = True
                elif needs_restore:
                    _restore(original, restart=restart, verify_timeout=verify_timeout, durable=durable,
                             expected=installed_data)
            except BaseException as rollback_error:
                raise ApplyConfigError(label, stage="rollback", backup=backup,
                                       detail="Применение: " + _detail(error, 6)
                                       + "\nОткат: " + _detail(rollback_error, 6)) from rollback_error
        if stage in ("probe", "prepare") or isinstance(error, ApplyConfigError):
            if isinstance(error, ApplyConfigError):
                if not (probe_installed or writing_final):
                    error.installation_not_started = True
                if needs_restore:
                    error.restored = restart
            raise
        failed_stage = "verify" if stage == "restart" and isinstance(error, systemd.SystemdUnitStartError) else stage
        failure = ApplyConfigError(label, stage=failed_stage, backup=backup,
                                   restored=needs_restore and restart, detail=_detail(error))
        failure.installation_not_started = not (probe_installed or writing_final)
        if isinstance(error, KeyboardInterrupt):
            failure.exit_code = 130
        raise failure from error


def save_config(config: dict, path: Path) -> Path:
    """Переходный писатель: сохраняет порядок и исключения старых адаптеров T3.

    Он намеренно не вызывает новый apply_config до переноса VIREI-124/125.
    """
    original = path.read_bytes()
    parse_config(original)
    timestamp = clock.now().strftime("%Y%m%d%H%M%S%f")
    backup = path.with_name(f"{path.name}.bak.{timestamp}")
    shutil.copy2(path, backup)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(config, indent=2, ensure_ascii=False) + "\n")
    shutil.chown(tmp, user="root", group="xray")
    os.chmod(tmp, 0o640)
    try:
        check_current_config(path, original)
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)
    return backup


def _probe_log_detail(root: Path) -> str:
    fragments = []
    for name in ('process.log', 'access.log.error'):
        try:
            with (root / name).open('rb') as log:
                fragment = log.read(4096).decode('utf-8', errors='replace').strip()
        except OSError:
            continue
        if fragment:
            fragments.append(fragment)
    return '\n'.join('\n'.join(fragments).splitlines()[:12])


@contextmanager
def isolated_probe(config: dict, inbound_tags: set[str], *, ready_timeout: float = 10.0,
                   check_route: Callable[[dict], None] | None = None):
    """Запустить временный Xray, не записывая и не перезапуская установленный.

    Каталог принадлежит менеджеру. Служба может читать конфиг и писать в
    подготовленные журналы. После запуска проверяем принадлежность сокета
    дочернему процессу. Рабочие outbound, balancer, DNS и порядок правил копируются.
    """
    from xray_vps_manager.xray import socks
    with process.cancellation_signals():
        resources = ExitStack()
        try:
            with process.defer_cancellation():
                directory = resources.enter_context(TemporaryDirectory(prefix='xray-route-probe-'))
            root = Path(directory)
            access_log = root / 'access.log'
            probe = socks.isolated_config(config, inbound_tags, str(access_log))
            inbounds = probe['inbounds']
            if not inbounds or {item.get('tag') for item in inbounds} != inbound_tags:
                raise ConflictError('Temporary SOCKS inbound is missing.')
            for item in inbounds:
                if item.get('listen') != socks.SOCKS_HOST or item.get('protocol') != 'socks':
                    raise ConflictError('Temporary inbound must be local SOCKS.')
                if process.tcp_port_in_use(item['port'], socks.SOCKS_HOST):
                    raise ProbePortConflict(f"Temporary SOCKS port conflict: {item['port']}")
            try:
                identity = systemd.xray_execution_identity()
                command = identity.command([str(paths.paths().xray_bin), 'run', '-config', str(root / 'config.json')])
            except Cancelled:
                raise
            except (ManagerError, CalledProcessError, OSError) as error:
                raise ApplyConfigError('Cannot reproduce xray.service execution identity', stage='start',
                                       detail=_detail(error)) from error
            candidate = root / 'config.json'
            candidate.write_text(json.dumps(probe, indent=2, ensure_ascii=False) + '\n')
            try:
                owner = os.geteuid()
                fs.set_owner_mode(candidate, uid=owner, gid=identity.gid, mode=0o640)
                for name in ('access.log', 'access.log.error'):
                    log = root / name
                    log.touch(mode=0o600, exist_ok=False)
                    fs.set_owner_mode(log, uid=owner, gid=identity.gid, mode=0o620)
                process_log = root / 'process.log'
                with process.defer_cancellation():
                    output = resources.enter_context(process_log.open('xb'))
                fs.set_owner_mode(process_log, uid=owner, gid=os.getegid(), mode=0o600)
                fs.set_owner_mode(root, uid=owner, gid=identity.gid, mode=0o710)
            except OSError as error:
                raise ApplyConfigError('Cannot prepare private Xray probe files for service user', stage='start',
                                       detail=str(error)) from error
            env = {**os.environ, 'XRAY_LOCATION_ASSET': str(paths.paths().asset_dir)}
            try:
                if check_route is not None:
                    check_route(probe)
                with process.background(command, output=output, env=env) as child:
                    deadline = time.monotonic() + ready_timeout
                    pending = {item['port'] for item in inbounds}
                    while pending:
                        returncode = child.poll()
                        if returncode is not None:
                            raise ApplyConfigError('Temporary Xray did not start', stage='verify',
                                                   detail=f'Xray exit code: {returncode}')
                        pending = {port for port in pending if not (
                            process.tcp_listener_owned_by(child.pid, socks.SOCKS_HOST, port)
                            and process.tcp_endpoint_open(socks.SOCKS_HOST, port)
                        )}
                        if not pending:
                            returncode = child.poll()
                            if returncode is not None:
                                raise ApplyConfigError('Temporary Xray exited during startup', stage='verify',
                                                       detail=f'Xray exit code: {returncode}')
                            break
                        if time.monotonic() >= deadline:
                            raise ApplyConfigError('Temporary SOCKS inbound did not become ready.', stage='verify',
                                                   detail=f'SOCKS ports {sorted(pending)} not ready after {ready_timeout:g}s; '
                                                          f'listener ownership by PID {child.pid} was not confirmed')
                        time.sleep(0.2)
                    yield access_log
            except ApplyConfigError as error:
                error.detail = '\n'.join(filter(None, (error.detail, _probe_log_detail(root))))
                raise
            except OSError as error:
                raise ApplyConfigError('Temporary Xray did not start', stage='start', detail=str(error)) from error
        except OSError as error:
            raise ApplyConfigError('Cannot prepare temporary Xray probe', stage='start',
                                   detail=str(error)) from error
        finally:
            with process.defer_cancellation():
                resources.close()
