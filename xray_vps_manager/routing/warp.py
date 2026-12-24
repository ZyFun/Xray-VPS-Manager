"""Профиль wgcf, пробы маршрута WARP и управление записью Cloudflare API."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import ExitStack, closing, contextmanager, nullcontext
from copy import deepcopy
from dataclasses import dataclass
from hashlib import sha256
import json
import locale
import os
from pathlib import Path
import platform
import shutil
import signal
import socket
from subprocess import CalledProcessError, TimeoutExpired
from tempfile import mkdtemp
import threading
import time

from xray_vps_manager.clients import repository
from xray_vps_manager.clients import routes as client_route_service
from xray_vps_manager.core import clock, fs, http, process
from xray_vps_manager.core.compensation import compensate
from xray_vps_manager.core.errors import (
    ApplyConfigError, Cancelled, ConflictError, ManagerError, NotFoundError, StateError, ValidationError,
)
from xray_vps_manager.core.locks import manager_lock
from xray_vps_manager.core.paths import paths
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import settings as sqlite_settings
from xray_vps_manager.routing.cascade import CascadeHistory, load_route_db
from xray_vps_manager.routing.geoip_warning import (
    preserve_legacy_warp_default, restored_domain_strategy, sync_geoip_warning_outbounds,
)
from xray_vps_manager.routing.route_test import (
    ProbeFailed, add_forced_inbound, curl_probe, probe_config, require_stopped_xray_for_wireguard,
)
from xray_vps_manager.xray import bypass as bypass_config
from xray_vps_manager.xray import cascade as cascade_config, client_routes, config as xray_config
from xray_vps_manager.xray import warp as warp_config
from xray_vps_manager.xray.apply import ApplyResult, apply_config, restore_config_backup
from xray_vps_manager.xray.config import ensure_api_rule_first
from xray_vps_manager.xray.socks import SOCKS_HOST
from xray_vps_manager.xray.warp import (
    TEST_INBOUND_TAG, TEST_SOCKS_PORT, VERIFY_SOCKS_PORT, WARP_OUTBOUND_TAG, disabled_probe_config, endpoint_probe_config, endpoint_probe_ports,
    outbound_at_endpoint, remove_endpoint_probe_artifacts,
)

API_HOST = "api.cloudflareclient.com"
HOSTS_PIN_COMMENT = "# xray-vps-manager WARP API pin"
FALLBACK_API_IPS = ("8.47.69.1", "8.6.112.1")
WGCF_VERSION = "2.3.1"
WGCF_RELEASE_URL = f"https://github.com/ViRb3/wgcf/releases/download/v{WGCF_VERSION}/"
WGCF_ASSETS = {
    "amd64": (14987424, "4fb7a136aa470ece11d17949c7db07b040ec9c604742dc8680bcf1889f85d0c8"),
    "arm64": (13959328, "710ab2d8ac145d81a4cf0c11bdb0e05914f77ae2a45f67b87e718d84b4cb7301"),
    "armv7": (14614688, "de57cf6cdc8678cb15ae1cde75dacca39959e30a3a27482a14b9828da2308f03"),
}
PREVIOUS_CATCHALL_KEY = "warp.previousCatchall"
TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
MANAGER_LOCK_TIMEOUT = 60
PROFILE_MISSING = "WARP profile is missing. Run: xray-warp create"
PROFILE_ORIGINALS = "originals.json"

Report = Callable[[str], None]
ConfirmPin = Callable[[Path, str], bool]


@dataclass(frozen=True)
class CatchallHistory:
    before: str | None
    after: str | None
    cascades: CascadeHistory | None = None


def _read_previous_catchall(connection) -> str | None:
    value = sqlite_settings.get_metadata(connection, PREVIOUS_CATCHALL_KEY)
    if not value:
        return None
    # Пустая JSON-строка означает отсутствие правила, а отсутствие ключа — legacy WARP.
    try:
        tag = json.loads(value)
    except ValueError as exc:
        raise StateError("Invalid saved catch-all for WARP.") from exc
    if not isinstance(tag, str) or tag == WARP_OUTBOUND_TAG:
        raise StateError("Invalid saved catch-all for WARP.")
    return tag


def _load_warp_and_cascade_history(config: dict, target: str | None = None) -> CatchallHistory:
    with database.report_errors(), closing(database.connect()) as connection:
        previous = _read_previous_catchall(connection)
        cascades = CascadeHistory.read(connection, config)
        return CatchallHistory(previous, target, cascades)


def _write_previous_catchall(connection, tag: str | None) -> None:
    if tag is None:
        sqlite_settings.delete_metadata(connection, PREVIOUS_CATCHALL_KEY)
    else:
        sqlite_settings.set_metadata(connection, PREVIOUS_CATCHALL_KEY, json.dumps(tag))


def _persist_existing_catchall(connection, record: tuple[str, str]) -> None:
    # Предыдущая версия могла сохранить эту строку с synchronous=NORMAL. Запись
    # с тем же значением может не изменить страницу. Обе операции входят в один устойчивый COMMIT.
    sqlite_settings.set_metadata(connection, PREVIOUS_CATCHALL_KEY, record[0] + " ")
    sqlite_settings.restore_metadata_record(connection, PREVIOUS_CATCHALL_KEY, record)


def _can_undo_warp_preparation(original: bytes, error: BaseException, *, preparing: bool) -> bool:
    """После отказа до rename разрешить постороннюю правку только раздела log."""
    if isinstance(error, ApplyConfigError) and error.stage == "rollback":
        return False
    try:
        current = paths().config.read_bytes()
        if current == original:
            return True
        if not (preparing or isinstance(error, ApplyConfigError) and error.installation_not_started):
            return False

        def without_log(data: bytes) -> str:
            # Сохраняем порядок ключей: регистровые варианты могут перекрывать друг друга.
            config = xray_config.parse_config(data)
            return json.dumps({key: value for key, value in config.items() if key.lower() != "log"})

        return without_log(original) == without_log(current)
    except (OSError, ValueError):
        return False


def _apply_warp_route(
    config: dict, *, reason: str, db=None, history: CatchallHistory | None = None,
    before_install: Callable[[bytes], None] | None = None, expected_original: bytes | None = None,
) -> ApplyResult:
    """Закрепить прежний маршрут до установки WARP и очистить его после возврата."""
    ensure_api_rule_first(config)
    update_clients = db is not None and db != db.original
    save_history = history is not None and history.after is not None
    clear_history = history is not None and history.before is not None and history.after is None
    cascades = history.cascades if history is not None else None
    tags = cascade_config.applied_cascade_history(config, cascades.recent) if cascades else ()
    update_cascades = cascades is not None and tags != cascades.recent
    recover_cascades = cascades is not None and cascades.original is not None
    durable = save_history or clear_history or update_cascades or recover_cascades
    if expected_original is None and (save_history or before_install):
        expected_original = paths().config.read_bytes()
    if not (update_clients or durable):
        publish = (lambda: before_install(expected_original)) if before_install is not None else None
        return apply_config(config, reason=reason, before_install=publish, expected_original=expected_original)

    cancellation = (
        process.cancellation_signals(signals=(signal.SIGTERM, signal.SIGHUP))
        if threading.current_thread() is threading.main_thread() else nullcontext()
    )
    with cancellation, ExitStack() as resources:
        applied = None
        client_undo = None
        history_before = history_after = None
        preparing = False
        writes_complete = False

        def remember_apply(result: ApplyResult) -> None:
            nonlocal applied
            applied = result

        def change_history(connection) -> None:
            nonlocal history_before, history_after
            if _read_previous_catchall(connection) != history.before:
                raise ConflictError("Saved catch-all changed before WARP apply.")
            history_before = sqlite_settings.get_metadata_record(connection, PREVIOUS_CATCHALL_KEY)
            if save_history and history.before == history.after:
                _persist_existing_catchall(connection, history_before)
            else:
                _write_previous_catchall(connection, history.after)
            history_after = sqlite_settings.get_metadata_record(connection, PREVIOUS_CATCHALL_KEY)

        def prepare_history() -> None:
            nonlocal preparing
            preparing = True
            if cascades is not None:
                cascades.prepare(change_history if save_history else None)
            elif save_history:
                with database.report_errors(), database.write_session(durable=True) as connection:
                    change_history(connection)
            if before_install is not None:
                before_install(expected_original)
            preparing = False

        def restore_history(connection) -> None:
            current = sqlite_settings.get_metadata_record(connection, PREVIOUS_CATCHALL_KEY)
            if current == history_before:
                if clear_history:
                    _persist_existing_catchall(connection, current)
                return
            if current != history_after:
                raise ConflictError("Saved catch-all changed before WARP rollback.")
            sqlite_settings.restore_metadata_record(connection, PREVIOUS_CATCHALL_KEY, history_before)

        def restore_after_apply() -> None:
            nonlocal history_before
            with database.report_errors(), database.write_session(durable=clear_history or update_cascades) as connection:
                if writes_complete and client_undo is not None:
                    client_undo.restore(connection)
                if writes_complete and update_cascades:
                    cascades.restore(connection)
                if clear_history:
                    if not writes_complete:
                        if _read_previous_catchall(connection) != history.before:
                            raise ConflictError("Saved catch-all changed before WARP rollback.")
                        history_before = sqlite_settings.get_metadata_record(connection, PREVIOUS_CATCHALL_KEY)
                    restore_history(connection)

        def rollback_history_and_config(failure: BaseException) -> None:
            if applied is not None:
                if clear_history or writes_complete:
                    # Без подтверждённой истории нельзя вновь устанавливать конфиг с WARP.
                    restore_after_apply()
                restore_config_backup(applied, durable=durable)
            if save_history and history_after is not None:
                path = paths().config
                if not _can_undo_warp_preparation(expected_original, failure, preparing=preparing):
                    raise ConflictError("Original Xray configuration not confirmed; saved catch-all retained.")
                fs.sync_path(path)
                fs.sync_path(path.parent)
                with database.report_errors(), database.write_session(durable=True) as connection:
                    restore_history(connection)

        try:
            try:
                applied = apply_config(config, reason=reason, on_applied=remember_apply,
                                       before_install=prepare_history if save_history or recover_cascades or before_install else None,
                                       durable=durable, expected_original=expected_original)
            except ApplyConfigError as error:
                # Ошибку собственного применения компенсирует apply_config.
                applied = None
                if isinstance(error.__cause__, Cancelled):
                    error.exit_code = error.__cause__.exit_code
                raise
            if not (update_clients or clear_history or update_cascades):
                return applied
            with database.report_errors(), database.write_session(durable=clear_history or update_cascades) as connection:
                if update_clients:
                    client_undo = repository.write_client_change(connection, db, db.original, undo_resources=resources)
                if clear_history:
                    change_history(connection)
                if update_cascades:
                    cascades.written = cascades.write(connection, tags)
                writes_complete = True
            return applied
        except BaseException as error:
            uncertain = isinstance(error, ApplyConfigError) and error.stage == "rollback"
            if applied is None and (history_after is None or uncertain):
                raise
            if durable:
                actions = [("Возврат маршрута WARP", lambda: rollback_history_and_config(error))]
            else:
                actions = [("Конфигурация Xray", lambda: restore_config_backup(applied))]
                if writes_complete:
                    actions.insert(0, ("Клиентские маршруты", restore_after_apply))
            compensate(error, actions)


def ipv4_endpoint_candidates(value: str) -> list[str]:
    endpoint = value.strip()
    if not endpoint or endpoint.startswith("[") or endpoint.count(":") != 1:
        return []
    host, port = endpoint.rsplit(":", 1)
    try:
        socket.inet_aton(host)
        return []
    except OSError:
        pass
    candidates = []
    try:
        for item in socket.getaddrinfo(host, int(port), family=socket.AF_INET, type=socket.SOCK_DGRAM):
            ip = item[4][0]
            if ip:
                candidates.append(f"{ip}:{port}")
    except OSError:
        pass
    if host == "engage.cloudflareclient.com":
        candidates.extend(f"{ip}:{port}" for ip in ("162.159.192.1", "162.159.193.1"))
    return list(dict.fromkeys(candidates))


def _trace(port: int) -> tuple[str, str]:
    try:
        result = curl_probe(f"socks5h://{SOCKS_HOST}:{port}", TRACE_URL)
    except (TimeoutExpired, OSError) as error:
        return "", str(error)
    output = result.stdout.strip()
    if result.returncode or not output:
        return "", result.stderr.strip() or output or f"curl exited with {result.returncode}"
    fields = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
    state = fields.get("warp", "")
    return state, f"ip={fields.get('ip', '?')} warp={state or '?'}"


def trace_normal_route() -> tuple[bool, str, bool]:
    """Проверить обычный маршрут; подтверждением выключения служит только warp=off."""
    state, detail = _trace(VERIFY_SOCKS_PORT)
    if state in ("on", "plus"):
        return True, detail, True
    if state == "off":
        return True, detail, False
    return False, detail, False


def apply_disabled_route(config: dict, db, history: CatchallHistory, *,
                         expected_original: bytes | None = None) -> tuple[ApplyResult, tuple[bool, str, bool]]:
    """Проверить выключенный маршрут и сохранить его даже при отрицательном trace."""
    probe_started = False
    try:
        with probe_config(disabled_probe_config(config), [warp_config.VERIFY_INBOUND_TAG],
                          require_unique_wireguard=True):
            probe_started = True
            trace_result = trace_normal_route()
    except (ApplyConfigError, ConflictError) as error:
        if probe_started or error.exit_code != 1 or (
            isinstance(error, ApplyConfigError) and error.stage not in ("start", "verify")
        ):
            raise
        trace_result = (False, f"Temporary Xray did not start: {error.detail or error}", False)

    applied = _apply_warp_route(config, reason="WARP disable", db=db, history=history,
                                expected_original=expected_original)
    return applied, trace_result


def apply_endpoint_route(config: dict, outbound: dict, configure: Callable[[dict], None], *,
                         required: bool, progress: Callable[[str], None],
                         history: CatchallHistory | None = None,
                         before_install: Callable[[bytes], None] | None = None,
                         expected_original: bytes | None = None) -> tuple[str, ApplyResult]:
    """Проверить каждый endpoint отдельным процессом, применить выбранный."""
    profile = outbound["settings"]["peers"][0]["endpoint"]
    endpoints = [profile, *ipv4_endpoint_candidates(profile)]
    previous_config = deepcopy(config) if bypass_config.warning_tags(config) else None
    previous_balancer = bypass_config.effective_balancer_sources(config)
    remove_endpoint_probe_artifacts(config)
    using_warp = not required and any(
        item["tag"] == WARP_OUTBOUND_TAG for item in warp_config.working_wireguard_outbounds(config)
    )
    available = (port for port in endpoint_probe_ports(config) if not process.tcp_port_in_use(port, SOCKS_HOST))
    selected = profile
    probe_passed = False
    for index, endpoint in enumerate(endpoints):
        port = next(available, None)
        if port is None:
            raise ConflictError("No unused SOCKS port for WARP endpoint probes.")
        label = "endpoint from profile" if index == 0 else "IPv4 fallback endpoint"
        probe = endpoint_probe_config(config, outbound, [endpoint], [port])
        inbound_tag = probe["inbounds"][-1]["tag"]
        warp_config.isolate_wireguard_probe(probe, probe["outbounds"][-1]["tag"])
        progress(f"Testing WARP {label}: {endpoint}")
        with probe_config(probe, [inbound_tag], require_unique_wireguard=True):
            for attempt in range(2):
                state, detail = _trace(port)
                if state in ("on", "plus"):
                    progress(f"OK {endpoint} -> {detail}")
                    selected = endpoint
                    probe_passed = True
                    break
                if attempt == 0:
                    time.sleep(1.0)
            else:
                progress(f"FAIL {endpoint} -> {detail}")
                continue
        break
    if not probe_passed and required:
        raise ManagerError("No working WARP endpoint found.")
    preserve_legacy_warp_default(config)
    configure(outbound_at_endpoint(outbound, selected))
    sync_geoip_warning_outbounds(config, progress, previous_balancer=previous_balancer,
                                 check_dependencies=True, previous_config=previous_config)
    reachable = list(warp_config.working_wireguard_outbounds(config))
    target = next((item for item in reachable if item["tag"] == WARP_OUTBOUND_TAG), None)
    if target is not None:
        if not required and not using_warp:
            raise ConflictError("Creating a WARP profile would activate warp-out for an existing route.")
        if not probe_passed:
            raise ManagerError("No working WARP endpoint found. Current WARP configuration was kept.")
        peers = warp_config.wireguard_identities(target)
        if any(item is not target and peers & warp_config.wireguard_identities(item) for item in reachable):
            raise ConflictError("The working configuration would reach multiple outbounds using the same WARP peer.")
    if not probe_passed:
        progress("WARN: No working WARP endpoint found. Keeping profile endpoint in config; do not enable WARP until test passes.")
    applied = _apply_warp_route(config, reason="WARP endpoint", history=history, before_install=before_install,
                                expected_original=expected_original)
    return selected, applied


def hosts_line_contains_name(line: str, name: str) -> bool:
    """Host names are case-insensitive, as in the system resolver."""
    parts = line.split("#", 1)[0].split()
    return name.lower() in (part.lower() for part in parts[1:])


def is_managed_hosts_line(line: str, comment: str) -> bool:
    return line.rstrip().endswith(comment)


def foreign_hosts_lines(lines: list[str], name: str, comment: str) -> list[str]:
    """Lines resolving ``name`` that the manager did not write."""
    return [line for line in lines if hosts_line_contains_name(line, name) and not is_managed_hosts_line(line, comment)]


def managed_hosts_line(ip: str, name: str, comment: str) -> str:
    return f"{ip} {name} {comment}"


def unpin_hosts_lines(lines: list[str], comment: str) -> list[str]:
    return [line for line in lines if not is_managed_hosts_line(line, comment)]


def pin_hosts_lines(lines: list[str], ip: str, name: str, comment: str) -> list[str]:
    """Replace the managed pin with ``ip``; all other lines stay in place."""
    return [*unpin_hosts_lines(lines, comment), managed_hosts_line(ip, name, comment)]


def api_candidate_ips() -> list[str]:
    try:
        addresses = socket.getaddrinfo(API_HOST, 443, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except OSError:
        addresses = []
    return list(dict.fromkeys([*(item[4][0] for item in addresses), *FALLBACK_API_IPS]))


def _write_hosts_lines(path: Path, lines: list[str]) -> Path:
    timestamp = clock.now().strftime("%Y%m%d%H%M%S")
    backup = path.with_name(f"{path.name}.bak.xray-warp.{timestamp}")
    shutil.copy2(path, backup)

    def prepare(candidate: Path) -> None:
        shutil.chown(candidate, user="root", group="root")
        candidate.chmod(0o644)

    data = ("\n".join(lines) + "\n").encode(locale.getpreferredencoding(False))
    fs.replace_file(path, data, prepare=prepare, unique_staging=True)
    return backup


def _warn_foreign_hosts_entry(path: Path, lines: list[str], ip: str, progress: Report) -> bool:
    foreign = foreign_hosts_lines(lines, API_HOST, HOSTS_PIN_COMMENT)
    if not foreign:
        return False
    progress(f"WARN: {path} already has an entry for {API_HOST} not managed by xray-vps-manager:")
    for line in foreign:
        progress(f"  {line}")
    progress(f"WARN: {path} was not changed; check that entry ({ip} passed TLS). Continuing; wgcf may fail.")
    return True


def _pin_api_host(ip: str, pin_hosts: bool | None, confirm_pin: ConfirmPin | None, progress: Report) -> None:
    path = paths().hosts
    if _warn_foreign_hosts_entry(path, path.read_text().splitlines(), ip, progress):
        return
    line = managed_hosts_line(ip, API_HOST, HOSTS_PIN_COMMENT)
    if pin_hosts is None:
        if confirm_pin is None:
            progress(
                f"WARN: {ip} passed TLS, but {path} is changed only with consent. "
                "Rerun with --pin-hosts to pin it. Continuing; wgcf may fail."
            )
            return
        pin_hosts = confirm_pin(path, line)
    if not pin_hosts:
        progress(f"WARN: {path} was not changed ({ip} passed TLS). Continuing; wgcf may fail.")
        return
    # Перечитать файл после вопроса: пользователь мог отредактировать его в это время.
    lines = path.read_text().splitlines()
    if not _warn_foreign_hosts_entry(path, lines, ip, progress):
        backup = _write_hosts_lines(path, pin_hosts_lines(lines, ip, API_HOST, HOSTS_PIN_COMMENT))
        progress(f"Pinned {API_HOST} to {ip} in {path}. Backup: {backup}")


def _unpin_api_host(progress: Report) -> None:
    path = paths().hosts
    if not path.exists():
        return
    lines = path.read_text().splitlines()
    kept = unpin_hosts_lines(lines, HOSTS_PIN_COMMENT)
    if kept != lines:
        backup = _write_hosts_lines(path, kept)
        progress(f"Removed managed {API_HOST} pin from {path}. Backup: {backup}")


def ensure_cloudflare_api_tls(*, pin_hosts: bool | None, confirm_pin: ConfirmPin | None, progress: Report) -> None:
    if http.tls_handshake_ok(API_HOST, API_HOST):
        return
    progress(f"WARN: TLS handshake to {API_HOST} through current DNS failed. Trying known A records...")
    for ip in api_candidate_ips():
        if http.tls_handshake_ok(ip, API_HOST):
            _pin_api_host(ip, pin_hosts, confirm_pin, progress)
            return
    progress(f"WARN: Could not find a working IPv4 for {API_HOST}. Continuing; wgcf may fail.")


def _machine_arch() -> str:
    arch = platform.machine().lower()
    if arch in ("x86_64", "amd64"):
        return "amd64"
    if arch in ("aarch64", "arm64"):
        return "arm64"
    if arch.startswith("armv7"):
        return "armv7"
    raise ValidationError(f"Unsupported CPU architecture for wgcf auto-install: {arch}")


def install_wgcf(*, progress: Report) -> None:
    binary = paths().wgcf_bin
    if binary.exists() and os.access(binary, os.X_OK):
        progress(f"wgcf already installed: {binary}")
        return

    arch = _machine_arch()
    name = f"wgcf_{WGCF_VERSION}_linux_{arch}"
    size, digest = WGCF_ASSETS[arch]
    progress(f"Downloading wgcf v{WGCF_VERSION} from GitHub...")
    with http.open_url(f"{WGCF_RELEASE_URL}{name}", 120) as response:
        payload = response.read(size + 1)
    if len(payload) != size or sha256(payload).hexdigest() != digest:
        raise ValidationError(f"wgcf SHA-256 verification failed: {name}")
    fs.replace_file(binary, payload, prepare=fs.set_root_executable, staging_mode=0o600, unique_staging=True)
    progress(f"Installed wgcf: {binary} ({name})")


def _run_wgcf(command: list[str], directory: Path, progress: Report, *, allow_tos_retry: bool = False) -> None:
    argv = [str(paths().wgcf_bin), *command]
    cwd = str(directory)
    result = process.run(argv, timeout=120, cwd=cwd)
    if result.returncode and allow_tos_retry:
        result = process.run(argv, timeout=120, cwd=cwd, input_text="yes\n")
    if result.returncode:
        raise CalledProcessError(result.returncode, argv, result.stdout, result.stderr)
    output = (result.stdout + result.stderr).strip()
    if output:
        progress(output)


def _prepare_wgcf(pin_hosts: bool | None, confirm_pin: ConfirmPin | None, progress: Report) -> None:
    require_stopped_xray_for_wireguard()
    install_wgcf(progress=progress)
    ensure_cloudflare_api_tls(pin_hosts=pin_hosts, confirm_pin=confirm_pin, progress=progress)


def _warp_permissions(path: Path, mode: int) -> None:
    shutil.chown(path, user="root", group="xray")
    path.chmod(mode)


def _prepare_warp_directory() -> None:
    directory = paths().warp_dir
    directory.mkdir(parents=True, exist_ok=True, mode=0o750)
    _warp_permissions(directory, 0o750)


def _generate_warp_profile(directory: Path, progress: Report) -> Path:
    account = directory / paths().wgcf_account.name
    profile = directory / paths().wgcf_profile.name
    if not account.exists():
        progress("Registering a new WARP account...")
        try:
            _run_wgcf(["register", "--accept-tos"], directory, progress)
        except CalledProcessError:
            _run_wgcf(["register"], directory, progress, allow_tos_retry=True)
        if not account.is_file():
            raise NotFoundError(f"wgcf did not create account: {account}")
        _warp_permissions(account, 0o640)
    else:
        progress(f"WARP account already exists: {account}")

    progress("Generating WireGuard profile...")
    try:
        _run_wgcf(["generate"], directory, progress)
        if not profile.is_file():
            raise NotFoundError(f"wgcf did not create profile: {profile}")
    finally:
        for path in (account, profile):
            if path.exists():
                _warp_permissions(path, 0o640)
    return profile


@contextmanager
def _profile_for_create(force: bool, progress: Report):
    location = paths()
    if not force:
        _prepare_warp_directory()
        yield _generate_warp_profile(location.warp_dir, progress), None
        return

    # Рабочие ключи доступны по прежним именам всё время регистрации и пробы.
    parent = location.warp_dir if location.warp_dir.is_dir() else location.warp_dir.parent
    for base in (location.warp_dir.parent, location.warp_dir):
        for pending in sorted(base.glob(".wgcf-*")):
            if not pending.is_symlink() and (pending / PROFILE_ORIGINALS).is_file():
                progress(f"WARN: Previous WARP profile recovery files found: {pending / PROFILE_ORIGINALS}")
    directory = None
    undo = ExitStack()
    keep_originals = False
    original_config = None
    publishing = False

    def restore_original(original: Path, path: Path) -> None:
        # Оригинал остаётся в комплекте и при прерывании самой компенсации.
        restoring = directory / (path.name + ".restore")
        os.link(original, restoring, follow_symlinks=False)
        os.replace(restoring, path)

    def publish(checked_original: bytes) -> None:
        nonlocal original_config, keep_originals, publishing
        original_config = checked_original
        publishing = True
        keep_originals = True
        credentials = (location.wgcf_account, location.wgcf_profile)
        directory_existed = location.warp_dir.exists()
        originals = {}
        for path in credentials:
            original = directory / (path.name + ".original")
            try:
                os.link(path, original, follow_symlinks=False)
            except FileNotFoundError:
                originals[path.name] = None
            else:
                originals[path.name] = original.name
        before = {"directoryExisted": directory_existed, "files": originals}
        fs.replace_file(directory / PROFILE_ORIGINALS, (json.dumps(before, indent=2) + "\n").encode(),
                        staging_mode=0o600, prepare=fs.sync_path)
        fs.sync_path(directory)
        fs.sync_path(parent)

        if not directory_existed:
            with process.defer_cancellation():
                location.warp_dir.mkdir(mode=0o750)
                undo.callback(location.warp_dir.rmdir)
            _warp_permissions(location.warp_dir, 0o750)
        for path in credentials:
            # Регистрируем откат до rename на случай отмены сразу после системного вызова.
            if originals[path.name] is None:
                undo.callback(path.unlink, missing_ok=True)
            else:
                undo.callback(restore_original, directory / originals[path.name], path)
            os.replace(directory / path.name, path)
        publishing = False

    def restore_files() -> None:
        nonlocal keep_originals
        undo.close()
        keep_originals = False

    try:
        with process.defer_cancellation():
            directory = Path(mkdtemp(prefix=".wgcf-", dir=parent))
        yield _generate_warp_profile(directory, progress), publish
        keep_originals = False
    except BaseException as error:
        if keep_originals:
            if not _can_undo_warp_preparation(original_config, error, preparing=publishing):
                raise StateError("Не подтверждён возврат исходной конфигурации Xray при замене профиля WARP",
                                 detail=f"Исходные файлы WARP сохранены в {directory}.\n{error}\n"
                                        f"{getattr(error, 'detail', '')}") from error
            if isinstance(error, ApplyConfigError) and isinstance(error.__cause__, Cancelled):
                error.exit_code = error.__cause__.exit_code
            with process.defer_cancellation():
                compensate(error, [(f"Файлы профиля WARP (копии в {directory})", restore_files)])
        raise
    finally:
        if directory is not None and not keep_originals:
            with process.defer_cancellation():
                (directory / PROFILE_ORIGINALS).unlink(missing_ok=True)
                fs.remove_path(directory)


def _config_snapshot() -> tuple[bytes, dict]:
    path = paths().config
    if not path.exists():
        raise NotFoundError(f"Config not found: {path}")
    return xray_config.read_config_snapshot(path)


def _load_config() -> dict:
    return _config_snapshot()[1]


def read_profile_outbound(profile: Path | None = None) -> dict:
    if profile is None:
        profile = paths().wgcf_profile
    if not profile.exists():
        raise NotFoundError(PROFILE_MISSING)
    try:
        text = profile.read_text()
    except OSError:
        # ConfigParser.read раньше пропускал недоступный файл и проверял наличие секций.
        text = ""
    return warp_config.warp_outbound_from_profile(warp_config.parse_wgcf_profile(text, source=str(profile)))


@dataclass(frozen=True)
class WarpStatus:
    binary: Path | None
    account: Path | None
    profile: Path | None
    profile_endpoint: str
    config_endpoint: str
    configured: bool
    enabled: bool
    route_label: str
    stale_client_rules: int
    profile_error: ManagerError | None


def status() -> WarpStatus:
    location = paths()
    config = _load_config()
    outbound = next((item for item in config.get("outbounds", []) if item.get("tag") == WARP_OUTBOUND_TAG), None)
    catchall = cascade_config.effective_catchall_tag(config)
    profile = location.wgcf_profile if location.wgcf_profile.exists() else None
    profile_endpoint = ""
    profile_error = None
    if profile is not None:
        try:
            profile_endpoint = read_profile_outbound()["settings"]["peers"][0]["endpoint"]
        except (NotFoundError, ValidationError) as exc:
            profile_endpoint = "invalid profile"
            profile_error = exc
    config_endpoint = outbound.get("settings", {}).get("peers", [{}])[0].get("endpoint", "") if outbound else ""
    enabled = catchall == WARP_OUTBOUND_TAG
    return WarpStatus(
        binary=location.wgcf_bin if location.wgcf_bin.exists() else None,
        account=location.wgcf_account if location.wgcf_account.exists() else None,
        profile=profile,
        profile_endpoint=profile_endpoint,
        config_endpoint=config_endpoint,
        configured=bool(outbound),
        enabled=enabled,
        route_label=cascade_config.effective_route_label(config),
        stale_client_rules=client_routes.client_route_rule_count(config) if enabled else 0,
        profile_error=profile_error,
    )


def create(*, force: bool = False, pin_hosts: bool | None = None, confirm_pin: ConfirmPin | None = None,
           progress: Report) -> tuple[str, ApplyResult]:
    _load_config()
    _prepare_wgcf(pin_hosts, confirm_pin, progress)
    cancellation = process.cancellation_signals() if force else nullcontext()
    with manager_lock(MANAGER_LOCK_TIMEOUT, purpose="create"), cancellation:
        original, config = _config_snapshot()
        with _profile_for_create(force, progress) as (profile, publish):
            return apply_endpoint_route(
                config, read_profile_outbound(profile), lambda outbound: warp_config.upsert_warp_outbound(config, outbound),
                required=False, progress=progress, before_install=publish, expected_original=original,
            )


def enable(*, pin_hosts: bool | None = None, confirm_pin: ConfirmPin | None = None,
           progress: Report) -> tuple[str, ApplyResult]:
    create_profile = not paths().wgcf_profile.exists()
    if create_profile:
        _load_config()
        progress("WARP profile is missing. Creating it first...")
        _prepare_wgcf(pin_hosts, confirm_pin, progress)
    with manager_lock(MANAGER_LOCK_TIMEOUT, purpose="enable"):
        original, config = _config_snapshot()
        if create_profile and not paths().wgcf_profile.exists():
            _prepare_warp_directory()
            _generate_warp_profile(paths().warp_dir, progress)
        current = warp_config.catchall_to_restore(config)
        history = None if current == WARP_OUTBOUND_TAG else _load_warp_and_cascade_history(config, current)
        result = apply_endpoint_route(
            config, read_profile_outbound(), lambda outbound: warp_config.enable_warp_route(config, outbound),
            required=True, progress=progress, history=history, expected_original=original,
        )
        effective = cascade_config.effective_catchall_tag(config)
        if effective == WARP_OUTBOUND_TAG:
            progress("WARP is enabled for Xray outbound traffic.")
            progress("All managed catch-all tcp/udp traffic now goes through tag: warp-out")
        else:
            progress(f"WARP rule configured. Effective catch-all remains {cascade_config.effective_route_label(config)}.")
        return result


def disable_warp_route(
    config: dict, db, previous_catchall: str | None = None, *,
    cascade_history: tuple[str, ...] = (), remove_outbound=False,
) -> bool:
    previous_config = deepcopy(config) if bypass_config.warning_tags(config) else None
    previous_balancer = bypass_config.effective_balancer_sources(config)
    routing, strategy = xray_config.routing_member(config, "domainStrategy", create=False)
    strategy_was_missing = strategy not in routing
    restored_strategy = restored_domain_strategy(config) if warp_config.legacy_warp_default(config) else ""
    changed = warp_config.disable_warp_route(
        config, previous_catchall, cascade_history=cascade_history, restored_strategy=restored_strategy,
    )
    removed = remove_outbound and warp_config.remove_warp_outbound(config)
    if db is not None:
        # При включённом WARP клиентские правила убраны, выбранные каскады остались в БД.
        changed = client_route_service.ensure_all_client_route_config(config, db) or changed
    warnings_changed = sync_geoip_warning_outbounds(
        config, previous_balancer=previous_balancer, removed_tag=WARP_OUTBOUND_TAG if removed else None,
        check_wireguard_source=True, previous_config=previous_config,
    )
    if strategy_was_missing:
        routing, strategy = xray_config.routing_member(config, "domainStrategy", create=False)
        routing.pop(strategy, None)
    if removed:
        warp_config.check_warp_removal_dependencies(config)
    return changed or removed or warnings_changed


def remove_warp(config: dict, db, previous_catchall: str | None = None, *, cascade_history: tuple[str, ...] = ()) -> bool:
    return disable_warp_route(config, db, previous_catchall, cascade_history=cascade_history, remove_outbound=True)


def disable(*, progress: Report) -> tuple[bool, str, bool]:
    with manager_lock(MANAGER_LOCK_TIMEOUT, purpose="disable"):
        original, config = _config_snapshot()
        db = load_route_db()
        history = _load_warp_and_cascade_history(config)
        changed = disable_warp_route(config, db, history.before, cascade_history=history.cascades.recent)
        if not changed and history.before is None:
            progress("WARP route is already disabled.")
            return verify_disabled(progress=progress)
        applied, verification = apply_disabled_route(config, db, history, expected_original=original)
        progress("WARP route is disabled.")
        if cascade_config.effective_catchall_rule(config) is not None:
            progress(f"Catch-all traffic restored to {cascade_config.effective_route_label(config)}.")
        else:
            progress("Catch-all traffic restored to default direct outbound.")
        progress(f"Backup: {applied.backup}")
        progress("Disabled configuration was probed in temporary Xray without forcing warp-out.")
        return verification


def remove(*, progress: Report) -> None:
    with manager_lock(MANAGER_LOCK_TIMEOUT, purpose="remove"):
        original, config = _config_snapshot()
        db = load_route_db()
        history = _load_warp_and_cascade_history(config)
        changed = remove_warp(config, db, history.before, cascade_history=history.cascades.recent)
        changed = changed or history.before is not None
        if changed:
            applied = _apply_warp_route(config, reason="WARP remove", db=db, history=history,
                                        expected_original=original)
    if changed:
        progress("WARP outbound removed from Xray config. Local wgcf profile files were kept.")
        progress(f"Backup: {applied.backup}")
    else:
        progress("WARP config is already removed from Xray.")
    _unpin_api_host(progress)


def verify_disabled(*, progress: Report) -> tuple[bool, str, bool]:
    """Проверить маршрут config.json отдельным процессом, не трафик живой службы."""
    progress("Verifying config.json routing in temporary Xray without forcing warp-out...")
    with manager_lock(MANAGER_LOCK_TIMEOUT, purpose="verify-disabled"):
        test_config = disabled_probe_config(_load_config())
        try:
            with probe_config(test_config, [warp_config.VERIFY_INBOUND_TAG], require_unique_wireguard=True):
                return trace_normal_route()
        except ApplyConfigError as exc:
            if exc.stage in ("start", "verify") and exc.exit_code != 130:
                return False, f"Temporary Xray did not start: {exc.detail or exc}", False
            raise


def test(*, progress: Report, report_failure: Report) -> None:
    if not paths().wgcf_profile.exists():
        raise NotFoundError(PROFILE_MISSING)
    with manager_lock(MANAGER_LOCK_TIMEOUT, purpose="test"):
        test_config = _load_config()
        outbound = read_profile_outbound()
        warp_config.upsert_warp_outbound(test_config, outbound, replace=False, keep_order=True)
        warp_config.isolate_wireguard_probe(test_config, WARP_OUTBOUND_TAG)
        add_forced_inbound(test_config, TEST_INBOUND_TAG, TEST_SOCKS_PORT, WARP_OUTBOUND_TAG)
        with probe_config(test_config, [TEST_INBOUND_TAG], ready_timeout=8.0, require_unique_wireguard=True):
            _test_endpoints(progress, report_failure)
        progress("Test finished. Working Xray was not changed.")


def _test_endpoints(progress: Report, report_failure: Report) -> None:
    proxy = f"socks5h://{SOCKS_HOST}:{TEST_SOCKS_PORT}"
    progress(f"Temporary SOCKS inbound: {SOCKS_HOST}:{TEST_SOCKS_PORT}")
    time.sleep(0.5)

    tests = [
        ("Cloudflare trace", TRACE_URL),
        ("IPv4", "https://checkip.amazonaws.com"),
        ("IPv4", "https://icanhazip.com"),
    ]
    ok = False
    for label, url in tests:
        result = curl_probe(proxy, url)
        output = result.stdout.strip()
        error = result.stderr.strip()
        if result.returncode == 0 and output:
            if url == TRACE_URL:
                warp_line = next((line for line in output.splitlines() if line.startswith("warp=")), "")
                ip_line = next((line for line in output.splitlines() if line.startswith("ip=")), "")
                ok = warp_line.strip() in {"warp=on", "warp=plus"}
                status = "OK" if ok else "FAIL"
                progress(f"{status} {label} -> {ip_line or 'ip=?'} {warp_line or 'warp=?'}")
            else:
                progress(f"OK {label} {url} -> {output}")
        else:
            detail = error or output or f"curl exited with {result.returncode}"
            progress(f"FAIL {label} {url} -> {detail}")
    if not ok:
        report_failure("Cloudflare trace did not confirm WARP (expected warp=on or warp=plus).")
        raise ProbeFailed()
