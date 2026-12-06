"""Профиль wgcf, пробы маршрута WARP и управление записью Cloudflare API."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from itertools import islice
import json
import locale
import os
from pathlib import Path
import platform
import shutil
import socket
from subprocess import CalledProcessError, TimeoutExpired
from tempfile import NamedTemporaryFile
import time

from xray_vps_manager.clients import routes as client_route_service
from xray_vps_manager.core import clock, fs, http, process
from xray_vps_manager.core.errors import ApplyConfigError, ConflictError, ManagerError, NotFoundError, ValidationError
from xray_vps_manager.core.locks import manager_lock
from xray_vps_manager.core.paths import paths
from xray_vps_manager.routing.cascade import apply_route_config, load_route_db
from xray_vps_manager.routing.route_test import ProbeFailed, add_forced_inbound, curl_probe, probe_config, wait_for_tcp
from xray_vps_manager.xray import cascade as cascade_config, client_routes, config as xray_config
from xray_vps_manager.xray import warp as warp_config
from xray_vps_manager.xray.apply import ApplyResult, apply_config_after_probe
from xray_vps_manager.xray.config import ensure_api_rule_first
from xray_vps_manager.xray.socks import SOCKS_HOST
from xray_vps_manager.xray.warp import (
    TEST_INBOUND_TAG, TEST_SOCKS_PORT, VERIFY_SOCKS_PORT, WARP_OUTBOUND_TAG, disabled_probe_config, endpoint_probe_config, endpoint_probe_ports,
    outbound_at_endpoint, remove_endpoint_probe_artifacts,
)

API_HOST = "api.cloudflareclient.com"
HOSTS_PIN_COMMENT = "# xray-vps-manager WARP API pin"
FALLBACK_API_IPS = ("8.47.69.1", "8.6.112.1")
GITHUB_API_LATEST = "https://api.github.com/repos/ViRb3/wgcf/releases/latest"
TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
MANAGER_LOCK_TIMEOUT = 60
PROFILE_MISSING = "WARP profile is missing. Run: xray-warp create"

Report = Callable[[str], None]
ConfirmPin = Callable[[Path, str], bool]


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


def apply_disabled_route(config: dict, db) -> tuple[ApplyResult, tuple[bool, str, bool]]:
    """Проверить выключенный маршрут и сохранить его даже при отрицательном trace."""
    trace_result = (False, "No trace result.", False)

    def apply(candidate: dict) -> ApplyResult:
        def finalize() -> dict:
            nonlocal trace_result
            trace_result = trace_normal_route()
            return candidate

        def probe_failed(error: ApplyConfigError) -> dict:
            nonlocal trace_result
            trace_result = (False, f"Temporary Xray did not start: {error.detail}", False)
            return candidate

        return apply_config_after_probe(disabled_probe_config(candidate), finalize,
                                        on_probe_start_failure=probe_failed, reason="WARP disable")

    return apply_route_config(config, db, apply=apply), trace_result


def apply_endpoint_route(config: dict, outbound: dict, configure: Callable[[dict], None], *,
                         required: bool, progress: Callable[[str], None]) -> tuple[str, ApplyResult]:
    """Проверить профиль и IPv4 в одном запуске, применить только выбранный endpoint."""
    profile = outbound["settings"]["peers"][0]["endpoint"]
    endpoints = [profile, *ipv4_endpoint_candidates(profile)]
    remove_endpoint_probe_artifacts(config)
    available = (port for port in endpoint_probe_ports(config) if not process.tcp_port_in_use(port, SOCKS_HOST))
    ports = list(islice(available, len(endpoints)))
    if len(ports) != len(endpoints):
        raise ConflictError("No unused SOCKS ports for WARP endpoint probes.")
    probe = endpoint_probe_config(config, outbound, endpoints, ports)
    selected = profile

    def finalize() -> dict:
        nonlocal selected
        for index, (endpoint, port) in enumerate(zip(endpoints, ports, strict=True)):
            label = "endpoint from profile" if index == 0 else "IPv4 fallback endpoint"
            progress(f"Testing WARP {label}: {endpoint}")
            for attempt in range(2):
                state, detail = _trace(port)
                if state in ("on", "plus"):
                    progress(f"OK {endpoint} -> {detail}")
                    selected = endpoint
                    break
                if attempt == 0:
                    time.sleep(1.0)
            else:
                progress(f"FAIL {endpoint} -> {detail}")
                continue
            break
        else:
            message = "No working WARP endpoint found."
            if required:
                raise ManagerError(message)
            progress(f"WARN: {message} Keeping profile endpoint in config; do not enable WARP until test passes.")
        configure(outbound_at_endpoint(outbound, selected))
        ensure_api_rule_first(config)
        return config

    applied = apply_config_after_probe(probe, finalize, reason="WARP endpoint")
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


http_json = partial(http.http_json, timeout=30)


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
    progress("Downloading latest wgcf release from GitHub...")
    release = http_json(GITHUB_API_LATEST)
    candidates = []
    for asset in release.get("assets", []):
        name = str(asset.get("name", "")).lower()
        url = asset.get("browser_download_url", "")
        if "linux" in name and arch in name and url:
            candidates.append((name, url))
    if not candidates:
        raise NotFoundError(f"Could not find linux_{arch} wgcf asset in latest release.")

    name, url = min(candidates, key=lambda item: len(item[0]))
    tmp_path = None
    try:
        with NamedTemporaryFile(delete=False) as tmp:
            tmp_path = Path(tmp.name)
            with http.open_url(url, 120) as response:
                shutil.copyfileobj(response, tmp)
        tmp_path.chmod(0o755)
        shutil.move(str(tmp_path), binary)
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)

    shutil.chown(binary, user="root", group="root")
    binary.chmod(0o755)
    progress(f"Installed wgcf: {binary} ({name})")


def _run_wgcf(command: list[str], progress: Report, *, allow_tos_retry: bool = False) -> None:
    argv = [str(paths().wgcf_bin), *command]
    cwd = str(paths().warp_dir)
    result = process.run(argv, timeout=120, cwd=cwd)
    if result.returncode and allow_tos_retry:
        result = process.run(argv, timeout=120, cwd=cwd, input_text="yes\n")
    if result.returncode:
        raise CalledProcessError(result.returncode, argv, result.stdout, result.stderr)
    output = (result.stdout + result.stderr).strip()
    if output:
        progress(output)


def _chmod_warp_files() -> None:
    for path in (paths().wgcf_account, paths().wgcf_profile):
        if path.exists():
            shutil.chown(path, user="root", group="xray")
            path.chmod(0o640)


def _ensure_warp_profile(*, force: bool, pin_hosts: bool | None, confirm_pin: ConfirmPin | None,
                         progress: Report) -> None:
    location = paths()
    location.warp_dir.mkdir(parents=True, exist_ok=True)
    shutil.chown(location.warp_dir, user="root", group="xray")
    location.warp_dir.chmod(0o750)
    install_wgcf(progress=progress)
    ensure_cloudflare_api_tls(pin_hosts=pin_hosts, confirm_pin=confirm_pin, progress=progress)
    if force:
        for path in (location.wgcf_account, location.wgcf_profile):
            path.unlink(missing_ok=True)

    if not location.wgcf_account.exists():
        progress("Registering a new WARP account...")
        try:
            _run_wgcf(["register", "--accept-tos"], progress)
        except CalledProcessError:
            _run_wgcf(["register"], progress, allow_tos_retry=True)
        _chmod_warp_files()
    else:
        progress(f"WARP account already exists: {location.wgcf_account}")

    progress("Generating WireGuard profile...")
    try:
        _run_wgcf(["generate"], progress)
        if not location.wgcf_profile.exists():
            raise NotFoundError(f"wgcf did not create profile: {location.wgcf_profile}")
    finally:
        _chmod_warp_files()


def _load_config() -> dict:
    path = paths().config
    if not path.exists():
        raise NotFoundError(f"Config not found: {path}")
    return xray_config.load_config(path)


def read_profile_outbound() -> dict:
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
    catchall = cascade_config.current_catchall_tag(config)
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
        route_label=catchall or cascade_config.default_route_label(config),
        stale_client_rules=client_routes.client_route_rule_count(config) if enabled else 0,
        profile_error=profile_error,
    )


def create(*, force: bool = False, pin_hosts: bool | None = None, confirm_pin: ConfirmPin | None = None,
           progress: Report) -> tuple[str, ApplyResult]:
    _ensure_warp_profile(force=force, pin_hosts=pin_hosts, confirm_pin=confirm_pin, progress=progress)
    with manager_lock(MANAGER_LOCK_TIMEOUT, purpose="create"):
        config = _load_config()
        return apply_endpoint_route(
            config, read_profile_outbound(), lambda outbound: warp_config.upsert_warp_outbound(config, outbound),
            required=False, progress=progress,
        )


def enable(*, pin_hosts: bool | None = None, confirm_pin: ConfirmPin | None = None,
           progress: Report) -> tuple[str, ApplyResult]:
    if not paths().wgcf_profile.exists():
        progress("WARP profile is missing. Creating it first...")
        _ensure_warp_profile(force=False, pin_hosts=pin_hosts, confirm_pin=confirm_pin, progress=progress)
    with manager_lock(MANAGER_LOCK_TIMEOUT, purpose="enable"):
        config = _load_config()
        return apply_endpoint_route(
            config, read_profile_outbound(), lambda outbound: warp_config.enable_warp_route(config, outbound),
            required=True, progress=progress,
        )


def disable_warp_route(config: dict, db) -> bool:
    changed = warp_config.disable_warp_route(config)
    if db is not None:
        # При включённом WARP клиентские правила убраны, выбранные каскады остались в БД.
        changed = client_route_service.ensure_all_client_route_config(config, db) or changed
    return changed


def remove_warp(config: dict, db) -> bool:
    changed = disable_warp_route(config, db)
    return warp_config.remove_warp_outbound(config) or changed


def disable(*, progress: Report) -> tuple[bool, str, bool]:
    with manager_lock(MANAGER_LOCK_TIMEOUT, purpose="disable"):
        config = _load_config()
        db = load_route_db()
        if not disable_warp_route(config, db):
            progress("WARP route is already disabled.")
            return verify_disabled(progress=progress)
        applied, verification = apply_disabled_route(config, db)
        progress("WARP route is disabled.")
        cascade_tag = cascade_config.active_cascade_tag(config)
        if cascade_tag:
            progress(f"Catch-all traffic restored to {cascade_tag}.")
        else:
            progress("Catch-all traffic restored to default direct outbound.")
        progress(f"Backup: {applied.backup}")
        progress("Verifying normal Xray route without forcing warp-out...")
        return verification


def remove(*, progress: Report) -> None:
    with manager_lock(MANAGER_LOCK_TIMEOUT, purpose="remove"):
        config = _load_config()
        db = load_route_db()
        changed = remove_warp(config, db)
        if changed:
            applied = apply_route_config(config, db)
    if changed:
        progress("WARP outbound removed from Xray config. Local wgcf profile files were kept.")
        progress(f"Backup: {applied.backup}")
    else:
        progress("WARP config is already removed from Xray.")
    _unpin_api_host(progress)


def verify_disabled(*, progress: Report) -> tuple[bool, str, bool]:
    progress("Verifying normal Xray route without forcing warp-out...")
    with manager_lock(MANAGER_LOCK_TIMEOUT, purpose="verify-disabled"):
        test_config = disabled_probe_config(_load_config())
        try:
            with probe_config(test_config):
                return trace_normal_route()
        except ApplyConfigError as exc:
            if exc.stage == "verify" and exc.restored and exc.exit_code != 130:
                return False, f"Temporary Xray did not start: {exc.detail}", False
            raise


def test(*, progress: Report, report_failure: Report) -> None:
    if not paths().wgcf_profile.exists():
        raise NotFoundError(PROFILE_MISSING)
    with manager_lock(MANAGER_LOCK_TIMEOUT, purpose="test"):
        test_config = json.loads(paths().config.read_text())
        outbound = read_profile_outbound()
        warp_config.upsert_warp_outbound(test_config, outbound, replace=False, keep_order=True)
        add_forced_inbound(test_config, TEST_INBOUND_TAG, TEST_SOCKS_PORT, WARP_OUTBOUND_TAG)
        with probe_config(test_config):
            _test_endpoints(progress, report_failure)
        progress("Test finished. Original config restored.")


def _test_endpoints(progress: Report, report_failure: Report) -> None:
    proxy = f"socks5h://{SOCKS_HOST}:{TEST_SOCKS_PORT}"
    progress(f"Temporary SOCKS inbound: {SOCKS_HOST}:{TEST_SOCKS_PORT}")
    if not wait_for_tcp(SOCKS_HOST, TEST_SOCKS_PORT, timeout=8.0, interval=0.2, clock=time.time):
        report_failure("Temporary SOCKS inbound did not become ready.")
        raise ProbeFailed()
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
            ok = True
            if url == TRACE_URL:
                warp_line = next((line for line in output.splitlines() if line.startswith("warp=")), "")
                ip_line = next((line for line in output.splitlines() if line.startswith("ip=")), "")
                progress(f"OK {label} -> {ip_line or 'ip=?'} {warp_line or 'warp=?'}")
            else:
                progress(f"OK {label} {url} -> {output}")
        else:
            detail = error or output or f"curl exited with {result.returncode}"
            progress(f"FAIL {label} {url} -> {detail}")
    if not ok:
        report_failure("No test endpoint succeeded through WARP.")
        raise ProbeFailed()
