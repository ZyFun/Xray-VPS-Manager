"""Сценарии каскада и применение маршрутов с компенсацией метаданных."""

from collections.abc import Callable
from contextlib import ExitStack, closing, nullcontext
from copy import deepcopy
from dataclasses import dataclass
import json
from pathlib import Path
import signal
import threading
import time

from xray_vps_manager.clients import repository, routes as client_route_service
from xray_vps_manager.core import fs, process
from xray_vps_manager.core.compensation import compensate
from xray_vps_manager.core.errors import ApplyConfigError, Cancelled, ConflictError, NotFoundError, ProbePortConflict, StateError, ValidationError
from xray_vps_manager.core.locks import manager_lock
from xray_vps_manager.core.paths import paths
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import bypass as sqlite_bypass
from xray_vps_manager.db.repositories import cascades as sqlite_cascades
from xray_vps_manager.db.repositories import settings as sqlite_settings
from xray_vps_manager.routing import route_test
from xray_vps_manager.xray import bypass as bypass_config, cascade as cascade_config
from xray_vps_manager.xray import client_routes, config as xray_config, outbound_links, socks
from xray_vps_manager.xray.apply import apply_config, restore_config_backup
from xray_vps_manager.xray.config import ensure_api_rule_first


TEST_INBOUND_TAG = "cascade-test-socks"
TEST_SOCKS_PORT = 10808
PROBE_PORT_ATTEMPTS = 4

Report = Callable[[str], None]


@dataclass(frozen=True)
class CascadeChange:
    backup: Path | None
    route: str


@dataclass(frozen=True)
class CascadeAdded(CascadeChange):
    upstream: str
    active: bool


@dataclass
class CascadeHistory:
    """История текущего установленного конфига и снимок строки для точечного отката."""
    before: tuple[str, str] | None
    recent: tuple[str, ...]
    original: bytes | None
    written: tuple[str, str] | None = None

    @classmethod
    def read(cls, connection, config: dict):
        record = sqlite_cascades.activation_history_record(connection)
        stored = sqlite_cascades.activation_history_tags(record)
        recent = cascade_config.applied_cascade_history(config, stored)
        original = None
        if stored != recent:
            original = paths().config.read_bytes()
            if json.dumps(xray_config.parse_config(original)) != json.dumps(config):
                raise ConflictError("Installed Xray configuration changed before cascade history recovery.")
        return cls(record, recent, original)

    def write(self, connection, tags: tuple[str, ...]) -> tuple[str, str] | None:
        if sqlite_cascades.activation_history_record(connection) != self.before:
            raise ConflictError("Cascade history changed before apply.")
        sqlite_cascades.save_activation_history(connection, tags)
        return sqlite_cascades.activation_history_record(connection)

    def prepare(self, extra: Callable | None = None) -> None:
        """После проверки кандидата завершить запись факта из предшествующего конфига."""
        if self.original is None and extra is None:
            return
        if self.original is not None:
            path = paths().config
            fs.sync_path(path)
            fs.sync_path(path.parent)
            if path.read_bytes() != self.original:
                raise ConflictError("Installed Xray configuration changed before cascade history recovery.")
        with database.report_errors(), database.write_session(durable=True) as connection:
            if self.original is not None:
                self.before = self.write(connection, self.recent)
            if extra is not None:
                extra(connection)

    def restore(self, connection) -> None:
        current = sqlite_cascades.activation_history_record(connection)
        if current == self.before:
            return
        if current != self.written:
            raise ConflictError("Cascade history changed before rollback.")
        sqlite_settings.restore_metadata_record(connection, sqlite_cascades.ACTIVATION_HISTORY_KEY, self.before)


def load_cascade_history(config) -> CascadeHistory:
    with database.report_errors(), closing(database.connect()) as connection:
        return CascadeHistory.read(connection, config)


def load_route_db():
    """Метаданные необходимы для согласованного изменения маршрутов."""
    return repository.load_db_sql()


def _restore_route_records(before, desired, deletions):
    # Только изменённые записи. Трафик, история и прочее состояние БД не входят
    # в снимок и не перезаписываются. Эти сценарии не создают/удаляют клиентов.
    undo = {}
    removed_new_routes = []
    for section in ("clients", "cascadeRoutes", "connections"):
        old = before.get(section, {})
        new = desired.get(section, {})
        keys = set(old) | set(new)
        if section == "cascadeRoutes" and deletions:
            keys.update(deletions.routes)
        undo[section] = {key: old[key] for key in keys if key in old and old.get(key) != new.get(key)}
        if section == "cascadeRoutes":
            removed_new_routes = list(new.keys() - old.keys())
    repository.save_db(undo, deletions=repository.Deletions(routes=tuple(removed_new_routes)))


def _apply_route_with_history(config, db, history, tags, deletions):
    cancellation = (
        process.cancellation_signals(signals=(signal.SIGTERM, signal.SIGHUP))
        if threading.current_thread() is threading.main_thread() else nullcontext()
    )
    with manager_lock(purpose="apply cascade history"), cancellation, ExitStack() as resources:
        applied = None
        records_written = False
        undo = None

        def remember_apply(result):
            nonlocal applied
            applied = result

        def restore_records():
            with database.report_errors(), database.write_session(durable=True) as connection:
                if tags != history.recent:
                    history.restore(connection)
                if undo is not None:
                    undo.restore(connection)

        try:
            try:
                applied = apply_config(config, on_applied=remember_apply, before_install=history.prepare, durable=True)
            except ApplyConfigError as error:
                # Ошибку при применении конфигурации компенсирует сам apply_config.
                applied = None
                if isinstance(error.__cause__, Cancelled):
                    error.exit_code = error.__cause__.exit_code
                raise
            if db is None and tags == history.recent:
                return applied
            with database.report_errors(), database.write_session(durable=True) as connection:
                if db is not None:
                    undo = repository.write_client_change(
                        connection, db, db.original, undo_resources=resources, deletions=deletions,
                    )
                if tags != history.recent:
                    history.written = history.write(connection, tags)
                records_written = True
            return applied
        except BaseException as error:
            if applied is None:
                raise
            actions = [("Конфигурация Xray", lambda: restore_config_backup(applied, durable=True))]
            if records_written:
                actions.insert(0, ("Метаданные маршрутов и история каскада", restore_records))
            compensate(error, actions)


def apply_route_config(config, db=None, *, deletions=None, apply=None, history=None):
    """Временный порядок config → БД по решению VIREI-125 от 08.11.2026."""
    with manager_lock(purpose="apply route"):
        ensure_api_rule_first(config)
        if history is not None:
            tags = cascade_config.applied_cascade_history(config, history.recent)
            if history.original is not None or tags != history.recent:
                return _apply_route_with_history(config, db, history, tags, deletions)
        previous = deepcopy(db.original) if db is not None else None
        desired = deepcopy(dict(db)) if db is not None else None
        applied = (apply_config if apply is None else apply)(config)
        try:
            if db is not None:
                repository.save_db(db, deletions=deletions)
        except BaseException as error:
            compensate(error, [
                ("Метаданные маршрутов", lambda: _restore_route_records(previous, desired, deletions)),
                ("Конфигурация Xray", lambda: restore_config_backup(applied)),
            ])
        return applied


def check_config_exists() -> None:
    path = paths().config
    if not path.exists():
        raise StateError(f"Config not found: {path}")


def load_config() -> dict:
    return xray_config.load_config(paths().config)


def tag_for_input(value: str) -> str:
    try:
        return cascade_config.cascade_tag(cascade_config.normalize_cascade_name(value))
    except ValueError as error:
        raise ValidationError(str(error)) from None


def _enabled_bypass_routes(warn: Report | None, *, required: bool):
    try:
        with database.session(database.database_path()) as connection:
            return sqlite_bypass.list_enabled_routes(connection)
    except Cancelled:
        raise
    except Exception as error:
        if required:
            raise StateError(f"Cannot read enabled GeoIP bypass routes from SQLite: {error}") from error
        if warn is not None:
            warn(f"WARN: bypass route DB sync skipped: {error}")
        return None


def sync_geoip_warning_outbounds(config, warn=None, *, previous_balancer=None, removed_tag=None,
                                 check_wireguard_source=False, require_bypass_state=False) -> bool:
    if not bypass_config.warning_tags(config):
        return False
    routes = {}
    if require_bypass_state or any(
        bypass_config.is_bypass_tag(xray_config.json_string_field(outbound, "tag"))
        for outbound in xray_config.json_field(config, "outbounds") or ()
    ):
        routes = _enabled_bypass_routes(warn, required=require_bypass_state)
    return bypass_config.sync_geoip_warning_outbounds(
        config, enabled_routes=routes, previous_balancer=previous_balancer, removed_tag=removed_tag,
        check_wireguard_source=check_wireguard_source,
    )


def configure_cascade(config, outbound, *, warn: Report | None = None):
    tag = outbound["tag"]
    previous_balancer = bypass_config.effective_balancer_sources(config)
    had_cascades_before = bool(cascade_config.cascade_tags(config))
    cascade_config.ensure_base_outbounds(config)
    previous_index = next(
        (
            index
            for index, item in enumerate(config.get("outbounds", []))
            if item.get("tag") == tag
        ),
        None,
    )
    bypass_config.remove_tagged_outbounds(config, tag)
    if previous_index is not None:
        config["outbounds"].insert(min(previous_index, len(config["outbounds"])), outbound)
    else:
        # After the other cascades; direct stays first as the route for traffic without a rule.
        insert_index = 1
        for index, item in enumerate(config["outbounds"]):
            if cascade_config.is_cascade_tag(item.get("tag")):
                insert_index = index + 1
        config["outbounds"].insert(insert_index, outbound)
    bypass_config.ensure_private_block_rule(config)
    if not had_cascades_before:
        cascade_config.activate_cascade_route(config, tag)
        cascade_config.sync_telegram_cascade_rules(config, tag)
        sync_geoip_warning_outbounds(config, warn, previous_balancer=previous_balancer)
        return True

    active_tag = cascade_config.active_cascade_tag(config)
    if active_tag:
        cascade_config.sync_telegram_cascade_rules(config, active_tag)
    sync_geoip_warning_outbounds(config, warn, previous_balancer=previous_balancer)
    return False


def set_active_cascade(config, tag, *, history: tuple[str, ...] = (), warn: Report | None = None):
    if not cascade_config.cascade_outbound(config, tag):
        raise NotFoundError(f"Cascade outbound is not configured: {tag}")
    previous_balancer = bypass_config.effective_balancer_sources(config)
    cascade_config.ensure_direct_first(config)
    cascade_config.activate_cascade_route(config, tag)
    cascade_config.sync_telegram_cascade_rules(config, cascade_config.selected_cascade_tag(config, history))
    sync_geoip_warning_outbounds(config, warn, previous_balancer=previous_balancer)


def disable_cascade(config, *, warn: Report | None = None):
    previous_balancer = bypass_config.effective_balancer_sources(config)
    rules = cascade_config.routing_rules(config)
    rules[:] = [
        rule
        for rule in rules
        if not (cascade_config.is_cascade_tag(xray_config.json_string_field(rule, "outboundTag")) and cascade_config.is_xray_catchall_rule(rule))
    ]
    client_routes.remove_all_client_route_config(config)
    cascade_config.ensure_base_outbounds(config)
    sync_geoip_warning_outbounds(config, warn, previous_balancer=previous_balancer)


def remove_cascade(config, tag, *, history: tuple[str, ...] = (), warn: Report | None = None):
    if not cascade_config.cascade_outbound(config, tag):
        raise NotFoundError(f"Cascade outbound is not configured: {tag}")
    active_rule = cascade_config.effective_catchall_rule(config)
    previous_balancer = bypass_config.effective_balancer_sources(config)
    bypass_config.remove_tagged_outbounds(config, tag)
    cascade_config.ensure_direct_first(config)
    client_routes.remove_unavailable_client_route_config(config, removed_tag=tag)
    replacement = cascade_config.selected_cascade_tag(config, history)
    kept_rules = []
    rules = cascade_config.routing_rules(config)
    for rule in rules:
        if xray_config.json_string_field(rule, "outboundTag") != tag:
            kept_rules.append(rule)
        elif cascade_config.is_xray_catchall_rule(rule):
            if rule is active_rule and replacement:
                replaced = cascade_config.with_outbound_tag(rule, replacement)
                kept_rules.append({**replaced, "type": "field", "network": "tcp,udp"})
        elif replacement and cascade_config.TELEGRAM_SOCKS_TAG in cascade_config.rule_values(rule, "inboundTag"):
            kept_rules.append(cascade_config.with_outbound_tag(rule, replacement))
    rules[:] = kept_rules
    if replacement and xray_config.json_string_field(active_rule, "outboundTag") == tag:
        cascade_config.sync_telegram_cascade_rules(config, replacement)
    sync_geoip_warning_outbounds(config, warn, previous_balancer=previous_balancer, removed_tag=tag)


def current_route_label(config: dict) -> str:
    return cascade_config.effective_route_label(config)


def cascade_entries(config: dict) -> list[tuple[dict, str]]:
    path = database.database_path()
    with database.report_errors(), closing(database.connect(path, read_only=True)) as connection:
        with database.transaction(connection):
            version = database.initialized_schema_version(connection, path)
            records = sqlite_cascades.list_routes(connection) if version >= 2 else {}
    entries = []
    for outbound in cascade_config.cascade_outbounds(config):
        tag = outbound.get("tag", "")
        entries.append((outbound, client_routes.route_label(records.get(tag, {}), tag)))
    return entries


def add(name: str, country: str, uri: str, *, warn: Report) -> CascadeAdded:
    tag = cascade_config.cascade_tag(name)
    try:
        outbound, upstream = outbound_links.parse_vless_outbound(uri, tag)
    except ValueError as error:
        raise ValidationError(str(error)) from None
    with manager_lock(purpose="add"):
        config = load_config()
        db = load_route_db()
        history = load_cascade_history(config)
        if db is not None:
            client_route_service.sync_routes_from_config(config, db)
        configure_cascade(config, outbound, warn=warn)
        if db is not None:
            client_route_service.upsert_route_country(db, tag, country, label=name)
            client_route_service.ensure_all_client_route_config(config, db)
        applied = apply_route_config(config, db, history=history)
    return CascadeAdded(
        backup=applied.backup,
        route=current_route_label(config),
        upstream=upstream,
        active=cascade_config.active_cascade_tag(config) == tag,
    )


def use(tag: str, *, warn: Report) -> CascadeChange:
    with manager_lock(purpose="use"):
        config = load_config()
        db = load_route_db()
        history = load_cascade_history(config)
        if db is not None:
            client_route_service.sync_route_metadata_from_config(config, db)
        try:
            set_active_cascade(config, tag, history=history.recent, warn=warn)
        except ValueError as error:
            raise ValidationError(str(error)) from None
        if db is not None:
            client_route_service.ensure_all_client_route_config(config, db)
        applied = apply_route_config(config, db, history=history)
    return CascadeChange(applied.backup, current_route_label(config))


def set_country(name: str, value: str) -> tuple[str, str]:
    with manager_lock(purpose="country"):
        config = load_config()
        tag = tag_for_input(name)
        if not cascade_config.cascade_outbound(config, tag):
            raise NotFoundError(f"Cascade outbound is not configured: {tag}")
        country = client_routes.normalize_country(value)
        db = load_route_db()
        if db is None:
            raise StateError("Client database is unavailable.")
        client_route_service.sync_routes_from_config(config, db)
        client_route_service.upsert_route_country(
            db, tag, country, label=cascade_config.cascade_name_from_tag(tag) or tag,
        )
        repository.save_db(db)
    return tag, country


def remove(tag: str, *, warn: Report) -> CascadeChange:
    with manager_lock(purpose="remove"):
        config = load_config()
        before = deepcopy(config)
        db = load_route_db()
        history = load_cascade_history(config)
        try:
            remove_cascade(config, tag, history=history.recent, warn=warn)
        except ValueError as error:
            raise ValidationError(str(error)) from None
        if db is not None:
            client_route_service.sync_route_metadata_from_config(before, db)
            repository.db_cascade_routes(db).pop(tag, None)
            for entry in repository.db_clients(db).values():
                if isinstance(entry, dict) and entry.get("selectedCascadeTag") == tag:
                    entry["selectedCascadeTag"] = cascade_config.effective_cascade_tag(config)
            client_route_service.ensure_all_client_route_config(config, db, after_cascade_removal=True)
        applied = apply_route_config(config, db, deletions=repository.Deletions(routes=(tag,)), history=history)
    return CascadeChange(applied.backup, current_route_label(config))


def disable(*, warn: Report) -> CascadeChange:
    with manager_lock(purpose="disable"):
        config = load_config()
        history = load_cascade_history(config) if cascade_config.effective_cascade_tag(config) else None
        disable_cascade(config, warn=warn)
        applied = apply_route_config(config, history=history)
    return CascadeChange(applied.backup, current_route_label(config))


def _select_probe_tag(config: dict, tag: str | None) -> str:
    selected_tag = tag or cascade_config.active_cascade_tag(config)
    if not selected_tag:
        cascades = cascade_config.cascade_outbounds(config)
        if len(cascades) == 1:
            selected_tag = str(cascades[0].get("tag"))
        elif cascades:
            raise StateError("No active cascade route. Run xray-set-cascade use NAME or xray-set-cascade test-select.")
        else:
            raise NotFoundError("Cascade outbound is not configured. Run xray-set-cascade add NAME first.")
    if not cascade_config.cascade_outbound(config, selected_tag):
        raise NotFoundError(f"Cascade outbound is not configured: {selected_tag}")
    return selected_tag


def test(tag: str | None, *, progress: Report, report_error: Report) -> None:
    with manager_lock(purpose="test"):
        config = load_config()
        selected_tag = _select_probe_tag(config, tag)
        port = TEST_SOCKS_PORT
        for attempt in range(PROBE_PORT_ATTEMPTS):
            route_test.add_forced_inbound(config, TEST_INBOUND_TAG, port, selected_tag, udp=False)
            started = False
            try:
                with route_test.probe_config(config, [TEST_INBOUND_TAG]):
                    started = True
                    _probe(selected_tag, port, progress, report_error)
                break
            except ProbePortConflict:
                if started or attempt + 1 == PROBE_PORT_ATTEMPTS:
                    raise
            except ApplyConfigError as error:
                if started or error.stage != "verify" or attempt + 1 == PROBE_PORT_ATTEMPTS:
                    raise
                # Конкурент может освободить порт, пока завершается дочерний Xray.
                bind_error = f"listen tcp {socks.SOCKS_HOST}:{port}: bind: address already in use"
                if bind_error not in error.detail.lower() and not process.tcp_port_in_use(port, socks.SOCKS_HOST):
                    raise
            port = process.available_loopback_port()
        progress("Test finished. Working Xray was not changed.")


def _probe(tag: str, port: int, progress: Report, report_error: Report) -> None:
    host = socks.SOCKS_HOST
    proxy = f"socks5h://{host}:{port}"
    progress(f"Temporary SOCKS inbound: {host}:{port}")
    time.sleep(0.5)
    progress(f"Testing outbound through Xray cascade: {tag}")
    ok = False
    for url in ("https://ifconfig.me/ip", "https://icanhazip.com", "https://checkip.amazonaws.com"):
        result = route_test.curl_probe(proxy, url)
        output = result.stdout.strip()
        if result.returncode == 0 and output:
            ok = True
            progress(f"OK {url} -> {output}")
        else:
            detail = result.stderr.strip() or output or f"curl exited with {result.returncode}"
            progress(f"FAIL {url} -> {detail}")
    if not ok:
        report_error("ERROR: No test endpoint succeeded through cascade.")
        raise route_test.ProbeFailed()
