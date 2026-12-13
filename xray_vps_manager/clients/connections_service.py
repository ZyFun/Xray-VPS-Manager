"""Применение изменений управляемых подключений и связанных файлов."""

from contextlib import ExitStack, nullcontext
from copy import deepcopy
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from tempfile import TemporaryDirectory

from xray_vps_manager.caddy import model as caddy_model
from xray_vps_manager.caddy import service as caddy_service
from xray_vps_manager.caddy import sites as caddy_sites
from xray_vps_manager.clients import connections, credentials, links, repository, routes, service, settings
from xray_vps_manager.core import access_log_files, fs, process
from xray_vps_manager.core.compensation import compensate
from xray_vps_manager.core.errors import ApplyConfigError, ConflictError, ManagerError, StateError, ValidationError
from xray_vps_manager.core.locks import activity_lock, current_manager_operation, manager_lock, traffic_lock
from xray_vps_manager.core.paths import paths
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import client_traffic_handoff
from xray_vps_manager.db.repositories import traffic as sqlite_traffic
from xray_vps_manager.xray import accesslog
from xray_vps_manager.xray import apply as xray_apply
from xray_vps_manager.xray import client_routes
from xray_vps_manager.xray import config as xray


@dataclass(frozen=True)
class ConnectionChange[T]:
    result: T
    backup: Path | None = None
    site: Path | None = None
    link_error: str | None = None
    changed: bool = True


@dataclass(frozen=True)
class RealityEndpoint:
    port: int
    sni: str
    dest: str


@dataclass(frozen=True)
class CaddySiteDomainChange:
    address: str
    updated_connections: int
    link_error: str | None = None


@dataclass(frozen=True)
class _Edit[T]:
    result: T
    deletions: repository.Deletions | None = None
    caddy_site: caddy_service.SiteCandidate | None = None
    install_caddy: bool = False
    env_tag: str = ""
    changed: bool = True


@dataclass(frozen=True)
class _NewInboundPort:
    port: int
    listen: str
    field: str
    managed_caddy_site: tuple[str, int] | None = None

    def check(self, config: dict) -> None:
        if self.managed_caddy_site is not None:
            _require_caddy_site_available(config, *self.managed_caddy_site)
        if self.port in connections.used_ports(config):
            raise ValidationError(f"{self.field} is already used by another inbound: {self.port}")
        if process.tcp_port_in_use(self.port, self.listen):
            raise ValidationError(
                f"{self.field} is already in use on this server by another process: {self.port}"
            )


def _retire_connection_traffic(conn, config, previous, result, owner):
    service.require_available_traffic_handoff(conn, owner)

    def emails(names):
        retired = {}
        for name in names:
            entry = previous["clients"].get(name)
            if entry is not None:
                credential = credentials.credential_for_connection(entry, result.tag)
                if credential is not None:
                    retired[name] = credentials.credential_email(name, entry, credential)
        return retired

    retained = emails(result.detached_client_names)
    removed = emails(result.removed_client_names)
    legacy_owners = _connection_removal_legacy_owners(conn, previous, retained, removed, result.tag)
    prefer_retired_without_events = set()
    if retained:
        active_names = set()
        for inbound in config.get("inbounds", []):
            protocol = inbound.get("protocol")
            if protocol not in ("vless", "trojan"):
                continue
            settings = inbound.get("settings", {})
            items = settings.get("clients") or (settings.get("users") if protocol == "trojan" else None) or []
            active_names.update(xray.client_name(item) for item in items)
        # Без событий access.log ExecStop сначала видел активные credentials
        # нового конфига, затем старые записи SQLite в порядке тегов.
        prefer_retired_without_events = {
            name for name in retained.keys() - active_names
            if credentials.sorted_credentials(previous["clients"][name])[0]["connection"] == result.tag
        }
    return client_traffic_handoff.start_connection_removal(
        conn, owner=owner, tag=result.tag,
        removed=removed, retained=retained,
        prefer_retired_without_events=prefer_retired_without_events,
        legacy_owners=legacy_owners,
    )


def _connection_removal_legacy_owners(conn, previous, retained, removed, tag):
    pending = sqlite_traffic.get_pending_access(conn)
    for name in retained.keys() | removed.keys():
        retired_tags = (tag,) if name in retained else None
        if not sqlite_traffic.prepare_legacy_retirement(conn, pending, name, retired_tags, previous["clients"][name]):
            raise ConflictError("Traffic sync is resolving legacy counters. Retry connection removal after log catch-up.")
    candidates = {}
    for name in retained:
        if sqlite_traffic.has_credential_traffic_totals(conn, name) or not sqlite_traffic.get_traffic_totals(conn, name):
            continue
        entry = previous["clients"][name]
        for item in credentials.sorted_credentials(entry):
            candidates[credentials.credential_email(name, entry, item)] = name
    if not candidates:
        return {}

    names = set(candidates.values())
    owners = {}
    path = paths().access_log
    try:
        batch = access_log_files.read_traffic_batch(path, sqlite_traffic.get_access_log_state(conn))
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise ConflictError(f"Cannot resolve legacy traffic counters from access.log: {exc}") from exc
    for _, event in accesslog.iter_traffic_events(batch.lines.data):
        if event.email in candidates:
            owners.setdefault(candidates[event.email], event.email)
    if names - owners.keys() and (batch.path != path or not batch.reached(batch.horizon)):
        raise ConflictError("Traffic sync has unread access log records. Retry connection removal after log catch-up.")
    return owners


def _prepare_edit(edit, config, db, *, preview=False):
    try:
        change = edit(config, db)
        if preview or not change.changed:
            return change, None
        env = _values_for_connection(config, db, change.env_tag) if change.env_tag else None
        routes.ensure_all_client_route_config(config, db)
        xray.ensure_api_rule_first(config)
        return change, env
    except (OSError, ValueError, RuntimeError) as exc:
        raise ValidationError(str(exc)) from exc


def _change(purpose, edit, *, refresh_link=False, retires_traffic=False, precheck_caddy=False,
            new_inbound_port: _NewInboundPort | None = None, load_preview_db=None):
    with manager_lock(purpose=purpose), ExitStack() as guards:
        original, config = service.read_working_snapshot()
        if new_inbound_port is not None:
            # Первое открытие SQLite может запустить восстановление журнала или миграцию.
            new_inbound_port.check(config)
        validated_site = None
        caddy_package = None
        parser_locked = False
        if precheck_caddy or retires_traffic:
            # Проверка Caddy и ожидание парсера проходят до пишущей транзакции.
            preview_db = (load_preview_db or repository.load_db_sql)()
            client_names = set(preview_db["clients"]) if retires_traffic else set()
            preview, _ = _prepare_edit(edit, deepcopy(config), preview_db, preview=True)
            if not preview.changed:
                return ConnectionChange(preview.result, changed=False)
            if retires_traffic and client_names.intersection(preview.deletions.clients):
                guards.enter_context(activity_lock(purpose=purpose))
                parser_locked = True
            if precheck_caddy and preview.caddy_site is not None:
                if preview.install_caddy and not caddy_service.binary_available():
                    directory = guards.enter_context(TemporaryDirectory(prefix="xray-caddy-package-"))
                    caddy_package = caddy_service.stage_caddy_package(Path(directory))
                validated_site = preview.caddy_site
                validated_site.validate(binary=caddy_package.binary if caddy_package else "caddy")
                if validated_site.source is not None:
                    validated_site.source.require_current()
                if preview.install_caddy and caddy_package is None:
                    caddy_service.recover_pending_package_install(runner=process.run_stream)

        undo = None
        applied = None
        handoff_started = False
        settling = False
        post_commit_error = None
        owner = current_manager_operation() if retires_traffic else ""

        def remember_apply(result):
            nonlocal applied
            applied = result

        def settle_db(*, restore=False):
            guard = traffic_lock(purpose=purpose) if handoff_started else nullcontext()
            with guard, database.report_errors(), database.write_session() as conn:
                if restore:
                    undo.restore(conn)
                if handoff_started:
                    handoff = client_traffic_handoff.load(conn)
                    if not restore and client_traffic_handoff.awaiting_legacy_access(handoff):
                        raise ConflictError("Traffic sync has unread access log records. Retry connection removal after log catch-up.")
                    client_traffic_handoff.finish(conn, owner=owner, restore_credentials=restore)

        site_update = None
        try:
            writer_guard = traffic_lock(purpose=purpose) if retires_traffic else nullcontext()
            with writer_guard, database.report_errors(), database.write_session() as conn:
                # Конфиг маршрутов строится по тем же данным, которые использует запись.
                db = repository.load_db_from_sqlite(conn)
                previous = deepcopy(db)
                change, env = _prepare_edit(edit, config, db)
                if not change.changed:
                    return ConnectionChange(change.result, changed=False)
                if change.caddy_site != validated_site:
                    raise ConflictError("Connection settings changed after Caddy validation. Reload them and retry.")
                if retires_traffic:
                    if not parser_locked and any(name in previous["clients"] for name in change.deletions.clients):
                        raise ConflictError("Client records changed before connection removal. Reload them and retry.")
                    handoff_started = _retire_connection_traffic(conn, config, previous, change.result, owner)
                undo = repository.write_client_change(
                    conn, db, previous, undo_resources=guards, deletions=change.deletions,
                )
            try:
                applied = xray_apply.apply_config(config, on_applied=remember_apply, expected_original=original)
            except ApplyConfigError:
                # Механизм применения сам восстанавливает рабочий файл.
                applied = None
                raise
            if change.caddy_site is not None:
                if caddy_package is not None:
                    caddy_package.install()
                site_update = change.caddy_site.prepare_update(runner=process.run_stream)
                site_update.apply()
            if handoff_started:
                settling = True
                settle_db()
        except BaseException as error:
            if undo is None:
                raise
            if settling:
                with database.report_errors(), database.session() as conn:
                    if client_traffic_handoff.load(conn).get("owner") != owner:
                        # SQLite и Xray уже согласованы. Обновляем зависимые
                        # файлы до того, как передадим отмену вызывающему коду.
                        post_commit_error = error
            if post_commit_error is None:
                actions = site_update.rollback_actions(
                    restore_activation=caddy_package is None,
                ) if site_update is not None else []
                if caddy_package is not None:
                    actions.extend(caddy_package.rollback_actions())
                if applied is not None and applied.backup is not None:
                    actions.append(("Конфигурация Xray", lambda: xray_apply.restore_config_backup(applied)))
                actions.append(("Данные подключений SQLite", lambda: settle_db(restore=True)))
                compensate(error, actions)

        if site_update is not None:
            site_update.prune_backups()
        link_error = None
        try:
            if refresh_link:
                link_error = _refresh_initial_link(config, db, pending_env=env)
        finally:
            if env is not None:
                _update_connection_env(env)
        if post_commit_error is not None:
            raise post_commit_error
        return ConnectionChange(
            change.result, applied.backup if applied else None, site_update.target if site_update else None,
            link_error,
        )


def _update_connection_env(values, *, metadata_only=False):
    try:
        settings.update_server_env_values(values)
    except OSError as exc:
        changed = "Connection metadata was updated" if metadata_only else "Xray configuration was applied"
        raise StateError(f"{changed}, but server.env could not be updated.",
                         hint="Run xray-test.", detail=str(exc)) from exc


def _require_caddy_site_available(config, domain, public_port):
    conflicts = connections.public_port_conflicts(config, public_port)
    if conflicts:
        tags = ", ".join(inbound.get("tag") or "(no-tag)" for inbound in conflicts)
        raise ValidationError(
            f"Caddy cannot listen on public port {public_port}: it is already used by Xray inbound(s): {tags}. "
            "Move those connections to another port before installing Caddy."
        )
    try:
        caddy_sites.require_site_config_absent(domain)
    except (OSError, ValueError, RuntimeError) as exc:
        raise ValidationError(str(exc)) from exc


def _site_candidate(result, *, trojan=False, previous_domain=None):
    content = caddy_model.caddy_site_block(
        result.public_host,
        result.local_port,
        tls_min_version=result.tls_min_version,
        tls_max_version=result.tls_max_version,
        upstream_transport="http" if trojan else "xhttp",
        route_path=result.ws_path if trojan else "",
    )
    return caddy_service.SiteCandidate(result.public_host, content, previous_domain)


def update_caddy_site_from_connection(
    selected: dict,
    *,
    tls_min_version: str,
    tls_max_version: str,
    runner: caddy_service.CaddyCommandRunner | None = None,
) -> caddy_model.SiteWriteResult:
    with manager_lock(purpose="write Caddy site from TLS connection"):
        tag = selected["tag"]
        current = next((item for item in service.caddy_connection_options() if item["tag"] == tag), None)
        if current != selected:
            raise ConflictError("TLS connection has changed. Select it again.")

        connections.validate_managed_caddy_public_port(current["publicPort"])
        return caddy_service.update_site_config(
            current["domain"],
            current["localPort"],
            tls_min_version=tls_min_version,
            tls_max_version=tls_max_version,
            upstream_transport=current["upstreamTransport"],
            route_path=current["routePath"],
            runner=runner,
        )


def add_connection(name, port, sni, fingerprint, **transport):
    def edit(config, db):
        return _Edit(connections.add_connection(config, db, name, port, sni, fingerprint, **transport))

    return _change("add-connection", edit, new_inbound_port=_NewInboundPort(
        port, connections.PUBLIC_CONNECTION_LISTEN, "PORT",
    ))


def add_tls_xhttp_connection(name, domain, *, local_port, public_port, install_caddy, **options):
    if install_caddy:
        connections.validate_managed_caddy_public_port(public_port)

    def edit(config, db):
        tls_domain = caddy_model.validate_domain(domain)
        if install_caddy:
            caddy_sites.require_site_config_absent(tls_domain)
        result = connections.add_tls_xhttp_connection(
            config, db, name, tls_domain, local_port=local_port, public_port=public_port,
            caddy_enabled=install_caddy, **options,
        )
        return _Edit(result, caddy_site=_site_candidate(result) if install_caddy else None,
                     install_caddy=install_caddy)

    return _change("add-connection", edit, precheck_caddy=install_caddy, new_inbound_port=_NewInboundPort(
        local_port, connections.LOCAL_CONNECTION_LISTEN, "LOCAL_PORT",
        managed_caddy_site=(domain, public_port) if install_caddy else None,
    ))


def add_trojan_tls_connection(name, port, domain, cert_file, key_file, fingerprint):
    def edit(config, db):
        return _Edit(connections.add_trojan_tls_connection(
            config, db, name, port, domain, cert_file, key_file, fingerprint,
        ))

    return _change("add-trojan-connection", edit, new_inbound_port=_NewInboundPort(
        port, connections.PUBLIC_CONNECTION_LISTEN, "PORT",
    ))


def add_trojan_caddy_connection(name, domain, *, local_port, public_port, install_caddy, **options):
    if install_caddy:
        connections.validate_managed_caddy_public_port(public_port)

    def edit(config, db):
        tls_domain = caddy_model.validate_domain(domain)
        if install_caddy:
            caddy_sites.require_site_config_absent(tls_domain)
        result = connections.add_trojan_caddy_connection(
            config, db, name, tls_domain, local_port=local_port, public_port=public_port,
            caddy_enabled=install_caddy, **options,
        )
        return _Edit(result, caddy_site=_site_candidate(result, trojan=True) if install_caddy else None,
                     install_caddy=install_caddy)

    return _change("add-trojan-connection", edit, precheck_caddy=install_caddy, new_inbound_port=_NewInboundPort(
        local_port, connections.LOCAL_CONNECTION_LISTEN, "LOCAL_PORT",
        managed_caddy_site=(domain, public_port) if install_caddy else None,
    ))


def update_transport(identifier, transport, **options):
    with manager_lock(purpose="connection-transport"):
        original, config = service.read_working_snapshot()
        # Изменения подключений, credentials и выбора каскадов проходят под
        # manager_lock. Трафик и парсер пишут в другие таблицы.
        with database.report_errors(), database.session(read_snapshot=True) as conn, database.transaction(conn):
            previous = repository.list_connections(conn)
            route_db = {}
            if client_routes.client_routes_allowed(config):
                route_db["clients"] = repository.list_client_route_entries(conn)
        db = {"connections": deepcopy(previous)}
        try:
            result = connections.update_connection_transport(config, db, identifier, transport, **options)
            tag = result.tag
            env = _values_for_connection(config, db, tag) if tag == xray.INBOUND_TAG else None
            # Маршруты используют действующий выбор или каскад по умолчанию.
            # Дополненные при пересборке метаданные остаются в рабочем снимке.
            routes.ensure_all_client_route_config(config, route_db)
            xray.ensure_api_rule_first(config)
        except (OSError, ValueError, RuntimeError) as exc:
            raise ValidationError(str(exc)) from exc

        undo = None
        applied = None

        def remember_apply(result):
            nonlocal applied
            applied = result

        def restore_transport():
            with database.report_errors(), database.write_session() as conn:
                undo.restore(conn)

        try:
            with database.report_errors(), database.write_session() as conn:
                undo = repository.write_connection_transport(conn, tag, db["connections"][tag], previous.get(tag))
            applied = xray_apply.apply_config(config, on_applied=remember_apply, expected_original=original)
        except BaseException as error:
            if undo is None:
                raise
            actions = []
            if not isinstance(error, ApplyConfigError) and applied is not None and applied.backup is not None:
                actions.append(("Конфигурация Xray", lambda: xray_apply.restore_config_backup(applied)))
            actions.append(("Данные подключений SQLite", restore_transport))
            compensate(error, actions)

        try:
            link_error = _refresh_initial_link(config, pending_env=env)
        finally:
            if env is not None:
                _update_connection_env(env)
        return ConnectionChange(result, applied.backup, link_error=link_error)


def update_xhttp_extra(identifier, extra):
    def edit(config, db):
        return _Edit(connections.update_connection_xhttp_extra(config, db, identifier, extra))

    return _change("connection-xhttp-extra", edit, refresh_link=True)


def check_reality_port(config: dict, tag: str, port: int) -> None:
    """Проверка для меню до следующего вопроса и для сценария под блокировкой."""
    if connections.port_used_by_other_inbound(config, tag, port):
        raise ConflictError(f"PORT is already used by another inbound: {port}")
    listen = xray.changed_port_listen(config, tag, port)
    if listen is not None and process.tcp_port_in_use(port, listen):
        raise ConflictError(f"PORT is already in use on this server by another process: {port}")


def update_reality_endpoint(tag: str, *, port: int | None = None, sni: str | None = None) -> ConnectionChange[RealityEndpoint]:
    if port is None and sni is None:
        raise ValidationError("Specify PORT or REALITY_SNI.")
    if port is None:
        purpose = "update-sni"
    elif sni is None:
        purpose = "update-port"
    else:
        purpose = "update-port-sni"
    return _update_reality(purpose, tag, port=port, sni=sni)


def update_reality_fingerprint(tag: str, fingerprint: str) -> ConnectionChange[RealityEndpoint]:
    try:
        fingerprint = connections.validate_connection_fingerprint(fingerprint)
    except ValueError as exc:
        raise ValidationError(str(exc)) from exc
    if not fingerprint:
        raise ValidationError("FINGERPRINT must not be empty.")
    return _update_reality("update-fingerprint", tag, fingerprint=fingerprint)


def _update_reality(purpose: str, tag: str, *, port: int | None = None, sni: str | None = None,
                    fingerprint: str | None = None) -> ConnectionChange[RealityEndpoint]:
    with manager_lock(purpose=purpose), ExitStack() as resources:
        config = service.load_working_config()
        try:
            inbound = xray.find_inbound_by_tag(config, tag)
        except ValueError as exc:
            raise ValidationError(str(exc)) from exc
        stream = inbound.get("streamSettings", {})
        if stream.get("security") != "reality":
            raise ValidationError(f"Connection is not Reality: {tag}")

        reality = stream.get("realitySettings", {})
        if port is not None:
            check_reality_port(config, tag, port)
            inbound["port"] = port
        if sni is not None:
            reality["serverNames"] = [sni]
        port = int(inbound.get("port", 443))
        sni = xray.reality_sni(reality)
        dest = xray.reality_dest(sni)
        if fingerprint is None:
            reality["dest"] = dest
            xray.ensure_api_rule_first(config)
        else:
            dest = reality.get("dest", dest)
        result = RealityEndpoint(port, sni, dest)
        env = None
        if tag == xray.INBOUND_TAG:
            env = {"PORT": str(port), "REALITY_SNI": sni, "REALITY_DEST": dest,
                   "FINGERPRINT": fingerprint if fingerprint is not None else settings.fingerprint_or_default()}

        undo = None
        applied = None

        def remember_apply(result):
            nonlocal applied
            applied = result

        def restore_connection():
            with database.report_errors(), database.write_session() as conn:
                undo.restore(conn)

        try:
            with database.report_errors(), database.write_session() as conn:
                record = repository.get_connection(conn, tag)
                updated = dict(record or {"tag": tag, "name": xray.connection_name_from_tag(tag)})
                updated.update(port=port, sni=sni, dest=dest)
                if fingerprint is not None:
                    updated["fingerprint"] = fingerprint
                previous = {"connections": {tag: record} if record is not None else {},
                            "clients": {}, "cascadeRoutes": {}}
                changed = {**previous, "connections": {tag: updated}}
                undo = repository.write_client_change(conn, changed, previous, undo_resources=resources)
            if fingerprint is None:
                applied = xray_apply.apply_config(config, on_applied=remember_apply)
        except BaseException as error:
            if undo is None:
                raise
            actions = []
            if not isinstance(error, ApplyConfigError) and applied is not None and applied.backup is not None:
                actions.append(("Конфигурация Xray", lambda: xray_apply.restore_config_backup(applied)))
            actions.append(("Данные подключения SQLite", restore_connection))
            compensate(error, actions)

        try:
            link_error = _refresh_initial_link(config, pending_env=env)
        finally:
            if env is not None:
                _update_connection_env(env, metadata_only=fingerprint is not None)
        return ConnectionChange(result, applied.backup if applied else None, link_error=link_error)


def update_trojan_connection(identifier, *, expected_connection: dict | None = None, **options):
    # Повторное построение плана использует ту же проверку для того же адреса.
    port_in_use = cache(process.tcp_port_in_use)
    build_tls_site = cache(caddy_service.site_tls_candidate)
    check_tls_min = options.get("tls_min_version") is not None
    check_tls_max = options.get("tls_max_version") is not None

    def site_tls_matches(result):
        if not result.caddy_enabled or not (check_tls_min or check_tls_max):
            return True
        try:
            site_tls_min, site_tls_max = caddy_sites.read_site_tls_versions(result.public_host, result.public_port)
        except FileNotFoundError:
            return False
        return (
            (not check_tls_min or result.tls_min_version == site_tls_min)
            and (not check_tls_max or result.tls_max_version == site_tls_max)
        )

    def edit(config, db):
        if expected_connection is not None and connections.connection_snapshot(config, db, identifier) != expected_connection:
            raise ConflictError("Подключение изменилось. Выбери его заново.")
        result = connections.update_trojan_connection(config, db, identifier, allow_existing_public_port=True, **options)
        same_non_tls_parameters = (
            result.public_host == result.previous_public_host.strip().lower()
            and result.public_port == result.previous_public_port
            and result.local_port == result.previous_local_port
            and result.ws_path == result.previous_ws_path
            and result.fingerprint == result.previous_fingerprint
        )
        if (
            same_non_tls_parameters
            and result.tls_min_version == result.previous_tls_min_version.strip().lower()
            and result.tls_max_version == result.previous_tls_max_version.strip().lower()
            and site_tls_matches(result)
        ):
            return _Edit(result, changed=False)
        if result.caddy_enabled:
            connections.validate_managed_caddy_public_port(result.public_port)
            if result.public_host != result.previous_public_host:
                caddy_sites.require_site_config_absent(result.public_host)
        if result.local_port != result.previous_local_port:
            inbound = xray.find_inbound_by_tag(config, result.tag)
            if port_in_use(result.local_port, str(inbound.get("listen") or "")):
                raise ValidationError(f"LOCAL_PORT is already in use on this server by another process: {result.local_port}")
        site = None
        if result.caddy_enabled:
            if same_non_tls_parameters and (check_tls_min or check_tls_max):
                try:
                    site = build_tls_site(result.public_host, result.public_port,
                                          result.tls_min_version, result.tls_max_version)
                except FileNotFoundError:
                    pass
                if site is not None:
                    site.source.require_current()
            if site is None:
                site = _site_candidate(result, trojan=True, previous_domain=result.previous_public_host)
        return _Edit(result, caddy_site=site)

    return _change(
        "update-trojan-connection", edit, refresh_link=True, precheck_caddy=True,
        load_preview_db=lambda: repository.load_connection_snapshot(retry_action="обновление Trojan-подключения"),
    )


def _connections_routed_by_site(
    matching, config, selected: caddy_model.SiteProxyRoute, remaining: tuple[caddy_model.SiteProxyRoute, ...],
    *, old_public_host: str, new_public_host: str,
):
    inbounds = xray.tls_xhttp_inbounds(config) + [
        inbound for inbound in xray.trojan_connection_inbounds(config)
        if xray.inbound_tag(inbound) in matching
        and xray.connection_transport_settings_from_inbound(inbound)["transport"] == "ws"
    ]
    linked = {}
    unresolved = set()
    for inbound in inbounds:
        tag = xray.inbound_tag(inbound)
        if tag not in matching:
            continue
        try:
            local_port = xray.normalize_port(inbound.get("port"), "LOCAL_PORT")
        except ValueError:
            unresolved.add(tag)
            continue
        known_selected_upstream = local_port in selected.upstream_ports
        if not known_selected_upstream and not selected.incomplete:
            continue
        if inbound.get("listen") not in ("127.0.0.1", "0.0.0.0", None, ""):
            unresolved.add(tag)
            continue
        record = matching[tag]
        try:
            public_port = xray.normalize_port(record.get("publicPort") or record["port"], "PUBLIC_PORT")
        except ValueError:
            unresolved.add(tag)
            continue
        alternative_listeners = [
            (route.public_listener(public_port, old_public_host), local_port in route.upstream_ports)
            for route in remaining if local_port in route.upstream_ports or route.incomplete
        ]
        selected_listener = selected.public_listener(public_port, old_public_host)
        if (
            selected_listener is caddy_model.PublicListener.ABSENT
            and (caddy_model.PublicListener.CONFIRMED, True) in alternative_listeners
        ):
            continue
        has_possible_alternate = any(
            listener is not caddy_model.PublicListener.ABSENT for listener, _ in alternative_listeners
        )
        if (
            selected_listener is caddy_model.PublicListener.CONFIRMED
            and known_selected_upstream
            and not has_possible_alternate
            and selected.public_listener(public_port, new_public_host) is caddy_model.PublicListener.CONFIRMED
        ):
            linked[tag] = record
        else:
            unresolved.add(tag)
    if unresolved:
        raise ConflictError(
            "Не удалось определить, какие подключения обслуживает выбранный Caddy site.",
            detail=f"Проверьте маршруты для подключений: {', '.join(sorted(unresolved))}",
        )
    return linked


def rename_caddy_site(
    site: caddy_model.SiteConfig, new_domain: str,
) -> CaddySiteDomainChange | None:
    try:
        old_domain, public_port = caddy_model.parse_site_address(site.domain)
        domain = old_domain if new_domain == site.domain else caddy_model.validate_domain(new_domain)
    except ValueError as exc:
        raise ValidationError(str(exc)) from exc
    if domain == old_domain:
        return None
    if site.local_port is None:
        raise ValidationError("Не удалось определить upstream local port в site config.")
    new_address = f"{domain}:{public_port}" if public_port is not None else domain

    with manager_lock(purpose="rename Caddy site"), ExitStack() as resources:
        if not site.path.is_file() or caddy_sites.parse_site_config(site.path) != site:
            raise ConflictError("Caddy site изменился. Выберите его заново.")
        try:
            caddy_sites.require_site_config_absent(domain, replacing=site.path)
        except FileExistsError as exc:
            raise ConflictError(str(exc)) from exc
        original = caddy_sites.read_caddyfile(site.path)
        if original is None:
            raise ConflictError("Caddy site изменился. Выберите его заново.")
        try:
            content = caddy_model.replace_site_address(original.decode("utf-8"), site.domain, new_address)
        except ValueError as exc:
            raise ValidationError(str(exc)) from exc
        candidate = caddy_service.SiteCandidate(domain, content)
        source = caddy_sites.SiteRenameSource(site.path, original, caddy_sites.backup_path(site.path))
        selected, remaining = candidate.validated_rename_routes(source, old_domain, public_port=public_port)
        source.require_current()

        undo = None
        site_update = None

        def restore_connections():
            with database.report_errors(), database.write_session() as conn:
                undo.restore(conn)

        try:
            with database.report_errors(), database.write_session() as conn:
                matching = repository.connections_for_public_host(conn, old_domain)
                linked = {}
                if matching:
                    config = service.load_working_config()
                    linked = _connections_routed_by_site(
                        matching, config, selected, remaining, old_public_host=old_domain, new_public_host=domain,
                    )
                if linked:
                    previous = {"connections": linked, "clients": {}, "cascadeRoutes": {}}
                    updated = {tag: dict(record, publicHost=domain, sni=domain) for tag, record in linked.items()}
                    changed = {**previous, "connections": updated}
                    undo = repository.write_client_change(conn, changed, previous, undo_resources=resources)
            site_update = candidate.prepare_update(rename_source=source, runner=process.run_stream)
            site_update.apply(restart_on_reload_failure=not linked)
        except BaseException as error:
            actions = site_update.rollback_actions() if site_update is not None else []
            if undo is not None:
                actions.append(("Данные подключений SQLite", restore_connections))
            compensate(error, actions)

        site_update.prune_backups()
        link_error = _refresh_initial_link(config) if linked else None
        return CaddySiteDomainChange(new_address, len(linked), link_error)


def rename_connection(identifier, new_name):
    with manager_lock(purpose="rename-connection"):
        config = service.load_working_config()
        with database.report_errors(), database.write_session() as conn:
            previous = repository.list_connections(conn)
            db = {"connections": deepcopy(previous)}
            try:
                result = connections.rename_connection(config, db, identifier, new_name)
            except (OSError, ValueError, RuntimeError) as exc:
                raise ValidationError(str(exc)) from exc
            record = db["connections"][result.tag]
            if record != previous.get(result.tag):
                repository.save_connection(conn, result.tag, record)
            return result


def remove_connection(identifier, *, refresh_link=False):
    def edit(config, db):
        result = connections.remove_connection(config, db, identifier)
        deletions = repository.Deletions(
            clients=tuple(result.removed_client_names),
            credentials=tuple((name, result.tag) for name in result.detached_client_names),
            connections=(result.tag,),
        )
        return _Edit(result, deletions=deletions, env_tag=result.env_switch_tag)

    return _change("remove-connection", edit, refresh_link=refresh_link, retires_traffic=True)


def _values_for_connection(config, db, tag):
    inbound = xray.find_inbound_by_tag(config, tag)
    transport = xray.connection_settings_from_inbound(inbound)
    values = {
        "PORT": str(transport["port"]),
        "REALITY_SNI": transport["sni"],
        "REALITY_DEST": transport["dest"],
        "FINGERPRINT": connections.connection_fingerprint(config, db, tag),
        "REALITY_TRANSPORT": transport["transport"],
        "GRPC_SERVICE_NAME": "",
        "XHTTP_PATH": "",
        "XHTTP_MODE": "",
    }
    if transport["transport"] == "grpc":
        values["GRPC_SERVICE_NAME"] = transport["grpcServiceName"]
    elif transport["transport"] == "xhttp":
        values["XHTTP_PATH"] = transport["xhttpPath"]
        values["XHTTP_MODE"] = transport["xhttpMode"]
    return values


def _initial_link_env_fields(env):
    fields = {
        key: env[key] for key in (
            "PORT", "FINGERPRINT", "GRPC_SERVICE_NAME", "XHTTP_PATH", "XHTTP_MODE",
            "TROJAN_DOMAIN", "TROJAN_LOCAL_PORT", "TROJAN_PUBLIC_PORT", "TROJAN_WS_PATH",
        ) if key in env
    }
    for key in ("SNI", "DEST"):
        if f"REALITY_{key}" in env:
            fields[key] = env[f"REALITY_{key}"]
    if env.get("TROJAN_TLS_MIN_VERSION") and env.get("TROJAN_TLS_MAX_VERSION"):
        fields["TROJAN_TLS"] = f"{env['TROJAN_TLS_MIN_VERSION']}..{env['TROJAN_TLS_MAX_VERSION']}"
    return fields


def _write_initial_link(content):
    fs.replace_file(paths().initial_link, content.encode(), staging_mode=0o600,
                    prepare=lambda path: path.chmod(0o600))


def write_install_initial_link(install_env):
    """Запись стартового файла при чистой установке с известным именем клиента."""
    name = install_env.get("INSTALL_CLIENT_NAME", "")
    service.validate_name(name)
    with manager_lock(purpose="install-initial-link"):
        config = service.load_working_config()
        db = repository.load_db_sql()
        env = settings.server_env_values()
        mode = env.get("INITIAL_PROTOCOL")
        if mode not in links.INITIAL_PROTOCOLS:
            raise ValidationError("Неизвестный INITIAL_PROTOCOL стартовой установки.")
        fields = _initial_link_env_fields(env)
        for key in ("UUID", "PUBLIC_KEY", "SHORT_ID", "CREATED"):
            if not install_env.get(f"INSTALL_{key}"):
                raise ValidationError(f"Отсутствует параметр установщика INSTALL_{key}.")
            fields[key] = install_env[f"INSTALL_{key}"]
        try:
            selected = links.initial_link_credentials(config, db, mode, name=name)
            _write_initial_link(links.initial_link_content(config, db, mode, selected, fields))
        except (OSError, ValueError, RuntimeError, ManagerError) as exc:
            raise StateError(f"Не удалось записать стартовые ссылки в {paths().initial_link}.") from exc


def _refresh_initial_link(config, db=None, *, pending_env=None):
    """Обновляет существующий файл после применения подключения под manager.lock."""
    path = paths().initial_link
    try:
        previous = path.read_text()
    except FileNotFoundError:
        return None
    except (OSError, UnicodeError):
        return f"Не удалось прочитать файл стартовых ссылок {path}."
    try:
        fields, identities, legacy_multiline = links.read_initial_link_content(previous)
        file_mode = fields.get("INITIAL_PROTOCOL")
        # Старый рендерер выбирал первого активного клиента и не сохранял UUID.
        # Совпадение URI из такого файла с SQLite не подтверждает исходного клиента.
        if not file_mode and not fields.get("UUID"):
            return (f"Не удалось подтвердить исходного стартового клиента по файлу {path}. "
                    "Проверьте ссылки через xray-client link.")
        env = settings.server_env_values()
        if pending_env:
            env.update(pending_env)
        mode = file_mode or env.get("INITIAL_PROTOCOL")
        if not mode and identities["vless"] and not identities["trojan"]:
            mode = "vless"  # Исторический установщик до появления INITIAL_PROTOCOL.
        if mode not in links.INITIAL_PROTOCOLS:
            raise ValueError("Неизвестный INITIAL_PROTOCOL стартовой установки.")
        protocols = links.INITIAL_PROTOCOLS[mode]
        uri_fields = {f"{protocol.upper()}_CLIENT_URI": protocol for protocol in identities}
        if file_mode and not legacy_multiline:
            uri_fields["CLIENT_URI"] = protocols[0]
        for key, protocol in uri_fields.items():
            uri = fields.get(key)
            if uri and (protocol not in protocols or not uri.startswith(f"{protocol}://")):
                return (f"Поле {key} в файле {path} противоречит формату INITIAL_PROTOCOL={mode}. "
                        "Проверьте ссылки через xray-client link.")
        if mode != "trojan" and fields.get("UUID"):
            if identities["vless"] - {fields["UUID"]}:
                raise ValueError("UUID расходится со стартовой VLESS-ссылкой.")
            identities["vless"] = {fields["UUID"]}
        identities = {protocol: identities[protocol] for protocol in protocols}
        # В Trojan-only INSTALL_UUID принадлежит единственному credential и
        # сохраняется при ротации его пароля. В both UUID принадлежит VLESS.
        trojan_uuid = fields.get("UUID") if mode == "trojan" else None
        if any(len(values) > 1 or not values and not trojan_uuid for values in identities.values()):
            raise ValueError("В стартовом файле нет однозначного credential.")
        if db is None:
            db = repository.load_initial_link_state(config, identities, trojan_uuid=trojan_uuid)
        fingerprint = env.get("FINGERPRINT") or None
        selected = links.initial_link_credentials(
            config, db, mode, identities=identities, trojan_uuid=trojan_uuid, default_fingerprint=fingerprint,
        )
        content = links.initial_link_content(
            config, db, mode, selected, _initial_link_env_fields(env) | fields,
            default_fingerprint=fingerprint,
        )
    except (OSError, ValueError, RuntimeError, ManagerError):
        return f"Не удалось восстановить стартовые ссылки в {path}. Проверьте их через xray-client link."
    try:
        _write_initial_link(content)
    except OSError:
        return f"Не удалось записать стартовые ссылки в {path}."
    return None
