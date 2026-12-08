"""Repository facade for client and managed connection state."""

from __future__ import annotations

from contextlib import ExitStack, closing, contextmanager
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from xray_vps_manager.clients import credentials as client_credentials
from xray_vps_manager.clients.payments import normalize_payment_type
from xray_vps_manager.core.errors import ConflictError, StateError
from xray_vps_manager.core.locks import manager_lock
from xray_vps_manager.core.paths import paths
from xray_vps_manager.db import database, schema
from xray_vps_manager.db.repositories import clients as sqlite_clients
from xray_vps_manager.db.repositories import cascades as sqlite_cascades
from xray_vps_manager.db.repositories import connections as sqlite_connections
from xray_vps_manager.db.repositories import traffic as sqlite_traffic
from xray_vps_manager.db.repositories.client_undo import ClientUndo
from xray_vps_manager.db.storage import SQLiteReadUnavailable
from xray_vps_manager.xray.config import (
    TRANSPORT_SETTING_KEYS, apply_client_transport, client_name, clients, inbound_tag, managed_connection_inbounds,
)


def db_clients(db: dict[str, Any]) -> dict[str, Any]:
    return db.setdefault("clients", {})


def db_managed_connections(db: dict[str, Any]) -> dict[str, Any]:
    return db.setdefault("connections", {})


def db_connections(db: dict[str, Any]) -> dict[str, Any]:
    """Compatibility alias for the legacy Reality-named helper."""
    return db_managed_connections(db)


def db_cascade_routes(db: dict[str, Any]) -> dict[str, Any]:
    return db.setdefault("cascadeRoutes", {})


def _normalize_client(entry):
    entry["paymentType"] = normalize_payment_type(entry.get("paymentType", "free"))
    entry.setdefault("selectedCascadeTag", "")
    for credential in client_credentials.normalize_entry_credentials(entry).values():
        default = "trojan" if credential["client"].get("password") else "vless"
        credential["protocol"] = str(credential.get("protocol") or default).strip().lower()
    return entry


def normalize_client_defaults(db: dict[str, Any]) -> dict[str, Any]:
    for entry in db_clients(db).values():
        if isinstance(entry, dict):
            _normalize_client(entry)
    return db


def get_client(conn, name):
    entry = sqlite_clients.get_client(conn, name)
    return _normalize_client(entry) if entry is not None else None


@contextmanager
def _read_without_migrations(*, read_only: bool):
    db_path = paths().manager_db
    with database.report_errors(message="SQLite clients cannot be read"), \
            closing(database.connect(db_path, read_only=read_only)) as conn, database.transaction(conn):
        database.initialized_schema_version(conn, db_path)
        try:
            schema.pending_migrations(conn)
        except RuntimeError as exc:
            raise StateError(str(exc)) from exc
        yield conn


def client_exists_in_sqlite(name: str) -> bool:
    """Проверить наличие клиента перед изменением без запуска миграций SQLite."""
    # Режим rw позволяет SQLite откатить незавершённую транзакцию из rollback-журнала.
    with _read_without_migrations(read_only=False) as conn:
        return sqlite_clients.client_exists(conn, name)


def list_clients(conn, *, normalize=True):
    entries = sqlite_clients.list_clients(conn)
    if normalize:
        for entry in entries.values():
            _normalize_client(entry)
    return entries


def save_client(conn, name, entry):
    """Сохраняет запись и переданные credentials. Отсутствие ключа не означает удаление."""
    _save_client_entry(conn, name, _normalize_client(entry))


def _save_client_entry(conn, name, entry):
    previous = sqlite_clients.get_client(conn, name)
    if previous and previous["credentials"]:
        primary = previous["connection"]
        if primary and primary not in previous["credentials"] and primary not in entry.get("credentials", {}):
            # После repair прежний credential может храниться только в полях
            # клиента. Нормализованный снимок выбирает другое подключение.
            entry = dict(entry, connection=primary, client=previous["client"])
            entry.pop("protocol", None)
            if "protocol" in previous:
                entry["protocol"] = previous["protocol"]
    sqlite_clients.upsert_client(conn, name, entry)


delete_client = sqlite_clients.delete_client
update_payment_type = sqlite_clients.update_payment_type
update_disabled_reason = sqlite_clients.update_disabled_reason
save_traffic_limit_fields = sqlite_clients.save_traffic_limit_fields
get_connection = sqlite_connections.get_connection
save_connection = sqlite_connections.upsert_connection
list_connections = sqlite_connections.list_connections
connections_for_public_host = sqlite_connections.connections_for_public_host
delete_connection = sqlite_connections.delete_connection
get_route = sqlite_cascades.get_route
save_route = sqlite_cascades.upsert_route
list_routes = sqlite_cascades.list_routes
delete_route = sqlite_cascades.delete_route
get_traffic_entry = sqlite_traffic.get_traffic_entry
list_client_route_entries = sqlite_clients.list_client_route_entries


def write_connection_transport(conn, tag, record, previous):
    """Сохранить подключение, transport его credentials и flow в связанных записях."""
    if get_connection(conn, tag) != previous:
        raise ConflictError("Connection settings changed. Reload them and retry.")
    transport = record["transport"]
    previous_settings = previous or {}
    transport_changes = {
        key: record.get(key)
        for key in TRANSPORT_SETTING_KEYS
        if record.get(key) != previous_settings.get(key)
    }
    stored_credentials = sqlite_clients.credential_configs_for_connection(conn, tag)
    client_updates = {}
    for name, (uuid, client) in sqlite_clients.client_configs_for_connection(conn, tag).items():
        if isinstance(client, dict) and client:
            updated = apply_client_transport(dict(client), transport)
            if updated != client:
                if not updated and name not in stored_credentials and uuid:
                    # Пустой JSON не распознаётся как старый credential при enable.
                    updated["id"] = uuid
                client_updates[name] = updated
    credential_updates = {}
    for name, (old_transport, client) in stored_credentials.items():
        if isinstance(client, dict):
            updated = apply_client_transport(dict(client), transport)
            if (transport, updated) != (old_transport, client):
                credential_updates[name] = updated
    undo = ClientUndo.capture_transport(
        conn, tag, connection_changed=previous is None or bool(transport_changes),
        clients=client_updates, credentials=credential_updates,
    )
    if previous is None:
        save_connection(conn, tag, record)
    elif transport_changes:
        sqlite_connections.update_connection_extra(conn, tag, transport_changes)
    for name, client in client_updates.items():
        sqlite_clients.update_client_config(conn, name, client)
    for name, client in credential_updates.items():
        sqlite_clients.update_credential_transport(conn, name, tag, transport, client)
    undo.record_written(conn)
    return undo


def get_credential(conn, name, tag):
    stored = sqlite_clients.get_client_credential(conn, name, tag)
    if stored is not None:
        return stored
    return list_credentials(conn, name).get(tag)


def list_credentials(conn, name):
    entry = get_client(conn, name)
    return entry["credentials"] if entry is not None else {}


def save_credential(conn, name, tag, credential):
    tag = client_credentials.credential_key(tag)
    if not tag:
        raise ValueError("Connection tag is required.")
    with database.transaction(conn):
        entry = get_client(conn, name)
        if entry is None:
            raise ValueError(f"Client not found: {name}")
        entry["credentials"][tag] = dict(credential, connection=tag)
        _normalize_client(entry)
        # В старой базе основной ключ может существовать только в полях клиента.
        stored = sqlite_clients.list_client_credentials(conn, name)
        entry["credentials"] = {
            key: item for key, item in entry["credentials"].items() if key == tag or key not in stored
        }
        _save_client_entry(conn, name, entry)


def save_restored_credentials(conn, name, credentials):
    """Добавить недостающие credentials, сохранив основное подключение и лимиты клиента."""
    entry = sqlite_clients.get_client(conn, name)
    if entry is None:
        raise ConflictError(f"Client no longer exists in SQLite: {name}.")
    stored = set(entry["credentials"])
    if stored.intersection(credentials):
        raise ConflictError(f"Client credentials already exist in SQLite: {name}.")
    entry["credentials"].update(credentials)
    primary = entry.get("connection")
    if primary and primary not in entry["credentials"]:
        # Для основного подключения остались только старые поля в clients.
        # Они должны пережить добавление credentials из других подключений.
        entry["enabled"] = True
    else:
        _normalize_client(entry)
    entry["credentials"] = credentials
    sqlite_clients.upsert_client(conn, name, entry, write_limits=False)


def delete_credential(conn, name, tag):
    with database.transaction(conn):
        entry = get_client(conn, name)
        if entry is None or tag not in entry["credentials"]:
            return False
        del entry["credentials"][tag]
        if not entry["credentials"]:
            raise ConflictError("Use delete_client to remove the last credential.")
        client_credentials.sync_legacy_fields(entry)
        del entry["credentials"]
        _save_client_entry(conn, name, entry)
        return sqlite_clients.delete_client_credential(conn, name, tag)


class _Snapshot(dict):
    """Исходные значения нужны, чтобы отличить изменение от устаревшей копии строки."""

    def __init__(self, records, *, original=None):
        super().__init__(records)
        self.original = deepcopy(records) if original is None else original

    def copy(self):
        return _Snapshot(self, original=self.original)


@dataclass(frozen=True)
class Deletions:
    clients: tuple[str, ...] = ()
    credentials: tuple[tuple[str, str], ...] = ()
    connections: tuple[str, ...] = ()
    routes: tuple[str, ...] = ()

    def apply(self, conn):
        for name, tag in self.credentials:
            delete_credential(conn, name, tag)
        for name in self.clients:
            delete_client(conn, name)
        for tag in self.connections:
            delete_connection(conn, tag)
        for tag in self.routes:
            delete_route(conn, tag)


def load_db(*, db_path: str | Path | None = None) -> dict[str, Any]:
    target = database.database_path(db_path)
    if not database.database_file_exists(target):
        raise database.unavailable_database(target)
    with manager_lock(purpose="load clients", path=target.with_name(paths().manager_lock.name)):
        return load_db_sql(db_path=target)


def save_db(
    db: dict[str, Any],
    *,
    db_path: str | Path | None = None,
    deletions: Deletions | None = None,
) -> None:
    """Для загруженного снимка пишет изменения с проверкой исходных значений.

    Обычный словарь задаёт явные upsert переданных записей. Удаления в обоих
    случаях задаёт сценарий под той же manager.lock, где он загрузил данные.
    """
    write_db_to_sqlite_for_write(db, db_path=db_path, strict=True, deletions=deletions)


def load_db_sql(
    *,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    target = database.database_path(db_path)
    try:
        with database.session(target, read_snapshot=True) as conn, database.transaction(conn):
            return _Snapshot(load_db_from_sqlite(conn))
    except SQLiteReadUnavailable:
        raise
    except Exception as exc:
        raise SQLiteReadUnavailable(f"SQLite clients cannot be read: {exc}") from exc


def load_connection_snapshot(*, retry_action: str = "действие") -> dict[str, Any]:
    """Прочитать метаданные подключений без изменения SQLite."""
    try:
        with _read_without_migrations(read_only=True) as conn:
            return {"connections": list_connections(conn)}
    except StateError as exc:
        if not database.is_readonly_rollback(exc.__cause__):
            raise
        raise StateError(
            "SQLite не может прочитать manager.db до отката незавершённой транзакции.",
            hint=f"Выполни xray-vps-manager sqlite migrate, затем повтори {retry_action}.",
        ) from exc


def load_db_from_sqlite(connection) -> dict[str, Any]:
    return {
        "connections": list_connections(connection),
        "cascadeRoutes": list_routes(connection),
        "clients": list_clients(connection),
    }


def load_initial_link_state(config, identities: dict[str, set[str]], *, trojan_uuid=None) -> dict[str, Any]:
    """Читает только возможных владельцев сохранённых ссылок и их подключения."""
    active_names = set()
    tags = set()
    for inbound in managed_connection_inbounds(config):
        protocol = inbound["protocol"]
        identity_field = "id" if protocol == "vless" else "password"
        for item in clients(inbound):
            if item.get(identity_field) in identities.get(protocol, ()):
                active_names.add(client_name(item))
                tags.add(inbound_tag(inbound))

    with database.report_errors(message="SQLite clients cannot be read"), \
            database.session(read_snapshot=True) as conn, database.transaction(conn):
        names = active_names
        for protocol, values in identities.items():
            names.update(sqlite_clients.client_names_by_link_identity(conn, protocol, values))
        if trojan_uuid:
            names.update(sqlite_clients.client_names_by_link_identity(conn, "trojan", {trojan_uuid}, by_uuid=True))
        entries = {}
        for name in sorted(names):
            entry = get_client(conn, name)
            if entry is not None:
                entries[name] = entry
                tags.update(client_credentials.db_credentials(entry))
        connections = {}
        for tag in sorted(tags):
            record = get_connection(conn, tag)
            if record is not None:
                connections[tag] = record
        return {"clients": entries, "connections": connections}


def _write_records(conn, db, deletions):
    original = db.original if isinstance(db, _Snapshot) else None
    if deletions and original is not None and load_db_from_sqlite(conn) != original:
        raise ConflictError("Client database changed before deletion. Reload it and retry.")
    for section, get_record, save_record in (
        ("connections", get_connection, save_connection),
        ("cascadeRoutes", get_route, save_route),
        ("clients", get_client, save_client),
    ):
        records = db.get(section)
        if not isinstance(records, dict):
            continue
        for key, record in records.items():
            if not isinstance(record, dict):
                continue
            if original is not None:
                before = original[section].get(key)
                if record == before:
                    continue
                if get_record(conn, key) != before:
                    raise ConflictError("Client database record changed. Reload it and retry.")
            save_record(conn, str(key), record)
    if deletions:
        deletions.apply(conn)


def write_client_change(conn, db, previous, *, undo_resources: ExitStack, deletions=None, prepare_undo=True):
    """Записать изменённые строки и подготовить их компенсацию в той же сессии."""
    changes = _Snapshot(db, original=previous)
    if not prepare_undo:
        _write_records(conn, changes, deletions)
        return None

    def changed_keys(section):
        return {key for key, record in db[section].items() if record != previous[section].get(key)}

    changed_clients = changed_keys("clients")
    removed_clients = deletions.clients if deletions else ()
    removed_credentials = deletions.credentials if deletions else ()
    changed_clients.update(removed_clients)
    changed_clients.update(name for name, _ in removed_credentials)
    changed_connections = changed_keys("connections")
    changed_routes = changed_keys("cascadeRoutes")
    if deletions:
        changed_connections.update(deletions.connections)
        changed_routes.update(deletions.routes)
    undo = ClientUndo.capture(
        conn,
        resources=undo_resources,
        clients=changed_clients,
        connections=changed_connections,
        routes=changed_routes,
        removed_clients=removed_clients,
        removed_credentials=removed_credentials,
        removed_connections=deletions.connections if deletions else (),
    )
    _write_records(conn, changes, deletions)
    undo.record_written(conn)
    return undo


def write_db_to_sqlite_for_write(
    db: dict[str, Any],
    *,
    db_path: str | Path | None = None,
    strict: bool = False,
    deletions: Deletions | None = None,
) -> bool:
    target = database.database_path(db_path)
    if not database.database_file_exists(target):
        if strict:
            raise database.unavailable_database(target)
        return False
    try:
        with manager_lock(purpose="save clients", path=target.with_name(paths().manager_lock.name)):
            with database.write_session(target) as conn:
                _write_records(conn, db, deletions)
                if isinstance(db, _Snapshot):
                    committed = load_db_from_sqlite(conn)
            if isinstance(db, _Snapshot):
                db.update(committed)
                db.original = deepcopy(committed)
        return True
    except Exception:
        if strict:
            raise
        return False


def restore_after_update(committed, previous):
    """Отменяет именно завершённое обновление при ошибке последующего шага Caddy."""
    undo = _Snapshot(dict(previous), original=committed)
    deletions = Deletions(
        connections=tuple(committed["connections"].keys() - previous["connections"].keys()),
        routes=tuple(committed["cascadeRoutes"].keys() - previous["cascadeRoutes"].keys()),
    )
    save_db(undo, deletions=deletions)
