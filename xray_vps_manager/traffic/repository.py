"""Traffic storage helpers backed by SQLite."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from xray_vps_manager.core.locks import current_manager_operation
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import client_traffic_handoff
from xray_vps_manager.db.repositories import clients as sqlite_clients
from xray_vps_manager.db.repositories import traffic as sqlite_traffic
from xray_vps_manager.db.traffic_snapshot import (
    credential_traffic_entries, credential_traffic_entry, traffic_clients, traffic_credentials, traffic_entry,
)
from xray_vps_manager.db.storage import SQLiteReadUnavailable
from xray_vps_manager.traffic.history import HistoryChanges


def default_db() -> dict[str, Any]:
    return {"clients": {}, "credentials": {}}


def load_traffic_db(*, db_path: str | Path | None = None) -> dict[str, Any]:
    return load_traffic_db_for_read(db_path=db_path)


def load_traffic_db_for_read(
    *,
    db_path: str | Path | None = None,
    include_client_handoff: bool = False,
    include_pending_access: bool = False,
) -> dict[str, Any]:
    try:
        with database.session(database.database_path(db_path), read_snapshot=True) as connection:
            db = load_traffic_db_from_sqlite(connection)
            if include_pending_access:
                db["pendingAccess"] = sqlite_traffic.get_pending_access(connection)
            if include_client_handoff:
                handoff = client_traffic_handoff.load(connection)
                owner = current_manager_operation() if handoff else ""
                if owner and handoff.get("owner") == owner:
                    db[client_traffic_handoff.DB_FIELD] = handoff
                elif client_traffic_handoff.awaiting_legacy_access(handoff):
                    db[client_traffic_handoff.DB_FIELD] = handoff
                    db["orphanHandoff"] = True
            return db
    except SQLiteReadUnavailable:
        raise
    except Exception as exc:
        raise SQLiteReadUnavailable(f"SQLite traffic cannot be read: {exc}") from exc


def load_traffic_db_from_sqlite(connection) -> dict[str, Any]:
    db = {
        "clients": sqlite_traffic.list_traffic_entries(connection),
        "credentials": sqlite_traffic.list_credential_traffic_entries(connection),
    }
    access_log_state = sqlite_traffic.get_access_log_state(connection)
    if access_log_state:
        db["accessLog"] = access_log_state
    return db


def save_traffic_db(
    db: dict[str, Any],
    *,
    db_path: str | Path | None = None,
    history_changes: HistoryChanges | None = None,
) -> None:
    write_traffic_db_to_sqlite_for_write(db, db_path=db_path, strict=True, history_changes=history_changes)


def _totals_values(entry: dict[str, Any]) -> tuple:
    last = entry.get("last", {})
    return (
        entry.get("email"), entry.get("incoming"), entry.get("outgoing"),
        last.get("uplink"), last.get("downlink"),
        entry.get("lastOnline"), entry.get("lastOnlineSource"), entry.get("lastAccepted"), entry.get("updated"),
    )


@dataclass(frozen=True)
class TrafficTotals:
    clients: dict[str, dict[str, Any]]
    credentials: dict[tuple[str, str], dict[str, Any]]

    @classmethod
    def from_snapshot(cls, db: dict[str, Any]) -> TrafficTotals:
        return cls(
            {name: entry for name, entry in traffic_clients(db).items() if isinstance(entry, dict)},
            {
                (str(name), str(tag)): entry
                for name, credentials in traffic_credentials(db).items() if isinstance(credentials, dict)
                for tag, entry in credentials.items() if isinstance(entry, dict)
            },
        )

    def values(self) -> dict[tuple[str, ...], tuple]:
        """Запомнить значения итогов до изменения записей, без бакетов истории."""
        return {
            **{(name,): _totals_values(entry) for name, entry in self.clients.items()},
            **{key: _totals_values(entry) for key, entry in self.credentials.items()},
        }

    def changed_since(self, previous: dict[tuple[str, ...], tuple]) -> TrafficTotals:
        return TrafficTotals(
            {name: entry for name, entry in self.clients.items() if _totals_values(entry) != previous.get((name,))},
            {key: entry for key, entry in self.credentials.items() if _totals_values(entry) != previous.get(key)},
        )


def save_totals(
    totals: TrafficTotals,
    history_changes: HistoryChanges,
    *,
    db_path: Path,
    access_log: dict[str, Any] | None,
    handoff: dict[str, Any] | None,
    pending_access: dict | None = None,
) -> None:
    """Записать изменившиеся итоги, дельты истории и позицию журнала за один прогон."""
    _write_traffic(totals, db_path, history_changes, access_log, handoff, pending_access)


def ensure_entry(entries: dict, name: str, email: str) -> dict:
    entry = entries.setdefault(
        name,
        {
            "email": email,
            "incoming": 0,
            "outgoing": 0,
            "last": {},
            "history": {},
        },
    )
    entry["email"] = email
    entry.setdefault("history", {})
    return entry


def ensure_credential_entry(entries: dict, name: str, connection_tag: str, email: str) -> dict:
    client_credentials = entries.setdefault(name, {})
    if not isinstance(client_credentials, dict):
        client_credentials = {}
        entries[name] = client_credentials
    entry = client_credentials.setdefault(
        connection_tag,
        {
            "email": email,
            "incoming": 0,
            "outgoing": 0,
            "last": {},
            "history": {},
        },
    )
    entry["email"] = email
    entry.setdefault("history", {})
    return entry


def remove_traffic_clients(
    names: list[str] | tuple[str, ...] | set[str],
    *,
    db_path: str | Path | None = None,
) -> bool:
    return remove_traffic_clients_from_sqlite_for_write(names, db_path=db_path, strict=True)


def write_traffic_db_to_sqlite_for_write(
    db: dict[str, Any],
    *,
    db_path: str | Path | None = None,
    strict: bool = False,
    history_changes: HistoryChanges | None = None,
) -> bool:
    """Сохраняет итоги и историю трафика одной транзакцией.

    Без `history_changes` непустая история записи заменяет её прежние бакеты точечными операциями.
    С `history_changes` (прогон `xray-traffic-sync`, VIREI-247) записи, которые уже есть в базе,
    получают только дельты изменённых бакетов и общую обрезку старше `cutoff`; целиком пишется
    история только новых записей (например, первой credential, скопировавшей историю клиента).
    """
    try:
        totals = TrafficTotals.from_snapshot(db)
        if history_changes is not None:
            history_changes = history_changes.for_owners(totals.clients, totals.credentials)
        _write_traffic(
            totals, database.database_path(db_path), history_changes,
            db.get("accessLog"), db.get(client_traffic_handoff.DB_FIELD),
        )
        return True
    except Exception:
        if strict:
            raise
        return False


def _write_traffic(
    totals: TrafficTotals,
    db_path: Path,
    history_changes: HistoryChanges | None,
    access_log: dict[str, Any] | None,
    handoff: dict[str, Any] | None,
    pending_access: dict | None = None,
) -> None:
    client_candidates = set(totals.clients)
    credential_candidates = set(totals.credentials)
    if history_changes is not None:
        client_candidates.update(key[0] for key in history_changes.clients)
        credential_candidates.update(key[:2] for key in history_changes.credentials)

    with database.write_session(db_path) as connection:
        mirrorable_clients = {
            name for name in client_candidates if sqlite_clients.client_exists(connection, name)
        }
        known_by_name = {
            name: sqlite_clients.list_client_credentials(connection, name)
            for name in {name for name, _ in credential_candidates}
        }
        mirrorable_credentials = {
            (name, tag) for name, tag in credential_candidates if tag in known_by_name[name]
        }
        stored_clients: set[str] = set()
        stored_credentials: set[tuple[str, str]] = set()
        if history_changes is not None:
            # Обрезка до дельт — тот же порядок, что в памяти: prune_history до восстановления пропусков.
            sqlite_traffic.delete_history_before(connection, history_changes.cutoff.isoformat())
            if client_candidates:
                stored_clients = sqlite_traffic.traffic_client_names(connection)
            if credential_candidates:
                stored_credentials = sqlite_traffic.credential_traffic_keys(connection)
        for name in sorted(totals.clients.keys() & mirrorable_clients):
            entry = totals.clients[name]
            if name in stored_clients:
                sqlite_traffic.upsert_traffic_totals(connection, name, entry)
            else:
                sqlite_traffic.upsert_traffic_entry(connection, name, entry)
        for key in sorted(totals.credentials.keys() & mirrorable_credentials):
            entry = totals.credentials[key]
            if key in stored_credentials:
                sqlite_traffic.upsert_credential_traffic_totals(connection, *key, entry)
            else:
                sqlite_traffic.upsert_credential_traffic_entry(connection, *key, entry)
        if history_changes is not None:
            for (name, day_key, hour), (incoming, outgoing) in sorted(history_changes.clients.items()):
                if name in mirrorable_clients and name in stored_clients:
                    sqlite_traffic.add_history_delta(connection, name, day_key, hour, incoming, outgoing)
            for (name, connection_tag, day_key, hour), (incoming, outgoing) in sorted(
                history_changes.credentials.items()
            ):
                key = (name, connection_tag)
                if key in mirrorable_credentials and key in stored_credentials:
                    sqlite_traffic.add_credential_history_delta(
                        connection,
                        name,
                        connection_tag,
                        day_key,
                        hour,
                        incoming,
                        outgoing,
                    )
        sqlite_traffic.upsert_access_log_state(connection, access_log)
        if handoff is not None:
            client_traffic_handoff.save(connection, handoff)
        if pending_access is not None:
            sqlite_traffic.save_pending_access(connection, pending_access)


def remove_traffic_clients_from_sqlite_for_write(
    names: list[str] | tuple[str, ...] | set[str],
    *,
    db_path: str | Path | None = None,
    strict: bool = False,
) -> bool:
    try:
        with database.write_session(database.database_path(db_path)) as connection:
            return sqlite_traffic.remove_traffic_clients(connection, names)
    except Exception:
        if strict:
            raise
        return False
