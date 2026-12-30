"""Suspicious activity exception helpers."""

from __future__ import annotations

import fnmatch
import ipaddress
import re
from pathlib import Path

from xray_vps_manager.activity.destinations import (
    classify_value, host_for_match as host_for_exception_match, ip_key, normalize_value,
)
from xray_vps_manager.core.clock import utc_stamp
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity as sqlite_activity
from xray_vps_manager.db.storage import SQLiteReadUnavailable


def normalize_exception_value(value: str, fatal: bool = True) -> str:
    return normalize_value(value, blocklist=False)


def classify_exception_value(value: str, fatal: bool = True) -> tuple[str, str]:
    return classify_value(value, blocklist=False, fatal=fatal)


def load_activity_exceptions(*, db_path: str | Path | None = None) -> dict:
    return load_activity_exceptions_for_read(db_path=db_path)


def save_activity_exceptions(
    db: dict,
    *,
    db_path: str | Path | None = None,
) -> None:
    write_activity_exceptions_to_sqlite_for_write(db, db_path=db_path, strict=True)


def _upsert_exception(connection, item: dict) -> None:
    with database.unique_conflict(f"Activity exception conflicts with an existing entry: {item['value']}"):
        sqlite_activity.upsert_exception(connection, item)


def _address_key(value: str, kind: str) -> str | None:
    """Старые ключи могут содержать адрес узла в CIDR или полную запись IPv6."""
    if kind == "ip":
        return ip_key(value)
    if kind == "cidr":
        try:
            return str(ipaddress.ip_network(value, strict=False))
        except ValueError:
            return None
    return None


def _equivalent_keys(connection, value: str, kind: str):
    if kind == "cidr" or (kind == "ip" and ":" in value):
        for key in sqlite_activity.exception_values_for_kind(connection, kind):
            if _address_key(key, kind) == value:
                yield key


def add_exception(value: str, source: str = "manual") -> dict:
    normalized, kind = classify_exception_value(value)
    with database.write_session(database.database_path()) as connection:
        added = not sqlite_activity.exception_exists(connection, normalized)
        if added:
            if key := next(_equivalent_keys(connection, normalized, kind), None):
                return {"added": False, "value": key, "kind": kind}
            _upsert_exception(connection, {
                "value": normalized, "kind": kind, "source": normalize_source(source), "createdAt": utc_stamp(),
            })
    return {"added": added, "value": normalized, "kind": kind}


def _key_for_delete(connection, value: str) -> str:
    # Меню передаёт точный ключ из списка, в том числе для старой маски или сети.
    raw = str(value or "").strip().lower()
    if sqlite_activity.exception_exists(connection, raw):
        return raw
    canonical, kind = classify_exception_value(value)
    if canonical != raw and sqlite_activity.exception_exists(connection, canonical):
        return canonical
    matches = _equivalent_keys(connection, canonical, kind)
    key = next(matches, None)
    if key is None:
        raise KeyError(canonical)
    if next(matches, None) is not None:
        raise ValueError("Multiple activity exceptions match. Specify the exact value from the list.")
    return key


def delete_exception(value: str) -> str:
    with database.write_session(database.database_path()) as connection:
        normalized = _key_for_delete(connection, value)
        if not sqlite_activity.delete_exception(connection, normalized):
            raise KeyError(normalized)
    return normalized


def delete_all_exceptions() -> int:
    with database.write_session(database.database_path()) as connection:
        return sqlite_activity.clear_exceptions(connection)


def exception_items(*, db_path: str | Path | None = None) -> list[dict]:
    return load_activity_exceptions(db_path=db_path).get("items", [])


def load_activity_exceptions_for_read(
    *,
    db_path: str | Path | None = None,
) -> dict:
    try:
        with database.session(database.database_path(db_path), read_snapshot=True) as connection:
            return {"version": 1, "items": sqlite_activity.list_exceptions(connection)}
    except SQLiteReadUnavailable:
        raise
    except Exception as exc:
        raise SQLiteReadUnavailable(f"SQLite activity exceptions cannot be read: {exc}") from exc


def exception_items_for_read(
    *,
    db_path: str | Path | None = None,
) -> list[dict]:
    return load_activity_exceptions_for_read(db_path=db_path).get("items", [])


def write_activity_exceptions_to_sqlite_for_write(
    db: dict,
    *,
    db_path: str | Path | None = None,
    strict: bool = False,
) -> bool:
    try:
        with database.write_session(database.database_path(db_path)) as connection:
            current = {item["value"]: item for item in sqlite_activity.list_exceptions(connection)}
            incoming = _snapshot_items(db, current)
            for value in current.keys() - incoming.keys():
                sqlite_activity.delete_exception(connection, value)
            for value, item in incoming.items():
                if item != current.get(value):
                    _upsert_exception(connection, item)
        return True
    except Exception:
        if strict:
            raise
        return False


def load_activity_exceptions_from_dict(db: dict) -> dict:
    return {"version": 1, "items": list(_snapshot_items(db, {}).values())}


def _snapshot_items(db: dict, current: dict) -> dict:
    if not isinstance(db, dict):
        db = {}
    items = {}
    stored = {}
    for key, item in current.items():
        canonical = _address_key(key, item["kind"])
        if canonical and (canonical not in stored or key == canonical):
            stored[canonical] = key
    for item in db.get("items", []):
        if isinstance(item, str):
            item = {"value": item, "source": "imported"}
        if not isinstance(item, dict):
            continue
        raw = str(item.get("value") or "").strip().lower()
        try:
            value, kind = classify_exception_value(item.get("value", ""), fatal=False)
        except ValueError:
            if raw in current:
                items[raw] = current[raw]
            continue
        if kind in ("cidr", "ip") and value in stored:
            # Не сворачиваем старые дубли при повторном сохранении снимка.
            key = raw if raw in current else stored[value]
            if key != value:
                items[key] = current[key]
                continue
        items.setdefault(value, {
            "value": value,
            "kind": kind,
            "createdAt": item.get("createdAt") or utc_stamp(),
            "source": item.get("source") or "manual",
        })
    return items


def exception_matches_host(item: dict, host: str) -> bool:
    value = item.get("value", "")
    kind = item.get("kind", "")
    host_value = host_for_exception_match(host)
    if not value or not host_value:
        return False
    if kind == "cidr":
        try:
            return ipaddress.ip_address(host_value) in ipaddress.ip_network(value, strict=False)
        except ValueError:
            return False
    if kind == "ip":
        return ip_key(host_value) == ip_key(value)
    if kind == "mask":
        return fnmatch.fnmatchcase(host_value, value)
    return host_value == value


def event_exception(event: dict, exceptions: list[dict] | None = None) -> dict | None:
    exceptions = exceptions if exceptions is not None else exception_items()
    host = event.get("host") or ""
    for item in exceptions:
        if exception_matches_host(item, host):
            return item
    return None


def normalize_source(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.@:-]+", "_", str(value or "manual")).strip("_") or "manual"
