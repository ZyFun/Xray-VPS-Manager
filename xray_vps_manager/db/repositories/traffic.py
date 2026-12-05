"""SQLite repository for traffic totals and hourly history."""

from __future__ import annotations

import sqlite3
from typing import Any

from xray_vps_manager.core import clock
from xray_vps_manager.db import database, traffic_snapshot
from xray_vps_manager.db.repositories import settings
from xray_vps_manager.db.repositories.base import decode_json, encode_json

TRAFFIC_ACCESS_LOG_OFFSET = "traffic-access-log"
_PENDING_ACCESS_KEY = "traffic.pendingAccessLog"


def get_pending_access(connection: sqlite3.Connection) -> dict:
    return decode_json(settings.get_metadata(connection, _PENDING_ACCESS_KEY))


def save_pending_access(connection: sqlite3.Connection, pending: dict) -> None:
    if pending:
        settings.set_metadata(connection, _PENDING_ACCESS_KEY, encode_json(pending))
    else:
        settings.delete_metadata(connection, _PENDING_ACCESS_KEY)


def online_observations(pending: dict | None):
    if not pending:
        return ()
    return pending.get("observations", (pending,))


def access_owner(name: str, client: dict) -> dict:
    owner = {"identity": [name, client.get("created", "")]}
    if client_id := client.get("id"):
        owner["clientId"] = client_id
    return owner


def matches_access_owner(stored: dict, current: dict | None) -> bool:
    if not current or stored["identity"][0] != current["identity"][0]:
        return False
    if client_id := stored.get("clientId"):
        return client_id == current.get("clientId")
    # Совместимость с ожидающими отметками, записанными без UUID.
    created = stored["identity"][1]
    return bool(created) and created == current["identity"][1]


def upsert_traffic_entry(connection: sqlite3.Connection, name: str, entry: dict[str, Any]) -> None:
    with database.transaction(connection):
        upsert_traffic_totals(connection, name, entry)
        _sync_history(connection, name, entry)


def upsert_traffic_totals(connection: sqlite3.Connection, name: str, entry: dict[str, Any]) -> None:
    """Итоги, `last`-счётчики и время онлайна клиента без перезаписи его истории."""
    last = entry.get("last") if isinstance(entry.get("last"), dict) else {}
    with database.transaction(connection):
        connection.execute(
            """
            INSERT INTO traffic_totals(
                client_name, email, incoming_bytes, outgoing_bytes, last_runtime_uplink,
                last_runtime_downlink, last_online_at, last_online_source, last_accepted_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(client_name) DO UPDATE SET
                email = excluded.email,
                incoming_bytes = excluded.incoming_bytes,
                outgoing_bytes = excluded.outgoing_bytes,
                last_runtime_uplink = excluded.last_runtime_uplink,
                last_runtime_downlink = excluded.last_runtime_downlink,
                last_online_at = excluded.last_online_at,
                last_online_source = excluded.last_online_source,
                last_accepted_at = excluded.last_accepted_at,
                updated_at = excluded.updated_at
            """,
            (
                name,
                entry.get("email") or name,
                int(entry.get("incoming") or 0),
                int(entry.get("outgoing") or 0),
                last.get("uplink"),
                last.get("downlink"),
                entry.get("lastOnline") or None,
                entry.get("lastOnlineSource") or None,
                entry.get("lastAccepted") or None,
                entry.get("updated") or None,
            ),
        )


def legacy_baseline(delta, history):
    """Восстановить историю общего счётчика до записанных с тех пор дельт."""
    entry = dict(delta["legacy_baseline"])
    for day, recorded in delta.get("aggregate_history_changes", {}).items():
        hours = history.get(day, {})
        for hour, (incoming, outgoing) in recorded.items():
            if hour in hours:
                bucket = hours[hour]
                bucket["incoming"] -= incoming
                bucket["outgoing"] -= outgoing
                if not bucket["incoming"] and not bucket["outgoing"]:
                    del hours[hour]
    entry["history"] = history
    return entry


def preserve_legacy_candidates(connection, name, candidates):
    """Запомнить прежние ключи общего счётчика до появления первой отдельной базы."""
    if not candidates or has_credential_traffic_totals(connection, name):
        return False
    baseline = get_traffic_totals(connection, name)
    if not baseline:
        return False
    pending = get_pending_access(connection)
    seeds = pending.setdefault("legacyBeforeAdd", {})
    if name in seeds:
        return False
    seeds[name] = {"candidates": candidates, "legacy_baseline": baseline}
    save_pending_access(connection, pending)
    return True


def discard_unused_candidates(connection, name):
    pending = get_pending_access(connection)
    seeds = pending.get("legacyBeforeAdd", {})
    if name in seeds and not seeds[name].get("aggregate_history_changes"):
        del seeds[name]
        if not seeds:
            del pending["legacyBeforeAdd"]
        save_pending_access(connection, pending)


def prepare_legacy_retirement(connection, pending, name, retired_tags, client, *, check_samples=True):
    """Сохранить однозначную старую базу, если операция затрагивает её возможного владельца."""
    seeds = pending.get("legacyBeforeAdd", {})
    seed = seeds.get(name)
    if seed and retired_tags is not None and seed["candidates"].keys().isdisjoint(retired_tags):
        return True
    if check_samples and name in pending.get("legacy", {}):
        return False
    if seed is None:
        return True
    if len(seed["candidates"]) != 1:
        return False
    (tag, email), = seed["candidates"].items()
    entry = legacy_baseline(seed, history_for_client(connection, name))
    upsert_credential_traffic_entry(connection, name, tag, dict(entry, email=email))
    # Восстановленный час принадлежит старому ключу и общей истории. После
    # снятия резерва текущий замер уже может изменить время общего итога.
    now = clock.now().astimezone(clock.manager_timezone().tz)
    cutoff = clock.subtract_months(now.date(), traffic_snapshot.HISTORY_RETENTION_MONTHS)
    gap = traffic_snapshot.retained_history_gap(name, entry, client, cutoff)
    if gap:
        bucket = traffic_snapshot.repair_bucket_time(entry, now)
        day, hour = bucket.date().isoformat(), bucket.hour
        add_history_delta(connection, name, day, hour, gap.missing_incoming, gap.missing_outgoing)
        add_credential_history_delta(connection, name, tag, day, hour, gap.missing_incoming, gap.missing_outgoing)
    del seeds[name]
    if not seeds:
        del pending["legacyBeforeAdd"]
    save_pending_access(connection, pending)
    return True


def initialize_credential_counters(connection: sqlite3.Connection, name: str, tag: str, email: str) -> None:
    """Только при создании credential: этот email ещё не передавал трафик."""
    with database.transaction(connection):
        connection.execute(
            "INSERT INTO credential_traffic_totals "
            "(client_name, connection_tag, email, last_runtime_uplink, last_runtime_downlink) VALUES (?, ?, ?, 0, 0)",
            (name, tag, email),
        )


def upsert_credential_traffic_entry(
    connection: sqlite3.Connection,
    name: str,
    connection_tag: str,
    entry: dict[str, Any],
) -> None:
    with database.transaction(connection):
        upsert_credential_traffic_totals(connection, name, connection_tag, entry)
        _sync_history(connection, name, entry, connection_tag=connection_tag)


def upsert_credential_traffic_totals(
    connection: sqlite3.Connection,
    name: str,
    connection_tag: str,
    entry: dict[str, Any],
) -> None:
    """Итоги, `last`-счётчики и время онлайна credential без перезаписи его истории."""
    last = entry.get("last") if isinstance(entry.get("last"), dict) else {}
    with database.transaction(connection):
        connection.execute(
            """
            INSERT INTO credential_traffic_totals(
                client_name, connection_tag, email, incoming_bytes, outgoing_bytes, last_runtime_uplink,
                last_runtime_downlink, last_online_at, last_online_source, last_accepted_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(client_name, connection_tag) DO UPDATE SET
                email = excluded.email,
                incoming_bytes = excluded.incoming_bytes,
                outgoing_bytes = excluded.outgoing_bytes,
                last_runtime_uplink = excluded.last_runtime_uplink,
                last_runtime_downlink = excluded.last_runtime_downlink,
                last_online_at = excluded.last_online_at,
                last_online_source = excluded.last_online_source,
                last_accepted_at = excluded.last_accepted_at,
                updated_at = excluded.updated_at
            """,
            (
                name,
                connection_tag,
                entry.get("email") or name,
                int(entry.get("incoming") or 0),
                int(entry.get("outgoing") or 0),
                last.get("uplink"),
                last.get("downlink"),
                entry.get("lastOnline") or None,
                entry.get("lastOnlineSource") or None,
                entry.get("lastAccepted") or None,
                entry.get("updated") or None,
            ),
        )


def get_traffic_entry(connection: sqlite3.Connection, name: str) -> dict[str, Any]:
    return _get_traffic_entry(connection, name, include_history=True)


def get_traffic_totals(connection: sqlite3.Connection, name: str) -> dict[str, Any]:
    return _get_traffic_entry(connection, name, include_history=False)


def _get_traffic_entry(connection, name, *, include_history):
    row = connection.execute("SELECT * FROM traffic_totals WHERE client_name = ?", (name,)).fetchone()
    if row is None:
        return {}
    return _traffic_entry_from_row(connection, row, include_history=include_history)


def _traffic_entry_from_row(connection: sqlite3.Connection, row, *, credential: bool = False,
                            include_history: bool = True) -> dict[str, Any]:
    name = row["client_name"]
    connection_tag = row["connection_tag"] if credential else ""
    entry = {
        "email": row["email"] or name,
        "incoming": int(row["incoming_bytes"]),
        "outgoing": int(row["outgoing_bytes"]),
        "last": {
            "uplink": row["last_runtime_uplink"],
            "downlink": row["last_runtime_downlink"],
        },
    }
    if include_history:
        entry["history"] = (
            credential_history_for_client(connection, name, connection_tag)
            if credential
            else history_for_client(connection, name)
        )
    for db_key, json_key in (
        ("last_online_at", "lastOnline"),
        ("last_online_source", "lastOnlineSource"),
        ("last_accepted_at", "lastAccepted"),
        ("updated_at", "updated"),
    ):
        if row[db_key]:
            entry[json_key] = row[db_key]
    return entry


def traffic_client_names(connection: sqlite3.Connection) -> set[str]:
    return {row["client_name"] for row in connection.execute("SELECT client_name FROM traffic_totals")}


def credential_traffic_keys(connection: sqlite3.Connection) -> set[tuple[str, str]]:
    rows = connection.execute("SELECT client_name, connection_tag FROM credential_traffic_totals")
    return {(row["client_name"], row["connection_tag"]) for row in rows}


def has_credential_traffic_totals(connection: sqlite3.Connection, name: str) -> bool:
    return connection.execute(
        "SELECT 1 FROM credential_traffic_totals WHERE client_name = ? LIMIT 1", (name,),
    ).fetchone() is not None


def list_traffic_entries(connection: sqlite3.Connection) -> dict[str, dict[str, Any]]:
    rows = connection.execute("SELECT client_name FROM traffic_totals ORDER BY client_name").fetchall()
    return {row["client_name"]: get_traffic_entry(connection, row["client_name"]) for row in rows}


def get_credential_traffic_entry(connection: sqlite3.Connection, name: str, connection_tag: str) -> dict[str, Any]:
    return _get_credential_traffic_entry(connection, name, connection_tag, include_history=True)


def get_credential_traffic_totals(connection, name, connection_tag):
    return _get_credential_traffic_entry(connection, name, connection_tag, include_history=False)


def _get_credential_traffic_entry(connection, name, connection_tag, *, include_history):
    row = connection.execute(
        """
        SELECT *
        FROM credential_traffic_totals
        WHERE client_name = ? AND connection_tag = ?
        """,
        (name, connection_tag),
    ).fetchone()
    if row is None:
        return {}
    return _traffic_entry_from_row(connection, row, credential=True, include_history=include_history)


def list_credential_traffic_entries(connection: sqlite3.Connection) -> dict[str, dict[str, dict[str, Any]]]:
    rows = connection.execute(
        "SELECT client_name, connection_tag FROM credential_traffic_totals ORDER BY client_name, connection_tag"
    ).fetchall()
    entries: dict[str, dict[str, dict[str, Any]]] = {}
    for row in rows:
        entries.setdefault(row["client_name"], {})[row["connection_tag"]] = get_credential_traffic_entry(
            connection,
            row["client_name"],
            row["connection_tag"],
        )
    return entries


def upsert_access_log_state(connection: sqlite3.Connection, state: dict[str, Any] | None) -> None:
    if not isinstance(state, dict):
        return
    with database.transaction(connection):
        connection.execute(
            """
            INSERT INTO file_offsets(name, path, inode, offset, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(name) DO UPDATE SET
                path = excluded.path,
                inode = excluded.inode,
                offset = excluded.offset,
                updated_at = excluded.updated_at
            """,
            (
                TRAFFIC_ACCESS_LOG_OFFSET,
                state.get("path") or "",
                state.get("inode"),
                int(state.get("offset") or 0),
                state.get("updated") or state.get("updated_at") or "",
            ),
        )


def get_access_log_state(connection: sqlite3.Connection) -> dict[str, Any]:
    row = connection.execute(
        "SELECT path, inode, offset, updated_at FROM file_offsets WHERE name = ?",
        (TRAFFIC_ACCESS_LOG_OFFSET,),
    ).fetchone()
    if row is None:
        return {}
    state: dict[str, Any] = {
        "path": row["path"] or "",
        "offset": int(row["offset"] or 0),
    }
    if row["inode"] is not None:
        state["inode"] = int(row["inode"])
    if row["updated_at"]:
        state["updated"] = row["updated_at"]
    return state


def _sync_history(
    connection: sqlite3.Connection, name: str, entry: dict[str, Any], *, connection_tag: str | None = None,
) -> None:
    """Непустой снимок задаёт историю одной записи. Пустой не затирает накопленные часы."""
    history = entry.get("history")
    if not isinstance(history, dict) or not history:
        return

    table, columns, owner = "traffic_history", ("client_name",), (name,)
    if connection_tag is not None:
        table, columns, owner = "credential_traffic_history", ("client_name", "connection_tag"), (name, connection_tag)
    owner_filter = " AND ".join(f"{column} = ?" for column in columns)
    rows = connection.execute(
        f"SELECT bucket_date, bucket_hour, incoming_bytes, outgoing_bytes FROM {table} WHERE {owner_filter}", owner,
    )
    remaining = {(row[0], row[1]): (row[2], row[3]) for row in rows}
    bucket_filter = f"{owner_filter} AND bucket_date = ? AND bucket_hour = ?"
    insert_columns = (*columns, "bucket_date", "bucket_hour", "incoming_bytes", "outgoing_bytes")
    insert_sql = f"INSERT INTO {table} ({', '.join(insert_columns)}) VALUES ({', '.join('?' for _ in insert_columns)})"
    for day_key, hours in history.items():
        if not isinstance(hours, dict):
            continue
        for hour_key, bucket in hours.items():
            if not isinstance(bucket, dict):
                continue
            key = (str(day_key), int(hour_key))
            totals = (int(bucket.get("incoming") or 0), int(bucket.get("outgoing") or 0))
            previous = remaining.pop(key, None)
            if previous is None:
                connection.execute(insert_sql, (*owner, *key, *totals))
            elif totals != previous:
                connection.execute(
                    f"UPDATE {table} SET incoming_bytes = ?, outgoing_bytes = ? WHERE {bucket_filter}",
                    (*totals, *owner, *key),
                )
    connection.executemany(f"DELETE FROM {table} WHERE {bucket_filter}", ((*owner, *key) for key in remaining))


def add_history_delta(
    connection: sqlite3.Connection,
    name: str,
    day_key: str,
    hour: int,
    incoming: int,
    outgoing: int,
) -> None:
    with database.transaction(connection):
        connection.execute(
            """
            INSERT INTO traffic_history(client_name, bucket_date, bucket_hour, incoming_bytes, outgoing_bytes)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(client_name, bucket_date, bucket_hour) DO UPDATE SET
                incoming_bytes = incoming_bytes + excluded.incoming_bytes,
                outgoing_bytes = outgoing_bytes + excluded.outgoing_bytes
            """,
            (name, day_key, int(hour), int(incoming), int(outgoing)),
        )


def add_credential_history_delta(
    connection: sqlite3.Connection,
    name: str,
    connection_tag: str,
    day_key: str,
    hour: int,
    incoming: int,
    outgoing: int,
) -> None:
    with database.transaction(connection):
        connection.execute(
            """
            INSERT INTO credential_traffic_history(
                client_name, connection_tag, bucket_date, bucket_hour, incoming_bytes, outgoing_bytes
            )
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(client_name, connection_tag, bucket_date, bucket_hour) DO UPDATE SET
                incoming_bytes = incoming_bytes + excluded.incoming_bytes,
                outgoing_bytes = outgoing_bytes + excluded.outgoing_bytes
            """,
            (name, connection_tag, day_key, int(hour), int(incoming), int(outgoing)),
        )


def delete_history_before(connection: sqlite3.Connection, day_key: str) -> None:
    """Обрезка истории клиентов и credentials старше `day_key` (ISO-даты сравниваются строкой)."""
    with database.transaction(connection):
        connection.execute("DELETE FROM traffic_history WHERE bucket_date < ?", (day_key,))
        connection.execute("DELETE FROM credential_traffic_history WHERE bucket_date < ?", (day_key,))


def history_for_client(connection: sqlite3.Connection, name: str) -> dict[str, dict[str, dict[str, int]]]:
    rows = connection.execute(
        """
        SELECT bucket_date, bucket_hour, incoming_bytes, outgoing_bytes
        FROM traffic_history
        WHERE client_name = ?
        ORDER BY bucket_date, bucket_hour
        """,
        (name,),
    ).fetchall()
    history: dict[str, dict[str, dict[str, int]]] = {}
    for row in rows:
        day = history.setdefault(row["bucket_date"], {})
        day[f"{int(row['bucket_hour']):02d}"] = {
            "incoming": int(row["incoming_bytes"]),
            "outgoing": int(row["outgoing_bytes"]),
        }
    return history


def credential_history_for_client(
    connection: sqlite3.Connection,
    name: str,
    connection_tag: str,
) -> dict[str, dict[str, dict[str, int]]]:
    rows = connection.execute(
        """
        SELECT bucket_date, bucket_hour, incoming_bytes, outgoing_bytes
        FROM credential_traffic_history
        WHERE client_name = ? AND connection_tag = ?
        ORDER BY bucket_date, bucket_hour
        """,
        (name, connection_tag),
    ).fetchall()
    history: dict[str, dict[str, dict[str, int]]] = {}
    for row in rows:
        day = history.setdefault(row["bucket_date"], {})
        day[f"{int(row['bucket_hour']):02d}"] = {
            "incoming": int(row["incoming_bytes"]),
            "outgoing": int(row["outgoing_bytes"]),
        }
    return history


def remove_traffic_clients(connection: sqlite3.Connection, names: list[str] | tuple[str, ...] | set[str]) -> bool:
    changed = False
    with database.transaction(connection):
        for name in names:
            result = connection.execute("DELETE FROM traffic_totals WHERE client_name = ?", (name,))
            connection.execute("DELETE FROM traffic_history WHERE client_name = ?", (name,))
            connection.execute("DELETE FROM credential_traffic_totals WHERE client_name = ?", (name,))
            connection.execute("DELETE FROM credential_traffic_history WHERE client_name = ?", (name,))
            changed = changed or result.rowcount > 0
    return changed


def encode_access_state(state: dict[str, Any]) -> str:
    return encode_json(state)


def decode_access_state(value: str | None) -> dict[str, Any]:
    decoded = decode_json(value)
    return decoded if isinstance(decoded, dict) else {}
