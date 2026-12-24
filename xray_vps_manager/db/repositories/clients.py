"""SQLite repository for client records and access/limit metadata."""

from __future__ import annotations

import sqlite3
from typing import Any

from xray_vps_manager.db import database
from xray_vps_manager.db.repositories.base import decode_json, encode_json, without_keys

_CLIENT_KNOWN_KEYS = {
    "id",
    "created",
    "enabled",
    "connection",
    "client",
    "expiresAt",
    "accessDays",
    "expiredAt",
    "disabledReason",
    "disabledAt",
    "trafficLimit",
    "trafficLimitExceededAt",
    "trafficLimitExceededPeriod",
    "trafficLimitExceededBytes",
    "trafficLimitResetAt",
    "paymentType",
    "selectedCascadeTag",
    "credentials",
    "extra",
}

_CREDENTIAL_KNOWN_KEYS = {
    "id",
    "connection",
    "protocol",
    "security",
    "transport",
    "enabled",
    "created",
    "client",
    "linkMetadata",
    "extra",
}


def _traffic_limit(entry: dict[str, Any]) -> dict[str, Any] | None:
    limit = entry.get("trafficLimit")
    return limit if isinstance(limit, dict) and limit.get("bytes") is not None else None


def _client_json(entry: dict[str, Any], name: str) -> dict[str, Any]:
    client = dict(entry.get("client") or {})
    client.setdefault("id", entry.get("id", ""))
    if not client.get("email"):
        created = entry.get("created", "")
        client["email"] = f"{name}|created={created}" if created else name
    return client


def _entry_from_row(connection: sqlite3.Connection, row) -> dict[str, Any] | None:
    if row is None:
        return None
    extra = decode_json(row["extra_json"])
    entry = dict(extra) if isinstance(extra, dict) else {}
    entry.update(
        {
            "id": row["uuid"],
            "created": row["created_at"] or "",
            "enabled": bool(row["enabled"]),
            "connection": row["connection_tag"] or "",
            "client": decode_json(row["xray_client_json"]),
            "paymentType": row["payment_type"] or "free",
            "selectedCascadeTag": row["selected_cascade_tag"] or "",
        }
    )
    for db_key, json_key in (
        ("disabled_reason", "disabledReason"),
        ("disabled_at", "disabledAt"),
        ("expires_at", "expiresAt"),
        ("access_days", "accessDays"),
        ("expired_at", "expiredAt"),
    ):
        if row[db_key] not in (None, ""):
            entry[json_key] = row[db_key]

    limit = get_traffic_limit(connection, row["name"])
    if limit:
        entry["trafficLimit"] = limit
    state = get_traffic_limit_state(connection, row["name"])
    entry.update(state)
    entry["credentials"] = list_client_credentials(connection, row["name"])
    return entry


def upsert_client(
    connection: sqlite3.Connection, name: str, entry: dict[str, Any], *, write_limits: bool = True,
) -> None:
    client = _client_json(entry, name)
    uuid = str(entry.get("id") or client.get("id") or "")
    if not uuid:
        raise ValueError(f"Client has no UUID: {name}")
    extra = entry.get("extra")
    if not isinstance(extra, dict):
        extra = without_keys(entry, _CLIENT_KNOWN_KEYS)

    with database.transaction(connection):
        connection.execute(
            """
            INSERT INTO clients(
                name, uuid, email, connection_tag, created_at, enabled, disabled_reason, disabled_at,
                expires_at, access_days, expired_at, payment_type, selected_cascade_tag, xray_client_json, extra_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(name) DO UPDATE SET
                uuid = excluded.uuid,
                email = excluded.email,
                connection_tag = excluded.connection_tag,
                created_at = excluded.created_at,
                enabled = excluded.enabled,
                disabled_reason = excluded.disabled_reason,
                disabled_at = excluded.disabled_at,
                expires_at = excluded.expires_at,
                access_days = excluded.access_days,
                expired_at = excluded.expired_at,
                payment_type = excluded.payment_type,
                selected_cascade_tag = excluded.selected_cascade_tag,
                xray_client_json = excluded.xray_client_json,
                extra_json = excluded.extra_json
            """,
            (
                name,
                uuid,
                client.get("email") or name,
                entry.get("connection") or None,
                entry.get("created") or "",
                0 if entry.get("enabled") is False else 1,
                entry.get("disabledReason") or None,
                entry.get("disabledAt") or None,
                entry.get("expiresAt") or None,
                entry.get("accessDays"),
                entry.get("expiredAt") or None,
                entry.get("paymentType", "free"),
                entry.get("selectedCascadeTag") or None,
                encode_json(client),
                encode_json(extra),
            ),
        )
        if write_limits:
            save_traffic_limit_fields(connection, name, entry)
        for tag, credential in entry.get("credentials", {}).items():
            upsert_client_credential(connection, name, tag, credential)


def update_payment_type(connection: sqlite3.Connection, name: str, payment_type: str) -> None:
    connection.execute("UPDATE clients SET payment_type = ? WHERE name = ?", (payment_type, name))


def update_disabled_reason(connection: sqlite3.Connection, name: str, reason: str | None) -> None:
    connection.execute("UPDATE clients SET disabled_reason = ? WHERE name = ?", (reason, name))


def client_exists(connection: sqlite3.Connection, name: str) -> bool:
    return connection.execute("SELECT 1 FROM clients WHERE name = ?", (name,)).fetchone() is not None


def get_client(connection: sqlite3.Connection, name: str) -> dict[str, Any] | None:
    row = connection.execute("SELECT * FROM clients WHERE name = ?", (name,)).fetchone()
    return _entry_from_row(connection, row)


def client_names_by_link_identity(
    connection: sqlite3.Connection, protocol: str, identities: set[str], *, by_uuid: bool = False,
) -> set[str]:
    """Находит кандидатов для проверки credential после нормализации записи клиента."""
    if not identities:
        return set()
    lookup_uuid = protocol == "vless" or by_uuid
    field = "id" if lookup_uuid else "password"
    json_identity = f"CASE WHEN json_valid(xray_client_json) THEN json_extract(xray_client_json, '$.{field}') END"
    credential_identity = "credential_uuid" if lookup_uuid else json_identity
    legacy_identity = f"COALESCE(NULLIF({json_identity}, ''), uuid)" if lookup_uuid else json_identity
    placeholders = ", ".join("?" for _ in identities)
    rows = connection.execute(
        f"""
        SELECT client_name
        FROM client_credentials
        WHERE protocol = ? AND {credential_identity} IN ({placeholders})
        UNION
        SELECT name
        FROM clients
        WHERE {legacy_identity} IN ({placeholders})
          AND NOT EXISTS (
              SELECT 1 FROM client_credentials WHERE client_name = clients.name
          )
        """,
        (protocol, *identities, *identities),
    )
    names = {row["client_name"] for row in rows}
    if lookup_uuid:
        # В исторических credentials UUID может остаться в Xray JSON или в записи клиента.
        fallback = connection.execute(
            f"""
            SELECT credential.client_name
            FROM client_credentials AS credential
            JOIN clients ON clients.name = credential.client_name
            WHERE credential.protocol = ?
              AND (credential.credential_uuid IS NULL OR credential.credential_uuid = '')
              AND COALESCE(
                  NULLIF(CASE WHEN json_valid(credential.xray_client_json)
                              THEN json_extract(credential.xray_client_json, '$.id') END, ''),
                  clients.uuid
              ) IN ({placeholders})
            """,
            (protocol, *identities),
        )
        names.update(row["client_name"] for row in fallback)
    return names


def list_clients(connection: sqlite3.Connection) -> dict[str, dict[str, Any]]:
    rows = connection.execute("SELECT * FROM clients ORDER BY name").fetchall()
    return {row["name"]: _entry_from_row(connection, row) for row in rows}


def list_client_route_entries(connection: sqlite3.Connection) -> dict[str, dict[str, Any]]:
    """Поля для тега балансировщика, выбора каскада и email клиентских правил."""
    entries = {}
    for row in connection.execute(
        """
        SELECT name, uuid, created_at, connection_tag, selected_cascade_tag, xray_client_json,
               CASE WHEN json_valid(extra_json) THEN json_extract(extra_json, '$.protocol') END AS protocol,
               CASE WHEN json_valid(extra_json) THEN json_extract(extra_json, '$.cascadeSelectionMode') END AS selection_mode
        FROM clients ORDER BY name
        """
    ):
        entries[row["name"]] = {
            "id": row["uuid"],
            "created": row["created_at"] or "",
            "connection": row["connection_tag"] or "",
            "selectedCascadeTag": row["selected_cascade_tag"] or "",
            "cascadeSelectionMode": row["selection_mode"],
            "client": decode_json(row["xray_client_json"]),
            "protocol": row["protocol"],
            "credentials": {},
        }
    for row in connection.execute(
        """
        SELECT credential.client_name, credential.connection_tag, credential.created_at,
               CASE WHEN json_valid(credential.xray_client_json)
                    THEN json_extract(credential.xray_client_json, '$.email') END AS email
        FROM client_credentials AS credential
        JOIN clients ON clients.name = credential.client_name
        ORDER BY credential.client_name, credential.connection_tag
        """
    ):
        tag = row["connection_tag"]
        entries[row["client_name"]]["credentials"][tag] = {
            "connection": tag, "created": row["created_at"] or "", "client": {"email": row["email"]},
        }
    return entries


def client_configs_for_connection(connection: sqlite3.Connection, tag: str) -> dict[str, tuple[str, Any]]:
    rows = connection.execute(
        "SELECT name, uuid, xray_client_json FROM clients WHERE connection_tag = ?", (tag,),
    )
    return {row["name"]: (row["uuid"], decode_json(row["xray_client_json"])) for row in rows}


def credential_configs_for_connection(connection: sqlite3.Connection, tag: str):
    rows = connection.execute(
        "SELECT client_name, transport, xray_client_json FROM client_credentials WHERE connection_tag = ?", (tag,),
    )
    return {row["client_name"]: (row["transport"], decode_json(row["xray_client_json"])) for row in rows}


def update_client_config(connection: sqlite3.Connection, name: str, client: dict[str, Any]) -> None:
    connection.execute("UPDATE clients SET xray_client_json = ? WHERE name = ?", (encode_json(client), name))


def update_credential_transport(
    connection: sqlite3.Connection, name: str, tag: str, transport: str, client: dict[str, Any],
) -> None:
    connection.execute(
        """
        UPDATE client_credentials SET transport = ?, xray_client_json = ?
        WHERE client_name = ? AND connection_tag = ?
        """,
        (transport, encode_json(client), name, tag),
    )


def delete_client(connection: sqlite3.Connection, name: str) -> bool:
    with database.transaction(connection):
        result = connection.execute("DELETE FROM clients WHERE name = ?", (name,))
    return result.rowcount > 0


def set_traffic_limit(
    connection: sqlite3.Connection,
    name: str,
    period: str,
    limit_bytes: int,
    set_at: str = "",
) -> None:
    with database.transaction(connection):
        connection.execute(
            """
            INSERT INTO client_traffic_limits(client_name, period, limit_bytes, set_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(client_name) DO UPDATE SET
                period = excluded.period,
                limit_bytes = excluded.limit_bytes,
                set_at = excluded.set_at
            """,
            (name, period, int(limit_bytes), set_at or None),
        )


def clear_traffic_limit(connection: sqlite3.Connection, name: str) -> None:
    with database.transaction(connection):
        connection.execute("DELETE FROM client_traffic_limits WHERE client_name = ?", (name,))


def get_traffic_limit(connection: sqlite3.Connection, name: str) -> dict[str, Any] | None:
    row = connection.execute(
        "SELECT period, limit_bytes, set_at FROM client_traffic_limits WHERE client_name = ?",
        (name,),
    ).fetchone()
    if row is None:
        return None
    limit = {"period": row["period"], "bytes": int(row["limit_bytes"])}
    if row["set_at"]:
        limit["setAt"] = row["set_at"]
    return limit


def set_traffic_limit_state(
    connection: sqlite3.Connection,
    name: str,
    *,
    exceeded_at: str = "",
    exceeded_period: str = "",
    exceeded_bytes: int = 0,
    reset_at: str = "",
) -> None:
    if not any((exceeded_at, exceeded_period, exceeded_bytes, reset_at)):
        with database.transaction(connection):
            connection.execute("DELETE FROM client_traffic_limit_state WHERE client_name = ?", (name,))
        return
    with database.transaction(connection):
        connection.execute(
            """
            INSERT INTO client_traffic_limit_state(
                client_name, exceeded_at, exceeded_period, exceeded_bytes, reset_at
            )
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(client_name) DO UPDATE SET
                exceeded_at = excluded.exceeded_at,
                exceeded_period = excluded.exceeded_period,
                exceeded_bytes = excluded.exceeded_bytes,
                reset_at = excluded.reset_at
            """,
            (name, exceeded_at or None, exceeded_period or None, int(exceeded_bytes), reset_at or None),
        )


def get_traffic_limit_state(connection: sqlite3.Connection, name: str) -> dict[str, Any]:
    row = connection.execute(
        """
        SELECT exceeded_at, exceeded_period, exceeded_bytes, reset_at
        FROM client_traffic_limit_state
        WHERE client_name = ?
        """,
        (name,),
    ).fetchone()
    if row is None:
        return {}
    state: dict[str, Any] = {}
    if row["exceeded_at"]:
        state["trafficLimitExceededAt"] = row["exceeded_at"]
    if row["exceeded_period"]:
        state["trafficLimitExceededPeriod"] = row["exceeded_period"]
    if row["exceeded_bytes"]:
        state["trafficLimitExceededBytes"] = int(row["exceeded_bytes"])
    if row["reset_at"]:
        state["trafficLimitResetAt"] = row["reset_at"]
    return state


def save_traffic_limit_fields(connection: sqlite3.Connection, name: str, entry: dict[str, Any]) -> None:
    """Сохранить лимит и состояние его превышения в транзакции вызывающего кода."""
    limit = _traffic_limit(entry)
    if limit:
        set_traffic_limit(
            connection, name, str(limit.get("period") or "daily"),
            int(limit.get("bytes") or 0), limit.get("setAt") or "",
        )
    else:
        clear_traffic_limit(connection, name)
    set_traffic_limit_state(
        connection,
        name,
        exceeded_at=entry.get("trafficLimitExceededAt") or "",
        exceeded_period=entry.get("trafficLimitExceededPeriod") or "",
        exceeded_bytes=int(entry.get("trafficLimitExceededBytes") or 0),
        reset_at=entry.get("trafficLimitResetAt") or "",
    )


def _credential_from_row(row) -> dict[str, Any] | None:
    if row is None:
        return None
    extra = decode_json(row["extra_json"])
    credential = dict(extra) if isinstance(extra, dict) else {}
    client = decode_json(row["xray_client_json"])
    link_metadata = decode_json(row["link_metadata_json"])
    credential.update(
        {
            "id": row["credential_uuid"] or (client or {}).get("id", ""),
            "connection": row["connection_tag"] or "",
            "protocol": row["protocol"] or "vless",
            "security": row["security"] or "",
            "transport": row["transport"] or "",
            "enabled": bool(row["enabled"]),
            "created": row["created_at"] or "",
            "client": client if isinstance(client, dict) else {},
            "linkMetadata": link_metadata if isinstance(link_metadata, dict) else {},
        }
    )
    return credential


def list_client_credentials(connection: sqlite3.Connection, name: str) -> dict[str, dict[str, Any]]:
    rows = connection.execute(
        "SELECT * FROM client_credentials WHERE client_name = ? ORDER BY connection_tag",
        (name,),
    ).fetchall()
    return {
        row["connection_tag"]: credential
        for row in rows
        if (credential := _credential_from_row(row)) is not None
    }


def _credential_client_json(credential: dict[str, Any]) -> dict[str, Any]:
    client = dict(credential.get("client") or {})
    credential_id = str(credential.get("id") or client.get("id") or "")
    if credential_id:
        client.setdefault("id", credential_id)
    return client


def upsert_client_credential(
    connection: sqlite3.Connection,
    name: str,
    connection_tag: str,
    credential: dict[str, Any],
) -> None:
    client = _credential_client_json(credential)
    extra = credential.get("extra")
    if not isinstance(extra, dict):
        extra = without_keys(credential, _CREDENTIAL_KNOWN_KEYS)
    link_metadata = credential.get("linkMetadata")
    if not isinstance(link_metadata, dict):
        link_metadata = {}
    with database.transaction(connection):
        connection.execute(
            """
            INSERT INTO client_credentials(
                client_name, connection_tag, credential_uuid, protocol, security, transport,
                enabled, created_at, xray_client_json, link_metadata_json, extra_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(client_name, connection_tag) DO UPDATE SET
                credential_uuid = excluded.credential_uuid,
                protocol = excluded.protocol,
                security = excluded.security,
                transport = excluded.transport,
                enabled = excluded.enabled,
                created_at = excluded.created_at,
                xray_client_json = excluded.xray_client_json,
                link_metadata_json = excluded.link_metadata_json,
                extra_json = excluded.extra_json
            """,
            (
                name,
                connection_tag,
                credential.get("id") or client.get("id") or None,
                credential["protocol"],
                str(credential.get("security") or ""),
                str(credential.get("transport") or ""),
                0 if credential.get("enabled") is False else 1,
                credential.get("created") or "",
                encode_json(client),
                encode_json(link_metadata),
                encode_json(extra),
            ),
        )


def get_client_credential(connection: sqlite3.Connection, name: str, tag: str) -> dict[str, Any] | None:
    row = connection.execute(
        "SELECT * FROM client_credentials WHERE client_name = ? AND connection_tag = ?", (name, tag),
    ).fetchone()
    return _credential_from_row(row)


def delete_client_credential(connection: sqlite3.Connection, name: str, tag: str) -> bool:
    with database.transaction(connection):
        result = connection.execute(
            "DELETE FROM client_credentials WHERE client_name = ? AND connection_tag = ?", (name, tag),
        )
    return result.rowcount > 0
