"""Global activity blocklist management and reports."""

from __future__ import annotations

import fnmatch
import ipaddress
import re
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlparse

from xray_vps_manager.activity import bypass, settings
from xray_vps_manager.activity import repository as activity_repository
from xray_vps_manager.activity.exceptions import EXCEPTION_VALUE_RE
from xray_vps_manager.core import clock
from xray_vps_manager.core.errors import NotFoundError
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import activity as sqlite_activity
from xray_vps_manager.db.repositories import activity_blocklist as sqlite_blocklist
from xray_vps_manager.db.repositories import clients as sqlite_clients
from xray_vps_manager.xray.accesslog import parse_target

FOREVER_DURATION_VALUES = {"", "0", "forever", "unlimited", "never", "none", "бессрочно"}


def normalize_block_value(value: str, fatal: bool = True) -> str:
    def fail(message: str) -> None:
        raise ValueError(message)

    raw = str(value or "").strip()
    if not raw:
        fail("Blocklist value must not be empty.")

    if raw.startswith(("tcp:", "udp:")):
        _network, host, _port = parse_target(raw)
        raw = host or raw

    if "://" in raw:
        parsed = urlparse(raw)
        raw = parsed.hostname or raw

    for prefix in ("domain:", "full:"):
        if raw.lower().startswith(prefix):
            raw = raw.split(":", 1)[1]
            break

    raw = raw.strip().strip("[]").strip().lower()
    if not raw:
        fail("Blocklist value must contain a domain, IP, CIDR, or wildcard mask.")

    if "/" not in raw and raw.count(":") == 1:
        host, port = raw.rsplit(":", 1)
        if port.isdigit():
            raw = host.strip("[]")

    if not EXCEPTION_VALUE_RE.fullmatch(raw):
        fail("Blocklist value may contain only letters, digits, dot, dash, underscore, *, ?, /, and :.")
    return raw


def classify_block_value(value: str, fatal: bool = True) -> tuple[str, str]:
    normalized = normalize_block_value(value, fatal=fatal)
    if "/" in normalized:
        try:
            ipaddress.ip_network(normalized, strict=False)
            return normalized, "cidr"
        except ValueError:
            if fatal:
                raise ValueError("CIDR block must be a valid IP network, for example 203.0.113.0/24.")
            raise
    try:
        ipaddress.ip_address(normalized)
        return normalized, "ip"
    except ValueError:
        pass
    if ":" in normalized:
        raise ValueError("Blocklist value is not a valid IP address or domain.")
    if "*" in normalized or "?" in normalized:
        return normalized, "mask"
    return normalized, "domain"


def normalize_source(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.@:-]+", "_", str(value or "manual")).strip("_") or "manual"


def expires_at_from_duration(duration: str | int | None) -> str:
    raw = str(duration if duration is not None else "").strip().lower()
    if raw in FOREVER_DURATION_VALUES:
        return ""
    if not re.fullmatch(r"[0-9]+", raw):
        raise ValueError("Block duration must be 'forever' or a positive number of days.")
    days = int(raw, 10)
    if days < 1:
        return ""
    return (clock.utc_now_seconds() + timedelta(days=days)).isoformat().replace("+00:00", "Z")


@contextmanager
def _ready_session(db_path=None, *, write=False, connection=None):
    if connection is not None:
        yield connection
        return
    target = database.database_path(db_path)
    session = database.write_session(target) if write else database.session(target)
    with session as connection:
        yield connection


def add_block(
    value: str,
    *,
    source_client: str = "",
    duration: str | int | None = None,
    comment: str = "",
    source_event_id: int | None = None,
    source: str = "manual",
    db_path: str | Path | None = None,
    connection=None,
) -> dict:
    normalized, kind = classify_block_value(value)
    expires_at = expires_at_from_duration(duration)
    source_client = source_client.strip()
    with _ready_session(db_path, write=True, connection=connection) as connection:
        if source_client and not sqlite_clients.client_exists(connection, source_client):
            raise NotFoundError(f"Unknown client: {source_client}")
        if source_event_id is not None and not sqlite_activity.event_id_exists(connection, source_event_id):
            raise NotFoundError(f"Unknown activity event id: {source_event_id}")
        with database.unique_conflict(f"Activity block conflicts with an existing entry: {normalized}"):
            return sqlite_blocklist.upsert_block(
                connection,
                {
                    "value": normalized,
                    "kind": kind,
                    "sourceClient": source_client or None,
                    "sourceEventId": source_event_id,
                    "source": normalize_source(source),
                    "comment": comment.strip(),
                    "createdAt": clock.utc_stamp(),
                    "expiresAt": expires_at,
                    "enabled": True,
                },
            )


def delete_block(value_or_id: str, *, db_path: str | Path | None = None, connection=None) -> dict:
    with _ready_session(db_path, write=True, connection=connection) as connection:
        item = sqlite_blocklist.delete_block(connection, value_or_id)
        if item is None:
            raise KeyError(value_or_id)
        return item


def block_items(*, db_path: str | Path | None = None) -> list[dict]:
    with _ready_session(db_path) as connection:
        return sqlite_blocklist.list_blocks(connection)


def active_block_items(*, db_path: str | Path | None = None) -> list[dict]:
    with _ready_session(db_path) as connection:
        return sqlite_blocklist.active_blocks(connection, clock.utc_stamp())


def item_status(item: dict, now_iso: str | None = None) -> str:
    if not item.get("enabled", True):
        return "disabled"
    expires_at = item.get("expiresAt") or ""
    if expires_at and expires_at <= (now_iso or clock.utc_stamp()):
        return "expired"
    return "active"


def list_block_rows(*, db_path: str | Path | None = None) -> list[dict]:
    now_iso = clock.utc_stamp()
    stats_by_id = {int(item["id"]): item for item in block_stats_rows(db_path=db_path)}
    return [
        {
            **item,
            "status": item_status(item, now_iso),
            "expiresAt": item.get("expiresAt") or "forever",
            "lastHitAt": stats_by_id.get(int(item["id"]), {}).get("lastSeen", ""),
        }
        for item in block_items(db_path=db_path)
    ]


def host_for_match(host: str) -> str:
    value = str(host or "").strip().strip("[]").lower()
    if not value:
        return ""
    if "/" not in value and value.count(":") == 1:
        candidate, port = value.rsplit(":", 1)
        if port.isdigit():
            value = candidate.strip("[]")
    return value


def block_matches_host(item: dict, host: str) -> bool:
    value = item.get("value", "")
    kind = item.get("kind", "")
    host_value = host_for_match(host)
    if not value or not host_value:
        return False
    if kind == "cidr":
        try:
            return ipaddress.ip_address(host_value) in ipaddress.ip_network(value, strict=False)
        except ValueError:
            return False
    if kind == "ip":
        return host_value == value
    if kind == "mask":
        return fnmatch.fnmatchcase(host_value, value)
    if kind == "domain":
        return host_value == value or host_value.endswith("." + value)
    return False


def event_is_blocked(event: dict) -> bool:
    outbound = str(event.get("outbound") or "").lower()
    risks = {str(risk).lower() for risk in event.get("risks", [])}
    return outbound == "blocked" or "blocked" in risks


def record_blocked_event_hit(connection, event: dict) -> dict | None:
    if not event_is_blocked(event):
        return None
    client_name = str(event.get("client") or event.get("client_name") or "").strip()
    host = str(event.get("host") or "").strip()
    event_time = str(event.get("time") or event.get("event_time") or clock.utc_stamp())
    if not client_name or not host:
        return None
    for item in sqlite_blocklist.active_blocks(connection, event_time):
        if block_matches_host(item, host):
            sqlite_blocklist.record_hit(connection, int(item["id"]), client_name, event_time)
            return item
    return None


def candidate_region(region: str = "") -> str:
    if code := region.strip().upper() or settings.xray_geoip_warning_code():
        return code
    regions = {route["regionCode"] for route in bypass.load_enabled_routes().values() if route.get("regionCode")}
    # Без однозначной настройки сохраняем прежний выбор для исторических данных.
    return regions.pop() if len(regions) == 1 else "RU"


def block_candidate_rows(client_name: str, days_value: str = "7", region: str = "") -> list[dict]:
    region = candidate_region(region)
    active = active_block_items()
    blocked = {item["value"] for item in active}
    covering = {
        "domain": [item for item in active if item.get("kind") in ("domain", "mask")],
        "ip": [item for item in active if item.get("kind") == "cidr"],
    }
    candidates: dict[str, dict] = {}
    for event, risks in activity_repository.candidate_events_for_read(days_value, client_name=client_name, region=region):
        count = max(
            (n for risk, n in risks.items() if risk.startswith("xray-geoip:") and risk.split(":", 1)[1].upper() == region),
            default=0,
        )
        if not count:
            continue
        host = event.get("host") or ""
        if not host:
            continue
        try:
            value, kind = classify_block_value(host, fatal=False)
        except ValueError:
            continue
        if value in blocked:
            continue
        if value not in candidates and any(block_matches_host(item, value) for item in covering.get(kind, ())):
            blocked.add(value)
            continue
        row = candidates.setdefault(
            value,
            {
                "value": value,
                "kind": kind,
                "events": 0,
                "ports": {},
                "lastSeen": "",
                "sampleTarget": event.get("target") or host,
                "sourceEventId": event["id"],
            },
        )
        row["events"] += count
        if event.get("port"):
            port = str(event.get("port"))
            row["ports"][port] = row["ports"].get(port, 0) + count
        if event.get("time", "") > row["lastSeen"]:
            row["lastSeen"] = event.get("time", "")
            row["sampleTarget"] = event.get("target") or host
            row["sourceEventId"] = event["id"]
    return sorted(candidates.values(), key=lambda row: (row["events"], row["value"]), reverse=True)


def block_stats_rows(*, db_path: str | Path | None = None) -> list[dict]:
    with _ready_session(db_path) as connection:
        return sqlite_blocklist.list_hit_stats(connection)
