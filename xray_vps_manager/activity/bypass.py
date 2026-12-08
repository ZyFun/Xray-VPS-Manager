"""Activity helpers for GeoIP bypass reporting."""

from __future__ import annotations

from contextlib import closing, contextmanager
from typing import Any

from xray_vps_manager.activity import repository as activity_repository
from xray_vps_manager.activity import time as activity_time
from xray_vps_manager.core.errors import StateError
from xray_vps_manager.core.paths import CONFIG_PATH
from xray_vps_manager.db import database as sqlite_database
from xray_vps_manager.db.repositories import activity as sqlite_activity
from xray_vps_manager.db.repositories import bypass as sqlite_bypass
from xray_vps_manager.xray import bypass as bypass_config
from xray_vps_manager.xray import config as xray_config


BYPASS_RISK_PREFIX = "xray-bypass:"
ALERT_EVENTS_SCHEMA_VERSION = 6
BYPASS_ROUTES_SCHEMA_VERSION = 7


def load_config() -> dict[str, Any]:
    try:
        return xray_config.load_config(CONFIG_PATH)
    except Exception:
        return {}


def load_enabled_routes() -> dict[str, dict[str, Any]]:
    try:
        with sqlite_database.report_errors(), closing(
            sqlite_database.connect(sqlite_database.database_path(), read_only=True)
        ) as connection:
            return sqlite_bypass.list_enabled_routes(connection)
    except StateError:
        # Без метаданных не приписываем обычному GeoIP-событию неподтверждённый bypass.
        return {}


def append_bypass_risk(
    event: dict[str, Any], config: dict[str, Any] | None = None,
    *, enabled_routes: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    outbound = str(event.get("outbound") or "")
    if not bypass_config.is_geoip_warning_tag(outbound):
        return event
    current_config = config if config is not None else load_config()
    routes = enabled_routes if enabled_routes is not None else load_enabled_routes()
    risk = bypass_config.bypass_event_risk(current_config, outbound, enabled_routes=routes)
    if not risk:
        return event
    risks = [str(item) for item in event.get("risks", []) if str(item or "").strip()]
    if risk not in risks:
        risks.append(risk)
    event["risks"] = risks
    return event


def bypass_risks_for_event(
    event: dict[str, Any], config: dict[str, Any] | None = None,
    *, enabled_routes: dict[str, dict[str, Any]] | None = None,
) -> list[str]:
    risks = [str(risk) for risk in event.get("risks") or [] if str(risk).startswith(BYPASS_RISK_PREFIX)]
    if risks:
        return sorted(set(risks))
    annotated = append_bypass_risk(dict(event), config=config, enabled_routes=enabled_routes)
    return sorted(str(risk) for risk in annotated.get("risks", []) if str(risk).startswith(BYPASS_RISK_PREFIX))


def _warning_region(outbound: str) -> str:
    try:
        return bypass_config.region_from_geoip_warning_tag(outbound)
    except ValueError:
        return ""


def bypass_tag_for_event(
    event: dict[str, Any], config: dict[str, Any] | None = None,
    *, enabled_routes: dict[str, dict[str, Any]] | None = None,
) -> str:
    outbound = str(event.get("outbound") or "")
    region = _warning_region(outbound)
    if not region:
        return ""
    current_config = config if config is not None else load_config()
    if f"{BYPASS_RISK_PREFIX}{region}" in (event.get("risks") or []):
        # Сохранённая историческая метка не зависит от сегодняшнего состояния доступа.
        return bypass_config.configured_bypass_for_warning(current_config, region)
    routes = enabled_routes if enabled_routes is not None else load_enabled_routes()
    return bypass_config.configured_bypass_for_warning(current_config, region, enabled_routes=routes)


@contextmanager
def _report_snapshot():
    path = sqlite_database.database_path()
    try:
        with sqlite_database.report_errors(), closing(sqlite_database.connect(path, read_only=True)) as connection:
            with sqlite_database.transaction(connection):
                yield connection, sqlite_database.initialized_schema_version(connection, path)
    except StateError as error:
        if sqlite_database.is_readonly_rollback(error.__cause__):
            raise StateError(
                "SQLite manager database requires recovery before the GeoIP bypass report.",
                hint="Ask the administrator to recover the pending SQLite rollback journal.",
            ) from error
        raise


def status_rows(config: dict[str, Any] | None = None) -> list[list[Any]]:
    current_config = config if config is not None else load_config()
    with _report_snapshot() as (connection, version):
        routes = sqlite_bypass.list_routes(connection) if version >= BYPASS_ROUTES_SCHEMA_VERSION else {}

    rows = []
    for tag in sorted(set(routes) | {str(outbound.get("tag") or "") for outbound in bypass_config.bypass_outbounds(current_config)}):
        if not tag:
            continue
        record = routes.get(tag, {})
        region = str(record.get("regionCode") or "-")
        configured_tag = bypass_config.configured_bypass_for_warning(
            current_config, region, enabled_routes=routes,
        ) if region != "-" else ""
        status = "enabled" if record.get("enabled") and configured_tag == tag else "disabled"
        if record.get("enabled") and configured_tag != tag:
            status = "drift"
        rows.append(
            [
                tag,
                region,
                record.get("regionLabel") or "-",
                status,
                configured_tag or "-",
            ]
        )
    return rows


def _active_warning_regions(config: dict[str, Any], enabled_routes: dict[str, dict[str, Any]]) -> set[str]:
    regions = set()
    for outbound in bypass_config.warning_tags(config):
        region = _warning_region(outbound)
        if region and bypass_config.configured_bypass_for_warning(config, region, enabled_routes=enabled_routes):
            regions.add(region)
    return regions


def event_rows(days_value: str = "7") -> dict[str, Any]:
    try:
        days = max(1, int(days_value or "7"))
    except ValueError:
        days = 7
    start, end = activity_time.date_range_from_days(days)
    start_iso, end_iso = activity_repository.sqlite_date_bounds(start, end)
    config = load_config()
    with _report_snapshot() as (connection, version):
        rows = _event_rows_from_snapshot(connection, version, config, start_iso, end_iso)
    return {"start": start, "end": end, "rows": rows}


def _event_rows_from_snapshot(connection, version, config, start, end):
    enabled_routes = sqlite_bypass.list_enabled_routes(connection) if version >= BYPASS_ROUTES_SCHEMA_VERSION else {}
    alerts = sqlite_activity.list_alert_events(
        connection, risk_prefix="xray-geoip:", start=start, end=end, limit=10000,
    ) if version >= ALERT_EVENTS_SCHEMA_VERSION else []

    grouped: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}

    def add_event(event: dict[str, Any]) -> bool:
        bypass_tag = bypass_tag_for_event(event, config=config, enabled_routes=enabled_routes)
        if not bypass_tag:
            return False
        risks = bypass_risks_for_event(event, config=config, enabled_routes=enabled_routes)
        region = ",".join(risk.split(":", 1)[1] for risk in risks) or "-"
        key = (
            str(event.get("client") or "-"),
            str(event.get("host") or "-"),
            str(event.get("port") or "-"),
            region,
            bypass_tag,
        )
        row = grouped.setdefault(
            key,
            {
                "client": key[0],
                "host": key[1],
                "port": key[2],
                "region": key[3],
                "bypassTag": key[4],
                "events": 0,
                "last": str(event.get("time") or ""),
            },
        )
        row["events"] += int(event.get("event_count") or 1)
        row["last"] = max(str(row.get("last") or ""), str(event.get("last_seen_at") or event.get("time") or ""))
        return True

    alert_outbounds = set()
    unclassified_alerts = False
    for event in alerts:
        if add_event(event):
            alert_outbounds.add(str(event.get("outbound") or ""))
        else:
            unclassified_alerts = True

    if not grouped or unclassified_alerts:
        for event in sqlite_activity.iter_bypass_events(
            connection,
            start=start,
            end=end,
            active_regions=_active_warning_regions(config, enabled_routes),
            excluded_outbounds=alert_outbounds,
            warning_prefix=bypass_config.GEOIP_WARNING_OUTBOUND_PREFIX,
            risk_prefix=BYPASS_RISK_PREFIX,
            region_for_warning=_warning_region,
        ):
            add_event(event)

    return sorted(grouped.values(), key=lambda row: (row["client"], row["last"], row["events"]), reverse=True)
