#!/usr/bin/env python3
import re
import shlex
import signal
import sys
from datetime import date
from pathlib import Path

from xray_vps_manager.system import unit_sync
from xray_vps_manager.system import activity_sync as activity_pipeline
from xray_vps_manager.routing import blocklist as routing_blocklist
from xray_vps_manager.activity.constants import (
    DETAIL_MODE_ALL,
    DETAIL_MODE_OFF,
    DETAIL_MODE_SELECTED,
)
from xray_vps_manager.activity import cleanup as activity_cleanup
from xray_vps_manager.activity import client_reports as activity_client_reports
from xray_vps_manager.activity import controls as activity_controls
from xray_vps_manager.activity import exports as activity_exports
from xray_vps_manager.activity import rotation as activity_rotation
from xray_vps_manager.activity import reports as activity_reports
from xray_vps_manager.activity import service
from xray_vps_manager.activity import settings as activity_settings
from xray_vps_manager.commands.presenters import print_counter_retention
from xray_vps_manager.core.paths import paths
from xray_vps_manager.core.errors import ConflictError, LockTimeout, ManagerError, NotFoundError, StateError, ValidationError
from xray_vps_manager.core.terminal import print_table

from xray_vps_manager.runner import command_entry, fail as _fail, require_root as _require_root

if hasattr(signal, "SIGPIPE"):
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)


def die(message):
    _fail(message)


def log(message):
    if "--quiet" not in sys.argv:
        print(message)


def require_root():
    _require_root()


def parse_date(value, label="DATE"):
    try:
        return date.fromisoformat(value)
    except ValueError:
        die(f"{label} must be in YYYY-MM-DD format.")


def sync_activity():
    return activity_pipeline.sync(log)


def print_backfill_stats(stats, applied=False):
    print(f"Target: {stats.get('target') or '-'}")
    print(f"Period: {stats.get('start') or '-'} .. {stats.get('end') or '-'}")
    if stats.get("timezoneLabel"):
        print(f"Timezone: {stats['timezoneLabel']}")
    print(f"Mode: {'apply' if applied else 'dry-run'}")
    print(f"Files: {len(stats.get('files') or [])}")
    for path in stats.get("files") or []:
        print(f"- {path}")
    print(f"Raw lines scanned: {stats.get('rawLines', 0)}")
    print(f"Parsed events: {stats.get('parsedEvents', 0)}")
    print(f"Matched events: {stats.get('matched', 0)}")
    print(f"Inserted events: {stats.get('inserted', 0)}")
    print(f"Duplicates: {stats.get('duplicates', 0)}")
    print(f"Unknown clients: {stats.get('unknownClients', 0)}")
    print(f"Retention skipped: {stats.get('retentionSkipped', 0)}")
    if stats.get("fileStats"):
        print_table(
            ["FILE", "LINES", "PARSED", "MATCHED"],
            [
                [
                    Path(item.get("file") or "").name,
                    item.get("rawLines", 0),
                    item.get("parsedEvents", 0),
                    item.get("matchedEvents", 0),
                ]
                for item in stats["fileStats"]
            ],
        )
    if stats.get("clients"):
        print_table(["CLIENT", "EVENTS"], sorted(stats["clients"].items()))
    if stats.get("risks"):
        print_table(["RISK", "EVENTS"], sorted(stats["risks"].items()))
    print("Backfill applied." if applied else "Dry-run only. No events were inserted.")


def backfill_activity(client_name, start_value, end_value, mode_args):
    start = parse_date(start_value, "START_DATE")
    end = parse_date(end_value, "END_DATE")
    if end < start:
        die("END_DATE must not be earlier than START_DATE.")
    dry_run = "--dry-run" in mode_args
    apply = "--apply" in mode_args
    yes = "--yes" in mode_args
    if dry_run == apply:
        die("Backfill requires exactly one mode: --dry-run or --apply.")
    if apply and not yes:
        die("Refusing to apply backfill without --yes.")
    try:
        stats = service.backfill_activity(client_name, start, end, apply=apply)
    except ValidationError as exc:
        die(str(exc))
    print_backfill_stats(stats, applied=apply)


def set_retention_days(value):
    try:
        days = activity_settings.parse_retention_days(value)
    except ValueError as exc:
        die(str(exc))
    days, removed = activity_controls.change_retention(days, progress=lambda message: print(message, flush=True))
    print(f"Activity retention set to {days} days.")
    print(f"Pruned old activity events: {removed}")


def cleanup_activity_data(value=None, confirmed=False):
    if not confirmed:
        die("Refusing to cleanup activity data and compact SQLite without --yes.")
    try:
        days = activity_settings.parse_retention_days(value) if value is not None else None
    except ValueError as exc:
        die(str(exc))
    try:
        result = activity_cleanup.cleanup_activity_data(retention_days=days, log=lambda message: print(message, flush=True))
    except LockTimeout:
        raise
    except ValidationError as exc:
        die(str(exc))
    except ManagerError as exc:
        die(f"Activity cleanup failed: {exc.message} {exc.hint}".rstrip())
    except RuntimeError as exc:
        die(f"Activity cleanup failed: {exc}")
    print_table(
        ["ITEM", "VALUE"],
        [
            ["One-time retention", f"{result.retention_days} days"],
            ["Pruned old activity events", result.removed_events],
            ["Backup", str(result.backup_path or "-")],
            ["Quick check before VACUUM", result.quick_check],
            ["VACUUM time", f"{result.vacuum_seconds:.2f}s"],
            ["DB size before", activity_reports.format_size(result.before.file_bytes)],
            ["DB size after", activity_reports.format_size(result.after.file_bytes)],
            ["Freed from file", activity_reports.format_size(max(0, result.before.file_bytes - result.after.file_bytes))],
            ["Free pages before", activity_reports.format_size(result.before.freelist_bytes)],
            ["Free pages after", activity_reports.format_size(result.after.freelist_bytes)],
            ["Activity events after", result.after.activity_events],
            ["Old events after", result.after.old_activity_events],
            ["Stopped units", ", ".join(result.stopped_units) or "-"],
            ["Restarted units", ", ".join(result.restarted_units) or "-"],
        ],
    )
    print(f"Retention setting unchanged ({result.configured_retention_days} days)")


def set_alert_retention_days(value):
    try:
        days, removed = activity_controls.set_alert_retention_days(value)
    except ValueError as exc:
        die(str(exc))
    print(f"Activity alert-log retention set to {days} days.")
    print(f"Pruned old alert events: {removed}")


def set_counter_retention_days(value):
    print_counter_retention(*activity_controls.set_counter_retention_days(value))


def set_alert_detection(value):
    normalized = str(value or "").strip().lower()
    if normalized not in ("on", "off", "true", "false", "1", "0", "yes", "no"):
        die("Alert detection must be on or off.")
    enabled = normalized in ("on", "true", "1", "yes")
    activity_controls.set_alert_detection_enabled(enabled)
    print(f"Activity alert detection: {'enabled' if enabled else 'disabled'}")


def print_alert_detection():
    print(f"Activity alert detection: {'enabled' if service.alerts_enabled() else 'disabled'}")


def set_error_event_retention_days(value):
    try:
        days, removed = activity_controls.set_xray_error_event_retention_days(value)
    except ValueError as exc:
        die(str(exc))
    print(f"Xray error event retention set to {days} days.")
    print(f"Pruned old Xray error events: {removed}")


def set_raw_log_retention(kind, value):
    try:
        days = activity_controls.set_raw_log_retention_days(kind, value)
    except ValueError as exc:
        die(str(exc))
    print(f"Raw Xray {kind}.log retention set to {days} days.")


def raw_log_rotate_time(value=None):
    if value is None:
        print(f"Raw Xray log rotate time: {service.raw_log_rotate_time()}")
    else:
        sync_raw_log_timer(value=value)


def sync_raw_log_timer(no_systemctl=False, *, value=None):
    try:
        result = unit_sync.configure_raw_log_timer(
            value=value, run_systemctl=not no_systemctl, progress=print,
            on_warning=lambda message: print(message, file=sys.stderr),
        )
    except ValidationError as exc:
        die(str(exc))
    except RuntimeError as exc:
        die(f"Raw Xray log rotate timer sync failed: {exc}")
    print(f"Raw Xray log rotate service synced: {result['servicePath']}")
    print(f"Raw Xray log rotate timer synced: {result['timerPath']}")
    print(f"OnCalendar: {result['onCalendar']}")
    print(f"systemctl: {result['systemctl']}")


def risk_limits(*values):
    try:
        rows = activity_controls.risk_limits(*values, progress=print)
    except ValidationError as exc:
        die(str(exc))
    print_table(["LIMIT", "VALUE"], rows)


def print_geoip_status():
    code, alerts = service.geoip_status()
    print_table(
        ["SETTING", "VALUE"],
        [
            ["Alert detection", "enabled" if alerts else "disabled"],
            ["Xray route GeoIP warnings", code or "disabled"],
            ["GeoIP risk prefix", "xray-geoip:CODE"],
        ],
    )


def print_retention_overview():
    detail, alert, counter, error, raw_access, raw_error = service.retention_overview()
    print_table(
        ["LOG", "RETENTION"],
        [
            ["Detailed activity", f"{detail} days"],
            ["Alert-log", f"{alert} days"],
            ["Activity counters", f"{counter} days"],
            ["Xray error events", f"{error} days"],
            ["Raw access.log", f"{raw_access} days"],
            ["Raw error.log", f"{raw_error} days"],
        ],
    )


def enable_activity():
    for message in activity_controls.enable_activity():
        print(message)


def disable_activity():
    for message in activity_controls.disable_activity():
        print(message)


def detail_mode(value=None):
    if value is None:
        try:
            status, legacy_enabled, alerts = service.detail_status()
        except StateError as exc:
            die(str(exc))
        selected = status.get("selectedClients") or []
        print_table(
            ["SETTING", "VALUE"],
            [
                ["Detailed mode", status.get("mode") or DETAIL_MODE_OFF],
                ["Selected clients", ", ".join(selected) if selected else "-"],
                ["Legacy ACTIVITY_LOGGING_ENABLED", "true" if legacy_enabled else "false"],
                ["Alert-log enabled", "true" if alerts else "false"],
            ],
        )
        return
    normalized = str(value or "").strip().lower()
    if normalized not in (DETAIL_MODE_OFF, DETAIL_MODE_ALL, DETAIL_MODE_SELECTED):
        die("Detail mode must be one of: off, all, selected.")
    try:
        mode = service.change_detail_mode(normalized)
    except StateError as exc:
        die(str(exc))
    print(f"Detailed activity mode: {mode}")
    if mode == DETAIL_MODE_SELECTED:
        print("Selected clients can be changed with: xray-activity detail-clients set CLIENT...")


def detail_clients(command="list", *names):
    try:
        if command == "list":
            selected = service.selected_clients()
            if not selected:
                print("No selected clients for detailed activity mode.")
                return
            for name in selected:
                print(name)
        elif command == "set":
            service.set_detail_clients(list(names))
            print(f"Selected clients updated: {', '.join(names) if names else '-'}")
        elif command == "clear":
            service.set_detail_clients([])
            print("Selected clients cleared.")
    except LockTimeout:
        raise
    except Exception as exc:
        die(str(exc))


def report_client(name, days_value="7"):
    report = service.client_report(name, days_value)
    print(f"Activity report for client: {report['name']}")
    print(f"Period: {report['start'].isoformat()} - {report['end'].isoformat()} {report['timezoneLabel']}")
    print_table(["DATE", "EVENTS", "HOSTS", "PORTS", "OUTBOUNDS", "RISKS", "BYPASS", "EXCEPTIONS", "TOP HOSTS"], report["rows"])
    credential_rows = report.get("credentialRows") or []
    if len([row for row in credential_rows if row and row[0] != "TOTAL"]) > 1:
        print()
        print("Credentials")
        print_table(
            ["CONNECTION", "EVENTS", "HOSTS", "PORTS", "OUTBOUNDS", "RISKS", "BYPASS", "EXCEPTIONS", "TOP HOSTS"],
            credential_rows,
        )
    print(f"Total events: {report['totalEvents']}")


def suspicious(days_value="7"):
    report = service.suspicious_report(days_value)
    print(f"Suspicious activity report: {report['start'].isoformat()} - {report['end'].isoformat()} {report['timezoneLabel']}")
    if not report["rows"]:
        print("No suspicious activity found by current rules.")
        return
    print_table(["CLIENT", "RISKS", "EVENTS", "HOSTS", "PORTS", "DETAILS", "RECOMMENDATION"], report["rows"])


def geoip_risk_details(days_value="7"):
    report = service.geoip_risk_details(days_value)
    print(f"GeoIP risk details: {report['start'].isoformat()} - {report['end'].isoformat()}")
    print(f"Timezone: {report['timezoneLabel']}")
    for client in report["clients"]:
        print()
        print(f"Client: {client['name']}")
        print_table(["TIME", "IP", "DOMAIN", "PORT", "REGION", "OUTBOUND"], client["rows"])
    if not report["clients"]:
        print("No GeoIP risk events found by current rules.")


def bypass_status():
    rows = service.bypass_status()
    if not rows:
        print("No GeoIP bypass routes found.")
        return
    print_table(["TAG", "REGION", "LABEL", "STATUS", "CONFIGURED OUTBOUND"], rows)


def bypass_events(days_value="7"):
    report = service.bypass_events(days_value)
    print(f"GeoIP bypass events: {report['start'].isoformat()} - {report['end'].isoformat()} {report['timezoneLabel']}")
    rows = report.get("rows") or []
    if not rows:
        print("No GeoIP bypass events found.")
        return
    print_table(
        ["CLIENT", "LAST", "HOST/IP", "PORT", "REGION", "BYPASS", "ALERT EVENTS", "DETAIL EVENTS"],
        [
            [
                row.get("client", ""),
                row.get("last", ""),
                row.get("host", ""),
                row.get("port", ""),
                row.get("region", ""),
                row.get("bypassTag", ""),
                row["alerts"],
                row["details"],
            ]
            for row in rows
        ],
    )


def add_exception(value, source="manual"):
    try:
        result = service.add_exception(value, source)
    except (ConflictError, ValueError) as exc:
        die(str(exc))
    if not result["added"]:
        print(f"Exception already exists: {result['value']}")
        return
    print(f"Added activity exception: {result['value']}")
    print(f"Kind: {result['kind']}")


def delete_exception(value):
    try:
        normalized = service.delete_exception(value)
    except ValueError as exc:
        die(str(exc))
    except KeyError as exc:
        normalized = exc.args[0]
        die(f"Activity exception not found: {normalized}")
    print(f"Deleted activity exception: {normalized}")


def delete_all_exceptions(confirmed=False):
    if not confirmed:
        die("Refusing to delete all activity exceptions without --yes.")
    count = service.delete_all_exceptions()
    print(f"Deleted activity exceptions: {count}")


def list_exceptions(plain=False):
    rows = service.list_exception_rows()
    if plain:
        for item in rows:
            print("\t".join([
                item.get("value", ""),
                item.get("kind", ""),
                item.get("createdAt", ""),
                item.get("source", ""),
            ]))
        return
    if not rows:
        print("No activity exceptions configured.")
        return
    print_table(
        ["VALUE", "KIND", "CREATED", "SOURCE"],
        [[item.get("value", ""), item.get("kind", ""), item.get("createdAt", ""), item.get("source", "")] for item in rows],
    )


def print_exception_candidates(days_value="7", plain=False):
    rows = service.exception_candidate_rows(days_value)
    if plain:
        for row in rows:
            print("\t".join([
                row["value"],
                row["kind"],
                str(row["events"]),
                activity_reports.top_items(row["clients"], limit=5),
                activity_reports.top_items(row["risks"], limit=5),
                activity_reports.top_items(row["ports"], limit=5),
                row["lastSeen"],
                row["sampleTarget"],
            ]))
        return
    if not rows:
        print("No suspicious activity candidates found for exceptions.")
        return
    print_table(
        ["VALUE", "KIND", "EVENTS", "CLIENTS", "RISKS", "PORTS", "LAST SEEN"],
        [
            [
                row["value"],
                row["kind"],
                row["events"],
                activity_reports.top_items(row["clients"], 3),
                activity_reports.top_items(row["risks"], 3),
                activity_reports.top_items(row["ports"], 3),
                row["lastSeen"],
            ]
            for row in rows
        ],
    )


def list_blocklist(plain=False):
    rows = service.list_block_rows()
    if plain:
        for item in rows:
            print("\t".join([
                str(item.get("id", "")),
                item.get("value", ""),
                item.get("kind", ""),
                item.get("sourceClient", ""),
                item.get("createdAt", ""),
                item.get("expiresAt", ""),
                item.get("status", ""),
                item.get("lastHitAt", ""),
                item.get("comment", ""),
            ]))
        return
    if not rows:
        print("No activity blocklist entries configured.")
        return
    print_table(
        ["ID", "CLIENT", "VALUE", "KIND", "STATUS", "EXPIRES", "LAST HIT", "COMMENT"],
        [
            [
                item.get("id", ""),
                item.get("sourceClient") or "-",
                item.get("value", ""),
                item.get("kind", ""),
                item.get("status", ""),
                item.get("expiresAt", ""),
                item.get("lastHitAt") or "-",
                item.get("comment", ""),
            ]
            for item in rows
        ],
    )


def print_block_candidates(client_name, days_value="7", region="", plain=False):
    region, rows = service.block_candidate_report(client_name, days_value, region)
    if plain:
        for row in rows:
            print("\t".join([
                row["value"],
                row["kind"],
                str(row["events"]),
                activity_reports.top_items(row["ports"], limit=5),
                row["lastSeen"],
                row["sampleTarget"],
                str(row["sourceEventId"] or ""),
            ]))
        return
    if not rows:
        print(f"No GeoIP {region} candidates found for client: {client_name}")
        return
    print_table(
        ["VALUE", "KIND", "EVENTS", "PORTS", "LAST SEEN"],
        [
            [
                row["value"],
                row["kind"],
                row["events"],
                activity_reports.top_items(row["ports"], limit=5),
                row["lastSeen"],
            ]
            for row in rows
        ],
    )


def add_block(value, source_client="", duration="forever", comment="", source_event_id=""):
    event_id = None
    if source_event_id not in ("", None):
        raw_id = str(source_event_id)
        if not re.fullmatch(r"[+-]?\d+", raw_id):
            die("Activity event id must be an integer.")
        try:
            event_id = int(raw_id)
        except ValueError:
            die("Activity event id is too long.")
    try:
        item, backup = routing_blocklist.add_block(
            value,
            source_client=source_client,
            duration=duration,
            comment=comment,
            source_event_id=event_id,
            source="geoip-menu" if source_client else "manual",
        )
    except (ConflictError, NotFoundError, ValueError, RuntimeError) as exc:
        die(str(exc))
    print(f"Added activity block: {item['value']}")
    print(f"Kind: {item['kind']}")
    print(f"Source client: {item.get('sourceClient') or '-'}")
    print(f"Expires: {item.get('expiresAt') or 'forever'}")
    print(f"Backup: {backup}" if backup else "Xray routing already up to date.")


def delete_block(value_or_id):
    try:
        item, backup = routing_blocklist.delete_block(value_or_id)
    except KeyError:
        die(f"Activity blocklist entry not found: {value_or_id}")
    except RuntimeError as exc:
        die(str(exc))
    print(f"Deleted activity block: {item['value']}")
    print(f"Backup: {backup}" if backup else "Xray routing already up to date.")


def sync_blocklist():
    backup = routing_blocklist.reconcile_xray_config()
    print(f"Backup: {backup}" if backup else "Activity blocklist routing already up to date.")


def block_stats(plain=False):
    rows = service.block_stats_rows()
    if plain:
        for row in rows:
            print("\t".join([
                row["value"],
                row["kind"],
                str(row["totalHits"]),
                activity_reports.top_items(row["clients"], limit=20),
                row["firstSeen"],
                row["lastSeen"],
                row["comment"],
            ]))
        return
    if not rows:
        print("No activity blocklist entries configured.")
        return
    print_table(
        ["VALUE", "KIND", "HITS", "CLIENTS", "FIRST SEEN", "LAST SEEN", "COMMENT"],
        [
            [
                row["value"],
                row["kind"],
                row["totalHits"],
                activity_reports.top_items(row["clients"], limit=10),
                row["firstSeen"] or "-",
                row["lastSeen"] or "-",
                row["comment"],
            ]
            for row in rows
        ],
    )


def alert_log(limit_value="50", risk_prefix=""):
    try:
        limit = max(1, int(limit_value))
    except ValueError:
        die("LIMIT must be a number.")
    risk = risk_prefix.strip()
    if risk.lower() == "geoip":
        risk = "xray-geoip:"
    rows = service.alert_events(risk_prefix=risk or None, limit=limit)
    if not rows:
        print("No activity alert events found.")
        return
    print_table(
        ["TIME", "CLIENT", "RISK", "TARGET", "EVENTS", "LAST", "OUTBOUND"],
        [
            [
                row.get("time", ""),
                row.get("client", ""),
                row.get("risk", ""),
                f"{row.get('host') or '-'}:{row.get('port') or '-'}",
                row.get("event_count", 1),
                row.get("last_seen_at", ""),
                row.get("outbound", ""),
            ]
            for row in rows
        ],
    )


def print_counter_rows(rows):
    print_table(
        ["BUCKET", "CLIENT", "EVENTS", "GEOIP", "SUSPICIOUS", "BLOCKED", "HOSTS", "PORTS", "LAST"],
        [
            [
                row.get("bucketStart", ""),
                row.get("client", ""),
                row.get("totalEvents", 0),
                row.get("geoipEvents", 0),
                row.get("suspiciousEvents", 0),
                row.get("blockedEvents", 0),
                row.get("uniqueHosts", 0),
                row.get("uniquePorts", 0),
                row.get("lastSeen", ""),
            ]
            for row in rows
        ],
    )


def format_growth_number(value):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return "0"
    if number.is_integer():
        return str(int(number))
    return f"{number:.1f}"


def print_counter_growth_rows(rows):
    print_table(
        [
            "CLIENT",
            "LATEST",
            "BASE DAYS",
            "EVENTS",
            "AVG EVENTS",
            "DELTA EVENTS",
            "HOSTS",
            "AVG HOSTS",
            "DELTA HOSTS",
            "PORTS",
            "AVG PORTS",
            "DELTA PORTS",
        ],
        [
            [
                row.get("client", ""),
                row.get("bucketStart", ""),
                row.get("baselineBuckets", 0),
                row.get("totalEvents", 0),
                format_growth_number(row.get("avgTotalEvents", 0)),
                format_growth_number(row.get("totalEventsDelta", 0)),
                row.get("uniqueHosts", 0),
                format_growth_number(row.get("avgUniqueHosts", 0)),
                format_growth_number(row.get("uniqueHostsDelta", 0)),
                row.get("uniquePorts", 0),
                format_growth_number(row.get("avgUniquePorts", 0)),
                format_growth_number(row.get("uniquePortsDelta", 0)),
            ]
            for row in rows
        ],
    )


def counter_log(bucket_type="day", limit_value="50", client_name="", days_value=""):
    if bucket_type not in ("day", "hour"):
        die("BUCKET must be day or hour.")
    try:
        limit = max(1, int(limit_value))
    except ValueError:
        die("LIMIT must be a number.")
    days = None
    if days_value:
        try:
            days = max(1, int(days_value))
        except ValueError:
            die("DAYS must be a number.")
    rows = service.counters(bucket_type, limit, client_name, days)
    if not rows:
        print("No lightweight activity counters found.")
        return
    print_counter_rows(rows)


def counter_growth(limit_value="50"):
    try:
        limit = max(1, int(limit_value))
    except ValueError:
        die("LIMIT must be a number.")
    rows = service.counters("day", 10000, days=7)
    growth_rows = activity_client_reports.counter_growth_rows(rows, limit=limit)
    if not growth_rows:
        print("No lightweight activity counter growth found.")
        return
    print_counter_growth_rows(growth_rows)


def error_log(limit_value="50", level=""):
    try:
        limit = max(1, int(limit_value))
    except ValueError:
        die("LIMIT must be a number.")
    rows = service.error_events(limit, level)
    if not rows:
        print("No Xray error events found.")
        return
    print_table(
        ["TIME", "LEVEL", "SOURCE", "COMPONENT", "COUNT", "MESSAGE"],
        [
            [
                row.get("time", ""),
                row.get("level", ""),
                row.get("source", ""),
                row.get("component", "") or "-",
                row.get("eventCount", 0),
                row.get("message", ""),
            ]
            for row in rows
        ],
    )


def error_summary(days_value="7"):
    try:
        days = max(1, int(days_value))
    except ValueError:
        die("DAYS must be a number.")
    rows = service.error_events(1000, days=days)
    if not rows:
        print("No Xray error events found.")
        return
    summary = {}
    for row in rows:
        key = (row.get("level", ""), row.get("source", ""))
        item = summary.setdefault(key, {"level": key[0], "source": key[1], "rows": 0, "events": 0, "last": ""})
        item["rows"] += 1
        item["events"] += int(row.get("eventCount") or 0)
        item["last"] = max(item["last"], row.get("lastSeen") or row.get("time") or "")
    print_table(
        ["LEVEL", "SOURCE", "ROWS", "EVENTS", "LAST"],
        [[item["level"], item["source"], item["rows"], item["events"], item["last"]] for item in summary.values()],
    )


def error_log_days(days_value="7", limit_value="50", level=""):
    try:
        days = max(1, int(days_value))
    except ValueError:
        die("DAYS must be a number.")
    try:
        limit = max(1, int(limit_value))
    except ValueError:
        die("LIMIT must be a number.")
    rows = service.error_events(limit, level, days)
    if not rows:
        print("No Xray error events found.")
        return
    print_table(
        ["ID", "TIME", "LEVEL", "SOURCE", "COMPONENT", "COUNT", "MESSAGE"],
        [
            [
                row.get("id", ""),
                row.get("time", ""),
                row.get("level", ""),
                row.get("source", ""),
                row.get("component", "") or "-",
                row.get("eventCount", 0),
                row.get("message", ""),
            ]
            for row in rows
        ],
    )


def error_detail(value):
    try:
        event_id = int(value)
    except ValueError:
        die("ERROR_ID must be a number.")
    row = service.error_event(event_id)
    if not row:
        die(f"Xray error event not found: {event_id}")
    print_table(
        ["FIELD", "VALUE"],
        [
            ["ID", row.get("id", "")],
            ["Time", row.get("time", "")],
            ["Level", row.get("level", "")],
            ["Source", row.get("source", "")],
            ["Component", row.get("component", "") or "-"],
            ["Count", row.get("eventCount", 0)],
            ["First seen", row.get("firstSeen", "")],
            ["Last seen", row.get("lastSeen", "")],
            ["Message", row.get("message", "")],
            ["Raw line", row.get("rawLine", "")],
        ],
    )


def raw_logs_status():
    print_table(["SETTING", "VALUE"], service.raw_log_rows())


def raw_log_archives(plain=False):
    rows = service.raw_log_archive_rows()
    if plain:
        for row in rows:
            print("\t".join([row["path"], row["type"], row["modified"], row["size"]]))
        return
    if not rows:
        print("No raw Xray log archives found.")
        return
    print_table(
        ["TYPE", "FILE", "MODIFIED", "SIZE"],
        [[row["type"], row["file"], row["modified"], row["size"]] for row in rows],
    )


def rotate_raw_logs(only_if_due=False):
    return activity_rotation.rotate_raw_logs(only_if_due=only_if_due, log=log)


def export_client(name, start_value, end_value, path_only=False):
    start = parse_date(start_value, "START_DATE")
    end = parse_date(end_value, "END_DATE")
    if end < start:
        die("END_DATE must not be earlier than START_DATE.")
    archive = activity_exports.export_client(name, start, end, progress=None if path_only else print)
    if path_only:
        print(archive)


def list_exports(plain=False):
    rows = activity_exports.list_exports()
    if plain:
        for row in rows:
            print("\t".join([row["path"], row["created"], row["size"], row["client"], row["period"], row["events"]]))
        return
    if not rows:
        print("No activity export archives found.")
        return
    print_table(
        ["FILE", "CREATED", "SIZE", "CLIENT", "PERIOD", "EVENTS"],
        [[row["file"], row["created"], row["size"], row["client"], row["period"], row["events"]] for row in rows],
    )


def delete_export(value):
    try:
        archive, size = activity_exports.delete_export(value)
    except ValidationError as exc:
        die(str(exc))
    print(f"Deleted activity export: {archive}")
    print(f"Freed: {activity_reports.format_size(size)}")


def delete_all_exports(confirmed=False):
    if not confirmed:
        die("Refusing to delete all activity exports without --yes.")
    result = activity_exports.remove_exports()
    if result is None:
        print("No activity export archives found.")
        return
    removed, total_size, warnings = result
    for warning in warnings:
        print(warning)
    print(f"Deleted activity exports: {removed}")
    print(f"Freed: {activity_reports.format_size(total_size)}")
    print(f"Directory: {paths().export_dir}")


def download_command(value, ssh_target=None, local_path="~/Downloads"):
    try:
        archive, ssh_target = activity_exports.download_source(value, ssh_target)
    except ValidationError as exc:
        die(str(exc))
    target = local_path.rstrip("/") + "/"
    print("Run this command on your local computer:")
    print(f"scp {shlex.quote(ssh_target + ':' + str(archive))} {activity_exports.quote_local_path(target)}")


def status():
    rows, warnings = service.status_rows()
    print_table(["SETTING", "VALUE"], rows)
    for warning in warnings:
        print(warning)


def usage():
    print(
        """Usage:
  xray-activity status
  xray-activity enable
  xray-activity disable
  xray-activity detail-mode [off|all|selected]
  xray-activity detail-clients [list|set CLIENT...|clear]
  xray-activity sync [--quiet]
  xray-activity alerts [LIMIT] [RISK_PREFIX|geoip]
  xray-activity counters [day|hour] [LIMIT]
  xray-activity counters-today [LIMIT]
  xray-activity counters-week [LIMIT]
  xray-activity counters-growth [LIMIT]
  xray-activity errors [LIMIT] [LEVEL]
  xray-activity errors-summary [DAYS]
  xray-activity errors-days [DAYS] [LIMIT] [LEVEL]
  xray-activity error-detail ERROR_ID
  xray-activity raw-logs
  xray-activity raw-log-archives [--plain]
  xray-activity rotate-raw-logs [--due]
  xray-activity backfill CLIENT|all START_DATE END_DATE --dry-run
  xray-activity backfill CLIENT|all START_DATE END_DATE --apply --yes
  xray-activity client NAME [DAYS]
  xray-activity suspicious [DAYS]
  xray-activity geoip-risks [DAYS]
  xray-activity bypass-events [DAYS]
  xray-activity bypass-status
  xray-activity exception-candidates [DAYS] [--plain]
  xray-activity exceptions [--plain]
  xray-activity exception-add VALUE [SOURCE]
  xray-activity exception-delete VALUE
  xray-activity exception-delete-all --yes
  xray-activity blocklist [--plain]
  xray-activity block-candidates CLIENT [DAYS] [REGION] [--plain]
  xray-activity block-add VALUE SOURCE_CLIENT DURATION COMMENT [SOURCE_EVENT_ID]
  xray-activity block-delete VALUE_OR_ID
  xray-activity block-sync
  xray-activity block-stats [--plain]
  xray-activity export NAME START_DATE END_DATE [--path-only]
  xray-activity export-list [--plain]
  xray-activity export-delete ARCHIVE_PATH_OR_NAME
  xray-activity export-delete-all --yes
  xray-activity download-command ARCHIVE_PATH_OR_NAME [SSH_TARGET_OR_USER_HOST] [LOCAL_DIR]
  xray-activity alert-detection [on|off]
  xray-activity geoip-status
  xray-activity retention-overview
  xray-activity retention [DAYS]
  xray-activity cleanup [DAYS] --yes
      Prune detailed events once and compact SQLite. Omit DAYS to use the current setting.
      Counters use their own saved retention. Cleanup leaves both settings unchanged.
  xray-activity alert-retention [DAYS]
  xray-activity counter-retention [DAYS]
  xray-activity error-retention [DAYS]
  xray-activity raw-log-retention access|error [DAYS]
  xray-activity raw-log-rotate-time [HH:MM]
  xray-activity raw-log-timer-sync [--no-systemctl]
  xray-activity risk-limits
  xray-activity risk-limits set BURST_EVENTS BURST_WINDOW_MINUTES UNIQUE_HOSTS UNIQUE_PORTS
  xray-activity geo-list [FILTER]
"""
    )


def _plain_report(report):
    def show(*args):
        report(*(arg for arg in args if arg != "--plain"), plain="--plain" in args)
    return show


def _confirmed(action):
    def run(*args):
        confirmed = args[-1:] == ("--yes",)
        action(*(args[:-1] if confirmed else args), confirmed=confirmed)
    return run


def _retention(label, read, change):
    def run(value=None):
        if value is None:
            print(f"{label}: {read()} days")
        else:
            change(value)
    return run


def raw_log_retention(kind, value=None):
    if value is None:
        print(f"Raw Xray {kind}.log retention: {service.raw_log_retention(kind)} days")
    else:
        set_raw_log_retention(kind, value)


def geo_list(query=""):
    query = query.upper()
    for code in service.available_geoip_codes():
        if not query or query in code:
            print(code)


def _sync():
    sys.exit(sync_activity())


def _rotate(*args):
    sys.exit(rotate_raw_logs(only_if_due="--due" in args))


# command_entry проверяет число аргументов и флаги по arguments.ACTIVITY до root.
# Здесь остаётся только преобразование уже проверенных форм в вызовы сценариев.
ACTIONS = {
    "status": status,
    "enable": enable_activity,
    "disable": disable_activity,
    "detail-mode": detail_mode,
    "detail-clients": detail_clients,
    "sync": _sync,
    "backfill": lambda client, start, end, *modes: backfill_activity(client, start, end, modes),
    "alerts": alert_log,
    "alert-detection": lambda *args: set_alert_detection(*args) if args else print_alert_detection(),
    "geoip-status": print_geoip_status,
    "retention-overview": print_retention_overview,
    "counters": counter_log,
    "counters-today": lambda *args: counter_log("day", *args, days_value="1"),
    "counters-week": lambda *args: counter_log("day", *args, days_value="7"),
    "counters-growth": counter_growth,
    "errors": error_log,
    "errors-summary": error_summary,
    "errors-days": error_log_days,
    "error-detail": error_detail,
    "raw-logs": raw_logs_status,
    "raw-log-archives": _plain_report(raw_log_archives),
    "rotate-raw-logs": _rotate,
    "client": report_client,
    "suspicious": suspicious,
    "geoip-risks": geoip_risk_details,
    "bypass-events": bypass_events,
    "bypass-status": bypass_status,
    "exception-candidates": _plain_report(print_exception_candidates),
    "exceptions": _plain_report(list_exceptions),
    "exception-add": add_exception,
    "exception-delete": delete_exception,
    "exception-delete-all": _confirmed(delete_all_exceptions),
    "blocklist": _plain_report(list_blocklist),
    "block-candidates": _plain_report(print_block_candidates),
    "block-add": add_block,
    "block-delete": delete_block,
    "block-sync": sync_blocklist,
    "block-stats": _plain_report(block_stats),
    "export": lambda name, start, end, *flags: export_client(name, start, end, path_only="--path-only" in flags),
    "export-list": _plain_report(list_exports),
    "export-delete": delete_export,
    "delete-export": delete_export,
    "export-delete-all": _confirmed(delete_all_exports),
    "delete-all-exports": _confirmed(delete_all_exports),
    "download-command": download_command,
    "retention": _retention("Activity retention", service.retention_days, set_retention_days),
    "cleanup": _confirmed(cleanup_activity_data),
    "alert-retention": _retention("Activity alert-log retention", service.alert_retention_days, set_alert_retention_days),
    "counter-retention": _retention("Activity counter retention", service.counter_retention_days, set_counter_retention_days),
    "error-retention": _retention("Xray error event retention", service.error_retention_days, set_error_event_retention_days),
    "raw-log-retention": raw_log_retention,
    "raw-log-rotate-time": raw_log_rotate_time,
    "raw-log-timer-sync": lambda *args: sync_raw_log_timer(no_systemctl="--no-systemctl" in args),
    "risk-limits": lambda *args: risk_limits(*args[1:]),
    "geo-list": geo_list,
}


@command_entry('activity')
def main():
    args = [arg for arg in sys.argv[1:] if arg != "--quiet"]
    command, *values = args or ["status"]
    ACTIONS[command](*values)


if __name__ == "__main__":
    main()
