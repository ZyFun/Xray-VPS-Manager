#!/usr/bin/env python3
import json
import os
import re
import socket
import ssl
import stat
import subprocess
import sys
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from xray_vps_manager.system import units as system_units, unit_sync
from xray_vps_manager.core import clock
from xray_vps_manager.core.errors import StateError
from xray_vps_manager.core import interpreter as manager_interpreter
from xray_vps_manager.core import process as core_process
from xray_vps_manager.core.settings import read_env as read_server_env
from xray_vps_manager.activity import time as activity_time
from xray_vps_manager.clients import diagnostics as client_diagnostics
from xray_vps_manager.db import database as sqlite_database
from xray_vps_manager.db import schema as sqlite_schema
from xray_vps_manager.db.repositories import activity as sqlite_activity
from xray_vps_manager.db.repositories import activity_blocklist as sqlite_blocklist
from xray_vps_manager.db.repositories import bypass as sqlite_bypass
from xray_vps_manager.clients import repository as client_repository
from xray_vps_manager.db.repositories import connections as sqlite_connections
from xray_vps_manager.db.repositories import telegram as sqlite_telegram
from xray_vps_manager.db.repositories import traffic as sqlite_traffic
from xray_vps_manager.traffic import consistency as traffic_consistency
from xray_vps_manager.traffic import history as traffic_history
from xray_vps_manager.xray import blocklist as xray_blocklist
from xray_vps_manager.xray import bypass as bypass_config
from xray_vps_manager.xray import cascade as cascade_config
from xray_vps_manager.xray import torrent
from xray_vps_manager.xray.config import json_field, json_string_field, xhttp_request_target
from xray_vps_manager.caddy import model as caddy_model
from xray_vps_manager.caddy import service as caddy_service
from xray_vps_manager.caddy import sites as caddy_sites

from xray_vps_manager.runner import command_entry, require_root as _require_root

CONFIG_PATH = Path("/usr/local/etc/xray/config.json")
SERVER_ENV_PATH = Path("/usr/local/etc/xray/server.env")
MANAGER_DB_PATH = Path("/usr/local/etc/xray/manager.db")
XRAY_BIN = Path("/usr/local/bin/xray")
XRAY_ASSET_DIR = Path("/usr/local/share/xray")
STATS_SERVER = "127.0.0.1:10085"
WARP_OUTBOUND_TAG = "warp-out"
DIRECT_TAG = "direct"
BLOCKED_TAG = "blocked"
GEOIP_WARNING_PREFIX = "geoip-warning-"
HELPER_SCRIPTS = [
    "/usr/local/sbin/xray-client",
    "/usr/local/sbin/xray-menu",
    "/usr/local/sbin/xray-activity",
    "/usr/local/sbin/xray-traffic-sync",
    "/usr/local/sbin/xray-set-cascade",
    "/usr/local/sbin/xray-set-bypass",
    "/usr/local/sbin/xray-update",
    "/usr/local/sbin/xray-backup",
    "/usr/local/sbin/xray-test",
    "/usr/local/sbin/xray-warp",
    "/usr/local/sbin/xray-telegram",
    "/usr/local/sbin/xray-vps-manager",
    "/usr/local/sbin/xray-manager-update",
]
MANAGER_PACKAGE_DIR = Path("/usr/local/lib/xray-vps-manager/xray_vps_manager")
# Ожидания команд берутся из того же канона, который доставляет units sync.
TRAFFIC_SERVICE_COMMANDS = [line for line in system_units.unit_text("xray-traffic-sync.service").splitlines()
                            if line.startswith("ExecStart=")]
TRAFFIC_SERVICE_STEPS = [line.removeprefix("ExecStart=").lstrip("-") for line in TRAFFIC_SERVICE_COMMANDS]
TELEGRAM_POLLER_SERVICE_COMMAND = next(line for line in system_units.unit_text("xray-telegram-poller.service").splitlines()
                                       if line.startswith("ExecStart="))
TLS_EXPIRY_WARNING_DAYS = 14
GREEN = "\033[32m"
RED = "\033[31m"
YELLOW = "\033[33m"
RESET = "\033[0m"


def color(text, code):
    if not sys.stdout.isatty():
        return text
    return f"{code}{text}{RESET}"


def line_ok(message):
    print(color(f"OK: {message}", GREEN))


def line_warn(message):
    print(color(f"WARN: {message}", YELLOW))


def line_fail(message):
    print(color(f"FAIL: {message}", RED))


def compact_output(result):
    detail = (result.stderr or result.stdout or f"exit code {result.returncode}").strip()
    return "\n".join(detail.splitlines()[:8])


def run(command, timeout=20, env=None):
    return subprocess.run(
        command,
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        env=env,
    )


def run_ok(command, timeout=20, env=None):
    result = run(command, timeout=timeout, env=env)
    if result.returncode != 0:
        raise RuntimeError(compact_output(result))
    return result.stdout.strip() or " ".join(command)


def load_json(path):
    if not path.exists():
        raise RuntimeError(f"not found: {path}")
    try:
        return json.loads(path.read_text())
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{path} is not valid JSON: {exc}")


def parse_xray_version(output):
    match = re.search(r"(\d+(?:\.\d+){1,3})", output or "")
    return match.group(1) if match else ""


def is_active(unit):
    result = run(["systemctl", "is-active", unit], timeout=10)
    return result.returncode == 0 and result.stdout.strip() == "active"


def check_tcp(host, port, timeout=2):
    with socket.create_connection((host, port), timeout=timeout):
        return True


def reality_inbounds(config):
    return [
        inbound
        for inbound in config.get("inbounds", [])
        if inbound.get("protocol") == "vless"
        and inbound.get("streamSettings", {}).get("security") == "reality"
    ]


def vless_inbounds(config):
    return [inbound for inbound in config.get("inbounds", []) if inbound.get("protocol") == "vless"]


def trojan_inbounds(config):
    return [
        inbound
        for inbound in config.get("inbounds", [])
        if inbound.get("protocol") == "trojan"
        and inbound_tag(inbound).startswith("trojan-tls")
    ]


def managed_connection_inbounds(config):
    return vless_inbounds(config) + trojan_inbounds(config)


def inbound_tag(inbound):
    return inbound.get("tag") or "vless-reality"


def clients(inbound):
    if inbound.get("protocol") == "trojan":
        return inbound.get("settings", {}).get("clients", [])
    return inbound.get("settings", {}).get("clients", [])


def client_name(email):
    if "|created=" in email:
        return email.split("|created=", 1)[0]
    return email


def routing_rules(config):
    return config.get("routing", {}).get("rules", [])


def rule_values(rule, key):
    value = rule.get(key, [])
    if isinstance(value, str):
        return [value]
    return value if isinstance(value, list) else []


class Diagnostics:
    def __init__(self):
        self.context = {}
        self.failures = []
        self.warnings = []

    def check(self, label, func, fatal=True):
        try:
            detail = func()
            line_ok(detail or label)
        except Exception as exc:
            message = f"{label}: {exc}"
            if fatal:
                self.failures.append(message)
                line_fail(message)
            else:
                self.warnings.append(message)
                line_warn(message)

    def summary(self):
        print()
        if self.failures:
            line_fail(f"Diagnostics failed: {len(self.failures)} critical issue(s), {len(self.warnings)} warning(s).")
            return 1
        if self.warnings:
            line_warn(f"Diagnostics finished with {len(self.warnings)} warning(s), no critical failures.")
            return 0
        line_ok("All diagnostics passed.")
        return 0


def check_root():
    _require_root(error_type=RuntimeError, message="run xray-test as root")
    return "root privileges"


def check_xray_binary(diag):
    if not XRAY_BIN.exists():
        raise RuntimeError(f"not found: {XRAY_BIN}")
    result = run([str(XRAY_BIN), "version"], timeout=10)
    if result.returncode != 0:
        raise RuntimeError(compact_output(result))
    version = parse_xray_version(result.stdout.splitlines()[0] if result.stdout else "")
    if not version:
        raise RuntimeError("could not parse Xray version")
    diag.context["xray_version"] = version
    return f"{XRAY_BIN} version {version}"


def check_assets():
    missing = [name for name in ("geoip.dat", "geosite.dat") if not (XRAY_ASSET_DIR / name).exists()]
    if missing:
        raise RuntimeError("missing " + ", ".join(missing))
    return "geoip.dat and geosite.dat exist"


def check_helpers():
    missing = []
    for path in HELPER_SCRIPTS:
        item = Path(path)
        if not item.exists() or not os.access(item, os.X_OK):
            missing.append(path)
    if missing:
        raise RuntimeError("missing or not executable: " + ", ".join(missing))
    return "helper scripts are installed and executable"


def helper_paths():
    return [Path(path) for path in HELPER_SCRIPTS]


def helper_interpreter_command():
    """argv of the wrappers' interpreter from the first installed helper's shebang; python3 when there is none."""
    return manager_interpreter.wrappers_command(helper_paths())


def check_helper_interpreter():
    check = manager_interpreter.check_wrappers(helper_paths())
    version_text = manager_interpreter.format_version(check.probe.version) if check.probe else "unknown"
    if check.problem == manager_interpreter.WRAPPERS_NOT_INSTALLED:
        raise RuntimeError("no helper scripts installed")
    if check.problem == manager_interpreter.WRAPPERS_MIXED:
        detail = "; ".join(f"{line or 'no shebang'}: {', '.join(names)}" for line, names in sorted(check.shebangs.items()))
        raise RuntimeError(f"helper scripts use different interpreters: {detail}")
    if check.problem == manager_interpreter.WRAPPERS_NO_SHEBANG:
        raise RuntimeError(f"helper scripts have no shebang: {check.line!r}")
    if check.problem == manager_interpreter.WRAPPERS_ENV:
        raise RuntimeError(
            f"helper scripts use '{check.line}' (Python {version_text}) instead of an absolute path to Python >= 3.12; "
            "install Python >= 3.12 next to the system python3 if it is missing and run xray-manager-update --update --force"
        )
    if check.problem == manager_interpreter.WRAPPERS_NOT_RUNNING:
        raise RuntimeError(f"helper interpreter {check.interpreter} does not run")
    if check.problem == manager_interpreter.WRAPPERS_OLD:
        raise RuntimeError(f"helper interpreter {check.interpreter} is Python {version_text}, Python >= 3.12 is required")
    if check.problem == manager_interpreter.WRAPPERS_MISSING_MODULES:
        raise RuntimeError(
            f"helper interpreter {check.interpreter} (Python {version_text}) lacks modules: {', '.join(check.probe.missing)}"
        )
    return f"helper scripts use {check.interpreter} (Python {version_text})"


def check_helper_syntax():
    env = os.environ.copy()
    env["PYTHONPYCACHEPREFIX"] = "/tmp/xray-test-pycache"
    run_ok([*helper_interpreter_command(), "-m", "py_compile", *HELPER_SCRIPTS], timeout=30, env=env)
    return "helper Python scripts compile"


def check_manager_package():
    if not MANAGER_PACKAGE_DIR.is_dir():
        raise RuntimeError(f"manager package not installed: {MANAGER_PACKAGE_DIR}")
    files = manager_package_python_files()
    if not files:
        raise RuntimeError(f"manager package has no Python files: {MANAGER_PACKAGE_DIR}")
    env = os.environ.copy()
    env["PYTHONPYCACHEPREFIX"] = "/tmp/xray-test-pycache"
    run_ok([*helper_interpreter_command(), "-m", "py_compile", *files], timeout=60, env=env)
    return f"manager Python package installed and compiles: {len(files)} files"


def manager_package_python_files():
    return sorted(
        str(path)
        for path in MANAGER_PACKAGE_DIR.rglob("*.py")
        if not path.name.startswith("._")
    )


def check_config_json(diag):
    config = load_json(CONFIG_PATH)
    diag.context["config"] = config
    return f"{CONFIG_PATH} parsed"


def check_client_db(diag):
    connection = sqlite_connection()
    try:
        db = {
            "connections": sqlite_connections.list_connections(connection),
            "clients": client_repository.list_clients(connection),
        }
    finally:
        connection.close()
    diag.context["client_db"] = db
    diag.context["client_db_source"] = "SQLite"
    return f"{MANAGER_DB_PATH} clients loaded from SQLite"


def check_traffic_db(diag):
    connection = sqlite_connection()
    try:
        diag.context["traffic_db"] = {"clients": sqlite_traffic.list_traffic_entries(connection)}
    finally:
        connection.close()
    diag.context["traffic_db_source"] = "SQLite"
    return f"{MANAGER_DB_PATH} traffic loaded from SQLite"


def check_activity_exceptions_db(diag):
    connection = sqlite_connection()
    try:
        diag.context["activity_exceptions_db"] = {"items": sqlite_activity.list_exceptions(connection)}
    finally:
        connection.close()
    return f"{MANAGER_DB_PATH} activity exceptions loaded from SQLite"


def check_activity_blocklist_db(diag):
    connection = sqlite_connection()
    try:
        items = sqlite_blocklist.list_blocks(connection)
        stats = sqlite_blocklist.list_hit_stats(connection)
    finally:
        connection.close()
    diag.context["activity_blocklist_db"] = {"items": items, "stats": stats}
    return f"{MANAGER_DB_PATH} activity blocklist loaded from SQLite: entries={len(items)}, stats={len(stats)}"


def check_telegram_bot_db(diag):
    connection = sqlite_connection()
    try:
        db = sqlite_telegram_settings_db(connection)
    finally:
        connection.close()
    if not isinstance(db, dict):
        raise RuntimeError("Telegram settings must contain an object")
    mode = db.get("routeMode", "direct")
    if mode not in ("direct", "cascade"):
        raise RuntimeError("Telegram routeMode must be direct or cascade")
    if not isinstance(db.get("botName", "Vireika"), str):
        raise RuntimeError("Telegram botName must be a string")
    if not isinstance(db.get("paymentAmount", ""), str):
        raise RuntimeError("Telegram paymentAmount must be a string")
    if not isinstance(db.get("paymentTotalAmount", ""), str):
        raise RuntimeError("Telegram paymentTotalAmount must be a string")
    if not isinstance(db.get("paymentDomainAnnualAmount", ""), str):
        raise RuntimeError("Telegram paymentDomainAnnualAmount must be a string")
    if db.get("paymentCurrency", "₽") not in ("₽", "$", "€"):
        raise RuntimeError("Telegram paymentCurrency must be ₽, $, or €")
    if db.get("paymentRoundingMode", "none") not in ("none", "step"):
        raise RuntimeError("Telegram paymentRoundingMode must be none or step")
    if not isinstance(db.get("paymentRoundingStep", "10"), str):
        raise RuntimeError("Telegram paymentRoundingStep must be a string")
    if db.get("paymentTransferMethod", "none") not in ("none", "phone", "card", "bank-account"):
        raise RuntimeError("Telegram paymentTransferMethod must be none, phone, card, or bank-account")
    for key in ("paymentPhone", "paymentBank", "paymentCard", "paymentBankAccount"):
        if not isinstance(db.get(key, ""), str):
            raise RuntimeError(f"Telegram {key} must be a string")
    if not isinstance(db.get("clientSubscriptions", {}), dict):
        raise RuntimeError("Telegram clientSubscriptions must be an object")
    if not isinstance(db.get("clientSubscriptionState", {}), dict):
        raise RuntimeError("Telegram clientSubscriptionState must be an object")
    if not isinstance(db.get("dailySummaryState", {}), dict):
        raise RuntimeError("Telegram dailySummaryState must be an object")
    if not isinstance(db.get("adminState", {}), dict):
        raise RuntimeError("Telegram adminState must be an object")
    diag.context["telegram_bot_db"] = db
    return f"{MANAGER_DB_PATH} Telegram settings loaded from SQLite"


def sqlite_connection():
    if not MANAGER_DB_PATH.exists():
        raise RuntimeError(f"not found: {MANAGER_DB_PATH}")
    return sqlite_database.open_database(MANAGER_DB_PATH, initialize=False)


def sqlite_telegram_settings_db(connection):
    db = {
        "routeMode": "direct",
        "botName": "Vireika",
        "paymentAmount": "",
        "paymentTotalAmount": "",
        "paymentDomainAnnualAmount": "",
        "paymentCurrency": "₽",
        "paymentRoundingMode": "none",
        "paymentRoundingStep": "10",
        "paymentTransferMethod": "none",
        "paymentPhone": "",
        "paymentBank": "",
        "paymentCard": "",
        "paymentBankAccount": "",
        "clientSubscriptions": {},
        "clientSubscriptionState": {},
        "dailySummaryState": {},
        "adminState": {},
    }
    for key, value in sqlite_telegram.list_settings(connection).items():
        db[key] = value
    for item in sqlite_telegram.list_subscriptions(connection):
        chat_id = str(item.get("chatId") or "")
        if chat_id:
            db["clientSubscriptions"][chat_id] = {
                "clientId": item.get("clientUuid", ""),
                "client": item.get("clientName", ""),
            }
    return db


def table_count(connection, table):
    return int(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])


def table_values(connection, table, column):
    rows = connection.execute(f"SELECT {column} FROM {table}").fetchall()
    return {str(row[column]) for row in rows}


def check_sqlite_database(diag, full_integrity=False):
    if not MANAGER_DB_PATH.exists():
        raise RuntimeError(f"not found: {MANAGER_DB_PATH}. {sqlite_database.DATABASE_RECOVERY_HINT}")

    try:
        connection = sqlite_database.open_database(MANAGER_DB_PATH, initialize=False)
    except StateError as exc:
        if exc.hint:
            raise RuntimeError(f"{exc}. {exc.hint}") from exc
        raise
    try:
        quick_check_status = "skipped; run xray-test --all for full SQLite integrity scan"
        if full_integrity:
            quick_check = sqlite_database.quick_check(connection)
            if quick_check != "ok":
                raise RuntimeError(f"PRAGMA quick_check returned: {quick_check}")
            quick_check_status = "ok"

        version = sqlite_schema.schema_version(connection)
        if version != sqlite_schema.CURRENT_SCHEMA_VERSION:
            raise RuntimeError(f"schema version {version}, expected {sqlite_schema.CURRENT_SCHEMA_VERSION}")

        # `-wal`/`-shm` рядом с базой — норма для WAL (VIREI-245); откатный журнал в нём остаться не должен.
        journal = sqlite_database.journal_mode(connection)
        journal_warnings = []
        if journal != "wal":
            journal_warnings.append(f"journal_mode={journal}, expected wal")
        leftover_journal = Path(f"{MANAGER_DB_PATH}-journal")
        if leftover_journal.exists():
            journal_warnings.append(f"leftover rollback journal {leftover_journal}")

        counts = {
            "connections": table_count(connection, "reality_connections"),
            "clients": table_count(connection, "clients"),
            "traffic": table_count(connection, "traffic_totals"),
            "activityEvents": table_count(connection, "activity_events"),
            "activityAlerts": table_count(connection, "activity_alert_events"),
            "activityCounters": table_count(connection, "activity_client_counters"),
            "activityExceptions": table_count(connection, "activity_exceptions"),
            "activityBlocklist": table_count(connection, "activity_blocklist"),
            "activityBlocklistHits": table_count(connection, "activity_blocklist_hits"),
            "bypassRoutes": table_count(connection, "bypass_routes"),
            "xrayErrors": table_count(connection, "xray_error_events"),
            "telegramSubscriptions": table_count(connection, "telegram_subscriptions"),
        }
        diag.context["sqlite_counts"] = counts
        issues = sqlite_alignment_issues(diag, connection)
        if issues:
            raise RuntimeError("; ".join(issues[:8]))

        count_text = ", ".join(f"{key}={value}" for key, value in counts.items())
        detail = (
            f"{MANAGER_DB_PATH} schema={version}, journal={journal}, quick_check={quick_check_status}, "
            f"{count_text}"
        )
        if journal_warnings:
            raise RuntimeError(f"{'; '.join(journal_warnings)}; {detail}")
        return detail
    finally:
        connection.close()


def sqlite_alignment_issues(diag, connection):
    issues = []

    client_db = diag.context.get("client_db", {})
    clients_section = client_db.get("clients", {}) if isinstance(client_db.get("clients", {}), dict) else {}
    connections_section = client_db.get("connections", {}) if isinstance(client_db.get("connections", {}), dict) else {}
    for name, entry in clients_section.items():
        if not isinstance(entry, dict):
            issues.append(f"SQLite client record is invalid: {name}")
            continue
        connection_tag = str(entry.get("connection") or "").strip()
        if connection_tag and connection_tag not in connections_section:
            issues.append(f"SQLite client has missing connection: {name} -> {connection_tag}")

    sqlite_clients = table_values(connection, "clients", "name")
    sqlite_traffic = table_values(connection, "traffic_totals", "client_name")
    stale_traffic = sqlite_traffic - sqlite_clients
    if stale_traffic:
        issues.append(format_set_difference("SQLite traffic has unknown clients", set(), stale_traffic))

    sqlite_subscriptions = {
        value
        for value in table_values(connection, "telegram_subscriptions", "client_name")
        if value
    }
    stale_subscriptions = sqlite_subscriptions - sqlite_clients
    if stale_subscriptions:
        issues.append(format_set_difference("SQLite Telegram subscriptions have unknown clients", set(), stale_subscriptions))

    return [issue for issue in issues if issue]


def format_set_difference(label, expected, actual):
    missing = sorted(expected - actual)
    extra = sorted(actual - expected)
    parts = []
    if missing:
        parts.append("missing: " + ", ".join(missing[:8]))
    if extra:
        parts.append("extra: " + ", ".join(extra[:8]))
    return f"{label} ({'; '.join(parts)})" if parts else ""


def check_server_env(diag):
    values = read_server_env(SERVER_ENV_PATH, strict=True, require_exists=True)
    diag.context["server_env"] = values
    missing = [key for key in ("SERVER_ADDR", "SERVER_NAME", "PORT", "REALITY_SNI", "REALITY_DEST", "FINGERPRINT") if key not in values]
    if missing:
        raise RuntimeError("missing keys: " + ", ".join(missing))
    if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,64}", values.get("SERVER_NAME", "")):
        raise RuntimeError("SERVER_NAME must be 1-64 chars: A-Z a-z 0-9 _ . @ -")
    if values.get("REALITY_SNI") and values.get("REALITY_DEST") != f"{values['REALITY_SNI']}:443":
        raise RuntimeError("REALITY_DEST must be REALITY_SNI:443")
    return f"{SERVER_ENV_PATH} parsed"


def check_manager_timezone(diag):
    env = diag.context.get("server_env", {})
    result = clock.manager_timezone(env)
    if not result.valid:
        raise RuntimeError(result.label)
    if not result.name:
        raw_name = (env.get("MANAGER_TIMEZONE") or "").strip()
        if raw_name:
            raise RuntimeError(
                f"MANAGER_TIMEZONE alias {raw_name!r} is written into timer OnCalendar; "
                "use xray-client set-timezone server"
            )
        return "MANAGER_TIMEZONE uses server local time"
    return f"MANAGER_TIMEZONE={result.name}"


def check_reality_inbounds(diag):
    config = diag.context["config"]
    inbounds = reality_inbounds(config)
    if not inbounds:
        raise RuntimeError("VLESS Reality inbound not found")

    seen_tags = set()
    seen_ports = set()
    summary = []
    for inbound in inbounds:
        tag = inbound_tag(inbound)
        names = set()
        if tag in seen_tags:
            raise RuntimeError(f"duplicate inbound tag: {tag}")
        seen_tags.add(tag)

        try:
            port = int(inbound.get("port", 0))
        except (TypeError, ValueError):
            raise RuntimeError(f"{tag}: invalid port")
        if port < 1 or port > 65535:
            raise RuntimeError(f"{tag}: invalid port {port}")
        if port in seen_ports:
            raise RuntimeError(f"duplicate Reality port: {port}")
        seen_ports.add(port)

        reality = inbound.get("streamSettings", {}).get("realitySettings", {})
        sni = (reality.get("serverNames") or [""])[0]
        dest = reality.get("dest", "")
        private_key = reality.get("privateKey", "")
        short_ids = reality.get("shortIds", [])
        if not sni or not dest or not private_key or not short_ids:
            raise RuntimeError(f"{tag}: incomplete Reality settings")
        if dest != f"{sni}:443":
            raise RuntimeError(f"{tag}: Reality dest must be SNI:443, got {dest}")
        stream = inbound.get("streamSettings", {})
        network = (stream.get("network") or "tcp").lower()
        if network not in ("tcp", "grpc", "xhttp"):
            raise RuntimeError(f"{tag}: unsupported Reality transport: {network}")
        if network == "grpc" and "serviceName" not in (stream.get("grpcSettings") or {}):
            raise RuntimeError(f"{tag}: grpcSettings.serviceName is required")
        if network == "xhttp":
            xhttp = stream.get("xhttpSettings") or {}
            if not xhttp.get("path") or not xhttp.get("mode"):
                raise RuntimeError(f"{tag}: xhttpSettings.path and mode are required")

        for client in clients(inbound):
            client_id = client.get("id", "")
            email = client.get("email", "")
            if not re.fullmatch(r"[0-9a-fA-F-]{36}", client_id):
                raise RuntimeError(f"{tag}: client has invalid UUID")
            if not email:
                raise RuntimeError(f"{tag}: client has empty email")
            if network == "tcp" and client.get("flow") != "xtls-rprx-vision":
                raise RuntimeError(f"{tag}: TCP Vision client has invalid flow")
            if network != "tcp" and client.get("flow"):
                raise RuntimeError(f"{tag}: {network} client must not use Vision flow")
            name = client_name(email)
            if name in names:
                raise RuntimeError(f"{tag}: duplicate active client name: {name}")
            names.add(name)
        summary.append(f"{tag}:{port}")

    diag.context["reality_inbounds"] = inbounds
    diag.context["reality_tags"] = seen_tags
    diag.context["reality_ports"] = sorted(seen_ports)
    return "Reality connections OK: " + ", ".join(summary)


def check_duplicate_active_client_names(diag):
    rows = client_diagnostics.active_managed_client_rows(
        managed_connection_inbounds(diag.context.get("config", {}))
    )
    cross_protocol = client_diagnostics.cross_protocol_duplicate_rows(rows)
    client_db = diag.context.get("client_db", {})
    db_clients = client_db.get("clients", {}) if isinstance(client_db.get("clients", {}), dict) else {}
    issues = client_diagnostics.duplicate_active_client_name_issues(rows, db_clients)
    if issues:
        raise RuntimeError("; ".join(issues[:8]))
    if not cross_protocol:
        return "Active VLESS/Trojan duplicate client names OK: none"
    summary = []
    for name, rows in sorted(cross_protocol.items()):
        tags = ", ".join(f"{row['connection']}:{row['protocol']}" for row in rows)
        summary.append(f"{name} ({tags})")
    return "Active VLESS/Trojan duplicate client names OK: " + "; ".join(summary[:8])


def check_reality_ports(diag):
    ports = diag.context.get("reality_ports", [])
    for port in ports:
        check_tcp("127.0.0.1", port)
    return "Reality TCP ports accept local connections: " + ", ".join(str(port) for port in ports)


def check_config_test():
    run_ok([str(XRAY_BIN), "run", "-test", "-config", str(CONFIG_PATH)], timeout=30)
    return "Xray configuration OK"


def check_xray_service():
    if not is_active("xray"):
        raise RuntimeError("xray.service is not active")
    return "xray.service active"


def check_stats_config(diag):
    config = diag.context["config"]
    services = config.get("api", {}).get("services", [])
    if "StatsService" not in services:
        raise RuntimeError("api.services must include StatsService")
    if not isinstance(config.get("stats"), dict):
        raise RuntimeError("stats object is missing")
    level0 = config.get("policy", {}).get("levels", {}).get("0", {})
    if level0.get("statsUserUplink") is not True or level0.get("statsUserDownlink") is not True:
        raise RuntimeError("policy.levels.0 must enable user traffic stats")
    if not any(item.get("tag") == "api" for item in config.get("inbounds", [])):
        raise RuntimeError("api inbound is missing")
    api_rule = any("api" in rule_values(rule, "inboundTag") and rule.get("outboundTag") == "api" for rule in routing_rules(config))
    if not api_rule:
        raise RuntimeError("routing rule for api inbound is missing")
    return "Stats API config is enabled"


def check_stats_runtime():
    run_ok([str(XRAY_BIN), "api", "statsquery", f"--server={STATS_SERVER}", "-pattern", "user>>>"], timeout=10)
    return f"Stats API responds on {STATS_SERVER}"


def check_unit_drift():
    changed = unit_sync.sync_units(check=True)
    if changed:
        raise RuntimeError("systemd units differ from canonical files: " + ", ".join(changed)
                           + "; run xray-vps-manager units sync --check")
    return "systemd unit files match canonical texts"


def check_timers():
    inactive = [
        unit
        for unit in ("xray-traffic-sync.timer", "xray-raw-log-rotate.timer", "xray-client-expire.timer")
        if not is_active(unit)
    ]
    if inactive:
        raise RuntimeError("inactive timers: " + ", ".join(inactive))
    return "traffic, raw-log rotation, and expiry timers active"


def check_traffic_sync_service():
    present = {argv for argv, _ in core_process.systemd_exec_commands("xray-traffic-sync.service")}
    missing = [f"ExecStart=-{step}" for step in TRAFFIC_SERVICE_STEPS if step not in present]
    if missing:
        raise RuntimeError("missing service command(s): " + ", ".join(missing))
    return "xray-traffic-sync.service runs traffic sync, activity sync, Telegram notifications, limits, expiry checks, and daily summaries"


def check_traffic_sync_step_independence():
    # Unit до VIREI-69: шаг без префикса "-" (ignore_errors=no) прерывает цепочку ExecStart при ошибке.
    # Повторы без сброса ExecStart= в drop-in сохраняются: любое выполнение шага без "-" делает цепочку зависимой.
    # Посторонняя команда без "-" (из drop-in) тоже обрывает цепочку, если после неё есть другие команды (69-R03).
    commands = core_process.systemd_exec_commands("xray-traffic-sync.service")
    stopping = {argv for argv, ignore_errors in commands if not ignore_errors}
    dependent = [f"ExecStart={step}" for step in TRAFFIC_SERVICE_STEPS if step in stopping]
    foreign = []
    for argv, ignore_errors in commands[:-1]:
        line = f"ExecStart={argv}"
        if not ignore_errors and argv not in TRAFFIC_SERVICE_STEPS and line not in foreign:
            foreign.append(line)
    if dependent or foreign:
        problems = []
        if dependent:
            problems.append(
                f"steps without '-' prefix: {len(dependent)} of {len(TRAFFIC_SERVICE_STEPS)}: " + ", ".join(dependent)
            )
        if foreign:
            problems.append("other commands without '-' prefix before later steps: " + ", ".join(foreign))
        raise RuntimeError(
            "; ".join(problems) + " (a failed command stops the remaining ones; update the unit to ExecStart=-…)"
        )
    return "xray-traffic-sync.service steps are independent (ExecStart=-)"


def check_telegram_poller_service():
    result = run(["systemctl", "cat", "xray-telegram-poller.service"], timeout=10)
    if result.returncode != 0:
        raise RuntimeError(compact_output(result))
    if TELEGRAM_POLLER_SERVICE_COMMAND not in result.stdout:
        raise RuntimeError("missing service command: " + TELEGRAM_POLLER_SERVICE_COMMAND)
    if not is_active("xray-telegram-poller.service"):
        raise RuntimeError("xray-telegram-poller.service is not active")
    return "xray-telegram-poller.service active for Telegram user long polling"


def check_traffic_sync_runtime():
    run_ok(["/usr/local/sbin/xray-traffic-sync", "--quiet"], timeout=15)
    return "xray-traffic-sync runs successfully"


def check_activity_runtime():
    run_ok(["/usr/local/sbin/xray-activity", "status"], timeout=20)
    return "xray-activity status runs successfully"


def check_telegram_runtime():
    run_ok(["/usr/local/sbin/xray-telegram", "status"], timeout=20)
    return "xray-telegram status runs successfully"


def check_client_list_runtime():
    run_ok(["/usr/local/sbin/xray-client", "list"], timeout=20)
    return "xray-client list runs successfully"


def check_client_db_alignment(diag):
    db = diag.context.get("client_db", {})
    inbounds = managed_connection_inbounds(diag.context.get("config", {}))
    known_tags = {inbound_tag(inbound) for inbound in inbounds}
    active_names = set()
    for inbound in inbounds:
        for client in clients(inbound):
            active_names.add(client_name(client.get("email", "")))

    problems = []
    for name, entry in db.get("clients", {}).items():
        connection = entry.get("connection", "")
        if connection and connection not in known_tags:
            problems.append(f"{name}: unknown connection {connection}")
        if entry.get("enabled") is not False and name not in active_names:
            problems.append(f"{name}: enabled in SQLite but absent from config")
    if problems:
        raise RuntimeError("; ".join(problems[:8]))
    source = diag.context.get("client_db_source", "SQLite")
    return f"{source} matches active managed connections"


def check_traffic_db_alignment(diag):
    client_names = set(diag.context.get("client_db", {}).get("clients", {}).keys())
    traffic_names = set(diag.context.get("traffic_db", {}).get("clients", {}).keys())
    stale = sorted(traffic_names - client_names)
    diag.context["stale_traffic_clients"] = stale
    if stale:
        source = diag.context.get("traffic_db_source", "SQLite")
        raise RuntimeError(f"{source} has stale clients: " + ", ".join(stale[:8]))
    source = diag.context.get("traffic_db_source", "SQLite")
    return f"{source} client rows are known"


def manager_timezone(diag):
    return clock.manager_timezone(diag.context.get("server_env", {})).tz


def parse_datetime(value):
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def access_expired(entry, now):
    expires_at = parse_datetime(entry.get("expiresAt", ""))
    if expires_at is None:
        return False
    return now >= expires_at.astimezone(now.tzinfo)


def check_traffic_history_consistency(diag):
    client_db = diag.context.get("client_db", {})
    traffic_db = diag.context.get("traffic_db", {})
    today = clock.today(manager_timezone(diag))
    cutoff = clock.subtract_months(today, traffic_history.HISTORY_RETENTION_MONTHS)
    gaps = traffic_consistency.retained_history_gaps(
        traffic_db,
        client_db.get("clients", {}),
        cutoff,
    )
    if gaps:
        details = ", ".join(f"{gap.name}: missing {gap.missing_total} bytes" for gap in gaps[:8])
        raise RuntimeError("traffic history is behind retained totals: " + details)
    return "traffic history matches retained totals"


def traffic_limit_status(client_entry, traffic_entry, now):
    limit = client_entry.get("trafficLimit")
    if not isinstance(limit, dict):
        return None
    period = limit.get("period")
    try:
        limit_bytes = int(limit.get("bytes", 0) or 0)
    except (TypeError, ValueError):
        return None
    if period not in ("daily", "monthly") or limit_bytes <= 0:
        return None

    if period == "daily":
        period_key = now.date().isoformat()
        used = sum(traffic_history.day_total(traffic_entry, now.date()))
    else:
        period_key = now.strftime("%Y-%m")
        used = sum(traffic_history.month_total(traffic_entry, period_key))
    return {
        "periodKey": period_key,
        "limitBytes": limit_bytes,
        "usedBytes": used,
        "exceeded": used >= limit_bytes,
    }


def check_traffic_limit_reset_state(diag):
    client_db = diag.context.get("client_db", {})
    traffic_db = diag.context.get("traffic_db", {})
    traffic_clients = traffic_db.get("clients", {})
    now = clock.now().astimezone(manager_timezone(diag)).replace(microsecond=0)
    stale = []

    for name, entry in client_db.get("clients", {}).items():
        if entry.get("enabled") is not False or entry.get("disabledReason") != "traffic-limit":
            continue
        status = traffic_limit_status(entry, traffic_clients.get(name, {}), now)
        if not status or status["exceeded"] or access_expired(entry, now):
            continue
        exceeded_period = entry.get("trafficLimitExceededPeriod", "")
        if exceeded_period and exceeded_period == status["periodKey"]:
            continue
        stale.append(f"{name}: current period {status['periodKey']} uses {status['usedBytes']} of {status['limitBytes']} bytes")

    if stale:
        raise RuntimeError("traffic-limit clients are eligible for auto re-enable: " + "; ".join(stale[:8]))
    return "traffic-limit reset state OK"


def check_torrent_policy(diag):
    policy = torrent.policy(diag.context["config"])
    if policy is torrent.TorrentPolicy.MANAGED:
        return "BitTorrent traffic is blocked"
    if policy is torrent.TorrentPolicy.CUSTOM:
        return "BitTorrent traffic is blocked by custom routing rules"
    if policy is torrent.TorrentPolicy.PARTIAL:
        return "BitTorrent traffic has selective restrictions"
    return "BitTorrent traffic is allowed by current settings"


def _has_vless_endpoint(outbound):
    settings = json_field(outbound, "settings")
    server = settings
    if json_field(settings, "address") is None:
        vnext = json_field(settings, "vnext")
        server = vnext[0] if isinstance(vnext, list) and vnext else None
    return bool(json_field(server, "address") and json_field(server, "port"))


def check_cascade_config(diag):
    config = diag.context["config"]
    outbounds = cascade_config.cascade_outbounds(config)
    if not outbounds:
        return "Cascade outbound is not configured"
    tags = {item.get("tag") for item in outbounds}
    for outbound in outbounds:
        tag = outbound.get("tag") or "cascade-unknown"
        if outbound.get("protocol") != "vless":
            raise RuntimeError(f"{tag} must use protocol=vless")
        if not _has_vless_endpoint(outbound):
            raise RuntimeError(f"{tag} has incomplete vnext settings")
    active = cascade_config.active_cascade_tag(config)
    catchall = cascade_config.current_catchall_tag(config)
    if cascade_config.is_cascade_tag(catchall) and catchall not in tags:
        raise RuntimeError(f"active cascade route points to missing outbound: {catchall}")
    if active:
        return f"Cascade config is present; active route: {active}; deep network test remains in Cascade menu"
    return f"Cascade config is present but not active; configured: {len(outbounds)}"


def check_warp_config(diag):
    config = diag.context["config"]
    outbound = next((item for item in config.get("outbounds", []) if item.get("tag") == WARP_OUTBOUND_TAG), None)
    if not outbound:
        if any(rule.get("outboundTag") == WARP_OUTBOUND_TAG for rule in routing_rules(config)):
            raise RuntimeError("WARP rule points to missing outbound: warp-out")
        return "WARP outbound is not configured"
    if outbound.get("protocol") != "wireguard":
        raise RuntimeError("warp-out must use protocol=wireguard")
    settings = outbound.get("settings", {})
    if not settings.get("secretKey") or not settings.get("address") or not settings.get("peers"):
        raise RuntimeError("warp-out has incomplete WireGuard settings")
    peer = settings.get("peers", [{}])[0]
    if not peer.get("endpoint") or not peer.get("publicKey"):
        raise RuntimeError("warp-out peer must include endpoint and publicKey")
    if cascade_config.effective_catchall_tag(config) == WARP_OUTBOUND_TAG:
        return "WARP config is present and enabled as catch-all"
    return "WARP config is present but disabled"


def is_geoip_warning_tag(tag):
    return str(tag or "").startswith(GEOIP_WARNING_PREFIX)


def _bypass_routes_snapshot(diag):
    if "bypass_routes" not in diag.context:
        connection = sqlite_connection()
        try:
            diag.context["bypass_routes"] = sqlite_bypass.list_routes(connection)
        finally:
            connection.close()
    return diag.context["bypass_routes"]


def _has_active_bypass_marker(diag, region):
    routes = _bypass_routes_snapshot(diag)
    owner = bypass_config.enabled_route_for_region(routes, region)
    return owner is not None and bypass_config.target_warning_matches_bypass(
        diag.context["config"], routes, owner["tag"], region, "",
    )


def check_geoip_warning_routing(diag):
    config = diag.context["config"]
    env = diag.context.get("server_env", {})
    old_code = (env.get("ACTIVITY_GEOIP_WARNING_CODE") or "").strip()
    code = (env.get("ACTIVITY_XRAY_GEOIP_WARNING_CODE") or "").strip().upper()
    outbound_tags = {
        tag for item in json_field(config, "outbounds") or ()
        if is_geoip_warning_tag(tag := json_string_field(item, "tag"))
    }
    rules = bypass_config.effective_routing_field(config, "rules") or []
    rule_tags = {
        tag for rule in rules if is_geoip_warning_tag(tag := json_string_field(rule, "outboundTag"))
    }

    if old_code:
        raise RuntimeError("old ACTIVITY_GEOIP_WARNING_CODE is still present in server.env")
    if not code and not outbound_tags and not rule_tags:
        return "GeoIP routing warnings are disabled"
    expected_tag = f"{GEOIP_WARNING_PREFIX}{code}"
    if code and (expected_tag not in outbound_tags or not any(
        bypass_config.is_geoip_warning_rule_for_region(rule, code) for rule in rules
    )):
        raise RuntimeError(
            f"ACTIVITY_XRAY_GEOIP_WARNING_CODE={code}, но маршрут/outbound отсутствует — включите GeoIP routing заново"
        )
    strategy = bypass_config.effective_routing_field(config, "domainStrategy", "")
    if strategy != "IPOnDemand":
        raise RuntimeError(f"GeoIP warning routing requires routing.domainStrategy=IPOnDemand, got {strategy or 'empty'}")
    uses_warp = bypass_config.ordinary_warning_uses_warp(config)
    needs_routes = any(bypass_config.is_bypass_tag(json_string_field(item, "tag"))
                       for item in json_field(config, "outbounds") or ())
    routes = _bypass_routes_snapshot(diag) if needs_routes else {}
    confirmed = set()
    for tag in bypass_config.warning_tags(config):
        marker = bypass_config.diagnostic_outbound_by_tag(config, tag)
        if not uses_warp and tag == expected_tag and not bypass_config.is_shared_warp_marker(marker):
            continue
        try:
            region = bypass_config.region_from_geoip_warning_tag(tag)
        except ValueError:
            continue
        owner = bypass_config.enabled_route_for_region(routes, region)
        if owner and bypass_config.target_warning_matches_bypass(config, routes, owner["tag"], region, code):
            continue
        if (not owner and bypass_config.warning_matches_active_ordinary_outbound(config, marker)
                and any(bypass_config.is_geoip_warning_rule_for_region(rule, region) for rule in rules)):
            confirmed.add(tag)
        elif uses_warp or bypass_config.is_shared_warp_marker(marker):
            raise RuntimeError(f"Cannot confirm the shared warp-out route for {tag}")
    if bypass_config.sync_client_warnings(deepcopy(config), enabled_routes=routes):
        raise RuntimeError("GeoIP client warning markers do not match selected routes")
    if not code:
        bypass_regions = []
        for tag in sorted(outbound_tags | rule_tags):
            if tag in confirmed:
                continue
            try:
                region = bypass_config.region_from_geoip_warning_tag(tag)
            except ValueError:
                continue
            if not _has_active_bypass_marker(diag, region):
                raise RuntimeError("geoip-warning route/outbound exists, but ACTIVITY_XRAY_GEOIP_WARNING_CODE is empty")
            bypass_regions.append(region)
        if confirmed:
            regions = ", ".join(bypass_config.region_from_geoip_warning_tag(tag) for tag in sorted(confirmed))
            route = " via warp-out" if uses_warp else ""
            return f"GeoIP routing warnings enabled for {regions}{route}"
        return "GeoIP routing warnings disabled; bypass marker route(s): " + ", ".join(sorted(set(bypass_regions)))

    extra_tags = []
    for tag in sorted(outbound_tags | rule_tags):
        if tag == expected_tag or tag in confirmed or bypass_config.client_warning_region(tag) == code:
            continue
        try:
            region = bypass_config.region_from_geoip_warning_tag(tag)
        except ValueError:
            extra_tags.append(tag)
            continue
        if not _has_active_bypass_marker(diag, region):
            extra_tags.append(tag)
    if extra_tags:
        raise RuntimeError("unexpected GeoIP warning outbound(s): " + ", ".join(extra_tags))
    return f"GeoIP routing warnings enabled for {code}"


def check_bypass_config(diag):
    config = diag.context["config"]
    routes = _bypass_routes_snapshot(diag)
    enabled_routes = {tag: record for tag, record in routes.items() if record["enabled"]}

    issues = []
    rules = bypass_config.effective_routing_field(config, "rules") or []
    outbounds = {
        tag: outbound for outbound in json_field(config, "outbounds") or ()
        if bypass_config.is_bypass_tag(tag := json_string_field(outbound, "tag"))
    }
    for tag, outbound in outbounds.items():
        if json_string_field(outbound, "protocol").lower() != "vless":
            issues.append(f"{tag} must use protocol=vless")
            continue
        if not _has_vless_endpoint(outbound):
            issues.append(f"{tag} has incomplete vnext settings")

    enabled_by_region = {}
    target_index = bypass_config.RoutingTargetIndex(config) if enabled_routes else None
    for tag, record in enabled_routes.items():
        try:
            region = bypass_config.normalize_region_code(str(record.get("regionCode") or ""))
        except ValueError:
            issues.append(f"{tag}: invalid SQLite bypass region: {record.get('regionCode') or '-'}")
            continue
        enabled_by_region[region] = record
        source = outbounds.get(tag)
        if not source:
            issues.append(f"enabled bypass route has missing outbound: {tag}")
            continue
        warning_tag = bypass_config.geoip_warning_tag(region)
        warning_outbound = bypass_config.diagnostic_outbound_by_tag(config, warning_tag)
        if not warning_outbound:
            issues.append(f"{tag}: missing notification outbound {warning_tag}")
        elif not bypass_config.diagnostic_outbounds_equivalent(warning_outbound, source):
            issues.append(f"{tag}: {warning_tag} does not duplicate bypass outbound")

        if not any(bypass_config.is_geoip_warning_rule_for_region(rule, region) for rule in rules):
            issues.append(f"{tag}: missing routing rule geoip:{region.lower()} -> {warning_tag}")
        if conflict := bypass_config.shadowing_region_rule(config, region, index=target_index):
            targets = bypass_config.region_shadow_targets(conflict)
            if targets["tcp"] == targets["udp"] and len(targets["tcp"]) == 1:
                rule = conflict["tcp"][0]
                outbound_tag = json_string_field(rule, "outboundTag")
                kind = "direct" if outbound_tag else "balanced"
                target = outbound_tag or json_string_field(rule, "balancerTag")
                issues.append(f"{tag}: {kind} geoip:{region.lower()} -> {target} rule shadows {warning_tag}")
            else:
                issues.append(
                    f"{tag}: geoip:{region.lower()} rules shadow {warning_tag} "
                    f"({bypass_config.region_shadow_summary(conflict)})"
                )

    active_bypass_marker_regions = set()
    reported_marker_drifts = set()
    standalone_region = (diag.context.get("server_env", {}).get("ACTIVITY_XRAY_GEOIP_WARNING_CODE") or "").strip().upper()
    for rule in rules:
        warning_tag = json_string_field(rule, "outboundTag")
        if not bypass_config.is_geoip_warning_tag(warning_tag):
            continue
        try:
            region = bypass_config.region_from_geoip_warning_tag(warning_tag)
        except ValueError:
            continue
        if not bypass_config.is_geoip_warning_rule_for_region(rule, region):
            continue
        warning_outbound = bypass_config.diagnostic_outbound_by_tag(config, warning_tag)
        record = enabled_by_region.get(region)
        if not record and region == standalone_region and bypass_config.warning_matches_active_ordinary_outbound(
            config, warning_outbound,
        ):
            continue
        matched_tag = next(
            (tag for tag, source in outbounds.items() if bypass_config.diagnostic_outbounds_equivalent(source, warning_outbound)),
            "",
        )
        if not matched_tag:
            continue
        active_bypass_marker_regions.add(region)
        marker_key = (warning_tag, region)
        if marker_key in reported_marker_drifts:
            continue
        reported_marker_drifts.add(marker_key)
        if not record:
            issues.append(f"{warning_tag}: bypass-backed marker route has no enabled SQLite bypass_routes row")
        elif not _has_active_bypass_marker(diag, region):
            issues.append(f"{warning_tag}: SQLite route {record.get('tag')} does not match config bypass outbound {matched_tag}")

    if enabled_routes or active_bypass_marker_regions:
        if bypass_config.effective_routing_field(config, "domainStrategy") != "IPOnDemand":
            issues.append("active GeoIP bypass requires routing.domainStrategy=IPOnDemand")

    if issues:
        raise RuntimeError("; ".join(issues[:8]))
    if enabled_routes:
        regions = ", ".join(sorted(str(record.get("regionCode") or "") for record in enabled_routes.values()))
        return f"GeoIP bypass config OK: active regions={regions}"
    if outbounds or routes:
        return f"GeoIP bypass config present but disabled: outbounds={len(outbounds)}, routes={len(routes)}"
    return "GeoIP bypass is not configured"


def blocked_rule_index_before_geoip(config, key, value):
    rules = bypass_config.effective_routing_field(config, "rules") or ()
    geoip_indexes = [index for index, rule in enumerate(rules)
                     if is_geoip_warning_tag(json_string_field(rule, "outboundTag"))]
    first_geoip = min(geoip_indexes) if geoip_indexes else len(rules)
    for index, rule in enumerate(rules):
        if index >= first_geoip:
            break
        if json_string_field(rule, "outboundTag") == BLOCKED_TAG and value in bypass_config.rule_values(rule, key):
            return index
    return None


def check_activity_blocklist_routing(diag):
    config = diag.context["config"]
    connection = sqlite_connection()
    try:
        active_items = sqlite_blocklist.active_blocks(connection, activity_time.utc_stamp())
    finally:
        connection.close()
    if not active_items:
        return "Activity global blocklist is empty"

    domains, ips = xray_blocklist.split_rule_values(active_items)
    missing = []
    for value in domains:
        if blocked_rule_index_before_geoip(config, "domain", value) is None:
            missing.append(f"domain {value}")
    for value in ips:
        if blocked_rule_index_before_geoip(config, "ip", value) is None:
            missing.append(f"ip {value}")
    if missing:
        raise RuntimeError("active blocklist entries are missing before GeoIP warning routing: " + ", ".join(missing[:8]))
    return f"Activity global blocklist routing is active: entries={len(active_items)}"


def certificate_not_after(cert):
    value = cert.get("notAfter") if isinstance(cert, dict) else ""
    if not value:
        raise RuntimeError("certificate notAfter is missing")
    try:
        return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise RuntimeError(f"certificate notAfter could not be parsed: {value}") from exc


def decode_certificate_file(path):
    try:
        return ssl._ssl._test_decode_cert(str(path))
    except Exception as exc:
        raise RuntimeError(f"could not parse certificate {path}: {exc}") from exc


def certificate_domain_names(cert):
    names = [
        value
        for key, value in cert.get("subjectAltName", ())
        if str(key).lower() == "dns" and value
    ]
    if names:
        return names
    for subject in cert.get("subject", ()):
        for key, value in subject:
            if str(key).lower() == "commonname" and value:
                names.append(value)
    return names


def certificate_dns_name_matches(pattern, domain):
    pattern = str(pattern or "").strip().lower().rstrip(".")
    domain = str(domain or "").strip().lower().rstrip(".")
    if pattern == domain:
        return True
    if not pattern.startswith("*."):
        return False
    suffix = pattern[1:]
    return domain.endswith(suffix) and domain.count(".") == suffix.count(".")


def certificate_domain_matches(cert, domain):
    matcher = getattr(ssl, "match_hostname", None)
    if matcher is None:
        names = certificate_domain_names(cert)
        if any(certificate_dns_name_matches(name, domain) for name in names):
            return
        detail = ", ".join(names) if names else "no DNS names"
        raise RuntimeError(f"certificate does not match {domain}: {detail}")
    try:
        matcher(cert, domain)
    except ssl.CertificateError as exc:
        raise RuntimeError(f"certificate does not match {domain}: {exc}") from exc


def check_certificate_expiry(cert, label, now):
    expires = certificate_not_after(cert)
    remaining = expires - now
    if remaining.total_seconds() <= 0:
        raise RuntimeError(f"{label}: certificate expired at {expires.isoformat()}")
    remaining_days = int(remaining.total_seconds() // 86400)
    if remaining_days < TLS_EXPIRY_WARNING_DAYS:
        raise RuntimeError(f"{label}: certificate expires soon: {expires.isoformat()} ({remaining_days} day(s))")
    return remaining_days


def check_tls_file_path(path_value, label, *, private=False):
    path = Path(str(path_value or ""))
    if not path.is_absolute():
        raise RuntimeError(f"{label} must be an absolute path: {path_value}")
    if not path.exists():
        raise RuntimeError(f"{label} not found: {path}")
    if not path.is_file():
        raise RuntimeError(f"{label} is not a regular file: {path}")
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o002:
        raise RuntimeError(f"{label} is world-writable: {path} mode {mode:o}")
    if private and mode & 0o004:
        raise RuntimeError(f"{label} is world-readable: {path} mode {mode:o}")
    return mode


def direct_tls_domain_for_tag(diag, tag):
    connections = diag.context.get("client_db", {}).get("connections", {})
    entry = connections.get(tag, {}) if isinstance(connections, dict) else {}
    for key in ("sni", "publicHost", "domain"):
        value = str(entry.get(key) or "").strip()
        if value:
            return value
    return ""


def direct_tls_certificate_pairs(config):
    pairs = []
    for inbound in config.get("inbounds", []):
        stream = inbound.get("streamSettings") or {}
        if stream.get("security") != "tls":
            continue
        tls = stream.get("tlsSettings") if isinstance(stream.get("tlsSettings"), dict) else {}
        certificates = tls.get("certificates") if isinstance(tls.get("certificates"), list) else []
        for index, certificate in enumerate(certificates):
            if not isinstance(certificate, dict):
                continue
            cert_file = certificate.get("certificateFile", "")
            key_file = certificate.get("keyFile", "")
            if cert_file or key_file:
                pairs.append((inbound_tag(inbound), index, cert_file, key_file))
    return pairs


def caddy_expectations(diag):
    expectations = []
    connections = diag.context.get("client_db", {}).get("connections", {})
    if not isinstance(connections, dict):
        return expectations
    for tag, entry in connections.items():
        if not isinstance(entry, dict):
            continue
        if (entry.get("security") or "") != "tls" or entry.get("caddy") is not True:
            continue
        domain = str(entry.get("publicHost") or entry.get("sni") or "").strip()
        if not domain:
            continue
        protocol = str(entry.get("protocol") or "vless").lower()
        transport = str(entry.get("transport") or "").lower()
        expected_transport = "http" if protocol == "trojan" or transport == "ws" else "xhttp"
        path_key = "wsPath" if expected_transport == "http" else "xhttpPath"
        expected_path = str(entry.get(path_key) or "")
        local_port = entry.get("localPort")
        public_port = entry.get("publicPort") or entry.get("port") or 443
        expectations.append(
            {
                "tag": str(tag),
                "protocol": protocol,
                "domain": domain,
                "publicPort": int(public_port) if str(public_port or "").isdigit() else 443,
                "localPort": int(local_port) if str(local_port or "").isdigit() else None,
                "transport": expected_transport,
                "path": expected_path,
            }
        )
    return expectations


def fetch_remote_tls_certificate(domain, port=443, timeout=6):
    context = ssl.create_default_context()
    with socket.create_connection((domain, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=domain) as tls:
            return tls.getpeercert()


def parse_http_response(data):
    text = data.decode("iso-8859-1", errors="replace")
    header_text, _, body = text.partition("\r\n\r\n")
    lines = header_text.splitlines()
    first_line = lines[0] if lines else ""
    match = re.match(r"HTTP/\d(?:\.\d)?\s+([0-9]{3})\b", first_line)
    if not match:
        raise RuntimeError("endpoint did not return an HTTP status line")
    headers = {}
    for line in lines[1:]:
        key, sep, value = line.partition(":")
        if sep:
            headers[key.strip().lower()] = value.strip()
    return int(match.group(1)), first_line, headers, body


def caddy_endpoint_request(item):
    path = item.get("path") or "/"
    if not path.startswith("/"):
        path = "/" + path
    domain = item["domain"]
    if item.get("protocol") == "trojan" and item.get("transport") == "http":
        return (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {domain}\r\n"
            "User-Agent: xray-test\r\n"
            "Connection: Upgrade\r\n"
            "Upgrade: websocket\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "Sec-WebSocket-Key: eHlheS10ZXN0LWNoZWNrIQ==\r\n"
            "\r\n"
        )
    if item.get("transport") == "xhttp":
        request_path, query_separator, query = xhttp_request_target(path).partition("?")
        # Xray передаёт путь как URL.Path и сохраняет escape-последовательности в RawQuery.
        path = quote(request_path, safe="/:$&+,;=@") + query_separator + quote(query, safe=":/?[]@!$&'()*+,;=%")
    return (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {domain}\r\n"
        "User-Agent: xray-test\r\n"
        "Connection: close\r\n"
        "\r\n"
    )


def describe_caddy_endpoint_response(item, status, first_line, headers, body):
    label = f"{item['domain']}:{item.get('publicPort') or 443}{item.get('path') or '/'}"
    if item.get("protocol") == "trojan" and item.get("transport") == "http":
        if status != 101:
            raise RuntimeError(f"{label}: expected WebSocket 101 from Caddy/Xray endpoint, got {first_line}")
        return f"{label} WebSocket endpoint responded 101"
    if status == 404:
        content_type = headers.get("content-type", "").lower()
        body_text = body.strip()
        if body_text or "json" in content_type or "html" in content_type:
            raise RuntimeError(f"{label}: returned fallback-looking 404; Caddy route may not reach Xray upstream")
        return f"{label} endpoint route reached Xray and returned empty 404 to unsupported probe"
    if status >= 500:
        raise RuntimeError(f"{label}: returned {status}; Caddy upstream may be unavailable")
    content_type = headers.get("content-type", "").lower()
    if "html" in content_type or "<html" in body[:200].lower():
        raise RuntimeError(f"{label}: returned HTML fallback; Caddy route may not reach Xray upstream")
    return f"{label} endpoint responded {status}"


def probe_caddy_endpoint(item, timeout=6):
    domain = item["domain"]
    port = item.get("publicPort") or 443
    context = ssl.create_default_context()
    context.set_alpn_protocols(["http/1.1"])
    with socket.create_connection((domain, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=domain) as tls:
            tls.settimeout(timeout)
            tls.sendall(caddy_endpoint_request(item).encode("ascii"))
            response = b""
            while len(response) < 4096:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                response += chunk
                if b"\r\n\r\n" in response:
                    break
    status, first_line, headers, body = parse_http_response(response)
    return describe_caddy_endpoint_response(item, status, first_line, headers, body)


def check_tls_diagnostics(diag, now=None, *, deep=False):
    config = diag.context.get("config", {})
    now = now or datetime.now(timezone.utc).replace(microsecond=0)
    issues = []
    checked_direct = 0
    checked_caddy = 0
    checked_endpoints = 0

    for tag, index, cert_file, key_file in direct_tls_certificate_pairs(config):
        label = f"{tag}[{index}]"
        domain = direct_tls_domain_for_tag(diag, tag)
        try:
            check_tls_file_path(cert_file, f"{label} certificateFile")
            check_tls_file_path(key_file, f"{label} keyFile", private=True)
            cert = decode_certificate_file(cert_file)
            check_certificate_expiry(cert, label, now)
            if domain:
                certificate_domain_matches(cert, domain)
            else:
                issues.append(f"{label}: SNI/domain metadata is missing in SQLite connection")
        except Exception as exc:
            issues.append(str(exc))
        checked_direct += 1

    expectations = caddy_expectations(diag)
    adapted = None
    if any(item["transport"] == "xhttp" for item in expectations):
        try:
            adapted = caddy_service.adapt_config()
        except StateError as exc:
            issues.append(str(exc))
    site_by_address = {site.domain.lower(): site for site in caddy_sites.list_site_configs()}
    for item in expectations:
        domain = item["domain"]
        address = f"{domain.lower()}:{item['publicPort']}"
        site = site_by_address.get(address) or site_by_address.get(domain.lower())
        proxy = site.diagnostic_proxy(item["transport"], item["localPort"]) if site else None
        proxy_port = proxy.local_port if proxy else None
        local_port = item["localPort"] or proxy_port
        xhttp = item["transport"] == "xhttp"
        path = item["path"]
        if xhttp:
            path, upstream_issue = client_diagnostics.check_managed_xhttp_upstream(
                config, item["tag"], local_port, path,
            )
            if upstream_issue:
                issues.append(upstream_issue)
        if not site:
            issues.append(f"{item['tag']}: Caddy site config not found for {domain}")
            checked_caddy += 1
            continue
        if item["localPort"] and proxy_port != item["localPort"]:
            issues.append(f"{item['tag']}: Caddy upstream mismatch for {domain}: {proxy_port} != {item['localPort']}")
        if proxy is None and site.diagnostic_proxies:
            issues.append(f"{item['tag']}: could not identify a Caddy upstream for {domain}")
        elif proxy is not None and proxy.transport != item["transport"]:
            issues.append(f"{item['tag']}: Caddy upstream transport mismatch for {domain}: {proxy.transport} != {item['transport']}")
        if xhttp and adapted is not None:
            listener_port, site_routes = caddy_model.xhttp_site_routes(adapted, domain, item["publicPort"])
            if not caddy_model.has_site_h2c_upstream(site_routes, local_port):
                issues.append(
                    f"{item['tag']}: Caddy h2c upstream {local_port} not found in the main Caddyfile "
                    f"for {domain}:{listener_port}"
                )
            if path and (local_port is None or not caddy_model.caddy_routes_cover_xhttp_path(
                site_routes, domain, local_port, path,
            )):
                issues.append(
                    f"{item['tag']}: Caddy route path mismatch for {domain}: "
                    f"no verified route for xHTTP requests for {path} to h2c upstream {local_port} in the main Caddyfile"
                )
        elif not xhttp and path:
            websocket_paths = proxy.websocket_paths if proxy else ()
            if not websocket_paths and len(site.diagnostic_proxies) <= 1:
                websocket_paths = (site.match_path,)
            if path not in websocket_paths:
                actual_paths = ", ".join(websocket_paths) or "-"
                issues.append(f"{item['tag']}: Caddy route path mismatch for {domain}: {actual_paths} != {path}")
        try:
            cert = fetch_remote_tls_certificate(domain, port=item["publicPort"])
            check_certificate_expiry(cert, f"{item['tag']} {domain}:{item['publicPort']}", now)
            certificate_domain_matches(cert, domain)
        except Exception as exc:
            issues.append(f"{item['tag']} {domain}:{item['publicPort']} TLS handshake/certificate check failed: {exc}")
        if deep and (not xhttp or path):
            try:
                probe_caddy_endpoint({**item, "path": path})
            except Exception as exc:
                issues.append(f"{item['tag']} Caddy endpoint check failed: {exc}")
            checked_endpoints += 1
        checked_caddy += 1

    if issues:
        raise RuntimeError("; ".join(issues[:8]))
    total = checked_direct + checked_caddy
    if total == 0:
        return "TLS certificate diagnostics skipped: no direct TLS certs or managed Caddy TLS connections"
    if deep:
        return f"TLS certificate diagnostics OK: direct={checked_direct}, caddy={checked_caddy}, endpoint={checked_endpoints}"
    return f"TLS certificate diagnostics OK: direct={checked_direct}, caddy={checked_caddy}"


def check_deprecated_trojan_websocket_usage(diag):
    notices = []
    for inbound in diag.context.get("config", {}).get("inbounds", []):
        tag = inbound_tag(inbound)
        protocol = str(inbound.get("protocol") or "").lower()
        network = str((inbound.get("streamSettings") or {}).get("network") or "").lower()
        if protocol == "trojan":
            notices.append(
                f"{tag}: Xray warns that Trojan (with no Flow, etc.) is deprecated; "
                "keep it as compatibility/DPI-bypass mode and plan migration when a suitable replacement is ready"
            )
        if network == "ws":
            notices.append(
                f"{tag}: Xray warns that WebSocket transport (with ALPN http/1.1, etc.) is deprecated; "
                "track XHTTP H2/H3 migration when client support is ready"
            )
    if notices:
        raise RuntimeError("; ".join(notices[:8]))
    return "Deprecated Trojan/WebSocket check OK: none"


def check_file_permissions():
    checked = []
    for path in (
        CONFIG_PATH,
        SERVER_ENV_PATH,
        MANAGER_DB_PATH,
    ):
        if not path.exists():
            continue
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o007:
            raise RuntimeError(f"{path} is readable by others: mode {mode:o}")
        checked.append(f"{path.name}={mode:o}")
    return "sensitive file permissions OK: " + ", ".join(checked)


def run_diagnostics(full_integrity=False):
    diag = Diagnostics()
    diag.check("Root privileges", check_root)
    diag.check("Xray binary", lambda: check_xray_binary(diag))
    diag.check("Xray assets", check_assets)
    diag.check("Helper scripts", check_helpers)
    diag.check("Systemd unit drift", check_unit_drift, fatal=False)
    diag.check("Helper interpreter", check_helper_interpreter, fatal=False)
    diag.check("Helper script syntax", check_helper_syntax)
    diag.check("Manager package", check_manager_package)
    diag.check("Config JSON", lambda: check_config_json(diag))
    diag.check("Clients DB", lambda: check_client_db(diag))
    diag.check("Traffic DB", lambda: check_traffic_db(diag))
    diag.check("Activity exceptions DB", lambda: check_activity_exceptions_db(diag))
    diag.check("Activity blocklist DB", lambda: check_activity_blocklist_db(diag))
    diag.check("Telegram bot DB", lambda: check_telegram_bot_db(diag))
    diag.check("Manager SQLite DB", lambda: check_sqlite_database(diag, full_integrity=full_integrity), fatal=False)
    diag.check("server.env", lambda: check_server_env(diag))
    diag.check("Manager timezone", lambda: check_manager_timezone(diag))
    diag.check("Reality connections", lambda: check_reality_inbounds(diag))
    diag.check("Duplicate active client names", lambda: check_duplicate_active_client_names(diag), fatal=False)
    diag.check("Xray config test", check_config_test)
    diag.check("xray.service", check_xray_service)
    diag.check("Reality TCP ports", lambda: check_reality_ports(diag))
    diag.check("Stats API config", lambda: check_stats_config(diag))
    diag.check("Stats API runtime", check_stats_runtime)
    diag.check("Systemd timers", check_timers)
    diag.check("Traffic sync service", check_traffic_sync_service)
    diag.check("Traffic sync step independence", check_traffic_sync_step_independence, fatal=False)
    diag.check("Telegram poller service", check_telegram_poller_service)
    diag.check("Traffic sync runtime", check_traffic_sync_runtime)
    diag.check("Activity log runtime", check_activity_runtime)
    diag.check("Telegram bot runtime", check_telegram_runtime)
    diag.check("xray-client list", check_client_list_runtime)
    diag.check("Client DB alignment", lambda: check_client_db_alignment(diag), fatal=False)
    diag.check("Traffic DB alignment", lambda: check_traffic_db_alignment(diag), fatal=False)
    diag.check("Traffic history consistency", lambda: check_traffic_history_consistency(diag), fatal=False)
    diag.check("Traffic limit reset state", lambda: check_traffic_limit_reset_state(diag))
    diag.check("Torrent policy", lambda: check_torrent_policy(diag))
    diag.check("Cascade config", lambda: check_cascade_config(diag))
    diag.check("WARP config", lambda: check_warp_config(diag))
    diag.check("GeoIP warning routing", lambda: check_geoip_warning_routing(diag), fatal=False)
    diag.check("GeoIP bypass config", lambda: check_bypass_config(diag), fatal=False)
    diag.check("Activity blocklist routing", lambda: check_activity_blocklist_routing(diag), fatal=False)
    diag.check("Caddy version", caddy_service.check_installed_version, fatal=False)
    diag.check("TLS certificate diagnostics", lambda: check_tls_diagnostics(diag, deep=full_integrity), fatal=False)
    if full_integrity:
        diag.check("Deprecated Trojan/WebSocket warnings", lambda: check_deprecated_trojan_websocket_usage(diag), fatal=False)
    diag.check("Sensitive file permissions", check_file_permissions, fatal=False)
    return diag.summary()


def usage():
    print("""Usage:
  xray-test
  xray-test --all

Default mode skips the full SQLite PRAGMA quick_check scan and deep Caddy endpoint probes.
Use --all when you need a deep SQLite physical integrity check plus Trojan/TLS/Caddy endpoint warnings.
""")


@command_entry('test')
def main():
    args = sys.argv[1:]
    if len(args) > 1 or any(arg not in ("--all", "all") for arg in args):
        usage()
        sys.exit(1)
    sys.exit(run_diagnostics(full_integrity=bool(args)))


if __name__ == "__main__":
    main()
