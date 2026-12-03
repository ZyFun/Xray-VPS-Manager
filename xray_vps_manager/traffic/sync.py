"""Накопление статистики Xray, истории трафика и отметок активности."""

import json
import time
from calendar import monthrange
from collections.abc import Callable
from datetime import date, datetime, tzinfo
from pathlib import Path

from xray_vps_manager.clients import credentials as client_credentials
from xray_vps_manager.clients import repository as client_repository
from xray_vps_manager.core import clock, systemd
from xray_vps_manager.core.clock import parse_time
from xray_vps_manager.core.fs import read_from_offset
from xray_vps_manager.core.locks import DEFAULT_TIMEOUT, traffic_lock
from xray_vps_manager.core.paths import paths
from xray_vps_manager.db.repositories.client_traffic_handoff import DB_FIELD, entries_for_operation
from xray_vps_manager.traffic import consistency as traffic_consistency
from xray_vps_manager.traffic import history as traffic_history
from xray_vps_manager.traffic import repository as traffic_repository
from xray_vps_manager.traffic.stats import STATS_QUERY_TIMEOUT, query_runtime_stats
from xray_vps_manager.xray import config as xray_config
from xray_vps_manager.xray.accesslog import parse_access_line
from xray_vps_manager.xray.config import INBOUND_TAG
from xray_vps_manager.xray.email import split_email

HISTORY_RETENTION_MONTHS = 6
type Progress = Callable[[str], None]


def manager_timezone(progress: Progress) -> tzinfo:
    result = clock.manager_timezone()
    if not result.valid:
        progress(result.label)
    return result.tz


def local_bucket_time(progress: Progress) -> datetime:
    return clock.now().astimezone(manager_timezone(progress)).replace(microsecond=0)


def subtract_months(day, months):
    month = day.month - months
    year = day.year
    while month <= 0:
        month += 12
        year -= 1
    return date(year, month, min(day.day, monthrange(year, month)[1]))


def max_time(left, right):
    if not left:
        return right
    if not right:
        return left
    left_time = parse_time(left)
    right_time = parse_time(right)
    if left_time is not None and right_time is not None:
        return right if right_time > left_time else left
    return max(left, right)


def managed_inbounds(config):
    return [
        inbound
        for inbound in config.get("inbounds", [])
        if inbound.get("protocol") in ("vless", "trojan")
    ]


def known_credentials(db_path: Path):
    credentials = {}
    try:
        config = xray_config.load_config(paths().config)
    except (FileNotFoundError, json.JSONDecodeError):
        config = {}
    inbounds = managed_inbounds(config)
    if not inbounds:
        try:
            inbounds = [xray_config.find_inbound(config)]
        except ValueError:
            pass
    for inbound in inbounds:
        tag = xray_config.inbound_tag(inbound)
        items = inbound.get("settings", {}).get("clients", [])
        if not items and inbound.get("protocol") == "trojan":
            items = inbound.get("settings", {}).get("users", [])
        for item in items:
            email = item.get("email", "")
            if not email:
                continue
            credentials[(split_email(email)[0], tag)] = email

    db = client_repository.load_db_sql(db_path=db_path)
    for name, entry in client_repository.db_clients(db).items():
        entry_credentials = client_credentials.sorted_credentials(entry)
        if not entry_credentials:
            email = entry.get("client", {}).get("email") or name
            tag = entry.get("connection") or INBOUND_TAG
            credentials.setdefault((name, tag), email)
            continue
        for credential in entry_credentials:
            tag = str(credential.get("connection") or entry.get("connection") or INBOUND_TAG)
            email = client_credentials.credential_email(name, entry, credential)
            credentials.setdefault((name, tag), email)

    return credentials


def counter(stats, email, direction):
    return int(stats.get(f"user>>>{email}>>>traffic>>>{direction}", 0))


def positive_delta(current, previous):
    if previous is None:
        return current
    if current >= previous:
        return current - previous
    return current


def counter_delta(current, last, direction):
    if direction not in last or last.get(direction) is None:
        return 0
    return positive_delta(current, last.get(direction))


def set_last_online(entry, stamp, source, reference_stamp=None):
    current = entry.get("lastOnline", "")
    current_time = parse_time(current)
    stamp_time = parse_time(stamp)
    reference_time = parse_time(reference_stamp)
    if (
        current_time is not None
        and stamp_time is not None
        and reference_time is not None
        and current_time > reference_time
        and stamp_time <= reference_time
    ):
        entry["lastOnline"] = stamp
        entry["lastOnlineSource"] = source
        return
    entry["lastOnline"] = max_time(entry.get("lastOnline", ""), stamp)
    entry["lastOnlineSource"] = source


def normalize_future_last_online(entry, stamp):
    last_online = parse_time(entry.get("lastOnline", ""))
    current = parse_time(stamp)
    if last_online is None or current is None or last_online <= current:
        return False

    updated = entry.get("updated", "")
    updated_time = parse_time(updated)
    if updated_time is None or updated_time > current:
        return False

    entry["lastOnline"] = updated
    entry["lastOnlineSource"] = "traffic"
    return True


def add_history_delta(entry, bucket_time, incoming, outgoing):
    if incoming <= 0 and outgoing <= 0:
        return
    history = entry.setdefault("history", {})
    date_key = bucket_time.strftime("%Y-%m-%d")
    hour_key = bucket_time.strftime("%H")
    hour = history.setdefault(date_key, {}).setdefault(hour_key, {"incoming": 0, "outgoing": 0})
    hour["incoming"] = int(hour.get("incoming", 0)) + incoming
    hour["outgoing"] = int(hour.get("outgoing", 0)) + outgoing


def copy_entry_state(source):
    if not isinstance(source, dict):
        return {}
    copied = {
        "email": source.get("email", ""),
        "incoming": int(source.get("incoming", 0) or 0),
        "outgoing": int(source.get("outgoing", 0) or 0),
        "last": dict(source.get("last") or {}),
        "history": json.loads(json.dumps(source.get("history") if isinstance(source.get("history"), dict) else {})),
    }
    for key in ("lastOnline", "lastOnlineSource", "lastAccepted", "updated"):
        if source.get(key):
            copied[key] = source[key]
    return copied


def ensure_credential_entry(db, name, connection_tag, email, *, seed_from_aggregate=True):
    credential_entries = db.setdefault("credentials", {})
    entry = traffic_repository.ensure_credential_entry(credential_entries, name, connection_tag, email)
    aggregate = db.setdefault("clients", {}).get(name, {})
    credential_count = len(db.get("credentials", {}).get(name, {}))
    if (
        seed_from_aggregate
        and not entry.get("incoming")
        and not entry.get("outgoing")
        and not entry.get("last")
        and isinstance(aggregate, dict)
        and credential_count == 1
    ):
        entry.update(copy_entry_state(aggregate))
        entry["email"] = email
    return entry


def prune_history(db, bucket_time):
    cutoff = subtract_months(bucket_time.date(), HISTORY_RETENTION_MONTHS)
    entries = list(db.setdefault("clients", {}).values())
    for credentials in db.setdefault("credentials", {}).values():
        if isinstance(credentials, dict):
            entries.extend(credentials.values())
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        history = entry.get("history")
        if not isinstance(history, dict):
            entry["history"] = {}
            continue
        for date_key in list(history):
            try:
                history_date = date.fromisoformat(date_key)
            except ValueError:
                del history[date_key]
                continue
            if history_date < cutoff:
                del history[date_key]


def sync_access_log(
    db, credentials, stamp, *, retired=None, new_credential=None, skip_aggregate_seed=(), claim_legacy_seed=None,
):
    access_log = paths().access_log
    if not access_log.exists():
        return set()

    try:
        stat = access_log.stat()
    except OSError:
        return set()

    access_state = db.setdefault("accessLog", {})
    previous_inode = access_state.get("inode")
    previous_offset = int(access_state.get("offset", 0) or 0)
    offset = previous_offset if previous_inode == stat.st_ino and stat.st_size >= previous_offset else 0

    seen = set()
    email_to_credential = {email: (name, tag) for (name, tag), email in credentials.items()}
    entries = db.setdefault("clients", {})
    try:
        data, new_offset = read_from_offset(access_log, offset)
    except OSError:
        return seen

    for raw_line in data.decode("utf-8", errors="replace").splitlines():
        event = parse_access_line(raw_line)
        if not event or not event.email:
            continue
        email = event.email
        match_key = email_to_credential.get(email)
        if match_key is None:
            name, _ = split_email(email)
            fallback = [(candidate_name, tag) for (candidate_name, tag), value in credentials.items() if candidate_name == name and value == email]
            match_key = fallback[0] if fallback else None
        if match_key is None:
            continue
        name, connection_tag = match_key
        event_time = clock.xray_access_time_to_iso(event.time)
        if claim_legacy_seed is not None:
            claim_legacy_seed(match_key)
        if retired and match_key in retired:
            targets = (retired[match_key],)
        else:
            targets = (
                traffic_repository.ensure_entry(entries, name, credentials[match_key]),
                ensure_credential_entry(
                    db, name, connection_tag, credentials[match_key],
                    seed_from_aggregate=match_key != new_credential and name not in skip_aggregate_seed,
                ),
            )
        for entry in targets:
            set_last_online(entry, event_time, "access-log", stamp)
            entry["lastAccepted"] = max_time(entry.get("lastAccepted", ""), event_time)
        seen.add(match_key)

    access_state.update({
        "path": str(access_log),
        "inode": stat.st_ino,
        "offset": new_offset,
        "updated": stamp,
    })
    return seen


def record_runtime_sample(entry, runtime, email, bucket_time):
    current = {direction: counter(runtime, email, direction) for direction in ("uplink", "downlink")}
    last = entry.setdefault("last", {})
    incoming = counter_delta(current["uplink"], last, "uplink")
    outgoing = counter_delta(current["downlink"], last, "downlink")
    entry["last"] = current
    entry["incoming"] = int(entry.get("incoming", 0)) + incoming
    entry["outgoing"] = int(entry.get("outgoing", 0)) + outgoing
    add_history_delta(entry, bucket_time, incoming, outgoing)
    return incoming, outgoing


def sync_retired_credentials(retired, runtime, bucket_time, stamp, access_seen, *, aggregate, history_changes):
    for key, entry in retired.items():
        incoming, outgoing = record_runtime_sample(entry, runtime, entry["email"], bucket_time)
        entry["sampled"] = True
        if incoming or outgoing:
            if key not in access_seen:
                set_last_online(entry, stamp, "traffic", stamp)
            entry["updated"] = stamp
        if aggregate is not None:
            # Клиент переноса уже есть в SQLite. Его дельту фиксируем в этом
            # прогоне, даже если команда переноса аварийно завершится.
            aggregate["incoming"] += incoming
            aggregate["outgoing"] += outgoing
            add_history_delta(aggregate, bucket_time, incoming, outgoing)
            history_changes.add_client(key[0], bucket_time, incoming, outgoing)
            online = entry.get("lastOnline", "")
            if online and max_time(aggregate.get("lastOnline", ""), online) == online:
                set_last_online(aggregate, online, entry["lastOnlineSource"], stamp)
            if entry.get("lastAccepted"):
                aggregate["lastAccepted"] = max_time(aggregate.get("lastAccepted", ""), entry["lastAccepted"])
            if incoming or outgoing:
                aggregate["updated"] = stamp


def record_legacy_aggregate_history(retired, history_changes):
    legacy = {name: entry for (name, _), entry in retired.items() if "legacy_baseline" in entry}
    if not legacy:
        return
    for (name, day, hour), (incoming, outgoing) in history_changes.clients.items():
        if name in legacy:
            history = legacy[name].setdefault("aggregate_history_changes", {})
            hours = history.setdefault(day, {})
            delta = hours.setdefault(f"{hour:02d}", [0, 0])
            delta[0] += incoming
            delta[1] += outgoing


def _sync_locked(progress: Progress, db_path: Path, deadline: float | None) -> bool:
    credentials = known_credentials(db_path)
    db = None
    if not credentials:
        db = traffic_repository.load_traffic_db_for_read(db_path=db_path, include_client_handoff=True)
        if not db.get(DB_FIELD):
            progress("No clients found.")
            return True

    stats_timeout = STATS_QUERY_TIMEOUT
    if deadline is not None:
        stats_timeout = min(STATS_QUERY_TIMEOUT, deadline - time.monotonic())
        if stats_timeout <= 0:
            progress("Traffic sync skipped: Xray stop deadline exceeded.")
            return False
    try:
        runtime = query_runtime_stats(timeout=stats_timeout)
    except Exception as exc:
        progress(f"Traffic sync skipped: {exc}")
        return False

    if db is None:
        db = traffic_repository.load_traffic_db_for_read(db_path=db_path, include_client_handoff=True)
    previous_totals = traffic_repository.TrafficTotals.from_snapshot(db).values()
    handoff = db.pop(DB_FIELD, {})
    retiring_clients = entries_for_operation(handoff)
    retired = {
        (client["name"], tag): entry
        for client in retiring_clients for tag, entry in client["credentials"].items()
    }
    for key in retired:
        credentials.pop(key, None)
    new_credential = next(((client["name"], client["target"]) for client in retiring_clients if client.get("target")), None)
    skip_aggregate_seed = {
        client["name"] for client in retiring_clients
        if client.get("retired_baseline") or (
            client.get("keep_aggregate") and any(entry.get("seeded") for entry in client["credentials"].values())
        )
    }
    pending_legacy_seed = {
        client["name"]: (client["name"], tag) if client["prefer_retired_without_events"] else None
        for client in retiring_clients if "prefer_retired_without_events" in client
        for tag, entry in client["credentials"].items() if not entry.get("sampled")
    }
    stamp = clock.utc_stamp()
    bucket_time = local_bucket_time(progress)
    history_cutoff = subtract_months(bucket_time.date(), HISTORY_RETENTION_MONTHS)
    history_changes = traffic_history.HistoryChanges(history_cutoff)
    db["version"] = 2
    db["historyRetentionMonths"] = HISTORY_RETENTION_MONTHS
    entries = db.setdefault("clients", {})
    db.setdefault("credentials", {})

    def claim_legacy_seed(key):
        name, _ = key
        if name not in pending_legacy_seed:
            return
        del pending_legacy_seed[name]
        aggregate = entries.get(name)
        if key in retired and aggregate:
            entry = retired[key]
            entry["last"] = dict(aggregate.get("last", {}))
            entry["seeded"] = True
            entry["legacy_baseline"] = {
                field: value for field, value in aggregate.items() if field not in ("last", "history")
            }
            skip_aggregate_seed.add(name)

    access_seen = sync_access_log(
        db, credentials | {key: entry["email"] for key, entry in retired.items()}, stamp,
        retired=retired, new_credential=new_credential,
        skip_aggregate_seed=skip_aggregate_seed, claim_legacy_seed=claim_legacy_seed,
    )
    for key in tuple(pending_legacy_seed.values()):
        if key is not None:
            claim_legacy_seed(key)

    for (name, connection_tag), email in credentials.items():
        entry = traffic_repository.ensure_entry(entries, name, email)
        credential_entry = ensure_credential_entry(
            db, name, connection_tag, email,
            seed_from_aggregate=(name, connection_tag) != new_credential and name not in skip_aggregate_seed,
        )
        delta_up, delta_down = record_runtime_sample(credential_entry, runtime, email, bucket_time)
        history_changes.add_credential(name, connection_tag, bucket_time, delta_up, delta_down)
        entry["incoming"] = int(entry.get("incoming", 0)) + delta_up
        entry["outgoing"] = int(entry.get("outgoing", 0)) + delta_down
        add_history_delta(entry, bucket_time, delta_up, delta_down)
        history_changes.add_client(name, bucket_time, delta_up, delta_down)
        traffic_changed = delta_up > 0 or delta_down > 0
        if traffic_changed and (name, connection_tag) not in access_seen:
            set_last_online(credential_entry, stamp, "traffic", stamp)
            set_last_online(entry, stamp, "traffic", stamp)
        if traffic_changed:
            credential_entry["updated"] = stamp
            entry["updated"] = stamp
        entry["last"] = {
            "uplink": sum(
                int(item.get("last", {}).get("uplink", 0) or 0)
                for item in db.get("credentials", {}).get(name, {}).values()
                if isinstance(item, dict)
            ),
            "downlink": sum(
                int(item.get("last", {}).get("downlink", 0) or 0)
                for item in db.get("credentials", {}).get(name, {}).values()
                if isinstance(item, dict)
            ),
        }
        normalize_future_last_online(credential_entry, stamp)
        normalize_future_last_online(entry, stamp)

    for client in retiring_clients:
        name = client["name"]
        aggregate = entries.get(name) if client.get("target") or client.get("keep_aggregate") else None
        sync_retired_credentials(
            {(name, tag): entry for tag, entry in client["credentials"].items()},
            runtime, bucket_time, stamp, access_seen, aggregate=aggregate, history_changes=history_changes,
        )
    if retiring_clients:
        db[DB_FIELD] = handoff
    prune_history(db, bucket_time)
    try:
        client_db = client_repository.load_db_sql(db_path=db_path)
    except Exception as exc:
        progress(f"Traffic history repair skipped: {exc}")
    else:
        repaired = traffic_consistency.repair_retained_history_gaps(
            db,
            client_repository.db_clients(client_db),
            history_cutoff,
            bucket_time,
            history_changes,
        )
        if repaired:
            progress(f"Repaired retained traffic history gaps for clients: {', '.join(gap.name for gap in repaired)}")
    record_legacy_aggregate_history(retired, history_changes)
    db["updated"] = stamp
    if new_credential is not None:
        name, tag = new_credential
        db["credentials"].get(name, {}).pop(tag, None)
    totals = traffic_repository.TrafficTotals.from_snapshot(db)
    changed_totals = totals.changed_since(previous_totals)
    retained_changes = history_changes.for_owners(totals.clients, totals.credentials)
    if deadline is not None and time.monotonic() >= deadline:
        progress("Traffic sync skipped: Xray stop deadline exceeded.")
        return False
    traffic_repository.save_totals(
        changed_totals,
        retained_changes,
        db_path=db_path,
        access_log=db.get("accessLog"),
        handoff=db.get(DB_FIELD),
    )
    progress(f"Traffic stats saved: {db_path}")
    return True


def _exec_stop_deadline() -> float | None:
    started = time.monotonic()
    stop_timeout = systemd.xray_stop_timeout()
    return None if stop_timeout is None else started + stop_timeout


def run(progress: Progress, *, exec_stop: bool = False) -> bool:
    """Сохраняет трафик под traffic.lock. Возвращает False, если прогон пропущен."""
    deadline = _exec_stop_deadline() if exec_stop else None
    timeout = DEFAULT_TIMEOUT if deadline is None else max(0.0, deadline - time.monotonic())
    with traffic_lock(timeout=timeout, purpose="traffic-sync"):
        return _sync_locked(progress, paths().manager_db, deadline)
