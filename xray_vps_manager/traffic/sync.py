"""Накопление статистики Xray, истории трафика и отметок активности."""

import json
import time
from collections import Counter
from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import date, datetime, tzinfo
from pathlib import Path

from xray_vps_manager.clients import credentials as client_credentials
from xray_vps_manager.clients import repository as client_repository
from xray_vps_manager.core import clock, systemd
from xray_vps_manager.core.access_log_files import (
    TRAFFIC_LOG_READ_LIMIT, TrafficBatch, read_traffic_batch, remove_traffic_archive, rotated_traffic_archives,
    traffic_archives,
)
from xray_vps_manager.core.clock import parse_time
from xray_vps_manager.core.errors import StateError
from xray_vps_manager.core.locks import DEFAULT_TIMEOUT, traffic_lock
from xray_vps_manager.core.paths import paths
from xray_vps_manager.db.repositories.client_traffic_handoff import DB_FIELD, entries_for_operation
from xray_vps_manager.db.repositories.traffic import access_owner, legacy_baseline, matches_access_owner, online_observations
from xray_vps_manager.traffic import consistency as traffic_consistency
from xray_vps_manager.traffic import history as traffic_history
from xray_vps_manager.traffic import repository as traffic_repository
from xray_vps_manager.traffic.stats import STATS_QUERY_TIMEOUT, query_runtime_stats
from xray_vps_manager.xray import config as xray_config
from xray_vps_manager.xray.accesslog import iter_traffic_events
from xray_vps_manager.xray.config import INBOUND_TAG
from xray_vps_manager.xray.email import split_email

type Progress = Callable[[str], None]

# Ограничивает чтение и разбор журнала за обычный прогон и за ExecStop.
ACCESS_LOG_READ_LIMIT = TRAFFIC_LOG_READ_LIMIT


@dataclass
class AccessSync:
    seen: set[tuple[str, str]] = field(default_factory=set)
    more: bool = False
    finished_archive: Path | None = None
    batch: TrafficBatch | None = None
    fresh: set[tuple[str, str]] = field(default_factory=set)
    covered_samples: set[tuple[str, int]] = field(default_factory=set)
    covered_replays: set[str] = field(default_factory=set)
    alias_marks: dict[str, dict] = field(default_factory=dict)
    read_error: OSError | None = None

    def reached(self, position, *, previous: bool = False) -> bool:
        if not self.batch or position is None:
            return not self.more
        return self.batch.reached(position, previous=previous)

    def previous_boundary(self, position):
        return self.batch.previous_boundary(position) if self.batch else position


def manager_timezone(progress: Progress) -> tzinfo:
    result = clock.manager_timezone()
    if not result.valid:
        progress(result.label)
    return result.tz


def local_bucket_time(progress: Progress) -> datetime:
    return clock.now().astimezone(manager_timezone(progress)).replace(microsecond=0)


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


def known_credentials(db_path: Path, *, client_owners: dict | None = None, client_entries: dict | None = None):
    try:
        config = xray_config.load_config(paths().config)
    except (FileNotFoundError, json.JSONDecodeError):
        config = {}
    if client_entries is None:
        client_entries = client_repository.db_clients(client_repository.load_db_sql(db_path=db_path))
    return _credentials(config, client_entries, client_owners)


def _credentials(config, client_entries, client_owners):
    credentials = {}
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

    for name, entry in client_entries.items():
        if client_owners is not None:
            client_owners[name] = access_owner(name, entry)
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
    if max_time(current, stamp) == stamp:
        entry["lastOnline"] = stamp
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
    cutoff = clock.subtract_months(bucket_time.date(), traffic_history.HISTORY_RETENTION_MONTHS)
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


def sample_window(access, watermark):
    return {"after": access.previous_boundary(watermark), "until": access.batch.horizon if access.batch else watermark}


def preserve_sample_window(access, sample):
    if not access.batch or not access.batch.truncated_inodes:
        return sample
    return {**sample, "after": access.previous_boundary(sample["after"]),
            "until": access.previous_boundary(sample["until"])}


def event_covers_sample(batch, position, sample):
    after, until = sample["after"], sample["until"]
    return (not after or position > batch.previous_order(after)) and (
        not until or position <= batch.previous_order(until)
    )


def sync_access_log(
    db, credentials, stamp, *, retired=None, new_credential=None, skip_aggregate_seed=(), claim_legacy_seed=None,
    previous_horizon=None, online_samples=None, replay_windows=None, legacy_event=None, retained_aliases=None,
):
    access_log = paths().access_log
    access_state = db.get("accessLog", {})
    # При переносе без ExecStop граница переноса может быть новее последнего замера.
    previous_extents = {}
    boundaries = [previous_horizon, *(alias["until"] for alias in (retained_aliases or {}).values())]
    for boundary in boundaries:
        if boundary:
            inode, extent = boundary
            previous_extents[inode] = max(previous_extents.get(inode, 0), extent)
    try:
        batch = read_traffic_batch(
            access_log, access_state, limit=ACCESS_LOG_READ_LIMIT, previous_extents=previous_extents,
        )
    except OSError as exc:
        if isinstance(exc, FileNotFoundError) and str(exc.filename) == str(access_log):
            return AccessSync()
        return AccessSync(more=True, read_error=exc)

    seen = set()
    fresh = set()
    covered_samples = set()
    covered_replays = set()
    alias_marks = {}
    email_to_credential = {email: (name, tag) for (name, tag), email in credentials.items()}
    entries = db.setdefault("clients", {})
    lines = batch.lines
    for offset, event in iter_traffic_events(lines.data, lines.start):
        email = event.email
        match_key = email_to_credential.get(email)
        if match_key is None:
            name, _ = split_email(email)
            fallback = [(candidate_name, tag) for (candidate_name, tag), value in credentials.items() if candidate_name == name and value == email]
            match_key = fallback[0] if fallback else None
        position = batch.order((lines.inode, offset))
        if match_key is None:
            alias = retained_aliases.get(email) if retained_aliases else None
            if alias is None or (alias["until"] and position > batch.previous_order(alias["until"])):
                continue
            name, _ = alias["identity"]
            targets = (alias["target"],) if "target" in alias else (alias_marks.setdefault(name, {}),)
        else:
            name, connection_tag = match_key
            if legacy_event is not None:
                legacy_event(match_key, batch, position)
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
            seen.add(match_key)
            if not previous_horizon or position > batch.previous_order(previous_horizon):
                fresh.add(match_key)
        event_time = clock.xray_access_time_to_iso(event.time)
        for entry in targets:
            set_last_online(entry, event_time, "access-log", stamp)
            entry["lastAccepted"] = max_time(entry.get("lastAccepted", ""), event_time)
        pending = online_samples.get(email) if online_samples else None
        for index, sample in enumerate(online_observations(pending)):
            if event_covers_sample(batch, position, sample):
                covered_samples.add((email, index))
        replay = replay_windows.get(email) if replay_windows else None
        if replay and event_covers_sample(batch, position, replay):
            covered_replays.add(email)

    db["accessLog"] = {
        "path": str(batch.path),
        "inode": lines.inode,
        "offset": lines.offset,
        "updated": stamp,
    }
    archived = batch.path != access_log
    finished_archive = batch.path if archived and batch.sealed and not lines.more else None
    return AccessSync(
        seen=seen, more=not batch.reached(batch.horizon), finished_archive=finished_archive, batch=batch,
        fresh=fresh, covered_samples=covered_samples, covered_replays=covered_replays, alias_marks=alias_marks,
    )


def record_runtime_sample(entry, runtime, email, bucket_time):
    current = {direction: counter(runtime, email, direction) for direction in ("uplink", "downlink")}
    last = entry.setdefault("last", {})
    incoming = counter_delta(current["uplink"], last, "uplink")
    outgoing = counter_delta(current["downlink"], last, "downlink")
    entry["last"] = current
    entry["incoming"] = int(entry.get("incoming", 0)) + incoming
    entry["outgoing"] = int(entry.get("outgoing", 0)) + outgoing
    traffic_history.add_history_delta(entry, bucket_time, incoming, outgoing)
    return incoming, outgoing


def legacy_online_window(sample):
    return sample.get("latest_window" if sample.get("updated") else "first_window")


def stage_legacy_sample(pending, tag, runtime, email, bucket_time, stamp, cutoff, window, access):
    sample = pending.setdefault(tag, {"email": email, "history": {}})
    previous_window = legacy_online_window(sample)
    if previous_window and email in access.covered_replays:
        previous_window["covered"] = True
    for key in ("first_window", "latest_window"):
        if key in sample:
            sample[key] = preserve_sample_window(access, sample[key])
    incoming, outgoing = record_runtime_sample(sample, runtime, email, bucket_time)
    if "first" not in sample:
        sample["first"] = sample["last"]
        sample["first_bucket"] = bucket_time.isoformat()
        sample["first_stamp"] = stamp
        sample["first_window"] = dict(window)
    if incoming or outgoing:
        sample["updated"] = stamp
        sample["latest_window"] = dict(window)
    for day in tuple(sample["history"]):
        if day < cutoff:
            del sample["history"][day]


def apply_staged_sample(name, tag, entry, aggregate, sample, changes):
    first = sample["first"]
    first_up = counter_delta(first["uplink"], entry.get("last", {}), "uplink")
    first_down = counter_delta(first["downlink"], entry.get("last", {}), "downlink")
    first_bucket = datetime.fromisoformat(sample["first_bucket"])
    traffic_history.add_history_delta(sample, first_bucket, first_up, first_down)
    for target in (entry, aggregate):
        target["incoming"] = target.get("incoming", 0) + sample["incoming"] + first_up
        target["outgoing"] = target.get("outgoing", 0) + sample["outgoing"] + first_down
    for day, hours in sample["history"].items():
        for hour, delta in hours.items():
            bucket = datetime.fromisoformat(f"{day}T{hour}:00:00")
            incoming, outgoing = delta["incoming"], delta["outgoing"]
            traffic_history.add_history_delta(entry, bucket, incoming, outgoing)
            traffic_history.add_history_delta(aggregate, bucket, incoming, outgoing)
            changes.add_credential(name, tag, bucket, incoming, outgoing)
            changes.add_client(name, bucket, incoming, outgoing)
    entry["last"] = sample["last"]
    updated = sample.get("updated") or (sample["first_stamp"] if first_up or first_down else "")
    if updated:
        entry["updated"] = max_time(entry.get("updated", ""), updated)
        aggregate["updated"] = max_time(aggregate.get("updated", ""), updated)
    return updated


def replayed_online(staged, updated, identity, access, window):
    if not updated:
        return None
    saved_window = legacy_online_window(staged)
    if saved_window is None:
        return {"stamp": updated, **window} if identity not in access.seen else None
    if saved_window.get("covered") or staged["email"] in access.covered_replays:
        return None
    return {"stamp": updated, **saved_window}


def resolve_online(owner, entry, aggregate, email, access, previous, next_samples, *, sampled, window, stamp, replayed=None):
    observed = ""
    unresolved = []
    previous_samples = [
        sample for index, sample in enumerate(online_observations(previous))
        if (email, index) not in access.covered_samples
    ]
    if replayed:
        previous_samples.append(replayed)
    for sample in previous_samples:
        if access.reached(sample["until"], previous=True):
            observed = max_time(observed, sample["stamp"])
        else:
            unresolved.append(preserve_sample_window(access, sample))
    if sampled:
        if access.reached(window["until"]):
            observed = max_time(observed, sampled)
        else:
            unresolved.append({"stamp": sampled, **window})
    if unresolved:
        # Ближайшая граница должна успеть разрешиться даже при непрерывной дописи.
        if len(unresolved) > 2:
            unresolved.sort(key=lambda sample: sample["stamp"])
            unresolved = [unresolved[0], unresolved[-1]]
        pending = {"identity": owner["identity"], "observations": unresolved}
        if client_id := owner.get("clientId"):
            pending["clientId"] = client_id
        next_samples[email] = pending
    if observed:
        set_last_online(entry, observed, "traffic", stamp)
        if aggregate is not None and aggregate is not entry:
            set_last_online(aggregate, observed, "traffic", stamp)


def sync_retired_credentials(retired, runtime, bucket_time, stamp, access_seen, *, aggregate, history_changes,
                             defer_online=False):
    changed = set()
    for key, entry in retired.items():
        incoming, outgoing = record_runtime_sample(entry, runtime, entry["email"], bucket_time)
        entry["sampled"] = True
        if incoming or outgoing:
            changed.add(key)
            if key not in access_seen and not defer_online:
                set_last_online(entry, stamp, "traffic", stamp)
            entry["updated"] = stamp
        if aggregate is not None:
            # Клиент переноса уже есть в SQLite. Его дельту фиксируем в этом
            # прогоне, даже если команда переноса аварийно завершится.
            aggregate["incoming"] += incoming
            aggregate["outgoing"] += outgoing
            traffic_history.add_history_delta(aggregate, bucket_time, incoming, outgoing)
            history_changes.add_client(key[0], bucket_time, incoming, outgoing)
            online = entry.get("lastOnline", "")
            if online and max_time(aggregate.get("lastOnline", ""), online) == online:
                set_last_online(aggregate, online, entry["lastOnlineSource"], stamp)
            if entry.get("lastAccepted"):
                aggregate["lastAccepted"] = max_time(aggregate.get("lastAccepted", ""), entry["lastAccepted"])
            if incoming or outgoing:
                aggregate["updated"] = stamp
    return changed


def record_legacy_aggregate_history(legacy, history_changes):
    if not legacy:
        return
    cutoff = history_changes.cutoff.isoformat()
    for seed in legacy.values():
        recorded = seed.get("aggregate_history_changes", {})
        for day in tuple(recorded):
            if day < cutoff:
                del recorded[day]
    for (name, day, hour), (incoming, outgoing) in history_changes.clients.items():
        if name in legacy:
            history = legacy[name].setdefault("aggregate_history_changes", {})
            hours = history.setdefault(day, {})
            delta = hours.setdefault(f"{hour:02d}", [0, 0])
            delta[0] += incoming
            delta[1] += outgoing


def resolve_held_aliases(aliases, access, window, stamp):
    for email, alias in aliases.items():
        if "until" in alias:
            if access.reached(alias["until"], previous=True):
                del alias["until"]
            else:
                alias["until"] = access.previous_boundary(alias["until"])
        sample = alias.pop("pending_online", None)
        if sample:
            remaining = {}
            resolve_online(alias, alias, None, email, access, sample, remaining,
                           sampled="", window=window, stamp=stamp)
            if email in remaining:
                alias["pending_online"] = remaining[email]


def _sync_locked(progress: Progress, db_path: Path, deadline: float | None) -> bool:
    client_owners = {}
    client_entries = client_repository.db_clients(client_repository.load_db_sql(db_path=db_path))
    credentials = known_credentials(db_path, client_owners=client_owners, client_entries=client_entries)
    db = None
    runtime = {}
    if not credentials:
        db = traffic_repository.load_traffic_db_for_read(
            db_path=db_path, include_client_handoff=True, include_pending_access=True,
        )
        if not db.get(DB_FIELD) and not traffic_archives(paths().access_log):
            progress("No clients found.")
            return True

    if credentials or db.get(DB_FIELD):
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
        db = traffic_repository.load_traffic_db_for_read(
            db_path=db_path, include_client_handoff=True, include_pending_access=True,
        )
    changed_totals, retained_changes, next_pending, access = _calculate_sample(
        db, runtime, credentials, client_entries, client_owners, progress,
    )
    if deadline is not None and time.monotonic() >= deadline:
        progress("Traffic sync skipped: Xray stop deadline exceeded.")
        return False
    traffic_repository.save_totals(
        changed_totals,
        retained_changes,
        db_path=db_path,
        access_log=db.get("accessLog"),
        handoff=db.get(DB_FIELD),
        pending_access=next_pending,
    )
    if access.finished_archive is not None:
        try:
            remove_traffic_archive(access.finished_archive)
        except OSError as exc:
            progress(f"Cannot remove drained Xray access log archive: {exc}")
    if access.read_error is not None:
        raise StateError(f"Cannot read Xray access log {paths().access_log}: {access.read_error}") from access.read_error
    progress(f"Traffic stats saved: {db_path}")
    return True


def preview_for_list(config: dict, client_entries: dict, db: dict, runtime: dict) -> None:
    """Уточнить отдельный снимок для списка без сохранения итогов и удаления архивов."""
    owners = {}
    credentials = _credentials(config, client_entries, owners)
    # До первого замера показываем текущие счётчики ключа. Общий итог
    # без базы Stats API не позволяет приписать трафик отдельному ключу.
    credentials = {
        key: email for key, email in credentials.items()
        if db["credentials"].get(key[0])
        or any(value is not None for value in db["clients"].get(key[0], {}).get("last", {}).values())
    }
    _calculate_sample(db, runtime, credentials, client_entries, owners, lambda message: None)


def _calculate_sample(db, runtime, credentials, client_entries, client_owners, progress):
    """Рассчитать замер в памяти. Запись в SQLite и очистка архивов остаются в _sync_locked."""
    previous_totals = traffic_repository.TrafficTotals.from_snapshot(db).values()
    handoff = db.pop(DB_FIELD, {})
    orphan_handoff = db.get("orphanHandoff", False)
    retiring_clients = entries_for_operation(handoff)
    retired = {
        (client["name"], tag): entry
        for client in retiring_clients for tag, entry in client["credentials"].items()
    }
    for key in retired:
        credentials.pop(key, None)
    new_credential = next(((client["name"], client["target"]) for client in retiring_clients if client.get("target")), None)
    if new_credential in credentials and any(entry["email"] == credentials[new_credential] for entry in retired.values()):
        # У восстановленного подключения имя счётчика может совпасть с целевым.
        # До окончания переноса его замер принадлежит старому процессу Xray.
        del credentials[new_credential]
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
    history_cutoff = clock.subtract_months(bucket_time.date(), traffic_history.HISTORY_RETENTION_MONTHS)
    history_changes = traffic_history.HistoryChanges(history_cutoff)
    db["version"] = 2
    db["historyRetentionMonths"] = traffic_history.HISTORY_RETENTION_MONTHS
    entries = db.setdefault("clients", {})
    credential_entries = db.setdefault("credentials", {})
    pending_access = db.get("pendingAccess", {})
    before_add = pending_access.get("legacyBeforeAdd", {})
    skip_aggregate_seed.update(before_add)
    # Прежний владелец наследует исправленную историю по времени старого замера.
    # Держим восстановленные байты отдельно от прироста новых ключей.
    old_history_changes = traffic_history.HistoryChanges(history_cutoff)
    repaired = traffic_consistency.repair_retained_history_gaps(
        {"clients": {name: entries[name] for name in before_add if name in entries}},
        client_entries, history_cutoff, bucket_time, old_history_changes,
    )
    legacy_samples = pending_access.get("legacy", {})
    legacy_horizons = pending_access.get("legacyHorizons", {})
    online_samples = {
        email: sample for email, sample in pending_access.get("online", {}).items()
        if not sample.get("clientId") or matches_access_owner(sample, client_owners.get(sample["identity"][0]))
    }
    held_online = {
        entry["email"]: entry["pending_online"] for entry in retired.values() if entry.get("pending_online")
    }
    held_aliases = {
        email: alias for client in retiring_clients for email, alias in client.get("retired_access", {}).items()
    }
    held_online.update({
        email: alias["pending_online"] for email, alias in held_aliases.items() if alias.get("pending_online")
    })
    replay_windows = {
        sample["email"]: legacy_online_window(sample)
        for samples in legacy_samples.values() for sample in samples.values()
    }
    retired_access = pending_access.get("retiredAccess", {})
    watermark = pending_access.get("watermark")
    credential_counts = Counter(name for name, _ in credentials)
    active_emails = set(credentials.values())
    retained_aliases = {}
    for email, sample in (online_samples | retired_access).items():
        name = sample["identity"][0]
        owner = client_owners.get(name)
        if email not in active_emails and name in credential_counts and matches_access_owner(sample, owner):
            until = sample["until"] if email in retired_access else online_observations(sample)[-1]["until"]
            retained_aliases[email] = {**owner, "until": until}
    unresolved_legacy = {
        name for name, count in credential_counts.items() if count > 1 and name in entries and not credential_entries.get(name)
    } - pending_legacy_seed.keys()
    unresolved_legacy.update(before_add)

    def eligible_for_legacy(name, tag):
        return name not in before_add or tag in before_add[name]["candidates"]

    default_credentials = {}
    for (name, tag), email in credentials.items():
        if (name in unresolved_legacy or name in pending_legacy_seed) and eligible_for_legacy(name, tag):
            default_credentials.setdefault(name, (tag, email))
    # Отключение меняет порядок credentials в конфиге, пока журнал дочитывается.
    for name, (tag, email) in pending_access.get("legacyDefaults", {}).items():
        if name in default_credentials and credentials.get((name, tag)) == email and eligible_for_legacy(name, tag):
            default_credentials[name] = (tag, email)

    def claim_legacy_seed(key):
        name, tag = key
        if name in before_add and eligible_for_legacy(name, tag):
            # Общий итог уже включает первые байты новых ключей. Старому
            # владельцу достаются только его прежние счётчики и бакеты.
            seed = before_add.pop(name)
            unresolved_legacy.discard(name)
            entry = legacy_baseline(seed, deepcopy(entries[name].get("history", {})))
            entry["email"] = credentials[key]
            credential_entries.setdefault(name, {})[tag] = entry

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

    def claim_default_legacy(name):
        retired_key = pending_legacy_seed.get(name)
        fallback = default_credentials.pop(name, None)
        if retired_key is not None:
            claim_legacy_seed(retired_key)
        elif fallback is not None:
            tag, email = fallback
            claim_legacy_seed((name, tag))
            ensure_credential_entry(db, name, tag, email)

    def seed_legacy_before_later_event(key, batch, position):
        name, tag = key
        if not eligible_for_legacy(name, tag):
            return
        # Учитываем для выбора legacy-владельца только журнал до границы
        # первого сохранённого замера. Остальные события уточняют онлайн.
        if name in legacy_horizons and position > batch.previous_order(legacy_horizons[name]):
            claim_default_legacy(name)
        else:
            default_credentials.pop(name, None)

    # Для удаления подключения выбор сделан по снимку журнала до изменения
    # клиентских данных. Записи, появившиеся позже, не могут сменить baseline.
    for client in retiring_clients:
        name = client["name"]
        if name not in pending_legacy_seed or "legacy_owner_email" not in client:
            continue
        email = client["legacy_owner_email"]
        available = {key: value for key, value in credentials.items() if key[0] == name}
        key = next((key for key, entry in retired.items() if key[0] == name and entry["email"] == email), None)
        if key is not None:
            claim_legacy_seed(key)
        else:
            key = next((key for key, value in available.items() if value == email), None)
            if key is not None:
                claim_legacy_seed(key)
                ensure_credential_entry(db, *key, available[key])

    for name, seed in tuple(before_add.items()):
        if len(seed["candidates"]) == 1:
            claim_default_legacy(name)

    if not orphan_handoff and any(client.get("legacy_waiting") for client in retiring_clients):
        # При компенсации во время рестарта сохраняем следующий замер, пока
        # исходные credentials ещё не восстановлены в SQLite.
        access = AccessSync(more=True)
    else:
        access = sync_access_log(
            db, credentials | {key: entry["email"] for key, entry in retired.items()}, stamp,
            retired=retired, new_credential=new_credential,
            skip_aggregate_seed=skip_aggregate_seed, claim_legacy_seed=claim_legacy_seed,
            previous_horizon=watermark, online_samples=online_samples | held_online, replay_windows=replay_windows,
            legacy_event=seed_legacy_before_later_event,
            retained_aliases=retained_aliases | {
                email: {**alias, "target": alias} for email, alias in held_aliases.items() if "until" in alias
            },
        )
    window = sample_window(access, watermark)
    resolve_held_aliases(held_aliases, access, window, stamp)
    access_seen = access.seen
    reached_legacy = {name for name, horizon in legacy_horizons.items() if access.reached(horizon, previous=True)}
    if not access.more:
        reached_legacy.update(legacy_samples)
        reached_legacy.update(before_add)
    for name in reached_legacy:
        claim_default_legacy(name)
    if access.more:
        waiting_handoff = pending_legacy_seed.keys()
        deferred = (unresolved_legacy - reached_legacy - {name for name, _ in access_seen}) | waiting_handoff
        deferred.update(before_add)
    else:
        waiting_handoff = set()
        deferred = set()
        for key in tuple(pending_legacy_seed.values()):
            if key is not None:
                claim_legacy_seed(key)
    next_legacy = {name: samples for name, samples in legacy_samples.items() if name in deferred}
    next_online = {}
    next_retired_access = {
        email: {**alias, "until": access.previous_boundary(alias["until"])} for email, alias in retained_aliases.items()
        if email in retired_access and not access.reached(alias["until"], previous=True)
    }
    cutoff_text = history_cutoff.isoformat()

    for (name, connection_tag), email in credentials.items():
        if name in deferred and eligible_for_legacy(name, connection_tag):
            stage_legacy_sample(next_legacy.setdefault(name, {}), connection_tag, runtime, email,
                                bucket_time, stamp, cutoff_text, window, access)
            continue
        entry = traffic_repository.ensure_entry(entries, name, email)
        credential_entry = ensure_credential_entry(
            db, name, connection_tag, email,
            seed_from_aggregate=(name, connection_tag) != new_credential and name not in skip_aggregate_seed,
        )
        staged = legacy_samples.get(name, {}).get(connection_tag)
        replayed = None
        if staged and staged["email"] == email:
            updated = apply_staged_sample(name, connection_tag, credential_entry, entry, staged, history_changes)
            replayed = replayed_online(staged, updated, (name, connection_tag), access, window)
        delta_up, delta_down = record_runtime_sample(credential_entry, runtime, email, bucket_time)
        history_changes.add_credential(name, connection_tag, bucket_time, delta_up, delta_down)
        entry["incoming"] = int(entry.get("incoming", 0)) + delta_up
        entry["outgoing"] = int(entry.get("outgoing", 0)) + delta_down
        traffic_history.add_history_delta(entry, bucket_time, delta_up, delta_down)
        history_changes.add_client(name, bucket_time, delta_up, delta_down)
        traffic_changed = delta_up > 0 or delta_down > 0
        resolve_online(
            client_owners.get(name) or access_owner(name, {}), credential_entry, entry, email, access,
            online_samples.get(email), next_online,
            sampled=stamp if traffic_changed and (name, connection_tag) not in access.fresh else "",
            replayed=replayed, window=window, stamp=stamp,
        )
        if traffic_changed:
            credential_entry["updated"] = stamp
            entry["updated"] = stamp
        # До выбора владельца оставляем прежнюю общую базу.
        if name not in before_add:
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
        if name in waiting_handoff:
            client["legacy_waiting"] = True
            for tag, retired_entry in client["credentials"].items():
                stage_legacy_sample(next_legacy.setdefault(name, {}), tag, runtime, retired_entry["email"],
                                    bucket_time, stamp, cutoff_text, window, access)
            continue
        aggregate = entries.get(name) if client.get("target") or client.get("keep_aggregate") else None
        replays = {}
        if orphan_handoff and aggregate is not None:
            for tag, retired_entry in client["credentials"].items():
                staged = legacy_samples.get(name, {}).get(tag)
                if staged and staged["email"] == retired_entry["email"]:
                    updated = apply_staged_sample(name, tag, retired_entry, aggregate, staged, history_changes)
                    replayed = replayed_online(staged, updated, (name, tag), access, window)
                    if replayed:
                        replays[(name, tag)] = replayed
            client.pop("legacy_waiting", None)
        retiring = {(name, tag): entry for tag, entry in client["credentials"].items()}
        defer_online = access.more
        changed = sync_retired_credentials(
            retiring,
            runtime, bucket_time, stamp, access.fresh, aggregate=aggregate, history_changes=history_changes,
            defer_online=defer_online,
        )
        if defer_online and aggregate is not None:
            owner = client_owners.get(name)
            if owner and access.batch is not None:
                # Последние события старого ключа нужны для итогов клиента
                # даже при нулевой дельте финального замера Stats API.
                for retired_entry in retiring.values():
                    next_retired_access[retired_entry["email"]] = {
                        **owner, "until": access.batch.horizon,
                    }
        deferred_samples = changed - access.fresh if defer_online else set()
        held_keys = {key for key, entry in retiring.items() if entry.get("pending_online")}
        removed_online = {}
        for key in replays.keys() | deferred_samples | held_keys:
            retired_entry = retiring[key]
            email = retired_entry["email"]
            previous = held_online.get(email) or online_samples.get(email)
            owner = client_owners.get(name) or previous or access_owner(name, {})
            resolve_online(owner, retired_entry, aggregate, email, access,
                           previous, next_online if aggregate is not None else removed_online,
                           sampled=stamp if key in deferred_samples else "",
                           replayed=replays.get(key), window=window, stamp=stamp)
            retained_aliases.pop(email, None)
        if aggregate is None:
            for retired_entry in retiring.values():
                email = retired_entry["email"]
                if email in removed_online:
                    retired_entry["pending_online"] = removed_online[email]
                else:
                    retired_entry.pop("pending_online", None)
    if retiring_clients:
        db[DB_FIELD] = {} if orphan_handoff and not waiting_handoff else handoff
    # Общая строка создаётся в цикле активных credentials. Обновляем её после
    # инициализации ключей, чтобы отложенные события не попали в новый ключ.
    for name, marks in access.alias_marks.items():
        aggregate = entries[name]
        set_last_online(aggregate, marks["lastOnline"], marks["lastOnlineSource"], stamp)
        aggregate["lastAccepted"] = max_time(aggregate.get("lastAccepted", ""), marks["lastAccepted"])
        normalize_future_last_online(aggregate, stamp)
    for email in retained_aliases.keys() & online_samples.keys():
        owner = retained_aliases[email]
        name = owner["identity"][0]
        aggregate = entries[name]
        resolve_online(owner, aggregate, aggregate, email, access, online_samples[email], next_online,
                       sampled="", window=window, stamp=stamp)
    prune_history(db, bucket_time)
    record_legacy_aggregate_history(before_add, history_changes)
    for bucket, amounts in old_history_changes.clients.items():
        traffic_history.add_bucket_delta(history_changes.clients, bucket, *amounts)
    repaired.extend(traffic_consistency.repair_retained_history_gaps(
        db, client_entries, history_cutoff, bucket_time, history_changes,
    ))
    if repaired:
        progress(f"Repaired retained traffic history gaps for clients: {', '.join(gap.name for gap in repaired)}")
    legacy = {name: entry for (name, _), entry in retired.items() if "legacy_baseline" in entry}
    record_legacy_aggregate_history(legacy, history_changes)
    db["updated"] = stamp
    if new_credential is not None and new_credential not in previous_totals:
        # Незавершённый перенос из прежней версии ещё не создал базу целевого ключа.
        name, tag = new_credential
        db["credentials"].get(name, {}).pop(tag, None)
    totals = traffic_repository.TrafficTotals.from_snapshot(db)
    changed_totals = totals.changed_since(previous_totals)
    retained_changes = history_changes.for_owners(totals.clients, totals.credentials)
    next_pending = {key: value for key, value in (
        ("legacyBeforeAdd", before_add), ("legacy", next_legacy),
        ("online", next_online), ("retiredAccess", next_retired_access),
    ) if value}
    if access.more:
        next_watermark = access.batch.horizon if access.batch else watermark
        if next_watermark:
            next_pending["watermark"] = next_watermark
        horizons = {
            name: access.previous_boundary(legacy_horizons[name]) if name in legacy_horizons else next_watermark
            for name in next_legacy
        }
        if any(horizons.values()):
            next_pending["legacyHorizons"] = {name: boundary for name, boundary in horizons.items() if boundary}
        defaults = {name: default_credentials[name] for name in next_legacy.keys() & default_credentials.keys()}
        if defaults:
            next_pending["legacyDefaults"] = defaults
    return changed_totals, retained_changes, next_pending if pending_access or next_pending else None, access


def _exec_stop_deadline() -> float | None:
    started = time.monotonic()
    stop_timeout = systemd.xray_stop_timeout()
    return None if stop_timeout is None else started + stop_timeout


def run(progress: Progress, *, exec_stop: bool = False, archive_catch_up: bool = False) -> bool:
    """Сохраняет трафик под traffic.lock. Возвращает False, если прогон пропущен."""
    deadline = _exec_stop_deadline() if exec_stop else None
    timeout = DEFAULT_TIMEOUT if deadline is None else max(0.0, deadline - time.monotonic())
    archives_only = archive_catch_up and not exec_stop
    access_log = paths().access_log
    if archives_only and not traffic_archives(access_log):
        return True
    with traffic_lock(timeout=timeout, purpose="traffic-sync"):
        if archives_only:
            try:
                if not rotated_traffic_archives(access_log):
                    return True
            except OSError:
                # В обычном чтении ошибка будет обработана вместе с замером Stats API.
                pass
        return _sync_locked(progress, paths().manager_db, deadline)
