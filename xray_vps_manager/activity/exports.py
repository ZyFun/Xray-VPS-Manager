"""Activity export archive helpers."""

from __future__ import annotations

import json
import os
import re
import shlex
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from xray_vps_manager.activity import client_reports, reports, repository, settings
from xray_vps_manager.core import clock
from xray_vps_manager.core.errors import ValidationError
from xray_vps_manager.core.locks import activity_lock
from xray_vps_manager.core.paths import paths


@activity_lock(purpose="export")
def export_client(name, start, end, *, progress=None) -> Path:
    display_tz, label = clock.activity_display_timezone(period=(start, end))
    events = list(client_reports.iter_events(name, start, end, display_tz))
    archive = create_client_export(name, start, end, events, reports.aggregate_events(events), timezone_label=label)
    if progress:
        progress(f"Export created: {archive}")
        progress(f"Events: {len(events)}")
        progress(f"Size: {reports.format_size(archive.stat().st_size)}")
    return archive


def create_client_export(name: str, start, end, events: list[dict], aggregate: dict, *, timezone_label: str) -> Path:
    export_dir = paths().export_dir
    repository.ensure_dirs()
    export_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(export_dir, 0o700)
    stamp = clock.now().strftime("%Y%m%d-%H%M%SZ")
    safe_name = re.sub(r"[^A-Za-z0-9_.@-]+", "_", name)
    archive = export_dir / f"xray-activity-{safe_name}-{start.isoformat()}-{end.isoformat()}-{stamp}.tar.gz"

    with tempfile.TemporaryDirectory(prefix="xray-activity-export-") as temp_name:
        temp_dir = Path(temp_name)
        events_path = temp_dir / "events.jsonl"
        summary_path = temp_dir / "summary.json"
        readme_path = temp_dir / "README.txt"
        events_path.write_text("\n".join(json.dumps(event, ensure_ascii=False) for event in events) + ("\n" if events else ""))
        summary_path.write_text(
            json.dumps(
                {
                    "client": name,
                    "period": {"start": start.isoformat(), "end": end.isoformat(), "timezone": timezone_label},
                    "generatedAt": clock.utc_stamp(),
                    "eventCount": aggregate["events"],
                    "uniqueHosts": len(aggregate["hosts"]),
                    "topPorts": aggregate["ports"],
                    "topOutbounds": aggregate["outbounds"],
                    "risks": aggregate["risks"],
                },
                indent=2,
                ensure_ascii=False,
            )
            + "\n"
        )
        readme_path.write_text(
            "Xray VPS Manager activity export.\n"
            "This archive contains connection metadata only, not decrypted HTTPS contents.\n"
            "Treat it as sensitive personal data.\n"
        )
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(events_path, arcname="events.jsonl")
            tar.add(summary_path, arcname="summary.json")
            tar.add(readme_path, arcname="README.txt")

    os.chmod(archive, 0o600)
    return archive


def resolve_export_archive(value: str) -> Path:
    export_dir = paths().export_dir
    path = Path(value).expanduser()
    if not path.exists():
        path = export_dir / value
    if not path.exists():
        raise FileNotFoundError(value)
    export_root = export_dir.resolve()
    archive = path.resolve()
    if archive.parent != export_root:
        raise PermissionError(str(path))
    if not archive.name.endswith(".tar.gz"):
        raise ValueError("not-tar-gz")
    return archive


def _checked_archive(value):
    try:
        return resolve_export_archive(value)
    except FileNotFoundError:
        raise ValidationError(f"Activity export archive not found: {value}") from None
    except PermissionError as exc:
        raise ValidationError(f"Refusing to use an archive outside {paths().export_dir}: {exc}") from exc
    except ValueError:
        raise ValidationError("Refusing to use a file that does not look like a .tar.gz activity export.") from None


@activity_lock(purpose="download-command")
def download_source(value, ssh_target):
    archive = _checked_archive(value)
    if not ssh_target:
        server_addr = (settings.server_env_values().get("SERVER_ADDR") or os.environ.get("SERVER_ADDR", "")).strip()
        ssh_target = default_ssh_target(server_addr)
    return archive, ssh_target


@activity_lock(purpose="export-list", allow_missing_holder_on_enospc=True)
def list_exports():
    return export_archive_rows(reports.format_size)


def export_archive_rows(format_size: Callable[[int], str]) -> list[dict]:
    export_dir = paths().export_dir
    rows = []
    if not export_dir.exists():
        return rows
    for path in sorted(export_dir.glob("*.tar.gz"), key=lambda item: item.stat().st_mtime if item.exists() else 0, reverse=True):
        try:
            stat = path.stat()
        except OSError:
            continue
        client = "-"
        period = "-"
        events = "-"
        try:
            with tarfile.open(path, "r:gz") as tar:
                member = tar.getmember("summary.json")
                handle = tar.extractfile(member)
                if handle:
                    summary = json.loads(handle.read().decode("utf-8"))
                    client = str(summary.get("client") or "-")
                    period_data = summary.get("period") or {}
                    start = period_data.get("start") or "-"
                    end = period_data.get("end") or "-"
                    period = f"{start}..{end}"
                    events = str(summary.get("eventCount", "-"))
        except Exception:
            pass
        rows.append({
            "path": str(path),
            "file": path.name,
            "created": datetime.fromtimestamp(stat.st_mtime, timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "size": format_size(stat.st_size),
            "client": client,
            "period": period,
            "events": events,
        })
    return rows


@activity_lock(purpose="export-delete", allow_missing_holder_on_enospc=True)
def delete_export(value: str) -> tuple[Path, int]:
    archive = _checked_archive(value)
    size = archive.stat().st_size
    archive.unlink()
    return archive, size


def export_archives() -> list[Path]:
    export_dir = paths().export_dir
    if not export_dir.exists():
        return []
    archives = []
    for path in sorted(export_dir.glob("*.tar.gz")):
        try:
            archive = path.resolve()
            if archive.parent == export_dir.resolve() and archive.is_file():
                archives.append(archive)
        except OSError:
            continue
    return archives


@activity_lock(purpose="export-delete-all", allow_missing_holder_on_enospc=True)
def remove_exports():
    if not paths().export_dir.exists() or not export_archives():
        return None
    return delete_all_exports()


def delete_all_exports() -> tuple[int, int, list[str]]:
    total_size = 0
    removed = 0
    warnings = []
    for archive in export_archives():
        try:
            size = archive.stat().st_size
            archive.unlink()
        except OSError as exc:
            warnings.append(f"WARN: failed to delete {archive}: {exc}")
            continue
        total_size += size
        removed += 1
    return removed, total_size, warnings


def default_ssh_target(server_addr: str) -> str:
    server_addr = (server_addr or "").strip()
    if server_addr:
        return server_addr if "@" in server_addr else f"root@{server_addr}"
    return "root@SERVER_HOST"


def quote_local_path(value: str) -> str:
    if value == "~":
        return "~"
    if value.startswith("~/"):
        rest = value[2:]
        return "~/" + (shlex.quote(rest) if rest else "")
    return shlex.quote(value)


def download_command(value: str, ssh_target: str, local_path: str) -> str:
    archive = resolve_export_archive(value)
    target = local_path.rstrip("/") + "/"
    return f"scp {shlex.quote(ssh_target + ':' + str(archive))} {quote_local_path(target)}"

