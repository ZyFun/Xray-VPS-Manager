"""Activity export archive helpers."""

from __future__ import annotations

import errno
import gzip
import json
import os
import re
import shlex
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from stat import S_ISREG
from typing import Callable, Iterator

from xray_vps_manager.activity import client_reports, reports, repository, settings
from xray_vps_manager.core import clock
from xray_vps_manager.core.errors import ValidationError
from xray_vps_manager.core.local_transfer import default_ssh_target, format_ssh_target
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
        events_path.write_text(
            "\n".join(json.dumps(event, ensure_ascii=False) for event in events) + ("\n" if events else ""),
            encoding="utf-8",
        )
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
            + "\n",
            encoding="utf-8",
        )
        readme_path.write_text(
            "Xray VPS Manager activity export.\n"
            "This archive contains connection metadata only, not decrypted HTTPS contents.\n"
            "Treat it as sensitive personal data.\n",
            encoding="utf-8",
        )
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(events_path, arcname="events.jsonl")
            tar.add(summary_path, arcname="summary.json")
            tar.add(readme_path, arcname="README.txt")

    os.chmod(archive, 0o600)
    return archive


def _resolve_path(path: Path) -> Path:
    # В Python 3.12 Path.resolve при цикле ссылок выдаёт RuntimeError вместо OSError.
    return Path(os.path.realpath(path, strict=True))


def resolve_export_archive(value: str) -> Path:
    export_dir = paths().export_dir
    path = Path(value).expanduser()
    if not path.exists():
        path = export_dir / value
    return _archive_file(path, _resolve_path(export_dir))


def _archive_file(path: Path, export_root: Path) -> Path:
    # Ядро отвергает ссылку на «файл/», но realpath может убрать завершающий слеш.
    if not S_ISREG(path.stat().st_mode):
        raise ValidationError(f"Activity export is not a regular file: {path}")
    archive = _resolve_path(path)
    if archive.parent != export_root:
        raise ValidationError(f"Refusing to use an archive outside {paths().export_dir}: {path}")
    if not archive.name.endswith(".tar.gz"):
        raise ValidationError("Refusing to use a file that does not look like a .tar.gz activity export.")
    if not archive.is_file():
        raise ValidationError(f"Activity export is not a regular file: {path}")
    return archive


def _checked_archive(value):
    try:
        return resolve_export_archive(value)
    except (FileNotFoundError, NotADirectoryError):
        raise ValidationError(f"Activity export archive not found: {value}") from None


@activity_lock(purpose="download-command")
def download_source(value, ssh_target):
    archive = _checked_archive(value)
    if not ssh_target:
        server_addr = (settings.server_env_values().get("SERVER_ADDR") or os.environ.get("SERVER_ADDR", "")).strip()
        ssh_target = default_ssh_target(server_addr)
    else:
        ssh_target = format_ssh_target(ssh_target)
    return archive, ssh_target


@activity_lock(purpose="export-list", allow_missing_holder_on_enospc=True)
def list_exports():
    return export_archive_rows(reports.format_size)


def _archive_entries(*, warnings: list[str] | None = None) -> Iterator[tuple[Path, Path]]:
    """В списке остаётся имя ссылки, удаляется только проверенный файл внутри каталога."""
    export_dir = paths().export_dir
    try:
        root = _resolve_path(export_dir)
    except FileNotFoundError:
        return
    for path in export_dir.iterdir():
        if not path.name.endswith(".tar.gz"):
            continue
        try:
            archive = _archive_file(path, root)
        except (ValidationError, FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                continue  # Циклическая ссылка внутри каталога не указывает на файл.
            if warnings is None:
                raise
            warnings.append(f"WARN: failed to check {path}: {exc}")
            continue
        yield path, archive


def export_archive_rows(format_size: Callable[[int], str]) -> list[dict]:
    entries = []
    for entry, path in _archive_entries():
        try:
            entries.append((entry, path, path.stat()))
        except FileNotFoundError:
            continue
    rows = []
    for entry, path, stat in sorted(entries, key=lambda item: item[2].st_mtime, reverse=True):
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
        except (OSError, tarfile.ReadError) as exc:
            # tarfile может обернуть ошибку чтения в ReadError. Повреждённый
            # формат по-прежнему даёт строку без сводки, сбой ОС виден CLI.
            cause = exc.__cause__ if isinstance(exc, tarfile.ReadError) else exc
            if isinstance(cause, OSError) and not isinstance(cause, gzip.BadGzipFile):
                raise cause
        except Exception:
            pass
        rows.append({
            "path": str(entry),
            "file": entry.name,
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


def export_archives(*, warnings: list[str] | None = None) -> list[Path]:
    return sorted({archive for _, archive in _archive_entries(warnings=warnings)})


@activity_lock(purpose="export-delete-all", allow_missing_holder_on_enospc=True)
def remove_exports():
    removed, total_size, warnings = delete_all_exports()
    if removed or warnings:
        return removed, total_size, warnings
    return None


def delete_all_exports() -> tuple[int, int, list[str]]:
    total_size = 0
    removed = 0
    warnings = []
    for archive in export_archives(warnings=warnings):
        try:
            size = archive.stat().st_size
            archive.unlink()
        except OSError as exc:
            warnings.append(f"WARN: failed to delete {archive}: {exc}")
            continue
        total_size += size
        removed += 1
    return removed, total_size, warnings


def quote_local_path(value: str) -> str:
    if value == "~":
        return "~"
    home, separator, rest = value.partition("/")
    if separator and re.fullmatch(r"~(?:[A-Za-z0-9_][A-Za-z0-9_.-]*)?", home):
        return home + separator + (shlex.quote(rest) if rest else "")
    return shlex.quote(value)


def download_command(value: str, ssh_target: str | None, local_path: str) -> str:
    archive, ssh_target = download_source(value, ssh_target)
    target = local_path.rstrip("/") + "/"
    return f"scp {shlex.quote(ssh_target + ':' + str(archive))} {quote_local_path(target)}"

