"""Чтение access.log порциями и управление очередью архивов трафика."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
import re

from xray_vps_manager.core import copytruncate
from xray_vps_manager.core.fs import LineBatch, complete_line_batch, read_line_batch, remove_path
from xray_vps_manager.core.indexed_gzip import BLOCK_SIZE, IndexedGzip, publish_indexed_gzip, release_raw_contents, write_indexed_gzip
from xray_vps_manager.core.locks import traffic_lock


TRAFFIC_LOG_READ_LIMIT = 1024 * 1024
_ARCHIVE_OPEN = ".open"
_ARCHIVE_SEALED = ".sealed"
_ARCHIVE_INDEXED = ".indexed"


def traffic_archives(path: Path) -> list[Path]:
    pattern = re.compile(rf"\.{re.escape(path.name)}\.traffic-\d{{8}}-\d{{12}}Z\.(open|sealed|indexed)")
    return sorted(item for item in path.parent.glob(f".{path.name}.traffic-*") if pattern.fullmatch(item.name))


def _unrenamed_references(path: Path, archives: list[Path]) -> set[Path]:
    open_archives = [archive for archive in archives if archive.suffix == _ARCHIVE_OPEN]
    if not open_archives:
        return set()
    try:
        active = path.stat()
    except FileNotFoundError:
        return set()

    references = set()
    for archive in open_archives:
        try:
            archived = archive.stat()
        except FileNotFoundError:
            continue
        if (archived.st_dev, archived.st_ino) == (active.st_dev, active.st_ino):
            references.add(archive)
    return references


def rotated_traffic_archives(path: Path) -> list[Path]:
    """Завершённые поколения и прежние архивы после rename."""
    copytruncate.require_stable(path)
    archives = traffic_archives(path)
    unrenamed = _unrenamed_references(path, archives)
    return [archive for archive in archives if archive not in unrenamed]


def next_traffic_archive_stamp(path: Path, now: datetime, *others: Path) -> str:
    """Выбрать имя позже любого ожидающего архива, в том числе после перевода часов."""
    stamp_format = copytruncate.STAMP_FORMAT
    stamps = [item.stem.rsplit(".traffic-", 1)[1] for item in traffic_archives(path)]
    for log in (path, *others):
        if record := copytruncate.last_rotation(log):
            stamps.append(record.stamp)
    if stamps:
        latest = datetime.strptime(max(stamps), stamp_format).replace(tzinfo=now.tzinfo)
        now = max(now, latest + timedelta(microseconds=1))
    while True:
        stamp = now.strftime(stamp_format)
        names = [log.with_name(f"{log.name}.{stamp}{suffix}") for log in (path, *others) for suffix in ("", ".gz")]
        activity = copytruncate.activity_reference_path(path, stamp)
        names.extend((copytruncate.reference_path(path, stamp).with_suffix(".index"),
                      activity, activity.with_suffix(".index")))
        if not any(item.exists() or item.is_symlink() for item in names):
            return stamp
        now += timedelta(microseconds=1)


def discard_unrenamed_references(path: Path) -> None:
    for reference in _unrenamed_references(path, traffic_archives(path)):
        reference.unlink(missing_ok=True)


def retain_traffic_archive(path: Path, stamp: str) -> Path:
    """Сохранить inode при штатной ротации до дочитывания трафиком."""
    # Ротация держит traffic.lock. Если она прервалась до rename, сам журнал
    # остался на месте и его прежние временные ссылки можно безопасно убрать.
    discard_unrenamed_references(path)
    archive = path.with_name(f".{path.name}.traffic-{stamp}{_ARCHIVE_OPEN}")
    archive.hardlink_to(path)
    return archive


def seal_traffic_archives(path: Path, *, include_latest: bool = True) -> None:
    archives = rotated_traffic_archives(path)
    for archive in archives if include_latest else archives[:-1]:
        if archive.suffix == _ARCHIVE_OPEN:
            archive.rename(archive.with_suffix(_ARCHIVE_SEALED))


def remove_traffic_archive(reference: Path) -> None:
    reference.unlink(missing_ok=True)
    reference.with_suffix(".index").unlink(missing_ok=True)


def _indexed_archive_path(path: Path, reference: Path) -> Path:
    stamp = reference.stem.rsplit(".traffic-", 1)[1]
    return path.with_name(f"{path.name}.{stamp}.gz")


def prepare_traffic_archive_removal(path: Path, archive: Path, cutoff: float) -> bool:
    """Под обеими блокировками сохранить gzip, пока он нужен хотя бы одному читателю."""
    stamp = archive.name.removeprefix(f"{path.name}.").removesuffix(".gz")
    if not re.fullmatch(r"\d{8}-\d{12}Z", stamp) or archive.suffix != ".gz":
        return True
    prefix = f".{path.name}.traffic-{stamp}"
    if path.with_name(prefix + _ARCHIVE_OPEN).exists():
        return False
    indexed = path.with_name(prefix + _ARCHIVE_INDEXED)
    activity = copytruncate.activity_reference_path(path, stamp)
    if copytruncate.link_exists(activity):
        return False
    # Если активность закончила первой, её ссылка на индекс отличает новую
    # пару от старой очереди, которая по-прежнему живёт до срока хранения.
    activity_index = activity.with_suffix(".index")
    if copytruncate.link_exists(activity_index):
        if copytruncate.link_exists(indexed):
            return False
        activity_index.unlink()
    if indexed.exists():
        remove_traffic_archive(indexed)
        return True
    reference = path.with_name(prefix + _ARCHIVE_SEALED)
    try:
        info = reference.stat()
    except FileNotFoundError:
        # После прерывания remove_traffic_archive указатель мог уже исчезнуть.
        reference.with_suffix(".index").unlink(missing_ok=True)
        return True
    # После сбоя рестарта Xray мог дописать данные уже после создания gzip.
    if info.st_size and info.st_mtime >= cutoff:
        return False
    remove_traffic_archive(reference)
    return True


def compact_traffic_archives(path: Path, max_raw_bytes: int) -> None:
    """Сжать старые закрытые файлы очереди сверх порога. Открытый inode остаётся доступен Xray."""
    staging = path.with_name(f".{path.name}.traffic-staging")
    # Ротация уже держит manager.lock. Одна служебная папка на журнал
    # позволяет убрать временную копию после прерванной предыдущей ротации.
    remove_path(staging)
    with traffic_lock(purpose="compact-access-archives"):
        retained = [(item, item.stat()) for item in traffic_archives(path) if item.suffix == _ARCHIVE_SEALED]
    total = sum(info.st_size for _, info in retained)
    for item, info in retained:
        if total <= max_raw_bytes:
            break
        if info.st_size:
            _compact_traffic_archive(path, item, info, staging)
            total -= info.st_size


def _compact_traffic_archive(path: Path, reference: Path, source_info, staging: Path) -> None:
    compressed = _indexed_archive_path(path, reference)
    index = reference.with_suffix(".index")
    staging.mkdir(mode=0o700)
    try:
        staged_archive = staging / "archive.gz"
        staged_index = staging / "index"
        try:
            write_indexed_gzip(reference, staged_archive, staged_index, size=source_info.st_size)
        except FileNotFoundError:
            if not reference.exists():
                return  # Параллельный sync дочитал и удалил ссылку.
            raise
        with traffic_lock(purpose="compact-access-archives"):
            try:
                current = reference.stat()
            except FileNotFoundError:
                return
            if (current.st_ino, current.st_size) != (source_info.st_ino, source_info.st_size):
                raise OSError(f"Rotated log changed while compacting: {reference}")
            publish_indexed_gzip(staged_archive, staged_index, compressed, index, source_mtime_ns=current.st_mtime_ns)
            release_raw_contents(reference)
    finally:
        remove_path(staging)


@dataclass(frozen=True)
class TrafficBatch:
    path: Path
    lines: LineBatch
    sealed: bool
    generations: dict[int, int]
    horizon: tuple[int, int]
    truncated_inodes: frozenset[int] = frozenset()

    def order(self, position) -> tuple[int, int]:
        inode, offset = position
        return self.generations.get(inode, -1), offset

    def previous_boundary(self, position):
        # Минус один оставляет старую границу перед новыми строками того же inode
        # и сохраняет это различие при дальнейшем чтении предыдущих архивов.
        if position and position[0] in self.truncated_inodes:
            return position[0], -1
        return position

    def previous_order(self, position) -> tuple[int, int]:
        return self.order(self.previous_boundary(position))

    def reached(self, position, *, previous: bool = False) -> bool:
        cursor = self.order((self.lines.inode, self.lines.offset))
        target = self.previous_order(position) if previous else self.order(position)
        if cursor >= target or (not self.lines.more and target == (cursor[0] + 1, 0)):
            return True
        partial_through = self.lines.partial_through
        return partial_through is not None and target[0] == cursor[0] and target[1] <= partial_through


def indexed_archive(path: Path, reference: Path, record: copytruncate.Generation) -> IndexedGzip:
    """Обе очереди указывают на одни и те же inode индекса и gzip."""
    compressed = copytruncate.archive_path(path, record.stamp)
    index = reference.with_suffix(".index")
    try:
        if index.lstat().st_ino != record.index or compressed.lstat().st_ino != record.compressed:
            raise OSError(f"Invalid indexed log generation: {reference}")
        archived = IndexedGzip.from_index(compressed, index)
    except FileNotFoundError as exc:
        raise OSError(f"Incomplete indexed log generation: {reference}") from exc
    if archived.size != record.size or archived.inode != record.compressed:
        raise OSError(f"Invalid indexed log generation: {reference}")
    return archived


def _traffic_file_info(path: Path, candidate: Path) -> tuple[int, int, IndexedGzip | None] | None:
    try:
        info = candidate.stat()
    except FileNotFoundError:
        return None
    size = info.st_size
    index = candidate.with_suffix(".index")
    if candidate == path:
        return copytruncate.active_generation(path, info), size, None
    if candidate.suffix == _ARCHIVE_INDEXED:
        record = copytruncate.Generation.read(candidate)
        if candidate != copytruncate.reference_path(path, record.stamp):
            raise OSError(f"Invalid indexed log generation: {candidate}")
        return record.previous, record.size, indexed_archive(path, candidate, record)
    # До фиксации индекса и освобождения блоков читается исходный файл.
    if candidate.suffix == _ARCHIVE_SEALED and size == 0 and index.exists():
        archived = IndexedGzip.from_index(_indexed_archive_path(path, candidate), index)
        return info.st_ino, archived.size, archived
    return info.st_ino, size, None


def _keep_open_archive_horizon(path: Path, candidate: Path, size: int, archives: list[Path]) -> bool:
    # Пустой новый журнал не подтверждает, что Xray перестал писать в старый.
    return candidate == path and size == 0 and bool(archives) and archives[-1].suffix == _ARCHIVE_OPEN


def traffic_log_horizon(path: Path) -> tuple[int, int] | None:
    """Снять границу записанных байтов, не читая содержимое журнала."""
    archives = rotated_traffic_archives(path)
    for candidate in (path, *reversed(archives)):
        info = _traffic_file_info(path, candidate)
        if info is None:
            continue
        inode, size, _ = info
        if not _keep_open_archive_horizon(path, candidate, size, archives):
            return inode, size
    return None


def read_traffic_batch(
    path: Path, state: dict, *, limit: int = TRAFFIC_LOG_READ_LIMIT, previous_extents: dict[int, int] | None = None,
) -> TrafficBatch:
    archives = rotated_traffic_archives(path)
    source = archives[0] if archives else path
    generations = {}
    truncated_inodes = set()
    horizon = None
    indexed = None
    source_extent = None
    previous_extents = previous_extents or {}
    for generation, candidate in enumerate([*archives, path]):
        info = _traffic_file_info(path, candidate)
        if info is None:
            continue
        candidate_inode, size, archived = info
        if candidate_inode in generations:
            raise OSError(f"Duplicate access log generation: {candidate}")
        generations[candidate_inode] = generation
        previous_size = previous_extents.get(candidate_inode, 0)
        if candidate == source:
            indexed = archived
            source_extent = (candidate_inode, previous_size)
        if size < previous_size:
            truncated_inodes.add(candidate_inode)
        if not _keep_open_archive_horizon(path, candidate, size, archives):
            horizon = (candidate_inode, size)
    # Следующий архив создаётся только для непустого файла. Он или запись
    # в активном журнале подтверждает, что Xray сменил старый inode.
    sealed = source.suffix in (_ARCHIVE_SEALED, _ARCHIVE_INDEXED) or len(archives) > 1 or bool(
        archives and horizon and generations[horizon[0]] == len(archives) and horizon[1] > 0,
    )
    inode = state.get("inode")
    offset = 0 if inode in truncated_inodes else int(state.get("offset", 0) or 0)
    if indexed is None:
        batch = read_line_batch(
            source, inode=inode, offset=offset, limit=limit, sealed=sealed, previous_extent=source_extent,
            identify=copytruncate.active_generation if source == path else None,
        )
    else:
        source_inode = source_extent[0]
        if inode != source_inode or not 0 <= offset <= indexed.size:
            offset = 0
        lookbehind = bool(offset)
        start = offset - lookbehind
        # Маленькая порция может начинаться дальше своего размера внутри блока.
        # Даже с префиксом распаковываем не более 1 МиБ.
        raw, budget = indexed.read_window(start, min(TRAFFIC_LOG_READ_LIMIT, limit + start % BLOCK_SIZE))
        batch = complete_line_batch(
            raw[lookbehind:], inode=source_inode, offset=offset, budget=budget - lookbehind,
            end_of_file=indexed.size, starts_at_line=not lookbehind or raw[:1] == b"\n", sealed=True,
        )
    if batch.truncated:
        truncated_inodes.add(batch.inode)
    generations.setdefault(batch.inode, 0)
    if horizon is None or (horizon[0] == batch.inode and (batch.partial_through is not None or horizon[1] < batch.offset)):
        horizon = (batch.inode, batch.offset)
    return TrafficBatch(source, batch, sealed, generations, horizon, frozenset(truncated_inodes))
