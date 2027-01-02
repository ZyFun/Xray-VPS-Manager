"""Файловая часть copytruncate. Вызывающий сериализует ротацию с читателями."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from datetime import datetime
import errno
import gzip
import os
from pathlib import Path
import re
import shutil
import stat
from struct import Struct

from xray_vps_manager.core import fs, indexed_gzip
from xray_vps_manager.core.locks import traffic_lock


STAMP_FORMAT = "%Y%m%d-%H%M%S%fZ"
_GENERATION_BASE = 1 << 62
_RECORD = Struct("!22sQQQQQQ")  # метка, устройство, inode, поколение, размер, inode gzip и индекса


def _stamp(value: bytes) -> str:
    if not re.fullmatch(rb"[0-9]{8}-[0-9]{12}Z", value):
        raise OSError("Invalid log rotation stamp")
    try:
        datetime.strptime(value.decode(), STAMP_FORMAT)
    except ValueError as exc:
        raise OSError("Invalid log rotation date") from exc
    return value.decode()


@dataclass(frozen=True)
class Generation:
    stamp: str
    device: int
    inode: int
    previous: int
    size: int
    compressed: int
    index: int
    volume: int | None = field(default=None, compare=False, repr=False)
    # Только для сверки записи перед усечением. Формат файловой очереди прежний.
    offsets_digest: bytes = field(default=b"", compare=False, repr=False)

    @property
    def current(self) -> int:
        # Отдельный диапазон положительных INTEGER. Метки возрастают даже
        # при переводе часов и после удаления всей очереди трафика.
        instant = datetime.strptime(self.stamp, STAMP_FORMAT)
        delta = instant - datetime.min
        return _GENERATION_BASE + delta // datetime.resolution

    def same_file(self, path: Path, saved: int) -> bool:
        """Относится ли сохранённая позиция к этому файлу до или после усечения."""
        record = self
        while saved not in (record.inode, record.current, record.previous):
            if record.previous == record.inode or not _GENERATION_BASE <= saved < record.previous:
                return False
            # Несколько ротаций без успешного pre-sync. Идём от текущей
            # метки к первому поколению файла, где previous равен inode.
            if record.previous >= record.current:
                raise OSError(f"Invalid log generation order: {path}")
            instant = datetime.min + (record.previous - _GENERATION_BASE) * datetime.resolution
            stamp = instant.strftime(STAMP_FORMAT)
            try:
                previous = Generation.read(activity_reference_path(path, stamp))
            except FileNotFoundError:
                try:
                    previous = Generation.read(reference_path(path, stamp))
                except FileNotFoundError:
                    # Без доказательства замены оставляем позицию для sync.
                    return True
            if (previous.current != record.previous or previous.volume != self.volume
                    or previous.inode != self.inode):
                raise OSError(f"Invalid previous log generation: {path}")
            record = previous
        return True

    def matches(self, info) -> bool:
        return (info.st_dev, info.st_ino) == (self.device, self.inode)

    def matches_published_log(self, path: Path, info) -> bool:
        """После публикации номер тома может измениться у журнала и метки вместе."""
        if self.inode != info.st_ino:
            return False
        if self.volume != info.st_dev:
            raise OSError(f"Log and generation are on different devices: {path}")
        return True

    def encode(self) -> bytes:
        return _RECORD.pack(self.stamp.encode(), self.device, self.inode, self.previous,
                            self.size, self.compressed, self.index)

    @classmethod
    def read(cls, path, *, opener=None):
        with open(path, "rb", opener=opener or _open_log) as handle:
            volume = os.fstat(handle.fileno()).st_dev
            record = handle.read(_RECORD.size + 1)
        if len(record) != _RECORD.size:
            raise OSError(f"Invalid log generation: {path}")
        stamp, *values = _RECORD.unpack(record)
        return cls(_stamp(stamp), *values, volume=volume)


@dataclass(frozen=True)
class _Stage:
    """Каталог принадлежит менеджеру, но его имя в каталоге журналов может смениться."""

    path: Path
    fd: int

    def check(self) -> None:
        info = os.fstat(self.fd)
        if (info.st_uid != os.getuid() or info.st_mode & 0o077
                or not os.path.samestat(info, self.path.lstat())):
            raise OSError(f"Unsafe or replaced log rotation staging area: {self.path}")

    def opener(self, name, flags):
        return os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=self.fd)

    def stat(self, name):
        return os.stat(name, dir_fd=self.fd, follow_symlinks=False)

    def files(self) -> set[str]:
        names = set(os.listdir(self.fd))
        if names - {"archive.gz", "index", "record", "armed", "prepared", "run"} or any(
            not stat.S_ISREG(self.stat(name).st_mode) for name in names
        ):
            raise OSError(f"Unexpected files in log rotation staging area: {self.path}")
        return names

    def write(self, name: str, data: bytes) -> None:
        with open(name, "xb", opener=self.opener) as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())

    def rename(self, old: str, new: str) -> None:
        os.rename(old, new, src_dir_fd=self.fd, dst_dir_fd=self.fd)
        os.fsync(self.fd)

    def remove(self) -> None:
        self.check()
        for name in self.files():
            os.unlink(name, dir_fd=self.fd)
        self.check()
        self.path.rmdir()
        fs.sync_path(self.path.parent)


@contextmanager
def _open_stage(path: Path, *, create: bool = False):
    directory = path.with_name(f".{path.name}.copy")
    if create:
        directory.mkdir(mode=0o700)
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        if create:
            raise
        yield None
        return
    try:
        stage = _Stage(directory, fd)
        stage.check()
        if create and os.listdir(fd):
            raise OSError(f"Log staging area is not empty: {directory}")
        yield stage
    finally:
        os.close(fd)


def _current(path: Path) -> Path:
    return path.with_name(f".{path.name}.generation")


def last_rotation(path: Path) -> Generation | None:
    try:
        return Generation.read(_current(path))
    except FileNotFoundError:
        return None


def _check_log(path: Path, info) -> None:
    directory = path.parent.stat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != directory.st_uid
            or info.st_dev != directory.st_dev):
        raise OSError(f"Unexpected log type or owner: {path}")


def check_log_path(path: Path) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    _check_log(path, info)


def _open_log(name, flags):
    return os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)


def require_stable(path: Path) -> None:
    with _open_stage(path) as stage:
        if stage and {"prepared", "armed"}.intersection(os.listdir(stage.fd)):
            raise OSError(f"Unfinished rotation of {path.name}. Retry rotate-raw-logs before reading")


def active_rotation(path: Path, info) -> Generation | None:
    require_stable(path)
    record = last_rotation(path)
    return record if record and record.matches_published_log(path, info) else None


def active_generation(path: Path, info) -> int:
    """До первого copytruncate все сохранённые позиции относятся к физическому inode."""
    record = active_rotation(path, info)
    return record.current if record else info.st_ino


def _run(path: Path) -> Path:
    return path.with_name(f".{path.name}.rotation")


@dataclass(frozen=True)
class RotationRun:
    stamp: str
    error_stamp: str
    local_date: str

    def save(self, path: Path, *, create: bool) -> None:
        data = (self.stamp + self.error_stamp + self.local_date).encode()
        with _open_stage(path, create=True) as stage:
            try:
                stage.write("run", data)
                stage.check()
                if create:
                    os.link("run", _run(path), src_dir_fd=stage.fd, follow_symlinks=False)
                else:
                    os.replace("run", _run(path), src_dir_fd=stage.fd)
                fs.sync_path(path.parent)
            finally:
                stage.remove()


def unfinished_run(path: Path) -> RotationRun | None:
    try:
        with open(_run(path), "rb", opener=_open_log) as handle:
            data = handle.read(55)
    except FileNotFoundError:
        return None
    try:
        day = datetime.strptime(data[44:].decode(), "%Y-%m-%d").date()
    except ValueError as exc:
        raise OSError("Invalid log rotation day") from exc
    return RotationRun(_stamp(data[:22]), _stamp(data[22:44]), day.isoformat())


def finish_run(path: Path) -> None:
    _run(path).unlink()
    fs.sync_path(path.parent)


def archive_path(path: Path, stamp: str) -> Path:
    return path.with_name(f"{path.name}.{stamp}.gz")


def reference_path(path: Path, stamp: str) -> Path:
    return path.with_name(f".{path.name}.traffic-{stamp}.indexed")


def activity_reference_path(path: Path, stamp: str) -> Path:
    return path.with_name(f".{path.name}.activity-{stamp}.indexed")


def link_exists(path: Path) -> bool:
    """Ошибка проверки очереди не означает, что архив уже можно удалить."""
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _outputs(path: Path, record: Generation, *, recovering: bool = False):
    yield "archive.gz", archive_path(path, record.stamp)
    if record.index:
        reference = reference_path(path, record.stamp)
        yield "index", reference.with_suffix(".index")
        yield "record", reference
        # Два читателя освобождают свои ссылки независимо. Все имена публикуются
        # в одной фазе prepared, до проверки размера и усечения.
        activity = activity_reference_path(path, record.stamp)
        index = activity.with_suffix(".index")
        if recovering and not link_exists(activity) and not link_exists(index):
            # До обновления прерванная операция armed имела только очередь трафика.
            return
        yield "index", index
        yield "record", activity


def _check_outputs(path: Path, record: Generation, stage: _Stage, *, recovering: bool = False) -> None:
    stage.check()
    for name, target in _outputs(path, record, recovering=recovering):
        if not os.path.samestat(stage.stat(name), target.lstat()):
            raise OSError(f"Changed output of log rotation: {target}")


def _rollback(path: Path, record: Generation, stage: _Stage) -> None:
    # Удаляем только свои ссылки. До armed усечение точно не начиналось.
    for name, target in _outputs(path, record):
        try:
            if os.path.samestat(stage.stat(name), target.lstat()):
                target.unlink()
        except FileNotFoundError:
            continue
    fs.sync_path(path.parent)
    os.unlink("prepared", dir_fd=stage.fd)
    os.fsync(stage.fd)


def _commit(path: Path, stage: _Stage) -> None:
    os.replace("armed", _current(path), src_dir_fd=stage.fd)
    fs.sync_path(path.parent)


def recover(path: Path) -> None:
    """После armed повторно не усекаем. Новый размер может уже превысить прежний."""
    with _open_stage(path) as stage:
        if stage:
            _recover_stage(path, stage)


def _recover_stage(path: Path, stage: _Stage) -> None:
    names = stage.files()
    if "armed" in names:
        record = Generation.read("armed", opener=stage.opener)
        if record != last_rotation(path):
            _check_outputs(path, record, stage, recovering=True)
            info = path.lstat()
            _check_log(path, info)
            if not record.matches(info) or info.st_size >= record.size:
                raise OSError(f"Ambiguous truncate of {path.name}. Files retained for manual verification")
            # При единственном писателе O_APPEND уменьшение означает состоявшееся усечение.
            fs.sync_path(path)
            _commit(path, stage)
    elif "prepared" in names:
        _rollback(path, Generation.read("prepared", opener=stage.opener), stage)
    stage.remove()


class _LiveLog:
    """Ограничить добор новых данных, даже если писатель постоянно опережает сжатие."""

    def __init__(self, source):
        self.source = source
        size = os.fstat(source.fileno()).st_size
        self.remaining = size + max(size, 1024 * 1024)

    def read(self, size: int) -> bytes:
        data = self.source.read(min(size, self.remaining + 1))
        self.remaining -= len(data)
        if self.remaining < 0:
            raise OSError("Log grew too fast while copying. Retry rotation")
        return data


def _write_gzip(source, stage: _Stage) -> None:
    with open("archive.gz", "xb", opener=stage.opener) as handle:
        with gzip.GzipFile(fileobj=handle, mode="wb", compresslevel=6) as archive:
            shutil.copyfileobj(source, archive, length=indexed_gzip.BLOCK_SIZE)
        handle.flush()
        os.fsync(handle.fileno())


def _prepare(path: Path, source, info, stamp: str, indexed: bool, stage: _Stage) -> Generation:
    stream = _LiveLog(source)
    if indexed:
        digest = indexed_gzip.copy_indexed_gzip(stream, "archive.gz", "index", opener=stage.opener)
    else:
        _write_gzip(stream, stage)
    return Generation(stamp, info.st_dev, info.st_ino, active_generation(path, info),
                      source.tell(), stage.stat("archive.gz").st_ino, stage.stat("index").st_ino if indexed else 0,
                      offsets_digest=digest if indexed else b"")


def _publish(path: Path, record: Generation, stage: _Stage) -> None:
    stage.write("record", record.encode())
    stage.check()
    os.link("record", "prepared", src_dir_fd=stage.fd, dst_dir_fd=stage.fd, follow_symlinks=False)
    os.fsync(stage.fd)
    fs.sync_path(path.parent)
    for name, target in _outputs(path, record):
        os.link(name, target, src_dir_fd=stage.fd, follow_symlinks=False)
    fs.sync_path(path.parent)
    if record.index:
        reference = reference_path(path, record.stamp)
        archive = indexed_gzip.IndexedGzip.from_index(archive_path(path, record.stamp), reference.with_suffix(".index"))
        archive.validate_layout(record.offsets_digest)
        if (archive.inode, archive.size) != (record.compressed, record.size):
            raise OSError(f"Invalid access log index: {reference}")


def _truncate(path: Path, source, stage: _Stage) -> None:
    try:
        os.ftruncate(source.fileno(), 0)
    except OSError as exc:
        # Только явный отказ в операции. При EIO или прерывании результат неизвестен.
        if exc.errno in (errno.EPERM, errno.EACCES, errno.EROFS, errno.EBADF, errno.EINVAL):
            _cancel(path, stage)
        raise


def _publish_and_truncate(path: Path, source, record: Generation, stage: _Stage) -> bool:
    try:
        _publish(path, record, stage)
        stage.rename("prepared", "armed")
        _check_outputs(path, record, stage)
        current = path.lstat()
        _check_log(path, current)
        if not record.matches(current) or current.st_nlink != 1:
            raise OSError(f"Log replaced while copying: {path}")
        size = os.fstat(source.fileno()).st_size
        if size < record.size:
            raise OSError(f"Log shrank while copying: {path}")
    except BaseException:
        _cancel(path, stage)
        raise
    if size > record.size:
        _cancel(path, stage)
        return False
    # Между последней проверкой и усечением возможна потеря новой записи.
    _truncate(path, source, stage)
    # После успешного усечения архив сохраняем при любой ошибке.
    os.fsync(source.fileno())
    _commit(path, stage)
    return True


def _cancel(path: Path, stage: _Stage) -> None:
    if "armed" in stage.files():
        stage.rename("armed", "prepared")
    _recover_stage(path, stage)


def rotate(path: Path, stamp: str, *, indexed: bool) -> Path | None:
    """Один и тот же запуск может продолжить второй журнал после отказа."""
    previous = last_rotation(path)
    if previous and previous.stamp == stamp:
        return archive_path(path, stamp)
    with open(path, "r+b", buffering=0, opener=_open_log) as source:
        info = os.fstat(source.fileno())
        _check_log(path, info)
        if info.st_nlink != 1:
            raise OSError(f"Unexpected hard link to log: {path}")
        if not info.st_size:
            return None
        # Обычная допись попадает в поток до EOF. При росте во время закрытия
        # архива повторяем копирование один раз, без бесконечного ожидания.
        for _ in range(2):
            source.seek(0)
            with _open_stage(path, create=True) as stage, ExitStack() as stack:
                try:
                    record = _prepare(path, source, info, stamp, indexed, stage)
                    if record.size < info.st_size:
                        raise OSError(f"Log shrank while copying: {path}")
                    # ExecStop может сохранять трафик, пока идёт долгое сжатие.
                    if indexed:
                        stack.enter_context(traffic_lock(purpose="publish-access-log"))
                except BaseException:
                    stage.remove()
                    raise
                if _publish_and_truncate(path, source, record, stage):
                    stage.remove()
                    break
        else:
            raise OSError(f"Log grew after copying: {path}. Retry rotation")
    return archive_path(path, stamp)
