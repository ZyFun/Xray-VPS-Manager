"""Ввод меню, который сохраняет непрочитанные строки при перезапуске."""

import codecs
from contextlib import contextmanager, nullcontext
import io
import os
from pathlib import Path
import sys
from tempfile import TemporaryFile

from xray_vps_manager.core.interpreter import read_shebang, shebang_command


_BOM_ENCODINGS = {
    "utf-16": {codecs.BOM_UTF16_LE: "utf-16-le", codecs.BOM_UTF16_BE: "utf-16-be"},
    "utf-32": {codecs.BOM_UTF32_LE: "utf-32-le", codecs.BOM_UTF32_BE: "utf-32-be"},
}
_CONTINUATION_ENCODINGS = {"utf-8-sig": "utf-8"}
_RUN_INSTALLED_MENU = """
import sys

# При -c интерпретатор добавляет пустую запись для текущего каталога.
# Убираем её до импорта модулей и обработки site, отложенной флагом -S.
if sys.path and sys.path[0] == "":
    del sys.path[0]

import io
import os
import runpy
import site

site.main()

class _PendingInput:
    def __init__(self, stream, pending):
        self._xray_menu_stdin = stream
        self._xray_menu_pending = io.StringIO(pending)

    def __getattr__(self, name):
        return getattr(self._xray_menu_stdin, name)

    def readline(self, size=-1):
        prefix = self._xray_menu_pending.readline(size)
        if prefix.endswith("\\n") or size == len(prefix):
            return prefix
        return prefix + self._xray_menu_stdin.readline(-1 if size < 0 else size - len(prefix))

executable, encoding, pending_fd, *arguments = sys.argv[1:]
if encoding:
    sys.stdin.reconfigure(encoding=encoding, errors=sys.stdin.errors)
    sys.stdin._xray_menu_resume_encoding = encoding
if pending_fd:
    with open(int(pending_fd), encoding="utf-8", errors="surrogatepass", newline="\\n") as payload:
        sys.stdin = _PendingInput(sys.stdin, payload.read())
sys.argv[:] = [executable, *arguments]
sys.path.insert(0, os.path.dirname(executable))
runpy.run_path(executable, run_name="__main__")
"""


def ask(prompt: str, default: str = "") -> str:
    return input(prompt).strip() or default


class _InputWithoutReadAhead(io.RawIOBase):
    def __init__(self, descriptor: int, encoding: str, resumed_encoding: str | None) -> None:
        super().__init__()
        self._descriptor = descriptor
        self._resume_encoding = resumed_encoding or _CONTINUATION_ENCODINGS.get(encoding)
        self._bom_encodings = _BOM_ENCODINGS.get(encoding, {})
        self._bom_size = len(next(iter(self._bom_encodings), b""))
        self._prefix = bytearray()

    def readable(self) -> bool:
        return True

    def fileno(self) -> int:
        return self._descriptor

    def readinto(self, buffer) -> int:
        # TextIOWrapper сам декодирует строку. По одному байту за чтение,
        # чтобы следующая строка оставалась в файловом дескрипторе до execv.
        first_byte = memoryview(buffer)[:1]
        count = os.readv(self._descriptor, [first_byte])
        if count and len(self._prefix) < self._bom_size:
            self._prefix.extend(first_byte)
        return count

    def encoding_after_restart(self) -> str | None:
        return self._resume_encoding or self._bom_encodings.get(bytes(self._prefix))


class _Utf7Input(io.TextIOBase):
    """Хранит хвост текста, если декодер UTF-7 выдал сразу несколько строк."""

    encoding = "utf-7"

    def __init__(self, stream, pending: str) -> None:
        super().__init__()
        self._descriptor = stream.fileno()
        self._errors = stream.errors
        self._decoder = codecs.getincrementaldecoder(self.encoding)(self.errors)
        self.pending = pending

    @property
    def errors(self) -> str:
        return self._errors

    def fileno(self) -> int:
        return self._descriptor

    def readable(self) -> bool:
        return True

    def readline(self, size: int = -1) -> str:
        while "\n" not in self.pending and (size < 0 or len(self.pending) < size):
            data = os.read(self._descriptor, 1)
            self.pending += self._decoder.decode(data, final=not data)
            if not data:
                break

        line, newline, _ = self.pending.partition("\n")
        end = len(line) + len(newline)
        if size >= 0:
            end = min(size, end)
        result, self.pending = self.pending[:end], self.pending[end:]
        return result


@contextmanager
def keep_scripted_input():
    previous = sys.stdin
    stream = getattr(previous, "_xray_menu_stdin", previous)
    if stream is None or stream is not sys.__stdin__ or stream.isatty():
        yield
        return

    encoding = codecs.lookup(stream.encoding).name
    if encoding == "utf-7":
        prefix = getattr(previous, "_xray_menu_pending", None)
        reader = _Utf7Input(stream, prefix.read() if prefix is not None else "")
    else:
        resumed_encoding = getattr(stream, "_xray_menu_resume_encoding", None)
        raw = _InputWithoutReadAhead(stream.fileno(), encoding, resumed_encoding)
        reader = io.TextIOWrapper(raw, encoding=stream.encoding, errors=stream.errors, newline="\n")
    with reader:
        sys.stdin = reader
        try:
            yield
        finally:
            sys.stdin = previous


def exec_with_scripted_input(executable: str, argv: list[str]) -> None:
    raw = getattr(sys.stdin, "buffer", None)
    encoding = raw.encoding_after_restart() if isinstance(raw, _InputWithoutReadAhead) else None
    pending = sys.stdin.pending if isinstance(sys.stdin, _Utf7Input) else ""
    if encoding is None and not pending:
        os.execv(executable, argv)
        return

    # Даже прежнее меню получает кодировку и прочитанный хвост stdin.
    # Текст передаётся по дескриптору временного файла, отдельно от argv.
    command = shebang_command(read_shebang(Path(executable)))
    if not command or not os.path.isabs(command[0]):
        raise OSError(f"Некорректный shebang установленного меню: {executable}")
    with (TemporaryFile() if pending else nullcontext()) as payload:
        pending_fd = ""
        if payload is not None:
            payload.write(pending.encode("utf-8", errors="surrogatepass"))
            payload.seek(0)
            os.set_inheritable(payload.fileno(), True)
            pending_fd = str(payload.fileno())
        os.execv(command[0], [*command, "-S", "-c", _RUN_INSTALLED_MENU, executable, encoding or "", pending_fd, *argv[1:]])
