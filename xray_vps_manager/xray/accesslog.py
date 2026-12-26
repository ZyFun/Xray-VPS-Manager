"""Разбор строк журнала доступа Xray."""

from dataclasses import dataclass
from io import BytesIO
import re


def iter_traffic_events(data: bytes, start: int = 0):
    """Вернуть событие и позицию сразу после перевода строки."""
    for raw_line in BytesIO(data):
        start += len(raw_line)
        event = parse_access_line(raw_line.decode("utf-8", errors="replace"))
        if event is not None and event.email:
            yield start, event


_TIME = r"(?P<time>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})"
RAW_LOG_TIME_RE = re.compile(_TIME)
_LINE_RE = re.compile(_TIME + r"(?:\.\d+)?(?P<gap>[^\S\n])(?P<body>.*)")
_EMAIL_RE = re.compile(r"(?<=\s)email:(?=\s.)")
_STATUS = r"(?P<status>accepted|rejected)"
_BODY_RE = re.compile(
    r"(?:(?:from )?(?P<source>\S*) +)?" + _STATUS +
    r"(?: (?P<target>\S*)(?: (?P<details>.*))?)?"
)
_NETWORK = r"(?P<target>(?:tcp|udp):\S+)"
_STATUS_TARGET_RE = re.compile(r"\b" + _STATUS + r"\s+" + _NETWORK)
_NETWORK_RE = re.compile(r"\b" + _NETWORK)
_FIRST_BRACKET_RE = re.compile(r"\[([^\]]+)\]")
_ROUTE_BLOCK_RE = re.compile(r"\[([^\[\]]*)\](?: +|$)")
_ROUTE_RE = re.compile(r"(?P<inbound>.+?) +(?P<separator>->|>>|==>) +(?P<outbound>.+)")


@dataclass(frozen=True, slots=True)
class AccessFormat:
    """Исходные поля, которые теряются при нормализации записи Xray."""

    first_email: str
    first_token: str
    first_route: tuple[str, str]
    network_status: str
    network_target: str


@dataclass(frozen=True, slots=True)
class AccessEvent:
    """Время до секунд, исходные адреса Xray и необязательные поля записи."""

    time: str
    email: str = ""
    source: str = ""
    target: str = ""
    status: str = ""
    inbound: str = ""
    outbound: str = ""
    route_separator: str = ""
    original: AccessFormat | None = None


def parse_target(value: str) -> tuple[str, str, str]:
    if not value or ":" not in value:
        return "", "", ""
    network, rest = value.split(":", 1)
    host = rest
    port = ""
    if rest.startswith("[") and "]:" in rest:
        host, port = rest[1:].split("]:", 1)
    elif ":" in rest:
        host, port = rest.rsplit(":", 1)
    return network, host, port


def _complete_target(target: str) -> bool:
    network, _, endpoint = target.partition(":")
    if network not in ("tcp", "udp"):
        return not ("tcp:".startswith(target) or "udp:".startswith(target))
    host, _, port = endpoint.rpartition(":")
    return bool(host and port.isdecimal() and (not host.startswith("[") or host.endswith("]")))


def _original_fields(body: str, email: str, status: str, target: str) -> AccessFormat:
    # Первые скобки могут принадлежать IPv6. Не заменяем их последним маршрутом.
    first = _FIRST_BRACKET_RE.search(body)
    parts = first[1].split("->") if first else [""]
    route = parts[0].strip(), parts[-1].strip() if len(parts) > 1 else ""

    # Обычная цель уже известна. В свободном тексте приоритет у цели после
    # статуса, даже если раньше встречался адрес источника с tcp: или udp:.
    if not _NETWORK_RE.fullmatch(target):
        match = _STATUS_TARGET_RE.search(body)
        status = match["status"] if match else ""
        match = match or _NETWORK_RE.search(body)
        target = match["target"] if match else ""
    return AccessFormat(email, body.partition(" ")[0].strip(), route, status, target)


def _email_markers(body: str, preserve_format: bool) -> tuple[re.Match | None, re.Match | None]:
    # Xray и трафик используют последний буквальный « email: ». Журнал
    # исторически учитывает первый маркер между любыми пробельными символами.
    first = last = empty_body = None
    for marker in _EMAIL_RE.finditer(body):
        if preserve_format and first is None:
            # После времени пропускаем весь пробельный префикс. Маркер
            # без тела допустим, только если дальше другого не нашлось.
            if body[:marker.start()].isspace():
                empty_body = marker
            else:
                first = marker
        if body[marker.start() - 1] == body[marker.end()] == " ":
            last = marker
    return first or empty_body, last


def parse_access_line(line: str, *, preserve_format: bool = False) -> AccessEvent | None:
    """Разобрать строку один раз. По умолчанию сохраняется строгий отбор Xray.

    До VIREI-168 журналу нужны также поля до нормализации, включая записи
    с нестандартными пробелами. Трафик и проверки маршрутов их не запрашивают.
    """
    match = _LINE_RE.fullmatch(line.rstrip("\r\n"))
    if not match:
        return None

    time, body = match["time"], match["body"]
    first, last = _email_markers(body, preserve_format)
    strict = match["gap"] == " "
    email = body[last.end():].strip() if strict and last else ""
    text = body[:last.start() - 1] if last else body
    fields = _BODY_RE.fullmatch(text) if strict else None
    target = (fields["target"] or "") if fields else ""
    status = fields["status"] if fields else ""
    original = None
    if first:
        if strict and first is last:
            original = _original_fields(text.strip(), email, status, target)
        else:
            original = _original_fields(body[:first.start() - 1].strip(), body[first.end():].strip(), "", "")
    if not fields:
        # Трафик учитывает записи с email даже без известных полей тела.
        return AccessEvent(time, email, original=original) if email or original else None

    details = (fields["details"] or "").rstrip()
    if not email and not original:
        complete_target = _complete_target(target) if target else status == "rejected"
        if (
            not complete_target
            or details.endswith(" email:")
            or details == "email:"
            or (details.startswith("[") and "]" not in details)
        ):
            return None

    # Xray пишет маршрут сразу после цели, затем добавляет текст причины.
    route = ""
    offset = 0
    while block := _ROUTE_BLOCK_RE.match(details, offset):
        route = block[1].strip()
        offset = block.end()

    inbound = outbound = separator = ""
    if route:
        detour = _ROUTE_RE.fullmatch(route)
        if detour:
            inbound = detour["inbound"].strip()
            separator = detour["separator"]
            outbound = detour["outbound"].strip()
        else:
            outbound = route

    return AccessEvent(time, email, fields["source"] or "", target, status, inbound, outbound, separator, original)
