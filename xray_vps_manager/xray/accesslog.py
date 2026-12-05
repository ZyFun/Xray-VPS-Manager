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

_LINE_RE = re.compile(
    r"(?P<time>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})(?:\.\d+)? "
    r"(?:(?P<body>.*) email: (?P<email>.+)|(?P<anonymous_body>.*))"
)
_BODY_RE = re.compile(
    r"(?:(?:from )?(?P<source>\S*) +)?(?P<status>accepted|rejected)"
    r"(?: (?P<target>\S*)(?: (?P<details>.*))?)?"
)
_ROUTE_BLOCK_RE = re.compile(r"\[([^\[\]]*)\](?: +|$)")
_ROUTE_RE = re.compile(r"(?P<inbound>.+?) +(?P<separator>->|>>|==>) +(?P<outbound>.+)")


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


def _complete_target(target: str) -> bool:
    network, _, endpoint = target.partition(":")
    if network not in ("tcp", "udp"):
        return not ("tcp:".startswith(target) or "udp:".startswith(target))
    host, _, port = endpoint.rpartition(":")
    return bool(host and port.isdecimal() and (not host.startswith("[") or host.endswith("]")))


def parse_access_line(line: str) -> AccessEvent | None:
    """Разбирает запись Xray, сохраняя прежний отбор трафика по времени и email."""
    match = _LINE_RE.fullmatch(line.rstrip("\r\n"))
    if not match:
        return None

    time = match["time"]
    email = (match["email"] or "").strip()
    body = match["body"] if match["body"] is not None else match["anonymous_body"]
    fields = _BODY_RE.fullmatch(body)
    if not fields:
        # Трафик исторически учитывает записи с email даже без известных полей тела.
        return AccessEvent(time, email) if email else None

    target = fields["target"] or ""
    status = fields["status"]
    details = (fields["details"] or "").rstrip()
    if not email:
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

    return AccessEvent(time, email, fields["source"] or "", target, status, inbound, outbound, separator)
