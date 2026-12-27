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
_ENDPOINT_RE = re.compile(r"\S+:\d+")
_NON_SPACE_GAP_RE = re.compile(r"[^\S ]")
_ROUTE_BLOCK_RE = re.compile(r"\[([^\[\]]*)\](?: +|$)")
_ROUTE_RE = re.compile(r"(?P<inbound>.+?) +(?P<separator>->|>>|==>) +(?P<outbound>.+)")


@dataclass(frozen=True, slots=True)
class PreviousRoute:
    """Прежнее представление адресов и тегов для сопоставления истории."""

    target: str
    source: str
    inbound: str
    outbound: str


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
    previous_route: PreviousRoute | None = None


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


def _email_marker(body: str, preserve_format: bool) -> re.Match | None:
    # Журнал использует первый маркер между пробельными символами,
    # трафик — последний буквальный « email: ».
    result = None
    for marker in _EMAIL_RE.finditer(body):
        if preserve_format:
            if not body[:marker.start()].isspace():
                return marker
            result = marker
        elif body[marker.start() - 1] == body[marker.end()] == " ":
            result = marker
    return result


def _route(details: str, *, raw_details: str | None, keep_first: bool) -> tuple[str, str, str, str]:
    # Xray пишет маршрут после цели, до текста причины. Скобки адресов
    # не относятся к маршруту. Из соседних блоков нужен последний.
    first = route = ""
    offset = 0
    while block := _ROUTE_BLOCK_RE.match(details, offset):
        route = block[1].strip()
        if offset == 0 and raw_details is not None:
            # Старый вход мог содержать весь блок с исходной табуляцией.
            first = raw_details[block.start(1):block.end(1)].strip()
        offset = block.end()
    if not keep_first and first == route:
        first = ""
    if detour := _ROUTE_RE.fullmatch(route):
        return detour["inbound"].strip(), detour["outbound"].strip(), detour["separator"], first
    if raw_details is not None and "->" in route:
        # Старые записи активности встречаются и без пробелов вокруг стрелок.
        return route.partition("->")[0].strip(), route.rpartition("->")[2].strip(), "->", first
    return "", route, "", first


def _previous_route(
    first: str, previous_target: str, target: str, source: str, *, raw_target: str, omitted_source: bool,
) -> PreviousRoute | None:
    # У адреса без сети ключ цели пуст, но скобки IPv6 в строке были.
    for address in (source, raw_target or target):
        if "[" in address:
            if not previous_target:
                return None
            # Старый парсер принимал первые скобки IPv6 за входной тег.
            first = address.partition("[")[2].partition("]")[0]
            break
    if omitted_source:
        source = ""
    parts = first.split("->")
    return PreviousRoute(previous_target or target, source, parts[0].strip(),
                         parts[-1].strip() if len(parts) > 1 else "")


def parse_access_line(line: str, *, preserve_format: bool = False) -> AccessEvent | None:
    """Разобрать строку один раз. По умолчанию действует строгий отбор Xray.

    Для активности допускаются нестандартные пробелы, свободный текст
    и цель без статуса. Выбор клиента по первому email остаётся за журналом.
    """
    match = _LINE_RE.fullmatch(line.rstrip("\r\n"))
    if not match or (not preserve_format and match["gap"] != " "):
        return None

    time, body = match["time"], match["body"]
    marker = _email_marker(body, preserve_format)
    email = body[marker.end():].strip() if marker else ""
    text = body[:marker.start() - 1] if marker else body
    raw_text = None
    if preserve_format:
        # Допуск журнала не меняет отбор трафика и поиск email.
        raw_text = text.strip()
        text = _NON_SPACE_GAP_RE.sub(" ", raw_text)
        if text.startswith("from  "):
            text = "from " + text[5:].lstrip()
    fields = _BODY_RE.fullmatch(text)
    if not fields and not (preserve_format and email):
        # Трафик учитывает записи с email даже без известных полей тела.
        return AccessEvent(time, email) if email else None

    source = (fields["source"] or "") if fields else ""
    target = (fields["target"] or "") if fields else ""
    status = fields["status"] if fields else ""
    details = (fields["details"] or "").rstrip() if fields else ""
    previous_target = raw_target = ""
    if preserve_format:
        if not fields:
            prefix = text.removeprefix("from ").split(maxsplit=2)
            source = prefix[0] if prefix else ""
        if ":" not in source:
            source = ""
        if not _NETWORK_RE.fullmatch(target):
            # Для нестандартных записей сохраняем выбор цели журнала: она
            # входит в ключ backfill. Приоритет у адреса сразу после статуса.
            network = _STATUS_TARGET_RE.search(text)
            status = network["status"] if network else ""
            network = network or _NETWORK_RE.search(text)
            target = network["target"] if network else ""
            if fields and not status:
                # site.example:443 не входит в старый ключ, но маршрут
                # после него уже выделен. Без цели тег идёт сразу за статусом.
                tail = text[fields.end("status"):].lstrip()
                if _ROUTE_BLOCK_RE.match(tail):
                    details = tail
                else:
                    raw_target, _, details = tail.partition(" ")
            elif not fields and not status and source and len(prefix) > 1 and _ENDPOINT_RE.fullmatch(prefix[1]):
                # Два адреса без статуса, в том числе без сети у цели.
                raw_target = prefix[1]
                details = prefix[2] if len(prefix) > 2 else ""
            else:
                details = text[network.end():] if network else text
                if not fields and source == target:
                    # Единственный сетевой адрес без статуса — цель,
                    # кроме случая, когда from явно обозначает источник.
                    if text.startswith("from "):
                        previous_target, target = source, ""
                    else:
                        source = ""
                elif not fields and not network and source:
                    details = text.removeprefix("from ").lstrip()[len(source):]
            if source and target == source and _ENDPOINT_RE.fullmatch(raw_target):
                # Прежний ключ мог содержать источник вместо назначения.
                previous_target = source
                target = raw_target if _NETWORK_RE.fullmatch(raw_target) else ""
        details = details.lstrip()

    if not email:
        complete_target = _complete_target(target) if target else status == "rejected"
        if (
            not complete_target
            or details.endswith(" email:")
            or details == "email:"
            or (details.startswith("[") and "]" not in details)
        ):
            return None

    # В хвосте строки замена пробельных символов сохраняет длину.
    # Отсчёт с конца не зависит от количества пробелов после from.
    raw_details = raw_text[len(raw_text) - len(details):] if raw_text is not None else None
    inbound, outbound, separator, first = _route(details, raw_details=raw_details, keep_first=bool(previous_target))
    previous_route = None
    # Отдельный ключ нужен только при смене цели или если первый из
    # нескольких блоков задавал известный выход. Пустые поля уже совместимы.
    if previous_target or "->" in first:
        old_token = body.lstrip().partition(" ")[0]
        previous_route = _previous_route(
            first, previous_target, target, source, raw_target=raw_target,
            omitted_source=":" not in old_token or old_token.startswith(("tcp:", "udp:", "accepted", "rejected")),
        )
    return AccessEvent(time, email, source, target, status, inbound, outbound, separator, previous_route)
