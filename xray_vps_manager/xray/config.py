"""Xray config.json helpers."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path, PurePosixPath
from typing import Any, TypeVar

from xray_vps_manager.core.errors import ValidationError
from xray_vps_manager.xray.email import client_name
from xray_vps_manager.core.paths import CONFIG_PATH


def json_field(value: object, name: str, default: Any = None) -> Any:
    """Найти последнее значение поля по имени без учёта регистра."""
    if isinstance(value, dict):
        folded = name.casefold()
        for key, item in reversed(value.items()):
            if key.casefold() == folded:
                return item
    return default


def json_string_field(value: object, name: str, default: str = "") -> str:
    """Прочитать скалярный string как Go encoding/json, где null его не сбрасывает."""
    if isinstance(value, dict):
        folded = name.casefold()
        for key, item in reversed(value.items()):
            if key.casefold() == folded and isinstance(item, str):
                return item
    return default


def ordered_diagnostic_json(value):
    if isinstance(value, list):
        return [ordered_diagnostic_json(item) for item in value]
    if isinstance(value, dict):
        # Имена прикладных ключей буквальны. Порядок повторов типизированного поля значим.
        keys = value if len({key.casefold() for key in value}) < len(value) else sorted(value)
        return {key: ordered_diagnostic_json(value[key]) for key in keys}
    return value


def json_string_list(value: object) -> tuple[str, ...]:
    """Прочитать StringList. Пустая строка задаёт один пустой элемент."""
    if isinstance(value, str):
        return tuple(value.split(","))
    if isinstance(value, list):
        return tuple(item for item in value if isinstance(item, str))
    return ()


def _struct_sections(config: dict, name: str) -> Iterator[tuple[str, Any]]:
    folded = name.casefold()
    for key, section in reversed(config.items()):
        if key.casefold() != folded:
            continue
        yield key, section
        if section is None:
            break


def effective_struct_sections(config: dict, name: str) -> Iterator[dict]:
    """Объекты одной секции в порядке декодирования после её последнего сброса через null."""
    for _, section in reversed(tuple(_struct_sections(config, name))):
        if isinstance(section, dict):
            yield section


_Slot = TypeVar('_Slot')


def effective_slice_values(
    sections: Iterable[dict], field: str, zero: _Slot, decode: Callable[[object, _Slot], _Slot],
) -> list[_Slot]:
    """Прочитать поле-срез Go. При усечении прежние слоты доступны следующему непустому массиву."""
    slots: list[_Slot] = []
    size = 0
    for section in sections:
        for key, items in section.items():
            if key.casefold() != field.casefold():
                continue
            if items is None or items == []:
                slots.clear()
                size = 0
            elif isinstance(items, list):
                size = len(items)
                slots.extend([zero] * (size - len(slots)))
                for index, item in enumerate(items):
                    slots[index] = decode(item, slots[index])
            else:
                raise ValidationError(f"Expected an array for {field}.")
    return slots[:size]


def reverse_tags(config: dict, field: str) -> set[str]:
    sections = effective_struct_sections(config, "reverse")
    tags = effective_slice_values(sections, field, "", lambda item, previous: json_string_field(item, "tag", previous))
    return set(tags) - {""}


def _observer_selector(item: object, previous: str) -> str:
    if item is None:
        return previous
    if isinstance(item, str):
        return item
    raise ValidationError("Expected a string in observatory subjectSelector.")


def observatory_selectors(config: dict) -> tuple[str, ...]:
    """Прочитать эффективные префиксы выходов обоих видов наблюдения."""
    return tuple(
        selector for name in ("observatory", "burstObservatory")
        for selector in effective_slice_values(
            effective_struct_sections(config, name), "subjectSelector", "", _observer_selector,
        )
    )


def _dns_server_tag(server: object, previous: str | None) -> str | None:
    if server is None:
        return None
    if isinstance(server, str):
        # Адрес в краткой форме обновляет только Address прежнего NameServerConfig.
        return previous or ""
    if isinstance(server, dict):
        # Полная форма присваивает Tag из заново декодированной структуры.
        return json_string_field(server, "tag")
    raise ValidationError("Expected an address or an object in DNS servers.")


def dns_source_tags(config: dict, *, include_default: bool = False) -> set[str]:
    sections = tuple(effective_struct_sections(config, "dns"))
    default_tag = ""
    for section in sections:
        default_tag = json_string_field(section, "tag", default_tag)
    tags = effective_slice_values(sections, "servers", None, _dns_server_tag)
    if None in tags:
        raise ValidationError("Cannot determine the route of a null DNS server.")
    sources = {tag or default_tag for tag in tags}
    if include_default and default_tag:
        sources.add(default_tag)
    return sources


def _balancer_selector(value: object) -> list[str]:
    if value is None or isinstance(value, str):
        return list(json_string_list(value))
    if isinstance(value, list) and all(item is None or isinstance(item, str) for item in value):
        # StringList декодирует каждый массив в новый []string. null в нём даёт пустой префикс.
        return [item or "" for item in value]
    raise ValidationError("Expected a string or an array of strings for balancer selector.")


def _probe_balancer(value: object, previous: dict | None) -> dict | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValidationError("Expected an object in routing balancers.")
    previous = previous or {}
    strategy_type = previous.get("strategy", {}).get("type", "")
    for key, strategy in value.items():
        if key.casefold() == "strategy" and strategy is not None:
            if not isinstance(strategy, dict):
                raise ValidationError("Expected an object for balancer strategy.")
            strategy_type = json_string_field(strategy, "type", strategy_type)
    return {
        "tag": json_string_field(value, "tag", previous.get("tag", "")),
        "selector": _balancer_selector(json_field(value, "selector", previous.get("selector"))),
        "fallbackTag": json_string_field(value, "fallbackTag", previous.get("fallbackTag", "")),
        "strategy": {"type": strategy_type},
    }


def probe_balancers(config: dict) -> list[dict]:
    """Прочитать поля []*BalancingRule, определяющие возможные маршруты пробы."""
    slots = effective_slice_values(effective_struct_sections(config, "routing"), "balancers", None, _probe_balancer)
    if None in slots:
        raise ValidationError("Cannot determine the route of a null balancer.")
    return slots


def routing_member(config: dict, name: str, *, create: bool = True) -> tuple[dict, str]:
    # Повтор Routing дополняет struct. Меняем то написание поля, которое Xray прочитал последним.
    latest = None
    for key, section in _struct_sections(config, "routing"):
        if section is None:
            if latest is None:
                latest = {}
                if create:
                    # null уже сбросил все прежние секции. Новый объект не должен их унаследовать.
                    for previous in tuple(config):
                        if previous != key and previous.casefold() == "routing":
                            del config[previous]
                    config[key] = latest
            break
        if not isinstance(section, dict):
            raise ValidationError("GeoIP routing requires a routing object.")
        if latest is None:
            latest = section
        member = next((key for key in reversed(section) if key.casefold() == name.casefold()), name)
        if member in section:
            return section, member
    if latest is None:
        latest = config.setdefault("routing", {}) if create else {}
    return latest, name


def effective_routing_field(config: dict, name: str, default=None):
    """Прочитать поле итогового routing без изменения конфигурации."""
    section, key = routing_member(config, name, create=False)
    return section.get(key, default)


def routing_rule_list(config: dict) -> list[dict]:
    """Вернуть редактируемый список правил из секции, которой он принадлежит."""
    section, key = routing_member(config, "rules")
    if section.get(key) is None:
        section[key] = []
    return section[key]


def is_api_rule(rule: object, tag: str) -> bool:
    """Определить фактический вход и выход правила API с учётом порядка полей."""
    # Предикат разбирает правила с помощью низкоуровневых полей этого модуля.
    from xray_vps_manager.xray.cascade import is_xray_catchall_rule

    return (
        json_string_list(json_field(rule, "inboundTag")) == (tag,)
        and is_xray_catchall_rule(rule, tag, inbound_tag=tag)
    )


def preserves_restricted_api(rules: list[dict], api_tag: str, previous: dict | None) -> bool:
    # Существующий конфиг может намеренно ограничивать доступ к API условием.
    # Сохраняем первое правило, только если полного правила не было и не появилось.
    old = effective_routing_field(previous or {}, "rules") or ()
    return bool(
        old and rules and json.dumps(rules[0]) == json.dumps(old[0])
        and json_string_field(rules[0], "outboundTag") == api_tag
        and json_string_list(json_field(rules[0], "inboundTag")) == (api_tag,)
        and not any(is_api_rule(rule, api_tag) for rule in (*rules, *old))
    )


def ensure_api_rule_first(config: dict) -> bool:
    """Подготовить постоянный кандидат из старого конфига с Telegram перед api.

    Перемещается только существующее правило api, остальные правила сохраняют
    порядок. Отсутствующие или некорректные данные проверяет общий валидатор.
    Временные диагностические пробы эту подготовку не выполняют.
    """
    api = config.get("api")
    if not isinstance(api, dict):
        return False
    tag = api.get("tag")
    rules = effective_routing_field(config, "rules")
    if not isinstance(tag, str) or not tag or not isinstance(rules, list):
        return False
    for index, rule in enumerate(rules):
        if is_api_rule(rule, tag):
            if index:
                rules.insert(0, rules.pop(index))
                return True
            break
    return False


INBOUND_TAG = "vless-reality"
TLS_INBOUND_TAG = "vless-tls"
TROJAN_INBOUND_TAG = "trojan-tls"
DEFAULT_CONNECTION_NAME = "default"
REALITY_TRANSPORTS = ("tcp", "grpc", "xhttp")
TRANSPORT_SETTING_KEYS = ("transport", "grpcServiceName", "xhttpPath", "xhttpMode", "xhttpExtra")
DEFAULT_REALITY_TRANSPORT = "tcp"
DEFAULT_GRPC_SERVICE_NAME = "vless-grpc"
DEFAULT_XHTTP_PATH = "/vless-xhttp"
XHTTP_PATH_SEPARATOR = "/"
DEFAULT_XHTTP_MODE = "auto"
DEFAULT_XHTTP_TLS_LOCAL_PORT = 10000
DEFAULT_XHTTP_TLS_PUBLIC_PORT = 443
DEFAULT_TROJAN_TLS_LOCAL_PORT = 10100
DEFAULT_TROJAN_TLS_PUBLIC_PORT = 443
DEFAULT_TROJAN_WS_PATH = "/trojan"
DEFAULT_TROJAN_TLS_MIN_VERSION = "tls1.2"
DEFAULT_TROJAN_TLS_MAX_VERSION = "tls1.3"
XHTTP_MODES = ("auto", "packet-up", "stream-up", "stream-one")
XHTTP_XMUX_KEYS = (
    "maxConcurrency",
    "maxConnections",
    "cMaxReuseTimes",
    "hMaxRequestTimes",
    "hMaxReusableSecs",
    "hKeepAlivePeriod",
)
XHTTP_DOWNLOAD_SETTINGS_KEYS = (
    "address",
    "port",
    "network",
    "security",
    "tlsSettings",
    "realitySettings",
    "xhttpSettings",
    "sockopt",
)
XHTTP_DOWNLOAD_TLS_KEYS = ("serverName", "fingerprint", "alpn")
XHTTP_DOWNLOAD_REALITY_KEYS = ("serverName", "publicKey", "shortId", "fingerprint", "spiderX")
XHTTP_DOWNLOAD_XHTTP_KEYS = ("host", "path", "mode", "extra")
XHTTP_SERVER_EXTRA_KEYS = (
    "headers",
    "xPaddingBytes",
    "noSSEHeader",
    "scMaxEachPostBytes",
    "scMaxBufferedPosts",
    "scStreamUpServerSecs",
)
XHTTP_EXTRA_KEYS = XHTTP_SERVER_EXTRA_KEYS + (
    "noGRPCHeader",
    "scMinPostsIntervalMs",
    "xmux",
    "downloadSettings",
)
DEFAULT_XHTTP_ADVANCED_EXTRA = {
    "xPaddingBytes": "100-1000",
    "scStreamUpServerSecs": "20-80",
    "xmux": {
        "maxConcurrency": "16-32",
        "maxConnections": 0,
        "cMaxReuseTimes": 0,
        "hMaxRequestTimes": "600-900",
        "hMaxReusableSecs": "1800-3000",
        "hKeepAlivePeriod": 0,
    },
}
DEFAULT_XHTTP_PACKET_UP_EXTRA = {
    "scMaxEachPostBytes": 1000000,
    "scMinPostsIntervalMs": 30,
    "scMaxBufferedPosts": 30,
}
VISION_FLOW = "xtls-rprx-vision"
GRPC_SERVICE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
HTTP_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$")
NON_NEGATIVE_RANGE_RE = re.compile(r"^(0|[1-9][0-9]*)(?:-(0|[1-9][0-9]*))?$")
INTEGER_RE = re.compile(r"^-?(0|[1-9][0-9]*)$")


class _ObjectPairs(list):
    """Отличает исходные пары объекта от элементов JSON-массива."""


def config_bytes(config: dict) -> bytes:
    return (json.dumps(config, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def parse_config(data: bytes | str) -> dict[str, Any]:
    """Прочитать config.json, сохранив порядок полей и проверив точные повторы до свёртки."""
    def decode(node, location: str):
        if isinstance(node, _ObjectPairs):
            obj = {}
            for key, value in node:
                if key in obj:
                    raise ValidationError(f"Повтор поля {json.dumps(key, ensure_ascii=True)} в {location or '$'}. "
                                          "Оставьте одно однозначное определение поля.")
                if key.isidentifier():
                    child = f"{location}.{key}" if location else key
                else:
                    child = f"{location}[{json.dumps(key, ensure_ascii=True)}]"
                obj[key] = decode(value, child)
            return obj
        if isinstance(node, list):
            return [decode(value, f"{location}[{index}]") for index, value in enumerate(node)]
        return node

    root = json.loads(data, object_pairs_hook=_ObjectPairs)
    if not isinstance(root, _ObjectPairs):
        raise ValidationError("Конфигурация Xray должна быть объектом JSON.")
    return decode(root, "")


def read_config_snapshot(path: Path) -> tuple[bytes, dict[str, Any]]:
    if not path.exists():
        raise FileNotFoundError(f"Config not found: {path}")
    original = path.read_bytes()
    return original, parse_config(original)


def load_config(path: Path = CONFIG_PATH) -> dict[str, Any]:
    return read_config_snapshot(path)[1]


def save_config(config: dict[str, Any], path: Path = CONFIG_PATH) -> Path:
    """Совместимый путь старых адаптеров до VIREI-124/125."""
    from xray_vps_manager.xray.apply import save_config as save
    return save(config, path)


def reality_inbounds(config: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        inbound
        for inbound in config.get("inbounds", [])
        if inbound.get("protocol") == "vless"
        and inbound.get("streamSettings", {}).get("security") == "reality"
    ]


def tls_xhttp_inbounds(config: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        inbound
        for inbound in config.get("inbounds", [])
        if inbound.get("protocol") == "vless"
        and inbound_tag(inbound).startswith(TLS_INBOUND_TAG)
        and inbound.get("streamSettings", {}).get("network") == "xhttp"
    ]


def vless_connection_inbounds(config: dict[str, Any]) -> list[dict[str, Any]]:
    return reality_inbounds(config) + [
        inbound
        for inbound in tls_xhttp_inbounds(config)
        if inbound not in reality_inbounds(config)
    ]


def trojan_connection_inbounds(config: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        inbound
        for inbound in config.get("inbounds", [])
        if inbound.get("protocol") == "trojan"
        and inbound_tag(inbound).startswith(TROJAN_INBOUND_TAG)
    ]


def managed_connection_inbounds(config: dict[str, Any]) -> list[dict[str, Any]]:
    return vless_connection_inbounds(config) + [
        inbound
        for inbound in trojan_connection_inbounds(config)
        if inbound not in vless_connection_inbounds(config)
    ]


NON_TCP_NETWORKS = ("kcp", "mkcp", "quic", "udp")
NON_TCP_PROTOCOLS = ("wireguard",)
WILDCARD_LISTEN_LOOPBACK = {"": "127.0.0.1", "0.0.0.0": "127.0.0.1", "::": "::1"}


def _protocol_serves_tcp(inbound: dict[str, Any]) -> bool:
    """`settings.network` протокола (dokodemo-door, shadowsocks): строка "tcp,udp" или список; без поля — tcp."""
    settings = inbound.get("settings")
    if not isinstance(settings, dict) or "network" not in settings:
        return True
    value = settings.get("network")
    if isinstance(value, str):
        networks = {part.strip().lower() for part in value.split(",")}
    elif isinstance(value, list):
        networks = {str(part).strip().lower() for part in value}
    else:
        return True
    networks.discard("")
    return not networks or "tcp" in networks


def _tcp_listen_host(inbound: dict[str, Any]) -> str | None:
    protocol = str(inbound.get("protocol", "")).lower()
    if protocol in NON_TCP_PROTOCOLS or not _protocol_serves_tcp(inbound):
        return None
    stream = inbound.get("streamSettings") or {}
    network = str(stream.get("network", "tcp") or "tcp").lower() if isinstance(stream, dict) else "tcp"
    if network in NON_TCP_NETWORKS:
        return None
    listen = str(inbound.get("listen", "") or "").strip()
    return None if listen.startswith("@") or PurePosixPath(listen).is_absolute() else listen


def literal_port_ranges(value: object) -> Iterator[tuple[int, int] | None]:
    """Каждый указанный диапазон. None сохраняет факт, что порт не определён литералом."""
    for part in str(value).split(","):
        part = part.strip()
        if not part:
            continue
        start, separator, end = part.partition("-")
        if not start.isdecimal() or (separator and not end.isdecimal()):
            yield None
            continue
        try:
            bounds = int(start), int(end or start)
        except ValueError:
            bounds = None
        yield bounds


def inbound_port_ranges(config: dict[str, Any], *, require_tcp: bool = False) -> Iterator[tuple[int, int]]:
    """Литеральные порты inbound из конфига в виде включительных диапазонов."""
    for inbound in config.get("inbounds", []):
        if require_tcp and _tcp_listen_host(inbound) is None:
            continue
        for bounds in literal_port_ranges(inbound.get("port", "")):
            if bounds is not None:
                yield bounds


def inbound_listen_endpoints(config: dict[str, Any]) -> list[tuple[str, int]]:
    """TCP-адреса (host, port), которые Xray должен слушать по config: для пробы после рестарта.

    Wildcard `listen` сводится к loopback; unix-сокеты, диапазоны портов, UDP-транспорты, wireguard
    и inbound с протокольным `settings.network` без tcp (UDP-only dokodemo-door, shadowsocks) пропускаются.
    """
    endpoints: list[tuple[str, int]] = []
    for inbound in config.get("inbounds", []):
        if not isinstance(inbound, dict):
            continue
        port = inbound.get("port")
        if isinstance(port, bool) or not isinstance(port, int) or port < 1 or port > 65535:
            continue
        listen = _tcp_listen_host(inbound)
        if listen is None:
            continue
        host = WILDCARD_LISTEN_LOOPBACK.get(listen, listen)
        endpoints.append((host, port))
    return endpoints


def inbound_tag(inbound: dict[str, Any]) -> str:
    return inbound.get("tag") or INBOUND_TAG


def find_inbound(config: dict[str, Any]) -> dict[str, Any]:
    for inbound in config.get("inbounds", []):
        if inbound.get("tag") == INBOUND_TAG:
            return inbound
    for inbound in reality_inbounds(config):
        return inbound
    for inbound in vless_connection_inbounds(config):
        return inbound
    raise ValueError("VLESS connection inbound not found.")


def find_inbound_by_tag(config: dict[str, Any], tag: str) -> dict[str, Any]:
    for inbound in managed_connection_inbounds(config):
        if inbound_tag(inbound) == tag:
            return inbound
    raise ValueError(f"Connection not found: {tag}")


def changed_port_listen(config: dict[str, Any], tag: str, port: int) -> str | None:
    """`listen` подключения для проверки занятости нового порта в системе; None — порт не меняется.

    Текущий порт подключения слушает сам Xray, поэтому системная проверка нужна только при смене порта (XR-REV-010).
    """
    inbound = find_inbound_by_tag(config, tag)
    if int(inbound.get("port") or 0) == port:
        return None
    return str(inbound.get("listen") or "")


def default_connection_tag(config: dict[str, Any]) -> str:
    for inbound in reality_inbounds(config):
        if inbound_tag(inbound) == INBOUND_TAG:
            return INBOUND_TAG
    inbounds = vless_connection_inbounds(config)
    if inbounds:
        return inbound_tag(inbounds[0])
    inbounds = managed_connection_inbounds(config)
    if inbounds:
        return inbound_tag(inbounds[0])
    raise ValueError("Managed connection inbound not found.")


def connection_name_from_tag(tag: str) -> str:
    if tag == INBOUND_TAG:
        return DEFAULT_CONNECTION_NAME
    if tag == TLS_INBOUND_TAG:
        return "tls"
    if tag.startswith("vless-reality-"):
        return tag.replace("vless-reality-", "")
    if tag.startswith("vless-tls-"):
        return tag.replace("vless-tls-", "")
    if tag == TROJAN_INBOUND_TAG:
        return "trojan"
    if tag.startswith("trojan-tls-"):
        return tag.replace("trojan-tls-", "")
    return tag


def reality_dest(sni: str) -> str:
    return f"{sni}:443" if sni else ""


def reality_sni(reality_settings: dict[str, Any]) -> str:
    return (reality_settings.get("serverNames") or [""])[0]


def normalize_reality_transport(value: str | None) -> str:
    transport = (value or DEFAULT_REALITY_TRANSPORT).strip().lower()
    if transport not in REALITY_TRANSPORTS:
        raise ValueError("REALITY_TRANSPORT must be one of: " + ", ".join(REALITY_TRANSPORTS))
    return transport


def normalize_grpc_service_name(value: str | None) -> str:
    service_name = (value or DEFAULT_GRPC_SERVICE_NAME).strip()
    if not GRPC_SERVICE_NAME_RE.fullmatch(service_name):
        raise ValueError("GRPC serviceName must be 1-128 chars: A-Z a-z 0-9 _ . -")
    return service_name


def normalize_xhttp_path(value: str | None) -> str:
    path = (value or DEFAULT_XHTTP_PATH).strip()
    if not path.startswith("/") or any(char.isspace() for char in path) or len(path) > 256:
        raise ValueError("XHTTP path must start with /, contain no spaces, and be at most 256 chars.")
    return path


def xhttp_request_target(value: str) -> str:
    """Базовый URL xHTTP с завершающим разделителем для путей сессии."""
    path, query_separator, query = value.partition("?")
    if not path.startswith(XHTTP_PATH_SEPARATOR):
        path = XHTTP_PATH_SEPARATOR + path
    if not path.endswith(XHTTP_PATH_SEPARATOR):
        path += XHTTP_PATH_SEPARATOR
    return path + query_separator + query


def normalize_trojan_ws_path(value: str | None) -> str:
    path = (value or DEFAULT_TROJAN_WS_PATH).strip()
    if not path.startswith("/") or any(char.isspace() for char in path) or len(path) > 256:
        raise ValueError("Trojan WebSocket path must start with /, contain no spaces, and be at most 256 chars.")
    return path


def normalize_xhttp_mode(value: str | None) -> str:
    mode = (value or DEFAULT_XHTTP_MODE).strip().lower()
    if mode not in XHTTP_MODES:
        raise ValueError("XHTTP mode must be one of: " + ", ".join(XHTTP_MODES))
    return mode


def default_xhttp_advanced_extra() -> dict[str, Any]:
    return json.loads(json.dumps(DEFAULT_XHTTP_ADVANCED_EXTRA))


def default_xhttp_packet_up_extra() -> dict[str, Any]:
    return dict(DEFAULT_XHTTP_PACKET_UP_EXTRA)


def _is_empty_extra_value(value: Any) -> bool:
    return value is None or (isinstance(value, str) and not value.strip())


def _normalize_non_negative_range(
    value: Any,
    label: str,
    *,
    allow_negative_one: bool = False,
) -> int | str:
    if isinstance(value, bool):
        raise ValueError(f"{label} must be an integer or range like 100-1000.")
    if isinstance(value, int):
        if allow_negative_one and value == -1:
            return -1
        if value < 0:
            raise ValueError(f"{label} must be >= 0 or a range like 100-1000.")
        return value
    text = str(value).strip()
    if allow_negative_one and text == "-1":
        return -1
    integer_match = INTEGER_RE.fullmatch(text)
    if integer_match:
        number = int(text, 10)
        if number < 0:
            raise ValueError(f"{label} must be >= 0 or a range like 100-1000.")
        return number
    range_match = NON_NEGATIVE_RANGE_RE.fullmatch(text)
    if not range_match:
        raise ValueError(f"{label} must be an integer or range like 100-1000.")
    start = int(range_match.group(1), 10)
    end = int(range_match.group(2), 10)
    if start > end:
        raise ValueError(f"{label} range start must be <= range end.")
    return f"{start}-{end}"


def _normalize_integer(value: Any, label: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{label} must be an integer.")
    if isinstance(value, int):
        return value
    text = str(value).strip()
    if not INTEGER_RE.fullmatch(text):
        raise ValueError(f"{label} must be an integer.")
    return int(text, 10)


def _normalize_non_negative_integer(value: Any, label: str) -> int:
    number = _normalize_integer(value, label)
    if number < 0:
        raise ValueError(f"{label} must be >= 0.")
    return number


def normalize_port(value: Any, label: str = "port") -> int:
    port = _normalize_integer(value, label)
    if port < 1 or port > 65535:
        raise ValueError(f"{label} must be a number from 1 to 65535.")
    return port


def _normalize_bool(value: Any, label: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("true", "1", "yes", "y", "on", "да", "д"):
        return True
    if text in ("false", "0", "no", "n", "off", "нет", "н"):
        return False
    raise ValueError(f"{label} must be true or false.")


def _normalize_host_like(value: Any, label: str, *, required: bool = False) -> str:
    text = str(value or "").strip()
    if not text:
        if required:
            raise ValueError(f"{label} is required.")
        return ""
    if "/" in text or ":" in text or any(char.isspace() for char in text) or not HOST_RE.fullmatch(text):
        raise ValueError(f"{label} must be a domain or IP without scheme, path, spaces, or port.")
    return text


def _normalize_text(value: Any, label: str, *, max_length: int = 256, required: bool = False) -> str:
    text = str(value or "").strip()
    if not text:
        if required:
            raise ValueError(f"{label} is required.")
        return ""
    if "\r" in text or "\n" in text or len(text) > max_length:
        raise ValueError(f"{label} must be one line and at most {max_length} chars.")
    return text


def _range_is_active(value: int | str | None) -> bool:
    if value is None:
        return False
    if isinstance(value, int):
        return value > 0
    text = value.strip()
    if not text:
        return False
    integer_match = INTEGER_RE.fullmatch(text)
    if integer_match:
        return int(text, 10) > 0
    range_match = NON_NEGATIVE_RANGE_RE.fullmatch(text)
    if range_match:
        start = int(range_match.group(1), 10)
        end = int(range_match.group(2), 10)
        return start > 0 or end > 0
    return True


def normalize_xhttp_headers(value: Any) -> dict[str, str]:
    if not value:
        return {}
    if not isinstance(value, dict):
        raise ValueError("headers must be a JSON object.")
    result: dict[str, str] = {}
    for raw_key, raw_value in value.items():
        key = str(raw_key or "").strip()
        if not HTTP_HEADER_NAME_RE.fullmatch(key):
            raise ValueError("Header names must be 1-64 chars and use HTTP token characters.")
        result[key] = _normalize_text(raw_value, f"headers.{key}", max_length=512)
    return result


def _normalize_string_list(value: Any, label: str) -> list[str]:
    if _is_empty_extra_value(value):
        return []
    if isinstance(value, str):
        items = [item.strip() for item in value.split(",")]
    elif isinstance(value, list):
        items = [str(item).strip() for item in value]
    else:
        raise ValueError(f"{label} must be a comma-separated string or JSON list.")
    result = []
    for item in items:
        if not item:
            continue
        result.append(_normalize_text(item, label, max_length=32))
    return result


def _normalize_download_tls_settings(value: Any) -> dict[str, Any]:
    if not value:
        return {}
    if not isinstance(value, dict):
        raise ValueError("downloadSettings.tlsSettings must be a JSON object.")
    unknown = sorted(str(key) for key in set(value) - set(XHTTP_DOWNLOAD_TLS_KEYS))
    if unknown:
        raise ValueError("Unsupported downloadSettings.tlsSettings field(s): " + ", ".join(unknown))
    result: dict[str, Any] = {}
    if not _is_empty_extra_value(value.get("serverName")):
        result["serverName"] = _normalize_host_like(value.get("serverName"), "downloadSettings.tlsSettings.serverName")
    if not _is_empty_extra_value(value.get("fingerprint")):
        result["fingerprint"] = _normalize_text(value.get("fingerprint"), "downloadSettings.tlsSettings.fingerprint", max_length=32)
    alpn = _normalize_string_list(value.get("alpn"), "downloadSettings.tlsSettings.alpn")
    if alpn:
        result["alpn"] = alpn
    return result


def _normalize_download_reality_settings(value: Any) -> dict[str, Any]:
    if not value:
        return {}
    if not isinstance(value, dict):
        raise ValueError("downloadSettings.realitySettings must be a JSON object.")
    unknown = sorted(str(key) for key in set(value) - set(XHTTP_DOWNLOAD_REALITY_KEYS))
    if unknown:
        raise ValueError("Unsupported downloadSettings.realitySettings field(s): " + ", ".join(unknown))
    result: dict[str, Any] = {}
    result["serverName"] = _normalize_host_like(
        value.get("serverName"),
        "downloadSettings.realitySettings.serverName",
        required=True,
    )
    result["publicKey"] = _normalize_text(
        value.get("publicKey"),
        "downloadSettings.realitySettings.publicKey",
        max_length=128,
        required=True,
    )
    if not _is_empty_extra_value(value.get("shortId")):
        result["shortId"] = _normalize_text(value.get("shortId"), "downloadSettings.realitySettings.shortId", max_length=32)
    if not _is_empty_extra_value(value.get("fingerprint")):
        result["fingerprint"] = _normalize_text(value.get("fingerprint"), "downloadSettings.realitySettings.fingerprint", max_length=32)
    if not _is_empty_extra_value(value.get("spiderX")):
        result["spiderX"] = normalize_xhttp_path(value.get("spiderX"))
    return result


def _normalize_download_xhttp_settings(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("downloadSettings.xhttpSettings must be a JSON object.")
    unknown = sorted(str(key) for key in set(value) - set(XHTTP_DOWNLOAD_XHTTP_KEYS))
    if unknown:
        raise ValueError("Unsupported downloadSettings.xhttpSettings field(s): " + ", ".join(unknown))
    result: dict[str, Any] = {
        "path": normalize_xhttp_path(value.get("path")),
        "mode": normalize_xhttp_mode(value.get("mode")),
    }
    if not _is_empty_extra_value(value.get("host")):
        result["host"] = _normalize_host_like(value.get("host"), "downloadSettings.xhttpSettings.host")
    nested_extra = value.get("extra")
    if not _is_empty_extra_value(nested_extra):
        if not isinstance(nested_extra, dict):
            raise ValueError("downloadSettings.xhttpSettings.extra must be a JSON object.")
        if "downloadSettings" in nested_extra:
            raise ValueError("Nested downloadSettings inside downloadSettings.xhttpSettings.extra is not supported.")
        normalized_nested = normalize_xhttp_extra(nested_extra)
        if normalized_nested:
            result["extra"] = normalized_nested
    return result


def normalize_xhttp_download_settings(value: Any) -> dict[str, Any]:
    if not value:
        return {}
    if not isinstance(value, dict):
        raise ValueError("downloadSettings must be a JSON object.")
    unknown = sorted(str(key) for key in set(value) - set(XHTTP_DOWNLOAD_SETTINGS_KEYS))
    if unknown:
        raise ValueError("Unsupported downloadSettings field(s): " + ", ".join(unknown))
    result: dict[str, Any] = {
        "address": _normalize_host_like(value.get("address"), "downloadSettings.address", required=True),
        "port": normalize_port(value.get("port") or 443, "downloadSettings.port"),
        "network": "xhttp",
    }
    network = str(value.get("network") or "xhttp").strip().lower()
    if network != "xhttp":
        raise ValueError("downloadSettings.network must be xhttp.")
    security = str(value.get("security") or "tls").strip().lower()
    if security not in ("tls", "reality"):
        raise ValueError("downloadSettings.security must be tls or reality.")
    result["security"] = security
    if security == "tls":
        tls = _normalize_download_tls_settings(value.get("tlsSettings") or {})
        if tls:
            result["tlsSettings"] = tls
    else:
        result["realitySettings"] = _normalize_download_reality_settings(value.get("realitySettings") or {})
    result["xhttpSettings"] = _normalize_download_xhttp_settings(value.get("xhttpSettings") or {})
    sockopt = value.get("sockopt")
    if isinstance(sockopt, dict) and sockopt:
        result["sockopt"] = sockopt
    elif sockopt not in (None, "", {}):
        raise ValueError("downloadSettings.sockopt must be a JSON object.")
    return result


def normalize_xhttp_extra(value: dict[str, Any] | None) -> dict[str, Any]:
    if not value:
        return {}
    if not isinstance(value, dict):
        raise ValueError("XHTTP extra must be a JSON object.")
    unknown = sorted(str(key) for key in set(value) - set(XHTTP_EXTRA_KEYS))
    if unknown:
        raise ValueError("Unsupported XHTTP extra field(s): " + ", ".join(unknown))

    result: dict[str, Any] = {}
    if not _is_empty_extra_value(value.get("headers")):
        headers = normalize_xhttp_headers(value["headers"])
        if headers:
            result["headers"] = headers
    if not _is_empty_extra_value(value.get("xPaddingBytes")):
        result["xPaddingBytes"] = _normalize_non_negative_range(value["xPaddingBytes"], "xPaddingBytes")
    if not _is_empty_extra_value(value.get("noGRPCHeader")):
        result["noGRPCHeader"] = _normalize_bool(value["noGRPCHeader"], "noGRPCHeader")
    if not _is_empty_extra_value(value.get("noSSEHeader")):
        result["noSSEHeader"] = _normalize_bool(value["noSSEHeader"], "noSSEHeader")
    if not _is_empty_extra_value(value.get("scMaxEachPostBytes")):
        result["scMaxEachPostBytes"] = _normalize_non_negative_range(value["scMaxEachPostBytes"], "scMaxEachPostBytes")
    if not _is_empty_extra_value(value.get("scMinPostsIntervalMs")):
        result["scMinPostsIntervalMs"] = _normalize_non_negative_range(value["scMinPostsIntervalMs"], "scMinPostsIntervalMs")
    if not _is_empty_extra_value(value.get("scMaxBufferedPosts")):
        result["scMaxBufferedPosts"] = _normalize_non_negative_integer(value["scMaxBufferedPosts"], "scMaxBufferedPosts")
    if not _is_empty_extra_value(value.get("scStreamUpServerSecs")):
        result["scStreamUpServerSecs"] = _normalize_non_negative_range(
            value["scStreamUpServerSecs"],
            "scStreamUpServerSecs",
            allow_negative_one=True,
        )

    raw_xmux = value.get("xmux")
    if not _is_empty_extra_value(raw_xmux):
        if not isinstance(raw_xmux, dict):
            raise ValueError("xmux must be a JSON object.")
        unknown_xmux = sorted(str(key) for key in set(raw_xmux) - set(XHTTP_XMUX_KEYS))
        if unknown_xmux:
            raise ValueError("Unsupported XMUX field(s): " + ", ".join(unknown_xmux))
        xmux: dict[str, Any] = {}
        for key in XHTTP_XMUX_KEYS:
            if _is_empty_extra_value(raw_xmux.get(key)):
                continue
            if key == "hKeepAlivePeriod":
                xmux[key] = _normalize_integer(raw_xmux[key], key)
            else:
                xmux[key] = _normalize_non_negative_range(raw_xmux[key], key)
        if _range_is_active(xmux.get("maxConcurrency")) and _range_is_active(xmux.get("maxConnections")):
            raise ValueError("XMUX maxConcurrency and maxConnections conflict; set only one of them above 0.")
        if xmux:
            result["xmux"] = xmux

    raw_download_settings = value.get("downloadSettings")
    if not _is_empty_extra_value(raw_download_settings):
        result["downloadSettings"] = normalize_xhttp_download_settings(raw_download_settings)

    return result


def normalize_xhttp_extra_json(value: str | None) -> dict[str, Any]:
    text = (value or "").strip()
    if not text:
        return {}
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"XHTTP extra JSON is invalid: {exc}") from exc
    return normalize_xhttp_extra(parsed)


def xhttp_server_extra(extra: dict[str, Any] | None) -> dict[str, Any]:
    normalized = normalize_xhttp_extra(extra)
    return {key: normalized[key] for key in XHTTP_SERVER_EXTRA_KEYS if key in normalized}


def xhttp_extra_json(extra: dict[str, Any] | None) -> str:
    normalized = normalize_xhttp_extra(extra)
    if not normalized:
        return ""
    return json.dumps(normalized, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def reality_transport_settings_from_stream(stream: dict[str, Any]) -> dict[str, Any]:
    transport = normalize_reality_transport(stream.get("network", DEFAULT_REALITY_TRANSPORT))
    settings: dict[str, Any] = {"transport": transport}
    if transport == "grpc":
        grpc = stream.get("grpcSettings") or {}
        settings["grpcServiceName"] = normalize_grpc_service_name(grpc.get("serviceName"))
    elif transport == "xhttp":
        xhttp = stream.get("xhttpSettings") or {}
        settings["xhttpPath"] = normalize_xhttp_path(xhttp.get("path"))
        settings["xhttpMode"] = normalize_xhttp_mode(xhttp.get("mode"))
        extra = normalize_xhttp_extra(xhttp.get("extra") or {})
        if extra:
            settings["xhttpExtra"] = extra
    return settings


def connection_transport_settings_from_stream(stream: dict[str, Any]) -> dict[str, Any]:
    network = str(stream.get("network") or DEFAULT_REALITY_TRANSPORT).strip().lower()
    if network == "ws":
        ws = stream.get("wsSettings") or {}
        return {
            "transport": "ws",
            "wsPath": normalize_trojan_ws_path(ws.get("path")),
        }
    return reality_transport_settings_from_stream(stream)


def reality_transport_settings_from_inbound(inbound: dict[str, Any]) -> dict[str, Any]:
    return reality_transport_settings_from_stream(inbound.get("streamSettings", {}))


def connection_transport_settings_from_inbound(inbound: dict[str, Any]) -> dict[str, Any]:
    return connection_transport_settings_from_stream(inbound.get("streamSettings", {}))


def apply_reality_transport(
    stream: dict[str, Any],
    transport: str | None = None,
    *,
    grpc_service_name: str | None = None,
    xhttp_path: str | None = None,
    xhttp_mode: str | None = None,
    xhttp_extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    normalized = normalize_reality_transport(transport)
    previous_xhttp = stream.get("xhttpSettings") or {}
    stream["network"] = normalized
    stream.pop("tcpSettings", None)
    stream.pop("grpcSettings", None)
    stream.pop("xhttpSettings", None)
    if normalized == "grpc":
        service_name = normalize_grpc_service_name(grpc_service_name)
        stream["grpcSettings"] = {"serviceName": service_name}
        return {"transport": normalized, "grpcServiceName": service_name}
    if normalized == "xhttp":
        path = normalize_xhttp_path(xhttp_path)
        mode = normalize_xhttp_mode(xhttp_mode)
        full_extra = normalize_xhttp_extra(previous_xhttp.get("extra") or {}) if xhttp_extra is None else normalize_xhttp_extra(xhttp_extra)
        settings = {"path": path, "mode": mode}
        server_extra = xhttp_server_extra(full_extra)
        if server_extra:
            settings["extra"] = server_extra
        stream["xhttpSettings"] = settings
        result: dict[str, Any] = {"transport": normalized, "xhttpPath": path, "xhttpMode": mode}
        if full_extra:
            result["xhttpExtra"] = full_extra
        return result
    return {"transport": normalized}


def client_flow_for_transport(transport: str | None) -> str:
    return VISION_FLOW if normalize_reality_transport(transport) == "tcp" else ""


def apply_client_transport(client: dict[str, Any], transport: str | None) -> dict[str, Any]:
    flow = client_flow_for_transport(transport)
    if flow:
        client.setdefault("flow", flow)
    else:
        client.pop("flow", None)
    return client


def connection_settings_from_inbound(inbound: dict[str, Any]) -> dict[str, Any]:
    stream = inbound.get("streamSettings", {})
    port = int(inbound.get("port", 443))
    security = stream.get("security") or "none"
    settings = {"tag": inbound_tag(inbound), "security": security, "port": port, "sni": "", "dest": ""}
    if security == "reality":
        reality = stream.get("realitySettings", {})
        sni = reality_sni(reality)
        settings.update(
            {
                "sni": sni,
                "dest": reality.get("dest", reality_dest(sni)),
            }
        )
    settings.update(connection_transport_settings_from_stream(stream))
    return settings


def clients(inbound: dict[str, Any]) -> list[dict[str, Any]]:
    settings = inbound.setdefault("settings", {})
    if inbound.get("protocol") == "trojan":
        if "clients" not in settings and "users" in settings:
            settings["clients"] = settings.get("users") or []
        settings.pop("users", None)
        return settings.setdefault("clients", [])
    return settings.setdefault("clients", [])


def set_clients(inbound: dict[str, Any], items: list[dict[str, Any]]) -> None:
    settings = inbound.setdefault("settings", {})
    if inbound.get("protocol") == "trojan":
        settings["clients"] = items
        settings.pop("users", None)
    else:
        settings["clients"] = items


def active_client(inbound: dict[str, Any], name: str) -> dict[str, Any] | None:
    for item in clients(inbound):
        if client_name(item) == name:
            return item
    return None


def active_client_any(config: dict[str, Any], name: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    for inbound in managed_connection_inbounds(config):
        item = active_client(inbound, name)
        if item is not None:
            return inbound, item
    return None, None


_PROBE_SOCKET_FIELDS = {"dialerProxy": str}
_PROBE_DOWNLOAD_FIELDS = {"downloadSettings": {"sockopt": _PROBE_SOCKET_FIELDS}}
_PROBE_XHTTP_FIELDS = {**_PROBE_DOWNLOAD_FIELDS, "extra": _PROBE_DOWNLOAD_FIELDS}
_PROBE_OUTBOUND_FIELDS = {
    "tag": str,
    "protocol": str,
    "settings": None,
    "proxySettings": {"tag": str},
    "streamSettings": {
        "network": None,
        "sockopt": _PROBE_SOCKET_FIELDS,
        "xhttpSettings": _PROBE_XHTTP_FIELDS,
        "splithttpSettings": _PROBE_XHTTP_FIELDS,
    },
}


def _merge_probe_outbound_fields(value: object, previous: dict, fields: dict) -> dict:
    if not isinstance(value, dict):
        raise ValidationError("Cannot determine outbound dependencies for a temporary probe.")
    merged = previous.copy()
    for name, shape in fields.items():
        if shape is str:
            merged[name] = json_string_field(value, name, merged.get(name, ""))
            continue
        for key, item in value.items():
            if key.casefold() != name.casefold():
                continue
            if name == "extra":
                # XHTTP декодирует raw extra в новый struct, включая явный JSON null.
                merged[name] = _merge_probe_outbound_fields(item, {}, shape) if item is not None else {}
            elif shape is None or item is None:
                merged[name] = item
            else:
                merged[name] = _merge_probe_outbound_fields(item, merged.get(name) or {}, shape)
    return merged


def _decode_probe_outbound(value: object, previous: dict) -> dict:
    # В Go outbounds содержит структуры, поэтому null-элемент сохраняет прежний слот.
    if value is None:
        return previous
    return _merge_probe_outbound_fields(value, previous, _PROBE_OUTBOUND_FIELDS)


def probe_outbounds(config: dict) -> list[dict]:
    """Выходы и их зависимости для защитной проверки в физическом порядке Xray."""
    return effective_slice_values((config,), "outbounds", {}, _decode_probe_outbound)
